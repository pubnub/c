//! Per-task timeline: when each task command ran, and the wall time per stage computed from it.
//!
//! Measurement only. Nothing reads the timeline to allow or refuse anything. A row that cannot be
//! stored is dropped, and the task command keeps its result and exit code. Unlike the other record
//! kinds, the loader does not fail closed into a gap: an unreadable timeline counts as no timeline
//! and `task-assess` never names it.

use super::{
    contract, documents,
    episodes::{self, Problem, Sources},
};
use crate::{
    cli::value,
    measure::{self, Entry, Interval},
    operations, Result,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::{
    fs,
    io::ErrorKind,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

/// Record kind: `<runtime>/records/timeline/<task id>.json`, `{"schema_version":1,"events":[…]}`.
pub(super) const KIND: &str = "timeline";

/// Task commands that store a row. Read-only commands store none.
const RECORDED: [&str; 13] = [
    "task-init",
    "task-approve",
    "task-red",
    "task-deviation",
    "task-attempt",
    "task-retro",
    "task-plan",
    "task-open",
    "task-verify",
    "task-review",
    "complete",
    "task-outcome",
    "task-archive",
];

/// Environment variable that carries a client's session id, and the client it names. First match
/// wins; a later client is one more row.
const CLIENTS: [(&str, &str); 2] = [
    ("CLAUDE_CODE_SESSION_ID", "claude-code"),
    ("CODEX_THREAD_ID", "codex"),
];

/// Stages in the order `task-stats` and the outcome list them.
const STAGES: [&str; 9] = [
    "intent",
    "spec",
    "plan",
    "red",
    "deviation",
    "repair",
    "implementation",
    "verification",
    "handoff",
];

/// Fixed sentence of `task-stats` and of the archived statistics.
const NOTE: &str = "Wall time between task commands; idle time is included. Measurement, not evidence. Rows inside the window of two tasks count for both.";

/// Episode kinds that [`episodes::build`] makes; the section names them before the subject.
const NEW_KINDS: [&str; 5] = ["verify", "repair", "review", "denial", "tool-error"];

/// Stage of a ledger row after the last timeline row of a task that is not archived.
const IN_PROGRESS: &str = "in-progress";

/// One task command: when it returned, how it ended and which client session ran it. It holds no
/// command text, no path and no document text.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub(super) struct Row {
    pub(super) time_unix_ms: u64,
    pub(super) event: String,
    /// `ok` for exit code 0, else `failed`; a refusal is `failed`.
    pub(super) result: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) detail: Option<Map<String, Value>>,
    #[serde(default)]
    pub(super) session: Option<String>,
    #[serde(default)]
    pub(super) client: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct Record {
    schema_version: u32,
    events: Vec<Row>,
}

/// What the timeline record of a task holds.
enum Loaded {
    Absent,
    /// Unreadable, not JSON or another shape: no timeline, and no gap.
    Invalid,
    Present(Vec<Row>),
}

fn load(root: &Path, input: &str) -> Loaded {
    let Some(file) = contract::record_file(root, input, KIND) else {
        return Loaded::Absent;
    };
    match fs::read(file) {
        Ok(bytes) => match serde_json::from_slice::<Record>(&bytes) {
            Ok(record) => Loaded::Present(record.events),
            Err(_) => Loaded::Invalid,
        },
        Err(error) if error.kind() == ErrorKind::NotFound => Loaded::Absent,
        Err(_) => Loaded::Invalid,
    }
}

/// Rows of the timeline of the task at `input`; none when the record is absent, invalid or empty.
pub(super) fn rows(root: &Path, input: &str) -> Option<Vec<Row>> {
    match load(root, input) {
        Loaded::Present(rows) if !rows.is_empty() => Some(rows),
        _ => None,
    }
}

/// Remove the timeline record of the task at `input`. A failure is ignored.
pub(super) fn remove(root: &Path, input: &str) {
    if let Some(file) = contract::record_file(root, input, KIND) {
        let _ = fs::remove_file(file);
    }
}

/// Session id and client name from the first variable of [`CLIENTS`] that `lookup` knows.
fn client_session(lookup: impl Fn(&str) -> Option<String>) -> (Option<String>, Option<String>) {
    CLIENTS
        .iter()
        .find_map(|(variable, client)| {
            lookup(variable)
                .filter(|id| !id.is_empty())
                .map(|id| (Some(id), Some((*client).to_owned())))
        })
        .unwrap_or((None, None))
}

/// The keys of `detail` that apply to `command`, from its arguments.
fn detail(command: &str, args: &[String]) -> Option<Map<String, Value>> {
    let keys: &[(&str, &str)] = match command {
        "task-approve" => &[("stage", "--stage")],
        "task-deviation" => &[("entry", "--entry")],
        "task-attempt" => &[
            ("loop", "--loop"),
            ("item", "--item"),
            ("attempt_result", "--result"),
        ],
        "task-review" => &[("scope", "--scope"), ("status", "--status")],
        _ => &[],
    };
    let map: Map<String, Value> = keys
        .iter()
        .filter_map(|(key, option)| Some(((*key).to_owned(), json!(value(args, option)?))))
        .collect();
    (!map.is_empty()).then_some(map)
}

/// Task file the command acts on: `--input`, else the draft named by `--id`, else the active task.
fn input_of(root: &Path, args: &[String]) -> Option<String> {
    if let Some(input) = value(args, "--input") {
        return Some(input);
    }
    if let Some(id) = value(args, "--id") {
        if id.is_empty() || id.contains(['/', '\\']) || id == "." || id == ".." {
            return None;
        }
        return Some(
            documents::drafts_root(root)
                .join(id)
                .join("task.json")
                .to_string_lossy()
                .into_owned(),
        );
    }
    let pointer = fs::read(crate::state::directory(root).join("active-task.json")).ok()?;
    let active: Value = serde_json::from_slice(&pointer).ok()?;
    active["input"].as_str().map(str::to_owned)
}

/// Store one row for the task command `command` that returned `outcome`. Never fails and never
/// changes the command's result: without a draft task, or when the record cannot be read or
/// written, nothing is stored.
///
/// Two calls store no row here: a `task-archive` that succeeded, because the entry's completion
/// time closes the timeline and the record has moved into the entry; and `task-init`, which stores
/// its own row through [`opened`] once it knows the task it created.
pub(crate) fn record(root: &Path, command: &str, args: &[String], outcome: &Result<i32>) {
    let ok = matches!(outcome, Ok(0));
    if !RECORDED.contains(&command)
        || command == "task-init"
        || (matches!(command, "task-attempt" | "task-retro")
            && args.iter().any(|arg| arg == "--list"))
        || (command == "task-archive" && ok)
    {
        return;
    }
    if let Some(input) = input_of(root, args) {
        let _ = store(root, &input, command, args, ok, reason_of(outcome));
    }
}

/// Store the first row of the task that `task-init` created at `input`, also when the command
/// chose the id itself. A `task-init` that creates no task stores nothing. Never fails.
pub(super) fn opened(root: &Path, input: &str, args: &[String]) {
    let _ = store(root, input, "task-init", args, true, None);
}

/// Store one row; `reason` is the closed reason of a failed row, none for an `ok` one.
fn store(
    root: &Path,
    input: &str,
    command: &str,
    args: &[String],
    ok: bool,
    reason: Option<&str>,
) -> Option<()> {
    documents::task_directory(root, input)?;
    let mut rows = match load(root, input) {
        Loaded::Absent => Vec::new(),
        Loaded::Present(rows) => rows,
        Loaded::Invalid => return None,
    };
    let (session, client) = client_session(|name| std::env::var(name).ok());
    rows.push(Row {
        time_unix_ms: u64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .ok()?
                .as_millis(),
        )
        .ok()?,
        event: command.to_owned(),
        result: if ok { "ok" } else { "failed" }.to_owned(),
        detail: row_detail(command, args, ok, reason),
        session,
        client,
    });
    let record = serde_json::to_value(Record {
        schema_version: 1,
        events: rows,
    })
    .ok()?;
    contract::write_record(root, input, KIND, &record).ok()
}

/// The `detail` of a stored row: the keys of [`detail`], the `reason` of a failed row and the
/// `action` of a `task-deviation` row.
fn row_detail(
    command: &str,
    args: &[String],
    ok: bool,
    reason: Option<&str>,
) -> Option<Map<String, Value>> {
    let mut map = detail(command, args).unwrap_or_default();
    if let Some(reason) = reason.filter(|_| !ok) {
        map.insert("reason".to_owned(), json!(reason));
    }
    if command == "task-deviation" {
        map.insert("action".to_owned(), json!(action_of(args)));
    }
    (!map.is_empty()).then_some(map)
}

/// Closed reason of a failed task command, from its result only; the error text is never read.
fn reason_of(outcome: &Result<i32>) -> Option<&'static str> {
    match outcome {
        Err(_) => Some("refused"),
        Ok(0) => None,
        Ok(1) => Some("exit-1"),
        Ok(2) => Some("exit-2"),
        Ok(_) => Some("exit-other"),
    }
}

/// Action of a `task-deviation` call: `apply`, `revoke` or `judge`.
fn action_of(args: &[String]) -> &'static str {
    if args.iter().any(|arg| arg == "--apply") {
        "apply"
    } else if args.iter().any(|arg| arg == "--revoke") {
        "revoke"
    } else {
        "judge"
    }
}

/// Episodes of the rows: failed task commands up to their next success, and deviations from their
/// first row to their end, each with the tokens and agent time of its window in `ledger`.
///
/// A command episode starts at the first failed row of an event after its last `ok` row and ends at
/// the next `ok` row of that event (`resolved`), else at the last row (`open`). A deviation
/// episode starts at the first row of its entry and ends by its `action` rows: `revoked` at a
/// `revoke` after an `apply`, else `applied` at the first `apply`; with neither it is `judged`
/// at its last row when a later row of another event exists, else `open` at the last row. The
/// list is sorted by start, kind, event and entry.
pub(super) fn episodes(rows: &[Row], ledger: &[Entry]) -> Vec<Value> {
    let Some(last) = rows.last().map(|row| row.time_unix_ms) else {
        return Vec::new();
    };
    // (kind, event, entry, state, failures, reasons, start, end)
    #[allow(clippy::type_complexity)]
    let mut found: Vec<(&str, &str, Option<&str>, &str, usize, Vec<&str>, u64, u64)> = Vec::new();
    let mut events: Vec<&str> = Vec::new();
    for row in rows {
        if !events.contains(&row.event.as_str()) {
            events.push(&row.event);
        }
    }
    for event in events {
        // (start, reasons) of the episode in progress.
        let mut open: Option<(u64, Vec<&str>)> = None;
        for row in rows.iter().filter(|row| row.event == event) {
            if row.result == "ok" {
                if let Some((start, reasons)) = open.take() {
                    let tries = reasons.len();
                    found.push((
                        "command",
                        event,
                        None,
                        "resolved",
                        tries,
                        reasons,
                        start,
                        row.time_unix_ms,
                    ));
                }
            } else {
                let reason = row
                    .detail
                    .as_ref()
                    .and_then(|detail| detail.get("reason"))
                    .and_then(Value::as_str)
                    .unwrap_or("unknown");
                open.get_or_insert((row.time_unix_ms, Vec::new()))
                    .1
                    .push(reason);
            }
        }
        if let Some((start, reasons)) = open {
            let tries = reasons.len();
            found.push(("command", event, None, "open", tries, reasons, start, last));
        }
    }
    let mut entries: Vec<&str> = Vec::new();
    for row in rows.iter().filter(|row| row.event == "task-deviation") {
        let entry = row
            .detail
            .as_ref()
            .and_then(|detail| detail.get("entry"))
            .and_then(Value::as_str);
        if let Some(entry) = entry.filter(|entry| !entries.contains(entry)) {
            entries.push(entry);
        }
    }
    for entry in entries {
        let own: Vec<(usize, &Row)> = rows
            .iter()
            .enumerate()
            .filter(|(_, row)| {
                row.event == "task-deviation"
                    && row
                        .detail
                        .as_ref()
                        .and_then(|detail| detail.get("entry"))
                        .and_then(Value::as_str)
                        == Some(entry)
            })
            .collect();
        fn action(row: &Row) -> Option<&str> {
            row.detail
                .as_ref()
                .and_then(|detail| detail.get("action"))
                .and_then(Value::as_str)
        }
        let applied = own.iter().position(|(_, row)| action(row) == Some("apply"));
        let revoked = applied.and_then(|applied| {
            own[applied..]
                .iter()
                .find(|(_, row)| action(row) == Some("revoke"))
        });
        let (state, end) = match (applied, revoked) {
            (_, Some((_, row))) => ("revoked", row.time_unix_ms),
            (Some(applied), None) => ("applied", own[applied].1.time_unix_ms),
            (None, None) => {
                let (last_index, last_own) = own[own.len() - 1];
                if rows[last_index + 1..]
                    .iter()
                    .any(|row| row.event != "task-deviation")
                {
                    ("judged", last_own.time_unix_ms)
                } else {
                    ("open", last)
                }
            }
        };
        found.push((
            "deviation",
            "task-deviation",
            Some(entry),
            state,
            0,
            Vec::new(),
            own[0].1.time_unix_ms,
            end,
        ));
    }
    found.sort_by(|a, b| (a.6, a.0, a.1, a.2).cmp(&(b.6, b.0, b.1, b.2)));
    found
        .into_iter()
        .map(
            |(kind, event, entry, state, failures, reasons, start, end)| {
                let end = end.max(start);
                let window = measure::window(start, end, ledger);
                let mut value = json!({
                    "kind": kind,
                    "event": event,
                    "entry": entry,
                    "state": state,
                    "failures": failures,
                    "reasons": reasons,
                    "started_at_ms": start,
                    "ended_at_ms": end,
                    "wall_seconds": (end - start) as f64 / 1000.0,
                    "tokens": window["tokens"],
                    "agent_seconds": window["agent_seconds"],
                });
                episodes::add_id(&mut value);
                value
            },
        )
        .collect()
}

/// Lines of `## Repair history` for the failed task commands of the task at `input`: one per event
/// with a failed row, sorted by event name, with the count of its failed rows and whether an `ok`
/// row of the event follows the last failed one. Empty without a timeline.
pub(super) fn failed_command_lines(root: &Path, input: &str) -> Vec<String> {
    let Some(rows) = rows(root, input) else {
        return Vec::new();
    };
    let mut events: Vec<&str> = rows
        .iter()
        .filter(|row| row.result != "ok")
        .map(|row| row.event.as_str())
        .collect();
    events.sort_unstable();
    events.dedup();
    events
        .into_iter()
        .map(|event| {
            let own: Vec<&Row> = rows.iter().filter(|row| row.event == event).collect();
            let failed = own.iter().filter(|row| row.result != "ok").count();
            let last_failed = own.iter().rposition(|row| row.result != "ok").unwrap_or(0);
            let resolved = own[last_failed..].iter().any(|row| row.result == "ok");
            let end = if resolved {
                "later succeeded"
            } else {
                "still failing at the end"
            };
            format!("- task command {event}: {failed} failed, {end}")
        })
        .collect()
}

/// Section `## Failures and resolutions` of the outcome: one line per episode of `stats`, or
/// `None recorded.`.
pub(super) fn failures_section(stats: &Value) -> String {
    let mut out = String::from("\n## Failures and resolutions\n\n");
    let list = stats["episodes"].as_array().map_or(&[][..], Vec::as_slice);
    if list.is_empty() {
        out.push_str("None recorded.\n");
    }
    for episode in list {
        let state = episode["state"].as_str().unwrap_or("?");
        let event = episode["event"].as_str().unwrap_or("?");
        let head = if episode["kind"] == "deviation" {
            format!(
                "{event} {} — {state}",
                episode["entry"].as_str().unwrap_or("?")
            )
        } else {
            let reasons: Vec<&str> = episode["reasons"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            let tries = episode["failures"].as_u64().unwrap_or(0);
            let lead = if state == "resolved" {
                format!("resolved after {tries} failed tries")
            } else {
                format!("{state}, {tries} failed tries")
            };
            // The kinds of the sources beyond the timeline name their kind before the subject.
            let kind = episode["kind"].as_str().unwrap_or_default();
            let subject = if NEW_KINDS.contains(&kind) {
                format!("{kind} {event}")
            } else {
                event.to_owned()
            };
            format!("{subject} — {lead} ({})", reasons.join(", "))
        };
        let agent = episode["agent_seconds"]
            .as_f64()
            .map_or_else(String::new, |seconds| {
                format!(", agent {}", duration_text(seconds))
            });
        let tokens = if episode["tokens"].is_object() {
            let count = |name: &str| episode["tokens"][name].as_u64().unwrap_or(0);
            format!(
                "tokens: input {}, output {}, cache read {}, cache write {}",
                count("input_tokens"),
                count("output_tokens"),
                count("cache_read_input_tokens"),
                count("cache_creation_input_tokens")
            )
        } else {
            "tokens not recorded".to_owned()
        };
        out.push_str(&format!(
            "- {head}; {}{agent}; {tokens}\n",
            duration_text(episode["wall_seconds"].as_f64().unwrap_or(0.0))
        ));
    }
    // A kind whose data could not be read or was never recorded.
    for kind in stats["episode_notes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
    {
        out.push_str(&format!("- {kind}: not recorded\n"));
    }
    // Resolved single tool errors: only their number is kept.
    match stats["routine_tool_errors"].as_u64() {
        Some(1) => out.push_str("- tool-error: 1 single retry not listed\n"),
        Some(count) if count > 1 => {
            out.push_str(&format!(
                "- tool-error: {count} single retries not listed\n"
            ));
        }
        _ => {}
    }
    if !list.is_empty() {
        out.push_str("\nThe numbers of episodes may overlap and are not summed.\n");
    }
    out
}

/// Stage that the time before `row` counts for: the work before a command belongs to that
/// command's stage. An approval without a known stage counts for `plan`.
fn stage_of(row: &Row) -> &'static str {
    match row.event.as_str() {
        "task-approve" => {
            let stage = row
                .detail
                .as_ref()
                .and_then(|detail| detail.get("stage"))
                .and_then(Value::as_str);
            match stage {
                Some("intent") => "intent",
                Some("spec") => "spec",
                _ => "plan",
            }
        }
        "task-init" => "intent",
        "task-red" => "red",
        "task-deviation" => "deviation",
        "task-attempt" => "repair",
        "task-review" | "complete" => "verification",
        "task-outcome" | "task-archive" | "task-retro" => "handoff",
        _ => "implementation",
    }
}

/// Wall time per stage from the rows of one task.
///
/// The time between two neighbouring rows counts for the stage of the later row, failed rows
/// included. `end` is the completion time of an archived task: the time from the last row to it
/// counts for `handoff`, and the task is reported as archived. Idle time is inside every number.
/// `stages` lists only stages with an interval, in the order of [`STAGES`]; `events` and `failed`
/// count the rows that closed a stage's intervals.
///
/// `usage` and `turns` come from the rows of `ledger` inside the task's time window: from the
/// first row to `end`, and for a task that is not archived to `now`, where the time after the last
/// row is the stage `in-progress`. `overlapping` are the other tasks whose window intersects it.
pub(super) fn stats(
    task_id: &str,
    rows: &[Row],
    end: Option<u64>,
    now: u64,
    ledger: &[Entry],
    overlapping: &[String],
    sources: &Sources,
) -> Value {
    let seconds = |ms: u64| ms as f64 / 1000.0;
    // (milliseconds, intervals, events, failed) per stage of STAGES.
    let mut totals = [(0u64, 0u64, 0u64, 0u64); STAGES.len()];
    let slot = |stage: &str| STAGES.iter().position(|name| *name == stage).unwrap_or(0);
    for pair in rows.windows(2) {
        let total = &mut totals[slot(stage_of(&pair[1]))];
        total.0 += pair[1].time_unix_ms.saturating_sub(pair[0].time_unix_ms);
        total.1 += 1;
        total.2 += 1;
        total.3 += u64::from(pair[1].result != "ok");
    }
    let started = rows.first().map(|row| row.time_unix_ms);
    let last = rows.last().map(|row| row.time_unix_ms);
    if let (Some(end), Some(last)) = (end, last) {
        let total = &mut totals[slot("handoff")];
        total.0 += end.saturating_sub(last);
        total.1 += 1;
    }
    let ended = end.or(last);
    let intervals = intervals(rows, end, now);
    let order: Vec<&str> = STAGES.iter().copied().chain([IN_PROGRESS]).collect();
    let stages: Vec<Value> = STAGES
        .iter()
        .zip(totals)
        .filter(|(_, total)| total.1 > 0)
        .map(|(stage, (ms, intervals, events, failed))| {
            json!({"stage": stage, "wall_seconds": seconds(ms), "intervals": intervals, "events": events, "failed": failed})
        })
        .collect();
    let mut sessions: Vec<&str> = Vec::new();
    let mut clients: Vec<&str> = Vec::new();
    for row in rows {
        for (seen, name) in [(&mut sessions, &row.session), (&mut clients, &row.client)] {
            if let Some(name) = name.as_deref().filter(|name| !seen.contains(name)) {
                seen.push(name);
            }
        }
    }
    let built = episodes::build(rows, ledger, sources, end, now);
    let mut all = episodes(rows, ledger);
    all.extend(built.episodes);
    all.sort_by(|a, b| {
        let key = |value: &Value| {
            (
                value["started_at_ms"].as_u64().unwrap_or(0),
                value["kind"].as_str().unwrap_or_default().to_owned(),
                value["event"].as_str().unwrap_or_default().to_owned(),
                value["entry"].as_str().unwrap_or_default().to_owned(),
            )
        };
        key(a).cmp(&key(b))
    });
    let counted: Vec<String> = sessions
        .iter()
        .map(|session| (*session).to_owned())
        .collect();
    let mut stats = json!({
        "schema_version": 1,
        "task_id": task_id,
        "archived": end.is_some(),
        "started_at_ms": started,
        "ended_at_ms": ended,
        "wall_seconds": seconds(ended.unwrap_or(0).saturating_sub(started.unwrap_or(0))),
        "stages": stages,
        "events": rows,
        "episodes": all,
        "sessions": sessions,
        "clients": clients,
        "turns": measure::turns(&intervals, &order, ledger, &counted),
        "usage": measure::usage(&intervals, &order, ledger),
        "overlapping_tasks": overlapping,
        "note": NOTE,
    });
    // The kinds whose data is not recorded; absent when every kind could be read.
    if let (false, Some(object)) = (built.notes.is_empty(), stats.as_object_mut()) {
        object.insert("episode_notes".to_owned(), json!(built.notes));
    }
    // Resolved single tool errors are counted, not listed; absent when there are none.
    if let (true, Some(object)) = (built.routine_tool_errors > 0, stats.as_object_mut()) {
        object.insert(
            "routine_tool_errors".to_owned(),
            json!(built.routine_tool_errors),
        );
    }
    stats
}

/// The task's time window as intervals with their stage: one per pair of neighbouring rows, then
/// `handoff` to the archive time `end`, or `in-progress` to `now` for a task that is not archived.
fn intervals(rows: &[Row], end: Option<u64>, now: u64) -> Vec<Interval> {
    let part = |start: u64, end: u64, stage: &str| Interval {
        start,
        end: end.max(start),
        stage: stage.to_owned(),
    };
    let mut out: Vec<Interval> = rows
        .windows(2)
        .map(|pair| {
            part(
                pair[0].time_unix_ms,
                pair[1].time_unix_ms,
                stage_of(&pair[1]),
            )
        })
        .collect();
    if let Some(last) = rows.last().map(|row| row.time_unix_ms) {
        match end {
            Some(end) => out.push(part(last, end, "handoff")),
            None => out.push(part(last, now, IN_PROGRESS)),
        }
    }
    out
}

/// Ids of the other tasks of this checkout whose time window intersects `start` to `end`: live
/// timeline records (first row to `now`) and archive entries with a timeline (first row to the
/// completion time). Sorted, each id once.
fn overlapping(root: &Path, task_id: &str, start: u64, end: u64, now: u64) -> Vec<String> {
    let first = |rows: &[Row]| rows.first().map(|row| row.time_unix_ms);
    let mut ids = std::collections::BTreeSet::new();
    let live = crate::state::directory(root).join("records").join(KIND);
    for file in fs::read_dir(live).into_iter().flatten().flatten() {
        let path = file.path();
        let Some(id) = path.file_stem().and_then(|stem| stem.to_str()) else {
            continue;
        };
        let record = fs::read(&path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Record>(&bytes).ok());
        if let Some(from) = record.and_then(|record| first(&record.events)) {
            if id != task_id && from <= end && now >= start {
                ids.insert(id.to_owned());
            }
        }
    }
    let archive = operations::shared_dir(root).join("history");
    for file in fs::read_dir(archive).into_iter().flatten().flatten() {
        let Some(entry) = fs::read(file.path())
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        else {
            continue;
        };
        let rows: Option<Vec<Row>> = serde_json::from_value(entry["timeline"].clone()).ok();
        let window = rows
            .and_then(|rows| first(&rows))
            .zip(entry["completed_at_ms"].as_u64());
        if let (Some(id), Some((from, to))) = (entry["task_id"].as_str(), window) {
            if id != task_id && from <= end && to >= start {
                ids.insert(id.to_owned());
            }
        }
    }
    ids.into_iter().collect()
}

/// What the task's own records add to its statistics: the baseline that its verification runs are
/// matched against and its repair problems (None when the record cannot be read).
struct Records {
    baseline: Option<String>,
    /// The profiles of the task contract (None when they cannot be read).
    profiles: Option<Vec<String>>,
    problems: Option<Vec<Problem>>,
}

/// The strings of the array `profiles` of `value`; None when it is not an array of strings.
fn profiles_of(value: &Value) -> Option<Vec<String>> {
    value["profiles"]
        .as_array()?
        .iter()
        .map(|profile| profile.as_str().map(str::to_owned))
        .collect()
}

impl Records {
    /// The records of the draft task at `input`: its `task.json` baseline and profiles, and its
    /// attempt record.
    fn of_draft(root: &Path, input: &str) -> Self {
        let task = fs::read(input)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok());
        let raw = task
            .as_ref()
            .and_then(|task| task["baseline"].as_str().map(str::to_owned));
        Self {
            baseline: resolved(root, raw.as_deref()),
            profiles: task.as_ref().and_then(profiles_of),
            problems: super::attempt::problems(root, input),
        }
    }

    /// The records of an archive entry: its baseline, profiles and stored attempt record.
    fn of_entry(root: &Path, entry: &Value) -> Self {
        Self {
            baseline: resolved(root, entry["baseline"].as_str()),
            profiles: profiles_of(entry),
            problems: episodes::problems_of(&entry["attempts"]),
        }
    }
}

/// The commit that the baseline `raw` names; None when it does not resolve.
fn resolved(root: &Path, raw: Option<&str>) -> Option<String> {
    crate::evidence::base_commit(root, Some(raw?)).ok()
}

/// The statistics of the task's rows with the checkout's ledger, the sources of the episodes of
/// the new kinds and the overlapping tasks.
fn measured(root: &Path, task_id: &str, rows: &[Row], end: Option<u64>, records: Records) -> Value {
    let now = measure::now_ms();
    let start = rows.first().map_or(0, |row| row.time_unix_ms);
    let others = overlapping(root, task_id, start, end.unwrap_or(now), now);
    let runtime = crate::state::directory(root);
    let sources = Sources::collect(
        &runtime.join("runs"),
        records.baseline.as_deref(),
        records.profiles,
        records.problems,
        &runtime.join("activity.jsonl"),
    );
    stats(
        task_id,
        rows,
        end,
        now,
        &measure::entries(root),
        &others,
        &sources,
    )
}

/// `(timeline, stats)` of the task at `input` for its archive entry, completed at `end`; the
/// statistics carry no `events`. Both null without a timeline.
pub(super) fn archived(root: &Path, input: &str, task_id: &str, end: u64) -> (Value, Value) {
    let Some(rows) = rows(root, input) else {
        return (Value::Null, Value::Null);
    };
    let mut stats = measured(
        root,
        task_id,
        &rows,
        Some(end),
        Records::of_draft(root, input),
    );
    if let Some(object) = stats.as_object_mut() {
        object.remove("events");
    }
    (json!(rows), stats)
}

/// `1 h 12 min`, `12 min` or `40 s`.
pub(super) fn duration_text(seconds: f64) -> String {
    let total = seconds.round() as u64;
    match (total / 3600, total % 3600 / 60) {
        (0, 0) => format!("{total} s"),
        (0, minutes) => format!("{minutes} min"),
        (hours, minutes) => format!("{hours} h {minutes} min"),
    }
}

/// Lines of the `## Time` section of the outcome: one per stage, the total, and the sentence that
/// it is wall time, with the token usage they were made from and the statistics the sections are
/// made of. None without a timeline.
pub(super) fn outcome_section(
    root: &Path,
    input: &str,
    task_id: &str,
) -> Option<(String, Value, Value)> {
    let rows = rows(root, input)?;
    let stats = measured(root, task_id, &rows, None, Records::of_draft(root, input));
    Some((
        format!("{}{}", section(&stats), failures_section(&stats)),
        stats["usage"].clone(),
        stats,
    ))
}

fn section(stats: &Value) -> String {
    let mut out = String::from("\n## Time\n\n");
    for stage in stats["stages"].as_array().into_iter().flatten() {
        let events = stage["events"].as_u64().unwrap_or(0);
        let failed = stage["failed"].as_u64().unwrap_or(0);
        // Agent-working time of the stage, when turn times were recorded.
        let agent = stats["turns"]["by_stage"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|turns| turns["stage"] == stage["stage"])
            .and_then(|turns| turns["agent_seconds"].as_f64());
        out.push_str(&format!(
            "- {}: {}, {events} {}{}{}\n",
            stage["stage"].as_str().unwrap_or("?"),
            duration_text(stage["wall_seconds"].as_f64().unwrap_or(0.0)),
            if events == 1 { "command" } else { "commands" },
            if failed > 0 {
                format!(" ({failed} failed)")
            } else {
                String::new()
            },
            agent.map_or_else(String::new, |seconds| format!(
                ", agent {}",
                duration_text(seconds)
            ))
        ));
    }
    out.push_str(&format!(
        "- Total: {}\n",
        duration_text(stats["wall_seconds"].as_f64().unwrap_or(0.0))
    ));
    // Agent time of the sessions that ran the task's commands, split into tool time and the rest.
    let turns = &stats["turns"];
    let tool_time = turns["tool_seconds"].as_f64();
    if let (true, Some(agent)) = (turns["available"] == true, turns["agent_seconds"].as_f64()) {
        out.push_str(&match tool_time {
            Some(tools) => format!(
                "- Agent time: {}, of which tools {} and other {}\n",
                duration_text(agent),
                duration_text(tools),
                duration_text((agent - tools).max(0.0))
            ),
            None => format!(
                "- Agent time: {}, tool time not recorded\n",
                duration_text(agent)
            ),
        });
    }
    let usage = &stats["usage"];
    if usage["available"] == true {
        let count = |value: &Value, name: &str| value[name].as_u64().unwrap_or(0);
        let totals = &usage["totals"];
        out.push_str(&format!(
            "- Tokens: input {}, output {}, cache read {}, cache write {}\n",
            count(totals, "input_tokens"),
            count(totals, "output_tokens"),
            count(totals, "cache_read_input_tokens"),
            count(totals, "cache_creation_input_tokens")
        ));
        for agent in usage["by_agent"].as_array().into_iter().flatten() {
            out.push_str(&format!(
                "- {}: output {}\n",
                agent["agent"].as_str().unwrap_or("?"),
                count(agent, "output_tokens")
            ));
        }
    }
    out.push_str("\nWall time between task commands; idle time is included.\n");
    if tool_time.is_some() && turns["available"] == true {
        out.push_str(
            "Tool time includes any wait for approval; the harness cannot tell it from execution.\n",
        );
    }
    out
}

/// Rows, completion time and the entry itself of the newest archive entry of `task_id` that holds
/// a timeline.
fn newest_archived(root: &Path, task_id: &str) -> Option<(Vec<Row>, u64, Value)> {
    let folder = operations::shared_dir(root).join("history");
    fs::read_dir(folder)
        .ok()?
        .flatten()
        .filter_map(|file| {
            let entry: Value = serde_json::from_slice(&fs::read(file.path()).ok()?).ok()?;
            if entry["task_id"] != task_id {
                return None;
            }
            let rows: Vec<Row> = serde_json::from_value(entry["timeline"].clone()).ok()?;
            (!rows.is_empty()).then_some((rows, entry["completed_at_ms"].as_u64()?, entry))
        })
        .max_by_key(|(_, completed, _)| *completed)
}

/// The statistics of the task `id`: of the draft from its timeline record, else, when
/// `from_archive` is true, of the newest archive entry of that id that holds a timeline (with the
/// cost record and the conclusions that the entry stored). Err without a timeline.
pub(super) fn stats_of(root: &Path, id: &str, from_archive: bool) -> Result<Value> {
    if id.trim().is_empty() || id.contains(['/', '\\']) || id == "." || id == ".." {
        return Err("--id must name one task folder".into());
    }
    let input = documents::drafts_root(root).join(id).join("task.json");
    let input = input.to_string_lossy();
    if let Some(rows) = rows(root, &input) {
        return Ok(measured(
            root,
            id,
            &rows,
            None,
            Records::of_draft(root, &input),
        ));
    }
    let archived = newest_archived(root, id).filter(|_| from_archive);
    let Some((rows, end, entry)) = archived else {
        return Err(format!("no timeline recorded for {id}").into());
    };
    let mut stats = measured(root, id, &rows, Some(end), Records::of_entry(root, &entry));
    // The records stored with the entry; reading the statistics never fetches a page.
    if let Some(object) = stats.as_object_mut() {
        for key in ["cost", "retro"] {
            if !entry[key].is_null() {
                object.insert(key.to_owned(), entry[key].clone());
            }
        }
    }
    Ok(stats)
}

/// `task-stats --id TASK [--json]`: wall time per stage of the draft `TASK` from its timeline
/// record, else from the newest archive entry of that id that holds a timeline. JSON output.
pub(super) fn run(root: &Path, args: &[String]) -> Result<i32> {
    let id = value(args, "--id").ok_or("task-stats requires --id TASK")?;
    let result = stats_of(root, &id, true)?;
    println!("{}", serde_json::to_string_pretty(&result)?);
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The statistics of `rows` with an empty ledger and no other task, at the time of the last
    /// row.
    fn stats(task_id: &str, rows: &[Row], end: Option<u64>) -> Value {
        let now = rows.last().map_or(0, |row| row.time_unix_ms);
        super::stats(task_id, rows, end, now, &[], &[], &Sources::default())
    }

    fn row(time: u64, event: &str, result: &str, stage: Option<&str>) -> Row {
        Row {
            time_unix_ms: time,
            event: event.to_owned(),
            result: result.to_owned(),
            detail: stage.map(|stage| {
                let mut map = Map::new();
                map.insert("stage".into(), json!(stage));
                map
            }),
            session: Some(if time < 5_000 { "one" } else { "two" }.to_owned()),
            client: Some("claude-code".to_owned()),
        }
    }

    fn fixture() -> Vec<Row> {
        vec![
            row(1_000, "task-init", "ok", None),
            row(3_000, "task-approve", "failed", Some("intent")),
            row(4_000, "task-approve", "ok", Some("intent")),
            row(9_000, "task-approve", "ok", Some("plan")),
            row(10_000, "task-open", "ok", None),
            row(10_500, "task-red", "ok", None),
            row(12_500, "complete", "failed", None),
        ]
    }

    #[test]
    fn stage_times_sum_per_stage_in_table_order() {
        let stats = stats("t", &fixture(), None);
        let stages: Vec<(&str, f64, u64, u64, u64)> = stats["stages"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| {
                (
                    s["stage"].as_str().unwrap(),
                    s["wall_seconds"].as_f64().unwrap(),
                    s["intervals"].as_u64().unwrap(),
                    s["events"].as_u64().unwrap(),
                    s["failed"].as_u64().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            stages,
            [
                ("intent", 3.0, 2, 2, 1),
                ("plan", 5.0, 1, 1, 0),
                ("red", 0.5, 1, 1, 0),
                ("implementation", 1.0, 1, 1, 0),
                ("verification", 2.0, 1, 1, 1),
            ]
        );
        assert_eq!(stats["archived"], false);
        assert_eq!(stats["started_at_ms"], 1_000);
        assert_eq!(stats["ended_at_ms"], 12_500);
        assert_eq!(stats["wall_seconds"], 11.5);
        assert_eq!(stats["events"].as_array().unwrap().len(), 7);
        assert_eq!(stats["sessions"], json!(["one", "two"]));
        assert_eq!(stats["clients"], json!(["claude-code"]));
    }

    #[test]
    fn an_end_time_adds_handoff_and_marks_the_task_archived() {
        let stats = stats("t", &fixture(), Some(20_000));
        let last = stats["stages"].as_array().unwrap().last().unwrap().clone();
        assert_eq!(
            last,
            json!({"stage":"handoff","wall_seconds":7.5,"intervals":1,"events":0,"failed":0})
        );
        assert_eq!(stats["archived"], true);
        assert_eq!(stats["ended_at_ms"], 20_000);
        assert_eq!(stats["wall_seconds"], 19.0);
    }

    #[test]
    fn the_first_known_variable_names_the_client() {
        let only = |name: &'static str| move |asked: &str| (asked == name).then(|| "id".to_owned());
        assert_eq!(
            client_session(only("CLAUDE_CODE_SESSION_ID")),
            (Some("id".into()), Some("claude-code".into()))
        );
        assert_eq!(
            client_session(only("CODEX_THREAD_ID")),
            (Some("id".into()), Some("codex".into()))
        );
        assert_eq!(client_session(|_| None), (None, None));
    }

    #[test]
    fn the_outcome_section_lists_stages_and_the_total() {
        let mut rows = fixture();
        rows[3].time_unix_ms = 4_000 + 4_320_000;
        for row in &mut rows[4..] {
            row.time_unix_ms += 4_320_000;
        }
        let text = section(&stats("t", &rows, None));
        assert!(text.starts_with("\n## Time\n\n- intent: 3 s, 2 commands (1 failed)\n"));
        assert!(text.contains("- plan: 1 h 12 min, 1 command\n"), "{text}");
        assert!(text.contains("- Total: 1 h 12 min\n"), "{text}");
        assert!(text.contains("idle time is included"), "{text}");
    }

    fn ledger() -> Vec<Entry> {
        let usage = |id: &str, time: u64, agent: &str, out: u64| {
            measure::usage_row(
                time,
                "claude-code",
                "one",
                agent,
                None,
                Some("m"),
                id,
                [1, out, 0, 0],
            )
            .to_string()
        };
        let moment = |kind: &str, time: u64| {
            measure::event_row(kind, time, "claude-code", "one", None).to_string()
        };
        measure::parse(
            &[
                usage("before", 500, "main", 1_000),
                usage("a", 2_000, "main", 10),
                usage("b", 8_000, "explorer", 20),
                usage("c", 14_000, "main", 30),
                moment("turn-start", 5_000),
                moment("turn-end", 7_000),
                moment("turn-start", 13_000),
                moment("turn-end", 15_000),
            ]
            .join("\n"),
        )
    }

    #[test]
    fn ledger_rows_count_for_the_stage_of_their_interval() {
        let others = ["other".to_owned()];
        let live = super::stats(
            "t",
            &fixture(),
            None,
            16_000,
            &ledger(),
            &others,
            &Sources::default(),
        );
        let stages = |value: &Value, key: &str| -> Vec<(String, f64)> {
            value["by_stage"]
                .as_array()
                .unwrap()
                .iter()
                .map(|row| {
                    (
                        row["stage"].as_str().unwrap().to_owned(),
                        row[key].as_f64().unwrap(),
                    )
                })
                .collect()
        };
        let named = |rows: &[(&str, f64)]| -> Vec<(String, f64)> {
            rows.iter()
                .map(|(name, n)| ((*name).to_owned(), *n))
                .collect()
        };
        assert_eq!(live["usage"]["totals"]["output_tokens"], 60, "{live}");
        assert_eq!(
            stages(&live["usage"], "output_tokens"),
            named(&[("intent", 10.0), ("plan", 20.0), ("in-progress", 30.0)])
        );
        assert_eq!(
            stages(&live["turns"], "agent_seconds"),
            named(&[
                ("intent", 0.0),
                ("plan", 2.0),
                ("red", 0.0),
                ("implementation", 0.0),
                ("verification", 0.0),
                ("in-progress", 2.0),
            ])
        );
        assert_eq!(live["turns"]["agent_seconds"], 4.0, "{live}");
        assert_eq!(live["turns"]["waiting_seconds"], 11.0, "{live}");
        assert_eq!(live["overlapping_tasks"], json!(["other"]), "{live}");
        // The time after the last row is no stage of the wall time.
        assert_eq!(live["ended_at_ms"], 12_500, "{live}");
        assert_eq!(live["stages"].as_array().unwrap().len(), 5, "{live}");

        // Archived: the time after the last row is handoff, to the archive time and no further.
        let archived = super::stats(
            "t",
            &fixture(),
            Some(13_500),
            99_000,
            &ledger(),
            &[],
            &Sources::default(),
        );
        assert_eq!(
            archived["usage"]["totals"]["output_tokens"], 30,
            "{archived}"
        );
        assert_eq!(
            stages(&archived["turns"], "agent_seconds").last().unwrap(),
            &("handoff".to_owned(), 0.5)
        );
    }

    #[test]
    fn the_outcome_section_adds_agent_time_and_tokens_when_recorded() {
        let text = section(&super::stats(
            "t",
            &fixture(),
            None,
            16_000,
            &ledger(),
            &[],
            &Sources::default(),
        ));
        assert!(
            text.contains("- plan: 5 s, 1 command, agent 2 s\n"),
            "{text}"
        );
        assert!(
            text.contains("- intent: 3 s, 2 commands (1 failed), agent 0 s\n"),
            "{text}"
        );
        assert!(
            text.contains(
                "- Total: 12 s\n- Agent time: 4 s, tool time not recorded\n- Tokens: input 3, output 60, cache read 0, cache write 0\n- main: output 40\n- explorer: output 20\n\nWall time"
            ),
            "{text}"
        );
        // Without ledger rows the section is as before.
        let plain = section(&stats("t", &fixture(), None));
        assert!(
            !plain.contains("agent") && !plain.contains("Tokens"),
            "{plain}"
        );
    }

    /// A failed row of `event`, with `reason` in its detail when one is given.
    fn failed_row(time: u64, event: &str, reason: Option<&str>) -> Row {
        Row {
            time_unix_ms: time,
            event: event.to_owned(),
            result: "failed".to_owned(),
            detail: reason.map(|reason| {
                let mut map = Map::new();
                map.insert("reason".into(), json!(reason));
                map
            }),
            session: None,
            client: None,
        }
    }

    /// A `task-deviation` row of `entry` with its `action`.
    fn deviation_row(time: u64, entry: &str, action: &str) -> Row {
        let mut map = Map::new();
        map.insert("entry".into(), json!(entry));
        map.insert("action".into(), json!(action));
        Row {
            time_unix_ms: time,
            event: "task-deviation".to_owned(),
            result: "ok".to_owned(),
            detail: Some(map),
            session: None,
            client: None,
        }
    }

    /// The episode of `entry` among the episodes of `rows`, with an empty ledger.
    fn deviation_episode_of(rows: &[Row], entry: &str) -> Option<Value> {
        episodes(rows, &[])
            .into_iter()
            .find(|episode| episode["kind"] == "deviation" && episode["entry"] == entry)
    }

    #[test]
    fn failed_row_stores_a_closed_reason() {
        let cases: Vec<(Result<i32>, Option<&str>)> = vec![
            (Err("a refusal".into()), Some("refused")),
            (Ok(1), Some("exit-1")),
            (Ok(2), Some("exit-2")),
            (Ok(7), Some("exit-other")),
        ];
        for (outcome, want) in &cases {
            assert_eq!(reason_of(outcome), *want, "reason missing: {outcome:?}");
        }
    }

    #[test]
    fn ok_row_has_no_reason_and_row_holds_no_message_text() {
        assert_eq!(reason_of(&Ok(0)), None, "ok row holds a reason");
        // A refusal with a long message stores only the closed value.
        let message = "refused: the long message text that no row may hold".to_owned();
        assert_eq!(
            reason_of(&Err(message.clone().into())),
            Some("refused"),
            "failed row holds no reason"
        );
        let row = failed_row(1_000, "task-red", reason_of(&Err(message.into())));
        let stored = serde_json::to_value(&row).unwrap();
        let allowed = [
            "time_unix_ms",
            "event",
            "result",
            "detail",
            "session",
            "client",
        ];
        for key in stored.as_object().unwrap().keys() {
            assert!(allowed.contains(&key.as_str()), "unexpected row key {key}");
        }
        let detail_keys = [
            "reason",
            "action",
            "entry",
            "stage",
            "loop",
            "item",
            "attempt_result",
            "scope",
            "status",
        ];
        for key in stored["detail"].as_object().into_iter().flat_map(Map::keys) {
            assert!(detail_keys.contains(&key.as_str()), "unexpected key {key}");
        }
        assert_eq!(
            stored["detail"]["reason"], "refused",
            "failed row holds no reason: {stored}"
        );
    }

    #[test]
    fn deviation_row_stores_its_action() {
        let args =
            |list: &[&str]| -> Vec<String> { list.iter().map(|s| (*s).to_owned()).collect() };
        assert_eq!(
            action_of(&args(&["--entry", "D-1", "--apply"])),
            "apply",
            "action missing"
        );
        assert_eq!(
            action_of(&args(&["--entry", "D-1", "--revoke"])),
            "revoke",
            "action missing"
        );
        assert_eq!(
            action_of(&args(&["--entry", "D-1"])),
            "judge",
            "action missing"
        );
    }

    #[test]
    fn rows_without_the_new_keys_still_load() {
        let text = r#"[
            {"time_unix_ms":1000,"event":"task-red","result":"failed"},
            {"time_unix_ms":2000,"event":"task-red","result":"ok"}
        ]"#;
        let rows: Vec<Row> = serde_json::from_str(text).unwrap();
        let found = episodes(&rows, &[]);
        assert_eq!(found.len(), 1, "old row episode missing: {found:?}");
        assert_eq!(found[0]["state"], "resolved", "old row episode missing");
        assert_eq!(
            found[0]["reasons"],
            json!(["unknown"]),
            "old row episode missing"
        );
        let stats = json!({"episodes": found});
        assert!(
            failures_section(&stats).contains("task-red"),
            "old row episode missing"
        );
    }

    #[test]
    fn command_episode_resolves_at_the_next_success() {
        let rows = vec![
            failed_row(1_000, "task-red", Some("exit-1")),
            failed_row(2_000, "task-red", Some("refused")),
            row(3_000, "task-red", "ok", None),
            failed_row(4_000, "task-red", Some("exit-2")),
        ];
        let found = episodes(&rows, &[]);
        assert_eq!(found.len(), 2, "resolved episode missing: {found:?}");
        let first = &found[0];
        assert_eq!(first["kind"], "command", "resolved episode missing");
        assert_eq!(first["event"], "task-red", "resolved episode missing");
        assert_eq!(first["state"], "resolved", "resolved episode missing");
        assert_eq!(first["failures"], 2, "resolved episode missing");
        assert_eq!(
            first["reasons"],
            json!(["exit-1", "refused"]),
            "resolved episode missing"
        );
        assert_eq!(first["started_at_ms"], 1_000, "resolved episode missing");
        assert_eq!(first["ended_at_ms"], 3_000, "resolved episode missing");
        assert_eq!(first["wall_seconds"], 2.0, "resolved episode missing");
        // A later failure of the same event starts a new episode.
        assert_eq!(found[1]["state"], "open", "open episode missing");
        assert_eq!(found[1]["started_at_ms"], 4_000, "open episode missing");
    }

    #[test]
    fn command_episode_without_success_is_open() {
        let rows = vec![
            failed_row(1_000, "task-red", Some("exit-1")),
            row(2_500, "task-approve", "ok", Some("plan")),
        ];
        let found = episodes(&rows, &[]);
        assert_eq!(found.len(), 1, "open episode missing: {found:?}");
        assert_eq!(found[0]["event"], "task-red", "open episode missing");
        assert_eq!(found[0]["state"], "open", "open episode missing");
        assert_eq!(found[0]["failures"], 1, "open episode missing");
        assert_eq!(found[0]["started_at_ms"], 1_000, "open episode missing");
        assert_eq!(found[0]["ended_at_ms"], 2_500, "open episode missing");
    }

    #[test]
    fn deviation_episode_ends_at_apply() {
        let rows = vec![
            deviation_row(1_000, "D-1", "judge"),
            deviation_row(2_000, "D-1", "judge"),
            deviation_row(3_000, "D-1", "apply"),
            row(4_000, "task-red", "ok", None),
        ];
        let episode = deviation_episode_of(&rows, "D-1");
        let episode = episode.expect("applied episode missing: no deviation episode");
        assert_eq!(
            episode["event"], "task-deviation",
            "applied episode missing"
        );
        assert_eq!(episode["state"], "applied", "applied episode missing");
        assert_eq!(episode["failures"], 0, "applied episode missing");
        assert_eq!(episode["reasons"], json!([]), "applied episode missing");
        assert_eq!(episode["started_at_ms"], 1_000, "applied episode missing");
        assert_eq!(episode["ended_at_ms"], 3_000, "applied episode missing");
    }

    #[test]
    fn deviation_episode_without_apply_is_judged_or_open() {
        let judged = vec![
            deviation_row(1_000, "D-2", "judge"),
            deviation_row(1_500, "D-2", "judge"),
            row(2_000, "task-red", "ok", None),
        ];
        let episode = deviation_episode_of(&judged, "D-2");
        let episode = episode.expect("judged or open episode missing: no episode");
        assert_eq!(episode["state"], "judged", "judged or open episode missing");
        assert_eq!(
            episode["ended_at_ms"], 1_500,
            "judged or open episode missing"
        );
        let open = vec![
            deviation_row(1_000, "D-2", "judge"),
            deviation_row(1_500, "D-2", "judge"),
        ];
        let episode = deviation_episode_of(&open, "D-2");
        let episode = episode.expect("judged or open episode missing: no episode");
        assert_eq!(episode["state"], "open", "judged or open episode missing");
        assert_eq!(
            episode["ended_at_ms"], 1_500,
            "judged or open episode missing"
        );
    }

    #[test]
    fn failures_section_lists_each_episode_or_none() {
        let tokens = json!({
            "input_tokens": 1,
            "output_tokens": 2,
            "cache_read_input_tokens": 3,
            "cache_creation_input_tokens": 4,
        });
        let stats = json!({"episodes": [
            {"kind": "command", "event": "task-red", "entry": null, "state": "resolved",
             "failures": 2, "reasons": ["exit-1", "refused"], "started_at_ms": 1_000,
             "ended_at_ms": 721_000, "wall_seconds": 720.0, "tokens": tokens,
             "agent_seconds": 180.0},
            {"kind": "command", "event": "complete", "entry": null, "state": "open",
             "failures": 3, "reasons": ["exit-1", "exit-1", "refused"], "started_at_ms": 2_000,
             "ended_at_ms": 42_000, "wall_seconds": 40.0, "tokens": null,
             "agent_seconds": null},
            {"kind": "deviation", "event": "task-deviation", "entry": "D-1", "state": "applied",
             "failures": 0, "reasons": [], "started_at_ms": 3_000, "ended_at_ms": 63_000,
             "wall_seconds": 60.0, "tokens": tokens, "agent_seconds": 30.0},
        ]});
        let text = failures_section(&stats);
        assert!(
            text.starts_with("\n## Failures and resolutions\n\n"),
            "section line missing: {text}"
        );
        for line in [
            "- task-red — resolved after 2 failed tries (exit-1, refused); 12 min, agent 3 min; tokens: input 1, output 2, cache read 3, cache write 4\n",
            "- complete — open, 3 failed tries (exit-1, exit-1, refused); 40 s; tokens not recorded\n",
            "- task-deviation D-1 — applied; 1 min, agent 30 s; tokens: input 1, output 2, cache read 3, cache write 4\n",
        ] {
            assert!(text.contains(line), "section line missing: {line:?} in {text}");
        }
        let none = failures_section(&json!({"episodes": []}));
        assert!(
            none.contains("None recorded."),
            "section line missing: {none}"
        );
    }

    /// An episode value of `kind` as `stats` holds it, with fixed tokens and agent time.
    fn episode_value(kind: &str, event: &str, state: &str, reasons: Value) -> Value {
        json!({
            "id": format!("{kind}:{event}:1000"),
            "kind": kind,
            "event": event,
            "entry": null,
            "state": state,
            "failures": reasons.as_array().map_or(0, Vec::len),
            "reasons": reasons,
            "started_at_ms": 1_000,
            "ended_at_ms": 21_000,
            "wall_seconds": 20.0,
            "tokens": {
                "input_tokens": 1,
                "output_tokens": 2,
                "cache_read_input_tokens": 3,
                "cache_creation_input_tokens": 4,
            },
            "agent_seconds": 5.0,
        })
    }

    #[test]
    fn the_failures_section_lists_the_new_kinds_and_the_overlap_sentence() {
        let stats = json!({"episodes": [
            episode_value("verify", "harness", "resolved", json!(["tests", "tests"])),
            episode_value("repair", "requirement/R1", "blocked", json!(["failed"])),
            episode_value("review", "sdk", "open", json!(["revise"])),
            episode_value("denial", "Bash", "resolved", json!(["x", "y"])),
            episode_value("tool-error", "Read", "resolved", json!(["tool-error"])),
        ]});
        let text = failures_section(&stats);
        let costs = "20 s, agent 5 s; tokens: input 1, output 2, cache read 3, cache write 4\n";
        for head in [
            "- verify harness — resolved after 2 failed tries (tests, tests); ",
            "- repair requirement/R1 — blocked, 1 failed tries (failed); ",
            "- review sdk — open, 1 failed tries (revise); ",
            "- denial Bash — resolved after 2 failed tries (x, y); ",
            "- tool-error Read — resolved after 1 failed tries (tool-error); ",
        ] {
            assert!(
                text.contains(&format!("{head}{costs}")),
                "failures section wrong: {head} in {text}"
            );
        }
        assert!(
            text.ends_with("The numbers of episodes may overlap and are not summed.\n"),
            "failures section wrong: {text}"
        );
        let empty = failures_section(&json!({"episodes": []}));
        assert!(
            !empty.contains("may overlap"),
            "failures section wrong: {empty}"
        );
        let noted =
            failures_section(&json!({"episodes": [], "episode_notes": ["review", "tool-error"]}));
        assert!(
            noted.contains("review: not recorded\n")
                && noted.contains("tool-error: not recorded\n"),
            "failures section wrong: {noted}"
        );
        let old = failures_section(&json!({"episodes": [
            {"kind": "command", "event": "task-red", "state": "open", "failures": 1,
             "reasons": ["exit-1"], "wall_seconds": 1.0},
        ]}));
        assert!(
            !old.contains("review: not recorded")
                && old.contains("task-red — open, 1 failed tries"),
            "failures section wrong: {old}"
        );
    }

    #[test]
    fn the_failures_section_counts_routine_tool_errors() {
        let listed = || episode_value("tool-error", "Read", "resolved", json!(["tool-error"]));
        let many = failures_section(
            &json!({"episodes": [listed()], "episode_notes": ["review"], "routine_tool_errors": 14}),
        );
        let line = "- tool-error: 14 single retries not listed\n";
        let overlap = "\nThe numbers of episodes may overlap and are not summed.\n";
        let at = |text: &str, piece: &str| text.find(piece);
        assert!(
            at(&many, "- tool-error Read").is_some()
                && at(&many, "- review: not recorded").is_some()
                && at(&many, "- tool-error Read") < at(&many, line)
                && at(&many, "- review: not recorded") < at(&many, line)
                && at(&many, line) < at(&many, overlap)
                && many.ends_with(overlap),
            "routine line wrong: {many}"
        );
        let one = failures_section(&json!({"episodes": [listed()], "routine_tool_errors": 1}));
        assert!(
            one.contains("- tool-error: 1 single retry not listed\n")
                && !one.contains("1 single retries"),
            "routine line wrong: {one}"
        );
        let none = failures_section(&json!({"episodes": [listed()]}));
        assert!(!none.contains("not listed"), "routine line wrong: {none}");
        let empty = failures_section(&json!({"episodes": [], "routine_tool_errors": 3}));
        assert!(
            empty.contains("- tool-error: 3 single retries not listed\n")
                && !empty.contains("may overlap"),
            "routine line wrong: {empty}"
        );
    }

    #[test]
    fn the_time_section_shows_tool_time_and_the_approval_sentence() {
        let turns = |tool: Value| {
            json!({
                "stages": [],
                "wall_seconds": 12.0,
                "usage": {"available": false},
                "turns": {
                    "available": true,
                    "agent_seconds": 180.0,
                    "waiting_seconds": 1.0,
                    "tool_seconds": tool,
                    "by_stage": [],
                },
            })
        };
        let sentence =
            "Tool time includes any wait for approval; the harness cannot tell it from execution.";
        let known = section(&turns(json!(60.0)));
        assert!(
            known.contains(
                "- Total: 12 s\n- Agent time: 3 min, of which tools 1 min and other 2 min\n"
            ) && known.contains(sentence),
            "time section wrong: {known}"
        );
        let unknown = section(&turns(Value::Null));
        assert!(
            unknown.contains("- Agent time: 3 min, tool time not recorded\n")
                && !unknown.contains("Tool time includes"),
            "time section wrong: {unknown}"
        );
        let absent = section(
            &json!({"stages": [], "wall_seconds": 12.0, "usage": {"available": false},
            "turns": {"available": false, "reason": "none"}}),
        );
        assert!(
            !absent.contains("Agent time"),
            "time section wrong: {absent}"
        );
    }
}
