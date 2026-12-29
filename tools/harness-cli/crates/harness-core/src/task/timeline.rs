//! Per-task timeline: when each task command ran, and the wall time per stage computed from it.
//!
//! Measurement only. Nothing reads the timeline to allow or refuse anything. A row that cannot be
//! stored is dropped, and the task command keeps its result and exit code. Unlike the other record
//! kinds, the loader does not fail closed into a gap: an unreadable timeline counts as no timeline
//! and `task-assess` never names it.

use super::{contract, documents};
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
const RECORDED: [&str; 12] = [
    "task-init",
    "task-approve",
    "task-red",
    "task-deviation",
    "task-attempt",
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

/// Stage of a ledger row after the last timeline row of a task that is not archived.
const IN_PROGRESS: &str = "in-progress";

/// One task command: when it returned, how it ended and which client session ran it. It holds no
/// command text, no path and no document text.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub(super) struct Row {
    time_unix_ms: u64,
    event: String,
    /// `ok` for exit code 0, else `failed`; a refusal is `failed`.
    result: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    detail: Option<Map<String, Value>>,
    #[serde(default)]
    session: Option<String>,
    #[serde(default)]
    client: Option<String>,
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
        || (command == "task-attempt" && args.iter().any(|arg| arg == "--list"))
        || (command == "task-archive" && ok)
    {
        return;
    }
    if let Some(input) = input_of(root, args) {
        let _ = store(root, &input, command, args, ok);
    }
}

/// Store the first row of the task that `task-init` created at `input`, also when the command
/// chose the id itself. A `task-init` that creates no task stores nothing. Never fails.
pub(super) fn opened(root: &Path, input: &str, args: &[String]) {
    let _ = store(root, input, "task-init", args, true);
}

fn store(root: &Path, input: &str, command: &str, args: &[String], ok: bool) -> Option<()> {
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
        detail: detail(command, args),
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
        "task-outcome" | "task-archive" => "handoff",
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
    json!({
        "schema_version": 1,
        "task_id": task_id,
        "archived": end.is_some(),
        "started_at_ms": started,
        "ended_at_ms": ended,
        "wall_seconds": seconds(ended.unwrap_or(0).saturating_sub(started.unwrap_or(0))),
        "stages": stages,
        "events": rows,
        "sessions": sessions,
        "clients": clients,
        "turns": measure::turns(&intervals, &order, ledger),
        "usage": measure::usage(&intervals, &order, ledger),
        "overlapping_tasks": overlapping,
        "note": NOTE,
    })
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

/// The statistics of the task's rows with the checkout's ledger and the overlapping tasks.
fn measured(root: &Path, task_id: &str, rows: &[Row], end: Option<u64>) -> Value {
    let now = measure::now_ms();
    let start = rows.first().map_or(0, |row| row.time_unix_ms);
    let others = overlapping(root, task_id, start, end.unwrap_or(now), now);
    stats(task_id, rows, end, now, &measure::entries(root), &others)
}

/// `(timeline, stats)` of the task at `input` for its archive entry, completed at `end`; the
/// statistics carry no `events`. Both null without a timeline.
pub(super) fn archived(root: &Path, input: &str, task_id: &str, end: u64) -> (Value, Value) {
    let Some(rows) = rows(root, input) else {
        return (Value::Null, Value::Null);
    };
    let mut stats = measured(root, task_id, &rows, Some(end));
    if let Some(object) = stats.as_object_mut() {
        object.remove("events");
    }
    (json!(rows), stats)
}

/// `1 h 12 min`, `12 min` or `40 s`.
fn duration_text(seconds: f64) -> String {
    let total = seconds.round() as u64;
    match (total / 3600, total % 3600 / 60) {
        (0, 0) => format!("{total} s"),
        (0, minutes) => format!("{minutes} min"),
        (hours, minutes) => format!("{hours} h {minutes} min"),
    }
}

/// Lines of the `## Time` section of the outcome: one per stage, the total, and the sentence that
/// it is wall time. None without a timeline.
pub(super) fn outcome_section(root: &Path, input: &str, task_id: &str) -> Option<String> {
    let rows = rows(root, input)?;
    Some(section(&measured(root, task_id, &rows, None)))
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
    out
}

/// Rows and completion time of the newest archive entry of `task_id` that holds a timeline.
fn newest_archived(root: &Path, task_id: &str) -> Option<(Vec<Row>, u64)> {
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
            (!rows.is_empty()).then_some((rows, entry["completed_at_ms"].as_u64()?))
        })
        .max_by_key(|(_, completed)| *completed)
}

/// `task-stats --id TASK [--json]`: wall time per stage of the draft `TASK` from its timeline
/// record, else from the newest archive entry of that id that holds a timeline. JSON output.
pub(super) fn run(root: &Path, args: &[String]) -> Result<i32> {
    let id = value(args, "--id").ok_or("task-stats requires --id TASK")?;
    if id.trim().is_empty() || id.contains(['/', '\\']) || id == "." || id == ".." {
        return Err("--id must name one task folder".into());
    }
    let input = documents::drafts_root(root).join(&id).join("task.json");
    let result = match rows(root, &input.to_string_lossy()) {
        Some(rows) => measured(root, &id, &rows, None),
        None => match newest_archived(root, &id) {
            Some((rows, end)) => measured(root, &id, &rows, Some(end)),
            None => return Err(format!("no timeline recorded for {id}").into()),
        },
    };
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
        super::stats(task_id, rows, end, now, &[], &[])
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
        let live = super::stats("t", &fixture(), None, 16_000, &ledger(), &others);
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
        let archived = super::stats("t", &fixture(), Some(13_500), 99_000, &ledger(), &[]);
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
        let text = section(&super::stats("t", &fixture(), None, 16_000, &ledger(), &[]));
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
                "- Total: 12 s\n- Tokens: input 3, output 60, cache read 0, cache write 0\n- main: output 40\n- explorer: output 20\n\nWall time"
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
}
