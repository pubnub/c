//! Failure episodes of a task beyond failed task commands and deviations: failed verification
//! runs, repair problems, review revisions, hook denials and tool errors.
//!
//! Measurement only. An episode holds an id, a kind, fixed reason identifiers, counts and numbers;
//! never the text of a command, a log, a prompt or a file. A source that cannot be read gives the
//! note `not recorded` for its kind; it never stops a report.

use super::timeline::Row;
use crate::measure::{self, Entry};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::ErrorKind,
    path::Path,
};

/// One finished verification run of the checkout: its time, profile and the stages that failed.
#[derive(Clone, Debug)]
pub(super) struct Run {
    pub(super) time_ms: u64,
    pub(super) profile: String,
    pub(super) passed: bool,
    pub(super) failed_stages: Vec<String>,
}

/// One approach of a repair problem.
#[derive(Clone, Debug)]
pub(super) struct ProblemAttempt {
    pub(super) result: String,
    pub(super) recorded_at: u64,
}

/// One repair problem with its state and approaches, as the attempt record holds them.
#[derive(Clone, Debug)]
pub(super) struct Problem {
    pub(super) lp: String,
    pub(super) item: String,
    pub(super) state: String,
    pub(super) attempts: Vec<ProblemAttempt>,
}

/// One `hook-decision` denial of the activity file.
#[derive(Clone, Debug)]
pub(super) struct Denial {
    pub(super) time_ms: u64,
    pub(super) rule: String,
    pub(super) tool: String,
    pub(super) session: String,
}

/// What the new kinds are built from, besides the timeline rows and the ledger. `unreadable` names
/// the kinds whose source could not be read.
#[derive(Default)]
pub(super) struct Sources {
    pub(super) runs: Vec<Run>,
    /// The profiles of the task contract; only their runs are kept in `runs`.
    pub(super) profiles: Vec<String>,
    pub(super) problems: Vec<Problem>,
    pub(super) denials: Vec<Denial>,
    pub(super) unreadable: Vec<&'static str>,
}

/// The new episodes and the kinds whose data is not recorded.
#[derive(Default)]
pub(super) struct Built {
    pub(super) episodes: Vec<Value>,
    /// Resolved tool errors of one failed call that are counted and not listed.
    pub(super) routine_tool_errors: usize,
    /// Kinds with absent data, in the order `verify`, `repair`, `review`, `denial`, `tool-error`.
    pub(super) notes: Vec<&'static str>,
}

/// The tool calls of the ledger by (client, session, tool): the time of each and whether it failed.
type Calls<'a> = BTreeMap<(&'a str, &'a str, &'a str), Vec<(u64, bool)>>;

/// Kinds that can carry a note, in the order the notes are written.
const NOTED: [&str; 5] = ["verify", "repair", "review", "denial", "tool-error"];

impl Sources {
    /// The sources of a task: the runs of `runs_folder` with the base commit `baseline`, the
    /// repair `problems` (None when the record cannot be read) and the denials of `activity`.
    /// `profiles` are the profiles of the task contract (None when they cannot be read).
    pub(super) fn collect(
        runs_folder: &Path,
        baseline: Option<&str>,
        profiles: Option<Vec<String>>,
        problems: Option<Vec<Problem>>,
        activity: &Path,
    ) -> Self {
        let mut sources = Self::default();
        // Only runs of the contract's profiles make a verify episode; without a readable list
        // there is none.
        let runs = baseline
            .zip(profiles.as_ref())
            .and_then(|(base, _)| collect_runs(runs_folder, base));
        match (runs, profiles) {
            (Some(runs), Some(profiles)) => {
                sources.runs = runs
                    .into_iter()
                    .filter(|run| profiles.contains(&run.profile))
                    .collect();
                sources.profiles = profiles;
            }
            _ => sources.unreadable.push("verify"),
        }
        match problems {
            Some(problems) => sources.problems = problems,
            None => sources.unreadable.push("repair"),
        }
        match collect_denials(activity) {
            Some(denials) => sources.denials = denials,
            None => sources.unreadable.push("denial"),
        }
        sources
    }
}

/// A closed identifier: the text when it is short and made of letters, digits and `-_.:/`, else
/// `other`. Keeps free text out of an episode.
fn ident(text: &str) -> String {
    let fine = !text.is_empty()
        && text.len() <= 64
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':' | '/'));
    if fine { text } else { "other" }.to_owned()
}

/// The time of a run id `run-<unix nanoseconds>-<pid>` in milliseconds; None for another form.
fn run_time(run_id: &str) -> Option<u64> {
    let nanos = run_id.strip_prefix("run-")?.split('-').next()?;
    u64::try_from(nanos.parse::<u128>().ok()? / 1_000_000).ok()
}

#[derive(Deserialize)]
struct RunFile {
    run_id: String,
    profile: String,
    status: String,
    base_commit: String,
    #[serde(default)]
    stages: Vec<StageFile>,
}

#[derive(Deserialize)]
struct StageFile {
    id: String,
    status: String,
}

/// The runs of `folder` (one `verify.json` per run folder) whose base commit is `baseline`, with a
/// time taken from the run id. A run of another baseline, one whose id gives no time and a file
/// that cannot be parsed are not used. None when the folder cannot be read.
pub(super) fn collect_runs(folder: &Path, baseline: &str) -> Option<Vec<Run>> {
    let listing = match fs::read_dir(folder) {
        Ok(listing) => listing,
        Err(error) if error.kind() == ErrorKind::NotFound => return Some(Vec::new()),
        Err(_) => return None,
    };
    let mut runs = Vec::new();
    for entry in listing.flatten() {
        let Ok(bytes) = fs::read(entry.path().join("verify.json")) else {
            continue;
        };
        let Ok(file) = serde_json::from_slice::<RunFile>(&bytes) else {
            continue;
        };
        let Some(time_ms) = run_time(&file.run_id) else {
            continue;
        };
        if file.base_commit != baseline {
            continue;
        }
        let passed = file.status == "passed";
        runs.push(Run {
            time_ms,
            profile: file.profile,
            passed,
            failed_stages: file
                .stages
                .into_iter()
                .filter(|stage| stage.status != "passed")
                .map(|stage| stage.id)
                .collect(),
        });
    }
    Some(runs)
}

/// The `hook-decision` denials of the activity file; a line that is not a row is skipped. None
/// when the file exists and cannot be read.
pub(super) fn collect_denials(file: &Path) -> Option<Vec<Denial>> {
    let bytes = match fs::read(file) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == ErrorKind::NotFound => return Some(Vec::new()),
        Err(_) => return None,
    };
    let text = String::from_utf8_lossy(&bytes);
    let mut denials = Vec::new();
    for line in text.lines() {
        let Ok(row) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if row["operation"] != "hook-decision" || row["decision"] != "deny" {
            continue;
        }
        let (Some(time_ms), Some(tool)) = (row["time_unix_ms"].as_u64(), row["tool"].as_str())
        else {
            continue;
        };
        denials.push(Denial {
            time_ms,
            rule: row["rule"].as_str().unwrap_or("none").to_owned(),
            tool: tool.to_owned(),
            session: row["session"].as_str().unwrap_or_default().to_owned(),
        });
    }
    Some(denials)
}

/// The repair problems of an attempt record as stored (the `attempts` key of an archive entry);
/// none for null. None when the value is not a record.
pub(super) fn problems_of(record: &Value) -> Option<Vec<Problem>> {
    if record.is_null() {
        return Some(Vec::new());
    }
    let mut problems = Vec::new();
    for problem in record["problems"].as_array()? {
        let mut attempts = Vec::new();
        for attempt in problem["attempts"].as_array()? {
            attempts.push(ProblemAttempt {
                result: attempt["result"].as_str()?.to_owned(),
                recorded_at: attempt["recorded_at"].as_u64()?,
            });
        }
        problems.push(Problem {
            lp: problem["loop"].as_str()?.to_owned(),
            item: problem["item"].as_str()?.to_owned(),
            state: problem["state"].as_str()?.to_owned(),
            attempts,
        });
    }
    Some(problems)
}

/// The id of an episode: `KIND:SUBJECT:STARTED_AT_MS`, with `:ENTRY` after the event of a
/// deviation. None for a value without a kind, an event or a start.
pub(super) fn id_of(episode: &Value) -> Option<String> {
    let kind = episode["kind"].as_str()?;
    let event = episode["event"].as_str()?;
    let start = episode["started_at_ms"].as_u64()?;
    Some(match episode["entry"].as_str() {
        Some(entry) if kind == "deviation" => format!("{kind}:{event}:{entry}:{start}"),
        _ => format!("{kind}:{event}:{start}"),
    })
}

/// Set the `id` of `episode`.
pub(super) fn add_id(episode: &mut Value) {
    if let (Some(id), Some(map)) = (id_of(episode), episode.as_object_mut()) {
        map.insert("id".to_owned(), json!(id));
    }
}

/// One episode with the numbers of its window.
fn episode(
    kind: &str,
    event: &str,
    state: &str,
    reasons: Vec<String>,
    failures: usize,
    span: (u64, u64),
    ledger: &[Entry],
) -> Value {
    let (start, end) = (span.0, span.1.max(span.0));
    let window = measure::window(start, end, ledger);
    let mut value = json!({
        "kind": kind,
        "event": ident(event),
        "entry": null,
        "state": state,
        "failures": failures,
        "reasons": reasons.iter().map(|reason| ident(reason)).collect::<Vec<_>>(),
        "started_at_ms": start,
        "ended_at_ms": end,
        "wall_seconds": (end - start) as f64 / 1000.0,
        "tokens": window["tokens"],
        "agent_seconds": window["agent_seconds"],
    });
    add_id(&mut value);
    value
}

/// The new episodes of the task whose timeline is `rows`, and the kinds with absent data.
///
/// `end` is the archive time of an archived task. A verification run is used inside the first and
/// last row (or the archive time); denials and tool errors inside the first row and the archive
/// time, or `now` for a task that is not archived. An open episode ends at the last row.
pub(super) fn build(
    rows: &[Row],
    ledger: &[Entry],
    sources: &Sources,
    end: Option<u64>,
    now: u64,
) -> Built {
    let mut built = Built::default();
    let (Some(first), Some(last)) = (
        rows.first().map(|row| row.time_unix_ms),
        rows.last().map(|row| row.time_unix_ms),
    ) else {
        return built;
    };
    let runs_to = end.unwrap_or(last);
    let live_to = end.unwrap_or(now).max(last);
    let in_runs = |time: u64| first <= time && time <= runs_to;
    let in_live = |time: u64| first <= time && time <= live_to;
    // The sessions that ran the task's commands; all sessions when no row names one.
    let sessions: BTreeSet<&str> = rows
        .iter()
        .filter_map(|row| row.session.as_deref())
        .filter(|session| !session.is_empty())
        .collect();
    let in_session = |session: &str| sessions.is_empty() || sessions.contains(session);
    let mut noted: BTreeSet<&str> = sources.unreadable.iter().copied().collect();
    let mut found: Vec<Value> = Vec::new();

    // Verification runs: failed runs of a profile up to its next passing run.
    let mut by_profile: BTreeMap<&str, Vec<&Run>> = BTreeMap::new();
    for run in sources.runs.iter().filter(|run| in_runs(run.time_ms)) {
        by_profile.entry(&run.profile).or_default().push(run);
    }
    for (profile, mut runs) in by_profile {
        runs.sort_by_key(|run| run.time_ms);
        // (start, failed runs, failed stage identifiers) of the episode in progress.
        let mut open: Option<(u64, usize, BTreeSet<String>)> = None;
        for run in runs {
            if run.passed {
                if let Some((start, tries, reasons)) = open.take() {
                    found.push(episode(
                        "verify",
                        profile,
                        "resolved",
                        reasons.into_iter().collect(),
                        tries,
                        (start, run.time_ms),
                        ledger,
                    ));
                }
                continue;
            }
            let current = open.get_or_insert((run.time_ms, 0, BTreeSet::new()));
            current.1 = current.1.saturating_add(1);
            if run.failed_stages.is_empty() {
                current.2.insert("none".to_owned());
            }
            current
                .2
                .extend(run.failed_stages.iter().map(|stage| ident(stage)));
        }
        if let Some((start, tries, reasons)) = open {
            found.push(episode(
                "verify",
                profile,
                "open",
                reasons.into_iter().collect(),
                tries,
                (start, last),
                ledger,
            ));
        }
    }

    // Repair problems: from the first failed approach to the first later passed one.
    for problem in &sources.problems {
        let Some(first_failed) = problem
            .attempts
            .iter()
            .position(|attempt| attempt.result != "passed")
        else {
            continue;
        };
        let failed: Vec<&ProblemAttempt> = problem
            .attempts
            .iter()
            .filter(|attempt| attempt.result != "passed")
            .collect();
        let start = problem.attempts[first_failed].recorded_at;
        let passed = problem.attempts[first_failed..]
            .iter()
            .find(|attempt| attempt.result == "passed");
        let (state, finish) = match passed {
            Some(attempt) => ("resolved", attempt.recorded_at),
            None if problem.state == "blocked" => (
                "blocked",
                problem
                    .attempts
                    .iter()
                    .map(|attempt| attempt.recorded_at)
                    .max()
                    .unwrap_or(start),
            ),
            None => ("open", last),
        };
        let reasons: BTreeSet<String> = failed
            .iter()
            .map(|attempt| ident(&attempt.result))
            .collect();
        found.push(episode(
            "repair",
            &format!("{}/{}", problem.lp, problem.item),
            state,
            reasons.into_iter().collect(),
            failed.len(),
            (start, finish),
            ledger,
        ));
    }

    // Review revisions: a REVISE verdict up to the next APPROVED verdict of the same scope.
    // (start, REVISE rows) of the open episode of each scope.
    let mut revised: BTreeMap<&str, (u64, usize)> = BTreeMap::new();
    for row in rows
        .iter()
        .filter(|row| row.event == "task-review" && row.result == "ok")
    {
        let text = |key: &str| {
            row.detail
                .as_ref()
                .and_then(|detail| detail.get(key))
                .and_then(Value::as_str)
        };
        let (Some(scope), Some(status)) = (text("scope"), text("status")) else {
            noted.insert("review");
            continue;
        };
        match status {
            "REVISE" => {
                let current = revised.entry(scope).or_insert((row.time_unix_ms, 0));
                current.1 = current.1.saturating_add(1);
            }
            "APPROVED" => {
                if let Some((start, tries)) = revised.remove(scope) {
                    found.push(episode(
                        "review",
                        scope,
                        "resolved",
                        vec!["revise".to_owned(); tries],
                        tries,
                        (start, row.time_unix_ms),
                        ledger,
                    ));
                }
            }
            _ => {}
        }
    }
    for (scope, (start, tries)) in revised {
        found.push(episode(
            "review",
            scope,
            "open",
            vec!["revise".to_owned(); tries],
            tries,
            (start, last),
            ledger,
        ));
    }

    // Tool rows of the task's window and sessions, by time.
    let mut tool_rows: Vec<&Entry> = ledger
        .iter()
        .filter(|row| {
            row.kind == "tool"
                && row.tool.is_some()
                && in_live(row.time_unix_ms)
                && in_session(&row.session)
        })
        .collect();
    tool_rows.sort_by_key(|row| row.time_unix_ms);

    // Denials: consecutive denials of one tool in one session up to its next call.
    let mut denied: BTreeMap<(&str, &str), Vec<&Denial>> = BTreeMap::new();
    for denial in sources
        .denials
        .iter()
        .filter(|denial| in_live(denial.time_ms) && in_session(&denial.session))
    {
        denied
            .entry((&denial.tool, &denial.session))
            .or_default()
            .push(denial);
    }
    for ((tool, session), mut list) in denied {
        list.sort_by_key(|denial| denial.time_ms);
        let calls: Vec<u64> = tool_rows
            .iter()
            .filter(|row| row.tool.as_deref() == Some(tool) && row.session == session)
            .map(|row| row.time_unix_ms)
            .collect();
        let mut at = 0;
        while at < list.len() {
            let start = list[at].time_ms;
            let call = calls.iter().copied().find(|time| *time > start);
            let stop = match call {
                Some(call) => list[at..]
                    .iter()
                    .position(|denial| denial.time_ms >= call)
                    .map_or(list.len(), |offset| at + offset),
                None => list.len(),
            };
            let group = &list[at..stop];
            let reasons: BTreeSet<String> =
                group.iter().map(|denial| ident(&denial.rule)).collect();
            found.push(episode(
                "denial",
                tool,
                if call.is_some() { "resolved" } else { "open" },
                reasons.into_iter().collect(),
                group.len(),
                (start, call.unwrap_or(last)),
                ledger,
            ));
            at = stop;
        }
    }

    // Tool errors: error rows of one tool, client and session up to its next row without one.
    if !tool_rows.is_empty() && tool_rows.iter().all(|row| row.error.is_none()) {
        noted.insert("tool-error");
    }
    let mut calls = Calls::new();
    for row in &tool_rows {
        if let Some(tool) = row.tool.as_deref() {
            calls
                .entry((&row.client, &row.session, tool))
                .or_default()
                .push((row.time_unix_ms, row.error == Some(true)));
        }
    }
    for ((_, _, tool), list) in calls {
        // (start, error rows) of the episode in progress.
        let mut open: Option<(u64, usize)> = None;
        for (time, error) in list {
            if error {
                let current = open.get_or_insert((time, 0));
                current.1 = current.1.saturating_add(1);
            } else if let Some((start, tries)) = open.take() {
                // One failed call fixed by the next call is routine: counted, not listed.
                if tries == 1 {
                    built.routine_tool_errors = built.routine_tool_errors.saturating_add(1);
                    continue;
                }
                found.push(episode(
                    "tool-error",
                    tool,
                    "resolved",
                    vec!["tool-error".to_owned()],
                    tries,
                    (start, time),
                    ledger,
                ));
            }
        }
        if let Some((start, tries)) = open {
            found.push(episode(
                "tool-error",
                tool,
                "open",
                vec!["tool-error".to_owned()],
                tries,
                (start, last),
                ledger,
            ));
        }
    }

    found.sort_by(|a, b| {
        let key = |value: &Value| {
            (
                value["started_at_ms"].as_u64().unwrap_or(0),
                value["kind"].as_str().unwrap_or_default().to_owned(),
                value["event"].as_str().unwrap_or_default().to_owned(),
            )
        };
        key(a).cmp(&key(b))
    });
    built.episodes = found;
    built.notes = NOTED
        .iter()
        .copied()
        .filter(|kind| noted.contains(kind))
        .collect();
    built
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A row of the timeline of session `s1`; `detail` is the row's detail object.
    fn row(time: u64, event: &str, result: &str, detail: Option<Value>) -> Row {
        let mut value = json!({
            "time_unix_ms": time,
            "event": event,
            "result": result,
            "session": "s1",
            "client": "claude-code",
        });
        if let Some(detail) = detail {
            value["detail"] = detail;
        }
        serde_json::from_value(value).unwrap()
    }

    /// A timeline from time 0 to 100000 milliseconds with `extra` rows between.
    fn timeline(extra: Vec<Row>) -> Vec<Row> {
        let mut rows = vec![row(0, "task-init", "ok", None)];
        rows.extend(extra);
        rows.push(row(100_000, "complete", "ok", None));
        rows.sort_by_key(|row| row.time_unix_ms);
        rows
    }

    /// A `task-review` row that stored its scope and status.
    fn review(time: u64, scope: &str, status: &str) -> Row {
        row(
            time,
            "task-review",
            "ok",
            Some(json!({"scope": scope, "status": status})),
        )
    }

    /// The ledger of `tool` rows `(time, client, session, tool, error)`.
    fn tools(list: &[(u64, &str, &str, &str, Option<bool>)]) -> Vec<Entry> {
        let lines: Vec<String> = list
            .iter()
            .map(|(time, client, session, name, error)| {
                measure::tool_row(
                    *time,
                    client,
                    session,
                    "main",
                    None,
                    &measure::ToolKeys {
                        tool: Some(name),
                        error: *error,
                        ..Default::default()
                    },
                )
                .to_string()
            })
            .collect();
        measure::parse(&lines.join("\n"))
    }

    /// Write the verification record of one run into `folder`.
    fn write_run(
        folder: &Path,
        run_id: &str,
        profile: &str,
        status: &str,
        base: &str,
        failed: &[&str],
    ) {
        let stages: Vec<Value> = failed
            .iter()
            .map(|id| json!({"id": id, "status": "failed"}))
            .chain([json!({"id": "format", "status": "passed"})])
            .collect();
        let dir = folder.join(run_id);
        fs::create_dir_all(&dir).unwrap();
        let record = json!({
            "run_id": run_id,
            "profile": profile,
            "status": status,
            "base_commit": base,
            "stages": stages,
        });
        fs::write(dir.join("verify.json"), record.to_string()).unwrap();
    }

    /// The run id of a run at `millis`.
    fn run_id(millis: u64) -> String {
        format!("run-{}-7", u128::from(millis) * 1_000_000)
    }

    /// The episodes of one kind among `built`.
    fn of_kind<'a>(built: &'a Built, kind: &str) -> Vec<&'a Value> {
        built
            .episodes
            .iter()
            .filter(|episode| episode["kind"] == kind)
            .collect()
    }

    fn build_plain(rows: &[Row], ledger: &[Entry], sources: &Sources) -> Built {
        build(rows, ledger, sources, None, 100_000)
    }

    #[test]
    fn failed_runs_of_a_profile_form_an_episode_up_to_the_next_pass() {
        let folder = tempfile::tempdir().unwrap();
        let base = "abc";
        write_run(
            folder.path(),
            &run_id(10_000),
            "harness",
            "failed",
            base,
            &["tests"],
        );
        write_run(
            folder.path(),
            &run_id(20_000),
            "harness",
            "failed",
            base,
            &["tests"],
        );
        write_run(
            folder.path(),
            &run_id(30_000),
            "harness",
            "passed",
            base,
            &[],
        );
        write_run(
            folder.path(),
            &run_id(15_000),
            "harness-shared",
            "passed",
            base,
            &[],
        );
        // Another baseline, and a run id that gives no time: neither is used.
        write_run(
            folder.path(),
            &run_id(12_000),
            "harness",
            "failed",
            "other",
            &["lint"],
        );
        write_run(
            folder.path(),
            "custom-run",
            "harness",
            "failed",
            base,
            &["lint"],
        );
        let runs = collect_runs(folder.path(), base).expect("runs readable");
        assert_eq!(runs.len(), 4, "verify episode wrong: runs {runs:?}");
        let sources = Sources {
            runs,
            ..Sources::default()
        };
        let built = build_plain(&timeline(vec![]), &[], &sources);
        let found = of_kind(&built, "verify");
        assert_eq!(found.len(), 1, "verify episode wrong: {:?}", built.episodes);
        let episode = found[0];
        assert_eq!(
            (
                episode["event"].as_str(),
                episode["state"].as_str(),
                episode["failures"].as_u64(),
                episode["reasons"].clone(),
                episode["started_at_ms"].as_u64(),
                episode["ended_at_ms"].as_u64(),
            ),
            (
                Some("harness"),
                Some("resolved"),
                Some(2),
                json!(["tests"]),
                Some(10_000),
                Some(30_000)
            ),
            "verify episode wrong: {episode}"
        );
    }

    /// A folder of runs: `harness-shared` fails at 10000 and 20000 and passes at 30000; the
    /// focused profile `harness-shared-focused+tests-filter` fails at 12000 and 14000 and passes
    /// at 16000. All are of the baseline `abc`.
    fn filter_runs() -> tempfile::TempDir {
        let folder = tempfile::tempdir().unwrap();
        for (profile, at, status) in [
            ("harness-shared", 10_000, "failed"),
            ("harness-shared", 20_000, "failed"),
            ("harness-shared", 30_000, "passed"),
            ("harness-shared-focused+tests-filter", 12_000, "failed"),
            ("harness-shared-focused+tests-filter", 14_000, "failed"),
            ("harness-shared-focused+tests-filter", 16_000, "passed"),
        ] {
            let failed: &[&str] = if status == "failed" { &["tests"] } else { &[] };
            write_run(folder.path(), &run_id(at), profile, status, "abc", failed);
        }
        folder
    }

    #[test]
    fn only_runs_of_the_tasks_profiles_make_verify_episodes() {
        let folder = filter_runs();
        let sources = Sources::collect(
            folder.path(),
            Some("abc"),
            Some(vec!["harness".to_owned(), "harness-shared".to_owned()]),
            Some(Vec::new()),
            &folder.path().join("none.jsonl"),
        );
        let built = build_plain(&timeline(vec![]), &[], &sources);
        let found = of_kind(&built, "verify");
        let events: Vec<&str> = built
            .episodes
            .iter()
            .filter_map(|episode| episode["event"].as_str())
            .collect();
        assert!(
            found.len() == 1
                && found[0]["event"] == "harness-shared"
                && found[0]["failures"] == 2
                && found[0]["state"] == "resolved"
                && !events.contains(&"other"),
            "verify filter wrong: {:?}",
            built.episodes
        );
    }

    #[test]
    fn unreadable_profiles_give_the_verify_note_and_no_episode() {
        let folder = filter_runs();
        let sources = Sources::collect(
            folder.path(),
            Some("abc"),
            None,
            Some(Vec::new()),
            &folder.path().join("none.jsonl"),
        );
        let built = build_plain(&timeline(vec![]), &[], &sources);
        assert!(
            of_kind(&built, "verify").is_empty() && built.notes.contains(&"verify"),
            "verify note wrong: {:?} {:?}",
            built.episodes,
            built.notes
        );
    }

    #[test]
    fn a_single_resolved_tool_error_is_counted_and_not_listed() {
        let ledger = tools(&[
            (10_000, "claude-code", "s1", "Bash", Some(true)),
            (11_000, "claude-code", "s1", "Bash", Some(false)),
            (20_000, "claude-code", "s1", "Bash", Some(true)),
            (21_000, "claude-code", "s1", "Bash", Some(false)),
            (30_000, "claude-code", "s1", "Read", Some(true)),
            (31_000, "claude-code", "s1", "Read", Some(true)),
            (32_000, "claude-code", "s1", "Read", Some(false)),
            (40_000, "claude-code", "s1", "Write", Some(true)),
        ]);
        let built = build_plain(&timeline(vec![]), &ledger, &Sources::default());
        let found = of_kind(&built, "tool-error");
        let summary: Vec<(&str, &str, u64)> = found
            .iter()
            .map(|e| {
                (
                    e["event"].as_str().unwrap_or("?"),
                    e["state"].as_str().unwrap_or("?"),
                    e["failures"].as_u64().unwrap_or(99),
                )
            })
            .collect();
        assert!(
            summary == [("Read", "resolved", 2), ("Write", "open", 1)]
                && built.routine_tool_errors == 2,
            "tool error rule wrong: {summary:?} routine {}",
            built.routine_tool_errors
        );
    }

    #[test]
    fn a_repair_problem_is_an_episode_from_its_first_failed_attempt() {
        let attempt = |result: &str, at: u64| ProblemAttempt {
            result: result.to_owned(),
            recorded_at: at,
        };
        let problem = |lp: &str, item: &str, state: &str, attempts: Vec<ProblemAttempt>| Problem {
            lp: lp.to_owned(),
            item: item.to_owned(),
            state: state.to_owned(),
            attempts,
        };
        let sources = Sources {
            problems: vec![
                problem(
                    "requirement",
                    "R1",
                    "passed",
                    vec![
                        attempt("failed", 5_000),
                        attempt("failed", 6_000),
                        attempt("passed", 7_000),
                    ],
                ),
                problem(
                    "verification",
                    "V1",
                    "blocked",
                    vec![attempt("failed", 8_000)],
                ),
                problem("review", "X1", "open", vec![attempt("failed", 9_000)]),
                problem(
                    "requirement",
                    "R2",
                    "passed",
                    vec![attempt("passed", 9_500)],
                ),
            ],
            ..Sources::default()
        };
        let built = build_plain(&timeline(vec![]), &[], &sources);
        let found = of_kind(&built, "repair");
        assert_eq!(found.len(), 3, "repair episode wrong: {:?}", built.episodes);
        let by_event = |event: &str| found.iter().find(|e| e["event"] == event).copied();
        let summary = |episode: Option<&Value>| {
            episode.map(|e| {
                (
                    e["state"].as_str().unwrap_or("?").to_owned(),
                    e["failures"].as_u64().unwrap_or(99),
                    e["started_at_ms"].as_u64().unwrap_or(0),
                    e["ended_at_ms"].as_u64().unwrap_or(0),
                )
            })
        };
        assert_eq!(
            summary(by_event("requirement/R1")),
            Some(("resolved".to_owned(), 2, 5_000, 7_000)),
            "repair episode wrong: {found:?}"
        );
        assert_eq!(
            summary(by_event("verification/V1")),
            Some(("blocked".to_owned(), 1, 8_000, 8_000)),
            "repair episode wrong: {found:?}"
        );
        assert_eq!(
            summary(by_event("review/X1")),
            Some(("open".to_owned(), 1, 9_000, 100_000)),
            "repair episode wrong: {found:?}"
        );
    }

    #[test]
    fn a_revise_verdict_is_an_episode_up_to_the_next_approval_of_the_scope() {
        let rows = timeline(vec![
            review(10_000, "a", "REVISE"),
            review(12_000, "a", "REVISE"),
            review(13_000, "b", "APPROVED"),
            review(14_000, "a", "APPROVED"),
            row(15_000, "task-review", "ok", None),
        ]);
        let built = build_plain(&rows, &[], &Sources::default());
        let found = of_kind(&built, "review");
        assert_eq!(found.len(), 1, "review episode wrong: {:?}", built.episodes);
        let episode = found[0];
        assert_eq!(
            (
                episode["event"].as_str(),
                episode["state"].as_str(),
                episode["failures"].as_u64(),
                episode["reasons"].clone(),
                episode["started_at_ms"].as_u64(),
                episode["ended_at_ms"].as_u64(),
            ),
            (
                Some("a"),
                Some("resolved"),
                Some(2),
                json!(["revise", "revise"]),
                Some(10_000),
                Some(14_000)
            ),
            "review episode wrong: {episode}"
        );
        assert!(
            built.notes.contains(&"review"),
            "review episode wrong: notes {:?}",
            built.notes
        );
        // Without a row that lacks its verdict there is nothing to note.
        let clean = timeline(vec![review(10_000, "a", "REVISE")]);
        let built = build_plain(&clean, &[], &Sources::default());
        assert!(
            !built.notes.contains(&"review"),
            "review episode wrong: notes {:?}",
            built.notes
        );
        assert_eq!(
            of_kind(&built, "review")[0]["state"],
            "open",
            "review episode wrong"
        );
    }

    #[test]
    fn a_denial_ends_at_the_next_call_of_the_same_tool_in_the_session() {
        let denial = |time: u64, rule: &str, session: &str| Denial {
            time_ms: time,
            rule: rule.to_owned(),
            tool: "Bash".to_owned(),
            session: session.to_owned(),
        };
        let sources = Sources {
            denials: vec![
                denial(10_000, "x", "s1"),
                denial(11_000, "y", "s1"),
                denial(11_500, "z", "s2"),
            ],
            ..Sources::default()
        };
        let ledger = tools(&[(12_000, "claude-code", "s1", "Bash", None)]);
        let built = build_plain(&timeline(vec![]), &ledger, &sources);
        let found = of_kind(&built, "denial");
        assert_eq!(found.len(), 1, "denial episode wrong: {:?}", built.episodes);
        let episode = found[0];
        assert_eq!(
            (
                episode["event"].as_str(),
                episode["state"].as_str(),
                episode["failures"].as_u64(),
                episode["reasons"].clone(),
                episode["started_at_ms"].as_u64(),
                episode["ended_at_ms"].as_u64(),
            ),
            (
                Some("Bash"),
                Some("resolved"),
                Some(2),
                json!(["x", "y"]),
                Some(10_000),
                Some(12_000)
            ),
            "denial episode wrong: {episode}"
        );
    }

    #[test]
    fn a_tool_error_ends_at_the_next_success_of_the_same_tool() {
        let ledger = tools(&[
            (10_000, "claude-code", "s1", "Read", Some(true)),
            (11_000, "claude-code", "s1", "Read", Some(true)),
            (12_000, "claude-code", "s1", "Read", Some(false)),
            (13_000, "claude-code", "s1", "Bash", Some(true)),
            (14_000, "codex", "s1", "Read", None),
            (15_000, "codex", "s1", "Edit", None),
        ]);
        let built = build_plain(&timeline(vec![]), &ledger, &Sources::default());
        let found = of_kind(&built, "tool-error");
        assert_eq!(
            found.len(),
            2,
            "tool error episode wrong: {:?}",
            built.episodes
        );
        let by_event = |event: &str| found.iter().find(|e| e["event"] == event).copied();
        let read = by_event("Read");
        assert_eq!(
            read.map(|e| (
                e["state"].as_str().unwrap_or("?").to_owned(),
                e["failures"].as_u64().unwrap_or(99),
                e["reasons"].clone(),
                e["started_at_ms"].as_u64().unwrap_or(0),
                e["ended_at_ms"].as_u64().unwrap_or(0),
            )),
            Some((
                "resolved".to_owned(),
                2,
                json!(["tool-error"]),
                10_000,
                12_000
            )),
            "tool error episode wrong: {found:?}"
        );
        assert_eq!(
            by_event("Bash").map(|e| (e["state"].clone(), e["ended_at_ms"].clone())),
            Some((json!("open"), json!(100_000))),
            "tool error episode wrong: {found:?}"
        );
        // A client reports failures, so nothing is missing; one that reports none is noted.
        assert!(
            !built.notes.contains(&"tool-error"),
            "tool error episode wrong: notes {:?}",
            built.notes
        );
        let codex = tools(&[(14_000, "codex", "s1", "Read", None)]);
        let built = build_plain(&timeline(vec![]), &codex, &Sources::default());
        assert!(
            of_kind(&built, "tool-error").is_empty() && built.notes.contains(&"tool-error"),
            "tool error episode wrong: {:?} {:?}",
            built.episodes,
            built.notes
        );
    }

    #[test]
    fn episodes_hold_ids_fixed_reasons_and_numbers_only() {
        let folder = tempfile::tempdir().unwrap();
        write_run(
            folder.path(),
            &run_id(10_000),
            "harness",
            "failed",
            "abc",
            &["tests"],
        );
        let sources = Sources {
            runs: collect_runs(folder.path(), "abc").unwrap(),
            profiles: vec!["harness".to_owned()],
            problems: vec![Problem {
                lp: "requirement".to_owned(),
                item: "R1".to_owned(),
                state: "open".to_owned(),
                attempts: vec![ProblemAttempt {
                    result: "failed".to_owned(),
                    recorded_at: 5_000,
                }],
            }],
            denials: vec![Denial {
                time_ms: 20_000,
                rule: "x".to_owned(),
                tool: "Bash".to_owned(),
                session: "s1".to_owned(),
            }],
            unreadable: vec![],
        };
        let ledger = tools(&[(30_000, "claude-code", "s1", "Read", Some(true))]);
        let rows = timeline(vec![review(40_000, "a", "REVISE")]);
        let built = build_plain(&rows, &ledger, &sources);
        assert_eq!(
            built.episodes.len(),
            5,
            "episode shape wrong: {:?}",
            built.episodes
        );
        let keys = [
            "agent_seconds",
            "ended_at_ms",
            "entry",
            "event",
            "failures",
            "id",
            "kind",
            "reasons",
            "started_at_ms",
            "state",
            "tokens",
            "wall_seconds",
        ];
        let kinds = [
            "command",
            "deviation",
            "verify",
            "repair",
            "review",
            "denial",
            "tool-error",
        ];
        let reasons = ["tests", "failed", "revise", "x", "tool-error", "none"];
        for episode in &built.episodes {
            let mut found: Vec<&str> = episode
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect();
            found.sort_unstable();
            assert_eq!(found, keys, "episode shape wrong: {episode}");
            let kind = episode["kind"].as_str().unwrap_or("?");
            assert!(kinds.contains(&kind), "episode shape wrong: {episode}");
            assert_eq!(
                episode["id"],
                json!(format!(
                    "{kind}:{}:{}",
                    episode["event"].as_str().unwrap_or("?"),
                    episode["started_at_ms"]
                )),
                "episode shape wrong: {episode}"
            );
            for reason in episode["reasons"].as_array().unwrap() {
                assert!(
                    reasons.contains(&reason.as_str().unwrap_or("?")),
                    "episode shape wrong: {episode}"
                );
            }
            assert!(
                episode["entry"].is_null() && episode["state"].is_string(),
                "episode shape wrong: {episode}"
            );
        }
        // Free text never enters an episode: an odd tool name becomes `other`.
        let odd = tools(&[(
            30_000,
            "claude-code",
            "s1",
            "rm -rf /tmp/x; echo",
            Some(true),
        )]);
        let built = build_plain(&timeline(vec![]), &odd, &Sources::default());
        assert_eq!(
            of_kind(&built, "tool-error")[0]["event"],
            "other",
            "episode shape wrong: {:?}",
            built.episodes
        );
    }
}
