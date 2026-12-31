//! Repair approaches of a task and the enforced sequence: two approaches, one diagnosis, one
//! final attempt.
//!
//! `task-attempt` records each approach on one problem (a requirement, a `profile/stage` of
//! verification, or a review finding) in `<runtime>/records/attempts/<task id>.json`. Only
//! `task-attempt` writes that file; `attempts.md` in the task folder is rendered from it. After
//! two failed approaches the problem needs the stored reply of the `repair-diagnostician` seat;
//! after a failed final attempt, or a diagnosis that does not recommend one change, the problem is
//! blocked until the engineer extends it. A passed approach needs a passed verification run of
//! the present tree after the last failure, so alternating results cannot reset the count. The
//! record is not part of the freeze record, so a refreeze or a plan re-approval does not reset it.
//! The policy value `repair_extensions` limits the extensions of a problem; it is read from the
//! checkout at every call and never stored with the task, so a tighter value applies at once.

use super::{
    contract::{read_for, record_file, write_record},
    documents::{draft_directory, drafts_root},
    review::{envelope, stored_reports_since},
};
use crate::{
    cli::value,
    model::{Config, RepairExtensions},
    Result,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{fs, path::Path};

/// Record kind folder under `<runtime>/records/`.
pub(super) const KIND: &str = "attempts";

/// The one role whose stored reply is a diagnosis.
const ROLE: &str = "repair-diagnostician";

/// The three loops a problem belongs to.
const LOOPS: [&str; 3] = ["requirement", "verification", "review"];

/// One recorded approach.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Attempt {
    n: u32,
    result: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hypothesis: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    change: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    run: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    stage: Option<String>,
    /// For `passed`: the run id of the passed verification record it rests on
    /// ([`evidence_run`]). The harness finds it; the caller does not name it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    evidence_run: Option<String>,
    /// Unix milliseconds.
    recorded_at: u64,
}

/// One engineer extension of a blocked problem.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Extension {
    decision: String,
    authority: String,
    provenance: String,
    recorded_at: u64,
    /// The policy value `repair_extensions` that granted it; absent in older records.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    policy: Option<RepairExtensions>,
    /// Which extension of the problem this is, from 1; absent in older records.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ordinal: Option<usize>,
}

impl Extension {
    /// `N of LIMIT` under a numeric policy value, else `N`. `position` (from 1) is the place in
    /// the problem's list, which an older record without an ordinal falls back to.
    fn count(&self, position: usize) -> String {
        let ordinal = self.ordinal.unwrap_or(position);
        match self.policy {
            Some(RepairExtensions::AtMost(limit)) => format!("{ordinal} of {limit}"),
            _ => ordinal.to_string(),
        }
    }

    fn policy_text(&self) -> String {
        self.policy
            .map_or("not recorded".to_owned(), |policy| policy.to_string())
    }
}

/// One problem: `(loop, item)` with its state and history.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Problem {
    #[serde(rename = "loop")]
    lp: String,
    item: String,
    state: String,
    attempts: Vec<Attempt>,
    /// The diagnosis reply as parsed, or null.
    diagnosis: Option<Value>,
    extensions: Vec<Extension>,
}

/// The attempt record of one task.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct AttemptRecord {
    task: String,
    problems: Vec<Problem>,
}

enum Loaded {
    Absent,
    /// Unreadable or not a record: no problem counts.
    Invalid,
    Present(AttemptRecord),
}

/// The one reader of attempt records; fails closed on a file it cannot read.
fn load(root: &Path, input: &str) -> Loaded {
    let Some(file) = record_file(root, input, KIND) else {
        return Loaded::Absent;
    };
    match fs::read(&file) {
        Ok(bytes) => match serde_json::from_slice::<AttemptRecord>(&bytes) {
            Ok(record) => Loaded::Present(record),
            Err(_) => Loaded::Invalid,
        },
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Loaded::Absent,
        Err(_) => Loaded::Invalid,
    }
}

/// The attempt record as stored, for the archive entry; None for an absent or invalid record.
pub(super) fn record_value(root: &Path, input: &str) -> Option<Value> {
    match load(root, input) {
        Loaded::Present(record) => serde_json::to_value(record).ok(),
        _ => None,
    }
}

fn record_path(root: &Path, input: &str) -> String {
    record_file(root, input, KIND)
        .map(|f| f.display().to_string())
        .unwrap_or_default()
}

/// Remove the attempt record of the task at `input`. True when one existed.
pub(super) fn remove(root: &Path, input: &str) -> Result<bool> {
    let Some(file) = record_file(root, input, KIND) else {
        return Ok(false);
    };
    match fs::remove_file(file) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

/// Gap of an attempt record that cannot be read.
pub(super) fn gaps(root: &Path, input: &str) -> Vec<String> {
    match load(root, input) {
        Loaded::Invalid => vec![format!(
            "attempt record is invalid: {}; only the engineer can repair or remove it",
            record_path(root, input)
        )],
        _ => vec![],
    }
}

/// The repair problems of the task at `input` for its episodes: empty for no record, None for a
/// record that cannot be read.
pub(super) fn problems(root: &Path, input: &str) -> Option<Vec<super::episodes::Problem>> {
    match load(root, input) {
        Loaded::Present(record) => Some(
            record
                .problems
                .iter()
                .map(|problem| super::episodes::Problem {
                    lp: problem.lp.clone(),
                    item: problem.item.clone(),
                    state: problem.state.clone(),
                    attempts: problem
                        .attempts
                        .iter()
                        .map(|attempt| super::episodes::ProblemAttempt {
                            result: attempt.result.clone(),
                            recorded_at: attempt.recorded_at,
                        })
                        .collect(),
                })
                .collect(),
        ),
        Loaded::Absent => Some(Vec::new()),
        Loaded::Invalid => None,
    }
}

/// `(loop, item, state)` of every problem of the task at `input`, in record order; empty for no
/// record, None for a record that cannot be read.
pub(super) fn problem_states(root: &Path, input: &str) -> Option<Vec<(String, String, String)>> {
    match load(root, input) {
        Loaded::Present(record) => Some(
            record
                .problems
                .into_iter()
                .map(|p| (p.lp, p.item, p.state))
                .collect(),
        ),
        Loaded::Absent => Some(vec![]),
        Loaded::Invalid => None,
    }
}

/// `; repairs: {loop} {item}: {state}, …` for the problems of draft `id` that need action (not
/// `open` or `passed`); `; repairs: record unreadable` when the record cannot be read; empty when
/// there is no record or no such problem.
pub fn repairs_clause(root: &Path, id: &str) -> String {
    let input = drafts_root(root).join(id).join("task.json");
    let record = match load(root, &input.to_string_lossy()) {
        Loaded::Present(record) => record,
        Loaded::Invalid => return "; repairs: record unreadable".into(),
        Loaded::Absent => return String::new(),
    };
    let listed: Vec<String> = record
        .problems
        .iter()
        .filter(|p| !matches!(p.state.as_str(), "open" | "passed"))
        .map(|p| format!("{} {}: {}", p.lp, p.item, p.state))
        .collect();
    if listed.is_empty() {
        String::new()
    } else {
        format!("; repairs: {}", listed.join(", "))
    }
}

/// One line per extension of the task at `input`, for the task outcome; empty without a record.
pub(super) fn extension_lines(root: &Path, input: &str) -> Vec<String> {
    // A task.json outside the drafts folder shares its record names with a draft of that name.
    if draft_directory(root, input).is_err() {
        return vec![];
    }
    let Loaded::Present(record) = load(root, input) else {
        return vec![];
    };
    let mut lines = vec![];
    for problem in &record.problems {
        for (i, extension) in problem.extensions.iter().enumerate() {
            lines.push(format!(
                "extension of {} {}: {} (repair_extensions {}): {}",
                problem.lp,
                problem.item,
                extension.count(i + 1),
                extension.policy_text(),
                extension
                    .decision
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ")
            ));
        }
    }
    lines
}

/// The `blocked` refusal of `{loop} {item}`.
fn blocked_message(lp: &str, item: &str) -> String {
    format!(
        "{lp} {item}: the repair limit is reached; report BLOCKED with the records. Only the engineer extends it"
    )
}

/// The `repair-limit` denial while the attempt record cannot be read.
const UNREADABLE: &str = "The repair record of this task cannot be read, so production code stays closed. Run task-assess; the engineer repairs or removes the record.";

/// The `repair-limit` denial for the task at `input` when one of the requirements `ids` (sorted)
/// is blocked in the `requirement` loop: the refusal text of the first such id. An invalid record
/// denies whenever `ids` is not empty.
pub(super) fn first_blocked(root: &Path, input: &str, ids: &[String]) -> Option<String> {
    let record = match load(root, input) {
        Loaded::Present(record) => record,
        Loaded::Absent => return None,
        // Fails closed, as the Red gate does: a record that cannot be read opens nothing.
        Loaded::Invalid => return (!ids.is_empty()).then(|| UNREADABLE.to_owned()),
    };
    ids.iter()
        .find(|id| {
            record
                .problems
                .iter()
                .any(|p| p.lp == "requirement" && p.item == **id && p.state == "blocked")
        })
        .map(|id| blocked_message("requirement", id))
}

/// The `repair-limit` denial for the task at `input` while a problem of loop `verification` or
/// `review` is `blocked`: the refusal text of the first such problem, with the command that
/// extends it. None while the record is absent or cannot be read; [`first_blocked`] handles an
/// unreadable record.
pub(super) fn loop_blocked(root: &Path, input: &str) -> Option<String> {
    let Loaded::Present(record) = load(root, input) else {
        return None;
    };
    record
        .problems
        .iter()
        .find(|p| matches!(p.lp.as_str(), "verification" | "review") && p.state == "blocked")
        .map(|p| {
            format!(
                "{}: `task-attempt --loop {} --item {} --extend --decision TEXT`",
                blocked_message(&p.lp, &p.item),
                p.lp,
                p.item
            )
        })
}

fn now_ms() -> Result<u64> {
    Ok(u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_millis(),
    )?)
}

/// One table cell: single line, no column break.
fn cell(text: &str) -> String {
    text.replace("\r\n", " ")
        .replace(['\n', '\r'], " ")
        .replace('|', "\\|")
}

/// Rewrite `attempts.md` next to `input`, whole, from the record.
fn render(input: &str, record: &AttemptRecord) -> Result<()> {
    let mut text = String::from(
        "# Attempts\n\nRendered by task-attempt from the attempt record; do not edit.\n\n| loop | item | n | result | hypothesis | change | run | state |\n|---|---|---|---|---|---|---|---|\n",
    );
    for problem in &record.problems {
        for attempt in &problem.attempts {
            text.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} | {} | {} |\n",
                cell(&problem.lp),
                cell(&problem.item),
                attempt.n,
                cell(&attempt.result),
                cell(attempt.hypothesis.as_deref().unwrap_or("")),
                cell(attempt.change.as_deref().unwrap_or("")),
                cell(
                    attempt
                        .run
                        .as_deref()
                        .or(attempt.evidence_run.as_deref())
                        .unwrap_or("")
                ),
                cell(&problem.state),
            ));
        }
    }
    if record.problems.iter().any(|p| !p.extensions.is_empty()) {
        text.push_str(
            "\n## Extensions\n\n| loop | item | extension | repair_extensions | decision |\n|---|---|---|---|---|\n",
        );
    }
    for problem in &record.problems {
        for (i, extension) in problem.extensions.iter().enumerate() {
            text.push_str(&format!(
                "| {} | {} | {} | {} | {} |\n",
                cell(&problem.lp),
                cell(&problem.item),
                extension.count(i + 1),
                extension.policy_text(),
                cell(&extension.decision),
            ));
        }
    }
    let dir = Path::new(input).parent().ok_or("task.json has no folder")?;
    fs::write(dir.join("attempts.md"), text)?;
    Ok(())
}

/// The newest finished verification record that passed for the present tree and started after
/// `since` (Unix milliseconds): its run id. A focused `--tests` run counts. The start time is read
/// from the run id (`run-<nanoseconds>-<pid>`); a run whose id carries no time does not count, nor
/// does a run made with a stale binary or one in which no stage ran (each `not_applicable`, or an
/// older record's `passed` with `details.applicable` false).
fn evidence_run(root: &Path, c: &Config, since: u64) -> Result<Option<String>> {
    let hash = crate::evidence::fingerprint(root, c)?;
    let Ok(entries) = fs::read_dir(crate::state::directory(root).join("runs")) else {
        return Ok(None);
    };
    let mut found: Option<(u128, String)> = None;
    for entry in entries.filter_map(std::result::Result::ok) {
        let Some(started) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.strip_prefix("run-"))
            .and_then(|rest| rest.split('-').next())
            .and_then(|nanos| nanos.parse::<u128>().ok())
        else {
            continue;
        };
        if started / 1_000_000 <= u128::from(since)
            || found.as_ref().is_some_and(|f| f.0 >= started)
        {
            continue;
        }
        let Ok(bytes) = fs::read(entry.path().join("verify.json")) else {
            continue;
        };
        let Ok(record) = serde_json::from_slice::<crate::model::Record>(&bytes) else {
            continue;
        };
        if record.status == "passed"
            && record.stages.iter().any(|stage| {
                stage.status == "passed" && stage.details["applicable"] != serde_json::json!(false)
            })
            && !record.stale_binary
            && record.fingerprint == hash
            && record.after_fingerprint == hash
        {
            found = Some((started, record.run_id));
        }
    }
    Ok(found.map(|(_, id)| id))
}

/// Print a refusal on standard error: exit 1, nothing written.
fn refuse(message: &str) -> Result<i32> {
    eprintln!("{message}");
    Ok(1)
}

fn print_line(json_output: bool, task: &str, problem: &Problem) {
    if json_output {
        println!(
            "{}",
            json!({"task": task, "loop": problem.lp, "item": problem.item, "state": problem.state,
                "attempts": problem.attempts.len(), "changed": true})
        );
    } else {
        println!("{} {}: {}", problem.lp, problem.item, problem.state);
    }
}

/// What a diagnosis reply decides.
enum Reply {
    /// Not a diagnosis: refused, the state stays.
    Refused(String),
    Recorded(Value, bool),
}

/// Parse and check the seat's stored final text against `lp` and `item`. `Recorded(reply, true)`
/// opens the final attempt; `Recorded(reply, false)` blocks the problem.
fn judge_reply(text: &str, lp: &str, item: &str) -> Reply {
    if !text.contains("```json") {
        return Reply::Refused("diagnosis reply has no json block".into());
    }
    let reply = match envelope(text) {
        Ok(reply) => reply,
        Err(error) => return Reply::Refused(error.to_string()),
    };
    let string = |name: &str| reply[name].as_str().map(str::to_owned);
    for name in ["role", "loop", "item", "recommendation"] {
        if string(name).is_none() {
            return Reply::Refused(format!(
                "diagnosis reply field {name} is missing or invalid"
            ));
        }
    }
    for name in ["root_cause", "confirming_evidence"] {
        if string(name).is_none_or(|v| v.trim().is_empty()) {
            return Reply::Refused(format!(
                "diagnosis reply field {name} is missing or invalid"
            ));
        }
    }
    if !matches!(
        reply["result"].as_str(),
        Some("recommendation" | "inconclusive")
    ) {
        return Reply::Refused("diagnosis reply field result is missing or invalid".into());
    }
    let Some(needs_engineer) = reply["needs_engineer"].as_bool() else {
        return Reply::Refused("diagnosis reply field needs_engineer is missing or invalid".into());
    };
    let role = string("role").unwrap_or_default();
    if role != ROLE {
        return Reply::Refused(format!(
            "reply role is {role}; a diagnosis comes from {ROLE}"
        ));
    }
    let (reply_loop, reply_item) = (
        string("loop").unwrap_or_default(),
        string("item").unwrap_or_default(),
    );
    if reply_loop != lp || reply_item != item {
        return Reply::Refused(format!(
            "reply names {reply_loop} {reply_item}, expected {lp} {item}"
        ));
    }
    let trimmed = text.trim();
    let fences = trimmed
        .lines()
        .filter(|line| line.trim_start().starts_with("```"))
        .count();
    if !trimmed.starts_with("```json") || !trimmed.ends_with("```") || fences != 2 {
        return Reply::Refused(
            "diagnosis reply must be exactly one json block, with no text before or after it"
                .into(),
        );
    }
    let recommends = reply["result"] == "recommendation"
        && !string("recommendation")
            .unwrap_or_default()
            .trim()
            .is_empty()
        && !needs_engineer;
    Reply::Recorded(reply, recommends)
}

/// `task-attempt --input TASK.json …`: record an approach, a diagnosis or an extension, or list
/// the problems. Usage errors exit 2; a refusal exits 1 with its message on standard error and
/// writes nothing.
pub(super) fn run(root: &Path, c: &Config, args: &[String]) -> Result<i32> {
    let input = value(args, "--input").ok_or("task-attempt requires --input TASK.json")?;
    let flag = |name: &str| args.iter().any(|a| a == name);
    let json_output = flag("--json");
    let canonical = crate::paths::canonicalize(root)?;
    draft_directory(&canonical, &input)
        .map_err(|_| "task-attempt needs the task.json of a draft task folder")?;
    let contract = read_for(root, &input, c)?;
    let task = record_file(root, &input, KIND)
        .and_then(|f| f.file_stem().map(|s| s.to_string_lossy().into_owned()))
        .unwrap_or_default();
    let loaded = load(root, &input);
    if flag("--list") {
        let problems = match loaded {
            Loaded::Present(record) => record.problems,
            Loaded::Absent => vec![],
            Loaded::Invalid => {
                return Err(
                    format!("attempt record is invalid: {}", record_path(root, &input)).into(),
                )
            }
        };
        if json_output {
            println!("{}", json!({"task": task, "problems": problems}));
        } else {
            for p in &problems {
                println!("{} {}: {}", p.lp, p.item, p.state);
            }
        }
        return Ok(0);
    }
    let (Some(lp), Some(item)) = (value(args, "--loop"), value(args, "--item")) else {
        return Err("task-attempt: --loop and --item are required".into());
    };
    if !LOOPS.contains(&lp.as_str()) {
        return Err(format!("task-attempt: --loop must be one of {}", LOOPS.join(", ")).into());
    }
    // Only a new result needs a requirement the task names: a stored problem keeps accepting its
    // diagnosis and extension after the requirement left the task.
    if lp == "requirement"
        && value(args, "--result").is_some()
        && !contract.requirements.iter().any(|r| r.id == item)
    {
        let ids: Vec<&str> = contract
            .requirements
            .iter()
            .map(|r| r.id.as_str())
            .collect();
        return refuse(&format!(
            "requirement {item} is not a requirement of this task; requirements: {}",
            ids.join(", ")
        ));
    }
    let result = value(args, "--result");
    let forms = [result.is_some(), flag("--diagnosis"), flag("--extend")];
    if forms.iter().filter(|f| **f).count() != 1 {
        return Err("task-attempt takes one of --result, --diagnosis, --extend or --list".into());
    }
    let (hypothesis, change) = (value(args, "--hypothesis"), value(args, "--change"));
    if let Some(result) = &result {
        if !matches!(result.as_str(), "failed" | "passed") {
            return Err("task-attempt: --result is failed or passed".into());
        }
        if result == "failed" && (hypothesis.is_none() || change.is_none()) {
            return Err("task-attempt: --result failed needs --hypothesis and --change".into());
        }
    }
    let decision = value(args, "--decision");
    if flag("--extend") && decision.as_deref().is_none_or(|d| d.trim().is_empty()) {
        return Err("task-attempt: --extend needs --decision".into());
    }
    let mut record = match loaded {
        Loaded::Present(record) => record,
        Loaded::Absent => AttemptRecord {
            task: task.clone(),
            problems: vec![],
        },
        Loaded::Invalid => {
            return Err(format!(
                "attempt record is invalid: {}; it is not changed",
                record_path(root, &input)
            )
            .into())
        }
    };
    let index = record
        .problems
        .iter()
        .position(|p| p.lp == lp && p.item == item);
    let state = index.map_or("none".to_owned(), |i| record.problems[i].state.clone());
    let word = match (&result, flag("--diagnosis")) {
        (Some(result), _) => result.clone(),
        (None, true) => "--diagnosis".to_owned(),
        (None, false) => "--extend".to_owned(),
    };
    let general = format!("{lp} {item}: {state}; {word} is not accepted now");
    let now = now_ms()?;
    let next_n = index.map_or(1, |i| {
        record.problems[i]
            .attempts
            .iter()
            .map(|a| a.n)
            .max()
            .unwrap_or(0)
            + 1
    });
    let mut problem = index.map_or_else(
        || Problem {
            lp: lp.clone(),
            item: item.clone(),
            state: "none".into(),
            attempts: vec![],
            diagnosis: None,
            extensions: vec![],
        },
        |i| record.problems[i].clone(),
    );
    let mut exit = 0;
    if let Some(result) = &result {
        let next = match (state.as_str(), result.as_str()) {
            ("diagnosis_due", _) => {
                return refuse(&format!(
                    "{lp} {item}: two approaches failed; record the diagnosis before another attempt (dispatch the diagnosis seat, then `task-attempt --diagnosis`)"
                ))
            }
            ("blocked", _) => return refuse(&blocked_message(&lp, &item)),
            ("none" | "passed", "failed") => "open",
            ("open", "failed") => "diagnosis_due",
            ("final_attempt", "failed") => "blocked",
            ("none" | "open" | "final_attempt", "passed") => "passed",
            _ => return refuse(&general),
        };
        // A pass rests on a run, so alternating results cannot reset the count.
        let evidence = if result == "passed" {
            let since = problem
                .attempts
                .iter()
                .filter(|a| a.result == "failed")
                .map(|a| a.recorded_at)
                .max()
                .unwrap_or(0);
            let Some(run) = evidence_run(root, c, since)? else {
                return refuse(&format!(
                    "{lp} {item}: passed needs a passed verification run of the present tree that started after the last failed approach. Run `verify --profile PROFILE` (a focused run with `--tests FILTER` counts), then record passed again"
                ));
            };
            Some(run)
        } else {
            None
        };
        problem.attempts.push(Attempt {
            n: next_n,
            result: result.clone(),
            hypothesis,
            change,
            run: value(args, "--run"),
            stage: value(args, "--stage"),
            evidence_run: evidence,
            recorded_at: now,
        });
        problem.state = next.into();
    } else if flag("--diagnosis") {
        if state != "diagnosis_due" {
            return refuse(&general);
        }
        // The receipt counts from the second failed record, the one that made the diagnosis due.
        let since = problem
            .attempts
            .iter()
            .rev()
            .find(|a| a.result == "failed")
            .map_or(0, |a| a.recorded_at);
        let reports = stored_reports_since(root, u128::from(since), ROLE);
        let chosen = match value(args, "--reviewer-report") {
            Some(id) => reports.iter().rev().find(|r| r.agent_id == id),
            None => reports.last(),
        };
        match chosen {
            None => {
                problem.state = "blocked".into();
                eprintln!("no diagnosis receipt; the seat was unavailable. The problem is blocked");
                exit = 1;
            }
            Some(report) => match judge_reply(&report.text, &lp, &item) {
                Reply::Refused(message) => return refuse(&message),
                Reply::Recorded(reply, recommends) => {
                    problem.diagnosis = Some(reply);
                    problem.state = if recommends {
                        "final_attempt"
                    } else {
                        "blocked"
                    }
                    .into();
                }
            },
        }
    } else {
        if state != "blocked" {
            return refuse(&general);
        }
        let policy = c.repair_extensions;
        let granted = problem.extensions.len();
        if !policy.allows(granted) {
            return refuse(&format!(
                "{lp} {item}: the policy value repair_extensions {} refuses this extension (extensions of this item so far: {granted}); stop repairing it and report BLOCKED with the records",
                json!(policy)
            ));
        }
        problem.extensions.push(Extension {
            decision: decision.unwrap_or_default(),
            authority: "engineer".into(),
            provenance: "caller-attested".into(),
            recorded_at: now,
            policy: Some(policy),
            ordinal: Some(granted + 1),
        });
        problem.state = "final_attempt".into();
    }
    match index {
        Some(i) => record.problems[i] = problem.clone(),
        None => record.problems.push(problem.clone()),
    }
    write_record(root, &input, KIND, &serde_json::to_value(&record)?)?;
    render(&input, &record)?;
    if exit == 0 {
        print_line(json_output, &task, &problem);
    }
    Ok(exit)
}
