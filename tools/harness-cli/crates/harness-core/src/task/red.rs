//! `task-red`: Red evidence written by the CLI and bound to the run it came from.
//!
//! The command classifies every planned test of the task against one focused run (a `verify`
//! run or an `iterate` report), checks the failing case the implementer names against the run's
//! logs, and records which production files differed from the task baseline when the test ran.
//! The record lives at `<runtime>/records/red/<task id>.json`, which only the harness writes;
//! `red-record.md` beside the task's documents is a view of it. Whether a failure is the right
//! one stays a judgment for the implementer and the reviewer.

use super::{
    assessment::{failed_tests, run_directory, run_logs, target_build_failed},
    contract::{
        current_blob, read_for, record_file, selection_digest, write_record, Approvals, Contract,
    },
    documents::{
        covered, document_directory, draft_directory, p5_rows, plan_file, setup_files,
        test_step_files, Exception,
    },
    proof::resolve,
};
use crate::{cli::value, evidence::lower_hex, model::Config, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fs, path::Path};

/// Rules version of this CLI (index of the gates that apply by version): 1 makes
/// `coverage_paths` required for a tested requirement; 2 holds production edits of a tested
/// requirement until its Red is recorded (`waiver::red_gate`); 3 binds `kind`, `baseline` and
/// `review_scopes` into the plan's selection digest (`contract::selection`); 4 puts a production
/// path that an amendment adds under the Red gate of the requirement the amendment names
/// (`amendment::RED_PATH_RULES`). `task-approve --stage intent` stores it.
pub const RULES_VERSION: u32 = 4;

/// Record kind folder under `<runtime>/records/`.
const KIND: &str = "red";

/// Classes that count as Red.
fn is_red(class: &str) -> bool {
    matches!(class, "red" | "build-red")
}

/// One planned test as classified against one run.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RedEntry {
    pub requirement: String,
    pub test: String,
    pub class: String,
    pub failing_case: String,
    pub failure: String,
    pub run: String,
    pub production: BTreeMap<String, String>,
    pub valid: bool,
    pub invalid_reason: String,
    pub tests: BTreeMap<String, String>,
    pub plan_row_digest: String,
    pub recorded_at: String,
    /// The P5 name before an amendment renamed the test; the entry carries over unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub renamed_from: Option<String>,
}

/// Carry the Red entries of renamed tests to their new names. `owners` maps each T id to its
/// requirement: an entry is matched on requirement and test name. With `remaining` (the
/// amendments still active) the renames are undone instead, and `renamed_from` becomes the name
/// a remaining amendment renamed the test from, if one did. Without a Red record nothing
/// changes: the hand-written table applies.
pub(super) fn rename_entries(
    root: &Path,
    input: &str,
    changes: &[super::amendment::TestChange],
    owners: &BTreeMap<String, String>,
    remaining: Option<&[super::amendment::Amendment]>,
) -> Result<()> {
    if changes.is_empty() {
        return Ok(());
    }
    let Loaded::Present(mut record) = load(root, input) else {
        return Ok(());
    };
    let mut changed = false;
    // Undo in reverse order, so that two renames of one test in one entry unwind correctly.
    let ordered: Vec<_> = match remaining {
        Some(_) => changes.iter().rev().collect(),
        None => changes.iter().collect(),
    };
    for change in ordered {
        let Some(owner) = owners.get(&change.test_id) else {
            continue;
        };
        for entry in &mut record.entries {
            if &entry.requirement != owner {
                continue;
            }
            match remaining {
                None if entry.test == change.from => {
                    entry.test.clone_from(&change.to);
                    entry.renamed_from = Some(change.from.clone());
                    changed = true;
                }
                Some(active)
                    if entry.test == change.to
                        && entry.renamed_from.as_deref() == Some(change.from.as_str()) =>
                {
                    entry.test.clone_from(&change.from);
                    entry.renamed_from = active
                        .iter()
                        .flat_map(|a| a.test_changes.iter())
                        .rfind(|c| c.test_id == change.test_id && c.to == change.from)
                        .map(|c| c.from.clone());
                    changed = true;
                }
                _ => {}
            }
        }
    }
    if changed {
        write_record(root, input, KIND, &serde_json::to_value(&record)?)?;
    }
    Ok(())
}

/// The Red record of one task.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RedRecord {
    pub schema_version: u32,
    pub task: String,
    pub baseline: String,
    pub entries: Vec<RedEntry>,
}

/// What the Red record file of a task holds.
pub(super) enum Loaded {
    /// No record file: the hand-written `red-baseline.md` applies.
    Absent,
    /// The file exists but cannot be read as a record: nothing counts as Red.
    Invalid,
    Present(RedRecord),
}

/// The one reader of Red records; fails closed on a file it cannot read.
pub(super) fn load(root: &Path, input: &str) -> Loaded {
    let Some(file) = record_file(root, input, KIND) else {
        return Loaded::Absent;
    };
    match fs::read(&file) {
        Ok(bytes) => match serde_json::from_slice::<RedRecord>(&bytes) {
            Ok(record) if record.schema_version == 1 => Loaded::Present(record),
            _ => Loaded::Invalid,
        },
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Loaded::Absent,
        Err(_) => Loaded::Invalid,
    }
}

/// Remove the Red record of the task at `input`; a reused task id starts without one.
pub(super) fn remove(root: &Path, input: &str) -> Result<()> {
    if let Some(file) = record_file(root, input, KIND) {
        match fs::remove_file(file) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error.into()),
            _ => {}
        }
    }
    Ok(())
}

/// One planned test of the task and the plan-level exception its P5 row carries.
pub(super) struct Planned {
    pub id: String,
    pub test: String,
    pub exception: Option<Exception>,
}

/// The problem of a planned test whose P5 row carries a marker, judged from `entries`: None for a
/// row without one (the generic forms apply), `Some(None)` when the marker is satisfied. A
/// `cannot-fail-first` row needs no entry. An `already-satisfied` row needs a valid `green` entry,
/// and any `red` or `build-red` entry, valid or not, is a problem of its own.
pub(super) fn marked_problem(p: &Planned, entries: &[RedEntry]) -> Option<Option<String>> {
    let id = &p.id;
    let of_test = |e: &&RedEntry| e.requirement == p.id && e.test == p.test;
    match p.exception.as_ref()? {
        Exception::CannotFailFirst(_) => Some(None),
        Exception::AlreadySatisfied(_) if entries.iter().filter(of_test).any(|e| is_red(&e.class)) => {
            Some(Some(format!(
                "{id}: already-satisfied row has a red record; either implement the requirement or correct the row"
            )))
        }
        Exception::AlreadySatisfied(_)
            if entries
                .iter()
                .filter(of_test)
                .any(|e| e.class == "green" && e.valid) =>
        {
            Some(None)
        }
        Exception::AlreadySatisfied(_) => Some(Some(format!(
            "{id}{GREEN_GAP}; record it with task-red"
        ))),
    }
}

/// Text after the requirement id of the gap for an `already-satisfied` row without its valid
/// green entry; plan approval leaves this gap out, because no run can precede it.
pub(super) const GREEN_GAP: &str =
    ": already-satisfied needs a green baseline run on unchanged production code";

/// Problem lines for every planned test of `input`'s task without a valid entry in `record`, in
/// the three forms that `task-red` and `red_run_gaps` share, and for a test whose P5 row carries
/// a marker the problem of [`marked_problem`] only. `satisfied` exempts a requirement and test
/// without a marker that another source (an external run) proves.
pub(super) fn problems(
    planned: &[Planned],
    record: &RedRecord,
    satisfied: impl Fn(&str, &str) -> bool,
) -> Vec<String> {
    let mut out = vec![];
    for p in planned {
        if let Some(problem) = marked_problem(p, &record.entries) {
            out.extend(problem);
            continue;
        }
        let (id, test) = (&p.id, &p.test);
        let entry = record
            .entries
            .iter()
            .find(|e| e.requirement == *id && e.test == *test);
        match entry {
            Some(e) if e.valid => {}
            _ if satisfied(id, test) => {}
            None => out.push(format!(
                "{id}: no red record for {test}; run it focused and record it with task-red"
            )),
            Some(e) if !is_red(&e.class) => {
                out.push(format!("{id}: red record: {test} is {}", e.class))
            }
            Some(e) => out.push(format!(
                "{id}: red record for {test} is invalid: {}",
                e.invalid_reason
            )),
        }
    }
    out
}

/// Planned tests of the task with the exceptions of their P5 rows, in plan order.
pub(super) fn planned(root: &Path, c: &Config, task: &Contract, input: &str) -> Vec<Planned> {
    let (resolved, _) = resolve(root, c.task_types.get(&task.kind), task, input);
    resolved
        .iter()
        .flat_map(|r| {
            r.tests.iter().map(|t| Planned {
                id: r.id().to_owned(),
                test: t.clone(),
                exception: r.exceptions.get(t).cloned(),
            })
        })
        .collect()
}

/// SHA-256, lower-case hex, over the cells of a P5 row joined with `|`.
pub(super) fn row_digest(row: &[String]) -> String {
    lower_hex(Sha256::digest(row.join("|").as_bytes()))
}

/// Digest of the P5 row of `test` for requirement `id` in `plan`; empty when there is none.
fn plan_row_digest(plan: &str, id: &str, test: &str) -> String {
    p5_rows(plan)
        .iter()
        .find(|row| {
            row.get(1).map(String::as_str) == Some(id)
                && row.get(2).map(String::as_str) == Some(test)
        })
        .map(|row| row_digest(row))
        .unwrap_or_default()
}

/// Keep only the entries whose `plan_row_digest` equals the digest of a row of `plan`'s P5
/// table, read as written, with the active renames of its T id applied, or with them undone (the
/// plan may name a renamed test by its old or its new name; the stored digest is of the row as
/// it was at Red). Runs at every plan approval; true when the record changed.
pub(super) fn carry_forward(root: &Path, input: &str, plan: &str) -> Result<bool> {
    let Loaded::Present(mut record) = load(root, input) else {
        return Ok(false);
    };
    let renames: Vec<super::amendment::TestChange> = super::amendment::active(root, input)
        .into_iter()
        .flat_map(|a| a.test_changes)
        .collect();
    let mut current: Vec<String> = vec![];
    for row in p5_rows(plan) {
        current.push(row_digest(&row));
        if row.len() < 3 {
            continue;
        }
        let (mut applied, mut undone) = (row.clone(), row.clone());
        for change in renames.iter().filter(|c| c.test_id == row[0]) {
            if applied[2] == change.from {
                applied[2].clone_from(&change.to);
            }
        }
        for change in renames.iter().rev().filter(|c| c.test_id == row[0]) {
            if undone[2] == change.to {
                undone[2].clone_from(&change.from);
            }
        }
        current.push(row_digest(&applied));
        current.push(row_digest(&undone));
    }
    let before = record.entries.len();
    record
        .entries
        .retain(|e| current.contains(&e.plan_row_digest));
    if record.entries.len() == before {
        return Ok(false);
    }
    write_record(root, input, KIND, &serde_json::to_value(&record)?)?;
    render_view(root, input, &record)?;
    Ok(true)
}

/// Test files of any entry whose blob differs from the one recorded with Red, sorted.
pub(super) fn tests_changed_since_red(root: &Path, input: &str) -> Vec<String> {
    let Loaded::Present(record) = load(root, input) else {
        return vec![];
    };
    let mut changed: Vec<String> = record
        .entries
        .iter()
        .flat_map(|e| e.tests.iter())
        .filter(|(path, blob)| current_blob(root, path) != **blob)
        .map(|(path, _)| path.clone())
        .collect();
    changed.sort();
    changed.dedup();
    changed
}

/// The tree states a run recorded: `verify.json` of a run, `iteration.json` of an iteration.
fn run_tree_states(dir: &Path) -> Option<(String, String)> {
    let report = ["verify.json", "iteration.json"]
        .iter()
        .map(|name| dir.join(name))
        .find(|path| path.is_file())?;
    let value: Value = serde_json::from_slice(&fs::read(report).ok()?).ok()?;
    let read = |key: &str| {
        value[key]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    };
    Some((read("tree_before")?, read("tree_after")?))
}

/// JUnit status of `test` in the run: `passed`, `skipped` or `failed`; None when no testcase has
/// that name.
fn junit_status(dir: &Path, test: &str) -> Option<String> {
    let mut found = None;
    for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
        let path = entry.path();
        if path.extension().is_some_and(|e| e == "xml") {
            if let Ok((summary, _)) = crate::junit::parse(&path) {
                for case in summary["tests"].as_array().into_iter().flatten() {
                    if case["name"] == test {
                        let status = case["status"].as_str().unwrap_or_default().to_owned();
                        // A failure anywhere wins over a pass of the same name.
                        if found.as_deref() != Some("failed") {
                            found = Some(status);
                        }
                    }
                }
            }
        }
    }
    found
}

/// Every `--case TEST=TEXT`, split at the first `=`.
fn cases(args: &[String]) -> Result<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let raw = if arg == "--case" {
            it.next().ok_or("--case needs TEST=TEXT")?.clone()
        } else if let Some(v) = arg.strip_prefix("--case=") {
            v.to_owned()
        } else {
            continue;
        };
        let (test, text) = raw
            .split_once('=')
            .filter(|(t, x)| !t.trim().is_empty() && !x.is_empty())
            .ok_or("--case needs TEST=TEXT")?;
        out.insert(test.trim().to_owned(), text.to_owned());
    }
    Ok(out)
}

/// Rewrite `red-record.md` in the task's document folder from `record`.
fn render_view(root: &Path, input: &str, record: &RedRecord) -> Result<()> {
    let Some(dir) = document_directory(root, input) else {
        return Ok(());
    };
    let cell = |s: &str| s.replace('|', "\\|").replace('\n', " ");
    let mut text = format!(
        "# Red record\n\nRendered by task-red from the record of task {}; do not edit.\n\n| requirement | test | class | run | failing case | failure | valid |\n|---|---|---|---|---|---|---|\n",
        record.task
    );
    for e in &record.entries {
        text.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} | {} |\n",
            cell(&e.requirement),
            cell(&e.test),
            e.class,
            cell(&e.run),
            cell(&e.failing_case),
            cell(&e.failure),
            if e.valid {
                "yes".to_owned()
            } else {
                format!("no: {}", cell(&e.invalid_reason))
            }
        ));
    }
    fs::write(dir.join("red-record.md"), text)?;
    Ok(())
}

/// Whether the task.json at `input` is a draft's ([`draft_directory`]) whose intent, spec and plan
/// approvals are current for it as it is now ([`plan_approved`], the judgement `task-red` uses).
/// False when it is not a draft's, cannot be read as a task, or its approval records are absent,
/// unreadable or stale. For repository checks that may honour only what the engineer approved,
/// such as the declared breaking changes of `check abi-layout --from-task`.
pub fn plan_current(root: &Path, input: &Path) -> bool {
    let (Ok(root), Some(input)) = (crate::paths::canonicalize(root), input.to_str()) else {
        return false;
    };
    if draft_directory(&root, input).is_err() {
        return false;
    }
    let Ok(task) = super::contract::read(input) else {
        return false;
    };
    let task = super::contract::with_records(&root, input, task);
    !task.invalid_approval_records && plan_approved(&root, &task, input)
}

/// Refusal of a task whose plan approval is absent or no longer current.
const NEEDS_PLAN: &str =
    "task-red needs the approved plan: approve the plan first, or approve it again after a change";

/// Whether intent, spec and plan of `task` are approved and current: each record matches its
/// document's bytes and prerequisites, and the plan's matches the verification selection of the
/// task.json at `input` as it is now. The planned tests, setup files and `coverage_paths` that
/// `task-red` reads are then the approved ones.
fn plan_approved(root: &Path, task: &Contract, input: &str) -> bool {
    let selection = fs::read(input)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .and_then(|doc| {
            selection_digest(
                &doc,
                super::contract::rules_version(task.approvals.as_ref()),
            )
        });
    Approvals::open_stage(task.approvals.as_ref(), root, selection.as_deref()) == "ready"
}

/// `invalid_reason` of a red entry whose run kept no log, or only empty ones, to check the case.
const NO_LOG: &str = "the run kept no log to check the failing case against; run it again";

/// `task-red --input TASK.json --run RUN --case TEST=TEXT [--case TEST=TEXT]... [--json]`.
///
/// Exit 0 when every planned test of the task has a valid entry or a satisfied P5 marker (a
/// `cannot-fail-first` row gets no entry and a line in `notes`; an `already-satisfied` row needs a
/// valid `green` entry); 1 with one problem line per test that has neither; 2 (nothing written) for a refused call: an unknown planned test, a red
/// test without a case or with a case the logs do not hold, a run that is missing or not bound
/// to the tree as it is now, a task.json that is not a draft's (`draft_directory`), a plan
/// approval that is absent or not current ([`NEEDS_PLAN`]). A red case whose run kept no log, or
/// only empty ones, is stored as an invalid entry ([`NO_LOG`]). A call that stores no entry (every
/// planned test `not-run`) creates no record file and leaves an existing one untouched.
pub(super) fn run(root: &Path, c: &Config, args: &[String]) -> Result<i32> {
    let input = value(args, "--input").ok_or("task-red requires --input TASK.json")?;
    let run = value(args, "--run").ok_or("task-red requires --run RUN")?;
    let cases = cases(args)?;
    let task = read_for(root, &input, c)?;
    let canonical = crate::paths::canonicalize(root)?;
    draft_directory(&canonical, &input)?;
    if !plan_approved(&canonical, &task, &input) {
        return Err(NEEDS_PLAN.into());
    }
    let planned = planned(root, c, &task, &input);
    if let Some(test) = cases
        .keys()
        .find(|t| !planned.iter().any(|p| p.test == **t))
    {
        return Err(format!("unknown planned test {test}").into());
    }
    let state = crate::state::directory(root);
    let dir = run_directory(&state, &run)
        .filter(|d| d.is_dir())
        .ok_or_else(|| format!("run {run} not found"))?;
    let now = crate::evidence::tree_state(root)?;
    match run_tree_states(&dir) {
        Some((before, after)) if before == after && after == now => {}
        _ => return Err(format!("tree changed since run {run}; rerun the focused check").into()),
    }
    let failed = failed_tests(&dir);
    let logs = run_logs(&dir);
    let plan = plan_file(root, &task, &input)
        .and_then(|p| fs::read_to_string(p).ok())
        .unwrap_or_default();
    let setup = setup_files(&plan);
    let test_files: BTreeMap<String, String> = test_step_files(&plan)
        .into_iter()
        .filter(|p| root.join(p).is_file())
        .map(|p| {
            let blob = current_blob(root, &p);
            (p, blob)
        })
        .collect();
    let changed = crate::evidence::changed(root, Some(&task.baseline), false)?;
    let recorded_at = crate::process::utc_timestamp();
    let mut classified = vec![];
    let mut notes = vec![];
    for p in &planned {
        let (id, test) = (&p.id, &p.test);
        if let Some(Exception::CannotFailFirst(_)) = p.exception {
            notes.push(format!(
                "{id}: {test} is cannot-fail-first; no Red entry is written"
            ));
            continue;
        }
        let already_satisfied = matches!(p.exception, Some(Exception::AlreadySatisfied(_)));
        let class = if failed.contains(test) {
            "red"
        } else if logs
            .as_deref()
            .is_some_and(|l| target_build_failed(l, test))
        {
            "build-red"
        } else {
            match junit_status(&dir, test).as_deref() {
                Some("passed") => "green",
                Some("skipped") => "skipped",
                _ => "not-run",
            }
        };
        let mut failing_case = String::new();
        let mut failure = String::new();
        let mut unchecked = false;
        if is_red(class) {
            let case = cases
                .get(test)
                .ok_or_else(|| format!("{test}: name the failing case with --case {test}=TEXT"))?;
            match logs.as_deref().filter(|l| !l.is_empty()) {
                Some(text) if !text.contains(case.as_str()) => {
                    return Err(
                        format!("{test}: the logs of run {run} do not contain {case}").into(),
                    )
                }
                Some(text) => {
                    failure = text
                        .lines()
                        .find(|l| l.contains(case.as_str()))
                        .unwrap_or_default()
                        .trim()
                        .chars()
                        .take(300)
                        .collect();
                }
                // A run that kept no log: the case cannot be checked, so the entry is invalid.
                None => unchecked = true,
            }
            failing_case = case.clone();
        }
        let paths = task
            .requirements
            .iter()
            .find(|r| r.id == *id)
            .and_then(|r| r.coverage_paths.clone())
            .unwrap_or_default();
        let production: BTreeMap<String, String> = changed
            .iter()
            .filter(|p| covered(&paths, p) && !task.preexisting.contains_key(p.as_str()))
            .map(|p| (p.clone(), current_blob(root, p)))
            .collect();
        let differs = || {
            production
                .keys()
                .find(|p| !setup.contains(p))
                .map(|p| format!("{p} differs from the task baseline"))
                .unwrap_or_default()
        };
        // An already-satisfied row is proved by a green run on unchanged production code; a run
        // that fails keeps its real class and is no proof for it.
        let invalid_reason = match (already_satisfied, class) {
            (true, "green") => differs(),
            (true, class) if is_red(class) => format!("{class} on an already-satisfied row"),
            (_, class) if !is_red(class) => format!("class {class}"),
            _ => differs(),
        };
        let invalid_reason = if unchecked && invalid_reason.is_empty() {
            NO_LOG.to_owned()
        } else {
            invalid_reason
        };
        classified.push(RedEntry {
            requirement: id.clone(),
            test: test.clone(),
            class: class.to_owned(),
            failing_case,
            failure,
            run: run.clone(),
            valid: invalid_reason.is_empty(),
            invalid_reason,
            production,
            tests: test_files.clone(),
            plan_row_digest: plan_row_digest(&plan, id, test),
            recorded_at: recorded_at.clone(),
            renamed_from: None,
        });
    }
    let task_id = record_file(root, &input, KIND)
        .and_then(|f| f.file_stem().map(|s| s.to_string_lossy().into_owned()))
        .unwrap_or_default();
    let mut record = match load(root, &input) {
        Loaded::Present(record) => record,
        Loaded::Absent | Loaded::Invalid => RedRecord {
            schema_version: 1,
            task: task_id.clone(),
            baseline: task.baseline.clone(),
            entries: vec![],
        },
    };
    record.baseline = task.baseline.clone();
    for entry in classified.iter().filter(|e| e.class != "not-run") {
        record
            .entries
            .retain(|e| !(e.requirement == entry.requirement && e.test == entry.test));
        record.entries.push(entry.clone());
    }
    // A call that stores no entry leaves the record file as it is: one without entries would
    // turn the checks of the hand-written table off.
    if classified.iter().any(|e| e.class != "not-run") {
        write_record(root, &input, KIND, &serde_json::to_value(&record)?)?;
        render_view(root, &input, &record)?;
    }
    let problems = problems(&planned, &record, |_, _| false);
    let exit_code = if problems.is_empty() { 0 } else { 1 };
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "schema_version": 1,
            "kind": "task_red",
            "task": record.task,
            "entries": classified,
            "problems": problems,
            "notes": notes,
            "exit_code": exit_code,
        }))?
    );
    Ok(exit_code)
}
