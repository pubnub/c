//! Deterministic readiness checks against the repository task policy.
//!
//! `assess(root, policy, contract)` returns explicit decision, coverage and scope gaps. Labels
//! describe configured checks; they are not proof that tests cover the requirement semantics.

use super::{
    contract::{Approvals, Contract, STAGES},
    documents::{
        cmake_corpus, drafts_root, has_row, literal_present, outside_scope, plan_edit_paths,
        plan_file, plan_paths, table_rows,
    },
    proof::{resolve, Resolved},
};
use crate::{
    config::select,
    coverage_lines::{NOT_COVERED, REPORT_KIND, UNAVAILABLE, UNKNOWN_TOOLCHAIN},
    evidence::{changed, fresh_record},
    model::Config,
    Result,
};
use serde_json::{json, Value};
use std::{collections::BTreeSet, fs, path::Path};

/// Assess like `assess`, then refuse a gated requirement whose fresh coverage report names an
/// unverified toolchain.
///
/// Only the `task-assess` command calls this: the plan embeds `assess`, which must not depend on
/// runs that happen after the plan is written. `complete` judges the same report again.
pub(super) fn assess_with_evidence(
    root: &Path,
    c: &Config,
    task: &Contract,
    input: &str,
) -> Result<Value> {
    let mut value = assess(root, c, task, input)?;
    // Evidence that depends on the worktree or on where drafts live; `assess` must not read it,
    // because the plan embeds `assess`.
    let mut extra = red_run_gaps(root, c, task, input);
    extra.extend(deviation_gaps(root, task, input));
    let planned = plan_edit_paths(root, task, input);
    if let Some(entries) = &planned {
        if let Ok(files) = changed(root, Some(&task.baseline), false) {
            let scope = outside_scope(root, entries, &files, &task.preexisting);
            extra.extend(scope.gaps);
            value["preexisting_unchanged"] = json!(scope.preexisting_unchanged);
        }
    }
    // Paths changed according to the fresh records, plus the Edit paths of the plan. The plan names
    // its paths before any run exists, so a required profile is reported when the plan is written
    // and before its approval binds the profile selection.
    let records: Vec<_> = task
        .profiles
        .iter()
        .filter_map(|profile| {
            fresh_record(root, c, profile, Some(&task.baseline), false)
                .ok()
                .flatten()
        })
        .collect();
    let mut recorded: BTreeSet<&String> = records.iter().flat_map(|r| r.changed.iter()).collect();
    recorded.extend(planned.iter().flatten());
    extra.extend(required_profile_gaps(c, task, &recorded));
    value["drafts_dir"] = json!(drafts_root(root));
    if !extra.is_empty() {
        if let Some(gaps) = value["gaps"].as_array_mut() {
            gaps.extend(extra.into_iter().map(Value::String));
        }
        mark_not_ready(&mut value);
    }
    let reports = if task.requirements.iter().any(|r| r.is_gate()) {
        coverage_reports(root, c, task)
    } else {
        vec![]
    };
    for r in task.requirements.iter().filter(|r| r.is_gate()) {
        // Only the requirement's own entries: `complete` reports a missing entry as its own gap.
        let own = reports
            .iter()
            .flat_map(|d| d["requirements"].as_array().into_iter().flatten())
            .filter(|e| e["id"] == r.id.as_str());
        for e in own {
            let toolchain = e["toolchain"].as_str().unwrap_or(UNKNOWN_TOOLCHAIN);
            if e["result"] != UNAVAILABLE
                && !c.coverage_gate_toolchains.iter().any(|t| t == toolchain)
            {
                let gap = format!(
                    "{}: coverage_mode gate refused: report toolchain {toolchain} is not verified (verified: {})",
                    r.id,
                    c.coverage_gate_toolchains.join(", ")
                );
                if let Some(gaps) = value["gaps"].as_array_mut() {
                    gaps.push(json!(gap));
                }
                mark_not_ready(&mut value);
            }
        }
    }
    Ok(value)
}

/// Coverage report documents of the task's fresh records, in profile order: the stages that count
/// as evidence and whose `details.kind` is `REPORT_KIND`.
pub(super) fn coverage_reports(root: &Path, c: &Config, task: &Contract) -> Vec<Value> {
    let mut reports = vec![];
    for profile in &task.profiles {
        if let Ok(Some(record)) = fresh_record(root, c, profile, Some(&task.baseline), false) {
            reports.extend(
                record
                    .stages
                    .iter()
                    .filter(|s| s.counts_as_evidence() && s.details["kind"] == REPORT_KIND)
                    .map(|s| s.details.clone()),
            );
        }
    }
    reports
}

/// The brief's `coverage` list: one item per requirement id that a fresh coverage report names,
/// the first entry winning when two profiles report it. `uncovered` holds `file:line` of each
/// line whose result is `reason not covered`; `reason` is the entry's reason for `unavailable`.
pub(super) fn coverage_summary(root: &Path, c: &Config, task: &Contract) -> Vec<Value> {
    let mut seen = BTreeSet::new();
    let mut items = vec![];
    for report in coverage_reports(root, c, task) {
        for e in report["requirements"].as_array().into_iter().flatten() {
            let Some(id) = e["id"].as_str() else { continue };
            if !seen.insert(id.to_owned()) {
                continue;
            }
            let uncovered: Vec<String> = e["lines"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|l| l["result"] == NOT_COVERED)
                .filter_map(|l| Some(format!("{}:{}", l["file"].as_str()?, l["line"].as_u64()?)))
                .collect();
            let reason = if e["result"] == UNAVAILABLE {
                e["reason"].as_str().unwrap_or("")
            } else {
                ""
            };
            items.push(json!({"id":id,"result":e["result"],"uncovered":uncovered,"reason":reason}));
        }
    }
    items
}

/// Gaps for required recommendation rules whose profiles the task does not select.
///
/// `changed` is the union of the `changed` paths of the task's fresh verification records. A rule
/// with `required: true` matches by its prefixes, suffixes and names, like `recommend`; declared
/// intents do not count. One gap per missing profile, naming the first matching path in sorted order.
pub(super) fn required_profile_gaps(
    c: &Config,
    task: &Contract,
    changed: &BTreeSet<&String>,
) -> Vec<String> {
    let mut missing: Vec<(&String, &String, usize, &String)> = vec![];
    for rule in c.recommendation_rules.iter().filter(|r| r.required) {
        let matched: Vec<&String> = changed
            .iter()
            .copied()
            .filter(|path| rule.matches_path(path))
            .collect();
        let Some(first) = matched.first() else {
            continue;
        };
        for profile in &rule.profiles {
            if !task.profiles.contains(profile) && !missing.iter().any(|m| m.0 == profile) {
                missing.push((profile, &rule.reason, matched.len(), first));
            }
        }
    }
    missing
        .into_iter()
        .map(|(profile, reason, count, path)| {
            format!(
                "changed paths require profile {profile}: {reason} ({count} paths, first: {path})"
            )
        })
        .collect()
}

/// Set `ready` false after evidence gaps were appended; keep `next_artifact` consistent with them.
fn mark_not_ready(value: &mut Value) {
    value["ready"] = json!(false);
    if value["next_artifact"].is_null() {
        value["next_artifact"] = json!("task.json");
        value["next"] = json!(
            "Resolve the remaining gaps in task.json and the files they name, then rerun task-assess."
        );
    }
}

/// Gaps for red-baseline rows whose recorded run does not show the planned test failing.
///
/// A row is `requirement | CTest test | observed result | run ID or iteration path | failing case`.
/// The run cell names a verify run (`runs/ID`) or an iterate report (`iterations/iteration-N`);
/// the JUnit files in that directory must report the planned CTest test as failed, and the failing
/// case must be named and, when the run kept logs, appear in them. The check only reads the report;
/// it never runs a test. A requirement without any row is already reported by `assess`.
///
/// When the task has a Red record (`task-red`), the record decides instead of the table: each
/// planned test needs a valid entry, or a row of the table that names an external run whose
/// manifest proves it. The record is not recomputed: production code changes after Red.
///
/// A test whose P5 row carries a plan-level exception gets only the gap of its marker
/// (`red::marked_problem`): none for `cannot-fail-first`; for `already-satisfied` a missing
/// valid green entry, also without a record file, or a red entry.
pub(super) fn red_run_gaps(root: &Path, c: &Config, task: &Contract, input: &str) -> Vec<String> {
    match super::red::load(root, input) {
        super::red::Loaded::Absent => {
            let mut gaps: Vec<String> = super::red::planned(root, c, task, input)
                .iter()
                .filter_map(|p| super::red::marked_problem(p, &[]))
                .flatten()
                .collect();
            gaps.extend(table_red_gaps(root, c, task, input));
            gaps
        }
        super::red::Loaded::Invalid => vec![format!(
            "red record is invalid: {}; record Red again with task-red",
            super::contract::record_file(root, input, "red")
                .map(|f| f.display().to_string())
                .unwrap_or_default()
        )],
        super::red::Loaded::Present(record) => {
            let planned = super::red::planned(root, c, task, input);
            let external = |id: &str, test: &str| external_red_ok(root, task, input, id, test);
            super::red::problems(&planned, &record, external)
        }
    }
}

/// Whether the red-baseline table holds a row for `id` and `test` that names an external run whose
/// manifest shows the test failing.
fn external_red_ok(root: &Path, task: &Contract, input: &str, id: &str, test: &str) -> bool {
    let Some(task_dir) =
        plan_file(root, task, input).and_then(|p| p.parent().map(Path::to_path_buf))
    else {
        return false;
    };
    let Ok(text) = fs::read_to_string(task_dir.join("red-baseline.md")) else {
        return false;
    };
    let state = crate::state::directory(root);
    table_rows(text.lines()).iter().any(|row| {
        let cell = |n: usize| row.get(n).map_or("", |s| s.trim()).to_owned();
        let run = cell(3);
        row.first().is_some_and(|c| c == id)
            && row.get(1).is_some_and(|t| t == test)
            && !run_directory(&state, &run).is_some_and(|d| d.is_dir())
            && external_run_named(&task_dir, &run)
            && external_run_gaps(&task_dir, &run, id, &[test.to_owned()], &cell(4)).is_empty()
    })
}

/// Gaps of the task's deviation entries: each entry whose newest block is `applied` without a
/// recorded APPROVE of that block's text, and an unreadable `deviations.md` or deviation record.
/// Not part of `assess`: the plan embeds `assess`, which must not read records.
pub(super) fn deviation_gaps(root: &Path, _task: &Contract, input: &str) -> Vec<String> {
    super::deviation::gaps(root, input)
}

/// [`red_run_gaps`] for a task without a Red record: the hand-written `red-baseline.md` table.
fn table_red_gaps(root: &Path, c: &Config, task: &Contract, input: &str) -> Vec<String> {
    let mut gaps = vec![];
    let (resolved, _) = resolve(root, c.task_types.get(&task.kind), task, input);
    let Some(plan) = plan_file(root, task, input) else {
        return gaps;
    };
    let Some(text) = plan
        .parent()
        .map(|dir| dir.join("red-baseline.md"))
        .and_then(|file| fs::read_to_string(file).ok())
    else {
        return gaps;
    };
    let rows = table_rows(text.lines());
    let state = crate::state::directory(root);
    let cell = |row: &Vec<String>, n: usize| row.get(n).map_or("", |s| s.trim()).to_owned();
    // A marked row is judged by its marker in `red_run_gaps`, not by the table.
    for (r, target) in resolved
        .iter()
        .flat_map(|r| r.tests.iter().map(move |test| (r, test)))
        .filter(|(r, test)| !r.exceptions.contains_key(*test))
    {
        let id = r.id();
        let Some(row) = rows
            .iter()
            .find(|row| row.first().is_some_and(|c| c == id) && row.get(1) == Some(target))
        else {
            continue;
        };
        let run = cell(row, 3);
        let case = cell(row, 4);
        let dir = run_directory(&state, &run);
        if !dir.as_ref().is_some_and(|d| d.is_dir()) {
            if let Some(task_dir) = plan.parent() {
                if external_run_named(task_dir, &run) {
                    gaps.extend(external_run_gaps(
                        task_dir,
                        &run,
                        id,
                        std::slice::from_ref(target),
                        &case,
                    ));
                    continue;
                }
            }
        }
        match &dir {
            None => gaps.push(format!(
                "{id}: red-baseline row names no run ID or iteration report"
            )),
            Some(dir) if !dir.is_dir() => {
                gaps.push(format!("{id}: red-baseline run {run} not found"));
            }
            Some(dir) => {
                let failed = failed_tests(dir);
                let reported = failed.contains(target);
                let build_failed = !reported
                    && run_logs(dir).is_some_and(|logs| target_build_failed(&logs, target));
                if !reported && !build_failed {
                    gaps.push(format!(
                        "{id}: red-baseline run {run} does not report {target} failed"
                    ));
                }
                if case.is_empty() {
                    gaps.push(format!("{id}: red-baseline row names no failing case"));
                } else if let Some(logs) = run_logs(dir).filter(|l| !l.is_empty()) {
                    if !logs.contains(&case) {
                        gaps.push(format!(
                            "{id}: red-baseline case {case} is not in the logs of run {run}"
                        ));
                    }
                }
            }
        }
    }
    gaps
}

/// True when a red-baseline run cell names an external run rather than a harness run: an absolute
/// or `..` path, or a relative path that is a directory inside the task folder. A cell that names a
/// harness run directory is handled before this is asked.
fn external_run_named(task_dir: &Path, cell: &str) -> bool {
    let cell = cell.trim();
    if cell.is_empty() {
        return false;
    }
    let path = Path::new(cell);
    !is_inside_task(path) || task_dir.join(path).is_dir()
}

/// True for a non-empty relative path with only normal components.
fn is_inside_task(path: &Path) -> bool {
    use std::path::Component;
    path.components().next().is_some()
        && path.components().all(|c| matches!(c, Component::Normal(_)))
}

/// A bare file name: one normal component, no separators.
fn is_bare_name(name: &str) -> bool {
    let path = Path::new(name);
    is_inside_task(path) && path.components().count() == 1
}

/// True when `line` holds `target` as a whole token (not inside a longer test name).
fn line_names_target(line: &str, target: &str) -> bool {
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-';
    line.match_indices(target).any(|(at, _)| {
        !line[..at].chars().next_back().is_some_and(word)
            && !line[at + target.len()..].chars().next().is_some_and(word)
    })
}

/// Gaps for a red-baseline row whose run cell is an attested external run.
///
/// The directory `task_dir/DIR` must hold `external-run.json` with `image`, `commands`, `target`,
/// `exit_codes` and `logs`. The run shows red only when the target equals a planned test, the
/// case text and a target failure line appear in the listed logs, and an exit code is non-zero.
/// The manifest is coordinator-attested; the harness cannot prove the commands really ran.
fn external_run_gaps(
    task_dir: &Path,
    run: &str,
    id: &str,
    tests: &[String],
    case: &str,
) -> Vec<String> {
    let prefix = format!("{id}: external red run {run}");
    let invalid = |reason: &str| vec![format!("{prefix}: manifest missing or invalid: {reason}")];
    let run_path = Path::new(run.trim());
    if !is_inside_task(run_path) {
        return invalid("path is outside the task folder");
    }
    let dir = task_dir.join(run_path);
    let Ok(text) = fs::read_to_string(dir.join("external-run.json")) else {
        return invalid("external-run.json not readable");
    };
    let Ok(m) = serde_json::from_str::<Value>(&text) else {
        return invalid("not valid JSON");
    };
    if !m["image"].as_str().is_some_and(|s| !s.trim().is_empty()) {
        return invalid("image must be a non-empty string");
    }
    if !m["commands"].as_array().is_some_and(|a| {
        !a.is_empty()
            && a.iter()
                .all(|c| c.as_str().is_some_and(|s| !s.trim().is_empty()))
    }) {
        return invalid("commands must be a non-empty array of strings");
    }
    let Some(target) = m["target"]
        .as_str()
        .filter(|t| tests.iter().any(|p| p == t))
    else {
        return invalid("target is not the planned test of this row");
    };
    let codes: Vec<i64> = ["build", "ctest"]
        .iter()
        .filter_map(|k| m["exit_codes"][k].as_i64())
        .collect();
    if codes.is_empty() {
        return invalid("exit_codes needs an integer build or ctest");
    }
    let Some(names) = m["logs"].as_array().filter(|a| !a.is_empty()) else {
        return invalid("logs must be a non-empty array of file names");
    };
    let mut logs = String::new();
    for name in names {
        let Some(name) = name.as_str().filter(|n| is_bare_name(n)) else {
            return invalid("logs must be plain file names inside the run directory");
        };
        match fs::read_to_string(dir.join(name)) {
            Ok(body) => logs.push_str(&body),
            Err(_) => return invalid(&format!("log {name} not readable")),
        }
    }
    if !codes.iter().any(|c| *c != 0) {
        return invalid("exit_codes show no failure");
    }
    let mut gaps = vec![];
    if case.is_empty() {
        gaps.push(format!("{id}: red-baseline row names no failing case"));
    } else if !logs.contains(case) {
        gaps.push(format!("{prefix}: case not in logs"));
    }
    let target_failed = target_build_failed(&logs, target)
        || logs
            .lines()
            .any(|l| l.contains("Failed") && line_names_target(l, target));
    if !target_failed {
        gaps.push(format!("{prefix}: target failure not in logs"));
    }
    gaps
}

/// True when `logs` hold a make failure line for `target`, such as
/// `make[2]: *** [tests/features/x/target] Error 1`.
///
/// A target that fails to build (a link error) leaves no JUnit result, so this line is the only
/// red evidence. The name must start at a path or bracket boundary so `bar` does not match
/// `foo_bar`. The logs of a stale run are not detected; the run ID in the row binds the evidence.
pub(super) fn target_build_failed(logs: &str, target: &str) -> bool {
    let needle = format!("{target}] Error");
    logs.match_indices(&needle).any(|(at, _)| {
        logs[..at]
            .chars()
            .next_back()
            .is_some_and(|c| c == '/' || c == '[')
    })
}

/// Directory of the run or iteration a red-baseline cell names; None for an empty or unsafe cell.
pub(super) fn run_directory(state: &Path, cell: &str) -> Option<std::path::PathBuf> {
    let name = cell
        .trim()
        .trim_end_matches("iteration.json")
        .trim_end_matches('/')
        .rsplit('/')
        .next()?;
    let safe = !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if !safe {
        return None;
    }
    let group = if name.starts_with("iteration-") {
        "iterations"
    } else {
        "runs"
    };
    Some(state.join(group).join(name))
}

/// Names of failed test cases in every JUnit file directly inside `dir`.
pub(super) fn failed_tests(dir: &Path) -> Vec<String> {
    let mut out = vec![];
    for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
        let path = entry.path();
        if path.extension().is_some_and(|e| e == "xml") {
            if let Ok((summary, _)) = crate::junit::parse(&path) {
                out.extend(
                    summary["failed_names"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|n| n.as_str().map(str::to_owned)),
                );
            }
        }
    }
    out
}

/// Concatenated `.log` text of a run directory; None when it kept no log.
pub(super) fn run_logs(dir: &Path) -> Option<String> {
    let mut text = String::new();
    for entry in fs::read_dir(dir).ok()?.flatten() {
        let path = entry.path();
        if path.extension().is_some_and(|e| e == "log") {
            text.push_str(&fs::read_to_string(path).unwrap_or_default());
        }
    }
    Some(text)
}

/// A gap for each stage document whose front matter says `stage: approved` while its approval is
/// not current: the stage is not before `open_stage` in `intent, spec, plan` order. Documents are
/// `<task directory>/<stage>.md`; a missing file is skipped.
fn approved_without_record_gaps(root: &Path, input: &str, open: &str, gaps: &mut Vec<String>) {
    let Some(dir) = super::documents::document_directory(root, input) else {
        return;
    };
    let current = STAGES
        .iter()
        .position(|s| *s == open)
        .unwrap_or(STAGES.len());
    for stage in &STAGES[current..] {
        let Ok(text) = fs::read_to_string(dir.join(format!("{stage}.md"))) else {
            continue;
        };
        let approved = super::documents::front_matter(&text)
            .and_then(|front| super::documents::front_matter_value(front, "stage"))
            == Some("approved");
        if approved {
            gaps.push(format!(
                "{stage}.md says approved but no current approval is recorded; run task-approve after the engineer approves this exact file"
            ));
        }
    }
}

/// Assess structural readiness and supported evidence; absent decisions are gaps, not invented defaults.
///
/// `input` is the task.json path; it locates plan.md and red-baseline.md (see `documents`).
pub(super) fn assess(root: &Path, c: &Config, task: &Contract, input: &str) -> Result<Value> {
    let mut gaps = task.unresolved.clone();
    let policy = c.task_types.get(&task.kind);
    let selection = serde_json::to_value(task).ok().and_then(|value| {
        let rules = super::contract::rules_version(task.approvals.as_ref());
        super::contract::selection_digest(&value, rules)
    });
    for stage in policy.iter().flat_map(|p| &p.required_approvals) {
        if !STAGES.contains(&stage.as_str()) {
            gaps.push(format!(
                "policy error: unknown required approval stage {stage}"
            ));
        } else if task
            .approvals
            .as_ref()
            .and_then(|approvals| approvals.get(stage))
            .is_none()
        {
            gaps.push(format!("human approval required: {stage}"));
        }
    }
    if let Some(gap) = task
        .approvals
        .as_ref()
        .and_then(|approvals| approvals.gap(root, selection.as_deref()))
        .filter(|gap| !gaps.contains(gap))
    {
        gaps.push(gap);
    }
    if task.invalid_approval_records {
        let file = super::contract::approvals_file(root, input)
            .map(|f| f.display().to_string())
            .unwrap_or_default();
        gaps.push(format!(
            "approval record file is invalid: {file}; no stage counts as approved. Run task-approve for each stage again"
        ));
    }
    if task.approvals_in_task_json {
        gaps.push(super::contract::TASK_JSON_APPROVALS.to_owned());
    }
    let (resolved, derived_gaps) = resolve(root, policy, task, input);
    placeholder_gaps(task, &resolved, &mut gaps);
    gaps.extend(derived_gaps);
    // Evaluating a task contract always needs its plan.md.
    let plan_text = plan_file(root, task, input)
        .map(|path| (path.clone(), fs::read_to_string(path).unwrap_or_default()));
    let stage = Approvals::open_stage(task.approvals.as_ref(), root, selection.as_deref());
    approved_without_record_gaps(root, input, stage, &mut gaps);
    match &plan_text {
        None if matches!(stage, "intent" | "spec") => gaps.push(
            "plan.md missing (write after spec approval): P2, P4, P5 and P6 template sections"
                .to_owned(),
        ),
        None => gaps
            .push("plan.md missing: write it with P2, P4, P5 and P6 template sections".to_owned()),
        Some((path, text)) => {
            // With a Red record, the record replaces the hand-written table (`red_run_gaps`).
            let recorded = !matches!(super::red::load(root, input), super::red::Loaded::Absent);
            plan_gaps(path, text, &resolved, recorded, &mut gaps)
        }
    }
    let mut unverified = vec![];
    if resolved.iter().any(|r| !r.tests.is_empty()) {
        let corpus = cmake_corpus(root);
        for r in &resolved {
            for test in r.tests.iter().filter(|t| !literal_present(&corpus, t)) {
                unverified.push(json!({"requirement":r.id(),"test":test,"note":"generated or configure-dependent; verified by completion junit match"}));
            }
        }
    }
    let mut coverage = BTreeSet::new();
    let suppliers = crate::discovery::coverage_suppliers(c)?;
    // Name the profiles that supply a label so a wrong profile set is fixable from the gap alone.
    let supplied_by = |label: &String| match suppliers.get(label) {
        Some(profiles) => format!("(supplied by: {})", profiles.join(", ")),
        None => "(no configured profile supplies it: policy error)".to_owned(),
    };
    let completion_profile = c.completion_profile_for(&task.kind);
    if !task.profiles.iter().any(|p| p == completion_profile) {
        gaps.push(format!(
            "profiles must include completion profile {completion_profile}"
        ));
    }
    for profile in &task.profiles {
        for id in select(c, profile)? {
            coverage.extend(c.stages[&id].coverage.iter().cloned());
        }
    }
    if let Some(policy) = c.task_types.get(&task.kind) {
        for key in &policy.required_decisions {
            if task.decisions.get(key).is_none_or(|s| s.trim().is_empty()) {
                gaps.push(format!("decision required: {key}"));
            }
        }
        for (key, expected) in &policy.fixed_decisions {
            if task.decisions.get(key) != Some(expected) {
                gaps.push(format!(
                    "{key} must be {expected} for this repository's task policy"
                ));
            }
        }
        for label in &policy.required_coverage {
            if !coverage.contains(label) {
                gaps.push(format!(
                    "missing configured task coverage: {label} {}",
                    supplied_by(label)
                ));
            }
        }
        for scope in &policy.required_reviews {
            if !task.review_scopes.contains(scope) {
                gaps.push(format!("required review scope: {scope}"));
            }
        }
    }
    if !c.task_types.is_empty() && !c.task_types.contains_key(&task.kind) {
        gaps.push(format!(
            "no repository checklist registered for task kind {}",
            task.kind
        ));
    }
    // The rules version of the task: the `rules` value of its intent approval record, else 0.
    let rules = task
        .approvals
        .as_ref()
        .and_then(|a| a.intent.as_ref())
        .and_then(|i| i.rules)
        .unwrap_or(0);
    for r in &resolved {
        let id = r.id();
        if r.is_gate() && c.coverage_gate_toolchains.is_empty() {
            gaps.push(format!(
                "{id}: coverage_mode gate refused: this repository's policy verifies no coverage toolchain"
            ));
        }
        if r.is_gate() && r.requirement.coverage_paths.is_none() {
            gaps.push(format!("{id}: coverage_mode gate needs coverage_paths"));
        }
        if rules >= 1
            && !r.reviewed_only()
            && !r.tests.is_empty()
            && r.requirement.coverage_paths.is_none()
        {
            gaps.push(format!(
                "{id}: tested requirement needs coverage_paths so that Red can be bound to its production code"
            ));
        }
        if r.is_gate() && r.tests.is_empty() {
            gaps.push(format!("{id}: coverage_mode gate needs a plan.md P5 test"));
        }
        if !r.reviewed_only() && r.requirement.evidence_required.is_empty() {
            gaps.push(format!(
                "{id}: tested in plan.md but task.json evidence_required is empty"
            ));
        }
        for label in &r.requirement.evidence_required {
            if !coverage.contains(label) {
                gaps.push(format!(
                    "{id}: no selected stage supplies {label} {}",
                    supplied_by(label)
                ));
            }
        }
    }
    let (next_artifact, next) = match stage {
        "intent" => (
            Some("intent.md"),
            "Write intent.md now, then present it to the user with targeted questions. Stop for approval only after it is written; if you cannot write it, report BLOCKED and the reason.",
        ),
        "spec" => (
            Some("spec.md"),
            "Write spec.md from the approved intent.md now, then present it to the user with targeted questions. Stop for approval only after it is written; if you cannot write it, report BLOCKED and the reason.",
        ),
        "plan" => (
            Some("plan.md"),
            "Write plan.md from the approved spec.md now, then present it to the user with targeted questions. Stop for approval only after it is written; if you cannot write it, report BLOCKED and the reason.",
        ),
        _ if !gaps.is_empty() => (
            Some("task.json"),
            "Resolve the remaining gaps in task.json and the files they name, then rerun task-assess.",
        ),
        _ => (
            None,
            "Contract is ready. Start implementation now, without asking: execute plan.md P6 in order from the first step whose dependencies are done, and stop only at a human-gate or review step, a failed Verify after its On failure action, or a P2 stop condition.",
        ),
    };
    Ok(
        json!({"ready":gaps.is_empty(),"stage":stage,"next_artifact":next_artifact,"next":next,"gaps":gaps,"available_coverage":coverage,"unverified_static":unverified,"note":"Readiness checks explicit fields and labels; coordinator and reviewers must assess semantic completeness. Continue independent work while resolving gaps."}),
    )
}

/// Whether a task.json text is still a `task-init` placeholder.
fn is_placeholder(s: &str) -> bool {
    s.trim().starts_with("REPLACE")
}

/// Ids of the requirements whose outcome or an evidence label is still a placeholder, in task
/// order, each once. These are the requirement gaps of [`placeholder_gaps`]; `task-approve
/// --stage plan` refuses while any remains.
pub(super) fn placeholder_requirements(task: &Contract) -> Vec<String> {
    task.requirements
        .iter()
        .filter(|r| {
            is_placeholder(&r.outcome) || r.evidence_required.iter().any(|l| is_placeholder(l))
        })
        .map(|r| r.id.clone())
        .collect()
}

/// Gaps for any requirement text, label, test name or decision that still starts with REPLACE.
fn placeholder_gaps(task: &Contract, resolved: &[Resolved], gaps: &mut Vec<String>) {
    let open = is_placeholder;
    for r in &task.requirements {
        if open(&r.outcome) {
            gaps.push(format!("placeholder not replaced: {} outcome", r.id));
        }
        for label in r.evidence_required.iter().filter(|s| open(s)) {
            gaps.push(format!(
                "placeholder not replaced: {} evidence label {label}",
                r.id
            ));
        }
    }
    for r in resolved {
        for test in r.tests.iter().filter(|s| open(s)) {
            gaps.push(format!("placeholder not replaced: {} test {test}", r.id()));
        }
    }
    for key in task
        .decisions
        .iter()
        .filter(|(_, v)| open(v))
        .map(|(k, _)| k)
    {
        gaps.push(format!("placeholder not replaced: decision {key}"));
    }
}

/// Gaps in plan.md: Edit paths, Red targets and the red baseline beside it.
fn plan_gaps(
    path: &Path,
    text: &str,
    resolved: &[Resolved],
    red_recorded: bool,
    gaps: &mut Vec<String>,
) {
    match plan_paths(text) {
        None => gaps.push("plan.md P2 needs an Edit paths fenced block".to_owned()),
        Some((entries, unsafe_entries)) => {
            if entries.is_empty() {
                gaps.push("plan.md Edit paths section lists no path".to_owned());
            }
            for entry in unsafe_entries {
                gaps.push(format!(
                    "plan.md edit path must be checkout-relative without '..': {entry}"
                ));
            }
        }
    }
    if red_recorded {
        return;
    }
    let baseline_text = path
        .parent()
        .map(|dir| dir.join("red-baseline.md"))
        .and_then(|file| fs::read_to_string(file).ok());
    if resolved.iter().any(|r| !r.tests.is_empty())
        && baseline_text
            .as_deref()
            .is_some_and(|text| text.starts_with(super::approve::STALE_MARK))
    {
        gaps.push("red baseline is marked stale; record evidence for the approved plan".to_owned());
    }
    let baseline = baseline_text.map(|text| table_rows(text.lines()));
    // A test whose P5 row carries a marker needs no hand row: `red_run_gaps` judges it.
    for r in resolved.iter().filter(|r| !r.tests.is_empty()) {
        if r.tests.iter().all(|test| r.exceptions.contains_key(test)) {
            continue;
        }
        let rows = baseline.as_deref().unwrap_or_default();
        if !has_row(rows, r.id()) {
            gaps.push(format!("no red baseline: {}", r.id()));
            continue;
        }
        for test in r
            .tests
            .iter()
            .filter(|test| !r.exceptions.contains_key(*test))
        {
            if !rows
                .iter()
                .any(|row| row.first().is_some_and(|id| id == r.id()) && row.get(1) == Some(test))
            {
                gaps.push(format!("{}: no red baseline for test {test}", r.id()));
            }
        }
    }
}
