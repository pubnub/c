//! Task documents beside task.json: plan.md sections, red-baseline.md, digests and CMake names.
//!
//! The shared authoring templates are canonical: spec S2 supplies requirement outcomes, and
//! plan P2/P4/P5/P6 supply scope and proof. Observed results remain in red-baseline.md and runs.
//!
//! plan.md is located at the plan approval record's `path` when recorded, else `<task dir>/plan.md`, where the
//! task dir is the directory of task.json (`<drafts root>/ID` for a task kept there; the drafts
//! root is `<runtime dir>/tasks`, see `drafts_root`, and approval paths are relative to it). Evaluating
//! a task contract requires it; operations that read no contract never look for it. spec.md is
//! located the same way from the spec approval record.

use super::contract::{current_blob, file_digest, Contract};
use crate::evidence::lower_hex;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

/// Where task drafts live: `<runtime dir>/tasks`, which is `<git-dir>/harness/tasks` (one folder
/// per worktree).
pub(crate) fn drafts_root(root: &Path) -> PathBuf {
    crate::state::directory(root).join("tasks")
}

/// Absolute path of a draft stored relative to the drafts root, as approvals record it.
pub(super) fn draft_path(root: &Path, stored: &str) -> PathBuf {
    drafts_root(root).join(stored)
}

/// Form of `path` relative to the drafts root with `/` separators; the checkout-relative form
/// when `path` lies elsewhere.
pub(super) fn drafts_relative(root: &Path, path: &Path) -> String {
    let drafts = drafts_root(root);
    let drafts = crate::paths::canonicalize(&drafts).unwrap_or(drafts);
    let path = crate::paths::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    match crate::paths::below(&path, &drafts) {
        Some(inside) => inside.to_string_lossy().replace('\\', "/"),
        None => relative(root, &path),
    }
}

/// Directory of `input` when it is `<drafts root>/ID/task.json`; None for any other location.
pub(super) fn task_directory(root: &Path, input: &str) -> Option<PathBuf> {
    let tasks = drafts_root(root);
    let tasks = crate::paths::canonicalize(&tasks).unwrap_or(tasks);
    let input = crate::paths::canonicalize(input).ok()?;
    let parent = input.parent()?;
    crate::paths::directly_in(parent, &tasks).then(|| parent.to_path_buf())
}

/// [`task_directory`] of `input`, or the refusal that `task-approve` and `task-red` share for a
/// task.json that is not a draft's. `root` is the canonical checkout root.
pub(super) fn draft_directory(root: &Path, input: &str) -> crate::Result<PathBuf> {
    task_directory(root, input).ok_or_else(|| {
        format!(
            "task-approve needs task.json at {}/ID/task.json",
            drafts_root(root).display()
        )
        .into()
    })
}

/// Directory that holds the task's documents: the drafts-root `ID` directory, else the
/// directory of `input` itself, so a task.json kept elsewhere finds plan.md and spec.md beside it.
pub(super) fn document_directory(root: &Path, input: &str) -> Option<PathBuf> {
    task_directory(root, input).or_else(|| {
        crate::paths::canonicalize(input)
            .ok()?
            .parent()
            .map(Path::to_path_buf)
    })
}

/// Task id of the task at `input`: the draft folder name under the drafts root, else the name of
/// the folder that holds `input`, as record files are named.
pub(super) fn task_id(root: &Path, input: &str) -> Option<String> {
    let folder = document_directory(root, input)?;
    folder.file_name()?.to_str().map(str::to_owned)
}

/// Checkout-relative form of `path` with `/` separators; the input unchanged when outside.
pub(super) fn relative(root: &Path, path: &Path) -> String {
    let root = crate::paths::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let path = crate::paths::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    crate::paths::below(&path, &root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

/// Existing plan.md of the task: the approved path when recorded, else `<task dir>/plan.md`.
pub(super) fn plan_file(root: &Path, task: &Contract, input: &str) -> Option<PathBuf> {
    if let Some(approval) = task.approvals.as_ref().and_then(|a| a.plan.as_ref()) {
        let path = draft_path(root, &approval.path);
        if path.is_file() {
            return Some(path);
        }
    }
    let path = document_directory(root, input)?.join("plan.md");
    path.is_file().then_some(path)
}

/// Existing spec.md of the task: the approved path when recorded, else `<task dir>/spec.md`.
pub(super) fn spec_file(root: &Path, task: &Contract, input: &str) -> Option<PathBuf> {
    if let Some(approval) = task.approvals.as_ref().and_then(|a| a.spec.as_ref()) {
        let path = draft_path(root, &approval.path);
        if path.is_file() {
            return Some(path);
        }
    }
    let path = document_directory(root, input)?.join("spec.md");
    path.is_file().then_some(path)
}

/// Existing intent.md of the task: the approved path when recorded, else `<task dir>/intent.md`.
pub(super) fn intent_file(root: &Path, task: &Contract, input: &str) -> Option<PathBuf> {
    if let Some(approval) = task.approvals.as_ref().and_then(|a| a.intent.as_ref()) {
        let path = draft_path(root, &approval.path);
        if path.is_file() {
            return Some(path);
        }
    }
    let path = document_directory(root, input)?.join("intent.md");
    path.is_file().then_some(path)
}

/// Ids in the first column of the A6 requirements table of the task's intent.md.
pub(super) fn intent_requirements(root: &Path, task: &Contract, input: &str) -> Vec<String> {
    let Some(text) = intent_file(root, task, input).and_then(|p| fs::read_to_string(p).ok()) else {
        return vec![];
    };
    table_rows(section(&text, "A6. Requirements").unwrap_or_default())
        .into_iter()
        .filter_map(|row| row.first().map(|id| id.trim_matches('`').to_owned()))
        .collect()
}

/// P5 test name of each T id of the task's plan.md, as written (no amendment applied).
pub(super) fn plan_test_ids(root: &Path, task: &Contract, input: &str) -> BTreeMap<String, String> {
    plan_file(root, task, input)
        .and_then(|p| fs::read_to_string(p).ok())
        .map(|text| proof(&text, &[]).test_ids)
        .unwrap_or_default()
        .into_iter()
        .map(|(tid, (_, test))| (tid, test))
        .collect()
}

/// Requirement id of each T id of the task's plan.md.
pub(super) fn plan_test_requirements(
    root: &Path,
    task: &Contract,
    input: &str,
) -> BTreeMap<String, String> {
    plan_file(root, task, input)
        .and_then(|p| fs::read_to_string(p).ok())
        .map(|text| proof(&text, &[]).test_ids)
        .unwrap_or_default()
        .into_iter()
        .map(|(tid, (id, _))| (tid, id))
        .collect()
}

fn heading(line: &str) -> Option<(usize, &str)> {
    let level = line.chars().take_while(|c| *c == '#').count();
    let rest = line[level..].strip_prefix(' ')?;
    (level > 0).then_some((level, rest.trim()))
}

/// Section outside fenced examples or HTML comments.
fn section<'a>(text: &'a str, title: &str) -> Option<Vec<&'a str>> {
    let mut fence = None;
    let mut comment = false;
    let mut found = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if comment || (fence.is_none() && trimmed.starts_with("<!--")) {
            comment = !trimmed.contains("-->");
            continue;
        }
        let marker = trimmed.chars().next().filter(|c| matches!(c, '`' | '~'));
        if is_fence(trimmed) && (fence.is_none() || fence == marker) {
            fence = if fence.is_some() { None } else { marker };
            if let Some(lines) = found.as_mut() {
                Vec::push(lines, line);
            }
            continue;
        }
        if fence.is_none() {
            if let Some((level, name)) = heading(trimmed).filter(|(level, _)| *level <= 2) {
                if found.is_some() {
                    break;
                }
                if level == 2 && name == title {
                    found = Some(Vec::new());
                }
                continue;
            }
        }
        if let Some(lines) = found.as_mut() {
            lines.push(line);
        }
    }
    found
}

/// A single fenced block immediately after the P2 Edit paths label.
pub(super) fn plan_paths(text: &str) -> Option<(Vec<String>, Vec<String>)> {
    let section = section(text, "P2. Execution rules")?;
    let mut inside = false;
    let start = section.iter().position(|line| {
        if is_fence(line) {
            inside = !inside;
            false
        } else {
            !inside && line.trim().starts_with("**Edit paths:**")
        }
    })? + 1;
    let mut lines = section[start..]
        .iter()
        .copied()
        .skip_while(|line| line.trim().is_empty());
    let opener = lines.next()?.trim();
    if !is_fence(opener) {
        return None;
    }
    let marker = &opener[..3];
    let mut paths = Vec::new();
    for line in lines {
        if line.trim() == marker {
            return Some(edit_paths(&paths));
        }
        paths.push(line);
    }
    None
}

/// Entries of an Edit paths section and the entries refused as unsafe (absolute or `..`).
///
/// Each nonblank line is one entry after removing a bullet marker and backticks; the first
/// whitespace-separated token is the path. HTML comments and quoted lines are ignored.
pub(super) fn edit_paths(lines: &[&str]) -> (Vec<String>, Vec<String>) {
    let (mut ok, mut bad) = (vec![], vec![]);
    for line in lines {
        let line = line.trim();
        if line.is_empty() || line.starts_with("<!--") || line.starts_with('>') {
            continue;
        }
        let line = line
            .strip_prefix("- ")
            .or_else(|| line.strip_prefix("* "))
            .unwrap_or(line);
        let token = line
            .trim()
            .trim_matches('`')
            .split_whitespace()
            .next()
            .unwrap_or("")
            .trim_matches('`');
        let token = token.strip_prefix("./").unwrap_or(token);
        if token.is_empty() {
            continue;
        }
        if token.starts_with('/') || token.split('/').any(|part| part == "..") {
            bad.push(token.to_owned());
        } else if !ok.iter().any(|p| p == token) {
            ok.push(token.to_owned());
        }
    }
    (ok, bad)
}

/// Whether `path` equals an entry or lies under an entry that ends with `/`.
pub(super) fn covered(entries: &[String], path: &str) -> bool {
    entries
        .iter()
        .any(|e| e == path || (e.ends_with('/') && path.starts_with(e.as_str())))
}

/// Result of a scope check: gaps for paths outside the edit paths, and the paths exempted
/// because they were already changed when the task began and still hold those bytes.
#[derive(Debug, Default, PartialEq)]
pub(super) struct ScopeCheck {
    pub gaps: Vec<String>,
    pub preexisting_unchanged: Vec<String>,
}

/// Check changed paths against the edit paths.
///
/// A path in `preexisting` (path to the Git blob hash recorded at task-init) is exempt only while
/// its current blob hash still equals the recorded one; a file the task edited counts again.
pub(super) fn outside_scope<'a>(
    root: &Path,
    entries: &[String],
    changed: impl IntoIterator<Item = &'a String>,
    preexisting: &BTreeMap<String, String>,
) -> ScopeCheck {
    let mut check = ScopeCheck::default();
    for p in changed {
        if let Some(recorded) = preexisting.get(p.as_str()) {
            if &current_blob(root, p) == recorded {
                check.preexisting_unchanged.push(p.clone());
                continue;
            }
        }
        if !covered(entries, p) {
            check
                .gaps
                .push(format!("changed outside plan edit paths: {p}"));
        }
    }
    check
}

/// Cells of every table row in `lines`; the header and separator rows are included as cells.
pub(super) fn table_rows<'a>(lines: impl IntoIterator<Item = &'a str>) -> Vec<Vec<String>> {
    lines
        .into_iter()
        .map(str::trim)
        .filter(|l| l.starts_with('|'))
        .map(|l| {
            l.trim_matches('|')
                .split('|')
                .map(|c| c.trim().trim_matches('`').trim().to_owned())
                .collect()
        })
        .collect()
}

/// Whether some row names `id` in its first cell and a nonempty test name in its second.
pub(super) fn has_row(rows: &[Vec<String>], id: &str) -> bool {
    rows.iter()
        .any(|r| r.first().is_some_and(|c| c == id) && r.get(1).is_some_and(|c| !c.is_empty()))
}

/// Whether `line` opens or closes a fenced code block.
fn is_fence(line: &str) -> bool {
    let line = line.trim_start();
    line.starts_with("```") || line.starts_with("~~~")
}

/// The lines of `lines` outside fenced code blocks; the fence lines themselves are dropped.
pub(super) fn unfenced<'a>(lines: impl IntoIterator<Item = &'a str>) -> Vec<&'a str> {
    let mut inside = false;
    let mut out = vec![];
    for line in lines {
        if is_fence(line) {
            inside = !inside;
        } else if !inside {
            out.push(line);
        }
    }
    out
}

/// Data rows of the first table in `lines`: fenced lines, the header row and separator rows are
/// skipped.
pub(super) fn data_rows<'a>(lines: impl IntoIterator<Item = &'a str>) -> Vec<Vec<String>> {
    let separator = |row: &Vec<String>| {
        !row.is_empty()
            && row
                .iter()
                .all(|c| !c.is_empty() && c.chars().all(|x| matches!(x, '-' | ':' | ' ')))
    };
    unfenced(lines)
        .into_iter()
        .map(str::trim)
        .filter_map(|line| line.strip_prefix('|')?.strip_suffix('|'))
        .map(|line| {
            let mut escaped = false;
            line.split(|c| {
                let separator = c == '|' && !escaped;
                escaped = c == '\\' && !escaped;
                separator
            })
            .map(|cell| cell.trim().to_owned())
            .collect::<Vec<_>>()
        })
        .skip(1)
        .filter(|row| !separator(row))
        .collect()
}

#[derive(Debug, PartialEq)]
pub(super) struct SpecRequirement {
    pub id: String,
    pub outcome: String,
    pub verification: String,
}

pub(super) fn spec_requirements(text: &str) -> (Vec<SpecRequirement>, Vec<String>) {
    let Some(lines) = section(text, "S2. Requirements") else {
        return (
            Vec::new(),
            vec!["spec.md has no S2. Requirements section".into()],
        );
    };
    let mut requirements = Vec::<SpecRequirement>::new();
    let mut gaps = Vec::new();
    for row in data_rows(lines) {
        let [id, _, outcome, verification] = row.as_slice() else {
            gaps.push("spec.md S2 row must have four cells".into());
            continue;
        };
        let id = id.trim_matches('`');
        if id.starts_with("~~") {
            continue;
        }
        if id.is_empty() || outcome.is_empty() || verification.is_empty() {
            gaps.push("spec.md S2 row needs an ID, outcome and verification".into());
        } else if requirements.iter().any(|existing| existing.id == id) {
            gaps.push(format!("spec.md S2 repeats requirement {id}"));
        } else {
            requirements.push(SpecRequirement {
                id: id.to_owned(),
                outcome: outcome.split_whitespace().collect::<Vec<_>>().join(" "),
                verification: verification.clone(),
            });
        }
    }
    (requirements, gaps)
}

/// A plan-level Red exception: the marker that starts the expected-failure cell of a P5 row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Exception {
    /// `cannot-fail-first — reason`: Red cannot be obtained; a review step proves the row.
    CannotFailFirst(String),
    /// `already-satisfied — evidence`: unchanged code meets the requirement; a green baseline run
    /// recorded with `task-red` proves it.
    AlreadySatisfied(String),
}

/// Middle of the gap for a P5 test cell that is empty, has several words, starts with `-` or is
/// a T id: `{id}: plan.md P5 {tid}` stands before it and the quoted cell after it.
pub(super) const P5_TEST_NAME_GAP: &str = " must name one registered test, not ";

const CANNOT_FAIL_FIRST: &str = "cannot-fail-first";
const ALREADY_SATISFIED: &str = "already-satisfied";

/// The marker of a P5 expected-failure cell: None when its first word is neither marker,
/// `Some(Err(marker))` when the marker has no reason (the rest must start with `—` or `-` and hold
/// text after it), else the exception.
fn exception_marker(cell: &str) -> Option<std::result::Result<Exception, &'static str>> {
    let cell = cell.trim();
    let first = cell.split_whitespace().next()?;
    let marker = [CANNOT_FAIL_FIRST, ALREADY_SATISFIED]
        .into_iter()
        .find(|m| *m == first)?;
    let rest = cell[first.len()..].trim();
    let reason = rest
        .strip_prefix('—')
        .or_else(|| rest.strip_prefix('-'))
        .map(str::trim)
        .filter(|reason| !reason.is_empty());
    Some(match (marker, reason) {
        (_, None) => Err(marker),
        (CANNOT_FAIL_FIRST, Some(r)) => Ok(Exception::CannotFailFirst(r.to_owned())),
        (_, Some(r)) => Ok(Exception::AlreadySatisfied(r.to_owned())),
    })
}

#[derive(Debug, Default)]
pub(super) struct Proof {
    pub tested: BTreeMap<String, Vec<String>>,
    pub waived: BTreeMap<String, String>,
    /// Plan-level Red exceptions keyed by (requirement id, test name).
    pub exceptions: BTreeMap<(String, String), Exception>,
    /// Requirement id and test name of each T id of P5.
    pub test_ids: BTreeMap<String, (String, String)>,
    pub gaps: Vec<String>,
}

fn test_ids(text: &str) -> impl Iterator<Item = &str> {
    text.split([',', ' ', '`']).filter(|id| {
        id.strip_prefix("T-")
            .is_some_and(|number| !number.is_empty() && number.bytes().all(|c| c.is_ascii_digit()))
    })
}

/// Review steps must actually be review steps. The agreed review condition supplies the reason
/// for requirements without executable tests when a standalone contract has no spec.
fn review_steps(text: &str) -> BTreeMap<&str, &str> {
    let mut reviews = BTreeMap::new();
    let mut step = None;
    let mut is_review = false;
    for line in unfenced(section(text, "P6. Steps").unwrap_or_default()) {
        if let Some((3, heading)) = heading(line.trim()) {
            step = heading.split_whitespace().next();
            is_review = false;
        } else if let Some(kind) = line.trim().strip_prefix("- **Type:**") {
            is_review = kind.trim().trim_matches('`') == "review";
        } else if let (Some(id), Some(condition)) = (
            step.filter(|_| is_review),
            line.trim().strip_prefix("- **Done when:**"),
        ) {
            if !condition.trim().is_empty() {
                reviews.insert(id, condition.trim());
            }
        }
    }
    reviews
}

/// Cells of every table row of the P5 section as [`table_rows`] returns them; empty without one.
pub(super) fn p5_rows(text: &str) -> Vec<Vec<String>> {
    table_rows(section(text, "P5. Red tests").unwrap_or_default())
}

/// Paths on the `Files` line of every P6 step whose `Type` is one of `types`. A `Files` line reads
/// "`path` (create|edit|delete), …": backticks and the bracketed action are stripped, `none` is
/// ignored.
fn step_files(text: &str, types: &[&str]) -> Vec<String> {
    let mut out: Vec<String> = vec![];
    let mut kind = String::new();
    for line in unfenced(section(text, "P6. Steps").unwrap_or_default()) {
        let line = line.trim();
        if let Some((3, _)) = heading(line) {
            kind.clear();
        } else if let Some(value) = line.strip_prefix("- **Type:**") {
            kind = value.trim().trim_matches('`').to_owned();
        } else if let Some(files) = line.strip_prefix("- **Files:**") {
            if !types.contains(&kind.as_str()) {
                continue;
            }
            for item in files.split(',') {
                let item = item.split('(').next().unwrap_or_default();
                let path = item.trim().trim_matches('`').trim();
                if !path.is_empty() && path != "none" && !out.iter().any(|p| p == path) {
                    out.push(path.to_owned());
                }
            }
        }
    }
    out
}

/// Files of the P6 steps of type `setup`: they may differ from the baseline when Red is recorded.
pub(super) fn setup_files(text: &str) -> Vec<String> {
    step_files(text, &["setup"])
}

/// Files of the P6 steps of type `test` or `red-gate`: the test code a Red record binds.
pub(super) fn test_step_files(text: &str) -> Vec<String> {
    step_files(text, &["test", "red-gate"])
}

/// Derive executable proof from P5 and reviewed-only proof from P4/P6, checked against S2.
pub(super) fn proof(text: &str, requirements: &[SpecRequirement]) -> Proof {
    let mut proof = Proof::default();
    let mut targets = BTreeMap::new();
    for row in section(text, "P5. Red tests")
        .map(data_rows)
        .unwrap_or_default()
    {
        let [tid, id, test, expected] = row.as_slice() else {
            proof
                .gaps
                .push("plan.md P5 row must have four cells".into());
            continue;
        };
        let tid = tid.trim_matches('`');
        let id = id.trim_matches('`');
        let test = test.trim_matches('`').trim();
        if test_ids(tid).next() != Some(tid) || id.is_empty() {
            proof
                .gaps
                .push("plan.md P5 row needs a T-n and requirement ID".into());
            continue;
        }
        if test.is_empty()
            || test.split_whitespace().count() != 1
            || test.starts_with('-')
            || test_ids(test).next() == Some(test)
        {
            proof
                .gaps
                .push(format!("{id}: plan.md P5 {tid}{P5_TEST_NAME_GAP}'{test}'"));
            continue;
        }
        if expected.is_empty() {
            proof
                .gaps
                .push(format!("{id}: plan.md P5 {tid} has no expected failure"));
            continue;
        }
        if targets
            .insert((id.to_owned(), tid.to_owned()), test.to_owned())
            .is_some()
        {
            proof.gaps.push(format!("{id}: plan.md P5 repeats {tid}"));
        }
        proof
            .test_ids
            .insert(tid.to_owned(), (id.to_owned(), test.to_owned()));
        // A marker without a reason is a gap, and the row is otherwise unmarked.
        match exception_marker(expected) {
            Some(Ok(exception)) => {
                proof
                    .exceptions
                    .insert((id.to_owned(), test.to_owned()), exception);
            }
            Some(Err(marker)) => proof.gaps.push(format!("{id}: {marker} needs a reason")),
            None => {}
        }
    }
    let reviews = review_steps(text);
    let mut seen = std::collections::BTreeSet::new();
    for row in section(text, "P4. Traceability")
        .map(data_rows)
        .unwrap_or_default()
    {
        let [id, tests, _, verified_in] = row.as_slice() else {
            proof
                .gaps
                .push("plan.md P4 row must have four cells".into());
            continue;
        };
        if id.is_empty() || !seen.insert(id.clone()) {
            proof.gaps.push(format!(
                "plan.md P4 has a missing or repeated requirement: {id}"
            ));
            continue;
        }
        let spec = requirements.iter().find(|r| r.id == *id);
        let ids = test_ids(tests).collect::<Vec<_>>();
        let has_red_targets = targets.keys().any(|(requirement, _)| requirement == id);
        if ids.is_empty() {
            if has_red_targets || !matches!(tests.trim(), "" | "—" | "-" | "none" | "N/A") {
                proof
                    .gaps
                    .push(format!("{id}: plan.md P4 test IDs disagree with P5"));
                continue;
            }
            let reason = verified_in
                .split([',', ' ', '`'])
                .find_map(|step| reviews.get(step));
            let spec_reason = spec
                .and_then(|r| r.verification.strip_prefix("review:"))
                .and_then(|value| value.split_once(" — ").or_else(|| value.split_once(" - ")))
                .map(|(_, reason)| reason.trim())
                .filter(|reason| !reason.is_empty());
            if let Some(reason) = reason.filter(|_| spec.is_none() || spec_reason.is_some()) {
                proof
                    .waived
                    .insert(id.clone(), spec_reason.unwrap_or(reason).to_owned());
            } else {
                proof.gaps.push(format!(
                    "{id}: reviewed-only needs an S2 review reason and a P4/P6 review step"
                ));
            }
            continue;
        }
        if let Some(spec) = spec {
            let from_spec = test_ids(&spec.verification).collect::<std::collections::BTreeSet<_>>();
            if ids
                .iter()
                .copied()
                .collect::<std::collections::BTreeSet<_>>()
                != from_spec
            {
                proof
                    .gaps
                    .push(format!("{id}: plan.md P4 test IDs differ from spec.md S2"));
            }
        }
        let names = proof.tested.entry(id.clone()).or_default();
        for tid in ids {
            match targets.remove(&(id.clone(), tid.to_owned())) {
                Some(test) if !names.contains(&test) => names.push(test),
                Some(test) => proof
                    .gaps
                    .push(format!("{id}: plan.md P5 repeats test {test}")),
                None => proof
                    .gaps
                    .push(format!("{id}: plan.md P4 {tid} has no matching P5 row")),
            }
        }
        // A cannot-fail-first row is proved by a review step that P4 names for the requirement.
        let cannot_fail_first = names.iter().any(|test| {
            matches!(
                proof.exceptions.get(&(id.clone(), test.clone())),
                Some(Exception::CannotFailFirst(_))
            )
        });
        let review_step = verified_in
            .split([',', ' ', '`'])
            .any(|step| reviews.contains_key(step));
        if cannot_fail_first && !review_step {
            proof.gaps.push(format!(
                "{id}: cannot-fail-first needs a review step in the plan"
            ));
        }
    }
    for (id, tid) in targets.into_keys() {
        proof
            .gaps
            .push(format!("{id}: plan.md P5 {tid} has no matching P4 row"));
    }
    proof
}

/// All CMake files under `tests/` joined into one text; empty when the directory is absent.
pub(super) fn cmake_corpus(root: &Path) -> String {
    fn walk(dir: &Path, depth: usize, out: &mut String) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        let mut entries: Vec<_> = entries.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            let path = entry.path();
            if kind.is_dir() && depth < 8 {
                walk(&path, depth + 1, out);
            } else if kind.is_file() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name == "CMakeLists.txt" || name.ends_with(".cmake") {
                    if let Ok(text) = fs::read_to_string(&path) {
                        out.push_str(&text);
                        out.push('\n');
                    }
                }
            }
        }
    }
    let mut out = String::new();
    walk(&root.join("tests"), 0, &mut out);
    out
}

/// Whether `name` occurs in `corpus` as a whole token, not inside a longer identifier.
pub(super) fn literal_present(corpus: &str, name: &str) -> bool {
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    corpus.match_indices(name).any(|(at, _)| {
        !corpus[..at].chars().next_back().is_some_and(word)
            && !corpus[at + name.len()..].chars().next().is_some_and(word)
    })
}

/// Digests that bind a plan to the documents it was written from.
///
/// `plan_md` is null when no plan.md applies. `approvals` is a sha256 of the canonical approval
/// records loaded from the record file (`contract::approvals_file`), null when there are none.
pub(super) fn bound(root: &Path, task: &Contract, input: &str) -> Value {
    let absolute = crate::paths::canonicalize(input).unwrap_or_else(|_| PathBuf::from(input));
    let approvals = task.approvals.as_ref().and_then(|a| {
        serde_json::to_vec(&serde_json::to_value(a).ok()?)
            .ok()
            .map(|bytes| lower_hex(Sha256::digest(bytes)))
    });
    let mut bound = json!({
        "task_json": file_digest(root, &absolute.to_string_lossy()),
        "plan_md": plan_file(root, task, input).and_then(|p| file_digest(root, &p.to_string_lossy())),
        "approvals": approvals,
        "red_baseline": companion_digest(root, input, "red-baseline.md"),
        "deviations": companion_digest(root, input, "deviations.md"),
    });
    // Written only while the task has an amendment, so a plan frozen before still matches.
    if let Some(digest) = super::amendment::digest(root, input) {
        bound["amendments"] = json!(digest);
    }
    bound
}

/// Parsed Edit paths of the task's plan.md, or None when no plan.md applies or has no section.
fn companion_digest(root: &Path, input: &str, name: &str) -> Option<String> {
    let path = task_directory(root, input)?.join(name);
    file_digest(root, path.to_str()?)
}

/// Effective Edit paths: the plan's P2 paths plus the `added_paths` of every active amendment.
pub(super) fn plan_edit_paths(root: &Path, task: &Contract, input: &str) -> Option<Vec<String>> {
    let text = fs::read_to_string(plan_file(root, task, input)?).ok()?;
    let mut paths = plan_paths(&text)
        .filter(|(ok, bad)| !ok.is_empty() && bad.is_empty())
        .map(|(ok, _)| ok)?;
    for added in super::amendment::active(root, input)
        .into_iter()
        .flat_map(|a| a.added_paths)
    {
        if !paths.contains(&added) {
            paths.push(added);
        }
    }
    Some(paths)
}

/// Front matter of a task document: the lines between the first two `---` lines at the very
/// start of `text`. None when the text does not start with `---` or the block is not closed.
pub(super) fn front_matter(text: &str) -> Option<&str> {
    let rest = text
        .strip_prefix("---\n")
        .or_else(|| text.strip_prefix("---\r\n"))?;
    let mut offset = 0;
    for line in rest.split_inclusive('\n') {
        if line.trim_end_matches(['\r', '\n']) == "---" {
            return Some(&rest[..offset]);
        }
        offset += line.len();
    }
    None
}

/// Value of the top-level front matter `key` by a one-line scan: the text after `key:` with a
/// trailing `#` comment, surrounding blanks and quotes removed. None when the key is absent.
pub(super) fn front_matter_value<'a>(front: &'a str, key: &str) -> Option<&'a str> {
    front.lines().find_map(|line| {
        let value = line.strip_prefix(key)?.strip_prefix(':')?;
        let value = value.split_once(" #").map_or(value, |(v, _)| v);
        Some(value.trim().trim_matches(['"', '\'']))
    })
}

/// The later stage a document declares by its front matter: `spec` for a `spec_id:` key, `plan`
/// for a `plan_id:` key (the authoring templates carry them; the intent template neither).
pub fn declared_draft_kind(text: &str) -> Option<&'static str> {
    let front = front_matter(text)?;
    front.lines().find_map(|line| {
        let line = line.trim_start();
        if line.starts_with("spec_id:") {
            Some("spec")
        } else if line.starts_with("plan_id:") {
            Some("plan")
        } else {
            None
        }
    })
}

/// Open questions of a document: the larger of the front matter's `open_questions` count (digits
/// after the key; none means 0) and the number of `- **ID** [OPEN]` entries outside `<!-- -->`
/// comments (`OPEN` in any case, with spaces or tabs inside the brackets), with the ids of those
/// entries in document order.
pub(super) fn open_questions(text: &str) -> (usize, Vec<String>) {
    let declared = front_matter(text)
        .and_then(|front| front_matter_value(front, "open_questions"))
        .map(|value| {
            value
                .chars()
                .take_while(char::is_ascii_digit)
                .collect::<String>()
        })
        .and_then(|digits| digits.parse::<usize>().ok())
        .unwrap_or(0);
    // Drop closed comments; an unclosed `<!--` hides nothing.
    let mut visible = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find("<!--") {
        let Some(end) = rest[start + 4..].find("-->") else {
            break;
        };
        visible.push_str(&rest[..start]);
        rest = &rest[start + 4 + end + 3..];
    }
    visible.push_str(rest);
    let entry = regex::Regex::new(r"(?m)^- \*\*([A-Z]{2,3}-\d+)\*\* \[[ \t]*(?i:open)[ \t]*\]")
        .expect("valid regex");
    let ids: Vec<String> = entry
        .captures_iter(&visible)
        .map(|c| c[1].to_owned())
        .collect();
    (declared.max(ids.len()), ids)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn front_matter_reading_follows_the_templates() {
        let text = "---\nspec_id: X   # same id\nstage: approved   # draft | approved\nopen_questions: 2   # count\n---\n# Spec\n";
        let front = front_matter(text).unwrap();
        assert_eq!(front_matter_value(front, "stage"), Some("approved"));
        assert_eq!(declared_draft_kind(text), Some("spec"));
        assert_eq!(open_questions(text), (2, vec![]));
        assert_eq!(declared_draft_kind("# no front matter\nspec_id: X\n"), None);
        assert_eq!(declared_draft_kind("---\nspec_id: X\n"), None);
        let body = "# Plan\n<!--\n- **POQ-9** [OPEN] example\n-->\n- **POQ-1** [OPEN] a\n- **POQ-2** [CLOSED] b\n";
        assert_eq!(open_questions(body), (1, vec!["POQ-1".to_owned()]));
        assert_eq!(open_questions("---\nopen_questions: x\n---\n"), (0, vec![]));
    }

    #[test]
    fn open_question_is_found_in_any_case_and_with_inner_spaces() {
        let body = "- **OQ-1** [ OPEN ] a\n- **OQ-2** [open] b\n- **OQ-3** [ Open] c\n- **OQ-4** [RESOLVED] d\n- **OQ-5** [opened] e\n";
        assert_eq!(
            open_questions(body),
            (3, vec!["OQ-1".into(), "OQ-2".into(), "OQ-3".into()])
        );
    }

    #[test]
    fn plan_binding_of_an_old_approval_is_unchanged() {
        let old = json!({
            "schema_version": 1, "kind": "change", "baseline": "HEAD", "profiles": ["fast"],
            "requirements": [], "decisions": {}, "unresolved": [], "review_scopes": [],
            "approvals": {"intent": {"path": "T/intent.md", "digest": "0".repeat(40),
                "approver_ref": "engineer", "prerequisites": [], "decision": "approved"}}
        });
        let task: Contract = serde_json::from_value(old).unwrap();
        let before = bound(Path::new("."), &task, "missing/task.json")["approvals"].clone();
        assert!(before.is_string(), "{before}");
        let saved = serde_json::to_vec(&task).unwrap();
        let again: Contract = serde_json::from_slice(&saved).unwrap();
        let after = bound(Path::new("."), &again, "missing/task.json")["approvals"].clone();
        assert_eq!(before, after);
        let record = &serde_json::from_slice::<Value>(&saved).unwrap()["approvals"]["intent"];
        assert!(record.get("authority").is_none(), "{record}");
        assert!(record.get("provenance").is_none(), "{record}");
        assert!(record.get("selection_digest").is_none(), "{record}");
    }

    #[test]
    fn edit_paths_accept_bullets_backticks_and_reject_escapes() {
        let text = "# P\n## P2. Execution rules\n**Edit paths:**\n```\n- `src/a.c`\n* ./include/\nplain/file.h trailing words\n- ../x\n- /abs\n```\n## P5. Red tests\n- not/a/path\n";
        let (ok, bad) = plan_paths(text).unwrap();
        assert_eq!(ok, ["src/a.c", "include/", "plain/file.h"]);
        assert_eq!(bad, ["../x", "/abs"]);
        assert!(section(text, "Missing").is_none());
        assert!(section("### Edit paths\n", "Edit paths").is_none());
    }

    #[test]
    fn directory_prefix_needs_a_trailing_slash() {
        let entries = vec!["src/".to_owned(), "a.c".to_owned()];
        assert!(covered(&entries, "src/x/y.c"));
        assert!(covered(&entries, "a.c"));
        assert!(!covered(&entries, "srcx/y.c"));
        assert!(!covered(&entries, "a.c.orig"));
        let changed = vec!["a.c".to_owned(), "b.c".to_owned()];
        let none = BTreeMap::new();
        assert_eq!(
            outside_scope(Path::new("."), &entries, &changed, &none).gaps,
            ["changed outside plan edit paths: b.c"]
        );
    }

    #[test]
    fn table_rows_need_the_id_and_a_test_name() {
        let rows = table_rows(["| ID | Test |", "|---|---|", "| R1 | `t_a` |", "| R2 |  |"]);
        assert!(has_row(&rows, "R1"));
        assert!(!has_row(&rows, "R2"));
        assert!(!has_row(&rows, "R3"));
    }

    #[test]
    fn portable_scope_and_proof_use_existing_template_sections() {
        let plan = concat!(
            "## P2. Execution rules\n**Edit paths:**\n```\nsrc/\ninclude/app.h\n```\n",
            "## P4. Traceability\n| SR | T ids | Implemented in | Verified in |\n",
            "|---|---|---|---|\n| SR-1 | T-2, T-1 | ST-1 | ST-1 |\n| SR-2 | — | — | ST-2 |\n",
            "## P5. Red tests\n| T | SR | Test target / command | Expected failure |\n",
            "|---|---|---|---|\n| T-1 | SR-1 | `test_a` | fails |\n",
            "| T-2 | SR-1 | `test_b` | fails |\n",
            "## P6. Steps\n### ST-2 — Independent review\n- **Type:** review\n",
            "- **Done when:** Ownership inspected.\n",
        );
        let spec = concat!(
            "## S2. Requirements\n| SR | Derived from | Requirement | Verification |\n",
            "|---|---|---|---|\n| SR-1 | R-1 | Observable outcome. | T-1, T-2 |\n",
            "| SR-2 | R-2 | Contract unchanged. | review: reviewer — inspection required |\n",
        );
        let (reqs, gaps) = spec_requirements(spec);
        assert!(gaps.is_empty());
        assert_eq!(reqs[0].outcome, "Observable outcome.");
        let p = proof(plan, &reqs);
        assert!(p.gaps.is_empty(), "{:?}", p.gaps);
        assert_eq!(p.tested["SR-1"], ["test_b", "test_a"]);
        assert_eq!(p.waived["SR-2"], "inspection required");
        assert_eq!(plan_paths(plan).unwrap().0, ["src/", "include/app.h"]);
        assert!(proof(&plan.replace("`test_a`", "`ctest -R test_a`"), &reqs)
            .gaps
            .iter()
            .any(|g| g.contains("one registered test")));
        assert!(
            !proof(&plan.replace("**Type:** review", "**Type:** code"), &reqs)
                .waived
                .contains_key("SR-2")
        );
        assert!(!proof(&plan.replace("| T-1 | SR-1", "| T-1 | SR-2"), &reqs)
            .gaps
            .is_empty());
    }

    #[test]
    fn old_or_malformed_scope_does_not_grant_paths() {
        assert!(plan_paths("## Edit paths\n- src/\n").is_none());
        assert!(plan_paths("## P2. Execution rules\n**Edit paths:**\n```\nsrc/").is_none());
        let (_, invalid) =
            plan_paths("## P2. Execution rules\n**Edit paths:**\n```\n../src/\n```").unwrap();
        assert_eq!(invalid, ["../src/"]);
    }

    #[test]
    fn literal_match_is_a_whole_token() {
        let corpus = "add_test(NAME foo_bar COMMAND x)\nset(t \"baz\")";
        assert!(literal_present(corpus, "foo_bar"));
        assert!(literal_present(corpus, "baz"));
        assert!(!literal_present(corpus, "foo"));
        assert!(!literal_present(corpus, "bar"));
    }
}
