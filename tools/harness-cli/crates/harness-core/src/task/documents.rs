//! Task documents beside task.json: plan.md sections, red-baseline.md, digests and CMake names.
//!
//! plan.md carries three machine-read sections and is the only source of proof decisions.
//! `## Edit paths` lists the checkout-relative files or `DIR/` prefixes the task may change.
//! `## Red targets` is a table `Requirement | CTest test | Expected failure`, one row per
//! requirement-test pair; the test cell is exactly one registered CTest name. `## Reviewed-only
//! exceptions` is a table `Requirement | Reason`, one row per waived requirement. A requirement
//! named in Red targets is `tested`; one named in the exceptions is `reviewed_only`. Result data
//! never goes in plan.md: observed red results live in `red-baseline.md` (`requirement ID | test
//! name | observed result | run ID or iteration report path | failing case`), which is evidence,
//! not an approval artifact, so recording it never stales the plan approval. `task-assess` reads
//! the named run's JUnit report and refuses a row whose run does not show the test failed.
//!
//! spec.md owns each requirement's ID (`### ID` under `## Requirements`) and outcome (the body).
//!
//! plan.md is located at `approvals.plan.path` when recorded, else `<task dir>/plan.md`, where the
//! task dir is the directory of task.json (`<drafts root>/ID` for a task kept there; the drafts
//! root is `<runtime dir>/tasks`, see `drafts_root`, and approval paths are relative to it). Evaluating
//! a task contract requires it; operations that read no contract never look for it. spec.md is
//! located the same way from `approvals.spec.path`.

use super::contract::{current_blob, file_digest, Contract};
use crate::evidence::lower_hex;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

/// Where task drafts live: `<runtime dir>/tasks`, which is `<git-dir>/harness/tasks` for a
/// repository that opts into worktree-private state (one folder per worktree) and
/// `.harness/tasks` otherwise.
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
    let drafts = fs::canonicalize(&drafts).unwrap_or(drafts);
    let path = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    match path.strip_prefix(&drafts) {
        Ok(inside) => inside.to_string_lossy().replace('\\', "/"),
        Err(_) => relative(root, &path),
    }
}

/// Task folders under `.harness/tasks` of the checkout that the drafts root no longer reads.
/// Empty when both locations are the same directory.
pub(crate) fn legacy_drafts(root: &Path) -> Vec<PathBuf> {
    let legacy = root.join(".harness/tasks");
    let same = |a: &Path, b: &Path| match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => a == b,
    };
    if same(&legacy, &drafts_root(root)) {
        return vec![];
    }
    let mut found: Vec<PathBuf> = fs::read_dir(&legacy)
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.join("task.json").is_file())
        .collect();
    found.sort();
    found
}

/// Gaps that name each task folder still left in the legacy draft location.
pub(crate) fn legacy_gaps(root: &Path) -> Vec<String> {
    legacy_drafts(root)
        .iter()
        .map(|path| {
            format!(
                "legacy draft location: {}; run task-migrate-drafts",
                path.display()
            )
        })
        .collect()
}

/// Directory of `input` when it is `<drafts root>/ID/task.json`; None for any other location.
pub(super) fn task_directory(root: &Path, input: &str) -> Option<PathBuf> {
    let tasks = drafts_root(root);
    let tasks = fs::canonicalize(&tasks).unwrap_or(tasks);
    let input = fs::canonicalize(input).ok()?;
    let parent = input.parent()?;
    (parent.parent() == Some(tasks.as_path())).then(|| parent.to_path_buf())
}

/// Directory that holds the task's documents: the `.harness/tasks/ID` directory, else the
/// directory of `input` itself, so a task.json kept elsewhere finds plan.md and spec.md beside it.
fn document_directory(root: &Path, input: &str) -> Option<PathBuf> {
    task_directory(root, input).or_else(|| {
        fs::canonicalize(input)
            .ok()?
            .parent()
            .map(Path::to_path_buf)
    })
}

/// Checkout-relative form of `path` with `/` separators; the input unchanged when outside.
pub(super) fn relative(root: &Path, path: &Path) -> String {
    let root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let path = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    path.strip_prefix(&root)
        .unwrap_or(&path)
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

/// Lines of `## TITLE` up to the next level-1 or level-2 heading; None without the heading.
pub(super) fn section<'a>(text: &'a str, title: &str) -> Option<Vec<&'a str>> {
    let mut lines = text.lines();
    lines.find(|l| {
        l.trim()
            .strip_prefix("##")
            .is_some_and(|t| !t.starts_with('#') && t.trim().eq_ignore_ascii_case(title))
    })?;
    Some(
        lines
            .take_while(|l| !(l.starts_with("# ") || l.starts_with("## ")))
            .collect(),
    )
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

/// Check changed paths against the edit paths. Harness state under `.harness/` is never scope.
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
        if p.starts_with(".harness/") {
            continue;
        }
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
    table_rows(unfenced(lines))
        .into_iter()
        .skip(1)
        .filter(|row| !separator(row))
        .collect()
}

/// One requirement of spec.md: ID, whitespace-normalized outcome body and the plan-level key
/// lines found in that body.
#[derive(Debug, PartialEq)]
pub(super) struct SpecRequirement {
    pub id: String,
    pub outcome: String,
    pub keys: Vec<String>,
}

/// Keys that belong to plan.md or task.json and must not appear in a spec requirement body.
const PLAN_KEYS: [&str; 6] = [
    "tests",
    "verification",
    "exception_reason",
    "evidence_required",
    "coverage_paths",
    "coverage_mode",
];

/// Markdown heading level and title of `line`, or None when it is not a heading.
fn heading(line: &str) -> Option<(usize, &str)> {
    let level = line.chars().take_while(|c| *c == '#').count();
    let rest = line[level..].strip_prefix(' ')?;
    (level > 0).then_some((level, rest.trim()))
}

/// The `### ID` sections under `## Requirements` of a spec.md; headings inside fenced blocks are
/// ignored. None when the text has no Requirements section.
pub(super) fn spec_requirements(text: &str) -> Option<Vec<SpecRequirement>> {
    let mut inside_fence = false;
    let mut in_requirements = None::<bool>;
    let mut out: Vec<SpecRequirement> = vec![];
    let mut body: Vec<&str> = vec![];
    // Store the collected body on the open requirement. An empty body leaves the defaults, so a
    // repeated flush never overwrites a finished requirement.
    let flush = |out: &mut Vec<SpecRequirement>, body: &mut Vec<&str>| {
        if let Some(last) = out.last_mut().filter(|_| !body.is_empty()) {
            last.outcome = body
                .join(" ")
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            last.keys = body
                .iter()
                .filter_map(|l| {
                    let l = l.trim();
                    let l = l
                        .strip_prefix("- ")
                        .or_else(|| l.strip_prefix("* "))
                        .unwrap_or(l);
                    PLAN_KEYS
                        .iter()
                        .find(|k| {
                            l.strip_prefix(**k)
                                .is_some_and(|rest| rest.trim_start().starts_with(':'))
                        })
                        .map(|k| (*k).to_owned())
                })
                .collect();
        }
        body.clear();
    };
    for line in text.lines() {
        if is_fence(line) {
            inside_fence = !inside_fence;
            if in_requirements == Some(true) {
                body.push(line);
            }
            continue;
        }
        if !inside_fence {
            if let Some((level, title)) = heading(line) {
                if level <= 2 {
                    flush(&mut out, &mut body);
                    in_requirements = match in_requirements {
                        None if level == 2 && title.eq_ignore_ascii_case("Requirements") => {
                            Some(true)
                        }
                        None => None,
                        Some(_) => Some(false),
                    };
                    continue;
                }
                if in_requirements == Some(true) && level == 3 {
                    flush(&mut out, &mut body);
                    if !title.is_empty() {
                        out.push(SpecRequirement {
                            id: title.to_owned(),
                            outcome: String::new(),
                            keys: vec![],
                        });
                    }
                    continue;
                }
            }
        }
        if in_requirements == Some(true) && !out.is_empty() {
            body.push(line);
        }
    }
    flush(&mut out, &mut body);
    in_requirements.map(|_| out)
}

/// Requirement-to-proof decisions read from plan.md, with the gaps that need no ID set.
#[derive(Debug, Default)]
pub(super) struct Proof {
    /// Requirement ID to its CTest names in row order. An ID with an unusable row maps to fewer
    /// names (possibly none) but is still tested.
    pub tested: BTreeMap<String, Vec<String>>,
    /// Requirement ID to its reviewed-only reason.
    pub waived: BTreeMap<String, String>,
    pub gaps: Vec<String>,
}

/// Parse `## Red targets` and `## Reviewed-only exceptions` of a plan.md.
///
/// A missing section is an empty table. Gaps cover empty or malformed cells, repeated rows and an
/// ID that appears in both tables; ID-set checks belong to the caller.
pub(super) fn proof(text: &str) -> Proof {
    let mut p = Proof::default();
    for row in section(text, "Red targets")
        .map(data_rows)
        .unwrap_or_default()
    {
        let cell = |i: usize| row.get(i).map(String::as_str).unwrap_or("");
        let (id, test, expected) = (cell(0), cell(1), cell(2));
        if id.is_empty() {
            p.gaps
                .push("plan.md Red targets row has no requirement ID".to_owned());
            continue;
        }
        let tests = p.tested.entry(id.to_owned()).or_default();
        if test.is_empty() {
            p.gaps
                .push(format!("{id}: plan.md Red targets row has no test name"));
            continue;
        }
        if test.split_whitespace().count() > 1 {
            p.gaps.push(format!(
                "{id}: plan.md Red targets test must be one CTest name, not '{test}'"
            ));
            continue;
        }
        if expected.is_empty() {
            p.gaps.push(format!(
                "{id}: plan.md Red targets row for {test} has no expected failure"
            ));
        }
        if tests.iter().any(|t| t == test) {
            p.gaps
                .push(format!("{id}: plan.md Red targets repeats test {test}"));
        } else {
            tests.push(test.to_owned());
        }
    }
    for row in section(text, "Reviewed-only exceptions")
        .map(data_rows)
        .unwrap_or_default()
    {
        let cell = |i: usize| row.get(i).map(String::as_str).unwrap_or("");
        let (id, reason) = (cell(0), cell(1));
        if id.is_empty() {
            p.gaps
                .push("plan.md Reviewed-only exceptions row has no requirement ID".to_owned());
        } else if p.waived.contains_key(id) {
            p.gaps.push(format!(
                "{id}: plan.md Reviewed-only exceptions lists {id} twice"
            ));
        } else {
            if reason.is_empty() {
                p.gaps.push(format!(
                    "{id}: plan.md Reviewed-only exceptions reason is empty"
                ));
            }
            p.waived.insert(id.to_owned(), reason.to_owned());
        }
    }
    for id in p.tested.keys().filter(|id| p.waived.contains_key(*id)) {
        p.gaps.push(format!(
            "{id}: plan.md lists {id} in both Red targets and Reviewed-only exceptions; keep one"
        ));
    }
    p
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
/// `plan_md` is null when no plan.md applies. `approvals` is a sha256 of the canonical approvals
/// block, null when task.json has none.
pub(super) fn bound(root: &Path, task: &Contract, input: &str) -> Value {
    let absolute = fs::canonicalize(input).unwrap_or_else(|_| PathBuf::from(input));
    let approvals = task.approvals.as_ref().and_then(|a| {
        serde_json::to_vec(&serde_json::to_value(a).ok()?)
            .ok()
            .map(|bytes| lower_hex(Sha256::digest(bytes)))
    });
    json!({
        "task_json": file_digest(root, &absolute.to_string_lossy()),
        "plan_md": plan_file(root, task, input).and_then(|p| file_digest(root, &p.to_string_lossy())),
        "approvals": approvals,
    })
}

/// Parsed Edit paths of the task's plan.md, or None when no plan.md applies or has no section.
pub(super) fn plan_edit_paths(root: &Path, task: &Contract, input: &str) -> Option<Vec<String>> {
    let text = fs::read_to_string(plan_file(root, task, input)?).ok()?;
    section(&text, "Edit paths").map(|lines| edit_paths(&lines).0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edit_paths_accept_bullets_backticks_and_reject_escapes() {
        let text = "# P\n## Edit paths\n- `src/a.c`\n* ./include/\nplain/file.h trailing words\n<!-- c -->\n- ../x\n- /abs\n## Red targets\n- not/a/path\n";
        let lines = section(text, "edit PATHS").unwrap();
        let (ok, bad) = edit_paths(&lines);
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
        let changed = vec!["a.c".to_owned(), "b.c".to_owned(), ".harness/t".to_owned()];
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

    const RED_HEAD: &str =
        "## Red targets\n\n| Requirement | CTest test | Expected failure |\n|---|---|---|\n";
    const WAIVER_HEAD: &str =
        "## Reviewed-only exceptions\n\n| Requirement | Reason |\n|---|---|\n";

    #[test]
    fn data_rows_skip_header_separator_and_fences() {
        let rows = data_rows([
            "| A | B |",
            "| --- | :-: |",
            "```",
            "| R9 | fenced |",
            "```",
            "| R1 | `t` |",
        ]);
        assert_eq!(rows, vec![vec!["R1".to_owned(), "t".to_owned()]]);
    }

    #[test]
    fn proof_duplicate_rows() {
        let text = format!(
            "{RED_HEAD}| R1 | t_a | x |\n| R1 | t_b | x |\n| R1 | t_a | x |\n{WAIVER_HEAD}| R6 | why |\n| R6 | again |\n"
        );
        let p = proof(&text);
        assert_eq!(p.tested["R1"], ["t_a", "t_b"]);
        assert_eq!(
            p.gaps,
            [
                "R1: plan.md Red targets repeats test t_a",
                "R6: plan.md Reviewed-only exceptions lists R6 twice"
            ]
        );
    }

    #[test]
    fn proof_shared_test_across_ids_is_allowed() {
        let text = format!("{RED_HEAD}| R1 | t_shared | x |\n| R2 | t_shared | y |\n");
        let p = proof(&text);
        assert!(p.gaps.is_empty(), "{:?}", p.gaps);
        assert_eq!(p.tested["R1"], ["t_shared"]);
        assert_eq!(p.tested["R2"], ["t_shared"]);
    }

    #[test]
    fn proof_empty_cells() {
        let text = format!("{RED_HEAD}| R2 |  | x |\n| R3 | t_c |  |\n");
        let p = proof(&text);
        assert_eq!(
            p.gaps,
            [
                "R2: plan.md Red targets row has no test name",
                "R3: plan.md Red targets row for t_c has no expected failure"
            ]
        );
        assert!(p.tested["R2"].is_empty());
    }

    #[test]
    fn proof_test_cell_single_token() {
        let text = format!("{RED_HEAD}| R5 | test_a (minimal C99 run) | x |\n");
        let p = proof(&text);
        assert_eq!(
            p.gaps,
            ["R5: plan.md Red targets test must be one CTest name, not 'test_a (minimal C99 run)'"]
        );
        assert!(p.tested["R5"].is_empty());
    }

    #[test]
    fn proof_tested_and_waived_is_a_gap() {
        let text = format!("{RED_HEAD}| R6 | t | x |\n{WAIVER_HEAD}| R6 | why |\n");
        assert_eq!(
            proof(&text).gaps,
            ["R6: plan.md lists R6 in both Red targets and Reviewed-only exceptions; keep one"]
        );
    }

    #[test]
    fn proof_blank_reason_is_a_gap() {
        let p = proof(&format!("{WAIVER_HEAD}| R6 |   |\n"));
        assert_eq!(
            p.gaps,
            ["R6: plan.md Reviewed-only exceptions reason is empty"]
        );
        assert!(p.waived.contains_key("R6"));
    }

    #[test]
    fn spec_headings_ignore_fences() {
        let text = "# Spec\n\n## Behavior\n\n### R0\nnot a requirement\n\n## Requirements\n\n### R1\n\nFirst   outcome\nline two.\n\n```\n### R9\n```\n\n### R2\n\n- verification: tested\nSecond.\n\n## Unresolved\n\n### R3\n";
        let reqs = spec_requirements(text).unwrap();
        let ids: Vec<_> = reqs.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, ["R1", "R2"]);
        assert_eq!(reqs[0].outcome, "First outcome line two. ``` ### R9 ```");
        assert_eq!(reqs[1].keys, ["verification"]);
        assert!(spec_requirements("# Spec\n## Behavior\n").is_none());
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
