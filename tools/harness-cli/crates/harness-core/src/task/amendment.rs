//! Amendments: a class `3d` deviation entry that the deviation reviewer approved, applied with
//! `task-deviation --entry D-n --apply`, adds edit paths and renames P5 tests without editing
//! `plan.md`. Only `task-deviation` writes `<runtime>/records/amendments/<task id>.json`; the
//! effective edit paths ([`super::documents::plan_edit_paths`]) and test names
//! ([`super::proof::resolve`]) read it through [`active`].

use super::{
    contract::{record_file, write_record, Approvals},
    deviation::{self, Block},
    documents,
};
use crate::{model::Config, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{fs, path::Path};

/// Record kind folder under `<runtime>/records/`.
pub(super) const KIND: &str = "amendments";

/// Release files that no amendment may add.
const RELEASE_FILES: [&str; 3] = ["tools/public-surface.conf", "CHANGELOG.md", ".pubnub.yml"];

/// One rename of a P5 test.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct TestChange {
    pub test_id: String,
    pub from: String,
    pub to: String,
}

/// One applied amendment.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Amendment {
    pub entry: String,
    pub revision: u32,
    pub revision_sha256: String,
    pub added_paths: Vec<String>,
    pub test_changes: Vec<TestChange>,
    pub applied_at: String,
    /// From rules version [`RED_PATH_RULES`]: the plan requirements the entry's `Requirements` line
    /// names, whose Red gate holds [`Amendment::red_paths`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requirements: Vec<String>,
    /// From rules version [`RED_PATH_RULES`]: the added production paths ([`production_path`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub red_paths: Vec<String>,
}

/// Rules version from which an added production path names its plan requirement and waits for
/// that requirement's Red; an amendment of a task below it is recorded and gated as before.
pub(super) const RED_PATH_RULES: u32 = 4;

/// Whether an added path is a production path: one a protected source can match
/// (`approve::protected_coverage_path`, the check a plan's `coverage_paths` meet) that is not a
/// test source the tests role may edit (`hooks::test_source`), so shared support and registration
/// under `tests/` count. Documentation is no protected source; control paths are refused before.
fn production_path(path: &str, c: &Config) -> bool {
    !crate::hooks::test_source(Path::new(path)) && super::approve::protected_coverage_path(path, c)
}

/// Ids of the `Requirements` line, separated by commas, backticks optional; empty for none.
fn named_requirements(block: &Block) -> Vec<String> {
    let value = line_value(block, "Requirements").unwrap_or_default();
    if is_none(value) {
        return vec![];
    }
    value
        .split(',')
        .map(|item| item.trim().trim_matches('`').trim().to_owned())
        .filter(|item| !item.is_empty())
        .collect()
}

/// The amendment record of one task.
#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AmendmentRecord {
    pub amendments: Vec<Amendment>,
}

/// What the amendment record file of a task holds.
pub(super) enum Loaded {
    Absent,
    /// Unreadable or not a record: no amendment counts.
    Invalid,
    Present(AmendmentRecord),
}

/// The one reader of amendment records; fails closed on a file it cannot read.
pub(super) fn load(root: &Path, input: &str) -> Loaded {
    let Some(file) = record_file(root, input, KIND) else {
        return Loaded::Absent;
    };
    match fs::read(&file) {
        Ok(bytes) => match serde_json::from_slice::<AmendmentRecord>(&bytes) {
            Ok(record) => Loaded::Present(record),
            Err(_) => Loaded::Invalid,
        },
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Loaded::Absent,
        Err(_) => Loaded::Invalid,
    }
}

/// Active amendments of the task at `input`, in file order; none for an absent or invalid record.
pub(super) fn active(root: &Path, input: &str) -> Vec<Amendment> {
    match load(root, input) {
        Loaded::Present(record) => record.amendments,
        _ => vec![],
    }
}

/// Gap for an unreadable amendment record.
pub(super) fn gaps(root: &Path, input: &str) -> Vec<String> {
    match load(root, input) {
        Loaded::Invalid => vec![format!(
            "amendment record is invalid: {}; apply the amendments again with task-deviation --apply",
            file_name(root, input)
        )],
        _ => vec![],
    }
}

fn file_name(root: &Path, input: &str) -> String {
    record_file(root, input, KIND)
        .map(|f| f.display().to_string())
        .unwrap_or_default()
}

/// Git blob hash of the amendment record, present only while it holds at least one amendment.
pub(super) fn digest(root: &Path, input: &str) -> Option<String> {
    if active(root, input).is_empty() {
        return None;
    }
    let file = record_file(root, input, KIND)?;
    super::contract::file_digest(root, file.to_str()?)
}

/// Remove the amendment record of the task at `input`. True when one existed.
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

/// Brief rows: one per active amendment with the verdict recorded for its revision, and, when the
/// amendment holds production paths, those paths and the requirements whose Red they wait for.
pub(super) fn summary(root: &Path, input: &str) -> Vec<Value> {
    active(root, input)
        .iter()
        .map(|a| {
            let mut row = json!({"entry": a.entry, "revision": a.revision,
                "added_paths": a.added_paths, "test_changes": a.test_changes,
                "verdict": verdict_of(root, input, a)});
            if !a.red_paths.is_empty() {
                row["requirements"] = json!(a.requirements);
                row["red_paths"] = json!(a.red_paths);
            }
            row
        })
        .collect()
}

fn verdict_of(root: &Path, input: &str, a: &Amendment) -> String {
    deviation::verdict_of_hash(root, input, &a.entry, &a.revision_sha256)
        .unwrap_or_else(|| "none".into())
}

/// Outcome lines: `amendment {entry} r{revision}: adds {paths}; renames {T-id} {from} -> {to};
/// verdict {verdict}`.
pub(super) fn outcome_lines(root: &Path, input: &str) -> Vec<String> {
    active(root, input)
        .iter()
        .map(|a| {
            let mut parts = vec![];
            if !a.added_paths.is_empty() {
                parts.push(format!("adds {}", a.added_paths.join(", ")));
            }
            for t in &a.test_changes {
                parts.push(format!("renames {} {} -> {}", t.test_id, t.from, t.to));
            }
            format!(
                "amendment {} r{}: {}; verdict {}",
                a.entry,
                a.revision,
                parts.join("; "),
                verdict_of(root, input, a)
            )
        })
        .collect()
}

/// Apply the active renames, in file order, to the P5 test name of `test_id`.
pub(super) fn renamed(amendments: &[Amendment], test_id: &str, name: &str) -> String {
    let mut name = name.to_owned();
    for change in amendments.iter().flat_map(|a| a.test_changes.iter()) {
        if change.test_id == test_id && change.from == name {
            name = change.to.clone();
        }
    }
    name
}

/// Value of a `- **Name:**` line of a block, trimmed; None when absent.
fn line_value<'a>(block: &'a Block, name: &str) -> Option<&'a str> {
    let prefix = format!("- **{name}:**");
    block
        .lines
        .iter()
        .find_map(|l| l.trim_start().strip_prefix(&prefix))
        .map(str::trim)
}

fn is_none(value: &str) -> bool {
    value.is_empty() || value.eq_ignore_ascii_case("none")
}

/// Items of `Adds paths`: separated by commas, backticks optional, a trailing `/` means a folder.
fn added_paths(block: &Block) -> Vec<String> {
    let value = line_value(block, "Adds paths").unwrap_or_default();
    if is_none(value) {
        return vec![];
    }
    value
        .split(',')
        .map(|item| item.trim().trim_matches('`').trim().to_owned())
        .filter(|item| !item.is_empty())
        .collect()
}

/// Items of `Test changes`: `T-n from -> to`, separated by `;`, backticks optional. An item that
/// does not have that form is returned with an empty `to` so the caller refuses it.
fn test_changes(block: &Block) -> Vec<TestChange> {
    let value = line_value(block, "Test changes").unwrap_or_default();
    if is_none(value) {
        return vec![];
    }
    value
        .split(';')
        .filter(|item| !item.trim().is_empty())
        .map(|item| {
            let (left, to) = item.split_once("->").unwrap_or((item, ""));
            let mut left = left.trim().splitn(2, char::is_whitespace);
            let test_id = left.next().unwrap_or_default().trim().to_owned();
            let from = left
                .next()
                .unwrap_or_default()
                .trim()
                .trim_matches('`')
                .to_owned();
            TestChange {
                test_id,
                from,
                to: to.trim().trim_matches('`').to_owned(),
            }
        })
        .collect()
}

/// Whether `name` passes the P5 test-name check of `documents::proof`.
fn valid_test_name(name: &str) -> bool {
    !name.is_empty()
        && name.split_whitespace().count() == 1
        && !name.contains('`')
        && !name.starts_with('-')
        && !(name.starts_with("T-") && name[2..].bytes().all(|b| b.is_ascii_digit()))
}

/// Whether a key or value of the block names the verification selection or a Red marker.
fn touches_selection(block: &Block) -> bool {
    block.lines.iter().any(|line| {
        let item = line.trim_start();
        let lower = item.to_ascii_lowercase();
        if lower.contains("cannot-fail-first") || lower.contains("already-satisfied") {
            return true;
        }
        let Some(rest) = item.strip_prefix("- **") else {
            return false;
        };
        let Some((key, _)) = rest.split_once(":**") else {
            return false;
        };
        matches!(
            key.trim().to_ascii_lowercase().as_str(),
            "profiles" | "evidence labels" | "red"
        )
    })
}

/// The added path as it is stored: no leading `./`, no repeated `/`, no `.` component; a trailing
/// `/` (a folder) is kept. The error is why the path is not allowed. Control paths, the runtime
/// folder `.git` and the release files are compared without regard to case. A `\` is read as `/`
/// before any check.
fn judged_path(path: &str, control: &[String]) -> std::result::Result<String, String> {
    let path = &path.replace('\\', "/");
    let (_, bad) = documents::edit_paths(&[path]);
    let parts: Vec<&str> = path
        .split('/')
        .filter(|p| !p.is_empty() && *p != ".")
        .collect();
    if !bad.is_empty() || path.starts_with('/') || parts.is_empty() || parts.contains(&"..") {
        return Err(format!("{path} is absolute or leaves the repository"));
    }
    let mut clean = parts.join("/");
    if path.ends_with('/') {
        clean.push('/');
    }
    let lower = clean.to_ascii_lowercase();
    let as_list = [lower.clone()];
    let control: Vec<String> = control.iter().map(|c| c.to_ascii_lowercase()).collect();
    if parts[0].eq_ignore_ascii_case(".git")
        || control
            .iter()
            .any(|c| documents::covered(&control, &lower) || documents::covered(&as_list, c))
    {
        return Err(format!("{clean} is a control path or contains one"));
    }
    if RELEASE_FILES
        .iter()
        .any(|f| f.eq_ignore_ascii_case(lower.trim_end_matches('/')))
    {
        return Err(format!("{clean} is a release file"));
    }
    Ok(clean)
}

/// `task-deviation --entry D-n --apply | --revoke`.
pub(super) fn run(
    root: &Path,
    c: &Config,
    input: &str,
    entry: &str,
    apply: bool,
    json_output: bool,
) -> Result<i32> {
    let mut record = match load(root, input) {
        Loaded::Present(record) => record,
        Loaded::Absent => AmendmentRecord::default(),
        Loaded::Invalid => {
            return Err(format!(
                "amendment record is invalid: {}; it is not changed",
                file_name(root, input)
            )
            .into())
        }
    };
    if !apply {
        let Some(at) = record.amendments.iter().position(|a| a.entry == entry) else {
            return Err(format!("{entry}: no active amendment").into());
        };
        // A rename that a later amendment builds on is revoked after that one.
        for change in &record.amendments[at].test_changes {
            let later = record.amendments.iter().find(|a| {
                a.entry != entry
                    && a.test_changes
                        .iter()
                        .any(|c| c.test_id == change.test_id && c.from == change.to)
            });
            if let Some(later) = later {
                return Err(format!(
                    "{entry}: revoke {} first: it renames the test this entry renamed",
                    later.entry
                )
                .into());
            }
        }
        let removed = record.amendments.remove(at);
        let task = super::contract::with_records(root, input, super::contract::read(input)?);
        let owners = documents::plan_test_requirements(root, &task, input);
        super::red::rename_entries(
            root,
            input,
            &removed.test_changes,
            &owners,
            Some(&record.amendments),
        )?;
        write_record(root, input, KIND, &serde_json::to_value(&record)?)?;
        deviation::record_revocation(root, input, &removed.entry, removed.revision)?;
        print(json_output, entry, removed.revision, "revoked");
        return Ok(0);
    }
    let block = deviation::newest_block(root, input, entry)?;
    if block.class != "3d" {
        return Err(format!("{entry}: only class 3d entries can be applied").into());
    }
    let Some(verdict) = deviation::approve_for(root, input, &block) else {
        return Err(format!("{entry}: no APPROVE of this revision").into());
    };
    let not_within =
        format!("{entry}: the reviewer did not confirm the change is within the intent's outcome");
    if !verdict.within_intent || verdict.intent_requirements.is_empty() {
        return Err(not_within.into());
    }
    let task = super::contract::with_records(root, input, super::contract::read(input)?);
    let known = documents::intent_requirements(root, &task, input);
    for id in &verdict.intent_requirements {
        let shaped = id
            .strip_prefix("R-")
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
        if !shaped || !known.contains(id) {
            return Err(
                format!("{not_within} ({id} is not a requirement of the approved intent)").into(),
            );
        }
    }
    let selection = fs::read(input)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .and_then(|doc| {
            let rules = super::contract::rules_version(task.approvals.as_ref());
            super::contract::selection_digest(&doc, rules)
        });
    match Approvals::open_stage(task.approvals.as_ref(), root, selection.as_deref()) {
        "intent" => return Err(format!("{entry}: the intent approval is not current").into()),
        "ready" => {}
        _ => return Err(format!("{entry}: the task is not at stage ready").into()),
    }
    let refuse = |reason: String| format!("{entry}: not allowed in an amendment: {reason}");
    let mut paths = vec![];
    for path in added_paths(&block) {
        match judged_path(&path, &c.hooks.control_paths) {
            Ok(clean) => paths.push(clean),
            Err(reason) => return Err(refuse(reason).into()),
        }
    }
    if touches_selection(&block) {
        return Err(
            refuse("the entry changes profiles, evidence labels or a Red marker".into()).into(),
        );
    }
    let changes = test_changes(&block);
    let others: Vec<Amendment> = record
        .amendments
        .iter()
        .filter(|a| a.entry != entry)
        .cloned()
        .collect();
    let p5 = documents::plan_test_ids(root, &task, input);
    let owners = documents::plan_test_requirements(root, &task, input);
    for change in &changes {
        let Some(name) = p5.get(&change.test_id) else {
            return Err(format!("{entry}: {} is not in P5", change.test_id).into());
        };
        let current = renamed(&others, &change.test_id, name);
        if current != change.from {
            return Err(format!(
                "{entry}: {} is named {current}, not {}",
                change.test_id, change.from
            )
            .into());
        }
        if !valid_test_name(&change.to) {
            return Err(refuse(format!(
                "{} would not name exactly one test",
                change.test_id
            ))
            .into());
        }
    }
    if paths.is_empty() && changes.is_empty() {
        return Err(format!("{entry}: the entry adds no path and changes no test").into());
    }
    let (mut requirements, mut red_paths) = (vec![], vec![]);
    if super::contract::rules_version(task.approvals.as_ref()) >= RED_PATH_RULES {
        red_paths = paths
            .iter()
            .filter(|path| production_path(path, c))
            .cloned()
            .collect();
        if !red_paths.is_empty() {
            requirements = named_requirements(&block);
            if requirements.is_empty() {
                return Err(format!(
                    "{entry}: {} is a production path: the Requirements line must name the plan requirement that covers it",
                    red_paths[0]
                )
                .into());
            }
            let (resolved, _) =
                super::proof::resolve(root, c.task_types.get(&task.kind), &task, input);
            for id in &requirements {
                let Some(requirement) = resolved.iter().find(|r| r.id() == id) else {
                    return Err(format!("{entry}: {id} is not a requirement of the plan").into());
                };
                if requirement.verification != "tested" {
                    return Err(format!(
                        "{entry}: {id} is reviewed-only: it has no Red test that could hold {}. Name a tested requirement of the plan",
                        red_paths[0]
                    )
                    .into());
                }
            }
        }
    }
    if let Some(existing) = record.amendments.iter().find(|a| a.entry == entry) {
        if existing.revision_sha256 == block.sha256 {
            print(json_output, entry, block.revision, "already applied");
            return Ok(0);
        }
    }
    let previous = record.amendments.iter().position(|a| a.entry == entry);
    if let Some(at) = previous {
        let old = record.amendments.remove(at);
        super::red::rename_entries(
            root,
            input,
            &old.test_changes,
            &owners,
            Some(&record.amendments),
        )?;
        record.amendments.insert(
            at,
            amendment(entry, &block, paths, changes, requirements, red_paths),
        );
    } else {
        record.amendments.push(amendment(
            entry,
            &block,
            paths,
            changes,
            requirements,
            red_paths,
        ));
    }
    let applied = record
        .amendments
        .iter()
        .find(|a| a.entry == entry)
        .map(|a| a.test_changes.clone())
        .unwrap_or_default();
    super::red::rename_entries(root, input, &applied, &owners, None)?;
    write_record(root, input, KIND, &serde_json::to_value(&record)?)?;
    print(json_output, entry, block.revision, "applied");
    Ok(0)
}

fn amendment(
    entry: &str,
    block: &Block,
    paths: Vec<String>,
    changes: Vec<TestChange>,
    requirements: Vec<String>,
    red_paths: Vec<String>,
) -> Amendment {
    Amendment {
        entry: entry.to_owned(),
        revision: block.revision,
        revision_sha256: block.sha256.clone(),
        added_paths: paths,
        test_changes: changes,
        applied_at: crate::process::utc_timestamp(),
        requirements,
        red_paths,
    }
}

fn print(json_output: bool, entry: &str, revision: u32, state: &str) {
    if json_output {
        println!(
            "{}",
            json!({"entry": entry, "revision": revision, "amendment": state})
        );
    } else {
        println!("{entry} r{revision}: amendment {state}");
    }
}
