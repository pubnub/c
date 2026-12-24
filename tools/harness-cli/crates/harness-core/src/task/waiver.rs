//! The approved edit paths of the single ready task and its Red gate, read by the pre-tool hook.

use super::{
    contract::Contract,
    documents::{covered, plan_file, setup_files, test_step_files},
    proof::{plan_exception, resolve, Resolved},
    red,
    status::drafts,
};
use std::path::Path;

/// Rules version from which a production edit waits for Red (index of the gates that apply by
/// version): a task whose intent approval stores a lower value, or none, is not Red-gated.
const RED_GATE_RULES: u32 = 2;

/// The single ready, unarchived draft: its task.json path and the task with its approval records.
fn ready_task(root: &Path) -> Option<(String, Contract)> {
    let drafts = drafts(root);
    let mut ready = drafts
        .iter()
        .filter(|draft| !draft.archived && draft.stage == "ready");
    let draft = ready.next()?;
    if ready.next().is_some() {
        return None;
    }
    let dir = super::documents::drafts_root(root).join(&draft.id);
    let file = std::fs::read_to_string(dir.join("task.json")).ok()?;
    let input = dir.join("task.json").to_str()?.to_owned();
    // The plan path of the approval comes from the record file, never from task.json.
    let task = super::contract::with_records(root, &input, serde_json::from_str(&file).ok()?);
    Some((input, task))
}

/// Approved write scope for the single ready, unarchived task in this checkout.
/// A second ready task needs its own worktree. A stale active pointer cannot grant edit access.
pub fn approved_edit_paths(root: &Path) -> Option<Vec<String>> {
    let (input, task) = ready_task(root)?;
    super::documents::plan_edit_paths(root, &task, &input).filter(|paths| !paths.is_empty())
}

/// Tested requirements whose `coverage_paths` cover `rel`, or that an active amendment names for
/// a production path of it that covers `rel` (`amendment::Amendment::red_paths`), in task order.
fn covering<'a>(
    resolved: &'a [Resolved],
    amendments: &[super::amendment::Amendment],
    rel: &str,
) -> Vec<&'a Resolved> {
    resolved
        .iter()
        .filter(|r| r.verification == "tested")
        .filter(|r| {
            r.requirement
                .coverage_paths
                .as_deref()
                .is_some_and(|paths| covered(paths, rel))
                || amendments.iter().any(|a| {
                    a.requirements.iter().any(|id| id == r.id()) && covered(&a.red_paths, rel)
                })
        })
        .collect()
}

/// Ids of the tested requirements of the single ready task whose `coverage_paths` cover the
/// repository-relative path `rel`, whatever the task's rules version; sorted and unique.
pub fn requirements_covering(root: &Path, rel: &str) -> Vec<String> {
    let Some((input, task)) = ready_task(root) else {
        return vec![];
    };
    let (resolved, _) = resolve(root, None, &task, &input);
    let amendments = super::amendment::active(root, &input);
    let mut ids: Vec<String> = covering(&resolved, &amendments, rel)
        .iter()
        .map(|r| r.id().to_owned())
        .collect();
    ids.sort();
    ids.dedup();
    ids
}

/// The `repair-limit` denial for the repository-relative path `rel`: the refusal text of the
/// first (sorted) requirement that covers `rel` ([`requirements_covering`]) and whose
/// `requirement` problem is `blocked` in the single ready task's attempt record. No rules-version
/// condition; a requirement without `coverage_paths` closes nothing.
///
/// While a `verification` or `review` problem is `blocked`, every protected source path
/// (`hooks::protected_source`) is closed as well, except the files of the plan's P6 `test`,
/// `red-gate` and `setup` steps; a plan that cannot be read opens none of them.
pub fn repair_limit(root: &Path, c: &crate::model::Config, rel: &str) -> Option<String> {
    let (input, task) = ready_task(root)?;
    if let Some(message) =
        super::attempt::first_blocked(root, &input, &requirements_covering(root, rel))
    {
        return Some(message);
    }
    if !crate::hooks::protected_source(Path::new(rel), c) {
        return None;
    }
    let message = super::attempt::loop_blocked(root, &input)?;
    let plan = plan_file(root, &task, &input).and_then(|p| std::fs::read_to_string(p).ok());
    let open = plan.is_some_and(|plan| {
        setup_files(&plan)
            .iter()
            .chain(test_step_files(&plan).iter())
            .any(|file| file == rel)
    });
    (!open).then_some(message)
}

/// Why a production path stays closed until Red: the requirements that still wait for it and
/// their planned tests without a valid Red entry, both sorted and unique. Both lists are empty
/// when the task's records cannot be read; the path stays closed then too.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedGate {
    pub requirements: Vec<String>,
    pub tests: Vec<String>,
}

/// The Red gate of the single ready task for the repository-relative path `rel`: None when an edit
/// may go ahead, else the requirements and tests that wait for Red.
///
/// A task at rules version 2 or later is gated; a lower or missing version is not. A path that no
/// tested requirement's `coverage_paths` cover, nor a Red path of an amendment that names the
/// requirement (from rules version 4), and a `setup` step file of the plan, are open. A
/// covering requirement is open when each of its planned tests has a stored entry with `valid`
/// true, or a plan-level exception of the approved plan (`proof::plan_exception`). Nothing is
/// recomputed. Fails closed, in two ways. First, a `RedGate` with both lists empty. Two cases
/// return it at every rules version, because they are checked before the version is read: no
/// single ready task whose task.json can be read, and an approval record file that is invalid or
/// absent. One case returns it only from rules version 2: a plan file that cannot be read, once a
/// tested requirement covers `rel`; below that version the path is open in this case too. Second,
/// a Red record that is absent or cannot be read counts as no entries, so the covering
/// requirements and their tests are listed as waiting, as before any Red.
pub fn red_gate(root: &Path, rel: &str) -> Option<RedGate> {
    let unreadable = Some(RedGate {
        requirements: vec![],
        tests: vec![],
    });
    let Some((input, task)) = ready_task(root) else {
        return unreadable;
    };
    if task.invalid_approval_records {
        return unreadable;
    }
    let Some(approvals) = task.approvals.as_ref() else {
        return unreadable;
    };
    let rules = approvals.intent.as_ref().and_then(|i| i.rules).unwrap_or(0);
    if rules < RED_GATE_RULES {
        return None;
    }
    let (resolved, _) = resolve(root, None, &task, &input);
    let amendments = super::amendment::active(root, &input);
    let waiting = covering(&resolved, &amendments, rel);
    if waiting.is_empty() {
        return None;
    }
    let Some(plan) = plan_file(root, &task, &input).and_then(|p| std::fs::read_to_string(p).ok())
    else {
        return unreadable;
    };
    if setup_files(&plan).iter().any(|file| file == rel) {
        return None;
    }
    let entries = match red::load(root, &input) {
        red::Loaded::Present(record) => record.entries,
        red::Loaded::Absent | red::Loaded::Invalid => vec![],
    };
    let mut requirements = vec![];
    let mut tests = vec![];
    for requirement in waiting {
        let id = requirement.id();
        let missing: Vec<&String> = requirement
            .tests
            .iter()
            .filter(|test| {
                !entries
                    .iter()
                    .any(|e| e.requirement == id && e.test == **test && e.valid)
                    && !plan_exception(requirement, test)
            })
            .collect();
        // A tested requirement without a planned test has no Red to wait for: it stays closed.
        if missing.is_empty() && !requirement.tests.is_empty() {
            continue;
        }
        requirements.push(id.to_owned());
        tests.extend(missing.into_iter().cloned());
    }
    if requirements.is_empty() {
        return None;
    }
    requirements.sort();
    requirements.dedup();
    tests.sort();
    tests.dedup();
    Some(RedGate {
        requirements,
        tests,
    })
}
