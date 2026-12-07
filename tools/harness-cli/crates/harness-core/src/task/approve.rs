//! `task-approve`: record one human approval of an exact intent, spec or plan document.
//!
//! The command never decides anything. The coordinator runs it only after the human approved the
//! named document, passing a reference to that approval and the decision text. It hashes the
//! document bytes with the digest the assessment re-checks, so a later edit of the file is a gap.

use super::contract::{file_digest, read, Approvals, STAGES};
use crate::{
    cli::value,
    evidence::{changed, write_json},
    model::Config,
    Result,
};
use serde_json::{json, Value};
use std::{fs, path::Path};

/// Record `approvals.STAGE` in task.json. `args`: `--input TASK --stage intent|spec|plan
/// --approver-ref REF --decision TEXT`; prints the recorded stage, path, digest, prerequisites.
///
/// Errors (exit 2): empty reference or decision, task.json outside the drafts root, a missing
/// document, or an earlier stage that is absent or no longer current. The plan stage also refuses
/// files changed outside the plan's Edit paths and a red baseline that cannot be verified.
pub(super) fn run(root: &Path, c: &Config, args: &[String]) -> Result<i32> {
    let input = value(args, "--input").ok_or("task-approve requires --input TASK.json")?;
    let stage = value(args, "--stage").ok_or("task-approve requires --stage")?;
    let reference = value(args, "--approver-ref").ok_or("task-approve requires --approver-ref")?;
    let decision = value(args, "--decision").ok_or("task-approve requires --decision")?;
    let Some(position) = STAGES.iter().position(|s| *s == stage) else {
        return Err("--stage must be intent, spec or plan".into());
    };
    if reference.trim().is_empty() || decision.trim().is_empty() {
        return Err("--approver-ref and --decision must not be empty".into());
    }
    let task = read(&input)?;
    let root = fs::canonicalize(root)?;
    let dir = super::documents::task_directory(&root, &input).ok_or_else(|| {
        format!(
            "task-approve needs task.json at {}/ID/task.json",
            super::documents::drafts_root(&root).display()
        )
    })?;
    let drafts = super::documents::drafts_root(&root);
    let drafts = fs::canonicalize(&drafts).unwrap_or(drafts);
    let artifact = dir.join(format!("{stage}.md"));
    let resolved = fs::canonicalize(&artifact)
        .ok()
        .filter(|p| p.is_file() && p.starts_with(&drafts))
        .ok_or_else(|| format!("{} is missing; write it first", artifact.display()))?;
    // Approvals store the path relative to the drafts root, e.g. `ID/spec.md`.
    let relative = super::documents::drafts_relative(&root, &resolved);
    // Earlier stages must be present and current, in order; their digests become prerequisites.
    let mut prerequisites = Vec::new();
    for earlier in &STAGES[..position] {
        let approval = task
            .approvals
            .as_ref()
            .and_then(|a| a.get(earlier))
            .ok_or_else(|| format!("approve {earlier} first: it is not recorded"))?;
        if let Some(problem) = Approvals::record_problem(&root, earlier, approval, &prerequisites) {
            return Err(format!("cannot approve {stage}: {problem}").into());
        }
        prerequisites.push(approval.digest.clone());
    }
    // A first approval must come before any later artifact is drafted: each document is derived
    // from the approved one before it. Re-approving a recorded stage stays allowed.
    let recorded = task
        .approvals
        .as_ref()
        .and_then(|a| a.get(&stage))
        .is_some();
    if !recorded {
        if let Some(later) = STAGES[position + 1..]
            .iter()
            .find(|later| dir.join(format!("{later}.md")).exists())
        {
            return Err(format!(
                "cannot approve {stage}: {later}.md was drafted before {stage} approval; delete it and derive it from the approved {stage}"
            )
            .into());
        }
    }
    if stage == "plan" {
        // The plan fixes what the task may change and how its failing baseline is proved; both
        // must already hold, so the engineer never approves a plan the worktree contradicts.
        let text = fs::read_to_string(&resolved)?;
        if let Some(lines) = super::documents::section(&text, "Edit paths") {
            let (entries, _) = super::documents::edit_paths(&lines);
            let files = changed(&root, Some(&task.baseline), false)?;
            let scope = super::documents::outside_scope(&root, &entries, &files, &task.preexisting);
            if !scope.gaps.is_empty() {
                let paths: Vec<_> = scope
                    .gaps
                    .iter()
                    .filter_map(|gap| gap.strip_prefix("changed outside plan edit paths: "))
                    .collect();
                return Err(format!(
                    "cannot approve plan: changed outside plan edit paths: {}",
                    paths.join(", ")
                )
                .into());
            }
        }
        let red = super::assessment::red_run_gaps(&root, c, &task, &input);
        if !red.is_empty() {
            return Err(format!(
                "cannot approve plan: red baseline not verifiable: {}",
                red.join("; ")
            )
            .into());
        }
    }
    let digest =
        file_digest(&root, &resolved.to_string_lossy()).ok_or("cannot hash the document")?;
    let mut doc: Value = serde_json::from_slice(&fs::read(&input)?)?;
    let approvals = doc
        .as_object_mut()
        .ok_or("task.json is not an object")?
        .entry("approvals")
        .or_insert_with(|| json!({}));
    approvals[&stage] = json!({
        "path": relative,
        "digest": digest,
        "approver_ref": reference.trim(),
        "prerequisites": prerequisites,
        "decision": decision.trim(),
    });
    write_json(Path::new(&input), &doc)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "stage": stage,
            "path": relative,
            "digest": digest,
            "prerequisites": prerequisites,
            "decision_recorded": true,
        }))?
    );
    Ok(0)
}
