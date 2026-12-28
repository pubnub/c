//! `task-approve`: record one human approval of an exact intent, spec or plan document.
//!
//! The command never decides anything. The coordinator runs it only after the human approved the
//! named document, passing a reference to that approval and the decision text. It hashes the
//! document bytes with the digest the assessment re-checks, so a later edit of the file is a gap.

use super::contract::{
    file_digest, find_receipt, load_approvals, read_for, write_approvals, Approvals, Records,
    AUTHORITY_ENGINEER, PROVENANCE_CALLER_ATTESTED, PROVENANCE_HOST_APPROVED, STAGES,
};
use crate::{
    cli::value,
    evidence::{changed, write_json},
    model::Config,
    Result,
};
use serde_json::{json, Value};
use std::{fs, path::Path};

/// Record the approval of STAGE in the task's approval record file (`contract::approvals_file`). `args`: `--input TASK --stage intent|spec|plan
/// --approver-ref REF --decision TEXT [--expected-digest GIT_BLOB]`; prints the recorded stage,
/// path, digest, prerequisites, authority and provenance, and for the plan the verification
/// selection and its digest, which the plan approval record keeps as `selection_digest`.
///
/// The provenance is `host-approved` when a plan receipt for the document's blob hash exists
/// (`contract::find_receipt`, written by the client's `plan-approved` hook); the receipt is
/// removed. Otherwise it is `caller-attested`.
///
/// Errors (exit 2): empty reference or decision, task.json outside the drafts root, a missing
/// document, a document with open questions (front matter `open_questions` above 0 or a
/// `- **ID** [OPEN]` entry outside comments), or an earlier stage that is absent or no longer current. The plan stage also refuses
/// requirement placeholders left in task.json, the problems of `plan_selection_problems`, files
/// changed outside the plan's Edit paths and a red baseline that cannot be verified.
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
    let task = read_for(root, &input, c)?;
    let root = crate::paths::canonicalize(root)?;
    let dir = super::documents::draft_directory(&root, &input)?;
    let drafts = super::documents::drafts_root(&root);
    let drafts = crate::paths::canonicalize(&drafts).unwrap_or(drafts);
    let artifact = dir.join(format!("{stage}.md"));
    let resolved = crate::paths::canonicalize(&artifact)
        .ok()
        .filter(|p| p.is_file() && crate::paths::below(p, &drafts).is_some())
        .ok_or_else(|| format!("{} is missing; write it first", artifact.display()))?;
    // Approvals store the path relative to the drafts root, e.g. `ID/spec.md`.
    let relative = super::documents::drafts_relative(&root, &resolved);
    // A document with open questions is not ready for approval; this refusal comes first.
    let (open_count, open_ids) = super::documents::open_questions(&fs::read_to_string(&resolved)?);
    if open_count > 0 {
        let ids = if open_ids.is_empty() {
            String::new()
        } else {
            format!(" ({})", open_ids.join(", "))
        };
        return Err(format!(
            "cannot approve {stage}: {open_count} open question(s) remain{ids}; resolve them with the engineer first"
        )
        .into());
    }
    // Earlier stages must be present and current, in order; their digests become prerequisites.
    let mut prerequisites = Vec::new();
    for earlier in &STAGES[..position] {
        let approval = task
            .approvals
            .as_ref()
            .and_then(|a| a.get(earlier))
            .ok_or_else(|| format!("approve {earlier} first: it is not recorded"))?;
        if let Some(problem) =
            Approvals::record_problem(&root, earlier, approval, &prerequisites, None)
        {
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
        // The engineer approves the plan together with a filled verification selection.
        let open = super::assessment::placeholder_requirements(&task);
        if !open.is_empty() {
            return Err(format!(
                "cannot approve plan: task.json still has placeholders ({}); fill the requirements and the verification selection first",
                open.join(", ")
            )
            .into());
        }
        let refused = plan_selection_problems(&root, c, &task, &input);
        if !refused.is_empty() {
            return Err(format!("cannot approve plan: {}", refused.join("; ")).into());
        }
        // Approval precedes test execution. Check any supplied initial red evidence, but an
        // earlier plan's baseline is superseded on re-approval and regenerated afterward.
        let text = fs::read_to_string(&resolved)?;
        let (entries, invalid) = super::documents::plan_paths(&text)
            .ok_or("cannot approve plan: P2 needs an Edit paths fenced block")?;
        if entries.is_empty() || !invalid.is_empty() {
            return Err("cannot approve plan: P2 needs valid checkout-relative edit paths".into());
        }
        {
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
        let red = if recorded {
            Vec::new()
        } else {
            // No run can precede the first approval: an already-satisfied row's green run is
            // recorded after it, and assessment and the freeze still report it until then.
            super::assessment::red_run_gaps(&root, c, &task, &input)
                .into_iter()
                .filter(|gap| {
                    !gap.split_once(": ").is_some_and(|(id, rest)| {
                        !id.contains(' ')
                            && rest.starts_with(super::red::GREEN_GAP.trim_start_matches(": "))
                    })
                })
                .collect()
        };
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
    if value(args, "--expected-digest").is_some_and(|expected| expected != digest) {
        return Err(format!(
            "cannot approve {stage}: document digest differs from the reviewed preview"
        )
        .into());
    }
    // A plan receipt for exactly these bytes means the engineer approved them in the host's plan
    // dialog. It is used once: removed before the record is written, and an approval whose
    // receipt cannot be removed is caller-attested.
    let provenance = match find_receipt(&root, &digest) {
        Some(receipt) if fs::remove_file(&receipt).is_ok() => PROVENANCE_HOST_APPROVED,
        _ => PROVENANCE_CALLER_ATTESTED,
    };
    let mut doc: Value = serde_json::from_slice(&fs::read(&input)?)?;
    // Plan approval binds the verification selection of task.json as it is now.
    let rules = match load_approvals(&root, &input) {
        Records::Present(approvals, _) => super::contract::rules_version(Some(&approvals)),
        Records::Absent | Records::Invalid => 0,
    };
    let selection = (stage == "plan")
        .then(|| super::contract::selection(&doc, rules))
        .flatten();
    let selection_digest = selection.as_ref().map(super::contract::digest_of_selection);
    // The records as stored; an absent or invalid record file starts empty, so nothing invalid
    // is carried forward. An `approvals` key in task.json is never read; it is dropped here.
    let mut approvals = match load_approvals(&root, &input) {
        Records::Present(_, value) => value,
        Records::Absent | Records::Invalid => json!({}),
    };
    let previous_intent = approvals.get("intent").filter(|v| v.is_object()).cloned();
    let object = doc.as_object_mut().ok_or("task.json is not an object")?;
    let mut task_json_changed = object.remove("approvals").is_some();
    let moved = if recorded {
        let (moved, kept) = supersede_later(&dir, &mut doc, &mut approvals, position)?;
        task_json_changed |= kept;
        moved
    } else {
        Vec::new()
    };
    approvals[&stage] = json!({
        "path": relative,
        "digest": digest,
        "approver_ref": reference.trim(),
        "prerequisites": prerequisites,
        "decision": decision.trim(),
        "authority": AUTHORITY_ENGINEER,
        "provenance": provenance,
    });
    if let Some(selection_digest) = &selection_digest {
        approvals[&stage]["selection_digest"] = json!(selection_digest);
    }
    if stage == "intent" {
        // The rules version is fixed at the first intent approval; a re-approval carries the
        // recorded value, and a record without one stays without.
        match previous_intent.as_ref() {
            Some(old) => {
                if let Some(rules) = old.get("rules") {
                    approvals["intent"]["rules"] = rules.clone();
                }
            }
            None => approvals["intent"]["rules"] = json!(super::red::RULES_VERSION),
        }
    }
    write_approvals(&root, &input, &approvals)?;
    if task_json_changed {
        write_json(Path::new(&input), &doc)?;
    }
    if stage == "plan" {
        // Red entries survive only for P5 rows that are unchanged in the approved plan.
        super::red::carry_forward(&root, &input, &fs::read_to_string(&resolved)?)?;
    }
    let red_recorded = !matches!(super::red::load(&root, &input), super::red::Loaded::Absent);
    let stale = if recorded && !red_recorded {
        mark_derived_stale(&dir, position, &digest)?
    } else {
        Vec::new()
    };
    if !moved.is_empty() || !stale.is_empty() {
        eprintln!(
            "re-approved {stage}: moved to superseded/: [{}]; marked stale, regenerate: [{}]",
            moved.join(", "),
            stale.join(", ")
        );
    }
    let mut result = json!({
        "stage": stage,
        "path": relative,
        "digest": digest,
        "prerequisites": prerequisites,
        "authority": AUTHORITY_ENGINEER,
        "provenance": provenance,
        "decision_recorded": true,
    });
    if let (Some(selection), Some(selection_digest)) = (selection, selection_digest) {
        result["selection_digest"] = json!(selection_digest);
        result["selection"] = selection;
    }
    println!("{}", serde_json::to_string_pretty(&result)?);
    Ok(0)
}

/// Problems of the plan and its verification selection that `task-approve --stage plan` refuses:
/// a `cannot-fail-first` row without a review step (the gap the freeze reports); a P5 row whose
/// test cell names no single registered test (the gap `task-assess` and `complete` report, so the
/// refusal only comes earlier; an approval already recorded is not read here); a coverage path
/// of a tested requirement that no protected source can match and that is not under a control
/// path; a `coverage_mode: gate` requirement while no selected profile has a stage with a
/// `report`, the only place a changed-line coverage report that `complete` reads can come from.
fn plan_selection_problems(
    root: &Path,
    c: &Config,
    task: &super::contract::Contract,
    input: &str,
) -> Vec<String> {
    let (resolved, gaps) = super::proof::resolve(root, c.task_types.get(&task.kind), task, input);
    let mut problems: Vec<String> = gaps
        .into_iter()
        .filter_map(|gap| {
            if gap.ends_with(": cannot-fail-first needs a review step in the plan") {
                Some(gap)
            } else if gap.contains(": plan.md P5 ")
                && gap.contains(super::documents::P5_TEST_NAME_GAP)
            {
                Some(format!(
                    "{gap}; name the registered test (for C and C++ the CTest name) in the P5 row, then ask for approval again"
                ))
            } else {
                None
            }
        })
        .collect();
    for r in resolved
        .iter()
        .filter(|r| !r.reviewed_only() && !r.tests.is_empty())
    {
        for entry in r.requirement.coverage_paths.iter().flatten() {
            if !protected_coverage_path(entry, c) {
                problems.push(format!(
                    "{}: coverage path {entry} is outside the protected source boundary; a coverage path must be a protected source path so that the Red gate guards it, or for harness maintenance a path under the control paths",
                    r.id()
                ));
            }
        }
    }
    if task.requirements.iter().any(|r| r.is_gate()) {
        let reported = task.profiles.iter().any(|profile| {
            crate::config::select(c, profile).is_ok_and(|stages| {
                stages
                    .iter()
                    .any(|id| c.stages.get(id).is_some_and(|s| s.report.is_some()))
            })
        });
        if !reported {
            for r in task.requirements.iter().filter(|r| r.is_gate()) {
                problems.push(format!(
                    "{}: coverage_mode gate needs a selected profile with a coverage report stage; add the coverage profile to profiles",
                    r.id
                ));
            }
        }
    }
    problems
}

/// Whether a `coverage_paths` entry can match a protected source (`hooks::protected_source`): a
/// file entry must be one; a folder entry (`/` at the end) or any other prefix counts when it
/// lies under a protected prefix or is an ancestor of one. An entry under a control path
/// ([`control_coverage_path`]) is accepted as well.
pub(super) fn protected_coverage_path(entry: &str, c: &Config) -> bool {
    let entry = entry.trim_start_matches("./").replace('\\', "/");
    if crate::hooks::protected_source(Path::new(&entry), c) {
        return true;
    }
    let folder = format!("{}/", entry.trim_end_matches('/'));
    c.hooks.protected_prefixes.iter().any(|p| {
        p.starts_with(folder.as_str()) || (entry.ends_with('/') && entry.starts_with(p.as_str()))
    }) || control_coverage_path(&folder, c)
}

/// Whether the coverage entry `folder` (written with `/` at the end) is a control path of the
/// policy or lies under one: the sources of a harness maintenance task, which are not protected
/// sources. The Red gate does not guard them.
fn control_coverage_path(folder: &str, c: &Config) -> bool {
    !folder.split('/').any(|part| part == "..")
        && c.hooks.control_paths.iter().any(|p| {
            if p.ends_with('/') {
                folder.starts_with(p.as_str())
            } else {
                folder.trim_end_matches('/') == p
            }
        })
}

/// Files each stage's document produces, by stage index. `red-baseline.md` derives from the plan.
const DERIVED: [&[&str]; 3] = [&[], &[], &["red-baseline.md"]];

/// Folder under a task for records the chain replaced.
pub(super) const SUPERSEDED: &str = "superseded";

/// Prefix of a `decisions` key that keeps the approval block of a superseded record. The key is
/// `superseded:STAGE:STAMP`, matching the record name `STAGE-STAMP.md`.
pub(super) const SUPERSEDED_KEY: &str = "superseded:";

/// First line of a derived file that no longer matches the approved plan.
pub(super) const STALE_MARK: &str = "<!-- stale: regenerate from plan digest ";

/// Move every later stage document and the files derived from it into `dir/superseded/` under
/// timestamped names, reset those approvals in `approvals` (the record file's object) and keep
/// each old approval block in the `decisions` of task.json `doc`. Returns the moved file names and
/// whether `doc` changed. Runs on re-approval of the stage at `position`.
fn supersede_later(
    dir: &Path,
    doc: &mut Value,
    approvals: &mut Value,
    position: usize,
) -> Result<(Vec<String>, bool)> {
    let stamp = crate::process::utc_timestamp().replace(['-', ':', '.'], "");
    let mut moved = Vec::new();
    let mut kept = false;
    for (offset, later) in STAGES[position + 1..].iter().enumerate() {
        let index = position + 1 + offset;
        let mut files = vec![format!("{later}.md")];
        files.extend(DERIVED[index].iter().map(|f| (*f).to_owned()));
        for file in files {
            let source = dir.join(&file);
            if !source.is_file() {
                continue;
            }
            let (name, extension) = file.rsplit_once('.').unwrap_or((file.as_str(), "md"));
            let folder = dir.join(SUPERSEDED);
            fs::create_dir_all(&folder)?;
            let mut target = format!("{name}-{stamp}.{extension}");
            let mut count = 1;
            while folder.join(&target).exists() {
                target = format!("{name}-{stamp}-{count}.{extension}");
                count += 1;
            }
            fs::rename(&source, folder.join(&target))?;
            moved.push(target);
        }
        let object = doc.as_object_mut().ok_or("task.json is not an object")?;
        let old = approvals
            .as_object_mut()
            .and_then(|a| a.remove(*later))
            .filter(|old| !old.is_null());
        if let Some(old) = old {
            kept = true;
            let kept = object
                .entry("decisions")
                .or_insert_with(|| json!({}))
                .as_object_mut()
                .ok_or("task.json decisions is not an object")?;
            kept.insert(
                format!("{SUPERSEDED_KEY}{later}:{stamp}"),
                json!(old.to_string()),
            );
        }
    }
    Ok((moved, kept))
}

/// Mark each file derived from the stage at `position` as stale against the new digest, keeping
/// its body. Returns the marked names. Only files that exist are touched.
fn mark_derived_stale(dir: &Path, position: usize, digest: &str) -> Result<Vec<String>> {
    let mut marked = Vec::new();
    for file in DERIVED[position] {
        let path = dir.join(file);
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        let body = match text.split_once('\n') {
            Some((first, rest)) if first.starts_with(STALE_MARK) => rest.trim_start_matches('\n'),
            _ => text.as_str(),
        };
        let note = "rows below were observed against an earlier plan";
        fs::write(&path, format!("{STALE_MARK}{digest}; {note} -->\n\n{body}"))?;
        marked.push((*file).to_owned());
    }
    Ok(marked)
}
