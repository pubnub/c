//! Task scaffolding and run-all-profiles verification for the active task.
//!
//! `init` writes a structurally valid contract whose placeholders remain assessment gaps, so a
//! scaffold can never pass as a finished task. `verify_all` runs every contract profile with the
//! contract baseline against a current plan.

use super::{
    assessment::assess,
    contract::{current_blob, read, Contract, Requirement, SCHEMA_VERSION},
    documents::{drafts_root, legacy_gaps},
    plan::build as plan,
    review::active,
};
use crate::{
    blocked::Blocked,
    cli::value,
    evidence::{base_commit, changed, fresh_record, write_json},
    model::Config,
    verification::{new_run_id, verify, VerifyOptions},
    Result,
};
use serde_json::{json, Value};
use std::{collections::BTreeMap, fs, path::Path};

/// Decide what to do with changes already in the working tree when a task begins.
///
/// Returns the files to carry out of scope (path to blob hash); empty for a clean tree and for
/// `--preexisting adopt`, where the changes become the task's own and stay scope-checked. A dirty
/// tree without a choice is refused with reason `dirty_tree` and the argv that adopts it. `carry`
/// needs the HEAD baseline and prints a warning that names the carried files.
fn preexisting_files(
    root: &Path,
    kind: &str,
    id: &str,
    baseline: &str,
    args: &[String],
) -> Result<BTreeMap<String, String>> {
    let choice = value(args, "--preexisting");
    if let Some(other) = choice
        .as_deref()
        .filter(|choice| !matches!(*choice, "adopt" | "carry"))
    {
        return Err(format!("--preexisting must be adopt or carry, not {other}").into());
    }
    let files = changed(root, Some(baseline), false)?;
    if files.is_empty() {
        return Ok(BTreeMap::new());
    }
    match choice.as_deref() {
        None => Err(Blocked::new(
            "dirty_tree",
            format!(
                "the working tree has changes outside .harness/ that the task does not own: {}; \
                 pass --preexisting adopt to make them task changes, or --preexisting carry to \
                 keep them out of scope",
                files.join(", ")
            ),
        )
        .detail("files", files)
        .next([
            "task-init",
            "--kind",
            kind,
            "--id",
            id,
            "--preexisting",
            "adopt",
        ])
        .into()),
        Some("adopt") => Ok(BTreeMap::new()),
        _ => {
            if base_commit(root, None)? != baseline {
                return Err(
                    "--preexisting carry requires the HEAD baseline; omit --baseline".into(),
                );
            }
            let carried: BTreeMap<String, String> = files
                .iter()
                .map(|path| (path.clone(), current_blob(root, path)))
                .collect();
            warn_carried(&files);
            Ok(carried)
        }
    }
}

/// Print the carry warning to stderr; bold yellow only on a terminal when `NO_COLOR` is unset.
fn warn_carried(files: &[String]) {
    use std::io::IsTerminal;
    let text = format!(
        "WARNING: --preexisting carry keeps {} file(s) out of this task's scope: {}. They are \
         excluded from the scope check only while their bytes stay as they are now; any edit \
         counts as a task change.",
        files.len(),
        files.join(", ")
    );
    if std::io::stderr().is_terminal() && std::env::var_os("NO_COLOR").is_none() {
        eprintln!("\x1b[1;33m{text}\x1b[0m");
    } else {
        eprintln!("{text}");
    }
}

/// Create `<drafts root>/ID/task.json` for a registered task kind; never overwrite.
///
/// `args`: `--kind KIND [--id ID] [--baseline REF] [--preexisting adopt|carry]`. Fixed decisions
/// are prefilled; required decision keys are empty strings and the requirement is a placeholder,
/// all reported as gaps. A dirty working tree is refused unless `--preexisting` says what to do.
pub(super) fn init(root: &Path, c: &Config, args: &[String]) -> Result<i32> {
    let kind = value(args, "--kind").ok_or("task-init requires --kind")?;
    let id = match value(args, "--id") {
        Some(id) => id,
        None => format!(
            "LOCAL-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos()
        ),
    };
    if id.is_empty()
        || id.starts_with('.')
        || !id
            .chars()
            .all(|x| x.is_ascii_alphanumeric() || matches!(x, '-' | '_' | '.'))
    {
        return Err("task id may contain only letters, digits, '-', '_' and '.'".into());
    }
    let policy = c.task_types.get(&kind);
    if policy.is_none() && !c.task_types.is_empty() {
        return Err(format!(
            "unknown task kind {kind}; registered kinds: {:?}",
            c.task_types.keys().collect::<Vec<_>>()
        )
        .into());
    }
    let mut decisions = BTreeMap::new();
    let mut scopes = Vec::new();
    if let Some(policy) = policy {
        for key in &policy.required_decisions {
            decisions.insert(key.clone(), String::new());
        }
        for (key, fixed) in &policy.fixed_decisions {
            decisions.insert(key.clone(), fixed.clone());
        }
        scopes = policy.required_reviews.clone();
    }
    let file = drafts_root(root).join(&id).join("task.json");
    if file.exists() {
        return Err(format!(
            "{} already exists; edit it or choose another id",
            file.display()
        )
        .into());
    }
    let baseline = crate::evidence::base_commit(root, value(args, "--baseline").as_deref())?;
    let preexisting = preexisting_files(root, &kind, &id, &baseline, args)?;
    let task = Contract {
        schema_version: SCHEMA_VERSION,
        kind,
        baseline,
        profiles: vec![c.completion_profile.clone()],
        requirements: vec![Requirement {
            id: "R1".into(),
            outcome: "REPLACE: observable behavior from the approved spec".into(),
            evidence_required: vec!["REPLACE-WITH-COVERAGE-LABEL".into()],
            coverage_paths: None,
            coverage_mode: None,
        }],
        decisions,
        unresolved: vec!["Replace placeholder requirement R1 and fill every empty decision".into()],
        review_scopes: scopes,
        approvals: None,
        preexisting,
    };
    write_json(&file, &task)?;
    let file = fs::canonicalize(&file).unwrap_or(file);
    let mut assessment = assess(root, c, &task, &file.to_string_lossy())?;
    // A folder left in the old draft location is never read; report it as a gap, not silently.
    let legacy = legacy_gaps(root);
    if !legacy.is_empty() {
        if let Some(gaps) = assessment["gaps"].as_array_mut() {
            gaps.extend(legacy.into_iter().map(Value::String));
        }
        assessment["ready"] = json!(false);
    }
    // Snapshot the whole working tree before any worker edits it. Failure is reported, not fatal.
    let checkpoint = crate::safeguard::checkpoint(root, c, &crate::safeguard::name_from(&id))
        .unwrap_or_else(|error| json!({"error":error.to_string()}));
    println!(
        "{}",
        serde_json::to_string_pretty(
            &json!({"id":id,"created":file,"task_dir":file.parent(),"drafts_dir":drafts_root(root),"preexisting":task.preexisting,"assessment":assessment,"checkpoint":checkpoint,"next":["Write intent.md only (problem, origin, affected users, desired outcome, scope, constraints; no requirement IDs, test names or file plans). Ask the user targeted questions, then stop.","After the user approves intent.md: task-approve --input FILE --stage intent --approver-ref REF --decision TEXT","Then run task-assess --input FILE and follow next_artifact.","delegate or start implementation only once the contract is ready, so the worker gets the acceptance criteria","give every worker the checkpoint.dirty_protected_files list: those files hold uncommitted work that Git cannot restore; recover one with checkpoint.restore","after the final change: task-plan, task-open, task-verify, task-brief (save the patch for the reviewers, who have no shell), task-review, complete"]})
        )?
    );
    Ok(0)
}

/// Run every profile of the active task with its baseline; continue after a failed profile.
///
/// Requires the stored plan to match the current one. Exit 0 only if every profile passed.
pub(super) fn verify_all(root: &Path, c: &Config, args: &[String]) -> Result<i32> {
    let jobs = value(args, "--jobs")
        .unwrap_or_else(|| "5".into())
        .parse::<usize>()?;
    if jobs == 0 || jobs > 64 {
        return Err("jobs must be 1..64".into());
    }
    let active = active(root)?;
    let task = read(
        active["input"]
            .as_str()
            .ok_or("active task missing input")?,
    )?;
    let stored: Value = serde_json::from_slice(&fs::read(
        active["plan"].as_str().ok_or("active task missing plan")?,
    )?)?;
    if stored != plan(root, c, &task, active["input"].as_str().unwrap_or_default())? {
        let paths = (
            active["input"].as_str().filter(|p| !p.is_empty()),
            active["plan"].as_str().filter(|p| !p.is_empty()),
        );
        return Err(match paths {
            (Some(input), Some(plan_path)) => Blocked::new(
                "plan_stale",
                "plan is stale; replan and task-open before task-verify",
            )
            .next(["task-plan", "--input", input, "--output", plan_path]),
            _ => Blocked::new(
                "plan_stale",
                "plan is stale; regenerate with task-plan --input TASK_JSON --output PLAN_JSON, \
                 then task-open before task-verify",
            ),
        }
        .into());
    }
    let mut results = vec![];
    let mut all_passed = true;
    for profile in &task.profiles {
        if crate::process::CANCELLED.load(std::sync::atomic::Ordering::SeqCst) {
            all_passed = false;
            break;
        }
        if args.iter().any(|a| a == "--reuse-fresh") {
            if let Some(record) = fresh_record(root, c, profile, Some(&task.baseline), false)? {
                println!("REUSED profile={profile}; run={}", record.run_id);
                results.push(json!({"profile":profile,"exit_code":0,"run_id":record.run_id,"fresh_run_id":record.run_id,"reused":true}));
                crate::jobs::update(root, &results)?;
                continue;
            }
        }
        // The run id is chosen here and handed to `verify`, so the row names exactly the run this
        // call executed whatever its verdict; `fresh_run_id` stays null unless the run is current.
        let chosen = new_run_id()?;
        let code = verify(
            root,
            c,
            profile,
            VerifyOptions {
                since: Some(&task.baseline),
                staged: false,
                jobs,
                json_output: false,
                clean: false,
                tests: None,
                run_id: Some(chosen.clone()),
            },
        )?;
        let run_id = crate::state::directory(root)
            .join("runs")
            .join(&chosen)
            .join("verify.json")
            .is_file()
            .then_some(chosen);
        let fresh_run_id = fresh_record(root, c, profile, Some(&task.baseline), false)?
            .map(|record| record.run_id);
        all_passed &= code == 0;
        let mut row = json!({"profile":profile,"exit_code":code,"run_id":run_id,"fresh_run_id":fresh_run_id,"reused":false});
        if let (true, Some(run)) = (code != 0, &run_id) {
            row["next_argv"] = json!(["explain", run, "--json"]);
        }
        results.push(row);
        crate::jobs::update(root, &results)?;
    }
    println!(
        "{}",
        serde_json::to_string_pretty(
            &json!({"all_passed":all_passed,"profiles":results,"next":"task-brief, then reviewers, then task-review and complete"})
        )?
    );
    Ok(if all_passed { 0 } else { 1 })
}
