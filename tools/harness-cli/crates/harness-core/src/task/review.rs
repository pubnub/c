//! Review authoring, reviewer handoff briefs and receipt-based provenance for task reviews.
//!
//! `write` fills review identity from the active plan and a fresh verification run, so the
//! coordinator supplies only the reviewer's verdict and findings. Provenance and the routing audit
//! corroborate roles from local hook receipts; receipts are caller-reported, not authenticated.
//!
//! Reviewer receipts and final texts live in the store shared by all worktrees
//! (`operations::shared_dir`), not in this checkout's runtime directory. A verdict's text is the text the
//! host recorded from a subagent of the reviewer's role, read by the harness. A coordinator can still
//! record a different real reviewer's receipt of the same role, and nothing here proves the verdict
//! is correct.

use super::{
    contract::{file_digest, read_for, Contract, STAGES},
    documents, patch,
    plan::build as plan,
};
use crate::{
    cli::value,
    evidence::{fresh_record, lower_hex, validate_review_scope, write_json},
    hooks::protected_source,
    model::{Config, Record},
    operations, Result,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
    time::UNIX_EPOCH,
};

/// Read the active-task pointer for this checkout; absence is an actionable error.
pub(super) fn active(root: &Path) -> Result<Value> {
    let path = crate::state::directory(root).join("active-task.json");
    if !path.is_file() {
        return Err("no active task; create a ready plan, then run task-open".into());
    }
    let active: Value = serde_json::from_slice(&fs::read(path)?)?;
    if active["checkout"] != json!(root) {
        return Err("active task belongs to another checkout".into());
    }
    Ok(active)
}

/// Parse the append-only activity receipts, skipping malformed lines.
fn receipts(root: &Path) -> Vec<Value> {
    fs::read_to_string(crate::state::directory(root).join("activity.jsonl"))
        .unwrap_or_default()
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect()
}

/// Modification time of the verification record in Unix milliseconds; 0 when unreadable.
fn verified_at(root: &Path, record: &Record) -> u128 {
    fs::metadata(
        crate::state::directory(root)
            .join("runs")
            .join(&record.run_id)
            .join("verify.json"),
    )
    .and_then(|meta| meta.modified())
    .ok()
    .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
    .map_or(0, |elapsed| elapsed.as_millis())
}

/// A subagent's final text as stored by the SubagentStop hook, with its receipt identity.
pub(super) struct StoredReport {
    pub(super) agent_id: String,
    pub(super) digest: String,
    pub(super) text: String,
}

/// Stored final texts of `hook-stop:<role>` receipts written after verification, oldest first.
///
/// A receipt counts only when its source is `transcript` or `last_assistant_message`, its agent id
/// names a safe file, the stored file (path derived from the id, never taken from the receipt)
/// is non-empty UTF-8 and its sha256 equals the receipt's `message_sha256`. The text was read from
/// the host transcript by the hook; the coordinator cannot supply it. Receipts are local, not
/// authenticated.
pub(super) fn stored_reports(root: &Path, record: &Record, role: &str) -> Vec<StoredReport> {
    stored_reports_since(root, verified_at(root, record), role)
}

/// [`stored_reports`] for receipts written at or after `since` (Unix milliseconds). A deviation
/// is judged before any verification, so `task-deviation` passes 0.
pub(super) fn stored_reports_since(root: &Path, since: u128, role: &str) -> Vec<StoredReport> {
    let operation = format!("hook-stop:{role}");
    operations::shared_receipts(root)
        .iter()
        .filter(|row| {
            row["operation"] == operation
                && row["time_unix_ms"]
                    .as_u64()
                    .is_some_and(|time| u128::from(time) >= since)
                && matches!(
                    row["source"].as_str(),
                    Some("transcript" | "last_assistant_message")
                )
        })
        .filter_map(|row| {
            let agent_id = row["agent_id"].as_str()?;
            let path = operations::reviewer_text_path(agent_id)?;
            if row["text_path"] != json!(path) {
                return None;
            }
            let bytes = fs::read(operations::shared_dir(root).join(&path)).ok()?;
            let digest = lower_hex(Sha256::digest(&bytes));
            if bytes.is_empty() || row["message_sha256"] != json!(digest) {
                return None;
            }
            Some(StoredReport {
                agent_id: agent_id.to_owned(),
                digest,
                text: String::from_utf8(bytes).ok()?,
            })
        })
        .collect()
}

/// Whether the stored final text of `agent_id` still matches a post-verification receipt of `role`.
pub(super) fn stored_report_matches(
    root: &Path,
    record: &Record,
    role: &str,
    agent_id: &str,
    digest: &str,
) -> bool {
    stored_reports(root, record, role)
        .iter()
        .any(|report| report.agent_id == agent_id && report.digest == digest)
}

/// Extract the single fenced `json` envelope from a reviewer's final message.
pub(super) fn envelope(text: &str) -> Result<Value> {
    let mut blocks = text.split("```json");
    blocks.next();
    let block = blocks
        .next()
        .ok_or("reviewer report has no ```json envelope")?;
    if blocks.next().is_some() {
        return Err("reviewer report has more than one ```json envelope".into());
    }
    let body = block
        .split("```")
        .next()
        .ok_or("reviewer report envelope is not closed")?;
    if !block.contains("```") {
        return Err("reviewer report envelope is not closed".into());
    }
    Ok(serde_json::from_str(body)
        .map_err(|error| format!("reviewer report envelope is not valid JSON: {error}"))?)
}

/// Check the stored final text of the scope's reviewer against the review being recorded.
///
/// The newest valid `hook-stop:<role>` receipt after verification supplies the text; `selector`
/// (an agent id) picks one receipt when several exist. Returns the agent id and report digest.
/// Every mismatch names the field so the coordinator can tell a wrong reviewer from a stale patch.
fn check_report(
    root: &Path,
    record: &Record,
    role: &str,
    review: &Value,
    selector: Option<&str>,
) -> Result<(String, String)> {
    let all = stored_reports(root, record, role);
    let ids: Vec<&str> = all.iter().map(|r| r.agent_id.as_str()).collect();
    let report = all
        .iter()
        .rev()
        .find(|r| selector.is_none_or(|id| r.agent_id == id))
        .ok_or_else(|| {
            format!(
                "no hook-stop:{role} receipt since verification has stored final text that matches its digest (source transcript or last_assistant_message){}",
                selector.map_or(String::new(), |id| format!("; no such receipt for agent {id}, candidates: {ids:?}"))
            )
        })?;
    let env = envelope(&report.text).map_err(|error| {
        if ids.len() > 1 && selector.is_none() {
            format!("{error}; {} receipts match, pass --reviewer-report AGENT_ID (one of {ids:?}) to choose", ids.len())
        } else {
            error.to_string()
        }
    })?;
    for (key, want) in [
        ("role", json!(role)),
        ("scope", review["scope"].clone()),
        ("run_id", review["run_id"].clone()),
        ("patch_sha256", review["patch_sha256"].clone()),
        ("task_hash", review["task_hash"].clone()),
        ("plan_hash", review["plan_hash"].clone()),
        ("status", review["status"].clone()),
    ] {
        if env[key] != want {
            return Err(format!(
                "reviewer report envelope {key} is {} but this review needs {want}",
                env[key]
            )
            .into());
        }
    }
    Ok((report.agent_id.clone(), report.digest.clone()))
}

/// Count hook receipts of the scope's expected role written after the verification record.
///
/// Returns `attested: null` when policy maps no role to the scope. A receipt shows that a hook
/// event carried that `agent_type`; it does not authenticate who wrote the review file.
pub(super) fn provenance(root: &Path, c: &Config, scope: &str, record: &Record) -> Value {
    let Some(role) = c.review_roles.get(scope) else {
        return json!({"role":null,"attested":null,"receipts_after_verification":0});
    };
    let since = verified_at(root, record);
    let operation = format!("hook-role:{role}");
    let count = operations::shared_receipts(root)
        .iter()
        .filter(|row| {
            row["operation"] == operation
                && row["time_unix_ms"]
                    .as_u64()
                    .is_some_and(|time| u128::from(time) >= since)
        })
        .count();
    json!({"role":role,"attested":count > 0,"receipts_after_verification":count})
}

/// Report whether protected-source changes have matching editing-role receipts.
///
/// Advisory only: receipts do not record which file an event touched and cover the whole
/// checkout activity log, so this corroborates routing but never proves it.
pub(super) fn routing_audit(root: &Path, c: &Config, records: &[Record]) -> Value {
    let protected: BTreeSet<&String> = records
        .iter()
        .flat_map(|record| record.changed.iter())
        .filter(|path| protected_source(Path::new(path.as_str()), c))
        .collect();
    let all = receipts(root);
    let roles: BTreeMap<String, usize> = c
        .hooks
        .editing_roles
        .iter()
        .map(|role| {
            let operation = format!("hook-role:{role}");
            let count = all
                .iter()
                .filter(|row| row["operation"] == operation)
                .count();
            (role.clone(), count)
        })
        .collect();
    let corroborated = protected.is_empty() || roles.values().any(|count| *count > 0);
    json!({"protected_paths_changed":protected.len(),"editing_role_receipts":roles,"corroborated":corroborated,"note":"Advisory: receipts are caller-reported and not tied to paths."})
}

/// Choose the profile whose record identifies reviews: the completion profile when selected.
fn review_profile(c: &Config, kind: &str, profiles: &[String]) -> String {
    let completion = c.completion_profile_for(kind);
    if profiles.iter().any(|p| p == completion) {
        completion.to_owned()
    } else {
        profiles[0].clone()
    }
}

/// Write `<scope>.json` for the active task from a verdict and optional findings file.
///
/// `args`: `--scope S --status APPROVED|REVISE [--findings FILE]`, where FILE is a JSON array of
/// `{id, evidence, acceptance_check, blocking}`. Identity fields are copied from the current plan
/// and fresh verification, then validated like any review.
pub(super) fn write(root: &Path, c: &Config, args: &[String]) -> Result<i32> {
    let active = active(root)?;
    let scope = value(args, "--scope").ok_or("task-review requires --scope")?;
    let status = value(args, "--status").ok_or("task-review requires --status")?;
    if !matches!(status.as_str(), "APPROVED" | "REVISE") {
        return Err("--status must be APPROVED or REVISE".into());
    }
    let findings: Value = match value(args, "--findings") {
        Some(path) => serde_json::from_slice(&fs::read(path)?)?,
        None => json!([]),
    };
    if !findings.is_array() {
        return Err("--findings must contain a JSON array".into());
    }
    let task = read_for(
        root,
        active["input"]
            .as_str()
            .ok_or("active task missing input")?,
        c,
    )?;
    if !task.review_scopes.contains(&scope) {
        return Err(format!("scope {scope} is not required by the active task").into());
    }
    let current = plan(root, c, &task, active["input"].as_str().unwrap_or_default())?;
    let stored: Value = serde_json::from_slice(&fs::read(
        active["plan"].as_str().ok_or("active task missing plan")?,
    )?)?;
    if stored != current {
        return Err(
            "plan is stale; replan, task-open and re-verify before recording reviews".into(),
        );
    }
    let profile = review_profile(c, &task.kind, &task.profiles);
    let record = fresh_record(root, c, &profile, Some(&task.baseline), false)?
        .ok_or("review requires fresh passing verification; run task-verify")?;
    let attestation = provenance(root, c, &scope, &record);
    if c.require_review_provenance && attestation["attested"] == false {
        return Err(format!(
            "no {} hook receipts since verification; run the reviewer before recording its verdict",
            attestation["role"]
        )
        .into());
    }
    let mut review = json!({"run_id":record.run_id,"source_fingerprint":record.fingerprint,"client":crate::extensions::client().name(),"scope":scope,"status":status,"findings":findings,"plan_hash":current["plan_hash"],"task_hash":current["task_hash"]});
    // A review of a handed-over patch records which patch it saw; `complete` compares it later.
    let dir = patch::task_dir(
        root,
        active["input"]
            .as_str()
            .ok_or("active task missing input")?,
        current["task_hash"].as_str().unwrap_or("task"),
    );
    if let Some(sidecar) = patch::sidecar(&dir) {
        if sidecar["source_fingerprint"] != json!(record.fingerprint) {
            return Err("changes.json was built for another source state; rerun task-brief --patch and give reviewers the new patch before recording reviews".into());
        }
        let disk = patch::disk_sha256(&dir);
        if disk.as_deref() != sidecar["sha256"].as_str() {
            return Err(format!(
                "review patch mismatch: {scope} changes.diff on disk has sha256 {}, but changes.json records {}; rerun task-brief --patch and give reviewers the new patch before recording reviews",
                disk.as_deref().unwrap_or("(missing file)"),
                sidecar["sha256"].as_str().unwrap_or("(none)")
            )
            .into());
        }
        if let Some(file) = patch::split_mismatches(&sidecar).first() {
            return Err(format!(
                "review patch mismatch: {scope} split patch {file} on disk differs from changes.json; rerun task-brief --patch and give reviewers the new patch before recording reviews"
            )
            .into());
        }
        review["patch_sha256"] = sidecar["sha256"].clone();
    } else if !dir.join("changes.json").exists() && !dir.join("changes.diff").exists() {
        return Err(
            "patch missing: run task-brief --patch, give reviewers the patch, then record the review"
                .into(),
        );
    } else {
        // A patch exists but its binding is gone or unreadable: a review recorded now would carry
        // no patch_sha256 and `complete` could never compare it.
        return Err(format!(
            "review patch mismatch: {scope} changes.diff or changes.json exists but changes.json is missing or unreadable; rerun task-brief --patch and give reviewers the new patch before recording reviews"
        )
        .into());
    }
    if c.require_review_provenance {
        let role = c
            .review_roles
            .get(&scope)
            .ok_or("require_review_provenance needs a review role for this scope")?;
        let selector = value(args, "--reviewer-report");
        let (agent_id, digest) = check_report(root, &record, role, &review, selector.as_deref())?;
        review["reviewer_agent_id"] = json!(agent_id);
        review["reviewer_report_sha256"] = json!(digest);
        review["reviewer_role"] = json!(role);
    }
    validate_review_scope(&review, Some(&scope), &record)?;
    let path = active["reviews"]
        .as_array()
        .and_then(|paths| {
            paths.iter().filter_map(Value::as_str).find(|path| {
                Path::new(path).file_stem().and_then(|stem| stem.to_str()) == Some(scope.as_str())
            })
        })
        .ok_or("active task has no review path for this scope")?;
    write_json(Path::new(path), &review)?;
    println!(
        "{}",
        serde_json::to_string_pretty(
            &json!({"written":path,"scope":scope,"status":status,"run_id":record.run_id,"provenance":attestation})
        )?
    );
    Ok(0)
}

/// Approval records of the task with recorded and current digests, plus plan.md and deviations.md
/// when they exist, and the gaps for any approved file whose bytes changed. Paths only; contents
/// are never inlined.
fn approved_artifacts(root: &Path, task: &Contract, input: &str) -> (Vec<Value>, Vec<String>) {
    let (mut rows, mut gaps) = (vec![], vec![]);
    let mut listed = BTreeSet::new();
    for stage in STAGES {
        let Some(approval) = task.approvals.as_ref().and_then(|a| a.get(stage)) else {
            continue;
        };
        let current = file_digest(
            root,
            &documents::draft_path(root, &approval.path).to_string_lossy(),
        );
        let matches = current.as_deref() == Some(approval.digest.as_str());
        if !matches {
            gaps.push(format!(
                "approved artifact changed since approval: {stage} ({})",
                approval.path
            ));
        }
        listed.insert(approval.path.clone());
        rows.push(json!({"stage":stage,"path":approval.path,"recorded_digest":approval.digest,"current_digest":current,"matches":matches}));
    }
    let dir = documents::task_directory(root, input);
    let plan = documents::plan_file(root, task, input);
    let files = [
        ("plan_file", plan),
        ("deviations", dir.map(|d| d.join("deviations.md"))),
    ];
    for (name, absolute) in files {
        // Shown relative to the drafts root, like an approval path; a file elsewhere keeps its
        // checkout-relative path.
        let Some((path, absolute)) = absolute
            .filter(|p| p.is_file())
            .map(|p| (documents::drafts_relative(root, &p), p))
            .filter(|(path, _)| !listed.contains(path))
        else {
            continue;
        };
        rows.push(json!({"stage":name,"path":path,"recorded_digest":null,"current_digest":file_digest(root, &absolute.to_string_lossy()),"matches":null}));
    }
    (rows, gaps)
}

/// Print the reviewer handoff: requirements, decisions, run IDs, evidence paths, changed paths.
///
/// Read-only unless `--patch` is given. A profile without fresh verification is listed as
/// missing, not omitted. `--patch` writes `changes.diff` and `changes.json` in the task directory
/// (`--split top-level` adds one patch per top-level directory) through a private Git index.
pub(super) fn brief(root: &Path, c: &Config, args: &[String]) -> Result<i32> {
    let split = match value(args, "--split").as_deref() {
        None => false,
        Some("top-level") => true,
        Some(_) => return Err("--split accepts only top-level".into()),
    };
    let make_patch = args.iter().any(|a| a == "--patch");
    if split && !make_patch {
        return Err("--split requires --patch".into());
    }
    let active = active(root)?;
    let task = read_for(
        root,
        active["input"]
            .as_str()
            .ok_or("active task missing input")?,
        c,
    )?;
    let input = active["input"].as_str().unwrap_or_default().to_owned();
    let current = plan(root, c, &task, &input)?;
    let mut runs = vec![];
    let mut changed = BTreeSet::new();
    for profile in &task.profiles {
        match fresh_record(root, c, profile, Some(&task.baseline), false)? {
            Some(record) => {
                changed.extend(record.changed.iter().cloned());
                runs.push(json!({"profile":profile,"run_id":record.run_id,"status":record.status,"source_fingerprint":record.fingerprint,"evidence":crate::state::directory(root).join("runs").join(&record.run_id).join("verify.json")}));
            }
            None => runs.push(json!({"profile":profile,"run_id":null,"missing":"no fresh verification; run task-verify"})),
        }
    }
    let unfiltered = unfiltered_runs_before_freeze(root, &active, &current["baseline"]);
    let deletions = crate::safeguard::deletion_report(root, c, &task.baseline, &changed);
    let scopes: Vec<_> = task
        .review_scopes
        .iter()
        .map(|scope| json!({"scope":scope,"role":c.review_roles.get(scope),"record_with":format!("task-review --scope {scope} --status APPROVED|REVISE [--findings FILE]")}))
        .collect();
    let patch = if make_patch {
        let fingerprint = runs
            .iter()
            .find(|run| run["profile"] == json!(review_profile(c, &task.kind, &task.profiles)))
            .and_then(|run| run["source_fingerprint"].as_str())
            .map(str::to_owned);
        let dir = patch::task_dir(
            root,
            active["input"]
                .as_str()
                .ok_or("active task missing input")?,
            current["task_hash"].as_str().unwrap_or("task"),
        );
        Some(patch::build(
            root,
            &dir,
            &patch::Binding {
                baseline: &task.baseline,
                task_hash: &current["task_hash"],
                plan_hash: &current["plan_hash"],
                fingerprint: fingerprint.as_deref(),
            },
            split,
        )?)
    } else {
        None
    };
    let (approved_artifacts, mut gaps) = approved_artifacts(root, &task, &input);
    let saved: Value = serde_json::from_slice(&fs::read(
        active["plan"].as_str().ok_or("active task missing plan")?,
    )?)?;
    if saved != current || !super::activation_matches(&active, &saved["plan_hash"]) {
        gaps.push(format!(
            "review needs the current bound execution plan: {}",
            super::plan::comparison(&saved, &current)
        ));
    }
    gaps.extend(
        current["assessment"]["gaps"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_owned),
    );
    let mut preexisting_unchanged = vec![];
    if let Some(entries) = current["edit_paths"].as_array() {
        let entries: Vec<String> = entries
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect();
        let scope = documents::outside_scope(root, &entries, &changed, &task.preexisting);
        gaps.extend(scope.gaps);
        preexisting_unchanged = scope.preexisting_unchanged;
    }
    let mut brief = json!({
            "schema_version":1,
            "task_hash":current["task_hash"],
            "plan_hash":current["plan_hash"],
            "baseline":current["baseline"],
            "ready":current["assessment"]["ready"],
            "gaps":gaps,
            "approved_artifacts":approved_artifacts,
            "edit_paths":current["edit_paths"],
            "requirements":current["requirements"],
            "decisions":task.decisions,
            "runs":runs,
            "unfiltered_runs_before_freeze":unfiltered,
            "tests_changed_since_red":super::red::tests_changed_since_red(root, &input),
            "coverage":super::assessment::coverage_summary(root, c, &task),
            "breaking_changes":super::contract::breaking_statuses(root, &input, &task),
            "abi_comparison":super::contract::abi_comparison(root, &input),
            "deviations":super::deviation::summary(root, &input),
            "amendments":super::amendment::summary(root, &input),
            "changed":changed,
            "preexisting_unchanged":preexisting_unchanged,
            "large_deletions":deletions,
            "review_scopes":scopes,
            "instruction":"Give each reviewer this brief with full acceptance criteria, the files named in approved_artifacts and a patch file (reviewers have no shell). Resolve every entry in gaps first; a reviewer must not approve around one. Reviewers inspect surrounding code; the brief does not limit reads. Every entry in large_deletions must be confirmed as intended by the requirements; an unrequested large deletion is a blocking finding."
    });
    if let Some(patch) = patch {
        brief["patch"] = patch;
    }
    println!("{}", serde_json::to_string_pretty(&brief)?);
    Ok(0)
}

/// Count recorded runs per profile, without a tests filter, on the task baseline and finished
/// before the task was opened (the freeze): a run still going at the freeze did not see the
/// frozen tree.
///
/// A run counts when its `verify.json` names `baseline` as `base_commit`, its profile carries no
/// `+tests-filter` suffix, and its finish is below `activation` of the active task. The finish is
/// the nanosecond stamp of its run id (`run-<nanoseconds>-<pid>`) plus `wall_seconds` of its
/// `timing.json`; a run without that file is judged by the stamp alone. Failed runs count.
/// Information only, never a gap.
///
/// # Parameters
/// - `root`: Repository root used to resolve paths and execute commands.
/// - `active`: The active task record written by `task-open`.
/// - `baseline`: Resolved baseline commit of the task.
fn unfiltered_runs_before_freeze(
    root: &Path,
    active: &Value,
    baseline: &Value,
) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    let Some(activation) = active["activation"]
        .as_str()
        .and_then(|s| s.parse::<u128>().ok())
    else {
        return counts;
    };
    let Ok(dirs) = fs::read_dir(crate::state::directory(root).join("runs")) else {
        return counts;
    };
    for dir in dirs.filter_map(std::result::Result::ok) {
        let name = dir.file_name().to_string_lossy().into_owned();
        let Some(stamp) = name
            .strip_prefix("run-")
            .and_then(|rest| rest.split('-').next())
            .and_then(|s| s.parse::<u128>().ok())
        else {
            continue;
        };
        // The finish: the start stamp plus `wall_seconds` of `timing.json`, which the run writes
        // before its record and its final progress snapshot; without that file (older or
        // hand-written records) the start stamp.
        let wall = fs::read(dir.path().join("timing.json"))
            .ok()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            .and_then(|t| t["wall_seconds"].as_f64())
            .filter(|s| s.is_finite() && *s >= 0.0)
            .unwrap_or(0.0);
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let finished = stamp.saturating_add((wall * 1e9) as u128);
        if finished >= activation {
            continue;
        }
        let Ok(bytes) = fs::read(dir.path().join("verify.json")) else {
            continue;
        };
        let Ok(record) = serde_json::from_slice::<Value>(&bytes) else {
            continue;
        };
        let Some(profile) = record["profile"].as_str() else {
            continue;
        };
        if record["base_commit"] != *baseline || profile.ends_with("+tests-filter") {
            continue;
        }
        *counts.entry(profile.to_string()).or_insert(0) += 1;
    }
    counts
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{path::PathBuf, process::Command};

    fn git(dir: &Path, args: &[&str]) {
        let status = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .status()
            .unwrap();
        assert!(status.success(), "git {args:?} failed");
    }

    fn record(run_id: &str) -> Record {
        Record {
            version: 1,
            run_id: run_id.into(),
            profile: "p".into(),
            base_commit: "b".into(),
            staged: false,
            fingerprint: "f".into(),
            after_fingerprint: "f".into(),
            tree_before: String::new(),
            tree_after: String::new(),
            status: "passed".into(),
            changed: vec![],
            stages: vec![],
            stale_binary: false,
            client: String::new(),
        }
    }

    /// A main checkout with one commit and a linked worktree on branch `wt`.
    fn repo_with_worktree() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let main = dir.path().join("main");
        let wt = dir.path().join("wt");
        fs::create_dir_all(&main).unwrap();
        git(&main, &["init", "-q"]);
        git(
            &main,
            &[
                "-c",
                "user.email=t@example.invalid",
                "-c",
                "user.name=t",
                "commit",
                "-q",
                "--allow-empty",
                "-m",
                "init",
            ],
        );
        git(
            &main,
            &["worktree", "add", "-q", wt.to_str().unwrap(), "-b", "wt"],
        );
        (dir, main, wt)
    }

    /// Write the verification record the worktree's task is bound to; returns the record.
    fn verified_in(wt: &Path, run_id: &str) -> Record {
        let verify = crate::state::directory(wt)
            .join("runs")
            .join(run_id)
            .join("verify.json");
        fs::create_dir_all(verify.parent().unwrap()).unwrap();
        fs::write(&verify, "{}").unwrap();
        record(run_id)
    }

    /// Store a reviewer's final text and its receipt the way the SubagentStop hook does, from `root`.
    fn hook_stores_review(root: &Path, agent_id: &str, text: &str) {
        let path = operations::reviewer_text_path(agent_id).unwrap();
        let file = operations::shared_dir(root).join(&path);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, text).unwrap();
        operations::shared_receipt(
            root,
            "hook-stop:embedded-arch-reviewer",
            "reported",
            json!({"agent_id":agent_id,"message_sha256":lower_hex(Sha256::digest(text.as_bytes())),"text_path":path,"source":"transcript"}),
        )
        .unwrap();
    }

    fn review_for(run_id: &str, patch: &str) -> Value {
        json!({"run_id":run_id,"scope":"embedded-compatibility","status":"APPROVED","patch_sha256":patch,"task_hash":"t","plan_hash":"h"})
    }

    fn envelope_text(run_id: &str, patch: &str) -> String {
        let env = json!({"role":"embedded-arch-reviewer","scope":"embedded-compatibility","run_id":run_id,"patch_sha256":patch,"task_hash":"t","plan_hash":"h","status":"APPROVED","findings":[]});
        format!("Verdict.\n```json\n{env}\n```")
    }

    #[test]
    fn main_and_linked_worktree_share_one_store() {
        let (_guard, main, wt) = repo_with_worktree();
        assert_eq!(operations::shared_dir(&main), operations::shared_dir(&wt));
        assert!(operations::shared_dir(&wt).ends_with("harness-shared"));
    }

    #[test]
    fn outside_git_the_store_stays_under_the_checkout() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            operations::shared_dir(dir.path()),
            dir.path().join(".git").join("harness-shared")
        );
    }

    #[test]
    fn worktree_review_accepts_final_text_received_at_main_root() {
        let (_guard, main, wt) = repo_with_worktree();
        let rec = verified_in(&wt, "run-1");
        let text = envelope_text("run-1", "p1");
        hook_stores_review(&main, "agent-1", &text);

        let (agent, digest) = check_report(
            &wt,
            &rec,
            "embedded-arch-reviewer",
            &review_for("run-1", "p1"),
            None,
        )
        .unwrap();
        assert_eq!(agent, "agent-1");
        assert_eq!(digest, lower_hex(Sha256::digest(text.as_bytes())));
    }

    #[test]
    fn worktree_review_refuses_a_different_patch_digest() {
        let (_guard, main, wt) = repo_with_worktree();
        let rec = verified_in(&wt, "run-1");
        hook_stores_review(&main, "agent-1", &envelope_text("run-1", "p1"));

        let error = check_report(
            &wt,
            &rec,
            "embedded-arch-reviewer",
            &review_for("run-1", "p2"),
            None,
        )
        .unwrap_err();
        assert!(error.to_string().contains("patch_sha256"), "{error}");
    }

    #[test]
    fn altered_stored_text_is_not_a_report() {
        let (_guard, main, wt) = repo_with_worktree();
        let rec = verified_in(&wt, "run-1");
        hook_stores_review(&main, "agent-1", &envelope_text("run-1", "p1"));
        let file = operations::shared_dir(&main).join("reviews/agent-1.final.txt");
        fs::write(&file, envelope_text("run-1", "p2")).unwrap();

        assert!(stored_reports(&wt, &rec, "embedded-arch-reviewer").is_empty());
    }
}
