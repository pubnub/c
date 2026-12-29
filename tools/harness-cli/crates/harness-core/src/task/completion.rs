//! Evaluate requirement artifacts and all mandatory review scopes against a saved plan.
//!
//! `evaluate(root, policy, task_path, plan_path, reviews)` is read-only: it does not build,
//! launch agents or authenticate approvals. The CLI and Stop adapter share this evaluator.

use super::{
    assessment,
    contract::read_for,
    documents, patch,
    plan::build as plan,
    proof::{resolve, Resolved},
    review::{provenance, routing_audit, stored_report_matches},
};
use crate::{
    coverage_lines::{changed_lines, judge_gate, REPORT_KIND, UNAVAILABLE},
    evidence::{base_commit, fresh_record, validate_review_scope},
    model::Config,
    Result,
};
use serde_json::{json, Value};
use std::{collections::BTreeSet, fs, path::Path};

/// Decide one requirement from the labels that passed and the test names that passed in fresh runs.
///
/// `tested`: every label must be produced and every planned test (the plan.md Red targets CTest
/// name, matched by exact equality with a junit testcase name) must pass. `reviewed_only`: verified
/// by its plan.md exception; the reviewer approvals are checked separately by `evaluate`.
/// Returns the verdict and one problem per unmet condition.
pub(crate) fn requirement_verdict(
    r: &Resolved,
    labels: &BTreeSet<String>,
    passing_tests: &BTreeSet<String>,
) -> (bool, Vec<String>) {
    if r.reviewed_only() {
        return (true, vec![]);
    }
    let mut problems = vec![];
    for label in &r.requirement.evidence_required {
        if !labels.contains(label) {
            problems.push(format!("no passing check produced {label}"));
        }
    }
    if r.tests.is_empty() {
        problems.push("no planned test in plan.md Red targets".into());
    }
    for test in &r.tests {
        if !passing_tests.contains(test) {
            problems.push(format!(
                "planned test {test} has no passing junit result in a fresh run (not run or failed)"
            ));
        }
    }
    (problems.is_empty(), problems)
}

/// Evaluate a saved plan, fresh stage evidence and all required independent review scopes.
/// Paths are explicit; no builds, agent launches or network calls occur here.
pub fn evaluate(
    root: &Path,
    c: &Config,
    input: &str,
    plan_path: &str,
    reviews: &[String],
) -> Result<Value> {
    let task = read_for(root, input, c)?;
    let current = plan(root, c, &task, input)?;
    let stored: Value = serde_json::from_slice(&fs::read(plan_path)?)?;
    let mut missing = vec![];
    let comparison = super::plan::comparison(&stored, &current);
    if stored != current {
        missing.push("plan is stale or modified; regenerate after final changes".to_string());
    }
    if current["assessment"]["ready"] != true {
        missing.push("task has unresolved decisions or coverage gaps".into());
        if let Some(gaps) = current["assessment"]["gaps"].as_array() {
            missing.extend(gaps.iter().filter_map(Value::as_str).map(str::to_owned));
        }
    }
    let mut records = vec![];
    for profile in &task.profiles {
        match fresh_record(root, c, profile, Some(&task.baseline), false)? {
            Some(record) => records.push(record),
            None => missing.push(format!("missing fresh verification: {profile}")),
        }
    }
    // A required recommendation rule that matches a changed path needs its profiles selected; the
    // loop above then demands a fresh passing record for each of them.
    let recorded: BTreeSet<&String> = records.iter().flat_map(|r| r.changed.iter()).collect();
    missing.extend(assessment::required_profile_gaps(c, &task, &recorded));
    // Every path changed since the baseline must lie inside the plan's Edit paths, when it has any.
    let mut preexisting_unchanged = vec![];
    if let Some(entries) = current["edit_paths"].as_array() {
        let entries: Vec<String> = entries
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect();
        let changed: BTreeSet<&String> = records.iter().flat_map(|r| r.changed.iter()).collect();
        let scope = documents::outside_scope(root, &entries, changed, &task.preexisting);
        missing.extend(scope.gaps);
        preexisting_unchanged = scope.preexisting_unchanged;
    }
    // A red row whose recorded run does not show the planned test failing cannot pass.
    let red: Vec<String> = assessment::red_run_gaps(root, c, &task, input)
        .into_iter()
        .map(|gap| format!("red baseline not verifiable: {gap}"))
        .collect();
    missing.extend(red);
    missing.extend(assessment::deviation_gaps(root, &task, input));
    let evidence: BTreeSet<_> = records
        .iter()
        .flat_map(|r| r.stages.iter())
        .filter(|s| s.counts_as_evidence())
        .flat_map(|s| s.coverage.iter().cloned())
        .collect();
    // Test names that passed in fresh, non-focused stages (the stage report carries `tests`).
    let passing_tests: BTreeSet<String> = records
        .iter()
        .flat_map(|r| r.stages.iter())
        .filter(|s| s.counts_as_evidence())
        .flat_map(|s| s.details["tests"].as_array().cloned().unwrap_or_default())
        .filter(|t| t["status"] == "passed")
        .filter_map(|t| t["name"].as_str().map(str::to_owned))
        .collect();
    // Coverage reports of fresh, non-focused runs. A gated requirement reads them as evidence;
    // they are not a label and no advisory requirement looks at them.
    let coverage_reports: Vec<&Value> = records
        .iter()
        .flat_map(|r| r.stages.iter())
        .filter(|s| s.counts_as_evidence() && s.details["kind"] == REPORT_KIND)
        .map(|s| &s.details)
        .collect();
    let gate_changed = task.requirements.iter().any(|r| r.is_gate()).then(|| {
        base_commit(root, Some(&task.baseline))
            .and_then(|base| changed_lines(root, &base, &c.source_roots))
    });
    let (resolved, _) = resolve(root, c.task_types.get(&task.kind), &task, input);
    let mut requirements = vec![];
    for r in &resolved {
        let artifacts: Vec<_> = records.iter().flat_map(|record| record.stages.iter()
            .filter(|stage| stage.counts_as_evidence() && stage.coverage.iter().any(|label| r.requirement.evidence_required.contains(label)))
            .map(move |stage| json!({"run_id":record.run_id,"stage":stage.id,"coverage":stage.coverage,"stdout":stage.stdout,"stderr":stage.stderr,"report":stage.details}))).collect();
        let (mut verified, problems) = requirement_verdict(r, &evidence, &passing_tests);
        missing.extend(problems.iter().map(|p| format!("{}: {p}", r.id())));
        let mut coverage = Value::Null;
        if r.is_gate() {
            let (verdict, gate_problems) = match (&gate_changed, &r.requirement.coverage_paths) {
                (Some(Ok(changed)), Some(paths)) => judge_gate(
                    r.id(),
                    paths,
                    changed,
                    &coverage_reports,
                    &c.coverage_gate_toolchains,
                ),
                (Some(Err(e)), _) => (
                    json!({"result": UNAVAILABLE}),
                    vec![format!("{}: changed lines unreadable: {e}", r.id())],
                ),
                _ => (
                    json!({"result": UNAVAILABLE}),
                    vec![format!("{}: gate has no coverage_paths", r.id())],
                ),
            };
            verified = verified && gate_problems.is_empty();
            missing.extend(gate_problems);
            coverage = verdict;
        }
        requirements.push(json!({
            "id": r.id(),
            "outcome": r.requirement.outcome,
            "verification": r.verification,
            "coverage_mode": r.mode(),
            "coverage": coverage,
            "exception_reason": r.exception_reason,
            "tests": r.tests.iter().map(|t| json!({"name": t, "passed": passing_tests.contains(t)})).collect::<Vec<_>>(),
            "verified": verified,
            "artifacts": artifacts
        }));
    }
    let mut approved = BTreeSet::new();
    let mut review_report = vec![];
    for path in reviews {
        if !Path::new(path).is_file() {
            missing.push(format!("missing review file: {path}"));
            continue;
        }
        let review: Value = serde_json::from_slice(&fs::read(path)?)?;
        let scope = review["scope"].as_str().ok_or("review requires scope")?;
        if !task.review_scopes.iter().any(|s| s == scope) || !approved.insert(scope.to_owned()) {
            return Err("unknown or duplicate task review scope".into());
        }
        // Every condition below is evaluated and reported; none hides another. Only an invalid
        // or duplicate scope (above) and a structurally invalid review (validate_review_scope)
        // stop evaluation, because their later conditions would have no meaning.
        let record = records.iter().find(|r| review["run_id"] == r.run_id);
        if record.is_none() {
            missing.push(format!(
                "review has no current required verification run: {scope}"
            ));
        }
        if let Some(record) = record {
            validate_review_scope(&review, None, record)?;
        }
        // The reviewer saw a specific patch; it must still be the one bound to this source, the
        // files on disk must still be the ones that were hashed, and a review must record it.
        let dir = patch::task_dir(root, input, current["task_hash"].as_str().unwrap_or("task"));
        missing.extend(patch::review_problems(&dir, scope, &review));
        if let Some(record) = record {
            let mut provenance = provenance(root, c, scope, record);
            if c.require_review_provenance && provenance["attested"] == false {
                missing.push(format!(
                    "no {} hook receipts since verification: {scope}",
                    provenance["role"]
                ));
            }
            if c.require_review_provenance {
                let role = c.review_roles.get(scope).map(String::as_str);
                let digest = review["reviewer_report_sha256"].as_str();
                let agent_id = review["reviewer_agent_id"].as_str();
                let problem = if role.is_none() || review["reviewer_role"].as_str() != role {
                    Some("stored reviewer_role does not match the scope's review role")
                } else if !digest.zip(agent_id).is_some_and(|(digest, agent_id)| {
                    stored_report_matches(root, record, role.unwrap_or_default(), agent_id, digest)
                }) {
                    Some("no hook-stop receipt since verification, with stored final text matching reviewer_report_sha256 for reviewer_agent_id, exists for the scope's role")
                } else {
                    None
                };
                if let Some(problem) = problem {
                    missing.push(format!("{problem}: {scope}"));
                }
                provenance["report_attested"] = json!(problem.is_none());
            }
            review_report.push(json!({"scope":scope,"status":review["status"],"run_id":record.run_id,"provenance":provenance}));
        }
        if review["plan_hash"] != current["plan_hash"]
            || review["task_hash"] != current["task_hash"]
            || review["status"] != "APPROVED"
        {
            missing.push(format!(
                "review not approved for current task/plan: {scope}"
            ));
        }
    }
    for scope in &task.review_scopes {
        if !approved.contains(scope) {
            missing.push(format!("missing independent review: {scope}"));
        }
    }
    // A task with review scopes is reviewed against a patch; without a sound one, no review binds.
    if !task.review_scopes.is_empty() {
        let dir = patch::task_dir(root, input, current["task_hash"].as_str().unwrap_or("task"));
        missing.extend(patch::binding_problem(&dir));
    }
    if requirements.iter().any(|r| r["verified"] != true) {
        missing.push("requirements lack passing evidence".into());
    }
    let complete = missing.is_empty();
    Ok(
        json!({"schema_version":1,"complete":complete,"plan_hash":current["plan_hash"],"plan_comparison":comparison,"task_hash":current["task_hash"],"requirements":requirements,"reviews":review_report,"routing_audit":routing_audit(root,c,&records),"missing":missing,"preexisting_unchanged":preexisting_unchanged,"note":"Local evidence is not an authenticated attestation; review independence and user approvals are coordinator responsibilities."}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn requirement(verification: &str, labels: &[&str], tests: &[&str]) -> Resolved {
        Resolved {
            requirement: super::super::contract::Requirement {
                id: "R1".into(),
                outcome: "o".into(),
                evidence_required: labels.iter().map(|s| s.to_string()).collect(),
                coverage_paths: None,
                coverage_mode: None,
            },
            tests: tests.iter().map(|s| s.to_string()).collect(),
            verification: verification.into(),
            exception_reason: None,
            exceptions: Default::default(),
        }
    }

    fn set(items: &[&str]) -> BTreeSet<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn requirement_verdict_names_planned_test() {
        let r = requirement("tested", &[], &["test_a"]);
        let (ok, problems) = requirement_verdict(&r, &set(&[]), &set(&["test_a_extra", "TEST_A"]));
        assert!(!ok);
        assert_eq!(
            problems,
            vec!["planned test test_a has no passing junit result in a fresh run (not run or failed)"]
        );
    }

    #[test]
    fn tested_verified_only_when_labels_and_cited_tests_pass() {
        let r = requirement("tested", &["native-curl-unit-tests"], &["test_a"]);
        let (ok, problems) =
            requirement_verdict(&r, &set(&["native-curl-unit-tests"]), &set(&["test_a"]));
        assert!(ok && problems.is_empty());
        let (ok, problems) = requirement_verdict(&r, &set(&["native-curl-unit-tests"]), &set(&[]));
        assert!(!ok);
        assert_eq!(
            problems,
            vec!["planned test test_a has no passing junit result in a fresh run (not run or failed)"]
        );
    }

    #[test]
    fn tested_without_cited_test_is_not_verified() {
        let r = requirement("tested", &["native-curl-unit-tests"], &[]);
        let (ok, problems) = requirement_verdict(&r, &set(&["native-curl-unit-tests"]), &set(&[]));
        assert!(!ok);
        assert_eq!(problems, vec!["no planned test in plan.md Red targets"]);
    }

    #[test]
    fn reviewed_only_is_verified_by_exception() {
        let mut r = requirement("reviewed_only", &[], &[]);
        r.exception_reason = Some("no harness can drive this".into());
        assert!(requirement_verdict(&r, &set(&[]), &set(&[])).0);
    }
}
