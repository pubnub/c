//! Derive each requirement's verification, planned tests and waiver from plan.md.
//!
//! Task requirement outcomes come from S2; P4/P5/P6 provide the proof plan.

use super::{
    contract::{Contract, Requirement},
    documents::{plan_file, proof, spec_file, spec_requirements, Exception, SpecRequirement},
};
use crate::model::TaskPolicy;
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

/// A task requirement with the proof fields derived from plan.md.
#[derive(Clone, Debug, Serialize)]
pub struct Resolved {
    #[serde(flatten)]
    pub requirement: Requirement,
    /// `tested` or `reviewed_only`.
    pub verification: String,
    /// Planned CTest names in plan.md row order; empty for `reviewed_only`.
    pub tests: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exception_reason: Option<String>,
    /// Plan-level Red exceptions of this requirement's P5 rows, keyed by test name. Not part of
    /// the plan's `requirements` items.
    #[serde(skip)]
    pub exceptions: BTreeMap<String, Exception>,
}

impl Resolved {
    /// Whether `complete` gates this requirement on coverage.
    pub fn is_gate(&self) -> bool {
        self.requirement.is_gate()
    }
    /// The effective coverage mode.
    pub fn mode(&self) -> &str {
        self.requirement.mode()
    }
    /// Requirement ID.
    pub fn id(&self) -> &str {
        &self.requirement.id
    }
    /// Whether plan.md waives the requirement.
    pub fn reviewed_only(&self) -> bool {
        self.verification == "reviewed_only"
    }
}

/// Whether the P5 row of `test` carries a plan-level exception that opens it without a Red
/// entry: `cannot-fail-first` with a reason. Reads no record; an `already-satisfied` row is
/// satisfied only through its valid green entry.
pub fn plan_exception(task: &Resolved, test: &str) -> bool {
    matches!(
        task.exceptions.get(test),
        Some(Exception::CannotFailFirst(_))
    )
}

/// Gaps between spec.md requirements and the task.json requirements.
fn spec_gaps(spec: &[SpecRequirement], task: &Contract) -> Vec<String> {
    let mut gaps = vec![];
    if spec.is_empty() {
        gaps.push("spec.md has no S2. Requirements rows".to_owned());
        return gaps;
    }
    for s in spec {
        match task.requirements.iter().find(|r| r.id == s.id) {
            None => gaps.push(format!(
                "spec.md requirement {} has no task.json requirement",
                s.id
            )),
            Some(r) => {
                let normalized = r.outcome.split_whitespace().collect::<Vec<_>>().join(" ");
                if normalized != s.outcome {
                    gaps.push(format!(
                        "{}: task.json outcome differs from spec.md S2 {}",
                        s.id, s.id
                    ));
                }
            }
        }
    }
    for r in &task.requirements {
        if !spec.iter().any(|s| s.id == r.id) {
            gaps.push(format!(
                "task.json requirement {} has no spec.md S2 row for {}",
                r.id, r.id
            ));
        }
    }
    gaps
}

/// The task requirements with derived `verification`, `tests` and `exception_reason`, and the gaps
/// found while deriving them.
///
/// The ID set is the S2 rows of spec.md when that file exists, else the task.json IDs.
/// A missing plan.md yields every requirement as tested with no tests and no proof gap: the caller
/// reports the missing file once. `input` is the task.json path.
pub(super) fn resolve(
    root: &Path,
    policy: Option<&TaskPolicy>,
    task: &Contract,
    input: &str,
) -> (Vec<Resolved>, Vec<String>) {
    let mut gaps = vec![];
    let task_ids: Vec<String> = task.requirements.iter().map(|r| r.id.clone()).collect();
    let mut ids = task_ids.clone();
    let mut spec = Vec::new();
    match spec_file(root, task, input).and_then(|p| fs::read_to_string(p).ok()) {
        Some(text) => {
            let (found, parse_gaps) = spec_requirements(&text);
            gaps.extend(parse_gaps);
            gaps.extend(spec_gaps(&found, task));
            if !found.is_empty() {
                ids = found.iter().map(|s| s.id.clone()).collect();
            }
            spec = found;
        }
        None if policy.is_some_and(|p| p.required_approvals.iter().any(|s| s == "spec")) => {
            gaps.push("spec.md missing: write the S2. Requirements table".to_owned())
        }
        None => {}
    }
    let plan = plan_file(root, task, input).and_then(|p| fs::read_to_string(p).ok());
    let mut derived = plan.as_deref().map(|text| proof(text, &spec));
    // Effective test names: the P5 names with the renames of active amendments, in file order.
    if let Some(p) = derived.as_mut() {
        for change in super::amendment::active(root, input)
            .iter()
            .flat_map(|a| a.test_changes.iter())
        {
            let Some((id, _)) = p.test_ids.get(&change.test_id).cloned() else {
                continue;
            };
            if let Some(names) = p.tested.get_mut(&id) {
                for name in names.iter_mut().filter(|n| **n == change.from) {
                    name.clone_from(&change.to);
                }
            }
            if let Some(e) = p.exceptions.remove(&(id.clone(), change.from.clone())) {
                p.exceptions.insert((id.clone(), change.to.clone()), e);
            }
            if let Some(entry) = p.test_ids.get_mut(&change.test_id) {
                entry.1.clone_from(&change.to);
            }
        }
    }
    if let Some(p) = &derived {
        gaps.extend(p.gaps.iter().cloned());
        let known: BTreeSet<&String> = ids.iter().collect();
        for id in &ids {
            if !p.tested.contains_key(id) && !p.waived.contains_key(id) {
                gaps.push(format!("{id}: plan.md P4 has no valid proof row"));
            }
        }
        for id in p.tested.keys().filter(|id| !known.contains(id)) {
            gaps.push(format!(
                "plan.md P4/P5 names unknown tested requirement {id}"
            ));
        }
        for id in p.waived.keys().filter(|id| !known.contains(id)) {
            gaps.push(format!(
                "plan.md P4 names unknown reviewed-only requirement {id}"
            ));
        }
    }
    let resolved = task
        .requirements
        .iter()
        .map(|r| {
            let tests = derived.as_ref().and_then(|p| p.tested.get(&r.id));
            let reason = derived.as_ref().and_then(|p| p.waived.get(&r.id));
            match (tests, reason) {
                (None, Some(reason)) => Resolved {
                    requirement: r.clone(),
                    verification: "reviewed_only".into(),
                    tests: vec![],
                    exception_reason: Some(reason.clone()),
                    exceptions: BTreeMap::new(),
                },
                _ => Resolved {
                    requirement: r.clone(),
                    verification: "tested".into(),
                    tests: tests.cloned().unwrap_or_default(),
                    exception_reason: None,
                    exceptions: derived
                        .iter()
                        .flat_map(|p| p.exceptions.iter())
                        .filter(|((id, _), _)| *id == r.id)
                        .map(|((_, test), e)| (test.clone(), e.clone()))
                        .collect(),
                },
            }
        })
        .collect();
    (resolved, gaps)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// A checkout with `<runtime dir>/tasks/T/{task.json,spec.md,plan.md}`; returns (root, task
    /// path).
    fn fixture(
        requirements: serde_json::Value,
        spec: Option<&str>,
        plan: Option<&str>,
    ) -> (tempfile::TempDir, String) {
        let dir = tempfile::tempdir().unwrap();
        let task_dir = crate::state::directory(dir.path()).join("tasks/T");
        fs::create_dir_all(&task_dir).unwrap();
        let doc = json!({"schema_version":1,"kind":"sdk","baseline":"HEAD","profiles":["phase"],
            "requirements":requirements,"decisions":{},"unresolved":[],"review_scopes":["s"]});
        fs::write(task_dir.join("task.json"), doc.to_string()).unwrap();
        if let Some(spec) = spec {
            fs::write(task_dir.join("spec.md"), spec).unwrap();
        }
        if let Some(plan) = plan {
            fs::write(task_dir.join("plan.md"), plan).unwrap();
        }
        let path = task_dir.join("task.json").to_string_lossy().into_owned();
        (dir, path)
    }

    fn run(dir: &tempfile::TempDir, path: &str) -> (Vec<Resolved>, Vec<String>) {
        let task = super::super::contract::read(path).unwrap();
        resolve(dir.path(), None, &task, path)
    }

    #[allow(non_snake_case)]
    fn TWO() -> serde_json::Value {
        json!([{"id":"R1","outcome":"one","evidence_required":["e"]},
               {"id":"R2","outcome":"two","evidence_required":["e"]}])
    }
    const PLAN: &str = concat!(
        "## P4. Traceability\n| SR | T ids | Implemented in | Verified in |\n",
        "|---|---|---|---|\n| R1 | T-1 | ST-1 | ST-1 |\n| R2 | — | — | ST-2 |\n",
        "## P5. Red tests\n| T | SR | Test target / command | Expected failure |\n",
        "|---|---|---|---|\n| T-1 | R1 | t_one | fails |\n",
        "## P6. Steps\n### ST-2 — Review\n- **Type:** review\n- **Done when:** inspected\n",
    );
    const SPEC: &str = concat!(
        "## S2. Requirements\n| SR | Derived from | Requirement | Verification |\n",
        "|---|---|---|---|\n| R1 | R-1 | one | T-1 |\n",
        "| R2 | R-2 | two | review: reviewer — cannot be driven |\n",
    );

    #[test]
    fn portable_proof_resolves_test_and_review() {
        let (dir, path) = fixture(TWO(), Some(SPEC), Some(PLAN));
        let (resolved, gaps) = run(&dir, &path);
        assert!(gaps.is_empty(), "{gaps:?}");
        assert_eq!(resolved[0].tests, ["t_one"]);
        assert!(resolved[1].reviewed_only());
        assert_eq!(
            resolved[1].exception_reason.as_deref(),
            Some("cannot be driven")
        );
    }

    #[test]
    fn checks_task_outcome_matches_s2() {
        let spec = SPEC.replace("| two |", "| changed |");
        let (dir, path) = fixture(TWO(), Some(&spec), Some(PLAN));
        assert_eq!(
            run(&dir, &path).1,
            ["R2: task.json outcome differs from spec.md S2 R2"]
        );
    }

    #[test]
    fn cannot_downgrade_a_spec_test_to_review() {
        let spec = SPEC.replace("review: reviewer — cannot be driven", "T-2");
        let (dir, path) = fixture(TWO(), Some(&spec), Some(PLAN));
        let (resolved, gaps) = run(&dir, &path);
        assert!(!resolved[1].reviewed_only());
        assert!(gaps.iter().any(|g| g.starts_with("R2: reviewed-only")));
    }

    #[test]
    fn missing_plan_adds_no_proof_gap() {
        let (dir, path) = fixture(TWO(), None, None);
        let (resolved, gaps) = run(&dir, &path);
        assert!(gaps.is_empty());
        assert!(resolved
            .iter()
            .all(|r| r.tests.is_empty() && !r.reviewed_only()));
    }
}
