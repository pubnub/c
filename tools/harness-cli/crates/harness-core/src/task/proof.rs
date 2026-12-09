//! Derive each requirement's verification, planned tests and waiver from plan.md.
//!
//! task.json owns a requirement's ID, outcome, labels and coverage fields. spec.md owns ID and
//! outcome text; plan.md owns proof: a requirement named in `## Red targets` is `tested` and its
//! CTest names are the cell-2 values in row order, a requirement named in `## Reviewed-only
//! exceptions` is `reviewed_only` with that reason. `resolve` returns the contract requirements
//! with those derived fields plus every gap found while deriving them. Nothing here reads a
//! second copy: plan.json, task-brief and `complete` all take the derived values from `resolve`.

use super::{
    contract::{Contract, Requirement},
    documents::{plan_file, proof, spec_file, spec_requirements, SpecRequirement},
};
use crate::model::TaskPolicy;
use serde::Serialize;
use std::{collections::BTreeSet, fs, path::Path};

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

/// Gaps between spec.md requirements and the task.json requirements.
fn spec_gaps(spec: &[SpecRequirement], task: &Contract) -> Vec<String> {
    let mut gaps = vec![];
    if spec.is_empty() {
        gaps.push("spec.md has no Requirements section with ### ID headings".to_owned());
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
                        "{}: task.json outcome differs from spec.md ### {}",
                        s.id, s.id
                    ));
                }
            }
        }
        for key in &s.keys {
            gaps.push(format!(
                "spec.md {} carries plan-level key {key}; move it to plan.md",
                s.id
            ));
        }
    }
    for r in &task.requirements {
        if !spec.iter().any(|s| s.id == r.id) {
            gaps.push(format!(
                "task.json requirement {} has no spec.md heading ### {}",
                r.id, r.id
            ));
        }
    }
    gaps
}

/// The task requirements with derived `verification`, `tests` and `exception_reason`, and the gaps
/// found while deriving them.
///
/// The ID set is the `### ID` headings of spec.md when that file exists, else the task.json IDs.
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
    match spec_file(root, task, input).and_then(|p| fs::read_to_string(p).ok()) {
        Some(text) => {
            let found = spec_requirements(&text).unwrap_or_default();
            gaps.extend(spec_gaps(&found, task));
            if !found.is_empty() {
                ids = found.into_iter().map(|s| s.id).collect();
            }
        }
        None if policy.is_some_and(|p| p.required_approvals.iter().any(|s| s == "spec")) => gaps
            .push(
                "spec.md missing: write it with a ## Requirements section of ### ID headings"
                    .to_owned(),
            ),
        None => {}
    }
    let plan = plan_file(root, task, input).and_then(|p| fs::read_to_string(p).ok());
    let derived = plan.as_deref().map(proof);
    if let Some(p) = &derived {
        gaps.extend(p.gaps.iter().cloned());
        let known: BTreeSet<&String> = ids.iter().collect();
        for id in &ids {
            if !p.tested.contains_key(id) && !p.waived.contains_key(id) {
                gaps.push(format!(
                    "{id}: plan.md has neither a Red targets row nor a Reviewed-only exceptions row"
                ));
            }
        }
        for id in p.tested.keys().filter(|id| !known.contains(id)) {
            gaps.push(format!(
                "plan.md Red targets names unknown requirement {id}"
            ));
        }
        for id in p.waived.keys().filter(|id| !known.contains(id)) {
            gaps.push(format!(
                "plan.md Reviewed-only exceptions names unknown requirement {id}"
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
                },
                _ => Resolved {
                    requirement: r.clone(),
                    verification: "tested".into(),
                    tests: tests.cloned().unwrap_or_default(),
                    exception_reason: None,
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
    const RED: &str =
        "## Red targets\n\n| Requirement | CTest test | Expected failure |\n|---|---|---|\n";
    const WAIVE: &str = "## Reviewed-only exceptions\n\n| Requirement | Reason |\n|---|---|\n";

    #[test]
    fn derives_tested_tests_in_row_order_and_waivers() {
        let plan =
            format!("{RED}| R1 | t_b | x |\n| R1 | t_a | x |\n{WAIVE}| R2 | cannot be driven |\n");
        let (dir, path) = fixture(TWO(), None, Some(&plan));
        let (resolved, gaps) = run(&dir, &path);
        assert!(gaps.is_empty(), "{gaps:?}");
        assert_eq!(resolved[0].verification, "tested");
        assert_eq!(resolved[0].tests, ["t_b", "t_a"]);
        assert!(resolved[1].reviewed_only());
        assert_eq!(
            resolved[1].exception_reason.as_deref(),
            Some("cannot be driven")
        );
        let value = serde_json::to_value(&resolved[1]).unwrap();
        assert_eq!(value["id"], "R2");
        assert_eq!(value["verification"], "reviewed_only");
    }

    #[test]
    fn proof_requirement_without_row_is_a_gap() {
        let plan = format!("{RED}| R1 | t | x |\n");
        let (dir, path) = fixture(TWO(), None, Some(&plan));
        let (_, gaps) = run(&dir, &path);
        assert_eq!(
            gaps,
            ["R2: plan.md has neither a Red targets row nor a Reviewed-only exceptions row"]
        );
    }

    #[test]
    fn proof_unknown_id_is_a_gap() {
        let plan =
            format!("{RED}| R1 | t | x |\n| R2 | t | x |\n| R9 | t | x |\n{WAIVE}| R8 | why |\n");
        let (dir, path) = fixture(TWO(), None, Some(&plan));
        let (_, gaps) = run(&dir, &path);
        assert_eq!(
            gaps,
            [
                "plan.md Red targets names unknown requirement R9",
                "plan.md Reviewed-only exceptions names unknown requirement R8"
            ]
        );
    }

    #[test]
    fn spec_outcome_drift_is_a_gap() {
        let spec = "# S\n\n## Requirements\n\n### R1\n\none\n\n### R2\n\ntwo\nchanged\n";
        let plan = format!("{RED}| R1 | t | x |\n| R2 | t | x |\n");
        let (dir, path) = fixture(TWO(), Some(spec), Some(&plan));
        let (_, gaps) = run(&dir, &path);
        assert_eq!(gaps, ["R2: task.json outcome differs from spec.md ### R2"]);
        // Whitespace differences are not drift.
        let spec = "## Requirements\n### R1\n  one \n### R2\ntwo\n";
        let (dir, path) = fixture(TWO(), Some(spec), Some(&plan));
        assert!(run(&dir, &path).1.is_empty());
    }

    #[test]
    fn spec_id_rename_reports_both_sides() {
        let spec = "## Requirements\n### R1\none\n### R7\ntwo\n";
        let plan = format!("{RED}| R1 | t | x |\n| R2 | t | x |\n");
        let (dir, path) = fixture(TWO(), Some(spec), Some(&plan));
        let (_, gaps) = run(&dir, &path);
        assert_eq!(
            gaps,
            [
                "spec.md requirement R7 has no task.json requirement",
                "task.json requirement R2 has no spec.md heading ### R2",
                "R7: plan.md has neither a Red targets row nor a Reviewed-only exceptions row",
                "plan.md Red targets names unknown requirement R2"
            ]
        );
    }

    #[test]
    fn spec_key_line_is_a_gap() {
        let spec = "## Requirements\n### R1\none\n- verification: tested\n### R2\ntwo\n";
        let plan = format!("{RED}| R1 | t | x |\n| R2 | t | x |\n");
        let (dir, path) = fixture(TWO(), Some(spec), Some(&plan));
        let (_, gaps) = run(&dir, &path);
        assert!(
            gaps.contains(
                &"spec.md R1 carries plan-level key verification; move it to plan.md".to_owned()
            ),
            "{gaps:?}"
        );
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
