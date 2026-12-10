//! Strict task-contract types and structural input validation.
//!
//! The coordinator authors decisions and observable requirements. `read(path)` rejects
//! malformed contracts; it never infers missing ticket details or accepts user exceptions.
//! Which requirements are tested and by which CTest target is not a contract field: it is derived
//! from plan.md (see `proof`).

use crate::{model::Config, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
};

/// Current `schema_version` of task.json.
pub(super) const SCHEMA_VERSION: u32 = 1;
/// Requirement keys that task.json no longer carries; plan.md owns them.
const REMOVED_KEYS: [&str; 3] = ["tests", "verification", "exception_reason"];

/// One observable acceptance criterion and the check labels that support it. Whether it is tested
/// and by which tests comes from plan.md; see `proof::Resolved`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Requirement {
    pub id: String,
    pub outcome: String,
    #[serde(default)]
    pub evidence_required: Vec<String>,
    /// Repository-relative paths or directory prefixes this requirement's changed lines live in.
    /// Optional; when present it must name at least one nonempty path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage_paths: Option<Vec<String>>,
    /// `advisory` (default when absent): the coverage check never blocks `complete`. `gate`:
    /// `complete` reads a coverage report from a fresh run and requires every changed executable
    /// line in `coverage_paths` to be covered by a verified toolchain. Needs `coverage_paths` and
    /// at least one planned test (assessment checks both).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage_mode: Option<String>,
}
impl Requirement {
    /// Whether `complete` gates this requirement on coverage.
    pub fn is_gate(&self) -> bool {
        self.coverage_mode.as_deref() == Some(GATE)
    }
    /// The effective coverage mode: `advisory` unless `coverage_mode` says `gate`.
    pub fn mode(&self) -> &str {
        if self.is_gate() {
            GATE
        } else {
            ADVISORY
        }
    }
}
/// `coverage_mode` value for the default, non-blocking behavior.
pub const ADVISORY: &str = "advisory";
/// `coverage_mode` value that makes `complete` judge changed-line coverage.
pub const GATE: &str = "gate";
/// A coordinator-recorded human approval of exact Markdown bytes.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactApproval {
    pub path: String,
    pub digest: String,
    pub approver_ref: String,
    pub prerequisites: Vec<String>,
    /// The human's decision text recorded by `task-approve`; absent in older records.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision: Option<String>,
}

/// Approval stages in dependency order.
pub(super) const STAGES: [&str; 3] = ["intent", "spec", "plan"];

/// Ordered checkpoint records. Missing stages may be saved while review is pending.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Approvals {
    pub intent: Option<ArtifactApproval>,
    pub spec: Option<ArtifactApproval>,
    pub plan: Option<ArtifactApproval>,
}

/// Git blob digest (`hash-object --no-filters`) of a file; sha256 of the bytes outside Git.
///
/// `path` is checkout-relative or absolute. None when the file cannot be read.
pub(super) fn file_digest(root: &std::path::Path, path: &str) -> Option<String> {
    match crate::evidence::git(root, &["hash-object", "--no-filters", "--", path]) {
        Ok(bytes) => Some(String::from_utf8_lossy(&bytes).trim_end().to_owned()),
        Err(_) => fs::read(root.join(path))
            .ok()
            .map(|bytes| crate::evidence::lower_hex(<sha2::Sha256 as sha2::Digest>::digest(bytes))),
    }
}

/// Recorded value for a file that did not exist when its blob hash was taken.
pub(super) const DELETED: &str = "deleted";

/// Current Git blob hash of a checkout-relative file, or [`DELETED`] when it cannot be read.
pub(super) fn current_blob(root: &std::path::Path, path: &str) -> String {
    file_digest(root, path).unwrap_or_else(|| DELETED.to_owned())
}

impl Approvals {
    /// The record of one stage, or None when it is absent.
    pub(super) fn get(&self, stage: &str) -> Option<&ArtifactApproval> {
        match stage {
            "intent" => self.intent.as_ref(),
            "spec" => self.spec.as_ref(),
            "plan" => self.plan.as_ref(),
            _ => None,
        }
    }

    /// Why one present record is not valid now: bad shape, stale prerequisites or changed bytes.
    /// `prerequisites` are the digests of the earlier stages, in order.
    pub(super) fn record_problem(
        root: &std::path::Path,
        stage: &str,
        approval: &ArtifactApproval,
        prerequisites: &[String],
    ) -> Option<String> {
        let relative = std::path::Path::new(&approval.path);
        // The path is relative to the drafts root; the document must stay inside it.
        let drafts = super::documents::drafts_root(root);
        let drafts = fs::canonicalize(&drafts).unwrap_or(drafts);
        let resolved = fs::canonicalize(drafts.join(relative));
        let root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
        if approval.approver_ref.trim().is_empty()
            || relative.file_name().and_then(|name| name.to_str())
                != Some(match stage {
                    "intent" => "intent.md",
                    "spec" => "spec.md",
                    _ => "plan.md",
                })
            || !relative
                .components()
                .all(|c| matches!(c, std::path::Component::Normal(_)))
            || !resolved
                .as_ref()
                .is_ok_and(|path| path.starts_with(&drafts) && path.is_file())
        {
            return Some(format!("invalid human approval record: {stage}"));
        }
        if approval.prerequisites != prerequisites {
            return Some(format!("stale human approval prerequisites: {stage}"));
        }
        let document = resolved.ok()?.to_string_lossy().into_owned();
        if file_digest(&root, &document).as_deref() != Some(approval.digest.as_str()) {
            return Some(format!(
                "stale human approval: {stage}; review it and its dependents again"
            ));
        }
        None
    }

    /// First stage whose approval is absent or stale, or `ready` when all three are current.
    pub(super) fn open_stage(approvals: Option<&Self>, root: &std::path::Path) -> &'static str {
        let mut prerequisites = Vec::new();
        for stage in STAGES {
            let Some(approval) = approvals.and_then(|a| a.get(stage)) else {
                return stage;
            };
            if Self::record_problem(root, stage, approval, &prerequisites).is_some() {
                return stage;
            }
            prerequisites.push(approval.digest.clone());
        }
        "ready"
    }

    /// Report the first absent or stale checkpoint. Its dependents must be reviewed again.
    pub(super) fn gap(&self, root: &std::path::Path) -> Option<String> {
        let mut prerequisites = Vec::new();
        for stage in STAGES {
            let Some(approval) = self.get(stage) else {
                return Some(format!("human approval required: {stage}"));
            };
            if let Some(problem) = Self::record_problem(root, stage, approval, &prerequisites) {
                return Some(problem);
            }
            prerequisites.push(approval.digest.clone());
        }
        None
    }
}

/// Task-specific decisions, verification profiles and mandatory review scopes.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Contract {
    pub schema_version: u32,
    pub kind: String,
    pub baseline: String,
    pub profiles: Vec<String>,
    pub requirements: Vec<Requirement>,
    pub decisions: BTreeMap<String, String>,
    pub unresolved: Vec<String>,
    pub review_scopes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approvals: Option<Approvals>,
    /// Files that were already changed when the task began and were kept out of its scope with
    /// `task-init --preexisting carry`: path to the Git blob hash recorded at init.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub preexisting: BTreeMap<String, String>,
}
/// Refuse a document that still carries a removed requirement key.
///
/// The message names the moves; ignoring the keys would leave a stale second source of proof.
fn refuse_removed_keys(doc: &serde_json::Value) -> Result<()> {
    for r in doc["requirements"].as_array().into_iter().flatten() {
        if REMOVED_KEYS.iter().any(|k| r.get(*k).is_some()) {
            return Err(format!(
                "requirement {}: remove verification and exception_reason; put the proof in plan.md ## Red targets or ## Reviewed-only exceptions",
                r["id"].as_str().unwrap_or("?")
            )
            .into());
        }
    }
    Ok(())
}
const MALFORMED: &str =
    "task requires schema_version 1, kind, baseline, profiles, requirements and review_scopes";
/// Read a task and apply the policy-dependent review scope rule.
///
/// Empty `review_scopes` is valid only for a registered kind whose policy lists no
/// `required_reviews`; an unregistered kind or one that requires reviews is refused.
pub(super) fn read_for(path: &str, c: &Config) -> Result<Contract> {
    let task = read(path)?;
    let optional = c
        .task_types
        .get(&task.kind)
        .is_some_and(|p| p.required_reviews.is_empty());
    if task.review_scopes.is_empty() && !optional {
        return Err(MALFORMED.into());
    }
    Ok(task)
}
/// Read and validate a task document. Relative input paths follow the process working directory.
///
/// Review scope presence depends on policy; callers with a `Config` use `read_for`.
pub(super) fn read(path: &str) -> Result<Contract> {
    let bytes = fs::read(path)?;
    refuse_removed_keys(&serde_json::from_slice(&bytes)?)?;
    let task: Contract = serde_json::from_slice(&bytes)?;
    if task.schema_version != SCHEMA_VERSION
        || task.kind.trim().is_empty()
        || task.baseline.trim().is_empty()
        || task.profiles.is_empty()
        || task.requirements.is_empty()
    {
        return Err(MALFORMED.into());
    }
    let mut ids = BTreeSet::new();
    for r in &task.requirements {
        if r.id.trim().is_empty()
            || r.outcome.trim().is_empty()
            || r.evidence_required.iter().any(|s| s.trim().is_empty())
            || !ids.insert(&r.id)
        {
            return Err("requirements need unique IDs, outcomes and nonempty labels".into());
        }
        if let Some(paths) = &r.coverage_paths {
            let unique: BTreeSet<_> = paths.iter().collect();
            if paths.is_empty()
                || paths.iter().any(|p| p.trim().is_empty())
                || unique.len() != paths.len()
            {
                return Err(format!(
                    "requirement {} coverage_paths must be nonempty, unique, nonblank paths",
                    r.id
                )
                .into());
            }
        }
        match r.coverage_mode.as_deref() {
            None | Some(ADVISORY) => {}
            // The gate's cross-field needs (paths and a planned test) are assessment gaps.
            Some(GATE) => {}
            Some(other) => {
                return Err(format!(
                    "requirement {} coverage_mode must be advisory or gate, not {other}",
                    r.id
                )
                .into())
            }
        }
    }
    let scopes: BTreeSet<_> = task.review_scopes.iter().collect();
    if scopes.len() != task.review_scopes.len() || scopes.iter().any(|s| s.trim().is_empty()) {
        return Err("review scopes must be nonempty and unique".into());
    }
    Ok(task)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn task_file(dir: &tempfile::TempDir, requirements: serde_json::Value) -> String {
        let path = dir.path().join("task.json");
        let doc = json!({"schema_version":1,"kind":"sdk","baseline":"HEAD","profiles":["phase"],
            "requirements":requirements,"decisions":{},"unresolved":[],"review_scopes":["review-scope-a"]});
        fs::write(&path, doc.to_string()).unwrap();
        path.to_string_lossy().into_owned()
    }

    #[test]
    fn removed_requirement_keys_are_refused_with_the_moves() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("task.json");
        for key in REMOVED_KEYS {
            let mut doc = json!({"schema_version":1,"kind":"sdk","baseline":"HEAD","profiles":["phase"],
                "requirements":[{"id":"R1","outcome":"o"}],
                "decisions":{},"unresolved":[],"review_scopes":["s"]});
            doc["requirements"][0][key] = json!("x");
            fs::write(&path, doc.to_string()).unwrap();
            let message = read(path.to_str().unwrap()).unwrap_err().to_string();
            assert_eq!(
                message,
                "requirement R1: remove verification and exception_reason; put the proof in plan.md ## Red targets or ## Reviewed-only exceptions"
            );
        }
    }

    #[test]
    fn removed_keys_are_not_cross_checked_any_more() {
        let d = tempfile::tempdir().unwrap();
        let ok = task_file(
            &d,
            json!([{"id":"R1","outcome":"o","coverage_mode":"gate"}]),
        );
        // Gate prerequisites and labels are assessment gaps, not read errors.
        assert!(read(&ok).unwrap().requirements[0].is_gate());
    }

    #[test]
    fn coverage_paths_are_optional_but_never_empty() {
        let d = tempfile::tempdir().unwrap();
        let ok = task_file(
            &d,
            json!([{"id":"R1","outcome":"o","evidence_required":["e"],
            "coverage_paths":["src/features/presence/"]}]),
        );
        let task = read(&ok).unwrap();
        assert_eq!(
            task.requirements[0].coverage_paths.as_deref(),
            Some(&["src/features/presence/".to_string()][..])
        );
        for bad in [json!([]), json!([" "]), json!(["a", "a"])] {
            let p = task_file(
                &d,
                json!([{"id":"R1","outcome":"o","evidence_required":["e"],"coverage_paths":bad}]),
            );
            assert!(read(&p).is_err());
        }
        let unknown = task_file(
            &d,
            json!([{"id":"R1","outcome":"o","evidence_required":["e"],"coverage_path":["x"]}]),
        );
        assert!(read(&unknown).is_err());
    }

    #[test]
    fn coverage_mode_defaults_to_advisory_and_unknown_modes_are_refused() {
        let d = tempfile::tempdir().unwrap();
        let plain = task_file(
            &d,
            json!([{"id":"R1","outcome":"o","evidence_required":["e"]}]),
        );
        assert_eq!(read(&plain).unwrap().requirements[0].mode(), ADVISORY);
        let gate = json!({"id":"R1","outcome":"o","evidence_required":["e"],
            "coverage_paths":["src/"],"coverage_mode":"gate"});
        assert!(read(&task_file(&d, json!([gate.clone()])))
            .unwrap()
            .requirements[0]
            .is_gate());
        let mut unknown = gate;
        unknown["coverage_mode"] = json!("strict");
        assert!(read(&task_file(&d, json!([unknown]))).is_err());
    }
}
