//! Canonical task/policy hashing and checkout-bound execution plans.
//!
//! `build(root, policy, contract)` binds requirements, policy, baseline, source fingerprint,
//! selected checks and review scopes. Recreate the plan after any bound input changes.

use super::{assessment::assess, contract::Contract, documents, proof::resolve};
use crate::{
    config::{document, select},
    evidence::{base_commit, fingerprint, lower_hex},
    model::Config,
    Result,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, path::Path};

/// Hash canonical serialized JSON, independent of input indentation and key ordering.
fn digest(value: &Value) -> Result<String> {
    Ok(lower_hex(Sha256::digest(serde_json::to_vec(value)?)))
}

/// Construct an immutable-by-hash plan bound to task, policy, baseline and current source state.
///
/// `input` is the task.json path. The plan records `documents` (digests of task.json, plan.md and
/// the approvals block), `edit_paths` (from plan.md; null when no plan.md applies) and
/// `requirements` (the task requirements with `verification`, `tests` and `exception_reason`
/// derived from plan.md), so any later edit of those documents makes the plan stale.
pub(super) fn build(root: &Path, c: &Config, task: &Contract, input: &str) -> Result<Value> {
    let assessment = assess(root, c, task, input)?;
    let mut stages = BTreeSet::new();
    for profile in &task.profiles {
        stages.extend(select(c, profile)?);
    }
    let mut value = json!({
        "schema_version": 1,
        "task_hash": digest(&serde_json::to_value(task)?)?,
        "policy_hash": digest(&document(root)?)?,
        "baseline": base_commit(root, Some(&task.baseline))?,
        "checkout": root,
        "source_fingerprint": fingerprint(root, c)?,
        "profiles": task.profiles,
        "required_stages": stages,
        "review_scopes": task.review_scopes,
        "requirements": resolve(root, c.task_types.get(&task.kind), task, input).0,
        "assessment": assessment,
        "documents": documents::bound(root, task, input),
        "edit_paths": documents::plan_edit_paths(root, task, input),
    });
    let hash = digest(&value)?;
    value["plan_hash"] = json!(hash);
    Ok(value)
}
