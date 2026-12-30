//! Canonical task/policy hashing and checkout-bound execution plans.
//!
//! `build(root, policy, contract)` binds requirements, policy, baseline, source fingerprint,
//! selected checks and review scopes. Recreate the plan after any bound input changes.

use super::{assessment::assess, contract::Contract, documents, proof::resolve};
use crate::{
    config::{document, policy_digest as digest, select},
    evidence::{base_commit, fingerprint, fingerprint_parts},
    model::Config,
    Result,
};
use serde_json::{json, Value};
use std::{collections::BTreeSet, path::Path};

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
        "source_fingerprint_parts": fingerprint_parts(root, c)?,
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

/// Compare the saved checkout binding to the live inputs without exposing environment values.
pub(super) fn comparison(saved: &Value, current: &Value) -> Value {
    let keys: BTreeSet<_> = [saved, current]
        .into_iter()
        .filter_map(Value::as_object)
        .flat_map(|value| value.keys())
        .collect();
    let changed: Vec<_> = keys
        .into_iter()
        .filter(|key| saved.get(*key) != current.get(*key))
        .collect();
    // Part names only: digests and values never leave the plan.
    let parts = match saved
        .get("source_fingerprint_parts")
        .and_then(Value::as_object)
    {
        Some(old) => {
            let new = current
                .get("source_fingerprint_parts")
                .and_then(Value::as_object);
            let names: BTreeSet<&String> = old
                .keys()
                .chain(new.into_iter().flat_map(|n| n.keys()))
                .collect();
            names
                .into_iter()
                .filter(|name| old.get(*name) != new.and_then(|n| n.get(*name)))
                .cloned()
                .collect()
        }
        None => Vec::new(),
    };
    json!({
        "saved_hash": saved["plan_hash"],
        "current_hash": current["plan_hash"],
        "changed_fields": changed,
        "fingerprint_parts": parts,
    })
}
