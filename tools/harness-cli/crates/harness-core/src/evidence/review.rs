//! Review identity, scope and actionable finding validation.
//!
//! `validate_review(review, policy, record)` applies the legacy policy scope;
//! `validate_review_scope(review, None, record)` leaves task scopes to the task evaluator.
//! These checks validate local records, not authenticated reviewer identities.

use crate::{
    model::{Config, Record},
    Result,
};
use serde_json::Value;
use std::collections::BTreeSet;

/// Validate review identity, configured scope and finding structure; approval cannot contain blocking findings.
///
/// # Parameters
/// - `value`: Structured JSON value to validate or persist.
/// - `c`: Loaded repository policy.
/// - `record`: Verification record whose identity and scope are being checked.
pub fn validate_review(value: &Value, c: &Config, record: &Record) -> Result<()> {
    validate_review_scope(value, c.review_scope.as_deref(), record)
}

/// Validate review identity and findings, optionally restricting the legacy scope.
pub fn validate_review_scope(value: &Value, scope: Option<&str>, record: &Record) -> Result<()> {
    if value["run_id"] != record.run_id
        || value["source_fingerprint"] != record.fingerprint
        || !matches!(value["status"].as_str(), Some("APPROVED" | "REVISE"))
        || value["scope"].as_str().unwrap_or("").is_empty()
    {
        return Err("review identity, status or scope is invalid".into());
    }
    if scope.is_some_and(|scope| value["scope"] != scope) {
        return Err("review scope does not match repository policy".into());
    }
    let findings = value["findings"]
        .as_array()
        .ok_or("review findings must be an array")?;
    let mut ids = BTreeSet::new();
    let mut blockers = 0;
    for finding in findings {
        for key in ["id", "evidence", "acceptance_check"] {
            if finding[key].as_str().unwrap_or("").is_empty() {
                return Err(format!("finding requires nonempty {key}").into());
            }
        }
        if !ids.insert(finding["id"].as_str().unwrap_or("")) {
            return Err("duplicate finding id".into());
        }
        if finding["blocking"]
            .as_bool()
            .ok_or("finding requires boolean blocking")?
        {
            blockers += 1;
        }
    }
    if value["status"] == "APPROVED" && blockers > 0 {
        return Err("APPROVED cannot contain unresolved blocking findings".into());
    }
    if value["status"] == "REVISE" && blockers == 0 {
        return Err("REVISE requires an actionable blocking finding".into());
    }
    Ok(())
}
