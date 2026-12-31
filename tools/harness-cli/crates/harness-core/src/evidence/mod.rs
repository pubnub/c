//! Verification evidence: source identity, persisted records and independent review checks.
//!
//! Keep hash/input decisions in `fingerprint`, record freshness in `records`, and review
//! validation in `review`. Re-exports keep existing internal callers and CLI behavior stable.
mod fingerprint;
mod records;
mod review;

pub use fingerprint::{
    base_commit, changed, fingerprint, fingerprint_parts, git, ignored, lower_hex, paths,
    tree_state,
};
pub use records::{fresh, fresh_record, latest, note_profile_run, profile_last_run, write_json};
pub use review::{validate_review, validate_review_scope};
