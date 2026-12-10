//! Generic implementation boundaries and client bridge.
use crate::*;
/// Whether a repository-relative path belongs to the configured implementation boundary.
/// Both source-write routing and task-required Stop reminders use this predicate.
pub fn protected_source(path: &Path, c: &Config) -> bool {
    let name = path.to_string_lossy().replace('\\', "/");
    c.hooks
        .protected_names
        .iter()
        .any(|n| path.file_name().is_some_and(|f| f == n.as_str()))
        || (c
            .hooks
            .protected_prefixes
            .iter()
            .any(|p| name.starts_with(p))
            && c.hooks.protected_suffixes.iter().any(|s| name.ends_with(s)))
}

pub fn hook(r: &Path, c: &Config, e: &str) -> Result<i32> {
    extensions::client().hook(r, c, e)
}
pub fn degraded(r: &Path, e: &str, s: &str) -> Result<i32> {
    extensions::client().degraded(r, e, s)
}
