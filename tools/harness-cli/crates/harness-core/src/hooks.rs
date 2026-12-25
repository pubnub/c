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
        || (c.hooks.protected_suffixes.iter().any(|s| name.ends_with(s))
            && prefix_protects(c, |p| name.starts_with(p)))
}

/// Whether the folder of a path with a protected suffix makes it protected: a protected prefix, or,
/// when `unprotected_prefixes` is not empty, any folder outside that list. `starts` tells whether
/// the path begins with a prefix.
pub fn prefix_protects(c: &Config, starts: impl Fn(&str) -> bool) -> bool {
    c.hooks.protected_prefixes.iter().any(|p| starts(p))
        || (!c.hooks.unprotected_prefixes.is_empty()
            && !c.hooks.unprotected_prefixes.iter().any(|p| starts(p)))
}

/// Whether a repository-relative path is a test source the tests role may edit: a C or C++ file
/// under `tests/` outside the shared support (`tests/support`) and CI (`tests/ci`) folders. An
/// amendment's added path is exempt from the Red gate by the same rule.
pub fn test_source(path: &Path) -> bool {
    path.starts_with("tests")
        && !path.starts_with("tests/support")
        && !path.starts_with("tests/ci")
        && matches!(
            path.extension().and_then(|extension| extension.to_str()),
            Some("c" | "h" | "cpp" | "cc" | "cxx" | "hpp" | "hh" | "hxx")
        )
}

pub fn hook(r: &Path, c: &Config, e: &str) -> Result<i32> {
    extensions::client().hook(r, c, e)
}
pub fn degraded(r: &Path, e: &str, s: &str) -> Result<i32> {
    extensions::client().degraded(r, e, s)
}
