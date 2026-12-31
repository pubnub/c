//! Tools the shared CLI itself needs, reported by `doctor --tools` (and so by `bootstrap`) for
//! every repository that uses it. Repository-specific tools stay in the repository utility.

use crate::verification::tool_exists;
use serde_json::{json, Value};
use std::{path::Path, process::Command};

/// Default version of cargo-nextest; the repository policy's
/// `repository_tool.options.nextest_version` overrides it.
pub const NEXTEST_VERSION: &str = "0.9.152";

/// The cargo-nextest version to install: the policy override, else [`NEXTEST_VERSION`].
pub fn pinned_nextest(root: &Path) -> String {
    crate::load(root)
        .ok()
        .and_then(|c| c.repository_tool)
        .and_then(|tool| {
            tool.options
                .get("nextest_version")
                .and_then(|v| v.as_str().map(str::to_owned))
        })
        .unwrap_or_else(|| NEXTEST_VERSION.to_owned())
}

/// The install command for cargo-nextest at `version`; built here and run by a repository
/// installer, the same on every OS.
pub fn nextest_install_argv(version: &str) -> Vec<String> {
    [
        "cargo",
        "install",
        "--locked",
        "cargo-nextest",
        "--version",
        version,
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect()
}

/// One checked tool.
pub struct ToolCheck {
    pub name: &'static str,
    pub ok: bool,
    pub detail: String,
}

/// Check every tool the shared CLI requires. The harness test stages run `cargo nextest run`, so
/// cargo-nextest is required, unlike optional accelerators.
pub fn statuses(root: &Path) -> Vec<ToolCheck> {
    let argv = nextest_install_argv(&pinned_nextest(root));
    vec![match nextest_version() {
        Some(detail) => ToolCheck {
            name: "cargo-nextest",
            ok: true,
            detail,
        },
        None => ToolCheck {
            name: "cargo-nextest",
            ok: false,
            detail: format!("not found; install: {}", argv.join(" ")),
        },
    }]
}

/// Print one line per tool, in the format of the repository tool report.
pub fn print_report(checks: &[ToolCheck]) {
    for check in checks {
        println!(
            "{}: {} - {}",
            if check.ok { "ok     " } else { "MISSING" },
            check.name,
            check.detail
        );
    }
}

/// The tools as entries of the `tools` array of the prerequisites report.
pub fn json_entries(checks: &[ToolCheck]) -> Vec<Value> {
    checks
        .iter()
        .map(|check| {
            json!({
                "name": check.name,
                "ready": check.ok,
                "status": if check.ok { "ok" } else { "missing" },
                "detail": check.detail,
                "key": check.name,
            })
        })
        .collect()
}

/// Version of cargo-nextest from `cargo-nextest --version`; None when it is not on PATH. A binary
/// that is present but prints no version still counts as found.
fn nextest_version() -> Option<String> {
    if !tool_exists("cargo-nextest") {
        return None;
    }
    let version = Command::new("cargo-nextest")
        .arg("--version")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .next()
                .map(|l| l.trim().to_string())
        })
        .filter(|l| !l.is_empty());
    Some(version.unwrap_or_else(|| "found".into()))
}
