//! Native Apple SDK selection for C-family language tools.
use std::{process::Command, sync::OnceLock};
/// SDK path for macOS stages: clang-tidy and libclang do not find system headers without it.
///
/// A caller-set `SDKROOT` wins. Otherwise `xcrun --show-sdk-path` runs once per tool process.
/// Returns `None` off macOS or when `xcrun` fails; the stage then runs with the inherited environment.
pub fn sdk_root() -> Option<&'static str> {
    static SDK_ROOT: OnceLock<Option<String>> = OnceLock::new();
    if !cfg!(target_os = "macos") {
        return None;
    }
    if std::env::var("SDKROOT").is_ok_and(|v| !v.is_empty()) {
        return None;
    }
    SDK_ROOT
        .get_or_init(|| {
            let out = Command::new("xcrun").arg("--show-sdk-path").output().ok()?;
            let path = String::from_utf8_lossy(&out.stdout).trim().to_string();
            (out.status.success() && !path.is_empty()).then_some(path)
        })
        .as_deref()
}
