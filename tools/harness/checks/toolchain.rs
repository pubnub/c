//! External tool readiness (`doctor --tools`) and the opt-in installer (`doctor --fix`).
//!
//! `bootstrap` calls the read-only form after building the CLI. `--fix` is the only code path that
//! installs packages: it prints the command list for the detected OS, refuses when it is unsafe
//! to proceed (not interactive without `--yes`, root without `--allow-root`) and executes only
//! commands built from a fixed package allowlist. It installs cargo-nextest, the Markdown
//! formatter and the compiler cache. Rust itself is never installed here.

use crate::{checks, verification::tool_exists, Result};
use regex::Regex;
use std::{
    collections::BTreeMap,
    io::{BufRead, IsTerminal, Write},
    path::{Path, PathBuf},
    process::Command,
};

/// Operating systems with an install recipe.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Os {
    Macos,
    Linux,
    Windows,
    Other,
}

/// Detect the OS; `HARNESS_FIX_OS=macos|linux|windows` overrides it so tests can run any recipe.
pub fn detect_os() -> Os {
    let name = std::env::var("HARNESS_FIX_OS").unwrap_or_else(|_| std::env::consts::OS.into());
    match name.as_str() {
        "macos" => Os::Macos,
        "linux" => Os::Linux,
        "windows" => Os::Windows,
        _ => Os::Other,
    }
}

/// One step of an install plan: a command or a checked download.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    Command(Vec<String>),
    Fetch {
        url: String,
        sha256: String,
        dest: PathBuf,
    },
}

/// The pinned compiler cache archive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CcachePin {
    pub version: String,
    pub sha256_x86_64: String,
    pub sha256_aarch64: String,
}

/// The version pins and the runtime directory that the install plan needs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pins {
    pub prettier: String,
    pub nextest: String,
    pub gersemi: Option<String>,
    pub llvm_windows: Option<String>,
    pub ccache: Option<CcachePin>,
    /// The harness runtime directory of the checkout.
    pub runtime: PathBuf,
}

/// The steps to run and the notes to print for the tools that the installer cannot cover.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Plan {
    pub steps: Vec<Step>,
    pub notes: Vec<String>,
}

/// Whether the shell runs with administrator rights.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Elevation {
    Elevated,
    NotElevated,
    Unknown,
}

/// The pins of the checkout, read from the policy.
pub fn pins(root: &Path) -> Pins {
    Pins {
        prettier: harness_core::checks::pinned_prettier(root),
        nextest: harness_core::tool_checks::pinned_nextest(root),
        gersemi: pinned_gersemi(root),
        llvm_windows: policy_option(root, "llvm_windows_version"),
        ccache: ccache_pin(root),
        runtime: harness_core::state::directory(root),
    }
}

/// One string key of `repository_tool.options`; None when the policy has none.
fn policy_option(root: &Path, key: &str) -> Option<String> {
    harness_core::load(root)
        .ok()
        .and_then(|c| c.repository_tool)
        .and_then(|tool| {
            tool.options
                .get(key)
                .and_then(|v| v.as_str().map(str::to_owned))
        })
}

/// The compiler cache pin; None unless the version and both digests are in the policy.
fn ccache_pin(root: &Path) -> Option<CcachePin> {
    Some(CcachePin {
        version: policy_option(root, "ccache_version")?,
        sha256_x86_64: policy_option(root, "ccache_sha256_x86_64")?,
        sha256_aarch64: policy_option(root, "ccache_sha256_aarch64")?,
    })
}

/// True when the output of `certutil -hashfile` holds the expected SHA-256: the second line, with
/// its spaces removed, is that digest in any letter case.
pub fn sha256_matches(certutil_output: &str, expected: &str) -> bool {
    let Some(line) = certutil_output.lines().nth(1) else {
        return false;
    };
    let digest: String = line.chars().filter(|c| !c.is_whitespace()).collect();
    digest.len() == 64
        && digest.chars().all(|c| c.is_ascii_hexdigit())
        && digest.to_lowercase() == expected.to_lowercase()
}

/// Read the integrity level of the shell from the output of `whoami /groups`. The mandatory label
/// SID does not depend on the system language.
pub fn elevation_from_whoami(text: &str) -> Elevation {
    let has = |sids: [&str; 2]| {
        text.lines()
            .any(|line| line.split_whitespace().any(|word| sids.contains(&word)))
    };
    if has(["S-1-16-12288", "S-1-16-16384"]) {
        Elevation::Elevated
    } else if has(["S-1-16-8192", "S-1-16-4096"]) {
        Elevation::NotElevated
    } else {
        Elevation::Unknown
    }
}

/// One checked prerequisite.
pub struct ToolStatus {
    pub name: String,
    pub ok: bool,
    pub detail: String,
    /// Install key understood by `install_plan`; empty when only a manual note applies.
    pub key: &'static str,
}

/// Required clang-format major, read from the single source of truth `tools/clang-format.sh`.
pub fn format_major(root: &Path) -> Option<u32> {
    let text = std::fs::read_to_string(root.join("tools/clang-format.sh")).ok()?;
    Regex::new(r"(?m)^REQUIRED_MAJOR=(\d+)\s*$")
        .ok()?
        .captures(&text)?[1]
        .parse()
        .ok()
}

/// Check every external tool the harness profiles need.
pub fn statuses(root: &Path) -> Vec<ToolStatus> {
    let mut out = Vec::new();
    let mut add = |name: &str, ok: bool, detail: String, key: &'static str| {
        out.push(ToolStatus {
            name: name.into(),
            ok,
            detail,
            key,
        })
    };
    let tidy = checks::tidy_resolved();
    add(
        &format!("clang-tidy {}", checks::required_tidy_major()),
        tidy.as_ref()
            .is_some_and(|(_, m)| *m == checks::required_tidy_major()),
        match &tidy {
            Some((p, m)) => format!("{p} (major {m})"),
            None => "not found".into(),
        },
        "clang-tidy",
    );
    match format_major(root) {
        Some(major) => {
            let script = root.join("tools/clang-format.sh");
            let ok = harness_core::process::command(
                "bash",
                [script.as_os_str(), std::ffi::OsStr::new("--version")],
            )
            .and_then(|mut c| c.output())
            .is_ok_and(|o| o.status.success());
            add(
                &format!("clang-format {major}"),
                ok,
                if ok {
                    "tools/clang-format.sh resolves it".into()
                } else {
                    "tools/clang-format.sh cannot resolve it".into()
                },
                "clang-format",
            );
        }
        None => add(
            "clang-format",
            false,
            "REQUIRED_MAJOR not found in tools/clang-format.sh".into(),
            "",
        ),
    }
    for (program, key) in [
        ("cmake", "cmake"),
        ("ninja", "ninja"),
        ("gersemi", "gersemi"),
        ("jq", "jq"),
    ] {
        let ok = tool_exists(program);
        add(
            program,
            ok,
            if ok { "found" } else { "not found" }.into(),
            key,
        );
    }
    // `check markdown` needs the pinned prettier; the lookup mechanics are shared (harness-core).
    // The pin is `repository_tool.options.prettier_version` in harness.json (the pre-commit hook
    // pin must match it; a contract test checks that).
    let pin = harness_core::checks::pinned_prettier(root);
    match harness_core::checks::locate_prettier(root, &pin) {
        Ok(found) => add(
            &format!("prettier {pin}"),
            true,
            format!("{} (found via {})", found.program, found.source),
            "",
        ),
        Err(error) => add(&format!("prettier {pin}"), false, error.to_string(), ""),
    }
    let libclang = crate::libclang().is_ok();
    add(
        "libclang",
        libclang,
        if libclang { "loadable" } else { "not loadable" }.into(),
        "libclang",
    );
    let compiler = ["cc", "clang", "gcc"].into_iter().find(|c| tool_exists(c));
    add(
        "C compiler",
        compiler.is_some(),
        compiler.unwrap_or("not found").into(),
        "",
    );
    out
}

/// A command as program plus arguments; run from the repository root.
pub type Cmd = Vec<String>;

fn cmd(parts: &[&str]) -> Cmd {
    parts.iter().map(|s| s.to_string()).collect()
}

const APT_SCRIPT: &str = "tools/ci/apt-install.sh";

/// The gersemi version pin, `repository_tool.options.gersemi_version` of the policy; None when the
/// policy has none. There is no fallback version.
pub fn pinned_gersemi(root: &Path) -> Option<String> {
    harness_core::load(root)
        .ok()
        .and_then(|c| c.repository_tool)
        .and_then(|tool| {
            tool.options
                .get("gersemi_version")
                .and_then(|v| v.as_str().map(str::to_owned))
        })
}

/// The statuses of the shared CLI as repository statuses; the key is the tool name. The shared
/// launcher already prints and reports these entries, so only the plan and the verdict use them.
fn shared_statuses(root: &Path) -> Vec<ToolStatus> {
    harness_core::tool_checks::statuses(root)
        .into_iter()
        .map(|check| ToolStatus {
            name: check.name.into(),
            ok: check.ok,
            detail: check.detail,
            key: check.name,
        })
        .collect()
}

/// A Windows package manager, in the order the plan checks them.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Manager {
    Winget,
    Choco,
    Scoop,
}

const MANAGERS: [Manager; 3] = [Manager::Winget, Manager::Choco, Manager::Scoop];

impl Manager {
    fn program(self) -> &'static str {
        match self {
            Manager::Winget => "winget",
            Manager::Choco => "choco",
            Manager::Scoop => "scoop",
        }
    }
    /// The package id of `tool` (llvm, cmake, ninja, jq, ccache); None when the manager has none.
    fn id(self, tool: &str) -> Option<&'static str> {
        Some(match (self, tool) {
            (Manager::Winget, "llvm") => "LLVM.LLVM",
            (Manager::Winget, "cmake") => "Kitware.CMake",
            (Manager::Winget, "ninja") => "Ninja-build.Ninja",
            (Manager::Winget, "jq") => "jqlang.jq",
            (Manager::Winget, "ccache") => "Ccache.Ccache",
            (Manager::Choco, "llvm" | "cmake" | "ninja" | "jq" | "ccache") => tool_name(tool),
            (Manager::Scoop, "cmake" | "ninja" | "jq" | "ccache") => tool_name(tool),
            _ => return None,
        })
    }
}

fn tool_name(tool: &str) -> &'static str {
    ["llvm", "cmake", "ninja", "jq", "ccache"]
        .into_iter()
        .find(|name| *name == tool)
        .unwrap_or("")
}

/// The one install command of `tool` for `manager`. Only LLVM carries a version; it needs
/// `llvm_version`. Planning and the allowlist both build commands here.
fn manager_command(manager: Manager, tool: &str, llvm_version: Option<&str>) -> Option<Cmd> {
    let id = manager.id(tool)?;
    let version = if tool == "llvm" {
        Some(llvm_version?)
    } else {
        None
    };
    Some(match manager {
        Manager::Winget => {
            let mut c = cmd(&["winget", "install", "--exact", "--id", id]);
            if let Some(v) = version {
                c.extend(["--version".to_string(), v.to_string()]);
            }
            c.extend(
                [
                    "--accept-package-agreements",
                    "--accept-source-agreements",
                    "--silent",
                ]
                .map(String::from),
            );
            c
        }
        Manager::Choco => {
            let mut c = cmd(&["choco", "install", id, "-y"]);
            if let Some(v) = version {
                c.push(format!("--version={v}"));
            }
            c
        }
        Manager::Scoop => cmd(&["scoop", "install", id]),
    })
}

fn nextest_argv(pins: &Pins) -> Cmd {
    harness_core::tool_checks::nextest_install_argv(&pins.nextest)
}

fn prettier_argv(pins: &Pins) -> Cmd {
    vec![
        "npm".into(),
        "install".into(),
        "--prefix".into(),
        pins.runtime.join("tools").to_string_lossy().into_owned(),
        "--no-save".into(),
        format!("prettier@{}", pins.prettier),
    ]
}

/// The version that `program --version` prints; None when it does not run.
fn program_version(program: &str) -> Option<String> {
    let out = Command::new(program).arg("--version").output().ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

/// The shell elevation for the Chocolatey check. `HARNESS_FIX_ASSUME_ELEVATED=0` is a test knob
/// that can only add a refusal; otherwise `whoami /groups` decides and a failed run is unknown.
fn windows_elevation() -> Elevation {
    if std::env::var("HARNESS_FIX_ASSUME_ELEVATED").as_deref() == Ok("0") {
        return Elevation::NotElevated;
    }
    match Command::new("whoami").arg("/groups").output() {
        Ok(out) if out.status.success() => {
            elevation_from_whoami(&String::from_utf8_lossy(&out.stdout))
        }
        _ => Elevation::Unknown,
    }
}

const CHOCO_ELEVATION_NOTE: &str = "choco: re-run from an elevated shell";

/// The pinned archive URL for `arch` (`x86_64` or `aarch64`).
fn ccache_url(pin: &CcachePin, arch: &str) -> String {
    let v = &pin.version;
    format!("https://github.com/ccache/ccache/releases/download/v{v}/ccache-{v}-windows-{arch}.zip")
}

/// The per-user folder that the compiler cache archive unpacks into.
fn ccache_dest(pin: &CcachePin) -> Option<PathBuf> {
    let cache = default_fetchcontent_cache(&host_env)?;
    Some(
        cache
            .parent()?
            .join("tools")
            .join(format!("ccache-{}", pin.version)),
    )
}

/// The Windows part of the plan: the system packages through the chosen manager, or the notes
/// that say why there are none. The fetch of the compiler cache needs no manager.
fn windows_plan(
    missing: &[&ToolStatus],
    pins: &Pins,
    launcher_present: &dyn Fn(&str) -> bool,
    plan: &mut Plan,
) {
    let has = |key: &str| missing.iter().any(|t| t.key == key);
    let llvm = has("clang-tidy") || has("libclang") || has("clang-format");
    let wanted: Vec<&str> = [
        ("llvm", llvm),
        ("cmake", has("cmake")),
        ("ninja", has("ninja")),
        ("jq", has("jq")),
    ]
    .into_iter()
    .filter_map(|(tool, needed)| needed.then_some(tool))
    .collect();
    let chosen = MANAGERS.iter().position(|m| launcher_present(m.program()));
    let Some(index) = chosen else {
        if !wanted.is_empty() {
            plan.notes.push(
                "no Windows package manager found: install winget (App Installer), Chocolatey or Scoop"
                    .into(),
            );
        }
        let have_launchers = ["curl.exe", "certutil", "tar"]
            .iter()
            .all(|launcher| launcher_present(launcher));
        if let (false, Some(ccache)) = (launcher_present("ccache"), &pins.ccache) {
            if have_launchers {
                let arch = if std::env::consts::ARCH == "aarch64" {
                    "aarch64"
                } else {
                    "x86_64"
                };
                let sha256 = if arch == "aarch64" {
                    &ccache.sha256_aarch64
                } else {
                    &ccache.sha256_x86_64
                };
                if let Some(dest) = ccache_dest(ccache) {
                    plan.steps.push(Step::Fetch {
                        url: ccache_url(ccache, arch),
                        sha256: sha256.clone(),
                        dest,
                    });
                }
            } else {
                plan.notes.push(
                    "ccache: curl, certutil or tar not found; needs Windows 10 version 1803 or later"
                        .into(),
                );
            }
        }
        return;
    };
    let manager = MANAGERS[index];
    let others: Vec<&str> = MANAGERS[index + 1..].iter().map(|m| m.program()).collect();
    plan.notes.push(if others.is_empty() {
        format!("package manager: {}", manager.program())
    } else {
        format!(
            "package manager: {} ({} not checked)",
            manager.program(),
            others.join(", ")
        )
    });
    if manager == Manager::Choco
        && !wanted.is_empty()
        && windows_elevation() == Elevation::NotElevated
    {
        plan.notes.push(CHOCO_ELEVATION_NOTE.into());
        return;
    }
    for tool in wanted {
        match manager_command(manager, tool, pins.llvm_windows.as_deref()) {
            Some(c) => plan.steps.push(Step::Command(c)),
            None if tool == "llvm" && manager == Manager::Scoop => plan.notes.push(
                "llvm: scoop cannot install major 22; install LLVM 22 with winget or Chocolatey"
                    .into(),
            ),
            None => plan.notes.push(
                "llvm: no llvm_windows_version pin in repository_tool.options; not installed"
                    .into(),
            ),
        }
    }
    // The optional compiler cache through the chosen manager; Chocolatey needs elevation.
    let elevated = manager != Manager::Choco || windows_elevation() != Elevation::NotElevated;
    if elevated && !launcher_present("ccache") {
        if let Some(c) = manager_command(manager, "ccache", None) {
            plan.steps.push(Step::Command(c));
        }
    }
}

/// Build the install plan for the missing tools: system packages, then `cargo-nextest`, then the
/// formatter. Only the allowlist can appear here, and `allowed` re-checks every step before it
/// runs. A command whose launcher is absent becomes a note. Without a gersemi pin, gersemi is not
/// installed.
pub fn install_plan(
    os: Os,
    missing: &[&ToolStatus],
    fmt_major: Option<u32>,
    pins: &Pins,
    launcher_present: &dyn Fn(&str) -> bool,
) -> Plan {
    let mut plan = Plan::default();
    let commands = system_commands(os, missing, fmt_major);
    plan.steps.extend(commands.into_iter().map(Step::Command));
    if os == Os::Windows {
        windows_plan(missing, pins, launcher_present, &mut plan);
    }
    if !launcher_present("ccache") {
        match os {
            Os::Macos if launcher_present("brew") => plan
                .steps
                .push(Step::Command(cmd(&["brew", "install", "ccache"]))),
            Os::Linux if launcher_present("bash") => plan
                .steps
                .push(Step::Command(cmd(&["bash", APT_SCRIPT, "ccache"]))),
            _ => {}
        }
    }
    if os != Os::Other && missing.iter().any(|t| t.key == "gersemi") {
        if let Some(pin) = pins.gersemi.as_deref() {
            if launcher_present("pipx") {
                plan.steps.push(Step::Command(cmd(&[
                    "pipx",
                    "install",
                    &format!("gersemi=={pin}"),
                ])));
            }
        }
    }
    if missing.iter().any(|t| t.key == "cargo-nextest") {
        if launcher_present("cargo") {
            plan.steps.push(Step::Command(nextest_argv(pins)));
        } else {
            plan.notes
                .push("cargo-nextest: cargo not found; install Rust with rustup".into());
        }
    }
    if missing.iter().any(|t| t.name.starts_with("prettier")) {
        let explicit = std::env::var("HARNESS_PRETTIER")
            .ok()
            .filter(|v| !v.is_empty())
            .and_then(|program| program_version(&program));
        if let Some(found) = explicit {
            plan.notes.push(format!(
                "prettier: HARNESS_PRETTIER points at version {found}; not replaced"
            ));
        } else if launcher_present("npm") {
            plan.steps.push(Step::Command(prettier_argv(pins)));
        } else {
            plan.notes
                .push("prettier: npm not found; install Node.js".into());
        }
    }
    plan
}

/// The macOS and Linux system package commands.
fn system_commands(os: Os, missing: &[&ToolStatus], fmt_major: Option<u32>) -> Vec<Cmd> {
    let has = |key: &str| missing.iter().any(|t| t.key == key);
    let tidy = checks::required_tidy_major();
    let mut plan = Vec::new();
    match os {
        Os::Macos => {
            let mut llvm: Vec<u32> = Vec::new();
            if has("clang-tidy") || has("libclang") {
                llvm.push(tidy);
            }
            if let (true, Some(m)) = (has("clang-format"), fmt_major) {
                if !llvm.contains(&m) {
                    llvm.push(m);
                }
            }
            for v in llvm {
                plan.push(cmd(&["brew", "install", &format!("llvm@{v}")]));
            }
            for (key, pkg) in [("cmake", "cmake"), ("ninja", "ninja"), ("jq", "jq")] {
                if has(key) {
                    plan.push(cmd(&["brew", "install", pkg]));
                }
            }
        }
        Os::Linux => {
            let mut by_version: Vec<(u32, Vec<String>)> = Vec::new();
            let mut push =
                |v: u32, pkg: String| match by_version.iter_mut().find(|(ver, _)| *ver == v) {
                    Some((_, pkgs)) => pkgs.push(pkg),
                    None => by_version.push((v, vec![pkg])),
                };
            if has("clang-tidy") {
                push(tidy, format!("clang-tidy-{tidy}"));
            }
            if has("libclang") {
                push(tidy, "libclang-dev".into());
            }
            if let (true, Some(m)) = (has("clang-format"), fmt_major) {
                push(m, format!("clang-format-{m}"));
            }
            for (v, pkgs) in by_version {
                let mut c = cmd(&["bash", APT_SCRIPT, "--llvm", &v.to_string()]);
                c.extend(pkgs);
                plan.push(c);
            }
            let plain: Vec<&str> = [("cmake", "cmake"), ("ninja", "ninja-build"), ("jq", "jq")]
                .into_iter()
                .filter(|(k, _)| has(k))
                .map(|(_, p)| p)
                .collect();
            if !plain.is_empty() {
                let mut c = cmd(&["bash", APT_SCRIPT]);
                c.extend(plain.into_iter().map(String::from));
                plan.push(c);
            }
        }
        Os::Windows | Os::Other => {}
    }
    plan
}

/// The fixed allowlist: true only for a step assembled from approved programs and package
/// names. Anything else is never executed. Versioned tools pass only at the pinned version.
pub fn allowed(step: &Step, fmt_major: Option<u32>, pins: &Pins) -> bool {
    match step {
        Step::Command(c) => {
            command_allowed(c, fmt_major, pins.gersemi.as_deref())
                || *c == nextest_argv(pins)
                || *c == prettier_argv(pins)
                || windows_command_allowed(c, pins)
        }
        Step::Fetch { url, sha256, dest } => pins.ccache.as_ref().is_some_and(|pin| {
            let pinned = [
                ("x86_64", &pin.sha256_x86_64),
                ("aarch64", &pin.sha256_aarch64),
            ]
            .iter()
            .any(|(arch, sha)| *url == ccache_url(pin, arch) && sha256 == *sha);
            // Only the suffix is checked: the planner derives the base folder from the process
            // environment (`ccache_dest`), so an exact comparison would make the allowlist depend
            // on the host and on the test environment. The pinned version is still part of it.
            pinned
                && dest.ends_with(
                    Path::new("pubnub-sdk-c")
                        .join("tools")
                        .join(format!("ccache-{}", pin.version)),
                )
        }),
    }
}

/// True when `c` is a command that `manager_command` builds for some manager and tool.
fn windows_command_allowed(c: &[String], pins: &Pins) -> bool {
    MANAGERS.iter().any(|manager| {
        ["llvm", "cmake", "ninja", "jq", "ccache"]
            .iter()
            .any(|tool| {
                manager_command(*manager, tool, pins.llvm_windows.as_deref()).as_deref() == Some(c)
            })
    })
}

fn command_allowed(c: &[String], fmt_major: Option<u32>, pin: Option<&str>) -> bool {
    let tidy = checks::required_tidy_major();
    let llvm_ok = |v: &str| {
        v.parse::<u32>()
            .is_ok_and(|n| n == tidy || Some(n) == fmt_major)
    };
    let apt_pkg_ok = |p: &str| {
        let plain = ["libclang-dev", "cmake", "ninja-build", "jq", "ccache"].contains(&p);
        let versioned = p == format!("clang-tidy-{tidy}")
            || fmt_major.is_some_and(|m| p == format!("clang-format-{m}"));
        plain || versioned
    };
    match c.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["brew", "install", pkg] => {
            ["cmake", "ninja", "jq", "ccache"].contains(pkg)
                || pkg.strip_prefix("llvm@").is_some_and(llvm_ok)
        }
        ["pipx", "install", pkg] => pin.is_some_and(|pin| *pkg == format!("gersemi=={pin}")),
        ["bash", script, rest @ ..] if *script == APT_SCRIPT => {
            let pkgs = match rest {
                ["--llvm", v, pkgs @ ..] if llvm_ok(v) => pkgs,
                [first, ..] if first.starts_with('-') => return false,
                pkgs => pkgs,
            };
            !pkgs.is_empty() && pkgs.iter().all(|p| apt_pkg_ok(p))
        }
        _ => false,
    }
}

/// The install suggestion for a missing jq on Windows; None on every other host.
fn windows_jq_note(host: &str, missing: &[&ToolStatus]) -> Option<String> {
    if host == "windows" && missing.iter().any(|t| t.key == "jq") {
        Some(format!("jq: {}", choco_suggestion("jq")))
    } else {
        None
    }
}

/// Manual notes for what the installer does not cover.
fn manual_notes(root: &Path, os: Os, missing: &[&ToolStatus]) -> Vec<String> {
    let mut notes = Vec::new();
    if missing.iter().any(|t| t.name == "C compiler") {
        notes.push(
            match os {
                Os::Macos => "C compiler: xcode-select --install",
                _ => "C compiler: install build-essential (or your distribution's equivalent)",
            }
            .into(),
        );
    }
    if missing.iter().any(|t| t.key == "gersemi") && pinned_gersemi(root).is_none() {
        notes.push(
            "gersemi: no version pin in repository_tool.options.gersemi_version; not installed"
                .into(),
        );
    } else if missing.iter().any(|t| t.key == "gersemi") && !tool_exists("pipx") {
        notes.push(
            match os {
                Os::Macos => "gersemi: pipx is missing; run brew install pipx first",
                _ => "gersemi: pipx is missing; install it (for example apt install pipx) first",
            }
            .into(),
        );
    }
    if missing.iter().any(|t| t.name.starts_with("prettier")) {
        notes.push(format!(
            "prettier: needs version {}; on PATH, or at {} (the engineer may set HARNESS_PRETTIER in their own terminal)",
            harness_core::checks::pinned_prettier(root),
            harness_core::checks::local_prettier(root).display()
        ));
    }
    if missing.iter().any(|t| t.key == "libclang") {
        notes.push("libclang: set LIBCLANG_PATH to the directory holding libclang if installed in a non-default location".into());
    }
    let host = std::env::var("HARNESS_FIX_OS").unwrap_or_else(|_| std::env::consts::OS.into());
    if let Some(note) = windows_jq_note(&host, missing) {
        notes.push(note);
    }
    notes
}

/// Version of cmocka from pkg-config, or "found" when only a header is present; None when absent.
fn cmocka_version() -> Option<String> {
    if let Ok(out) = Command::new("pkg-config")
        .args(["--modversion", "cmocka"])
        .output()
    {
        let v = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if out.status.success() && !v.is_empty() {
            return Some(v);
        }
    }
    [
        "/usr/include",
        "/usr/local/include",
        "/opt/homebrew/include",
    ]
    .iter()
    .any(|d| Path::new(d).join("cmocka.h").is_file())
    .then(|| "found".into())
}

/// Version of ccache from `ccache --version`; None when absent.
fn ccache_version() -> Option<String> {
    let version = policy_ccache_version();
    let folder = ccache_dir(&host_env, version.as_deref()).map(|dir| {
        dir.join(if cfg!(windows) {
            "ccache.exe"
        } else {
            "ccache"
        })
    });
    let out = Command::new("ccache")
        .arg("--version")
        .output()
        .ok()
        .or_else(|| Command::new(folder?).arg("--version").output().ok())?;
    let text = String::from_utf8_lossy(&out.stdout);
    let first = text.lines().next()?;
    Some(
        first
            .split_whitespace()
            .nth(2)
            .unwrap_or("found")
            .to_string(),
    )
}

/// Install line for an optional package on the host; package names on Windows are unverified.
fn optional_install_line(os: Os, brew_pkg: &str, apt_pkg: &str, choco_pkg: &str) -> String {
    match os {
        Os::Macos => format!("brew install {brew_pkg}"),
        Os::Linux if tool_exists("apt-get") => format!("sudo apt-get install {apt_pkg}"),
        Os::Windows => choco_suggestion(choco_pkg),
        _ => "see the package manager documentation for cmocka and ccache".into(),
    }
}

/// The Windows install suggestion; no package name was verified on a Windows host.
fn choco_suggestion(choco_pkg: &str) -> String {
    format!("choco install {choco_pkg} (suggestion; package name not verified on this host)")
}

/// The Rust version the shared workspace pins, which the launcher exports; None without the file.
fn pinned_rust(root: &Path) -> Option<String> {
    let text = std::fs::read_to_string(root.join("tools/harness-cli/rust-toolchain.toml")).ok()?;
    let channel = Regex::new(r#"(?m)^channel\s*=\s*"([^"]+)""#).ok()?;
    Some(channel.captures(&text)?[1].to_string())
}

/// The note for a `cargo` that is not at the pin, from the output of `cargo --version` (None when
/// it does not run). Only rustup reads `rust-toolchain.toml`; another cargo ignores it silently.
fn rust_pin_note(pin: &str, cargo_version: Option<&str>) -> Option<String> {
    let fix = "Install Rust through rustup, and unset RUSTUP_TOOLCHAIN if you set it.";
    match cargo_version.and_then(|text| text.split_whitespace().nth(1)) {
        Some(found) if found == pin => None,
        Some(found) => Some(format!(
            "Rust: cargo is {found}, tools/harness-cli/rust-toolchain.toml pins {pin}: builds and lints here can differ from CI. {fix}"
        )),
        None => Some(format!(
            "Rust: the pinned {pin} is not installed or cargo does not run. rustup installs it on the next build. {fix}"
        )),
    }
}

/// `rust_pin_note` for the cargo that runs at `root`. It never lets rustup download a toolchain.
fn rust_note(root: &Path) -> Option<String> {
    let pin = pinned_rust(root)?;
    let output = Command::new("cargo")
        .arg("--version")
        .current_dir(root)
        .env("RUSTUP_AUTO_INSTALL", "0")
        .output();
    let version = output
        .ok()
        .filter(|out| out.status.success())
        .map(|out| String::from_utf8_lossy(&out.stdout).into_owned());
    rust_pin_note(&pin, version.as_deref())
}

/// The Rust version note and the optional tools: never part of the verdict; the compiler cache is installed only after a second confirmation.
fn print_optional(root: &Path, os: Os) {
    if let Some(note) = rust_note(root) {
        println!("  note: {note}");
    }
    match cmocka_version() {
        Some(v) => println!("ok     : cmocka {v}"),
        None => println!(
            "  note: cmocka: not found (optional). Tests fetch cmocka 2.0.2 with FetchContent. Install to skip the download: {}",
            optional_install_line(os, "cmocka", "libcmocka-dev", "cmocka")
        ),
    }
    match ccache_version() {
        Some(v) => println!("ok     : ccache {v}"),
        None => println!(
            "  note: ccache: not found (optional). Compiler cache; can shorten compile time. Install with: bash tools/harness.sh doctor --fix --with-optional (or {})",
            optional_install_line(os, "ccache", "ccache", "ccache")
        ),
    }
}

/// Variables and directories for configure stages. A variable the caller already set, even to an
/// empty value, is never replaced; an empty `PUBNUB_FETCHCONTENT_CACHE` disables the shared cache.
/// The default cache is a per-user cache directory (see `default_fetchcontent_cache`), so every
/// worktree of the repository shares it. It is outside `.git/`: a FetchContent configure of a
/// dependency such as cmocka fails there with "configure_file attempted to configure a file into
/// a source directory".
fn configure_with(
    env: &dyn Fn(&str) -> Option<String>,
    ccache: bool,
) -> (BTreeMap<String, String>, Vec<String>) {
    let mut variables = BTreeMap::new();
    let mut directories = vec![];
    if env("PUBNUB_FETCHCONTENT_CACHE").is_none() {
        if let Some(dir) = default_fetchcontent_cache(env) {
            // FetchContent subbuild trees are generator-specific; the runner fills in the slug.
            let dir = format!(
                "{}-{}",
                dir.to_string_lossy(),
                harness_core::process::GENERATOR_SLUG_PLACEHOLDER
            );
            variables.insert("PUBNUB_FETCHCONTENT_CACHE".to_string(), dir.clone());
            directories.push(dir);
        }
    }
    if ccache && env("PUBNUB_CCACHE").is_none() {
        variables.insert("PUBNUB_CCACHE".to_string(), "1".to_string());
    }
    (variables, directories)
}

/// Value of an environment variable that is set and non-empty.
fn env_nonempty(env: &dyn Fn(&str) -> Option<String>, key: &str) -> Option<String> {
    env(key).filter(|v| !v.is_empty())
}

/// Default shared FetchContent cache: a user-writable per-OS cache directory that needs no admin
/// rights and lies outside the repository. None when the home location cannot be determined.
/// macOS: `$HOME/Library/Caches/pubnub-sdk-c/fetchcontent`. Windows: `%LOCALAPPDATA%` (else
/// `%USERPROFILE%\AppData\Local`) `\pubnub-sdk-c\fetchcontent`. Other unix: `$XDG_CACHE_HOME`
/// (else `$HOME/.cache`) `/pubnub-sdk-c/fetchcontent`.
fn default_fetchcontent_cache(env: &dyn Fn(&str) -> Option<String>) -> Option<PathBuf> {
    let base = if cfg!(target_os = "macos") {
        PathBuf::from(env_nonempty(env, "HOME")?).join("Library/Caches")
    } else if cfg!(target_os = "windows") {
        match env_nonempty(env, "LOCALAPPDATA") {
            Some(dir) => PathBuf::from(dir),
            None => PathBuf::from(env_nonempty(env, "USERPROFILE")?).join("AppData/Local"),
        }
    } else {
        match env_nonempty(env, "XDG_CACHE_HOME") {
            Some(dir) => PathBuf::from(dir),
            None => PathBuf::from(env_nonempty(env, "HOME")?).join(".cache"),
        }
    };
    Some(base.join("pubnub-sdk-c").join("fetchcontent"))
}

/// The ccache version used when the policy has no pin.
const DEFAULT_CCACHE_VERSION: &str = "4.14.4";

/// The per-user folder that holds an installed compiler cache of `version`; None when the folder
/// has no `ccache` program (`ccache.exe` on Windows).
fn ccache_dir(env: &dyn Fn(&str) -> Option<String>, version: Option<&str>) -> Option<PathBuf> {
    let base = default_fetchcontent_cache(env)?;
    let folder = base.parent()?.join("tools").join(format!(
        "ccache-{}",
        version.unwrap_or(DEFAULT_CCACHE_VERSION)
    ));
    let program = if cfg!(windows) {
        "ccache.exe"
    } else {
        "ccache"
    };
    folder.join(program).is_file().then_some(folder)
}

/// The ccache version of the policy of the current checkout; None without a pin. Assumes that the
/// harness runs from the checkout root: `configure_environment` has no root parameter.
fn policy_ccache_version() -> Option<String> {
    policy_option(&std::env::current_dir().ok()?, "ccache_version")
}

/// Configure-stage variables and directories for this host (see `configure_with`). The compiler
/// cache is found on `PATH` or in the per-user tools folder; the folder is exported as
/// `PUBNUB_CCACHE_DIR` for `cmake/compiler.cmake`.
pub fn configure_environment() -> (BTreeMap<String, String>, Vec<String>) {
    let version = policy_ccache_version();
    let folder = ccache_dir(&host_env, version.as_deref());
    let on_path = tool_exists("ccache");
    let (mut variables, directories) = configure_with(&host_env, on_path || folder.is_some());
    // PATH first: a ccache on PATH wins in CMake, so the folder is exported only without one.
    if let Some(folder) = folder.filter(|_| !on_path) {
        if host_env("PUBNUB_CCACHE_DIR").is_none() {
            variables.insert(
                "PUBNUB_CCACHE_DIR".to_string(),
                folder.to_string_lossy().into_owned(),
            );
        }
    }
    (variables, directories)
}

/// One variable of the harness process environment; None when unset.
fn host_env(key: &str) -> Option<String> {
    let value = std::env::var_os(key)?;
    Some(value.to_string_lossy().into_owned())
}

/// The Git hook types `.pre-commit-config.yaml` lists in `default_install_hook_types`, and those
/// whose hook file is absent. A missing file, key or list gives no configured type.
fn git_hooks(root: &Path) -> (Vec<String>, Vec<String>) {
    let Ok(text) = std::fs::read_to_string(root.join(".pre-commit-config.yaml")) else {
        return (vec![], vec![]);
    };
    let configured: Vec<String> = text
        .lines()
        .find_map(|line| line.strip_prefix("default_install_hook_types:"))
        .and_then(|rest| {
            let inner = rest.split_once('[')?.1.split_once(']')?.0;
            Some(
                inner
                    .split(',')
                    .map(|kind| kind.trim().to_owned())
                    .filter(|kind| !kind.is_empty())
                    .collect(),
            )
        })
        .unwrap_or_default();
    let missing = configured
        .iter()
        .filter(|kind| {
            let out = std::process::Command::new("git")
                .current_dir(root)
                .args(["rev-parse", "--git-path", &format!("hooks/{kind}")])
                .output();
            match out {
                Ok(out) if out.status.success() => {
                    let path = String::from_utf8_lossy(&out.stdout).trim().to_owned();
                    let path = root.join(path);
                    !path.exists()
                }
                _ => false,
            }
        })
        .cloned()
        .collect();
    (configured, missing)
}

/// Read-only structured readiness and proposed installation argv; never installs tools.
pub fn inspect_json(root: &Path) -> serde_json::Value {
    let os = detect_os();
    let mut all = statuses(root);
    let shown = all.len();
    all.extend(shared_statuses(root));
    let missing: Vec<&ToolStatus> = all.iter().filter(|t| !t.ok).collect();
    let mut notes = manual_notes(root, os, &missing);
    notes.extend(rust_note(root));
    let hooks = git_hooks(root);
    for kind in &hooks.1 {
        notes.push(format!(
            "Git hook not installed: {kind}. Run bash tools/install-hooks.sh."
        ));
    }
    let plan = install_plan(os, &missing, format_major(root), &pins(root), &|name| {
        tool_exists(name)
    });
    notes.extend(plan.notes.iter().cloned());
    let argv: Vec<&Cmd> = plan
        .steps
        .iter()
        .filter_map(|step| match step {
            Step::Command(c) => Some(c),
            Step::Fetch { .. } => None,
        })
        .collect();
    let typed: Vec<serde_json::Value> = plan
        .steps
        .iter()
        .map(|step| match step {
            Step::Command(c) => serde_json::json!({"kind":"command","argv":c}),
            Step::Fetch { url, sha256, dest } => serde_json::json!({"kind":"fetch","url":url,"sha256":sha256,"dest":dest.to_string_lossy()}),
        })
        .collect();
    serde_json::json!({"schema_version":1,"kind":"repository_prerequisites","ready":missing.is_empty(),"tools":all[..shown].iter().map(|t|serde_json::json!({"name":t.name,"ready":t.ok,"status":if t.ok{"ok"}else{"missing"},"detail":t.detail,"key":t.key})).collect::<Vec<_>>(),"git_hooks":{"configured":hooks.0,"missing":hooks.1},"proposed_install_argv":argv,"proposed_install_steps":typed,"notes":notes,"execution":"No installation ran. doctor --fix is a separate explicit operation."})
}
/// Options for `doctor --tools` / `--fix`.
#[derive(Default)]
pub struct Options {
    pub fix: bool,
    pub yes: bool,
    pub allow_root: bool,
    pub allow_modified_script: bool,
    pub with_optional: bool,
}

const APT_SCRIPT_NOTE: &str =
    "runs tools/ci/apt-install.sh from this checkout with sudo; review it before approving";

/// True when the installer script differs from the index/HEAD, or git cannot tell (fail closed).
fn script_modified(root: &Path) -> bool {
    match std::process::Command::new("git")
        .current_dir(root)
        .args(["status", "--porcelain", "--", APT_SCRIPT])
        .output()
    {
        Ok(out) if out.status.success() => !out.stdout.iter().all(u8::is_ascii_whitespace),
        _ => true,
    }
}

/// Test-only knob: `HARNESS_FIX_ASSUME_ROOT=1` makes the root guard fire for non-root test runs.
/// It can only add a refusal, never remove one, so it is safe in the release binary.
fn is_root() -> bool {
    if std::env::var("HARNESS_FIX_ASSUME_ROOT").as_deref() == Ok("1") {
        return true;
    }
    #[cfg(unix)]
    // SAFETY: geteuid has no preconditions and cannot fail.
    let root = unsafe { libc::geteuid() == 0 };
    // Windows has no root user; the Windows plan checks elevation by the integrity label.
    #[cfg(not(unix))]
    let root = false;
    root
}

/// Print tool readiness and the install commands; with `fix`, run them after the guards.
///
/// Returns 0 when everything is present (or every install succeeded), 2 when tools are missing and
/// nothing was installed, 1 when a refused or failed install leaves tools missing.
pub fn run(root: &Path, o: &Options) -> Result<i32> {
    run_with(
        root,
        o,
        std::io::stdin().is_terminal(),
        &mut std::io::stdin().lock(),
    )
}

/// The question that precedes the optional ccache install.
pub const CCACHE_QUESTION: &str = "ccache can shorten compile time. Install it? [y/N]";

/// Ask the optional-install question; true only for `y`, `Y` or `yes`. Any other line, a read
/// error and end of input all answer no.
pub fn ask_optional(out: &mut dyn std::io::Write, input: &mut dyn BufRead) -> bool {
    let _ = writeln!(out, "{CCACHE_QUESTION}");
    let _ = out.flush();
    let mut answer = String::new();
    input.read_line(&mut answer).is_ok() && matches!(answer.trim(), "y" | "Y" | "yes")
}

/// True for the compiler cache steps, which are optional; every other step is required.
fn is_optional_step(step: &Step) -> bool {
    match step {
        Step::Fetch { .. } => true,
        Step::Command(c) => {
            let argv: Vec<&str> = c.iter().map(String::as_str).collect();
            matches!(argv.as_slice(), ["brew", "install", "ccache"])
                || *c == cmd(&["bash", APT_SCRIPT, "ccache"])
                || MANAGERS
                    .iter()
                    .any(|m| manager_command(*m, "ccache", None).as_deref() == Some(c.as_slice()))
        }
    }
}

/// Whether `doctor` stops before any install. Nothing missing ends the run, except for
/// `--fix --with-optional` on a host without the optional compiler cache, which still installs it.
pub fn exits_early(missing_len: usize, fix: bool, with_optional: bool, ccache_found: bool) -> bool {
    missing_len == 0 && !(fix && with_optional && !ccache_found)
}

pub fn run_with(
    root: &Path,
    o: &Options,
    interactive: bool,
    input: &mut dyn BufRead,
) -> Result<i32> {
    let os = detect_os();
    let fmt = format_major(root);
    let mut all = statuses(root);
    for t in &all {
        println!(
            "{}: {} - {}",
            if t.ok { "ok     " } else { "MISSING" },
            t.name,
            t.detail
        );
    }
    all.extend(shared_statuses(root));
    print_optional(root, os);
    let missing: Vec<&ToolStatus> = all.iter().filter(|t| !t.ok).collect();
    // One answer for the early exit and for the planner, so that both agree on the compiler cache.
    let ccache_found = tool_exists("ccache")
        || ccache_dir(&host_env, policy_ccache_version().as_deref()).is_some();
    if exits_early(missing.len(), o.fix, o.with_optional, ccache_found) {
        println!("tools: all present");
        return Ok(0);
    }
    let pins = pins(root);
    let planned = install_plan(os, &missing, fmt, &pins, &|name| {
        if name == "ccache" {
            ccache_found
        } else {
            tool_exists(name)
        }
    });
    let plan = planned.steps;
    if os == Os::Other {
        println!("No install recipe for this OS; install the missing tools manually.");
    } else {
        println!("Install commands for {os:?}:");
        for step in &plan {
            println!("  {}", step_text(step));
        }
    }
    let uses_script = plan.iter().any(
        |step| matches!(step, Step::Command(c) if c.get(1).map(String::as_str) == Some(APT_SCRIPT)),
    );
    if uses_script {
        println!("  note: {APT_SCRIPT_NOTE}");
    }
    for note in manual_notes(root, os, &missing)
        .iter()
        .chain(&planned.notes)
    {
        println!("  note: {note}");
    }
    let refused_elevation = planned.notes.iter().any(|n| n == CHOCO_ELEVATION_NOTE);
    if !o.fix {
        println!("Run `bash tools/harness.sh doctor --fix` to run these commands after confirmation (opt-in).");
        return Ok(2);
    }
    if plan.is_empty() {
        println!("doctor --fix: nothing the installer can run; follow the notes above.");
        return Ok(1);
    }
    if is_root() && !o.allow_root {
        println!("doctor --fix: refusing to run as root; use --allow-root to override.");
        return Ok(1);
    }
    if !interactive && !o.yes {
        println!("doctor --fix: refusing in a non-interactive session without --yes.");
        return Ok(1);
    }
    if let Some(bad) = plan.iter().find(|step| !allowed(step, fmt, &pins)) {
        println!(
            "doctor --fix: refusing, command outside the allowlist: {}",
            step_text(bad)
        );
        return Ok(1);
    }
    if uses_script && !o.allow_modified_script && script_modified(root) {
        println!(
            "doctor --fix: refusing, {APT_SCRIPT} has uncommitted modifications; commit or revert them, or pass --allow-modified-script."
        );
        return Ok(1);
    }
    let (optional, required): (Vec<Step>, Vec<Step>) =
        plan.iter().cloned().partition(is_optional_step);
    if !o.yes && !required.is_empty() {
        print!("Run these {} command(s)? [y/N] ", required.len());
        std::io::stdout().flush()?;
        let mut answer = String::new();
        input.read_line(&mut answer)?;
        if !matches!(answer.trim(), "y" | "Y" | "yes") {
            println!("doctor --fix: cancelled.");
            return Ok(1);
        }
    }
    let mut code = execute_plan(root, &required, fmt, &pins)?;
    if !optional.is_empty() {
        let run_optional = if o.with_optional {
            true
        } else if o.yes {
            println!("ccache: optional install skipped; pass --with-optional");
            false
        } else {
            ask_optional(&mut std::io::stdout(), input)
        };
        if run_optional {
            code |= execute_plan(root, &optional, fmt, &pins)?;
        }
    }
    Ok(if refused_elevation { 1 } else { code })
}

/// The text of a step in plan listings and refusals.
fn step_text(step: &Step) -> String {
    match step {
        Step::Command(c) => c.join(" "),
        Step::Fetch { url, .. } => format!("fetch {url}"),
    }
}

/// The exit code of a command, 1 when it did not start or ended by a signal.
fn exit_code(status: std::io::Result<std::process::ExitStatus>) -> i32 {
    status.ok().and_then(|s| s.code()).unwrap_or(1)
}

/// Download, check and unpack one archive: `curl.exe`, then `certutil -hashfile`, then `tar`.
/// The archive lies next to `dest`. A digest mismatch deletes the archive and installs nothing.
/// Returns 0 on success, else the exit code of the failing command.
fn run_fetch(url: &str, sha256: &str, dest: &Path) -> i32 {
    let Some(name) = dest.file_name() else {
        return 1;
    };
    let archive = dest.with_file_name(format!("{}.zip", name.to_string_lossy()));
    if let Some(parent) = archive.parent() {
        if std::fs::create_dir_all(parent).is_err() {
            return 1;
        }
    }
    let code = exit_code(
        Command::new("curl.exe")
            .args(["-fsSL", "-o"])
            .arg(&archive)
            .arg(url)
            .status(),
    );
    if code != 0 {
        let _ = std::fs::remove_file(&archive);
        println!("ccache: download failed (exit {code})");
        return code;
    }
    let digest = Command::new("certutil")
        .arg("-hashfile")
        .arg(&archive)
        .arg("SHA256")
        .output();
    let matches = digest.as_ref().is_ok_and(|out| {
        out.status.success() && sha256_matches(&String::from_utf8_lossy(&out.stdout), sha256)
    });
    if !matches {
        let _ = std::fs::remove_file(&archive);
        println!("ccache: SHA-256 mismatch for {url}; nothing installed");
        return 1;
    }
    if std::fs::create_dir_all(dest).is_err() {
        let _ = std::fs::remove_file(&archive);
        return 1;
    }
    // The release zip keeps every file under one top-level folder; strip it so that `ccache.exe`
    // lands at the root of `dest`, where the lookup expects it.
    let code = exit_code(
        Command::new("tar")
            .arg("-xf")
            .arg(&archive)
            .arg("-C")
            .arg(dest)
            .arg("--strip-components=1")
            .status(),
    );
    let _ = std::fs::remove_file(&archive);
    if code != 0 {
        println!("ccache: unpack failed (exit {code})");
    }
    code
}

/// Run each allowlisted step from `root`, printing its exit status; non-zero if any failed or
/// was refused. Every step is re-checked against the allowlist immediately before it runs.
pub fn execute_plan(root: &Path, plan: &[Step], fmt: Option<u32>, pins: &Pins) -> Result<i32> {
    let mut failed = false;
    for (i, step) in plan.iter().enumerate() {
        if !allowed(step, fmt, pins) {
            println!(
                "[{}/{}] REFUSED (not allowlisted): {}",
                i + 1,
                plan.len(),
                step_text(step)
            );
            failed = true;
            continue;
        }
        let c = match step {
            Step::Command(c) => c,
            Step::Fetch { url, sha256, dest } => {
                let code = run_fetch(url, sha256, dest);
                println!("[{}/{}] fetch {url} -> exit {code}", i + 1, plan.len());
                failed |= code != 0;
                continue;
            }
        };
        let status = Command::new(&c[0]).args(&c[1..]).current_dir(root).status();
        let ok = status.as_ref().is_ok_and(|s| s.success());
        let shown = match &status {
            Ok(s) => s.code().map_or("signal".to_string(), |n| n.to_string()),
            Err(e) => format!("not started: {e}"),
        };
        println!("[{}/{}] {} -> exit {shown}", i + 1, plan.len(), c.join(" "));
        failed |= !ok;
    }
    Ok(i32::from(failed))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn s(parts: &[&str]) -> Step {
        Step::Command(cmd(parts))
    }
    fn test_pins(gersemi: Option<&str>) -> Pins {
        Pins {
            prettier: "pinned-prettier".into(),
            nextest: String::new(),
            gersemi: gersemi.map(str::to_owned),
            llvm_windows: None,
            ccache: None,
            runtime: PathBuf::new(),
        }
    }
    fn present(_: &str) -> bool {
        true
    }
    #[test]
    /// The default cache is per-OS, outside the repository, and honors the XDG override on unix.
    fn default_cache_follows_os_cache_directory() {
        let vars = |pairs: &'static [(&'static str, &'static str)]| {
            move |key: &str| {
                pairs
                    .iter()
                    .find(|(k, _)| *k == key)
                    .map(|(_, v)| v.to_string())
            }
        };
        let tail = Path::new("pubnub-sdk-c").join("fetchcontent");
        if cfg!(target_os = "macos") {
            let env = vars(&[("HOME", "/h"), ("XDG_CACHE_HOME", "/x")]);
            let want = Path::new("/h/Library/Caches").join(&tail);
            assert_eq!(default_fetchcontent_cache(&env), Some(want));
        } else if cfg!(target_os = "windows") {
            let env = vars(&[("LOCALAPPDATA", "C:/l"), ("USERPROFILE", "C:/u")]);
            assert_eq!(
                default_fetchcontent_cache(&env),
                Some(Path::new("C:/l").join(&tail))
            );
            let env = vars(&[("LOCALAPPDATA", ""), ("USERPROFILE", "C:/u")]);
            let want = Path::new("C:/u/AppData/Local").join(&tail);
            assert_eq!(default_fetchcontent_cache(&env), Some(want));
        } else {
            let env = vars(&[("HOME", "/h"), ("XDG_CACHE_HOME", "/x")]);
            assert_eq!(
                default_fetchcontent_cache(&env),
                Some(Path::new("/x").join(&tail))
            );
            let env = vars(&[("HOME", "/h"), ("XDG_CACHE_HOME", "")]);
            let want = Path::new("/h/.cache").join(&tail);
            assert_eq!(default_fetchcontent_cache(&env), Some(want));
        }
        assert_eq!(default_fetchcontent_cache(&vars(&[])), None);
    }
    #[test]
    /// The default cache directory is keyed by the generator through the runner placeholder.
    fn default_cache_is_keyed_by_generator() {
        let env = |key: &str| {
            matches!(
                key,
                "HOME" | "XDG_CACHE_HOME" | "LOCALAPPDATA" | "USERPROFILE"
            )
            .then(|| "/h".to_string())
        };
        let (variables, directories) = configure_with(&env, false);
        let value = &variables["PUBNUB_FETCHCONTENT_CACHE"];
        assert!(value.ends_with("fetchcontent-{generator}"), "{value}");
        assert_eq!(directories, vec![value.clone()]);
    }
    #[test]
    /// An explicit cache variable, even empty, suppresses the default and its directory.
    fn explicit_cache_variable_is_kept() {
        let env = |key: &str| (key == "PUBNUB_FETCHCONTENT_CACHE").then(String::new);
        let (variables, directories) = configure_with(&env, false);
        assert!(variables.is_empty() && directories.is_empty());
    }
    #[test]
    /// A cargo at another version, or one that does not run, gets a note; the pinned one gets none.
    fn rust_pin_note_reports_only_a_cargo_off_the_pin() {
        let pin = "1.90.1";
        assert_eq!(
            rust_pin_note(pin, Some("cargo 1.90.1 (abc 2025-09-14)\n")),
            None
        );
        let other = rust_pin_note(pin, Some("cargo 1.90.10 (abc 2025-09-14)\n")).unwrap();
        assert!(
            other.contains("cargo is 1.90.10") && other.contains("pins 1.90.1:"),
            "{other}"
        );
        let absent = rust_pin_note(pin, None).unwrap();
        assert!(absent.contains("1.90.1 is not installed"), "{absent}");
    }
    #[test]
    /// The pin is read from `rust-toolchain.toml`; a repository without the file has none.
    fn rust_pin_is_the_channel_of_the_toolchain_file() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(pinned_rust(dir.path()), None);
        let file = dir.path().join("tools/harness-cli/rust-toolchain.toml");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, "[toolchain]\nchannel = \"1.90.1\"\n").unwrap();
        assert_eq!(pinned_rust(dir.path()).as_deref(), Some("1.90.1"));
    }
    #[test]
    /// Packages outside the fixed list are rejected; listed ones pass.
    fn allowlist_rejects_unlisted_packages() {
        let f = Some(19);
        let pin = "9.8.7";
        let pinned = format!("gersemi=={pin}");
        let p = test_pins(Some(pin));
        assert!(allowed(&s(&["brew", "install", "llvm@22"]), f, &p));
        assert!(allowed(&s(&["brew", "install", "llvm@19"]), f, &p));
        assert!(allowed(&s(&["brew", "install", "jq"]), f, &p));
        assert!(allowed(&s(&["pipx", "install", &pinned]), f, &p));
        assert!(!allowed(&s(&["pipx", "install", "gersemi"]), f, &p));
        assert!(allowed(
            &s(&[
                "bash",
                APT_SCRIPT,
                "--llvm",
                "22",
                "clang-tidy-22",
                "libclang-dev"
            ]),
            f,
            &p
        ));
        assert!(allowed(
            &s(&["bash", APT_SCRIPT, "cmake", "ninja-build", "jq"]),
            f,
            &p
        ));
        for bad in [
            s(&["brew", "install", "wget"]),
            s(&["brew", "install", "llvm@20"]),
            s(&["brew", "install", "jq", "wget"]),
            s(&["brew", "uninstall", "jq"]),
            s(&["pipx", "install", "requests"]),
            s(&["bash", APT_SCRIPT, "netcat"]),
            s(&["bash", APT_SCRIPT, "--llvm", "22", "cmake", "curl"]),
            s(&["bash", APT_SCRIPT, "--llvm", "99", "cmake"]),
            s(&["bash", APT_SCRIPT]),
            s(&["bash", "-c", "true"]),
            s(&["sudo", "apt", "install", "jq"]),
            s(&[]),
        ] {
            assert!(!allowed(&bad, f, &p), "{bad:?}");
        }
    }

    /// Removes `HARNESS_CONFIG` for its lifetime and restores it on drop. A detached verify gives
    /// every test process an absolute `HARNESS_CONFIG`, which makes `policy_path(root)` ignore a
    /// temporary root. Both suites run under Nextest, one process per test.
    struct PolicySelectionCleared(Option<std::ffi::OsString>);
    impl PolicySelectionCleared {
        fn new() -> Self {
            let saved = std::env::var_os("HARNESS_CONFIG");
            std::env::remove_var("HARNESS_CONFIG");
            Self(saved)
        }
    }
    impl Drop for PolicySelectionCleared {
        fn drop(&mut self) {
            if let Some(value) = self.0.take() {
                std::env::set_var("HARNESS_CONFIG", value);
            }
        }
    }

    fn gersemi_missing() -> ToolStatus {
        ToolStatus {
            name: "gersemi".into(),
            ok: false,
            detail: String::new(),
            key: "gersemi",
        }
    }
    #[test]
    /// With a pin, a missing gersemi is installed at exactly that version.
    fn gersemi_install_uses_the_pin() {
        let pin = "9.8.7";
        let status = gersemi_missing();
        for os in [Os::Macos, Os::Linux] {
            let plan = install_plan(os, &[&status], Some(19), &test_pins(Some(pin)), &present);
            let pipx: Vec<_> = plan
                .steps
                .iter()
                .filter(|step| matches!(step, Step::Command(c) if c[0] == "pipx"))
                .collect();
            assert_eq!(
                pipx,
                vec![&s(&["pipx", "install", &format!("gersemi=={pin}")])],
                "{os:?}"
            );
        }
    }
    #[test]
    /// Only the pinned gersemi install passes the allowlist.
    fn allowed_rejects_another_gersemi_version() {
        let pin = "9.8.7";
        let f = Some(19);
        let pinned = format!("gersemi=={pin}");
        let p = test_pins(Some(pin));
        assert!(allowed(&s(&["pipx", "install", &pinned]), f, &p));
        assert!(!allowed(&s(&["pipx", "install", "gersemi==0.0.1"]), f, &p));
        assert!(!allowed(&s(&["pipx", "install", "gersemi"]), f, &p));
        assert!(!allowed(
            &s(&["pipx", "install", &pinned]),
            f,
            &test_pins(None)
        ));
    }
    #[test]
    /// Without a pin, gersemi is not installed and the notes say why.
    fn no_gersemi_pin_omits_the_install_and_adds_a_note() {
        let _selection = PolicySelectionCleared::new();
        let status = gersemi_missing();
        for os in [Os::Macos, Os::Linux] {
            let plan = install_plan(os, &[&status], Some(19), &test_pins(None), &present);
            assert!(
                plan.steps
                    .iter()
                    .all(|step| !matches!(step, Step::Command(c) if c[0] == "pipx")),
                "{os:?}: {plan:?}"
            );
        }
        let dir = tempfile::tempdir().unwrap();
        let notes = manual_notes(dir.path(), Os::Linux, &[&status]);
        assert!(
            notes.iter().any(|n| n
                == "gersemi: no version pin in repository_tool.options.gersemi_version; not installed"),
            "{notes:?}"
        );
    }
    #[test]
    /// With a gersemi pin and no `pipx` on PATH the note names the missing pipx and not the
    /// missing pin. PATH is pointed at an empty folder for the one call: both suites run under
    /// Nextest, which gives each test its own process, so no other test sees the change.
    fn gersemi_pin_without_pipx_adds_the_pipx_note() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        assert!(
            pinned_gersemi(&root).is_some(),
            "the repository policy pins gersemi"
        );
        let status = gersemi_missing();
        let empty = tempfile::tempdir().unwrap();
        let saved = std::env::var_os("PATH");
        std::env::set_var("PATH", empty.path());
        let linux = manual_notes(&root, Os::Linux, &[&status]);
        let macos = manual_notes(&root, Os::Macos, &[&status]);
        match saved {
            Some(path) => std::env::set_var("PATH", path),
            None => std::env::remove_var("PATH"),
        }
        assert_eq!(
            linux,
            ["gersemi: pipx is missing; install it (for example apt install pipx) first"],
            "{linux:?}"
        );
        assert_eq!(
            macos,
            ["gersemi: pipx is missing; run brew install pipx first"],
            "{macos:?}"
        );
    }
    #[test]
    /// A plan holding a command outside the allowlist runs nothing for that command and fails.
    fn execute_plan_refuses_unlisted_command() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("ran");
        let plan = vec![s(&["touch", marker.to_str().unwrap()])];
        let p = test_pins(None);
        assert_eq!(execute_plan(dir.path(), &plan, Some(19), &p).unwrap(), 1);
        assert!(!marker.exists());
    }

    #[test]
    /// A missing jq on Windows gets a suggestion note and no install command; other hosts get none.
    fn windows_missing_jq_gets_a_suggestion_and_no_install_command() {
        let jq = ToolStatus {
            name: "jq".into(),
            ok: false,
            detail: "not found".into(),
            key: "jq",
        };
        assert_eq!(
            windows_jq_note("windows", &[&jq]),
            Some(
                "jq: choco install jq (suggestion; package name not verified on this host)"
                    .to_string()
            )
        );
        assert_eq!(windows_jq_note("linux", &[&jq]), None);
        assert_eq!(windows_jq_note("macos", &[&jq]), None);
        assert!(
            install_plan(Os::Other, &[&jq], None, &test_pins(None), &present)
                .steps
                .is_empty()
        );
        let present = ToolStatus {
            name: "jq".into(),
            ok: true,
            detail: "jq-1.7".into(),
            key: "jq",
        };
        let missing: Vec<&ToolStatus> = [&present].into_iter().filter(|t| !t.ok).collect();
        assert_eq!(windows_jq_note("windows", &missing), None);
    }
}
