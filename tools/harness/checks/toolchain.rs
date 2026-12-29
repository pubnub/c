//! External tool readiness (`doctor --tools`) and the opt-in installer (`doctor --fix`).
//!
//! `bootstrap` calls the read-only form after building the CLI. `--fix` is the only code path that
//! installs system packages: it prints the command list for the detected OS, refuses when it is
//! unsafe to proceed (not interactive without `--yes`, root without `--allow-root`) and executes
//! only commands built from a fixed package allowlist. Rust itself is never installed here.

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
    Other,
}

/// Detect the OS; `HARNESS_FIX_OS=macos|linux` overrides it so tests can run either recipe.
pub fn detect_os() -> Os {
    let name = std::env::var("HARNESS_FIX_OS").unwrap_or_else(|_| std::env::consts::OS.into());
    match name.as_str() {
        "macos" => Os::Macos,
        "linux" => Os::Linux,
        _ => Os::Other,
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

/// Build the install commands for the missing tools. Only the allowlist can appear here, and
/// `allowed` re-checks every command before it runs. Without a gersemi pin, gersemi is not
/// installed.
pub fn install_plan(
    os: Os,
    missing: &[&ToolStatus],
    fmt_major: Option<u32>,
    pin: Option<&str>,
) -> Vec<Cmd> {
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
        Os::Other => {}
    }
    if let (true, true, Some(pin)) = (has("gersemi"), os != Os::Other, pin) {
        plan.push(cmd(&["pipx", "install", &format!("gersemi=={pin}")]));
    }
    plan
}

/// The fixed allowlist: true only for a command assembled from approved programs and package
/// names. Anything else is never executed. gersemi passes only at the pinned version.
pub fn allowed(c: &[String], fmt_major: Option<u32>, pin: Option<&str>) -> bool {
    let tidy = checks::required_tidy_major();
    let llvm_ok = |v: &str| {
        v.parse::<u32>()
            .is_ok_and(|n| n == tidy || Some(n) == fmt_major)
    };
    let apt_pkg_ok = |p: &str| {
        let plain = ["libclang-dev", "cmake", "ninja-build", "jq"].contains(&p);
        let versioned = p == format!("clang-tidy-{tidy}")
            || fmt_major.is_some_and(|m| p == format!("clang-format-{m}"));
        plain || versioned
    };
    match c.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["brew", "install", pkg] => {
            ["cmake", "ninja", "jq"].contains(pkg) || pkg.strip_prefix("llvm@").is_some_and(llvm_ok)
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
            "prettier: no installer here; put prettier {} on PATH, or at {} (the engineer may set HARNESS_PRETTIER in their own terminal)",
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
    let out = Command::new("ccache").arg("--version").output().ok()?;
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
    let name = std::env::var("HARNESS_FIX_OS").unwrap_or_else(|_| std::env::consts::OS.into());
    match os {
        Os::Macos => format!("brew install {brew_pkg}"),
        Os::Linux if tool_exists("apt-get") => format!("sudo apt-get install {apt_pkg}"),
        Os::Other if name == "windows" => choco_suggestion(choco_pkg),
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

/// The Rust version note and the optional tools: never part of the verdict, never installed.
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
            "  note: ccache: not found (optional). Compiler cache; not used. Install to speed up rebuilds: {}",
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

/// Configure-stage variables and directories for this host (see `configure_with`).
pub fn configure_environment() -> (BTreeMap<String, String>, Vec<String>) {
    configure_with(&host_env, tool_exists("ccache"))
}

/// One variable of the harness process environment; None when unset.
fn host_env(key: &str) -> Option<String> {
    let value = std::env::var_os(key)?;
    Some(value.to_string_lossy().into_owned())
}

/// Read-only structured readiness and proposed installation argv; never installs tools.
pub fn inspect_json(root: &Path) -> serde_json::Value {
    let os = detect_os();
    let all = statuses(root);
    let missing: Vec<&ToolStatus> = all.iter().filter(|t| !t.ok).collect();
    let mut notes = manual_notes(root, os, &missing);
    notes.extend(rust_note(root));
    serde_json::json!({"schema_version":1,"kind":"repository_prerequisites","ready":missing.is_empty(),"tools":all.iter().map(|t|serde_json::json!({"name":t.name,"ready":t.ok,"status":if t.ok{"ok"}else{"missing"},"detail":t.detail,"key":t.key})).collect::<Vec<_>>(),"proposed_install_argv":install_plan(os,&missing,format_major(root),pinned_gersemi(root).as_deref()),"notes":notes,"execution":"No installation ran. doctor --fix is a separate explicit operation."})
}
/// Options for `doctor --tools` / `--fix`.
#[derive(Default)]
pub struct Options {
    pub fix: bool,
    pub yes: bool,
    pub allow_root: bool,
    pub allow_modified_script: bool,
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
    // Windows has no root user; the installer plan holds only Homebrew and apt commands.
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

fn run_with(root: &Path, o: &Options, interactive: bool, input: &mut dyn BufRead) -> Result<i32> {
    let os = detect_os();
    let fmt = format_major(root);
    let all = statuses(root);
    for t in &all {
        println!(
            "{}: {} - {}",
            if t.ok { "ok     " } else { "MISSING" },
            t.name,
            t.detail
        );
    }
    print_optional(root, os);
    let missing: Vec<&ToolStatus> = all.iter().filter(|t| !t.ok).collect();
    if missing.is_empty() {
        println!("tools: all present");
        return Ok(0);
    }
    let pin = pinned_gersemi(root);
    let plan = install_plan(os, &missing, fmt, pin.as_deref());
    if os == Os::Other {
        println!("No install recipe for this OS; install the missing tools manually.");
    } else {
        println!("Install commands for {os:?}:");
        for c in &plan {
            println!("  {}", c.join(" "));
        }
    }
    let uses_script = plan
        .iter()
        .any(|c| c.get(1).map(String::as_str) == Some(APT_SCRIPT));
    if uses_script {
        println!("  note: {APT_SCRIPT_NOTE}");
    }
    for note in manual_notes(root, os, &missing) {
        println!("  note: {note}");
    }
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
    if let Some(bad) = plan.iter().find(|c| !allowed(c, fmt, pin.as_deref())) {
        println!(
            "doctor --fix: refusing, command outside the allowlist: {}",
            bad.join(" ")
        );
        return Ok(1);
    }
    if uses_script && !o.allow_modified_script && script_modified(root) {
        println!(
            "doctor --fix: refusing, {APT_SCRIPT} has uncommitted modifications; commit or revert them, or pass --allow-modified-script."
        );
        return Ok(1);
    }
    if !o.yes {
        print!("Run these {} command(s)? [y/N] ", plan.len());
        std::io::stdout().flush()?;
        let mut answer = String::new();
        input.read_line(&mut answer)?;
        if !matches!(answer.trim(), "y" | "Y" | "yes") {
            println!("doctor --fix: cancelled.");
            return Ok(1);
        }
    }
    execute_plan(root, &plan, fmt)
}

/// Run each allowlisted command from `root`, printing its exit status; non-zero if any failed or
/// was refused. Every command is re-checked against the allowlist immediately before it runs.
pub fn execute_plan(root: &Path, plan: &[Cmd], fmt: Option<u32>) -> Result<i32> {
    let pin = pinned_gersemi(root);
    let mut failed = false;
    for (i, c) in plan.iter().enumerate() {
        if !allowed(c, fmt, pin.as_deref()) {
            println!(
                "[{}/{}] REFUSED (not allowlisted): {}",
                i + 1,
                plan.len(),
                c.join(" ")
            );
            failed = true;
            continue;
        }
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
    fn c(parts: &[&str]) -> Cmd {
        cmd(parts)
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
        assert!(allowed(&c(&["brew", "install", "llvm@22"]), f, Some(pin)));
        assert!(allowed(&c(&["brew", "install", "llvm@19"]), f, Some(pin)));
        assert!(allowed(&c(&["brew", "install", "jq"]), f, Some(pin)));
        assert!(allowed(&c(&["pipx", "install", &pinned]), f, Some(pin)));
        assert!(!allowed(&c(&["pipx", "install", "gersemi"]), f, Some(pin)));
        assert!(allowed(
            &c(&[
                "bash",
                APT_SCRIPT,
                "--llvm",
                "22",
                "clang-tidy-22",
                "libclang-dev"
            ]),
            f,
            Some(pin)
        ));
        assert!(allowed(
            &c(&["bash", APT_SCRIPT, "cmake", "ninja-build", "jq"]),
            f,
            Some(pin)
        ));
        for bad in [
            c(&["brew", "install", "wget"]),
            c(&["brew", "install", "llvm@20"]),
            c(&["brew", "install", "jq", "wget"]),
            c(&["brew", "uninstall", "jq"]),
            c(&["pipx", "install", "requests"]),
            c(&["bash", APT_SCRIPT, "netcat"]),
            c(&["bash", APT_SCRIPT, "--llvm", "22", "cmake", "curl"]),
            c(&["bash", APT_SCRIPT, "--llvm", "99", "cmake"]),
            c(&["bash", APT_SCRIPT]),
            c(&["bash", "-c", "true"]),
            c(&["sudo", "apt", "install", "jq"]),
            c(&[]),
        ] {
            assert!(!allowed(&bad, f, Some(pin)), "{bad:?}");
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
            let plan = install_plan(os, &[&status], Some(19), Some(pin));
            let pipx: Vec<_> = plan.iter().filter(|c| c[0] == "pipx").collect();
            assert_eq!(
                pipx,
                vec![&c(&["pipx", "install", &format!("gersemi=={pin}")])],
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
        assert!(allowed(&c(&["pipx", "install", &pinned]), f, Some(pin)));
        assert!(!allowed(
            &c(&["pipx", "install", "gersemi==0.0.1"]),
            f,
            Some(pin)
        ));
        assert!(!allowed(&c(&["pipx", "install", "gersemi"]), f, Some(pin)));
        assert!(!allowed(&c(&["pipx", "install", &pinned]), f, None));
    }
    #[test]
    /// Without a pin, gersemi is not installed and the notes say why.
    fn no_gersemi_pin_omits_the_install_and_adds_a_note() {
        let _selection = PolicySelectionCleared::new();
        let status = gersemi_missing();
        for os in [Os::Macos, Os::Linux] {
            let plan = install_plan(os, &[&status], Some(19), None);
            assert!(plan.iter().all(|c| c[0] != "pipx"), "{os:?}: {plan:?}");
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
        let plan = vec![c(&["touch", marker.to_str().unwrap()])];
        assert_eq!(execute_plan(dir.path(), &plan, Some(19)).unwrap(), 1);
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
        assert!(install_plan(Os::Other, &[&jq], None, None).is_empty());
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
