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
            let ok = Command::new("bash")
                .arg(root.join("tools/clang-format.sh"))
                .arg("--version")
                .output()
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
    let libclang = clang::Clang::new().is_ok();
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

/// Build the install commands for the missing tools. Only the allowlist can appear here, and
/// `allowed` re-checks every command before it runs.
pub fn install_plan(os: Os, missing: &[&ToolStatus], fmt_major: Option<u32>) -> Vec<Cmd> {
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
    if has("gersemi") && os != Os::Other {
        plan.push(cmd(&["pipx", "install", "gersemi"]));
    }
    plan
}

/// The fixed allowlist: true only for a command assembled from approved programs and package
/// names. Anything else is never executed.
pub fn allowed(c: &[String], fmt_major: Option<u32>) -> bool {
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
        ["pipx", "install", "gersemi"] => true,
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
    if missing.iter().any(|t| t.key == "gersemi") && !tool_exists("pipx") {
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
            "prettier: no installer here; put prettier {} on PATH, or at {}, or set HARNESS_PRETTIER",
            harness_core::checks::pinned_prettier(root),
            harness_core::checks::local_prettier(root).display()
        ));
    }
    if missing.iter().any(|t| t.key == "libclang") {
        notes.push("libclang: set LIBCLANG_PATH to the directory holding libclang if installed in a non-default location".into());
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
        Os::Other if name == "windows" => {
            format!(
                "choco install {choco_pkg} (suggestion; package name not verified on this host)"
            )
        }
        _ => "see the package manager documentation for cmocka and ccache".into(),
    }
}

/// Optional tools: reported as `ok` or a note, never part of the verdict, never installed.
fn print_optional(os: Os) {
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
    serde_json::json!({"schema_version":1,"kind":"repository_prerequisites","ready":missing.is_empty(),"tools":all.iter().map(|t|serde_json::json!({"name":t.name,"ready":t.ok,"status":if t.ok{"ok"}else{"missing"},"detail":t.detail,"key":t.key})).collect::<Vec<_>>(),"proposed_install_argv":install_plan(os,&missing,format_major(root)),"notes":manual_notes(root,os,&missing),"execution":"No installation ran. doctor --fix is a separate explicit operation."})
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
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() == 0 }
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
    print_optional(os);
    let missing: Vec<&ToolStatus> = all.iter().filter(|t| !t.ok).collect();
    if missing.is_empty() {
        println!("tools: all present");
        return Ok(0);
    }
    let plan = install_plan(os, &missing, fmt);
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
    if let Some(bad) = plan.iter().find(|c| !allowed(c, fmt)) {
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
    let mut failed = false;
    for (i, c) in plan.iter().enumerate() {
        if !allowed(c, fmt) {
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
        let env = |key: &str| (key == "HOME" || key == "XDG_CACHE_HOME").then(|| "/h".to_string());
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
    /// Packages outside the fixed list are rejected; listed ones pass.
    fn allowlist_rejects_unlisted_packages() {
        let f = Some(19);
        assert!(allowed(&c(&["brew", "install", "llvm@22"]), f));
        assert!(allowed(&c(&["brew", "install", "llvm@19"]), f));
        assert!(allowed(&c(&["brew", "install", "jq"]), f));
        assert!(allowed(&c(&["pipx", "install", "gersemi"]), f));
        assert!(allowed(
            &c(&[
                "bash",
                APT_SCRIPT,
                "--llvm",
                "22",
                "clang-tidy-22",
                "libclang-dev"
            ]),
            f
        ));
        assert!(allowed(
            &c(&["bash", APT_SCRIPT, "cmake", "ninja-build", "jq"]),
            f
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
            assert!(!allowed(&bad, f), "{bad:?}");
        }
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
}
