//! Direct argv execution, process termination, full logs and compact diagnostics.
//!
//! The runner creates a process group on Unix and terminates it on cancellation/timeout;
//! Windows uses taskkill followed by child cleanup. This is not a sandbox against malicious children.
//!
//! # Usage
//! Use `run` for a configured stage; generic CLI compaction is `tools/harness.sh run -- git status`.

use crate::model::{Stage, StageResult};
use serde_json::json;
use std::{
    fs::{self, File},
    path::Path,
    process::{Command, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};
pub static CANCELLED: AtomicBool = AtomicBool::new(false);

/// Repository-local Git variables that hooks export and that must not reach stage commands.
const REPO_LOCAL_GIT_ENV: &[&str] = &[
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_PREFIX",
    "GIT_COMMON_DIR",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_NAMESPACE",
    "GIT_INDEX_VERSION",
];

/// Substitute runner placeholders in one argv or environment string without shell parsing.
///
/// # Parameters
/// - `s`: String template or identifier to inspect.
/// - `root`: Repository root used to resolve paths and execute commands.
/// - `run`: Output directory for this execution.
/// - `jobs`: Worker budget available to this stage.
///
/// # Example
/// ```text
/// expand("build -j{jobs}", root, run_directory, 4)  // returns "build -j4"
/// ```
pub fn expand(s: &str, root: &Path, run: &Path, jobs: usize) -> String {
    let source = if s.contains("{state}") {
        std::borrow::Cow::Owned(
            s.replace("{state}", &crate::state::directory(root).to_string_lossy()),
        )
    } else {
        std::borrow::Cow::Borrowed(s)
    };
    let s = source.as_ref();
    s.replace("{harness}", &harness_exe())
        .replace("{root}", &root.to_string_lossy())
        .replace("{run}", &run.to_string_lossy())
        .replace("{jobs}", &jobs.to_string())
}

/// Environment variable naming the harness CLI binary. Repository checks receive it from the CLI so
/// a stage that calls `{harness}` reaches the CLI even when the check process is the running binary.
pub const HARNESS_CLI_EXE: &str = "HARNESS_CLI_EXE";

/// Resolve `{harness}`: the override when it is nonempty, otherwise the running binary.
fn resolve_harness_exe(override_exe: Option<String>) -> String {
    match override_exe {
        Some(value) if !value.is_empty() => value,
        _ => std::env::current_exe()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| "harness".into()),
    }
}

fn harness_exe() -> String {
    resolve_harness_exe(std::env::var(HARNESS_CLI_EXE).ok())
}

/// Terminate the child process tree/group where supported and reap the direct child.
///
/// # Parameters
/// - `child`: Spawned child process handle.
fn terminate(child: &mut std::process::Child, grouped: bool) {
    let _ = grouped;
    #[cfg(unix)]
    unsafe {
        if grouped {
            libc::kill(-(child.id() as i32), libc::SIGKILL);
        }
    }
    #[cfg(windows)]
    {
        let _ = Command::new("taskkill")
            .args(["/PID", &child.id().to_string(), "/T", "/F"])
            .output();
    }
    let _ = child.kill();
    let _ = child.wait();
}
/// Execute a stage with timeout/cancellation, separate full logs and bounded diagnostic summaries; return a StageResult even on launch failure.
///
/// # Parameters
/// - `id`: Stage or rule identifier.
/// - `stage`: Configured argv, prerequisites, timeout and report policy.
/// - `root`: Repository root used to resolve paths and execute commands.
/// - `run`: Output directory for this execution.
/// - `jobs`: Worker budget available to this stage.
/// # Returns
/// A result containing real process status and log paths. Missing reports block otherwise
/// successful stages; diagnostics never turn a failed command into a pass.
pub fn run(id: &str, stage: &Stage, root: &Path, run: &Path, jobs: usize) -> StageResult {
    let start = Instant::now();
    let stdout = run.join(format!("{id}.stdout.log"));
    let stderr = run.join(format!("{id}.stderr.log"));
    let mut result = StageResult {
        id: id.into(),
        status: "blocked".into(),
        exit_code: None,
        seconds: 0.0,
        stdout: stdout.to_string_lossy().into(),
        stderr: stderr.to_string_lossy().into(),
        diagnostics: vec![],
        diagnostic_summary: Default::default(),
        coverage: vec![],
        details: json!({}),
    };
    let execute = || -> Result<(String, Option<i32>), String> {
        for key in &stage.require_env {
            if std::env::var(key).unwrap_or_default().is_empty() {
                return Err(format!("missing required environment variable {key}"));
            }
        }
        let args: Vec<_> = stage
            .argv
            .iter()
            .map(|s| expand(s, root, run, jobs))
            .collect();
        let mut cmd = Command::new(&args[0]);
        cmd.args(&args[1..])
            .current_dir(root)
            .stdin(Stdio::null())
            .stdout(Stdio::from(
                File::create(&stdout).map_err(|e| e.to_string())?,
            ))
            .stderr(Stdio::from(
                File::create(&stderr).map_err(|e| e.to_string())?,
            ));
        // A Git hook (pre-commit) exports repository-local variables. A stage that runs Git in
        // another repository (CMake FetchContent clones) would otherwise use this checkout's index.
        for key in REPO_LOCAL_GIT_ENV {
            cmd.env_remove(key);
        }
        if let Some(repo) = crate::extensions::repository() {
            for (key, value) in repo.stage_environment() {
                cmd.env(key, value);
            }
        }
        for (key, value) in &stage.env {
            cmd.env(key, expand(value, root, run, jobs));
        }
        cmd.env("HARNESS_CHANGED_JSON", run.join("changed.json"));
        let grouped = std::env::var_os("HARNESS_INHERIT_PROCESS_GROUP").is_none();
        cmd.env("HARNESS_INHERIT_PROCESS_GROUP", "1");
        #[cfg(unix)]
        if grouped {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("cannot start {}: {e}", args[0]))?;
        loop {
            if CANCELLED.load(Ordering::SeqCst) {
                terminate(&mut child, grouped);
                return Ok(("cancelled".into(), None));
            }
            if start.elapsed() > Duration::from_secs(stage.timeout_seconds) {
                terminate(&mut child, grouped);
                return Ok(("timed_out".into(), None));
            }
            if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
                // Reap any descendants left behind by a terminated parent.
                #[cfg(unix)]
                unsafe {
                    if grouped {
                        libc::kill(-(child.id() as i32), libc::SIGKILL);
                    }
                }
                return Ok((
                    if status.success() { "passed" } else { "failed" }.into(),
                    status.code(),
                ));
            }
            thread::sleep(Duration::from_millis(25));
        }
    };
    match execute() {
        Ok((status, code)) => {
            result.status = status;
            result.exit_code = code;
        }
        Err(e) => result.diagnostics.push(e),
    }
    result.seconds = start.elapsed().as_secs_f64();
    if result.status == "passed" {
        result.coverage = stage.coverage.clone();
    }
    if let Some(path) = &stage.report {
        let path = expand(path, root, run, jobs);
        match fs::read(&path)
            .ok()
            .and_then(|s| serde_json::from_slice(&s).ok())
        {
            Some(value) => result.details = value,
            None => {
                if result.status == "passed" {
                    result.status = "blocked".into();
                }
                result.coverage.clear();
                result
                    .diagnostics
                    .push(format!("missing or invalid structured report: {path}"));
            }
        }
    }
    // A stage whose structured report says it analysed nothing is a skip, not a pass: it stays
    // non-failing but supplies no coverage (AGENTS.md: a skipped suite is a validation gap).
    if result.status == "passed" && result.details["applicable"] == json!(false) {
        result.status = crate::model::NOT_APPLICABLE.into();
        result.coverage.clear();
    }
    if stage.env.get("HARNESS_FOCUSED").is_some_and(|v| v == "1") {
        result.details["focused"] = json!(true);
    }
    if result.details["focused"] == json!(true) {
        result.coverage.clear();
    }
    result.diagnostic_summary = crate::diagnostics::summarize(
        &[(&stderr, "stderr"), (&stdout, "stdout")],
        result.status != "passed" && result.status != crate::model::NOT_APPLICABLE,
    );
    result
        .diagnostics
        .extend(crate::diagnostics::render(&result.diagnostic_summary));
    result
}

/// Identify a Linux PID namespace when exposed by the host. None on ordinary non-Linux hosts.
/// A PID from another namespace must never be used as a local cancellation target.
pub fn owner_context() -> Option<String> {
    std::fs::read_link("/proc/self/ns/pid")
        .ok()
        .map(|p| p.to_string_lossy().into_owned())
}

#[cfg(test)]
mod harness_exe_tests {
    use super::resolve_harness_exe;

    #[test]
    fn override_wins_when_nonempty() {
        assert_eq!(resolve_harness_exe(Some("/x/harness".into())), "/x/harness");
    }

    #[test]
    fn empty_or_missing_override_falls_back_to_running_binary() {
        let running = std::env::current_exe()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| "harness".into());
        assert_eq!(resolve_harness_exe(Some(String::new())), running);
        assert_eq!(resolve_harness_exe(None), running);
    }
}
