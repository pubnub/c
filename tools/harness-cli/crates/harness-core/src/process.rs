//! Direct argv execution, process termination, full logs and compact diagnostics.
//!
//! The runner creates a process group on Unix and terminates it on cancellation/timeout;
//! Windows uses taskkill followed by child cleanup. This is not a sandbox against malicious children.
//!
//! # Usage
//! Use `run` for a configured stage; generic CLI compaction is `tools/harness.sh run -- git status`.

use crate::model::{Stage, StageResult};
use serde_json::{json, Value};
use std::{
    fs::{self, File},
    io::{Read, Write},
    path::Path,
    process::{Command, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
pub static CANCELLED: AtomicBool = AtomicBool::new(false);
/// Set once the configure environment has been written to a stage log in this process.
static CONFIGURE_LOGGED: AtomicBool = AtomicBool::new(false);

/// Shape of the log-line prefix: an ISO-8601 UTC time (`d` is a digit) and a tab.
const STAMP_SHAPE: &[u8; 25] = b"dddd-dd-ddTdd:dd:dd.dddZ\t";

/// Current UTC time as `YYYY-MM-DDTHH:MM:SS.mmmZ`.
pub(crate) fn utc_timestamp() -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = now.as_secs() as i64;
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // Civil date from days since 1970-01-01 (proleptic Gregorian calendar).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60,
        now.subsec_millis()
    )
}

/// Remove the timestamp prefix written to stage logs; return other lines unchanged.
pub fn strip_log_timestamp(line: &str) -> &str {
    if has_stamp(line.as_bytes()) {
        &line[STAMP_SHAPE.len()..]
    } else {
        line
    }
}

/// True when the bytes start with a log timestamp prefix.
fn has_stamp(bytes: &[u8]) -> bool {
    if bytes.len() < STAMP_SHAPE.len() {
        return false;
    }
    for (shape, byte) in STAMP_SHAPE.iter().zip(bytes) {
        let matches = if *shape == b'd' {
            byte.is_ascii_digit()
        } else {
            byte == shape
        };
        if !matches {
            return false;
        }
    }
    true
}

/// Copy a child stream into a log file, starting every line with a timestamp and a tab.
/// The stream is drained to the end even when the log cannot be written.
fn copy_stamped<R: Read, W: Write>(mut source: R, mut log: W) {
    let mut buffer = [0u8; 8192];
    let mut at_line_start = true;
    let mut writable = true;
    loop {
        let count = match source.read(&mut buffer) {
            Ok(0) | Err(_) => break,
            Ok(count) => count,
        };
        let mut out = Vec::with_capacity(count + 64);
        for piece in buffer[..count].split_inclusive(|byte| *byte == b'\n') {
            if at_line_start {
                out.extend_from_slice(utc_timestamp().as_bytes());
                out.push(b'\t');
            }
            out.extend_from_slice(piece);
            at_line_start = piece.last() == Some(&b'\n');
        }
        if writable && log.write_all(&out).is_err() {
            writable = false;
        }
    }
}

/// Wait briefly for a log copier; a descendant that kept the pipe open must not hang the run.
fn finish_copier(handle: thread::JoinHandle<()>) {
    let deadline = Instant::now() + Duration::from_secs(3);
    while !handle.is_finished() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
    if handle.is_finished() {
        let _ = handle.join();
    }
}

/// True for a configure stage: id ending in `-configure`, or a `cmake` command with `-B`.
fn is_configure_stage(id: &str, args: &[String]) -> bool {
    id.ends_with("-configure")
        || (args.first().is_some_and(|a| a == "cmake") && args.iter().any(|a| a.starts_with("-B")))
}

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
    run_with(id, stage, root, run, jobs, false)
}

/// Like `run`, but every line of the stage logs starts with an ISO-8601 UTC timestamp and a tab,
/// so per-step durations can be read from the logs. Use it for logs people read, never for
/// output that another program parses.
pub fn run_stamped(id: &str, stage: &Stage, root: &Path, run: &Path, jobs: usize) -> StageResult {
    run_with(id, stage, root, run, jobs, true)
}

/// Text a repository puts in a configure-stage variable or directory where the CMake generator
/// slug belongs (for example `.../fetchcontent-{generator}`). The runner replaces it with
/// `Generator::slug` of the stage, because generator-specific trees must not be shared.
pub const GENERATOR_SLUG_PLACEHOLDER: &str = "{generator}";

/// CMake generator a configure stage uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Generator {
    /// Already fixed by the build directory cache or by an explicit choice; the runner adds no `-G`.
    Existing(String),
    /// `ninja` was found: the runner adds `-G Ninja`.
    Ninja,
    /// No `-G`: CMake uses the platform default.
    PlatformDefault,
}

impl Generator {
    /// Name for the stage log.
    pub fn label(&self) -> String {
        match self {
            Generator::Existing(name) => name.clone(),
            Generator::Ninja => "Ninja".into(),
            Generator::PlatformDefault => "default".into(),
        }
    }

    /// Lowercase file-name-safe form of the label, such as `ninja`, `unix-makefiles`, `default`.
    pub fn slug(&self) -> String {
        let mut slug = String::new();
        for c in self.label().chars() {
            if c.is_ascii_alphanumeric() {
                slug.push(c.to_ascii_lowercase());
            } else if !slug.ends_with('-') {
                slug.push('-');
            }
        }
        let slug = slug.trim_matches('-');
        if slug.is_empty() {
            "default".into()
        } else {
            slug.into()
        }
    }
}

/// The `CMAKE_GENERATOR` value recorded in the text of a `CMakeCache.txt`.
fn recorded_generator(cache_text: &str) -> Option<String> {
    cache_text
        .lines()
        .filter_map(|line| line.strip_prefix("CMAKE_GENERATOR:"))
        .filter_map(|rest| rest.split_once('='))
        .map(|(_, value)| value.trim())
        .find(|value| !value.is_empty())
        .map(String::from)
}

/// Pick the generator for a configure stage. A build directory that already has a cache keeps its
/// recorded generator (CMake rejects a different one); otherwise Ninja when it is available;
/// otherwise the platform default. `cache_text` is the existing `CMakeCache.txt`, if any.
pub fn choose_generator(cache_text: Option<&str>, ninja_available: bool) -> Generator {
    if let Some(name) = cache_text.and_then(recorded_generator) {
        return Generator::Existing(name);
    }
    if ninja_available {
        Generator::Ninja
    } else {
        Generator::PlatformDefault
    }
}

/// The build directory named by `-B DIR` or `-BDIR`.
fn cmake_build_dir(args: &[String]) -> Option<&str> {
    let mut rest = args.iter();
    while let Some(arg) = rest.next() {
        if arg == "-B" {
            return rest.next().map(String::as_str);
        }
        if let Some(dir) = arg.strip_prefix("-B").filter(|d| !d.is_empty()) {
            return Some(dir);
        }
    }
    None
}

/// The generator an argv already names with `-G NAME` or `-GNAME`.
fn explicit_generator(args: &[String]) -> Option<String> {
    let mut rest = args.iter();
    while let Some(arg) = rest.next() {
        if arg == "-G" {
            return rest.next().cloned();
        }
        if let Some(name) = arg.strip_prefix("-G").filter(|n| !n.is_empty()) {
            return Some(name.to_string());
        }
    }
    None
}

/// Generator of a configure stage whose argv starts with `cmake` and names its `-B` build
/// directory; None for any other stage. An explicit `-G`, or a `CMAKE_GENERATOR` in the
/// environment, is kept as it is.
fn stage_generator(args: &[String], root: &Path) -> Option<Generator> {
    if args.first().map(String::as_str) != Some("cmake") {
        return None;
    }
    let build = Path::new(cmake_build_dir(args)?);
    if let Some(name) = explicit_generator(args) {
        return Some(Generator::Existing(name));
    }
    let cache = fs::read_to_string(root.join(build).join("CMakeCache.txt")).ok();
    if cache.as_deref().and_then(recorded_generator).is_none() {
        if let Some(name) = std::env::var("CMAKE_GENERATOR")
            .ok()
            .filter(|n| !n.is_empty())
        {
            return Some(Generator::Existing(name));
        }
    }
    Some(choose_generator(
        cache.as_deref(),
        crate::verification::tool_exists("ninja"),
    ))
}

/// Write one line to the stage log, with a timestamp when the log is stamped.
fn log_line(log: &mut Option<File>, stamped: bool, line: &str) {
    if let Some(file) = log {
        let prefix = if stamped {
            format!("{}\t", utc_timestamp())
        } else {
            String::new()
        };
        let _ = writeln!(file, "{prefix}{line}");
    }
}

/// Record the stage's generator in the stage log, add the repository's configure-stage variables,
/// create their directories and record the variables once in the stage log. A variable the caller
/// already set, even to an empty value, is kept. `GENERATOR_SLUG_PLACEHOLDER` in a value or
/// directory becomes the slug of `generator`, or `default` when the stage has none.
fn configure_stage_environment(
    cmd: &mut Command,
    repo: &dyn crate::extensions::RepositoryAdapter,
    log: &mut Option<File>,
    stamped: bool,
    generator: Option<&Generator>,
) {
    let slug = generator.map_or_else(|| "default".to_string(), Generator::slug);
    if let Some(generator) = generator {
        let line = format!("harness: configure generator {}", generator.label());
        log_line(log, stamped, &line);
    }
    let mut lines = vec![];
    for (key, value) in repo.configure_environment() {
        if std::env::var_os(&key).is_none() {
            let value = value.replace(GENERATOR_SLUG_PLACEHOLDER, &slug);
            lines.push(format!("harness: configure environment {key}={value}"));
            cmd.env(key, value);
        }
    }
    if lines.is_empty() {
        return;
    }
    for dir in repo.configure_directories() {
        let _ = fs::create_dir_all(dir.replace(GENERATOR_SLUG_PLACEHOLDER, &slug));
    }
    if CONFIGURE_LOGGED.swap(true, Ordering::SeqCst) {
        return;
    }
    for line in lines {
        log_line(log, stamped, &line);
    }
}

fn run_with(
    id: &str,
    stage: &Stage,
    root: &Path,
    run: &Path,
    jobs: usize,
    stamped: bool,
) -> StageResult {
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
    // A collected file left by an earlier run must not pass for this run's output.
    for source in &stage.collect {
        let _ = fs::remove_file(expand(source, root, run, jobs));
    }
    let execute = || -> Result<(String, Option<i32>), String> {
        for key in &stage.require_env {
            if std::env::var(key).unwrap_or_default().is_empty() {
                return Err(format!("missing required environment variable {key}"));
            }
        }
        let mut args: Vec<_> = stage
            .argv
            .iter()
            .map(|s| expand(s, root, run, jobs))
            .collect();
        let configure = is_configure_stage(id, &args);
        let generator = if configure {
            stage_generator(&args, root)
        } else {
            None
        };
        if generator == Some(Generator::Ninja) {
            args.insert(1, "Ninja".to_string());
            args.insert(1, "-G".to_string());
        }
        let mut cmd = Command::new(&args[0]);
        let mut out_log = Some(File::create(&stdout).map_err(|e| e.to_string())?);
        let err_log = File::create(&stderr).map_err(|e| e.to_string())?;
        cmd.args(&args[1..]);
        cmd.current_dir(root);
        cmd.stdin(Stdio::null());
        // A Git hook (pre-commit) exports repository-local variables. A stage that runs Git in
        // another repository (CMake FetchContent clones) would otherwise use this checkout's index.
        for key in REPO_LOCAL_GIT_ENV {
            cmd.env_remove(key);
        }
        if let Some(repo) = crate::extensions::repository() {
            for (key, value) in repo.stage_environment() {
                cmd.env(key, value);
            }
            if configure {
                configure_stage_environment(
                    &mut cmd,
                    repo,
                    &mut out_log,
                    stamped,
                    generator.as_ref(),
                );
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

        let out_file = out_log.take().ok_or("stage log missing")?;
        if stamped {
            cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        } else {
            let out_pipe = out_file.try_clone().map_err(|e| e.to_string())?;
            let err_pipe = err_log.try_clone().map_err(|e| e.to_string())?;
            cmd.stdout(Stdio::from(out_pipe));
            cmd.stderr(Stdio::from(err_pipe));
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("cannot start {}: {e}", args[0]))?;
        let mut copiers = vec![];
        if let Some(pipe) = child.stdout.take() {
            copiers.push(thread::spawn(move || copy_stamped(pipe, out_file)));
        }
        if let Some(pipe) = child.stderr.take() {
            copiers.push(thread::spawn(move || copy_stamped(pipe, err_log)));
        }
        let outcome = loop {
            if CANCELLED.load(Ordering::SeqCst) {
                terminate(&mut child, grouped);
                break ("cancelled".into(), None);
            }
            if start.elapsed() > Duration::from_secs(stage.timeout_seconds) {
                terminate(&mut child, grouped);
                break ("timed_out".into(), None);
            }
            if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
                // Reap any descendants left behind by a terminated parent.
                #[cfg(unix)]
                unsafe {
                    if grouped {
                        libc::kill(-(child.id() as i32), libc::SIGKILL);
                    }
                }
                break (
                    if status.success() { "passed" } else { "failed" }.into(),
                    status.code(),
                );
            }
            thread::sleep(Duration::from_millis(25));
        };
        for copier in copiers {
            finish_copier(copier);
        }
        Ok(outcome)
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
    // Copy tool output into the run directory even when the stage failed: a red run is evidence.
    // A missing or uncopyable file blocks an otherwise passing stage and never hides a failure.
    let mut junit_sources: Vec<String> = Vec::new();
    for source in &stage.collect {
        let source = expand(source, root, run, jobs);
        let name = Path::new(&source)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let copied = fs::copy(&source, run.join(format!("{id}-{name}")));
        if copied.is_ok() && name.ends_with(".xml") {
            junit_sources.push(source.clone());
        }
        if let Err(e) = copied {
            if result.status == "passed" {
                result.status = "blocked".into();
            }
            result.coverage.clear();
            result
                .diagnostics
                .push(format!("missing collected file {source}: {e}"));
        }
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
    // Record per-test results from collected JUnit XML so completion can match required tests. A
    // report-provided `tests` array wins; an unparsable XML file is skipped without changing the
    // stage status (the stage's own exit code remains the verdict).
    if result.details.get("tests").is_none() {
        let mut merged: Vec<Value> = Vec::new();
        for source in &junit_sources {
            if let Ok((summary, _)) = crate::junit::parse(Path::new(source)) {
                if let Some(tests) = summary.get("tests").and_then(Value::as_array) {
                    merged.extend(tests.iter().cloned());
                }
            }
        }
        if !merged.is_empty() {
            result.details["tests"] = Value::Array(merged);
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
mod generator_tests {
    use super::{choose_generator, cmake_build_dir, explicit_generator, Generator};

    const MAKEFILES_CACHE: &str =
        "CMAKE_BUILD_TYPE:STRING=\nCMAKE_GENERATOR:INTERNAL=Unix Makefiles\nCMAKE_GENERATOR_PLATFORM:INTERNAL=\n";

    fn argv(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|p| p.to_string()).collect()
    }

    #[test]
    fn no_ninja_and_no_cache_adds_no_generator() {
        assert_eq!(choose_generator(None, false), Generator::PlatformDefault);
        assert_eq!(Generator::PlatformDefault.slug(), "default");
    }

    #[test]
    fn ninja_on_path_selects_ninja() {
        assert_eq!(choose_generator(None, true), Generator::Ninja);
        assert_eq!(Generator::Ninja.slug(), "ninja");
    }

    #[test]
    fn existing_cache_keeps_its_generator_even_with_ninja() {
        let kept = choose_generator(Some(MAKEFILES_CACHE), true);
        assert_eq!(kept, Generator::Existing("Unix Makefiles".into()));
        assert_eq!(kept.slug(), "unix-makefiles");
        assert_eq!(choose_generator(Some(MAKEFILES_CACHE), false), kept);
    }

    #[test]
    fn cache_without_generator_entry_falls_back_to_probe() {
        assert_eq!(
            choose_generator(Some("A:STRING=1\n"), true),
            Generator::Ninja
        );
    }

    #[test]
    fn build_dir_and_explicit_generator_are_read_from_argv() {
        let split = argv(&["cmake", "--preset", "full", "-B", "out/x", "-G", "Xcode"]);
        assert_eq!(cmake_build_dir(&split), Some("out/x"));
        assert_eq!(explicit_generator(&split).as_deref(), Some("Xcode"));
        let joined = argv(&["cmake", "-Bout", "-GNinja"]);
        assert_eq!(cmake_build_dir(&joined), Some("out"));
        assert_eq!(explicit_generator(&joined).as_deref(), Some("Ninja"));
        assert_eq!(cmake_build_dir(&argv(&["cmake", "--build", "out"])), None);
    }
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
