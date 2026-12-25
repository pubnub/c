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
pub fn utc_timestamp() -> String {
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

/// The placeholders `expand` substitutes.
pub const PLACEHOLDERS: [&str; 5] = ["{root}", "{state}", "{run}", "{harness}", "{jobs}"];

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
    try_expand(s, root, run, jobs).unwrap_or_else(|_| s.to_owned())
}

/// [`expand`] for a word given to a child process: an error, instead of the text left as written,
/// when a substituted path has no text that names it (see [`argument_path`]). Elsewhere than on
/// Windows it never fails.
pub fn try_expand(s: &str, root: &Path, run: &Path, jobs: usize) -> Result<String, String> {
    let source = if s.contains("{state}") {
        std::borrow::Cow::Owned(
            s.replace("{state}", &argument_path(&crate::state::directory(root))?),
        )
    } else {
        std::borrow::Cow::Borrowed(s)
    };
    let s = source.as_ref();
    let s = s.replace("{harness}", &harness_exe());
    let s = if s.contains("{root}") {
        s.replace("{root}", &argument_path(root)?)
    } else {
        s
    };
    let s = if s.contains("{run}") {
        s.replace("{run}", &argument_path(run)?)
    } else {
        s
    };
    Ok(s.replace("{jobs}", &jobs.to_string()))
}

/// A path as the text of an argv word or environment value for a child process.
///
/// Elsewhere than on Windows this is the path's own text. On Windows the verbatim prefix that
/// `fs::canonicalize` adds (`\\?\C:\...`, `\\?\UNC\server\...`) is removed and every `\` is
/// written as `/`: Git Bash and the other MSYS programs read `\` in an argument as an escape,
/// while Windows itself accepts `/` in a path without the verbatim prefix. Where the prefix is
/// needed, because without it a component would name another file (a name that ends in a dot or a
/// space, a device name such as `NUL` or `COM1`), the path has no such text and this is an error:
/// a child must not be run on another path.
pub fn argument_path(path: &Path) -> Result<String, String> {
    let text = path.to_string_lossy();
    #[cfg(windows)]
    {
        let (plain, stripped) = match text.strip_prefix(r"\\?\UNC\") {
            Some(rest) => (format!(r"\\{rest}"), true),
            None => match text.strip_prefix(r"\\?\") {
                Some(rest) => (rest.to_owned(), true),
                None => (text.clone().into_owned(), false),
            },
        };
        if stripped
            && plain
                .split('\\')
                .filter(|c| !c.is_empty())
                .any(crate::paths::plain_names_another_file)
        {
            return Err(format!(
                "{text} cannot be given to a child process: without its `\\\\?\\` prefix the path names another file"
            ));
        }
        Ok(plain.replace('\\', "/"))
    }
    #[cfg(not(windows))]
    {
        Ok(text.into_owned())
    }
}

/// A process for the program named by the first word of an argv, with the rest of the argv.
///
/// Every child whose program comes from configuration or from an adapter's argv starts here, so a
/// bare `bash` names the same shell everywhere. Elsewhere than on Windows this is
/// `Command::new(program)` with `args`, and never an error. On Windows a bare `bash` (or
/// `bash.exe`) is the Git Bash that [`choose_bash`] finds, resolved once per process: Windows looks
/// in `System32` before `PATH`, and `System32\bash.exe` is the launcher of the Windows Subsystem
/// for Linux, which runs no Git Bash script. When no Git Bash is found this is an error that names
/// what was searched ([`no_bash_message`]). Its arguments are written in double quotes as the MSYS
/// runtime of Git Bash reads them ([`msys_quoted`]): unquoted, that runtime expands a word with
/// braces or wildcards and reads `\` in it, so a JSON argument arrived empty.
pub fn command<I, S>(program: &str, args: I) -> std::io::Result<Command>
where
    I: IntoIterator<Item = S>,
    S: AsRef<std::ffi::OsStr>,
{
    #[cfg(windows)]
    {
        if program.eq_ignore_ascii_case("bash") || program.eq_ignore_ascii_case("bash.exe") {
            use std::os::windows::process::CommandExt;
            static BASH: std::sync::OnceLock<(Option<String>, Option<String>)> =
                std::sync::OnceLock::new();
            let (found, windows) = BASH.get_or_init(|| {
                let path = std::env::var("PATH").unwrap_or_default();
                let windows = std::env::var("SystemRoot")
                    .or_else(|_| std::env::var("windir"))
                    .ok()
                    .filter(|s| !s.is_empty());
                let found = choose_bash(&path, windows.as_deref(), &|p| Path::new(p).is_file());
                (found, windows)
            });
            let Some(bash) = found else {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    no_bash_message(windows.as_deref()),
                ));
            };
            let mut cmd = Command::new(bash);
            for arg in args {
                match arg.as_ref().to_str() {
                    Some(text) => cmd.raw_arg(msys_quoted(text)),
                    None => cmd.arg(arg),
                };
            }
            return Ok(cmd);
        }
    }
    let mut cmd = Command::new(program);
    cmd.args(args);
    Ok(cmd)
}

/// One argument as the MSYS runtime (Git Bash) reads it back unchanged: in double quotes, with
/// every `\` and `"` preceded by `\`. Inside double quotes that runtime expands nothing.
pub fn msys_quoted(arg: &str) -> String {
    let mut quoted = String::with_capacity(arg.len() + 2);
    quoted.push('"');
    for c in arg.chars() {
        if c == '\\' || c == '"' {
            quoted.push('\\');
        }
        quoted.push(c);
    }
    quoted.push('"');
    quoted
}

/// Why a bare `bash` cannot start on Windows: what [`choose_bash`] searched, and how to fix it.
pub fn no_bash_message(windows: Option<&str>) -> String {
    let windows = windows.unwrap_or("not known: neither SystemRoot nor windir is set");
    format!(
        "no Git Bash found for `bash`: searched `bin\\bash.exe` of the Git for Windows installation \
         of each `git.exe` on PATH, then `bash.exe` in the PATH entries outside the Windows folder \
         ({windows}), `System32`, `SysWOW64` and `WindowsApps`, whose `bash.exe` is the launcher \
         of the Windows Subsystem for Linux. Install Git for Windows, or put its `bin` folder (for \
         example `C:\\Program Files\\Git\\bin`) on PATH."
    )
}

/// The Git Bash for a bare `bash` on Windows, chosen from the `PATH` text (entries separated by
/// `;`), the Windows folder (`SystemRoot`, else `windir`) and a test for an existing file. Pure,
/// so the decision is tested on every system; only [`command`] on Windows calls it.
///
/// Order: `<root>\bin\bash.exe` of the first `git.exe` on `PATH` that lies in a Git for Windows
/// root, then the first `bash.exe` in a `PATH` entry. A `git.exe` lies in a root when its folder is
/// `<root>\cmd`, `<root>\bin` or `<root>\mingw64\bin` (`ucrt64`, `mingw32`, `clangarm64`) and the
/// root holds `cmd\git.exe` and `usr\bin\bash.exe`, as every installed and portable Git for Windows
/// does, so a package manager's `git.exe` shim does not lead to the folders above it. Entries in or
/// under the Windows folder, entries ending in `System32` or `SysWOW64`, and entries in or under a
/// `WindowsApps` folder are never used: their `bash.exe` is the Windows Subsystem for Linux
/// launcher. `None` when nothing is found.
pub fn choose_bash(
    path: &str,
    system_root: Option<&str>,
    is_file: &dyn Fn(&str) -> bool,
) -> Option<String> {
    fn plain(text: &str) -> String {
        text.trim_end_matches(['\\', '/']).replace('/', "\\")
    }
    let system = system_root.map(|s| plain(s).to_ascii_lowercase());
    let entries: Vec<String> = path
        .split(';')
        .map(|e| plain(e.trim().trim_matches('"')))
        .filter(|e| !e.is_empty())
        .filter(|e| {
            let lower = e.to_ascii_lowercase();
            let in_system = system.as_ref().is_some_and(|s| {
                lower == *s
                    || lower
                        .strip_prefix(s.as_str())
                        .is_some_and(|r| r.starts_with('\\'))
            });
            let launcher = lower.ends_with("\\system32")
                || lower.ends_with("\\syswow64")
                || lower.split('\\').any(|part| part == "windowsapps");
            !in_system && !launcher
        })
        .collect();
    let git_root = |dir: &str| -> Option<String> {
        let lower = dir.to_ascii_lowercase();
        let up = |text: &str, levels: usize| {
            let mut root = text;
            for _ in 0..levels {
                root = root.rsplit_once('\\')?.0;
            }
            Some(root.to_string())
        };
        let root = if [
            "\\mingw64\\bin",
            "\\ucrt64\\bin",
            "\\mingw32\\bin",
            "\\clangarm64\\bin",
        ]
        .iter()
        .any(|s| lower.ends_with(s))
        {
            up(dir, 2)?
        } else if lower.ends_with("\\cmd") || lower.ends_with("\\bin") {
            up(dir, 1)?
        } else {
            return None;
        };
        (is_file(&format!(r"{root}\cmd\git.exe")) && is_file(&format!(r"{root}\usr\bin\bash.exe")))
            .then_some(root)
    };
    let git_bash = entries
        .iter()
        .filter(|e| is_file(&format!(r"{e}\git.exe")))
        .filter_map(|e| git_root(e))
        .map(|root| format!(r"{root}\bin\bash.exe"))
        .find(|bash| is_file(bash));
    git_bash.or_else(|| {
        entries
            .iter()
            .map(|e| format!(r"{e}\bash.exe"))
            .find(|bash| is_file(bash))
    })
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
        stdout: crate::paths::shown(&stdout).to_string_lossy().into(),
        stderr: crate::paths::shown(&stderr).to_string_lossy().into(),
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
            .map(|s| try_expand(s, root, run, jobs))
            .collect::<Result<_, _>>()?;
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
        let mut out_log = Some(File::create(&stdout).map_err(|e| e.to_string())?);
        let err_log = File::create(&stderr).map_err(|e| e.to_string())?;
        let mut cmd =
            command(&args[0], &args[1..]).map_err(|e| format!("cannot start {}: {e}", args[0]))?;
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
            cmd.env(key, try_expand(value, root, run, jobs)?);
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
    #[cfg(windows)]
    use super::{argument_path, try_expand};
    use super::{expand, resolve_harness_exe};
    use std::path::Path;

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

    /// A canonical Windows root reaches a child as a drive path with `/`: Git Bash reads `\` in
    /// an argument as an escape, so `\\?\C:\repo/tools/x.sh` would name a file that does not exist.
    #[test]
    #[cfg(windows)]
    fn expanded_paths_have_no_verbatim_prefix_or_backslash_on_windows() {
        let run = Path::new(r"\\?\C:\work\repo\.git\harness\runs\r1");
        let root = Path::new(r"\\?\C:\work\repo");
        assert_eq!(
            expand("{root}/tools/x.sh {run}/out", root, run, 1),
            "C:/work/repo/tools/x.sh C:/work/repo/.git/harness/runs/r1/out"
        );
        assert_eq!(
            expand("{root}", Path::new(r"\\?\UNC\server\share\repo"), run, 1),
            "//server/share/repo"
        );
        assert_eq!(expand("{root}", Path::new(r"C:\repo"), run, 1), "C:/repo");
    }

    /// Windows: a path that needs its verbatim prefix to name its own file is not given to a child
    /// without it; the stage fails with the reason instead.
    #[test]
    #[cfg(windows)]
    fn a_path_whose_plain_form_names_another_file_is_not_given_to_a_child() {
        let run = Path::new(r"\\?\C:\work\repo\.git\harness\runs\r1");
        for root in [
            r"\\?\C:\work\foo.\repo",
            r"\\?\C:\work\foo \repo",
            r"\\?\C:\work\CONIN$\repo",
            r"\\?\C:\work\lpt3.txt\repo",
            "\\\\?\\C:\\work\\COM\u{b9}\\repo",
            r"\\?\UNC\server\share\nul",
        ] {
            let error = argument_path(Path::new(root)).unwrap_err();
            assert!(error.contains("names another file"), "{error}");
            assert!(
                try_expand("{root}/x", Path::new(root), run, 1).is_err(),
                "{root}"
            );
        }
        assert_eq!(
            argument_path(Path::new(r"\\?\C:\work\repo")).unwrap(),
            "C:/work/repo"
        );
        assert_eq!(
            try_expand("-j{jobs}", Path::new(r"\\?\C:\a.\b"), run, 2).unwrap(),
            "-j2"
        );
    }

    /// Elsewhere the substituted text is the path's own text, byte for byte.
    #[test]
    #[cfg(unix)]
    fn expanded_paths_are_the_path_text_on_unix() {
        let root = Path::new("/work/re\\po");
        let run = Path::new("/work/re\\po/.git/harness/runs/r1");
        assert_eq!(
            expand("{root}/x {run}/y -j{jobs}", root, run, 3),
            "/work/re\\po/x /work/re\\po/.git/harness/runs/r1/y -j3"
        );
    }
}

#[cfg(test)]
mod bash_tests {
    use super::{choose_bash, command, msys_quoted, no_bash_message};

    fn files(list: &'static [&'static str]) -> impl Fn(&str) -> bool {
        move |p| list.iter().any(|f| f.eq_ignore_ascii_case(p))
    }

    const ROOT: Option<&str> = Some(r"C:\Windows");

    #[test]
    fn the_bash_of_the_first_git_on_path_is_chosen() {
        let exists = files(&[
            r"C:\Windows\System32\bash.exe",
            r"C:\fake\bash.exe",
            r"C:\Program Files\Git\cmd\git.exe",
            r"C:\Program Files\Git\bin\bash.exe",
            r"C:\Program Files\Git\usr\bin\bash.exe",
            r"C:\Other\Git\bin\bash.exe",
        ]);
        let path = r"C:\Windows\System32;C:\fake;C:\Program Files\Git\cmd;C:\Other\Git\bin";
        assert_eq!(
            choose_bash(path, ROOT, &exists).as_deref(),
            Some(r"C:\Program Files\Git\bin\bash.exe")
        );
        // `git.exe` in `Git\mingw64\bin` (Git Bash's own PATH) and in `Git\bin`, written with `/`.
        let exists = files(&[
            r"D:\Git\cmd\git.exe",
            r"D:\Git\mingw64\bin\git.exe",
            r"D:\Git\bin\git.exe",
            r"D:\Git\bin\bash.exe",
            r"D:\Git\usr\bin\bash.exe",
        ]);
        assert_eq!(
            choose_bash(r"D:/Git/mingw64/bin/;D:\Git\usr\bin", ROOT, &exists).as_deref(),
            Some(r"D:\Git\bin\bash.exe")
        );
        assert_eq!(
            choose_bash(r#""D:\Git\bin""#, ROOT, &exists).as_deref(),
            Some(r"D:\Git\bin\bash.exe")
        );
    }

    /// Git for Windows 2.56 keeps its own `git.exe` in `ucrt64\bin`, and Git Bash puts that
    /// folder on PATH. The folder leads to the Bash of a Git root only.
    #[test]
    fn the_bash_of_a_git_with_a_ucrt64_folder_is_chosen() {
        let path = r"C:\fake;D:\Git\ucrt64\bin;D:\Git\usr\bin";
        const GIT: &[&str] = &[
            r"C:\fake\bash.exe",
            r"D:\Git\cmd\git.exe",
            r"D:\Git\ucrt64\bin\git.exe",
            r"D:\Git\bin\bash.exe",
            r"D:\Git\usr\bin\bash.exe",
        ];
        assert_eq!(
            choose_bash(path, ROOT, &files(GIT)).as_deref(),
            Some(r"D:\Git\bin\bash.exe")
        );
        // MSYS2 has the same folder, but no `cmd\git.exe`: it is not a Git for Windows root.
        const MSYS: &[&str] = &[
            r"C:\msys64\ucrt64\bin\git.exe",
            r"C:\msys64\bin\bash.exe",
            r"C:\msys64\usr\bin\bash.exe",
        ];
        assert_eq!(
            choose_bash(r"C:\msys64\ucrt64\bin", ROOT, &files(MSYS)),
            None
        );
    }

    #[test]
    fn without_a_git_bash_the_first_bash_outside_the_windows_folder_is_chosen() {
        let exists = files(&[
            r"C:\Windows\System32\bash.exe",
            r"C:\Windows\bash.exe",
            r"C:\Users\u\AppData\Local\Microsoft\WindowsApps\bash.exe",
            r"C:\tools\git.exe",
            r"C:\msys64\usr\bin\bash.exe",
        ]);
        let path = r"c:\windows\system32;C:\WINDOWS;C:\Users\u\AppData\Local\Microsoft\WindowsApps;C:\tools;C:\msys64\usr\bin";
        assert_eq!(
            choose_bash(path, ROOT, &exists).as_deref(),
            Some(r"C:\msys64\usr\bin\bash.exe")
        );
        // A folder whose name only begins like the Windows folder is an ordinary entry.
        let exists = files(&[r"C:\Windows2\bash.exe"]);
        assert_eq!(
            choose_bash(r"C:\Windows2", ROOT, &exists).as_deref(),
            Some(r"C:\Windows2\bash.exe")
        );
    }

    #[test]
    fn the_wsl_launcher_is_never_chosen() {
        let exists = files(&[
            r"C:\Windows\System32\bash.exe",
            r"C:\Users\u\AppData\Local\Microsoft\WindowsApps\bash.exe",
        ]);
        let path = r"C:\Windows\System32;C:\Users\u\AppData\Local\Microsoft\WindowsApps;;";
        assert_eq!(choose_bash(path, ROOT, &exists), None);
        assert_eq!(choose_bash("", ROOT, &exists), None);
    }

    /// Only a Git for Windows root counts. A package manager's `git.exe` shim (Chocolatey, Scoop)
    /// sits in a folder whose parents are no Git installation, and any user can create
    /// `C:\ProgramData\bin\bash.exe`.
    #[test]
    fn a_git_exe_outside_a_git_for_windows_root_leads_to_no_bash() {
        let exists = files(&[
            r"C:\ProgramData\chocolatey\bin\git.exe",
            r"C:\ProgramData\bin\bash.exe",
            r"C:\ProgramData\chocolatey\bin\bin\bash.exe",
            r"C:\Users\u\scoop\shims\git.exe",
            r"C:\Users\u\bin\bash.exe",
            r"C:\Users\u\scoop\bin\bash.exe",
            r"C:\Program Files\Git\cmd\git.exe",
            r"C:\Program Files\Git\bin\bash.exe",
            r"C:\Program Files\Git\usr\bin\bash.exe",
        ]);
        assert_eq!(
            choose_bash(r"C:\ProgramData\chocolatey\bin", ROOT, &exists),
            None
        );
        assert_eq!(choose_bash(r"C:\Users\u\scoop\shims", ROOT, &exists), None);
        assert_eq!(
            choose_bash(
                r"C:\ProgramData\chocolatey\bin;C:\Users\u\scoop\shims;C:\Program Files\Git\cmd",
                ROOT,
                &exists
            )
            .as_deref(),
            Some(r"C:\Program Files\Git\bin\bash.exe")
        );
        // `bin\bash.exe` alone does not make a Git root: `cmd\git.exe` and `usr\bin\bash.exe` are
        // part of every Git for Windows installation.
        let exists = files(&[r"D:\x\cmd\git.exe", r"D:\x\bin\bash.exe"]);
        assert_eq!(choose_bash(r"D:\x\cmd", ROOT, &exists), None);
    }

    /// With neither `SystemRoot` nor `windir` known, `System32`, `SysWOW64` and every folder under
    /// `WindowsApps` are still never searched: their `bash.exe` is the launcher.
    #[test]
    fn without_a_windows_folder_the_system_launcher_folders_are_still_skipped() {
        let exists = files(&[
            r"C:\Windows\System32\bash.exe",
            r"C:\Windows\SysWOW64\bash.exe",
            r"C:\Program Files\WindowsApps\Canonical.Ubuntu_1.0\bash.exe",
        ]);
        let path = r"C:\WINDOWS\system32;C:\Windows\SYSWOW64\;C:\Program Files\WindowsApps\Canonical.Ubuntu_1.0";
        assert_eq!(choose_bash(path, None, &exists), None);
        assert_eq!(choose_bash(path, ROOT, &exists), None);
    }

    /// Git Bash's MSYS runtime reads a double-quoted argument back unchanged when every `\` and
    /// `"` in it is escaped (checked on Windows with Git for Windows 2.x).
    #[test]
    fn arguments_for_git_bash_are_quoted_as_msys_reads_them() {
        assert_eq!(msys_quoted(""), r#""""#);
        assert_eq!(msys_quoted("*.c {a,b}"), r#""*.c {a,b}""#);
        assert_eq!(
            msys_quoted(r#"{"d":"C:\x\","q":"a\"b"}"#),
            r#""{\"d\":\"C:\\x\\\",\"q\":\"a\\\"b\"}""#
        );
        assert_eq!(msys_quoted(r"trail\"), r#""trail\\""#);
    }

    #[test]
    fn the_missing_git_bash_message_names_the_search_and_the_fix() {
        let text = no_bash_message(Some(r"C:\Windows"));
        for part in [
            "no Git Bash found",
            "git.exe` on PATH",
            r"(C:\Windows)",
            "System32",
            "WindowsApps",
            "Install Git for Windows",
            r"C:\Program Files\Git\bin",
        ] {
            assert!(text.contains(part), "{part}: {text}");
        }
        assert!(no_bash_message(None).contains("neither SystemRoot nor windir"));
    }

    #[cfg(not(windows))]
    #[test]
    fn bash_is_started_by_its_bare_name_elsewhere() {
        for name in ["bash", "bash.exe", "sh", "git"] {
            assert_eq!(command(name, [] as [&str; 0]).unwrap().get_program(), name);
        }
    }

    #[cfg(windows)]
    #[test]
    fn bash_is_never_the_system_launcher_on_windows() {
        let program = command("bash", [] as [&str; 0])
            .expect("a Git Bash is found")
            .get_program()
            .to_string_lossy()
            .to_lowercase();
        let system = std::env::var("SystemRoot")
            .unwrap_or_default()
            .to_lowercase();
        assert!(
            system.is_empty() || !program.starts_with(&system),
            "{program}"
        );
        // A bare name left as written means that no Git Bash was found: that is a failure too.
        assert!(
            std::path::Path::new(&program).is_file(),
            "no Git Bash found: {program}"
        );
        let out = command("bash", ["--version"]).unwrap().output().unwrap();
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("GNU bash"),
            "{program}: {out:?}"
        );
        assert_eq!(
            command("git", [] as [&str; 0]).unwrap().get_program(),
            "git"
        );
    }
}
