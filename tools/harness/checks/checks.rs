//! C/C++ command adapters using compilation databases and project policy.
//!
//! Language is determined from compiler arguments as well as suffixes; C99 checks must not
//! force C++ units into C. Production header and build changes conservatively broaden analysis.
//!
//! # Usage
//! ```sh
//! bash tools/harness.sh check tidy --build build/harness-curl
//! bash tools/harness.sh check comment-only --before-dir /tmp/before src/example.c
//! ```

use crate::{git, Result};
use regex::Regex;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    path::{Path, PathBuf},
    process::Command,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Mutex,
    },
};

pub use harness_adapters::c_family::*;
/// Run adapter argv with inherited output; return 130 if already cancelled, or the child exit code (1 for signal termination).
///
/// # Parameters
/// - `root`: Repository root used to resolve paths and execute commands.
/// - `args`: Arguments for this operation; passed as separate strings.
fn execute(root: &Path, args: &[String]) -> Result<i32> {
    if crate::process::CANCELLED.load(Ordering::SeqCst) {
        return Ok(130);
    }
    let (program, args) = args.split_first().ok_or("empty command")?;
    Ok(harness_core::process::command(program, args)?
        .current_dir(root)
        .status()?
        .code()
        .unwrap_or(1))
}
/// Run adapter argv like `execute`, with captured output; return the exit code (1 for signal
/// termination), stdout and stderr, or the error when the program cannot start.
///
/// # Parameters
/// - `root`: Repository root used to resolve paths and execute commands.
/// - `args`: Arguments for this operation; passed as separate strings.
fn execute_captured(root: &Path, args: &[String]) -> std::io::Result<(i32, Vec<u8>, Vec<u8>)> {
    let (program, args) = args
        .split_first()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "empty command"))?;
    let out = harness_core::process::command(program, args)?
        .current_dir(root)
        .output()?;
    Ok((out.status.code().unwrap_or(1), out.stdout, out.stderr))
}
/// Write structured adapter output when a report path was requested; otherwise do nothing.
///
/// # Parameters
/// - `path`: Input or output path for this operation.
/// - `value`: Structured JSON value to validate or persist.
fn write_report(path: Option<&str>, value: &Value) -> Result<()> {
    if let Some(path) = path {
        crate::write_json(Path::new(path), value)?;
    }
    Ok(())
}
#[derive(Default)]
/// Validated inputs for a check adapter, including scope, reports and runtime limits.
pub struct Options {
    pub action: String,
    pub build: Option<String>,
    pub report: Option<String>,
    pub all: bool,
    /// Explicit formatter mutation; check mode is the default.
    pub write: bool,
    pub file: Vec<String>,
    pub expect: Vec<String>,
    pub compiler_id: Option<String>,
    pub target_arch: Option<String>,
    pub require_optimized: bool,
    pub sanitizers: Vec<String>,
    pub jobs: usize,
    pub timeout: u64,
    pub integration: bool,
    /// Optional ctest name regex (`-R`) for a focused run.
    pub tests: Option<String>,
    /// Optional CTest exclusion, used to partition broad and lifetime suites.
    pub exclude_tests: Option<String>,
    /// `cpp-tidy`: collect clang-tidy's per-check timing profile.
    pub time_checks: bool,
    /// `cpp-tidy`: check globs appended to the configured checks (`--checks=` of clang-tidy).
    pub checks: Option<String>,
    /// `cpp-tidy`: extra compiler arguments passed as `--extra-arg=`.
    pub extra_args: Vec<String>,
    /// `cpp-tidy`: run only `clang-analyzer-*` over every wrapper unit, one compile entry each.
    pub analyzer: bool,
    /// `abi-layout`: exit 1 when a same-major break exists.
    pub fail_on_break: bool,
    /// `abi-layout`: version whose major judges the findings, instead of the `.pubnub.yml` one.
    pub current_version: Option<String>,
    /// `abi-layout`: breaks the active task declares pass as confirmed; write its ABI record.
    pub from_task: bool,
    pub before: Option<PathBuf>,
    pub base: String,
    /// `--base` was given; otherwise `coverage` falls back to HARNESS_BASE, then HEAD.
    pub base_given: bool,
    /// `coverage`: `ID=CTEST_REGEX` requirements to measure.
    pub requirement: Vec<String>,
    /// `coverage`: `ID=FILE` precomputed LCOV reports that skip measurement.
    pub lcov: Vec<String>,
    /// `coverage`: `ID=FILE` precomputed coverage.py JSON reports (`coverage json`).
    pub coverage_json: Vec<String>,
    /// `coverage`: `ID=FILE` precomputed Go cover profiles (`go test -coverprofile`).
    pub go_profile: Vec<String>,
    /// `coverage`: `ID=EXPRESSION` pytest `-k` selections measured under coverage.py.
    pub pytest: Vec<String>,
    /// `coverage`: `ID=PACKAGES` Go package patterns measured with `go test -coverprofile`.
    pub go_test: Vec<String>,
    /// `coverage`: `LANG:ID=FILE` precomputed language coverage reports.
    pub lang_report: Vec<String>,
    /// `coverage`: `LANG:ID=SELECTOR` tests measured with the language's coverage tool.
    pub lang_test: Vec<String>,
    /// `coverage`: `ID=PATH` repository path or directory prefix a requirement is judged on;
    /// replaces the active task contract's `coverage_paths` for the same id.
    pub coverage_path: Vec<String>,
    /// `coverage`: explicit C compiler (name on PATH or path) that selects the matching toolchain.
    pub compiler: Option<String>,
    pub positional: Vec<String>,
}
/// Allow only compiler arguments that cannot make clang load or run code.
///
/// Allowed: `-D..`, `-U..`, `-I..`, `-std=..`, `-fno-exceptions`, `-fexceptions`, `-W<name>` and the
/// pair `-Xclang` followed by `-analyzer-<flag>` (each given as its own `--extra-arg`). Everything
/// else is rejected, including `-fplugin=`, `-include`, `-isystem`, a bare `-Xclang` and any
/// `-Xclang` value outside `-analyzer-`: a plugin, forced include or `-load` runs arbitrary code
/// through an allowed harness verb.
///
/// # Parameters
/// - `args`: Values of every `--extra-arg`, in order.
pub(crate) fn validate_extra_args(args: &[String]) -> Result<()> {
    let tail_ok = |rest: &str, chars: fn(char) -> bool| !rest.is_empty() && rest.chars().all(chars);
    let name = |c: char| c.is_ascii_alphanumeric() || "_+-=.".contains(c);
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        let ok = if a == "-Xclang" {
            i += 1;
            args.get(i).is_some_and(|v| {
                v.strip_prefix("-analyzer-")
                    .is_some_and(|r| tail_ok(r, name))
            })
        } else if a == "-fno-exceptions" || a == "-fexceptions" {
            true
        } else if let Some(r) = a.strip_prefix("-std=") {
            tail_ok(r, name)
        } else if let Some(r) = a.strip_prefix("-W") {
            tail_ok(r, name)
        } else if let Some(r) = ["-D", "-U", "-I"].iter().find_map(|p| a.strip_prefix(p)) {
            !r.is_empty()
        } else {
            false
        };
        if !ok {
            let shown = if a == "-Xclang" {
                format!("{a} {}", args.get(i).map_or("", String::as_str))
            } else {
                a.to_string()
            };
            return Err(format!(
                "--extra-arg value not allowed: {}; allowed: -D -U -I -std= -fno-exceptions -fexceptions -W, and -Xclang with -analyzer-*",
                shown.trim_end()
            )
            .into());
        }
        i += 1;
    }
    Ok(())
}
/// Accepted options used by both execution and machine-readable repository discovery.
pub fn action_options(action: &str) -> Result<&'static [&'static str]> {
    Ok(match action {
        "format" | "lint" | "cmake-format" | "commit-message" => &["--file"],
        "rustfmt" => &["--write"],
        "markdown" => &["--file", "--write"],
        "tidy" => &["--build", "--all", "--report", "--file", "--jobs"],
        "ast" | "c99" => &["--build", "--all", "--report", "--file"],
        "cpp-drift" => &["--build", "--report"],
        "abi-layout" => &[
            "--report",
            "--fail-on-break",
            "--current-version",
            "--from-task",
        ],
        "cpp-tidy" => &[
            "--build",
            "--all",
            "--report",
            "--file",
            "--jobs",
            "--timeout",
            "--time-checks",
            "--checks",
            "--extra-arg",
            "--analyzer",
        ],
        "effective" => &[
            "--build",
            "--report",
            "--expect",
            "--expect-compiler-id",
            "--expect-target-arch",
            "--require-optimized",
            "--require-sanitizer",
        ],
        "test" => &[
            "--build",
            "--report",
            "--jobs",
            "--timeout",
            "--integration",
            "--tests",
            "--exclude-tests",
        ],
        "comment-only" => &["--base", "--before-dir"],
        "coverage" => &[
            "--build",
            "--report",
            "--requirement",
            "--lcov",
            "--coverage-json",
            "--go-profile",
            "--pytest",
            "--go-test",
            "--lang-report",
            "--lang-test",
            "--coverage-path",
            "--compiler",
            "--base",
            "--timeout",
            "--from-task",
        ],
        "junit" | "index" => &[],
        _ => return Err("unknown check action".into()),
    })
}
/// Repository-specific check descriptions. Command validation shares this option table.
pub fn capabilities() -> Vec<Value> {
    ["format","lint","cmake-format","tidy","ast","c99","cpp-drift","abi-layout","cpp-tidy","effective","test","comment-only","coverage","commit-message"]
    .iter().map(|action|json!({"id":format!("check {action}"),"argv":["check",action],"options":action_options(action).expect("registered action").iter().map(|name|json!({"name":name,"takes_value":!matches!(*name,"--all"|"--integration"|"--time-checks"|"--analyzer"|"--require-optimized"|"--fail-on-break"|"--from-task"),"repeatable":matches!(*name,"--file"|"--extra-arg"|"--requirement"|"--lcov"|"--coverage-json"|"--go-profile"|"--pytest"|"--go-test"|"--lang-report"|"--lang-test"|"--coverage-path"),"required":(*name=="--build"&&matches!(*action,"tidy"|"ast"|"c99"|"cpp-tidy"|"effective"|"test"))||(*name=="--report"&&matches!(*action,"test"|"coverage"))})).collect::<Vec<_>>(),"scope":"repository","discovery_only":false})).collect()
}
/// Parse and validate adapter options, rejecting unsupported flags and zero jobs/timeouts.
///
/// # Parameters
/// - `args`: Arguments for this operation; passed as separate strings.
fn parse(args: &[String]) -> Result<Options> {
    let mut o = Options {
        action: args.first().ok_or("missing check action")?.clone(),
        jobs: 2,
        timeout: 120,
        base: "HEAD".into(),
        ..Default::default()
    };
    let allowed = action_options(&o.action)?;
    for (at, arg) in args.iter().enumerate().skip(1) {
        // The value of `--extra-arg`/`--checks` is validated by its own rule below, not as an option.
        let is_value = args
            .get(at - 1)
            .is_some_and(|p| matches!(p.as_str(), "--extra-arg" | "--checks"));
        if !is_value && arg.starts_with("--") && !allowed.contains(&arg.as_str()) {
            return Err(format!("unsupported option {arg} for {}", o.action).into());
        }
    }
    let mut timeout_given = false;
    let mut i = 1;
    while i < args.len() {
        let arg = &args[i];
        match arg.as_str() {
            "--all" => o.all = true,
            "--write" => o.write = true,
            "--integration" => o.integration = true,
            "--time-checks" => o.time_checks = true,
            "--analyzer" => o.analyzer = true,
            "--fail-on-break" => o.fail_on_break = true,
            "--from-task" => o.from_task = true,
            "--checks" | "--extra-arg" => {
                i += 1;
                let v = args.get(i).ok_or("missing check option value")?.clone();
                if arg == "--checks" {
                    o.checks = Some(v);
                } else {
                    o.extra_args.push(v);
                }
            }
            "--require-optimized" => o.require_optimized = true,
            "--build"
            | "--report"
            | "--file"
            | "--expect"
            | "--expect-compiler-id"
            | "--expect-target-arch"
            | "--require-sanitizer"
            | "--jobs"
            | "--timeout"
            | "--tests"
            | "--exclude-tests"
            | "--before-dir"
            | "--requirement"
            | "--lcov"
            | "--coverage-json"
            | "--go-profile"
            | "--pytest"
            | "--go-test"
            | "--lang-report"
            | "--lang-test"
            | "--coverage-path"
            | "--compiler"
            | "--current-version"
            | "--base" => {
                i += 1;
                let v = args.get(i).ok_or("missing check option value")?.clone();
                match arg.as_str() {
                    "--build" => o.build = Some(v),
                    "--report" => o.report = Some(v),
                    "--file" => o.file.push(v),
                    "--expect" => o.expect.push(v),
                    "--expect-compiler-id" => o.compiler_id = Some(v),
                    "--expect-target-arch" => o.target_arch = Some(v),
                    "--require-sanitizer" => o.sanitizers.push(v),
                    "--jobs" => o.jobs = v.parse()?,
                    "--timeout" => {
                        o.timeout = v.parse()?;
                        timeout_given = true;
                    }
                    "--tests" => o.tests = Some(v),
                    "--exclude-tests" => o.exclude_tests = Some(v),
                    "--before-dir" => o.before = Some(v.into()),
                    "--base" => {
                        o.base = v;
                        o.base_given = true;
                    }
                    "--requirement" => o.requirement.push(v),
                    "--lcov" => o.lcov.push(v),
                    "--coverage-json" => o.coverage_json.push(v),
                    "--go-profile" => o.go_profile.push(v),
                    "--pytest" => o.pytest.push(v),
                    "--go-test" => o.go_test.push(v),
                    "--lang-report" => o.lang_report.push(v),
                    "--lang-test" => o.lang_test.push(v),
                    "--coverage-path" => o.coverage_path.push(v),
                    "--compiler" => o.compiler = Some(v),
                    "--current-version" => o.current_version = Some(v),
                    _ => {}
                }
            }
            s if !s.starts_with('-') => o.positional.push(arg.clone()),
            _ => return Err(format!("unknown check argument {arg}").into()),
        }
        i += 1;
    }
    if o.analyzer {
        if o.checks.is_some() {
            return Err("--analyzer fixes the checks; do not combine it with --checks".into());
        }
        // One analyzer entry costs about 36 s on the heaviest unit: the plain 120 s default is tight.
        if !timeout_given {
            o.timeout = ANALYZER_TIMEOUT_SECONDS;
        }
    }
    if o.jobs == 0 || o.timeout == 0 {
        return Err("jobs and timeout must be positive".into());
    }
    validate_extra_args(&o.extra_args)?;
    if o.action != "comment-only" && o.action != "junit" && !o.positional.is_empty() {
        return Err("unexpected positional check arguments".into());
    }
    if o.action == "junit" && o.positional.len() != 1 {
        return Err("junit requires exactly one report path".into());
    }
    Ok(o)
}
/// Dispatch a check adapter; return its status or an error for invalid arguments/prerequisites.
///
/// # Parameters
/// - `root`: Repository root used to resolve paths and execute commands.
/// - `args`: Arguments for this operation; passed as separate strings.
/// - `source_roots`: Repository-relative production roots used to filter analysis.
pub fn dispatch(root: &Path, args: &[String], source_roots: &[String]) -> Result<i32> {
    if let Some(v) = harness_core::checks::dispatch(root, args, source_roots) {
        return v;
    }
    let mut o = parse(args)?;
    // CTest resolves relative --output-junit paths against its build directory. Normalize
    // reports once so the writer and reader agree even when --root differs from caller cwd.
    if let Some(report) = &o.report {
        o.report = Some(root.join(report).to_string_lossy().into_owned());
    }
    if o.action == "commit-message" {
        return crate::commit_message::run(root, &o.file);
    }
    if o.action == "abi-layout" {
        return crate::abi::analyze(
            root,
            o.report.as_deref(),
            o.fail_on_break,
            o.current_version.as_deref(),
            o.from_task,
        );
    }
    if o.action == "comment-only" {
        return comment_only(root, &o);
    }
    if o.action == "test" {
        return test(root, &o);
    }
    if o.action == "coverage" {
        return crate::coverage::run(root, &o, source_roots);
    }
    if o.action == "effective" {
        return effective(root, &o, source_roots);
    }
    let files = selected_files(root, &o.file)?;
    match o.action.as_str() {
        "lint" => lint(root, &files, !o.file.is_empty(), source_roots),
        "format" => {
            let mut argv = vec![
                "bash".into(),
                root.join("tools/clang-format.sh").to_string_lossy().into(),
                "--dry-run".into(),
                "--Werror".into(),
            ];
            argv.extend(
                files
                    .iter()
                    .filter(|p| {
                        p.is_file()
                            && SOURCE_SUFFIXES
                                .contains(&p.extension().and_then(|s| s.to_str()).unwrap_or(""))
                    })
                    .map(|p| p.to_string_lossy().into_owned()),
            );
            if argv.len() == 4 {
                println!("NOT_APPLICABLE: no changed C/C++ formatting inputs");
                Ok(0)
            } else {
                execute(root, &argv)
            }
        }
        "cmake-format" => {
            let mut argv = vec!["gersemi".into(), "--check".into()];
            argv.extend(
                files
                    .iter()
                    .filter(|p| {
                        p.is_file()
                            && (p.extension().is_some_and(|s| s == "cmake")
                                || p.file_name().is_some_and(|s| s == "CMakeLists.txt"))
                    })
                    .map(|p| p.to_string_lossy().into_owned()),
            );
            if argv.len() == 2 {
                println!("NOT_APPLICABLE: no changed CMake files");
                Ok(0)
            } else {
                execute(root, &argv)
            }
        }
        "cpp-drift" => crate::drift::analyze(root, o.build.as_deref(), o.report.as_deref()),
        "cpp-tidy" => cpp_tidy(root, &o, &files),
        "tidy" | "ast" | "c99" => {
            let build = o.build.as_deref().ok_or("check requires --build")?;
            let (selected, report) = affected(
                root,
                build,
                &files,
                o.all || o.action == "c99",
                source_roots,
            )?;
            write_report(o.report.as_deref(), &report)?;
            if o.action == "c99" {
                return harness_adapters::c_family::c99(selected);
            }
            if selected.is_empty() {
                println!("NOT_APPLICABLE: no affected production compilation entries");
                return Ok(0);
            }
            if o.action == "ast" {
                return crate::ast::analyze(root, &selected, &files);
            }
            c_tidy(root, build, &selected, o.jobs)
        }
        _ => Err(format!("unknown check action {}", o.action).into()),
    }
}
/// Run clang-tidy over the selected C translation units with a bounded pool of `jobs` workers.
///
/// Each unit is one process with the same arguments as a sequential run. Output is captured and
/// printed after all units finish, each unit's stdout then its stderr, in sorted file order, so
/// the stage log reads as a sequential run. A unit that exits non-zero or cannot start fails the
/// stage. No new unit starts once cancellation is requested. A cancelled run prints the output
/// of the units that finished, in the same order, then `tidy: cancelled after N of M units`, and
/// returns 130.
///
/// # Parameters
/// - `root`: Repository root used to resolve paths and execute commands.
/// - `build`: Build directory holding the compilation database.
/// - `selected`: Affected production compilation entries.
/// - `jobs`: Most clang-tidy processes at once.
fn c_tidy(root: &Path, build: &str, selected: &[Entry], jobs: usize) -> Result<i32> {
    use std::io::Write;
    let tool = tidy_tool()?;
    let database = root.join(build).to_string_lossy().into_owned();
    let queue: Vec<PathBuf> = selected
        .iter()
        .map(|e| e.file.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let next = AtomicUsize::new(0);
    let results = Mutex::new(
        (0..queue.len())
            .map(|_| None)
            .collect::<Vec<Option<std::io::Result<(i32, Vec<u8>, Vec<u8>)>>>>(),
    );
    std::thread::scope(|scope| {
        for _ in 0..jobs.min(queue.len()) {
            scope.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::SeqCst);
                if i >= queue.len() || crate::process::CANCELLED.load(Ordering::SeqCst) {
                    return;
                }
                let out = execute_captured(
                    root,
                    &[
                        tool.clone(),
                        "-p".into(),
                        database.clone(),
                        "--warnings-as-errors=*".into(),
                        queue[i].to_string_lossy().into_owned(),
                    ],
                );
                results.lock().unwrap_or_else(|e| e.into_inner())[i] = Some(out);
            });
        }
    });
    let cancelled = crate::process::CANCELLED.load(Ordering::SeqCst);
    let mut failed = false;
    let mut finished = 0;
    let results = results.into_inner().unwrap_or_else(|e| e.into_inner());
    for (file, out) in queue.iter().zip(results) {
        match out {
            Some(Ok((code, stdout, stderr))) => {
                finished += 1;
                std::io::stdout().write_all(&stdout)?;
                std::io::stdout().flush()?;
                std::io::stderr().write_all(&stderr)?;
                failed |= code != 0;
            }
            Some(Err(_)) => {
                finished += 1;
                println!("{}: clang-tidy could not start", file.display());
                failed = true;
            }
            // Every unit runs unless cancelled.
            None => failed = true,
        }
    }
    if cancelled {
        // The diagnostics of the units that finished are above; the rest were not analysed.
        println!("tidy: cancelled after {finished} of {} units", queue.len());
        return Ok(130);
    }
    Ok(i32::from(failed))
}
/// Repository-relative trees that hold the C++ wrapper; the nested `.clang-tidy` files live here.
const WRAPPER_TIDY_ROOTS: &[&str] = &["include/pubnub/cpp", "src/cpp", "tests/cpp"];
/// Run clang-tidy over the wrapper's C++ translation units and count diagnostics per check.
///
/// The `tidy` action selects only `source_roots` (C sources); the wrapper tests live outside them,
/// so this action selects C++ entries under `WRAPPER_TIDY_ROOTS`. Headers are analysed through the
/// translation units that include them, using the nested `.clang-tidy` of the translation unit.
/// A named wrapper header, or `--all`, selects every wrapper unit; otherwise named sources only.
/// A broad selection that finds no unit fails; changed-file mode with none is NOT_APPLICABLE. A
/// unit fails the run when it times out or exits non-zero without an in-repository diagnostic.
///
/// # Parameters
/// - `root`: Repository root used to resolve paths and execute commands.
/// - `o`: Parsed adapter options (build directory, report path).
/// - `files`: Selected changed or explicitly named files.
fn cpp_tidy(root: &Path, o: &Options, files: &[PathBuf]) -> Result<i32> {
    let build = o.build.as_deref().ok_or("check requires --build")?;
    let in_wrapper = |p: &Path| {
        WRAPPER_TIDY_ROOTS
            .iter()
            .any(|r| p.starts_with(root.join(r)))
    };
    let is_header =
        |p: &Path| HEADER_SUFFIXES.contains(&p.extension().and_then(|s| s.to_str()).unwrap_or(""));
    // `--analyzer` covers every unit unless `--file` narrows it to named units (focused triage).
    let broad = o.all
        || (o.analyzer && o.file.is_empty())
        || files.iter().any(|p| in_wrapper(p) && is_header(p));
    let mut units = BTreeSet::new();
    for e in entries(root, build)? {
        if in_wrapper(&e.file)
            && e.language()? == Language::Cpp
            && (broad || files.contains(&e.file))
        {
            units.insert(e.file);
        }
    }
    if units.is_empty() {
        // A broad selection (`--all`, or a changed wrapper header) that finds no unit means the
        // compile database lost the wrapper roots: failing is the only way not to pass unanalysed.
        if broad {
            println!(
                "cpp-tidy: FAILED: no wrapper C++ translation units in the compile database of {build}"
            );
            return Ok(1);
        }
        // The report marks the stage as skipped so that a verification record can tell it from an
        // analysed pass; the stage then carries no `cpp-tidy` coverage evidence.
        let reason = "no changed wrapper C++ translation units";
        println!("NOT_APPLICABLE: {reason}");
        write_report(
            o.report.as_deref(),
            &json!({"applicable": false, "reason": reason, "units": 0, "diagnostics": 0, "by_check": {}, "tool_failure": false}),
        )?;
        return Ok(0);
    }
    let tool = tidy_tool()?;
    let diagnostic = Regex::new(r"^(.+?:\d+:\d+): (warning|error): .*\[([A-Za-z0-9.,_-]+)\]$")?;
    let queue: Vec<PathBuf> = units.iter().cloned().collect();
    let next = AtomicUsize::new(0);
    let state = Mutex::new((BTreeSet::new(), BTreeMap::<String, usize>::new(), false));
    // Per-unit wall time per check, filled only under `--time-checks`.
    let timings = Mutex::new(BTreeMap::<String, UnitTiming>::new());
    let mut extra: Vec<String> = Vec::new();
    if o.time_checks {
        extra.push("--enable-check-profile".into());
    }
    if let Some(checks) = &o.checks {
        extra.push(format!("--checks={checks}"));
    }
    // The analyzer mode reads a filtered database (one entry per unit) from the run directory.
    let mut db_dir = root.join(build);
    if o.analyzer {
        extra.push(format!("--checks={ANALYZER_CHECKS}"));
        let scratch = match o.report.as_deref().and_then(|r| Path::new(r).parent()) {
            Some(dir) if !dir.as_os_str().is_empty() => dir.join("cpp-tidy-analyzer-db"),
            _ => env::temp_dir().join(format!("harness-analyzer-db-{}", std::process::id())),
        };
        let kept = write_analyzer_database(root, build, &units, &scratch)?;
        println!(
            "cpp-tidy: analyzer: {} unit(s), {kept} compile entr{} after one-per-file selection ({})",
            units.len(),
            if kept == 1 { "y" } else { "ies" },
            scratch.display()
        );
        db_dir = scratch;
    }
    extra.extend(o.extra_args.iter().map(|a| format!("--extra-arg={a}")));
    // Units are independent processes; a bounded worker pool (`--jobs`) keeps the stage within its
    // limit. Diagnostics reported through a shared header are deduplicated across units.
    std::thread::scope(|scope| {
        for _ in 0..o.jobs.min(queue.len()) {
            scope.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::SeqCst);
                if i >= queue.len() || crate::process::CANCELLED.load(Ordering::SeqCst) {
                    return;
                }
                let unit = &queue[i];
                let started = std::time::Instant::now();
                let out = run_tidy_unit(&tool, root, &db_dir, unit, o.timeout, &extra);
                if o.time_checks {
                    if let Ok((Some(_), _, stderr)) = &out {
                        let table = parse_check_profile(
                            &String::from_utf8_lossy(stderr),
                            started.elapsed().as_secs_f64(),
                        );
                        timings
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .insert(unit.display().to_string(), table);
                    }
                }
                let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
                let (seen, counts, crashed) = &mut *guard;
                let Ok((success, stdout, stderr)) = out else {
                    *crashed = true;
                    println!("{}: clang-tidy could not start", unit.display());
                    continue;
                };
                let Some(success) = success else {
                    *crashed = true;
                    println!(
                        "{}: clang-tidy timed out after {} s",
                        unit.display(),
                        o.timeout
                    );
                    continue;
                };
                // A non-zero exit without an in-repository diagnostic is a tool failure (compile
                // error in a system header, bad config): the unit was not analysed.
                let text = String::from_utf8_lossy(&stdout);
                let mut found = false;
                // Analyzer findings are unreadable without their path notes, so under `--analyzer`
                // the lines that follow a newly counted diagnostic are printed with it.
                let mut with_context = false;
                for line in text.lines() {
                    if let Some(c) = diagnostic.captures(line) {
                        with_context = false;
                        // Toolchain and SDK headers instantiated by wrapper templates are not
                        // repository code; only diagnostics located inside the repository count.
                        if !Path::new(&c[1].rsplitn(3, ':').last().unwrap_or("").to_string())
                            .starts_with(root)
                        {
                            continue;
                        }
                        found = true;
                        if seen.insert(line.to_string()) {
                            println!("{line}");
                            with_context = o.analyzer;
                            for name in c[3].split(',').filter(|n| *n != "-warnings-as-errors") {
                                *counts.entry(name.to_string()).or_default() += 1;
                            }
                        }
                    } else if with_context {
                        println!("{line}");
                    }
                }
                if !success && !found {
                    *crashed = true;
                    println!("{}: clang-tidy failed", unit.display());
                    eprint!("{}", String::from_utf8_lossy(&stderr));
                }
            });
        }
    });
    if crate::process::CANCELLED.load(Ordering::SeqCst) {
        return Ok(130);
    }
    let (seen, counts, crashed) = state.into_inner().unwrap_or_else(|e| e.into_inner());
    let total = seen.len();
    for (name, n) in &counts {
        println!("cpp-tidy: {n:5} {name}");
    }
    println!(
        "cpp-tidy: {} unit(s), {total} distinct diagnostic(s){}",
        units.len(),
        if crashed { ", tool failure" } else { "" }
    );
    let mut report = json!({"applicable": true, "units": units.len(), "diagnostics": total, "by_check": counts, "tool_failure": crashed});
    if o.analyzer {
        report["analyzer"] = json!(true);
    }
    if o.time_checks {
        let timings = timings.into_inner().unwrap_or_else(|e| e.into_inner());
        report["time_checks"] = summarize_timings(&timings);
    }
    write_report(o.report.as_deref(), &report)?;
    Ok(i32::from(total > 0 || crashed))
}
/// Checks of `cpp-tidy --analyzer`: the nested `.clang-tidy` files leave the analyzer off.
const ANALYZER_CHECKS: &str = "-*,clang-analyzer-*";
/// Per-unit limit of `cpp-tidy --analyzer` when `--timeout` is not given.
const ANALYZER_TIMEOUT_SECONDS: u64 = 300;
/// Rank a compile entry for the analyzer; the smallest key wins.
///
/// Prefers C++17 (`-std=c++17` or `-std=gnu++17`) without `-fno-exceptions`, then any C++17, then
/// exception-enabled entries, then the lexicographically first by directory and command text, so
/// the choice never depends on database order.
///
/// # Parameters
/// - `e`: Compile entry of a unit.
fn analyzer_rank(e: &Entry) -> (bool, bool, String, String) {
    let argv = e.argv().unwrap_or_default();
    let std17 = argv
        .iter()
        .any(|a| a == "-std=c++17" || a == "-std=gnu++17");
    let no_exceptions = argv.iter().any(|a| a == "-fno-exceptions");
    (
        !std17 || no_exceptions,
        no_exceptions,
        e.directory.to_string_lossy().into_owned(),
        argv.join(" "),
    )
}
/// Choose one compile entry per unit with `analyzer_rank`.
///
/// # Parameters
/// - `entries`: Every compile entry (the wrapper units appear once per test executable).
/// - `units`: Canonical source files to keep.
fn pick_analyzer_entries(entries: &[Entry], units: &BTreeSet<PathBuf>) -> Vec<Entry> {
    let mut best: BTreeMap<&Path, &Entry> = BTreeMap::new();
    for e in entries.iter().filter(|e| units.contains(&e.file)) {
        let slot = best.entry(e.file.as_path()).or_insert(e);
        if analyzer_rank(e) < analyzer_rank(slot) {
            *slot = e;
        }
    }
    best.into_values().cloned().collect()
}
/// Write a compile database with exactly one entry per unit to `scratch`; return the entry count.
///
/// # Parameters
/// - `root`: Repository root used to resolve the build directory.
/// - `build`: Build directory with the full compile database.
/// - `units`: Canonical source files to keep.
/// - `scratch`: Directory that receives the filtered `compile_commands.json`.
fn write_analyzer_database(
    root: &Path,
    build: &str,
    units: &BTreeSet<PathBuf>,
    scratch: &Path,
) -> Result<usize> {
    let chosen = pick_analyzer_entries(&entries(root, build)?, units);
    let rows: Vec<Value> = chosen
        .iter()
        .map(|e| {
            let mut row = json!({"directory": e.directory, "file": e.file});
            match (&e.arguments, &e.command) {
                (Some(a), _) => row["arguments"] = json!(a),
                (None, Some(c)) => row["command"] = json!(c),
                _ => {}
            }
            row
        })
        .collect();
    fs::create_dir_all(scratch)?;
    crate::write_json(&scratch.join("compile_commands.json"), &Value::Array(rows))?;
    Ok(chosen.len())
}
/// Number of checks kept per unit and in the aggregate of a `--time-checks` summary.
const TIMING_TOP: usize = 20;
/// Lines of non-table stderr kept per unit in a `--time-checks` report (analyzer progress output
/// can run to thousands of lines).
const TIMING_STDERR_LINES: usize = 200;
/// Timing facts of one clang-tidy run under `--enable-check-profile`.
#[derive(Default)]
struct UnitTiming {
    /// `(check, wall seconds)` rows of the profile table, without its `Total` row.
    rows: Vec<(String, f64)>,
    /// Wall time of the profile's `Total` row: the time clang-tidy attributes to checks.
    profiled_total: Option<f64>,
    /// Wall time of the whole clang-tidy process, measured by the harness.
    process_seconds: f64,
    /// Other stderr lines (for example `-analyzer-stats` output), capped, and their full count.
    other: Vec<String>,
    other_count: usize,
}
/// Parse the "clang-tidy checks profiling" table that `--enable-check-profile` prints to stderr.
///
/// Rows have three `user (pct)` columns before the wall column; a trailing instruction-count
/// column is optional. Stderr lines that are not part of the table are kept (capped).
///
/// # Parameters
/// - `stderr`: Standard error text of one clang-tidy run.
/// - `process_seconds`: Wall time of that run.
fn parse_check_profile(stderr: &str, process_seconds: f64) -> UnitTiming {
    let row = Regex::new(
        r"^\s*(?:[0-9.]+\s+\(\s*[0-9.]+%\)\s+){3}([0-9.]+)\s+\(\s*[0-9.]+%\)\s+(?:[0-9]+\s+)?(\S+)\s*$",
    )
    .expect("static regex");
    let mut t = UnitTiming {
        process_seconds,
        ..Default::default()
    };
    for line in stderr.lines() {
        if let Some(c) = row.captures(line) {
            let seconds = c[1].parse::<f64>().unwrap_or(0.0);
            if &c[2] == "Total" {
                t.profiled_total = Some(seconds);
            } else {
                t.rows.push((c[2].to_string(), seconds));
            }
        } else if !(line.trim().is_empty()
            || line.starts_with("===")
            || line.contains("clang-tidy checks profiling")
            || line.contains("Total Execution Time")
            || line.contains("---User Time---")
            || line.contains("Processing file"))
        {
            t.other_count += 1;
            if t.other.len() < TIMING_STDERR_LINES {
                t.other.push(line.to_string());
            }
        }
    }
    t
}
/// Sort descending by time and keep the top `TIMING_TOP` rows as JSON `{check, seconds}` objects.
fn top_timings(rows: &BTreeMap<String, f64>) -> Vec<Value> {
    let mut sorted: Vec<_> = rows.iter().collect();
    sorted.sort_by(|a, b| b.1.total_cmp(a.1).then_with(|| a.0.cmp(b.0)));
    sorted
        .into_iter()
        .take(TIMING_TOP)
        .map(|(check, seconds)| json!({"check": check, "seconds": (seconds * 1e4).round() / 1e4}))
        .collect()
}
/// Build the per-unit and aggregated timing summary, and print the console digest.
///
/// # Parameters
/// - `timings`: Per unit, the parsed profile of its clang-tidy run.
fn summarize_timings(timings: &BTreeMap<String, UnitTiming>) -> Value {
    let mut aggregate = BTreeMap::<String, f64>::new();
    let mut by_unit = serde_json::Map::new();
    for (unit, t) in timings {
        let mut per_unit = BTreeMap::<String, f64>::new();
        for (check, seconds) in &t.rows {
            *per_unit.entry(check.clone()).or_default() += seconds;
            *aggregate.entry(check.clone()).or_default() += seconds;
        }
        let top = top_timings(&per_unit);
        // The profile only covers what clang-tidy attributes to checks; the rest of the process
        // time (for example the static analyzer, which is not a timed check) is the difference.
        let profiled = t.profiled_total.unwrap_or_else(|| per_unit.values().sum());
        println!(
            "cpp-tidy: time {unit}: process {:.2} s, attributed to checks {profiled:.2} s, unattributed {:.2} s; slowest {}",
            t.process_seconds,
            (t.process_seconds - profiled).max(0.0),
            top.first().map_or("-", |r| r["check"].as_str().unwrap_or("-"))
        );
        by_unit.insert(
            unit.clone(),
            json!({
                "process_seconds": (t.process_seconds * 1e3).round() / 1e3,
                "profiled_seconds": profiled,
                "top": top,
                "stderr_other_lines": t.other_count,
                "stderr_other": t.other,
            }),
        );
    }
    let top = top_timings(&aggregate);
    println!(
        "cpp-tidy: time by check, aggregated over {} unit(s):",
        timings.len()
    );
    for row in &top {
        println!(
            "cpp-tidy: time {:8.3} s {}",
            row["seconds"].as_f64().unwrap_or(0.0),
            row["check"].as_str().unwrap_or("")
        );
    }
    json!({"aggregate": top, "by_unit": by_unit})
}
/// Run clang-tidy on one unit with a wall-clock limit; kill the process when it is exceeded.
///
/// Returns `(Some(exit_success), stdout, stderr)`, or `(None, ..)` after a timeout kill.
/// clang-tidy analyses in-process (no child processes), so killing it leaves nothing running.
///
/// # Parameters
/// - `tool`: clang-tidy executable.
/// - `root`: Repository root, used as the working directory.
/// - `build`: Absolute compile-database directory.
/// - `unit`: Translation unit to analyse.
/// - `timeout`: Limit in seconds.
/// - `extra`: Additional clang-tidy arguments placed before the unit (profile, checks, extra args).
fn run_tidy_unit(
    tool: &str,
    root: &Path,
    build: &Path,
    unit: &Path,
    timeout: u64,
    extra: &[String],
) -> std::io::Result<(Option<bool>, Vec<u8>, Vec<u8>)> {
    use std::io::Read;
    use std::process::Stdio;
    let mut child = Command::new(tool)
        .args(["--quiet", "-p"])
        .arg(build)
        .args(extra)
        .arg(unit)
        .current_dir(root)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    // Drain both pipes on helper threads so a chatty tool cannot block on a full pipe.
    let drain = |pipe: Option<Box<dyn Read + Send>>| {
        std::thread::spawn(move || {
            let mut buffer = Vec::new();
            if let Some(mut p) = pipe {
                let _ = p.read_to_end(&mut buffer);
            }
            buffer
        })
    };
    let out = drain(
        child
            .stdout
            .take()
            .map(|p| Box::new(p) as Box<dyn Read + Send>),
    );
    let err = drain(
        child
            .stderr
            .take()
            .map(|p| Box::new(p) as Box<dyn Read + Send>),
    );
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout);
    let status = loop {
        if let Some(s) = child.try_wait()? {
            break Some(s.success());
        }
        if std::time::Instant::now() >= deadline || crate::process::CANCELLED.load(Ordering::SeqCst)
        {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    Ok((
        status,
        out.join().unwrap_or_default(),
        err.join().unwrap_or_default(),
    ))
}
/// Locate clang-tidy major version 22, including common Homebrew locations; reject other versions.
pub fn tidy_tool() -> Result<String> {
    let required = required_tidy_major();
    match tidy_probe(&tidy_candidates()) {
        Some((path, major)) if major == required_tidy_major() => Ok(path),
        Some((path, major)) => {
            Err(format!("clang-tidy {required} is required, {path} is major {major}").into())
        }
        None => Err(format!("clang-tidy {required} is required, none found").into()),
    }
}
/// The clang-tidy major version the wrapper and C checks are pinned to.
/// Repository policy selects the version; 22 remains the standalone test-fixture default.
pub fn required_tidy_major() -> u32 {
    std::env::current_dir()
        .ok()
        .and_then(|r| harness_core::load(&r).ok())
        .and_then(|c| c.repository_tool)
        .and_then(|s| s.options.get("tidy_major").and_then(Value::as_u64))
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(22)
}
pub const REQUIRED_TIDY_MAJOR: u32 = 22;
/// Candidate clang-tidy programs in resolution order. `HARNESS_CLANG_TIDY`, when set, is the only
/// candidate: an explicit choice never silently falls back to another installation.
fn tidy_candidates() -> Vec<String> {
    let required = required_tidy_major();
    if let Some(explicit) = std::env::var("HARNESS_CLANG_TIDY")
        .ok()
        .filter(|s| !s.is_empty())
    {
        return vec![explicit];
    }
    vec![
        format!("clang-tidy-{required}"),
        format!("/opt/homebrew/opt/llvm@{required}/bin/clang-tidy"),
        format!("/usr/local/opt/llvm@{required}/bin/clang-tidy"),
        "clang-tidy".into(),
    ]
}
/// Resolve the first candidate whose major is the required one; otherwise report the first
/// runnable candidate with its (wrong) major so diagnostics can name it. `None` when none runs.
pub fn tidy_probe(candidates: &[String]) -> Option<(String, u32)> {
    let version = Regex::new(r"\bversion (\d+)\.").ok()?;
    let mut first_wrong = None;
    for candidate in candidates {
        let Ok(out) = Command::new(candidate).arg("--version").output() else {
            continue;
        };
        if !out.status.success() {
            continue;
        }
        let Some(major) = version
            .captures(&String::from_utf8_lossy(&out.stdout))
            .and_then(|c| c[1].parse::<u32>().ok())
        else {
            continue;
        };
        if major == required_tidy_major() {
            return Some((candidate.clone(), major));
        }
        first_wrong.get_or_insert((candidate.clone(), major));
    }
    first_wrong
}
/// Resolved clang-tidy (path and major) for `doctor`; the major may differ from the required one.
pub fn tidy_resolved() -> Option<(String, u32)> {
    tidy_probe(&tidy_candidates())
}
/// Run CTest with fresh JUnit output and parse the report. Preserve a real CTest failure even if the report is absent.
///
/// # Parameters
/// - `root`: Repository root used to resolve paths and execute commands.
/// - `o`: Parsed adapter options, including paths, scope and expectations.
fn test(root: &Path, o: &Options) -> Result<i32> {
    harness_adapters::c_family::ctest(
        root,
        &CtestOptions {
            build: o.build.clone(),
            report: o.report.clone(),
            timeout: o.timeout,
            jobs: o.jobs,
            integration: o.integration,
            integration_label: "integration",
            tests: o.tests.clone(),
            exclude_tests: o.exclude_tests.clone(),
        },
    )
}
/// Report actual compilation languages, sanitizer flags and selected cache values; fail unmet expectations.
///
/// # Parameters
/// - `root`: Repository root used to resolve paths and execute commands.
/// - `o`: Parsed adapter options, including paths, scope and expectations.
/// - `source_roots`: Repository-relative production roots used to filter analysis.
fn effective(root: &Path, o: &Options, source_roots: &[String]) -> Result<i32> {
    let build = o.build.as_deref().ok_or("effective requires --build")?;
    let selected: Vec<_> = entries(root, build)?
        .into_iter()
        .filter(|e| production(e, root, source_roots))
        .collect();
    if selected.is_empty() {
        return Err("no production compilation entries".into());
    }
    let mut flags = BTreeMap::from([("address", 0usize), ("undefined", 0), ("thread", 0)]);
    let mut languages = BTreeMap::new();
    for e in &selected {
        let argv = e.argv()?;
        *languages
            .entry(format!("{:?}", e.language()?))
            .or_insert(0usize) += 1;
        for (san, count) in &mut flags {
            if argv
                .iter()
                .filter_map(|s| s.strip_prefix("-fsanitize="))
                .any(|v| v.split(',').any(|s| s == *san))
            {
                *count += 1;
            }
        }
    }
    let cache_text = fs::read_to_string(root.join(build).join("CMakeCache.txt"))?;
    let mut cache = BTreeMap::new();
    for line in cache_text.lines() {
        if line.starts_with(['#', '/']) {
            continue;
        }
        if let Some((key, val)) = line.split_once('=') {
            if let Some((name, _)) = key.split_once(':') {
                cache.insert(name, val);
            }
        }
    }
    let mut errors = vec![];
    for item in &o.expect {
        let (key, val) = item.split_once('=').ok_or("expected KEY=VALUE")?;
        if cache.get(key).copied() != Some(val) {
            errors.push(format!("expected {key}={val}; actual {:?}", cache.get(key)));
        }
    }
    let toolchain = harness_adapters::toolchain::describe(&root.join(build), &selected)?;
    let compiler_id = toolchain["c"]["id"]
        .as_str()
        .map(str::to_owned)
        .or_else(|| c_compiler_id(&root.join(build)));
    if let Some(want) = &o.compiler_id {
        if compiler_id.as_deref() != Some(want.as_str()) {
            errors.push(format!(
                "expected C compiler id {want}; actual {compiler_id:?}"
            ));
        }
    }
    if let Some(want) = &o.compiler_id {
        if selected
            .iter()
            .any(|entry| matches!(entry.language(), Ok(Language::Cpp)))
            && toolchain["cxx"]["id"] != want.as_str()
        {
            errors.push(format!(
                "expected C++ compiler id {want}; actual {}",
                toolchain["cxx"]["id"]
            ));
        }
    }
    if let Some(want) = &o.target_arch {
        let arches = toolchain["target_architectures"].as_array().unwrap();
        if arches.len() != 1 || arches[0] != want.as_str() {
            errors.push(format!(
                "expected target architecture {want}; actual {arches:?}"
            ));
        }
    }
    if o.require_optimized && toolchain["unoptimized_entries"].as_u64().unwrap() > 0 {
        errors.push("production compile entries require explicit optimization above -O0".into());
    }
    for san in &o.sanitizers {
        let n = *flags.get(san.as_str()).ok_or("unknown sanitizer")?;
        if n != selected.len() {
            errors.push(format!(
                "{san} instrumentation on {n}/{} compilation entries",
                selected.len()
            ));
        }
    }
    let value = json!({"translation_units":selected.len(),"languages":languages,"instrumented_entries":flags,"build":build,"transport":cache.get("PUBNUB_PROVIDER_TRANSPORT"),"compiler":cache.get("CMAKE_C_COMPILER"),"compiler_id":compiler_id,"cxx_compiler":cache.get("CMAKE_CXX_COMPILER"),"toolchain":toolchain,"errors":errors});
    write_report(o.report.as_deref(), &value)?;
    println!("{value}");
    Ok(i32::from(!errors.is_empty()))
}
/// Return the C compiler identity (for example GNU, Clang or AppleClang) that CMake detected for a
/// configured build directory, or None when no compiler description is available.
///
/// A compiler name such as `gcc` can be an alias for another compiler, so the name is not proof of
/// the toolchain. When several CMake versions left descriptions behind, the newest one wins.
///
/// # Parameters
/// - `build`: Configured CMake build directory.
fn c_compiler_id(build: &Path) -> Option<String> {
    let marker = "set(CMAKE_C_COMPILER_ID \"";
    let mut newest: Option<(std::time::SystemTime, String)> = None;
    for entry in fs::read_dir(build.join("CMakeFiles")).ok()?.flatten() {
        let file = entry.path().join("CMakeCCompiler.cmake");
        let (Ok(text), Ok(meta)) = (fs::read_to_string(&file), fs::metadata(&file)) else {
            continue;
        };
        let Ok(modified) = meta.modified() else {
            continue;
        };
        let Some(id) = text
            .lines()
            .find_map(|line| line.trim().strip_prefix(marker))
            .and_then(|rest| rest.split_once('"'))
            .map(|(id, _)| id.to_string())
        else {
            continue;
        };
        if newest.as_ref().is_none_or(|(time, _)| modified > *time) {
            newest = Some((modified, id));
        }
    }
    newest.map(|(_, id)| id)
}
/// Apply mechanical C policy checks to eligible source files, optionally restricting findings to changed lines.
///
/// # Parameters
/// - `root`: Repository root used to resolve paths and execute commands.
/// - `files`: Selected changed file paths.
/// - `whole`: Inspect all lines instead of restricting reports to changed-line ranges.
/// - `source_roots`: Repository-relative production roots used to filter analysis.
fn lint(root: &Path, files: &[PathBuf], whole: bool, source_roots: &[String]) -> Result<i32> {
    let mut findings = BTreeSet::new();
    let refs = Regex::new(r"(?i)\b(?:ADR[- ]?\d|PR[- ]?\d|CLEN-\d|TICKET-\d)")?;
    let todo = Regex::new(r"\b(?:TODO|FIXME)\s*\(")?;
    let banner = Regex::new(r"[/=*_-]{8,}")?;
    for file in files {
        if !file.is_file()
            || !source_roots.iter().any(|s| file.starts_with(root.join(s)))
            || !matches!(file.extension().and_then(|s| s.to_str()), Some("c" | "h"))
        {
            continue;
        }
        let rel = file
            .strip_prefix(root)?
            .to_string_lossy()
            .replace('\\', "/");
        let ranges = if whole {
            vec![(1, usize::MAX)]
        } else {
            changed_ranges(root, file)?
        };
        let mut emit = |line: usize, id: &str, msg: &str| {
            if ranges.iter().any(|(a, b)| *a <= line && line < *b) {
                findings.insert(format!("{rel}:{line}: {id} {msg}"));
            }
        };
        if file
            .file_name()
            .is_some_and(|s| s.to_string_lossy().ends_with("_stub.c"))
        {
            emit(
                1,
                "PN-PATH-001",
                "production stub filename requires explicit implementation",
            );
        }
        let scan = match crate::lex::scan_with(&fs::read_to_string(file)?, false) {
            Ok(s) => s,
            Err(error) => {
                return Err(format!("cannot safely lint {rel}: {error}").into());
            }
        };
        let mut directive = vec![];
        for t in &scan.tokens {
            match t.kind {
                "PP_START" => directive.clear(),
                "PP_END" => {
                    if directive.len() >= 2 {
                        let a: &crate::lex::Token = directive[0];
                        let b: &crate::lex::Token = directive[1];
                        if matches!(a.text.as_str(), "ifdef" | "ifndef")
                            && b.text.starts_with("PUBNUB_ENABLE_")
                        {
                            emit(
                                b.line,
                                "PN-TOGGLE-001",
                                "use a 0/1 value test, not definedness",
                            );
                        }
                    }
                    directive.clear();
                }
                "TOKEN" => directive.push(t),
                _ => {}
            }
        }
        let tokens: Vec<_> = scan.tokens.iter().filter(|t| t.kind == "TOKEN").collect();
        for pair in tokens.windows(2) {
            let t = pair[0];
            if matches!(t.text.as_str(), "snprintf" | "vsnprintf")
                && pair[1].text == "("
                && rel != "src/core/pn_format.c"
            {
                emit(t.line, "PN-FMT-001", "use pn_snprintf/pn_vsnprintf");
            }
        }
        for t in tokens {
            if t.text == "_Static_assert" && rel != "include/pubnub/pubnub_compat.h" {
                emit(t.line, "PN-COMPAT-001", "use PUBNUB_STATIC_ASSERT");
            }
        }
        for (line, comment) in scan.comments {
            for (offset, text) in comment.lines().enumerate() {
                if refs.is_match(text) && !todo.is_match(text) {
                    emit(
                        line + offset,
                        "PN-DOC-001",
                        "keep source comments self-contained; references belong in TODO/FIXME",
                    );
                }
                if banner.is_match(text) {
                    emit(line + offset, "PN-DOC-002", "remove decorative banners");
                }
                if text.starts_with("/**<") {
                    emit(
                        line + offset,
                        "PN-DOC-003",
                        "use leading Doxygen documentation",
                    );
                }
            }
        }
    }
    for f in &findings {
        println!("{f}");
    }
    println!(
        "lint: {} introduced finding(s); C-specific rules do not certify C++ style",
        findings.len()
    );
    Ok(i32::from(!findings.is_empty()))
}
/// Report whether a path is a `.h.in` header template.
///
/// # Parameters
/// - `p`: Path to inspect.
fn is_header_template(p: &Path) -> bool {
    p.file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|n| n.ends_with(".h.in"))
}
/// Report whether comment-only proof supports the path: `.c`, `.h` or `.h.in`.
///
/// # Parameters
/// - `p`: Path to inspect.
fn comment_only_supported(p: &Path) -> bool {
    matches!(p.extension().and_then(|s| s.to_str()), Some("c" | "h")) || is_header_template(p)
}
/// Compare conservative C token signatures against a snapshot or Git baseline; mark a complete successful snapshot batch verified.
///
/// # Parameters
/// - `root`: Repository root used to resolve paths and execute commands.
/// - `o`: Parsed adapter options, including paths, scope and expectations.
fn comment_only(root: &Path, o: &Options) -> Result<i32> {
    if o.positional.is_empty() {
        return Err("comment-only requires file paths".into());
    }
    let mut failed = false;
    let mut checked = BTreeSet::new();
    for name in &o.positional {
        let file = harness_core::paths::canonicalize(root.join(name))?;
        let rel = file.strip_prefix(root)?;
        if !comment_only_supported(&file) {
            return Err(
                "comment-only currently supports C .c, .h and .h.in only; C++ requires functional review"
                    .into(),
            );
        }
        let template = is_header_template(&file);
        checked.insert(rel.to_path_buf());
        let before = if let Some(dir) = &o.before {
            fs::read_to_string(dir.join(rel))?
        } else {
            String::from_utf8(git(
                root,
                &[
                    "show",
                    &format!("{}:{}", o.base, rel.to_string_lossy().replace('\\', "/")),
                ],
            )?)?
        };
        let sign = if template {
            crate::lex::template_signature
        } else {
            crate::lex::signature
        };
        let a = sign(&before).map_err(|e| format!("cannot establish C token preservation: {e}"))?;
        let b = sign(&fs::read_to_string(&file)?)
            .map_err(|e| format!("cannot establish C token preservation: {e}"))?;
        let equal = a == b;
        failed |= !equal;
        println!(
            "{} {}: preprocessing tokens {}",
            if equal { "PASS" } else { "FAIL" },
            rel.display(),
            if equal { "unchanged" } else { "changed" }
        );
    }
    if let Some(dir) = &o.before {
        let actual = harness_core::paths::canonicalize(dir)?;
        let edits = harness_core::state::directory(root).join("edits");
        if actual.starts_with(harness_core::paths::canonicalize(&edits).unwrap_or(edits)) {
            let mut saved = vec![];
            walk(dir, &mut saved)?;
            if saved.iter().any(|p| {
                comment_only_supported(p) && !checked.contains(p.strip_prefix(dir).unwrap_or(p))
            }) {
                return Err("unverified files remain in this edit batch".into());
            }
            if !failed {
                fs::write(dir.join(".verified"), "C token preservation passed\n")?;
            }
        }
    }
    Ok(i32::from(failed))
}
/// Append regular files found recursively without traversing directory symlinks.
///
/// # Parameters
/// - `dir`: Directory to walk.
/// - `files`: Selected changed file paths.
fn walk(dir: &Path, files: &mut Vec<PathBuf>) -> Result<()> {
    for e in fs::read_dir(dir)? {
        let e = e?;
        let kind = e.file_type()?;
        if kind.is_dir() {
            walk(&e.path(), files)?;
        } else if kind.is_file() {
            files.push(e.path());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    fn stub_tidy(dir: &Path, name: &str, major: u32) -> String {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join(name);
        std::fs::write(
            &path,
            format!("#!/bin/sh\necho 'LLVM version {major}.1.0'\n"),
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path.to_string_lossy().into_owned()
    }
    #[cfg(unix)]
    #[test]
    /// A clang-tidy of the wrong major is reported with its path and major, never accepted.
    fn tidy_probe_rejects_other_major_and_prefers_required() {
        let dir = tempfile::tempdir().unwrap();
        let old = stub_tidy(dir.path(), "tidy-old", 21);
        let good = stub_tidy(dir.path(), "tidy-good", REQUIRED_TIDY_MAJOR);
        assert_eq!(
            tidy_probe(std::slice::from_ref(&old)),
            Some((old.clone(), 21))
        );
        assert_eq!(
            tidy_probe(&[old, good.clone()]),
            Some((good, REQUIRED_TIDY_MAJOR))
        );
        assert_eq!(tidy_probe(&["/nonexistent/clang-tidy".to_string()]), None);
    }
    #[test]
    /// Check language is not extension only.
    fn language_is_not_extension_only() {
        assert_eq!(
            language(
                Path::new("x.cpp"),
                &["clang".into(), "-x".into(), "c".into()]
            )
            .unwrap(),
            Language::C
        );
        assert_eq!(
            language(Path::new("x.c"), &["g++".into()]).unwrap(),
            Language::Cpp
        );
        assert_eq!(
            language(Path::new("x.c"), &["gcc".into()]).unwrap(),
            Language::C
        );
        assert_eq!(
            language(Path::new("x.h"), &["cl.exe".into(), "/TP".into()]).unwrap(),
            Language::Cpp
        );
    }
    #[test]
    /// Check the detected compiler identity comes from the newest CMake description.
    fn compiler_identity_is_read_from_cmake_description() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(c_compiler_id(dir.path()), None);
        let write = |version: &str, id: &str| {
            let sub = dir.path().join("CMakeFiles").join(version);
            fs::create_dir_all(&sub).unwrap();
            fs::write(
                sub.join("CMakeCCompiler.cmake"),
                format!(
                    "set(CMAKE_C_COMPILER \"/usr/bin/gcc\")\nset(CMAKE_C_COMPILER_ID \"{id}\")\n"
                ),
            )
            .unwrap();
        };
        write("3.9.0", "AppleClang");
        assert_eq!(c_compiler_id(dir.path()).as_deref(), Some("AppleClang"));
        std::thread::sleep(std::time::Duration::from_millis(50));
        write("3.28.0", "GNU");
        assert_eq!(c_compiler_id(dir.path()).as_deref(), Some("GNU"));
        fs::write(
            dir.path().join("CMakeFiles/3.28.0/CMakeCCompiler.cmake"),
            "set(CMAKE_C_COMPILER_ID_RUN 1)\n",
        )
        .unwrap();
        assert_eq!(c_compiler_id(dir.path()).as_deref(), Some("AppleClang"));
    }
    #[test]
    /// Check windows compiler paths survive.
    fn windows_compiler_paths_survive() {
        assert_eq!(
            windows_argv(r#""C:\Program Files\LLVM\bin\clang-cl.exe" /I"C:\SDK headers" /c x.cpp"#)
                .unwrap(),
            vec![
                r"C:\Program Files\LLVM\bin\clang-cl.exe",
                r"/IC:\SDK headers",
                "/c",
                "x.cpp"
            ]
        );
    }
}
