//! Advisory changed-line coverage for the C SDK: the C build and tool glue.
//!
//! The report readers, changed-line mapping, scope reading, result vocabulary and report writer
//! live in `harness_adapters::coverage`. This module keeps what depends on the SDK build: reading
//! the compiler from the CMake cache, choosing the compiler-matched coverage tools, running CTest
//! and reducing gcov or llvm-cov data to LCOV text.
//!
//! The check never fails a run; any failure to measure maps to `unavailable`. It supplies no
//! coverage label. Each report entry names its `toolchain` (`c-apple-clang-llvm`, `c-clang-llvm`,
//! `c-gcc-gcov`, `c-unidentified-llvm`; `unknown` for a supplied `--lcov`); only a task
//! requirement with `coverage_mode: "gate"` reads the report in `complete`, and only for the
//! toolchains `coverage_gate_toolchains` lists in the repository policy.
//!
//! # Usage
//! ```sh
//! bash tools/harness.sh check coverage --build build/harness-coverage \
//!   --report RUNTIME/runs/RUN/coverage.json --requirement ID=CTEST_REGEX
//! bash tools/harness.sh check coverage --report coverage.json --lcov ID=report.lcov
//! bash tools/harness.sh check coverage --build build/harness-coverage \
//!   --report RUNTIME/runs/RUN/coverage.json --from-task
//! ```
//!
//! Measurement follows the build's compiler, read from `--compiler` or the build directory's
//! `CMakeCache.txt`; a gcc build is never read with llvm tools or the reverse:
//! - Apple clang or clang with `-fprofile-instr-generate -fcoverage-mapping`: `llvm-profdata` and
//!   `llvm-cov`. Apple clang finds them on PATH or through `xcrun --find`. Upstream clang accepts
//!   only the plain name or `-N` (N from the compiler major down) whose `--version` major equals
//!   the compiler's; any other version is `unavailable`, not a guess.
//! - gcc with `--coverage`: the GNU `gcov` of the compiler's major (`gcov-N`, then `gcov`) emits
//!   JSON (`--json-format --stdout`) that is reduced to LCOV. LLVM's `gcov` shim is refused.
//!
//! Nothing is installed.

use crate::{checks::Options, Result};
use harness_adapters::coverage::{self as shared, files_with_ext, parse_gcov_json, Lcov};
use harness_core::coverage_lines::REPORT_KIND;
use regex::Regex;
use serde_json::Value;
use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};

/// Locate a tool on PATH, looking in `first` before PATH when given.
fn find_on_path(name: &str, first: Option<&Path>) -> Option<PathBuf> {
    let mut dirs: Vec<PathBuf> = first.into_iter().map(Path::to_path_buf).collect();
    if let Some(paths) = env::var_os("PATH") {
        dirs.extend(env::split_paths(&paths));
    }
    for dir in dirs {
        for file in [name.to_owned(), format!("{name}.exe")] {
            let p = dir.join(file);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

/// Locate an LLVM tool on PATH, else through `xcrun --find` (Apple toolchain). Never installs.
fn find_tool(name: &str) -> Option<PathBuf> {
    if let Some(p) = find_on_path(name, None) {
        return Some(p);
    }
    let out = Command::new("xcrun").args(["--find", name]).output().ok()?;
    let path = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
    (out.status.success() && path.is_file()).then_some(path)
}

/// Compiler family that decides which coverage tools may read a build's data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    /// GNU gcc: gcov data, read by the `gcov` of the same major version.
    Gcc,
    /// Upstream clang (Linux and others): LLVM source-based data, `llvm-*` of the same major.
    Clang,
    /// Apple clang: LLVM data read by the Xcode tools, whose numbering differs from clang's.
    AppleClang,
}

/// Identify a compiler and its major version from the first line of `--version`.
///
/// # Parameters
/// - `version_text`: Output of `CC --version`.
///
/// # Returns
/// `None` when the text names neither clang nor gcc or carries no version number.
pub fn identify_compiler(version_text: &str) -> Option<(Family, u32)> {
    let first = version_text.lines().next()?.to_ascii_lowercase();
    if first.contains("clang") {
        let major = Regex::new(r"version (\d+)").ok()?.captures(&first)?[1]
            .parse()
            .ok()?;
        let family = if first.contains("apple") {
            Family::AppleClang
        } else {
            Family::Clang
        };
        Some((family, major))
    } else if first.contains("gcc") || first.contains("g++") {
        let re = Regex::new(r"(\d+)\.\d+").ok()?;
        let major = re.captures_iter(&first).last()?[1].parse().ok()?;
        Some((Family::Gcc, major))
    } else {
        None
    }
}

/// Major version of a GNU `gcov` from `gcov --version`; LLVM's `gcov` shim reads as `None`.
pub fn gcov_major(version_text: &str) -> Option<u32> {
    let first = version_text.lines().next()?;
    if !first.starts_with("gcov") {
        return None;
    }
    let re = Regex::new(r"(\d+)\.\d+").ok()?;
    re.captures_iter(first).last()?[1].parse().ok()
}

/// Major version of `llvm-cov` or `llvm-profdata` from `--version` (`LLVM version N.x`).
pub fn llvm_tool_major(version_text: &str) -> Option<u32> {
    Regex::new(r"LLVM version (\d+)")
        .ok()?
        .captures(version_text)?[1]
        .parse()
        .ok()
}

/// Tool names to try for an LLVM tool: plain, then `-N` from the compiler major downwards.
pub fn llvm_candidates(base: &str, major: u32) -> Vec<String> {
    let mut names = vec![base.to_owned()];
    names.extend(
        (major.saturating_sub(3).max(1)..=major)
            .rev()
            .map(|n| format!("{base}-{n}")),
    );
    names
}

/// First candidate whose version major equals `want`; a found-but-different tool is a mismatch.
///
/// # Parameters
/// - `label`: Tool name for messages.
/// - `names`: Candidate names in preference order.
/// - `want`: Compiler major version the tool must match.
/// - `lookup`: Resolves a candidate name to a path.
/// - `major_of`: Reads the major version of a found tool.
///
/// # Errors
/// `tool missing` when no candidate exists; `toolchain mismatch` when some exist but none match.
pub fn select_tool(
    label: &str,
    names: &[String],
    want: u32,
    lookup: &dyn Fn(&str) -> Option<PathBuf>,
    major_of: &dyn Fn(&Path) -> Option<u32>,
) -> std::result::Result<PathBuf, String> {
    let mut seen = vec![];
    for name in names {
        let Some(path) = lookup(name) else { continue };
        match major_of(&path) {
            Some(m) if m == want => return Ok(path),
            Some(m) => seen.push(format!("{name} is version {m}")),
            None => seen.push(format!("{name} has an unreadable version")),
        }
    }
    if seen.is_empty() {
        Err(format!("tool missing: {label} (compiler major {want})"))
    } else {
        Err(format!(
            "toolchain mismatch: compiler is major {want} but {}; refusing to mix versions",
            seen.join(", ")
        ))
    }
}

/// Combined stdout and stderr of `tool --version`.
fn version_text(tool: &Path) -> Option<String> {
    let out = Command::new(tool).arg("--version").output().ok()?;
    let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&out.stderr));
    (out.status.success() || !text.is_empty()).then_some(text)
}

/// Toolchain id of a report read with the Xcode LLVM tools from an Apple clang build.
pub const APPLE_CLANG_LLVM: &str = "c-apple-clang-llvm";
/// Toolchain id of a report read with version-matched LLVM tools from an upstream clang build.
pub const CLANG_LLVM: &str = "c-clang-llvm";
/// Toolchain id of a report read with the version-matched GNU gcov from a gcc build.
pub const GCC_GCOV: &str = "c-gcc-gcov";
/// Toolchain id of LLVM data whose compiler could not be identified.
pub const UNIDENTIFIED_LLVM: &str = "c-unidentified-llvm";

/// Tools that read the build's coverage data, chosen to match its compiler.
enum Toolchain {
    Llvm {
        profdata: PathBuf,
        cov: PathBuf,
        id: &'static str,
    },
    Gcov {
        gcov: PathBuf,
    },
}

/// Instrumentation kind named by the build's C flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Instrumentation {
    LlvmSource,
    Gcov,
}

/// Compiler path and C flags recorded in a build directory's `CMakeCache.txt`.
struct CacheInfo {
    compiler: Option<PathBuf>,
    c_flags: String,
}

/// Read the compiler and C flags from `CMakeCache.txt`; `None` when the file is absent.
fn read_cache(build_dir: &Path) -> Option<CacheInfo> {
    let text = fs::read_to_string(build_dir.join("CMakeCache.txt")).ok()?;
    let mut info = CacheInfo {
        compiler: None,
        c_flags: String::new(),
    };
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("CMAKE_C_COMPILER:") {
            info.compiler = v.split_once('=').map(|(_, v)| PathBuf::from(v));
        } else if let Some(v) = line.strip_prefix("CMAKE_C_FLAGS:") {
            info.c_flags = v
                .split_once('=')
                .map(|(_, v)| v.to_owned())
                .unwrap_or_default();
        }
    }
    Some(info)
}

/// Instrumentation kind named by compile flags, if any.
fn instrumentation_of(flags: &str) -> Option<Instrumentation> {
    let has = |f: &str| flags.split_whitespace().any(|w| w == f);
    if has("-fprofile-instr-generate") {
        Some(Instrumentation::LlvmSource)
    } else if has("--coverage") || has("-fprofile-arcs") {
        Some(Instrumentation::Gcov)
    } else {
        None
    }
}

/// Pick the tools for a build: the explicit compiler, else the cached one, decides the family.
///
/// A gcc build never gets LLVM tools and a clang build never gets gcov; a tool whose major
/// differs from the compiler's is refused rather than guessed.
///
/// # Parameters
/// - `build_dir`: Instrumented build directory.
/// - `explicit`: `--compiler` value, overriding the cached compiler.
///
/// # Errors
/// The reason for `unavailable`.
fn select_toolchain(
    build_dir: &Path,
    explicit: Option<&str>,
) -> std::result::Result<Toolchain, String> {
    let cache = read_cache(build_dir);
    let kind = cache.as_ref().and_then(|c| instrumentation_of(&c.c_flags));
    let compiler = match explicit {
        Some(name) if name.contains('/') || name.contains('\\') => {
            Some(PathBuf::from(name)).filter(|p| p.is_file())
        }
        Some(name) => find_on_path(name, None),
        None => cache.and_then(|c| c.compiler),
    };
    if explicit.is_some() && compiler.is_none() {
        return Err(format!(
            "tool missing: compiler {}",
            explicit.unwrap_or_default()
        ));
    }
    let xcode_tools = |id: &'static str| -> std::result::Result<Toolchain, String> {
        Ok(Toolchain::Llvm {
            profdata: find_tool("llvm-profdata").ok_or("tool missing: llvm-profdata")?,
            cov: find_tool("llvm-cov").ok_or("tool missing: llvm-cov")?,
            id,
        })
    };
    let Some(compiler) = compiler else {
        return match kind {
            Some(Instrumentation::Gcov) => {
                Err("compiler unknown: gcov data needs the compiler's matching gcov".into())
            }
            // The compiler is not known, so no gate may accept the report.
            _ => xcode_tools(UNIDENTIFIED_LLVM),
        };
    };
    let Some(kind) = kind else {
        return Err("build is not instrumented: CMAKE_C_FLAGS has neither \
             -fprofile-instr-generate nor --coverage"
            .into());
    };
    let text = version_text(&compiler)
        .ok_or_else(|| format!("cannot run {} --version", compiler.display()))?;
    let (family, major) = identify_compiler(&text)
        .ok_or_else(|| format!("unrecognized compiler {}", compiler.display()))?;
    let cc_dir = compiler.parent().map(Path::to_path_buf);
    let lookup = |n: &str| find_on_path(n, cc_dir.as_deref());
    match (kind, family) {
        (Instrumentation::LlvmSource, Family::AppleClang) => xcode_tools(APPLE_CLANG_LLVM),
        (Instrumentation::LlvmSource, Family::Clang) => {
            let major_of = |p: &Path| version_text(p).and_then(|t| llvm_tool_major(&t));
            let pick = |base: &str| {
                select_tool(base, &llvm_candidates(base, major), major, &lookup, &major_of)
            };
            Ok(Toolchain::Llvm {
                profdata: pick("llvm-profdata")?,
                cov: pick("llvm-cov")?,
                id: CLANG_LLVM,
            })
        }
        (Instrumentation::Gcov, Family::Gcc) => {
            let names = [format!("gcov-{major}"), "gcov".to_owned()];
            let major_of = |p: &Path| version_text(p).and_then(|t| gcov_major(&t));
            Ok(Toolchain::Gcov {
                gcov: select_tool("gcov", &names, major, &lookup, &major_of)?,
            })
        }
        (Instrumentation::LlvmSource, Family::Gcc) => Err(
            "gcc cannot produce LLVM source-based profiles; refusing to mix a gcc build with llvm tools"
                .into(),
        ),
        (Instrumentation::Gcov, _) => Err(
            "clang built with --coverage writes gcov data this check does not read; use -fprofile-instr-generate -fcoverage-mapping"
                .into(),
        ),
    }
}

/// Run the cited tests; the log goes to `work/ctest.log`. `Err` is the reason for `unavailable`.
fn run_ctest(
    build_dir: &Path,
    regex: &str,
    work: &Path,
    timeout: u64,
) -> std::result::Result<(), String> {
    let run = Command::new("ctest")
        .arg("--test-dir")
        .arg(build_dir)
        .args([
            "-R",
            regex,
            "-LE",
            "integration",
            "--no-tests=error",
            "--output-on-failure",
            "--timeout",
        ])
        .arg(timeout.to_string())
        .env("LLVM_PROFILE_FILE", work.join("%p-%m.profraw"))
        .output()
        .map_err(|e| format!("cannot run ctest: {e}"))?;
    let mut log = run.stdout.clone();
    log.extend_from_slice(&run.stderr);
    let _ = fs::write(work.join("ctest.log"), log);
    if !run.status.success() {
        return Err(format!(
            "cited test did not pass (ctest exit {:?}); see {}",
            run.status.code(),
            work.join("ctest.log").display()
        ));
    }
    Ok(())
}

/// Render per-line counts as LCOV with absolute `SF` paths below `root`.
fn lcov_text(lcov: &Lcov, root: &Path) -> String {
    let mut text = String::new();
    for (file, lines) in lcov {
        let path = if Path::new(file).is_absolute() {
            PathBuf::from(file)
        } else {
            root.join(file)
        };
        text.push_str(&format!("SF:{}\n", path.display()));
        for (n, c) in lines {
            text.push_str(&format!("DA:{n},{c}\n"));
        }
        text.push_str("end_of_record\n");
    }
    text
}

/// Run the cited tests on a gcov-instrumented build and reduce gcov JSON to LCOV text.
///
/// Stale `.gcda` files are removed first so counts come from this run only.
fn measure_gcov(
    root: &Path,
    build_dir: &Path,
    gcov: &Path,
    regex: &str,
    work: &Path,
    timeout: u64,
) -> std::result::Result<String, String> {
    let mut stale = vec![];
    files_with_ext(build_dir, "gcda", &mut stale);
    for p in stale {
        let _ = fs::remove_file(p);
    }
    let _ = fs::remove_dir_all(work);
    fs::create_dir_all(work).map_err(|e| format!("cannot create {}: {e}", work.display()))?;
    run_ctest(build_dir, regex, work, timeout)?;
    let mut data = vec![];
    files_with_ext(build_dir, "gcda", &mut data);
    if data.is_empty() {
        return Err("no profile data written: the build is not instrumented".into());
    }
    data.sort();
    let mut merged = Lcov::new();
    for gcda in &data {
        let out = Command::new(gcov)
            .args(["--json-format", "--stdout"])
            .arg(gcda)
            .current_dir(build_dir)
            .output()
            .map_err(|e| format!("cannot run gcov: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "gcov failed on {} (exit {:?})",
                gcda.display(),
                out.status.code()
            ));
        }
        let one = parse_gcov_json(&String::from_utf8_lossy(&out.stdout), root)?;
        for (file, lines) in one {
            let per_line = merged.entry(file).or_default();
            for (n, c) in lines {
                *per_line.entry(n).or_insert(0) += c;
            }
        }
    }
    Ok(lcov_text(&merged, root))
}

/// Run the cited tests under profiling and export LCOV; `Err` is the reason for `unavailable`.
///
/// # Parameters
/// - `root`: Repository root.
/// - `build`: Instrumented build directory, repository-relative.
/// - `regex`: CTest name regex citing the tests.
/// - `work`: Directory for raw profiles, the merged profile and the CTest log.
/// - `timeout`: Per-test CTest timeout in seconds.
/// - `compiler`: Explicit compiler selecting the toolchain; the build's cached compiler otherwise.
fn measure(
    root: &Path,
    build: &str,
    regex: &str,
    work: &Path,
    timeout: u64,
    compiler: Option<&str>,
) -> std::result::Result<(String, String), String> {
    let build_dir = root.join(build);
    let (profdata, cov, id) = match select_toolchain(&build_dir, compiler)? {
        Toolchain::Llvm { profdata, cov, id } => (profdata, cov, id),
        Toolchain::Gcov { gcov } => {
            return measure_gcov(root, &build_dir, &gcov, regex, work, timeout)
                .map(|lcov| (lcov, GCC_GCOV.to_owned()));
        }
    };
    let listing = Command::new("ctest")
        .arg("--test-dir")
        .arg(&build_dir)
        .args(["-R", regex, "-LE", "integration", "--show-only=json-v1"])
        .output()
        .map_err(|e| format!("tool missing: ctest ({e})"))?;
    if !listing.status.success() {
        return Err(format!(
            "cannot list tests in {build}: ctest exited {:?}",
            listing.status.code()
        ));
    }
    let listing: Value = serde_json::from_slice(&listing.stdout)
        .map_err(|e| format!("unreadable ctest listing: {e}"))?;
    let objects: Vec<PathBuf> = listing["tests"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|t| t["command"][0].as_str().map(PathBuf::from))
        .filter(|p| p.starts_with(&build_dir) && p.is_file())
        .collect();
    if objects.is_empty() {
        return Err(format!(
            "no instrumented test executable matches {regex:?} in {build}"
        ));
    }
    let _ = fs::remove_dir_all(work);
    fs::create_dir_all(work).map_err(|e| format!("cannot create {}: {e}", work.display()))?;
    run_ctest(&build_dir, regex, work, timeout)?;
    let raw: Vec<PathBuf> = fs::read_dir(work)
        .map_err(|e| e.to_string())?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "profraw"))
        .collect();
    if raw.is_empty() {
        return Err("no profile data written: the build is not instrumented".into());
    }
    let merged = work.join("merged.profdata");
    let status = Command::new(&profdata)
        .args(["merge", "-sparse"])
        .args(&raw)
        .arg("-o")
        .arg(&merged)
        .status()
        .map_err(|e| format!("cannot run llvm-profdata: {e}"))?;
    if !status.success() {
        return Err(format!(
            "llvm-profdata merge failed (exit {:?})",
            status.code()
        ));
    }
    let mut export = Command::new(&cov);
    export
        .args(["export", "-format=lcov", "-ignore-filename-regex=/_deps/"])
        .arg(format!("-instr-profile={}", merged.display()))
        .arg(&objects[0]);
    for extra in &objects[1..] {
        export.arg("-object").arg(extra);
    }
    let out = export
        .output()
        .map_err(|e| format!("cannot run llvm-cov: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "llvm-cov export failed (exit {:?}): {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
                .lines()
                .next()
                .unwrap_or("")
        ));
    }
    Ok((
        String::from_utf8_lossy(&out.stdout).into_owned(),
        id.to_owned(),
    ))
}

/// `ID=^(name1|name2)$` items for the active task's tested requirements, from its saved plan.
///
/// The active-task pointer is read as `contract_scopes` of the shared adapter reads it; its `plan`
/// key names the saved task-plan JSON, whose `requirements[]` carry each requirement's derived
/// `verification` and `tests`. A requirement that is not `tested` or has no tests emits nothing.
///
/// # Returns
/// `None` without an active task of this checkout or without a `plan` key.
///
/// # Errors
/// The plan file cannot be read or is not JSON.
fn task_requirements(root: &Path) -> Result<Option<Vec<String>>> {
    let pointer = harness_core::state::directory(root).join("active-task.json");
    let Some(active) = fs::read(pointer)
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
    else {
        return Ok(None);
    };
    let same_checkout = active["checkout"].as_str().is_some_and(|c| {
        Path::new(c) == root
            || matches!((harness_core::paths::canonicalize(c), harness_core::paths::canonicalize(root)), (Ok(a), Ok(b)) if a == b)
    });
    let Some(plan) = active["plan"]
        .as_str()
        .filter(|p| same_checkout && !p.is_empty())
    else {
        return Ok(None);
    };
    let path = root.join(plan);
    let plan: Value = fs::read(&path)
        .map_err(|e| e.to_string())
        .and_then(|b| serde_json::from_slice(&b).map_err(|e| e.to_string()))
        .map_err(|e| {
            format!(
                "coverage --from-task: cannot read plan {}: {e}",
                path.display()
            )
        })?;
    let mut items = vec![];
    for r in plan["requirements"].as_array().into_iter().flatten() {
        let tests: Vec<String> = r["tests"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(regex::escape)
            .collect();
        match r["id"].as_str() {
            Some(id) if r["verification"] == "tested" && !tests.is_empty() => {
                items.push(format!("{id}=^({})$", tests.join("|")));
            }
            _ => {}
        }
    }
    Ok(Some(items))
}

/// Write a report that claims nothing, with the keys of a normal report, and return 0.
fn empty_report(o: &Options, message: &str) -> Result<i32> {
    let report = o.report.as_deref().ok_or("coverage requires --report")?;
    let base = if o.base_given {
        o.base.clone()
    } else {
        env::var("HARNESS_BASE").unwrap_or_else(|_| o.base.clone())
    };
    println!("coverage: {message}");
    crate::write_json(
        Path::new(report),
        &serde_json::json!({"kind":REPORT_KIND,"advisory":true,"base":base,"requirements":[]}),
    )?;
    Ok(0)
}

/// Run the advisory coverage check and write its report. Returns 0 once options are valid.
///
/// Hands the parsed options to the shared check and supplies the C measurement for
/// `--requirement ID=CTEST_REGEX`.
///
/// # Parameters
/// - `root`: Repository root.
/// - `o`: Parsed options: `--requirement ID=REGEX`, `--lcov ID=FILE`, `--from-task`, `--build`,
///   `--report`, `--base`. `--from-task` adds one `--requirement` per tested requirement of the
///   active task's plan; with no task, or no tested requirement, it writes a report that claims
///   nothing.
/// - `source_roots`: Repository-relative production roots limiting the changed-line set.
pub fn run(root: &Path, o: &Options, source_roots: &[String]) -> Result<i32> {
    let mut requirement = o.requirement.clone();
    if o.from_task {
        let claimed = match task_requirements(root)? {
            None => return empty_report(o, "no task: nothing claimed"),
            Some(items) => items,
        };
        if claimed.is_empty() {
            return empty_report(o, "no tested requirement: nothing claimed");
        }
        requirement.extend(claimed);
    }
    let request = shared::Request {
        requirement,
        lcov: o.lcov.clone(),
        coverage_json: o.coverage_json.clone(),
        go_profile: o.go_profile.clone(),
        pytest: o.pytest.clone(),
        go_test: o.go_test.clone(),
        lang_report: o.lang_report.clone(),
        lang_test: o.lang_test.clone(),
        coverage_path: o.coverage_path.clone(),
        report: o.report.clone(),
        base: o.base.clone(),
        base_given: o.base_given,
    };
    let measure_lcov = |regex: &str, work: &Path| match o.build.as_deref() {
        None => Err("no --build to measure in and no --lcov supplied".to_owned()),
        Some(build) => measure(root, build, regex, work, o.timeout, o.compiler.as_deref()),
    };
    shared::run(root, &request, source_roots, &measure_lcov)
}
