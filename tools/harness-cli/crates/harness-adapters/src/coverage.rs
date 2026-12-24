//! Advisory changed-line coverage: which changed production lines did a cited test execute.
//!
//! The capability never fails a run. Every requirement gets one of three results: `covered by
//! test`, `reason not covered` or `unavailable`; any failure to measure maps to `unavailable`. It
//! supplies no coverage label. Only a task requirement with `coverage_mode: "gate"` reads the
//! report in `complete`, and only when the entry's `toolchain` is verified by repository policy
//! (the judgement lives in `harness_core::coverage_lines`).
//!
//! This module holds the repository-independent parts: report readers (C/C++ LCOV and gcov JSON,
//! coverage.py JSON, Go cover profiles, Istanbul JSON, Cobertura, JaCoCo, Clover, xccov, SimpleCov
//! and `cargo llvm-cov` LCOV), the changed-line mapping from `git diff --unified=0`, the active
//! task's `coverage_paths` scope reader, the three-result vocabulary and the report writer.
//! Language test drivers for Python, Go and the `--lang-test` languages live here as well.
//!
//! Measuring an LCOV requirement (`--requirement ID=REGEX`) depends on the build system and
//! compiler, so the caller supplies it as the `measure_lcov` closure of [`run`]. Tool discovery
//! never installs anything.

pub use harness_core::coverage_lines::{
    changed_lines, parse_changed, scope_changed, Changed, COVERED, NOT_COVERED, OUTSIDE,
    UNAVAILABLE,
};
use harness_core::{
    coverage_lines::{in_scope, is_translation_unit, REPORT_KIND, UNKNOWN_TOOLCHAIN},
    write_json, Result,
};
use regex::Regex;
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};

/// Executed-count per line, per repository-relative file, from one report.
pub type Lcov = BTreeMap<String, BTreeMap<usize, u64>>;

/// Split `ID=VALUE`, requiring a filename-safe `ID` because it names an output file.
pub fn split_spec(spec: &str) -> Result<(String, String)> {
    let (id, value) = spec
        .split_once('=')
        .ok_or("coverage requirement and lcov values use ID=VALUE")?;
    if id.is_empty()
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c))
    {
        return Err(
            format!("coverage id {id:?} may use letters, digits, '_', '.' and '-' only").into(),
        );
    }
    Ok((id.to_owned(), value.to_owned()))
}

/// Parse LCOV text; keep `SF`/`DA` records and sum repeated lines (template instantiations).
///
/// # Parameters
/// - `text`: LCOV tracefile contents.
/// - `root`: Repository root; absolute `SF` paths below it become repository-relative.
pub fn parse_lcov(text: &str, root: &Path) -> Lcov {
    let mut out = Lcov::new();
    let mut file: Option<String> = None;
    for line in text.lines() {
        if let Some(path) = line.strip_prefix("SF:") {
            let p = Path::new(path);
            let rel = p.strip_prefix(root).unwrap_or(p);
            let rel = rel.to_string_lossy().replace('\\', "/");
            file = Some(rel.trim_start_matches("./").to_owned());
        } else if let Some(rest) = line.strip_prefix("DA:") {
            let mut parts = rest.split(',');
            let (Some(n), Some(c), Some(f)) = (
                parts.next().and_then(|s| s.trim().parse::<usize>().ok()),
                parts.next().and_then(|s| s.trim().parse::<u64>().ok()),
                file.as_ref(),
            ) else {
                continue;
            };
            *out.entry(f.clone()).or_default().entry(n).or_insert(0) += c;
        } else if line == "end_of_record" {
            file = None;
        }
    }
    out
}

/// Intersect changed lines with one report and decide the requirement result.
///
/// A changed line is executable when the report has a `DA` record for it. A changed source file
/// absent from the report counts as not covered: the cited test never linked or ran it. Other
/// changed lines (comments, declarations, headers without code) are not executable and claim
/// nothing.
///
/// # Parameters
/// - `id`: Requirement id.
/// - `tests`: Cited test selector, kept in the record.
/// - `changed`: Changed lines from the baseline diff.
/// - `lcov`: Parsed report of the cited test run.
pub fn evaluate(id: &str, tests: &str, changed: &Changed, lcov: &Lcov) -> Value {
    let (mut covered, mut missed) = (vec![], vec![]);
    let mut non_executable = 0usize;
    for (file, lines) in changed {
        let report = lcov.get(file);
        for line in lines {
            match report.and_then(|m| m.get(line)) {
                Some(0) => missed.push(json!({"file":file,"line":line,"result":NOT_COVERED,"reason":"executable line not executed by the cited test"})),
                Some(_) => covered.push(json!({"file":file,"line":line,"result":COVERED})),
                None if report.is_none() && is_translation_unit(file) => missed.push(json!({"file":file,"line":line,"result":NOT_COVERED,"reason":"file absent from the report: not linked into or not run by the cited test"})),
                None => non_executable += 1,
            }
        }
    }
    let (result, reason) = if !missed.is_empty() {
        (
            NOT_COVERED,
            format!(
                "{} changed line(s) not executed by the cited test",
                missed.len()
            ),
        )
    } else if covered.is_empty() {
        (
            NOT_COVERED,
            "no changed executable line in the report; nothing claimed".to_owned(),
        )
    } else {
        (COVERED, String::new())
    };
    json!({
        "id": id,
        "tests": tests,
        "result": result,
        "claimed": result == COVERED,
        "reason": reason,
        "covered_lines": covered.len(),
        "not_covered_lines": missed.len(),
        "non_executable_lines": non_executable,
        "toolchain": UNKNOWN_TOOLCHAIN,
        "reported_files": changed.keys().filter(|f| lcov.contains_key(*f)).collect::<Vec<_>>(),
        "lines": covered.into_iter().chain(missed).collect::<Vec<_>>(),
    })
}

/// A requirement that could not be measured; the reason names the cause. Its toolchain is
/// `unknown` until the caller sets the entry's `toolchain` key.
pub fn unavailable(id: &str, tests: &str, reason: &str) -> Value {
    json!({"id":id,"tests":tests,"result":UNAVAILABLE,"claimed":false,"reason":reason,"toolchain":UNKNOWN_TOOLCHAIN,"lines":[]})
}

/// Files with extension `ext` below `dir`, skipping fetched `_deps` trees.
pub fn files_with_ext(dir: &Path, ext: &str, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for path in entries.filter_map(|e| e.ok().map(|e| e.path())) {
        if path.is_dir() {
            if path.file_name().is_some_and(|n| n != "_deps") {
                files_with_ext(&path, ext, out);
            }
        } else if path.extension().is_some_and(|x| x == ext) {
            out.push(path);
        }
    }
}

/// Resolve `.` and `..` lexically, since the file may not exist where gcov recorded it.
fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in path.components() {
        match c {
            std::path::Component::ParentDir => {
                out.pop();
            }
            std::path::Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Parse gcov JSON (`gcov --json-format --stdout`, format version 1 or 2) into per-line counts.
///
/// The text may hold several documents, one per line, and other noise lines; only lines that
/// start with `{` are read. Relative file names are relative to the document's
/// `current_working_directory`. Counts of a line repeated by several functions or objects add up.
///
/// # Parameters
/// - `text`: Standard output of one or more gcov runs.
/// - `root`: Repository root; paths below it become repository-relative.
///
/// # Errors
/// The reason when no document parses or a document has no `files` array.
pub fn parse_gcov_json(text: &str, root: &Path) -> std::result::Result<Lcov, String> {
    let canonical_root = harness_core::paths::canonicalize(root).ok();
    let mut out = Lcov::new();
    let mut docs = 0usize;
    for line in text.lines().filter(|l| l.trim_start().starts_with('{')) {
        let doc: Value =
            serde_json::from_str(line).map_err(|e| format!("unreadable gcov JSON: {e}"))?;
        let files = doc["files"]
            .as_array()
            .ok_or("unreadable gcov JSON: no files array")?;
        docs += 1;
        let cwd = doc["current_working_directory"].as_str().unwrap_or("");
        for file in files {
            let name = file["file"]
                .as_str()
                .ok_or("unreadable gcov JSON: file without name")?;
            let mut path = PathBuf::from(name);
            if path.is_relative() {
                path = Path::new(cwd).join(path);
            }
            let path = normalize(&path);
            let rel = path
                .strip_prefix(root)
                .or_else(|_| {
                    canonical_root
                        .as_deref()
                        .ok_or(())
                        .and_then(|c| path.strip_prefix(c).map_err(|_| ()))
                })
                .unwrap_or(&path);
            let key = rel.to_string_lossy().replace('\\', "/");
            let per_line = out.entry(key).or_default();
            for l in file["lines"].as_array().into_iter().flatten() {
                let (Some(n), Some(c)) = (l["line_number"].as_u64(), l["count"].as_u64()) else {
                    continue;
                };
                *per_line.entry(n as usize).or_insert(0) += c;
            }
        }
    }
    if docs == 0 {
        return Err("gcov produced no JSON document".into());
    }
    Ok(out)
}

/// Parse a coverage.py JSON report (`coverage json`) into per-line counts.
///
/// `executed_lines` count 1 and `missing_lines` count 0; excluded and non-code lines appear in
/// neither list, so they stay non-executable. Absolute paths below `root` become relative.
///
/// # Parameters
/// - `text`: coverage.py JSON report contents.
/// - `root`: Repository root.
///
/// # Errors
/// Returns the reason when the text is not JSON or lacks the `files` object.
pub fn parse_python_json(text: &str, root: &Path) -> std::result::Result<Lcov, String> {
    let doc: Value = serde_json::from_str(text).map_err(|e| format!("unreadable report: {e}"))?;
    let files = doc["files"]
        .as_object()
        .ok_or("unreadable report: no files object (not coverage.py JSON)")?;
    let mut out = Lcov::new();
    for (path, entry) in files {
        let p = Path::new(path);
        let rel = p.strip_prefix(root).unwrap_or(p);
        let rel = rel.to_string_lossy().replace('\\', "/");
        let lines = out
            .entry(rel.trim_start_matches("./").to_owned())
            .or_default();
        for (key, count) in [("executed_lines", 1u64), ("missing_lines", 0u64)] {
            let list = entry[key]
                .as_array()
                .ok_or_else(|| format!("unreadable report: {path} has no {key} list"))?;
            for n in list {
                let n = n
                    .as_u64()
                    .ok_or_else(|| format!("unreadable report: bad line number in {path}"))?;
                *lines.entry(n as usize).or_insert(0) += count;
            }
        }
    }
    Ok(out)
}

/// Parse a Go cover profile (`go test -coverprofile`) into per-line counts.
///
/// Each `file:startLine.col,endLine.col numStmt count` block adds its count to every line from
/// start to end, so a line shares the verdict of its block: a changed comment inside an executed
/// block reads as executed. A line in any block with count above zero is executed.
///
/// # Parameters
/// - `text`: cover profile contents; the first line must be `mode: ...`.
///
/// # Errors
/// Returns the reason when the mode line is missing or a block line is malformed.
pub fn parse_go_profile(text: &str) -> std::result::Result<Lcov, String> {
    let mut lines = text.lines().filter(|l| !l.trim().is_empty());
    if !lines.next().is_some_and(|l| l.starts_with("mode:")) {
        return Err("unreadable profile: missing mode line (not a Go cover profile)".into());
    }
    let mut out = Lcov::new();
    for line in lines {
        let bad = || format!("unreadable profile line {line:?}");
        let (file, rest) = line.rsplit_once(':').ok_or_else(bad)?;
        let mut parts = rest.split_whitespace();
        let (range, _stmts, count) = (
            parts.next().ok_or_else(bad)?,
            parts.next().ok_or_else(bad)?,
            parts.next().ok_or_else(bad)?,
        );
        let count: u64 = count.parse().map_err(|_| bad())?;
        let (start, end) = range.split_once(',').ok_or_else(bad)?;
        let line_of = |pos: &str| -> Option<usize> { pos.split('.').next()?.parse().ok() };
        let (start, end) = (
            line_of(start).ok_or_else(bad)?,
            line_of(end).ok_or_else(bad)?,
        );
        if end < start {
            return Err(bad());
        }
        let per_line = out.entry(file.to_owned()).or_default();
        for n in start..=end {
            *per_line.entry(n).or_insert(0) += count;
        }
    }
    Ok(out)
}

/// Rename report paths to the changed file they name.
///
/// A match is equality, a report path ending in `/` plus the changed file (Go import paths such as
/// `module/pkg/file.go`), or a changed file ending in `/` plus the report path (JaCoCo
/// `package/File.kt`). The shorter-report form applies only when exactly one changed file matches,
/// so an ambiguous name is left alone rather than guessed.
pub fn align(report: Lcov, changed: &Changed) -> Lcov {
    let mut out = Lcov::new();
    for (path, lines) in report {
        let longer = changed
            .keys()
            .find(|f| path == **f || path.ends_with(&format!("/{f}")))
            .cloned();
        let shorter = || {
            let hits: Vec<&String> = changed
                .keys()
                .filter(|f| f.ends_with(&format!("/{path}")))
                .collect();
            (hits.len() == 1).then(|| hits[0].clone())
        };
        let key = longer.or_else(shorter).unwrap_or(path);
        for (n, c) in lines {
            *out.entry(key.clone()).or_default().entry(n).or_insert(0) += c;
        }
    }
    out
}

/// Absolute form of a work directory, since measured tools run with the repository as cwd.
fn absolute(work: &Path) -> PathBuf {
    if work.is_absolute() {
        work.to_path_buf()
    } else {
        env::current_dir().map_or_else(|_| work.to_path_buf(), |d| d.join(work))
    }
}

/// Run pytest under coverage.py and return the JSON report text; `Err` is the `unavailable` reason.
///
/// # Parameters
/// - `root`: Repository root, used as the working directory.
/// - `expr`: pytest `-k` selection expression.
/// - `work`: Directory for the coverage data file and report.
fn measure_python(root: &Path, expr: &str, work: &Path) -> std::result::Result<String, String> {
    let work = absolute(work);
    let probe = Command::new("python3")
        .args(["-m", "coverage", "--version"])
        .current_dir(root)
        .output()
        .map_err(|e| format!("tool missing: python3 ({e})"))?;
    if !probe.status.success() {
        return Err("tool missing: python3 -m coverage (coverage.py is not installed)".into());
    }
    let _ = fs::remove_dir_all(&work);
    fs::create_dir_all(&work).map_err(|e| format!("cannot create {}: {e}", work.display()))?;
    let data = work.join("coverage.data");
    let run = Command::new("python3")
        .args(["-m", "coverage", "run"])
        .arg(format!("--data-file={}", data.display()))
        .args(["-m", "pytest", "-q", "-k", expr])
        .current_dir(root)
        .output()
        .map_err(|e| format!("cannot run python3: {e}"))?;
    let mut log = run.stdout.clone();
    log.extend_from_slice(&run.stderr);
    let _ = fs::write(work.join("pytest.log"), log);
    if !run.status.success() {
        return Err(format!(
            "cited test did not pass (pytest exit {:?}); see {}",
            run.status.code(),
            work.join("pytest.log").display()
        ));
    }
    let json = work.join("coverage.json");
    let out = Command::new("python3")
        .args(["-m", "coverage", "json"])
        .arg(format!("--data-file={}", data.display()))
        .arg("-o")
        .arg(&json)
        .current_dir(root)
        .output()
        .map_err(|e| format!("cannot run coverage json: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "coverage json failed (exit {:?})",
            out.status.code()
        ));
    }
    fs::read_to_string(&json).map_err(|e| format!("cannot read {}: {e}", json.display()))
}

/// Run `go test -coverprofile` and return the profile text; `Err` is the `unavailable` reason.
///
/// # Parameters
/// - `root`: Repository root, used as the working directory.
/// - `packages`: Whitespace-separated package patterns.
/// - `work`: Directory for the profile and test log.
fn measure_go(root: &Path, packages: &str, work: &Path) -> std::result::Result<String, String> {
    let work = absolute(work);
    let probe = Command::new("go")
        .arg("version")
        .current_dir(root)
        .output()
        .map_err(|e| format!("tool missing: go ({e})"))?;
    if !probe.status.success() {
        return Err("tool missing: go (go version failed)".into());
    }
    let _ = fs::remove_dir_all(&work);
    fs::create_dir_all(&work).map_err(|e| format!("cannot create {}: {e}", work.display()))?;
    let profile = work.join("c.out");
    let run = Command::new("go")
        .args(["test", "-count=1", "-covermode=set"])
        .arg(format!("-coverprofile={}", profile.display()))
        .args(packages.split_whitespace())
        .current_dir(root)
        .output()
        .map_err(|e| format!("cannot run go: {e}"))?;
    let mut log = run.stdout.clone();
    log.extend_from_slice(&run.stderr);
    let _ = fs::write(work.join("go-test.log"), log);
    if !run.status.success() {
        return Err(format!(
            "cited test did not pass (go test exit {:?}); see {}",
            run.status.code(),
            work.join("go-test.log").display()
        ));
    }
    fs::read_to_string(&profile).map_err(|e| format!("cannot read {}: {e}", profile.display()))
}

/// Languages read through `--lang-report` and measured through `--lang-test`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    /// Ruby: SimpleCov `.resultset.json`.
    Ruby,
    /// JavaScript and TypeScript: c8/nyc Istanbul JSON or `lcov.info`.
    Js,
    /// C#: coverlet Cobertura XML.
    CSharp,
    /// Kotlin: JaCoCo XML.
    Kotlin,
    /// PHP: PHPUnit Clover XML.
    Php,
    /// Dart and Flutter: `lcov.info`.
    Dart,
    /// Objective-C and Swift: `xccov view --report --json`.
    Xcode,
    /// Rust: `cargo llvm-cov` LCOV.
    Rust,
}

impl Lang {
    /// Language named in a `LANG:ID=VALUE` option; `None` for an unknown name.
    pub fn from_name(name: &str) -> Option<Lang> {
        Some(match name {
            "ruby" => Lang::Ruby,
            "js" | "javascript" | "ts" | "typescript" => Lang::Js,
            "csharp" | "cs" | "dotnet" => Lang::CSharp,
            "kotlin" => Lang::Kotlin,
            "php" => Lang::Php,
            "dart" | "flutter" => Lang::Dart,
            "objc" | "objective-c" | "swift" | "xcode" => Lang::Xcode,
            "rust" => Lang::Rust,
            _ => return None,
        })
    }

    /// Toolchain id this language's report is recorded under; none is in a gate's verified set
    /// unless the repository policy lists it.
    pub fn toolchain_id(self) -> &'static str {
        match self {
            Lang::Ruby => "ruby-simplecov",
            Lang::Js => "js-istanbul",
            Lang::CSharp => "csharp-coverlet",
            Lang::Kotlin => "kotlin-jacoco",
            Lang::Php => "php-clover",
            Lang::Dart => "dart-lcov",
            Lang::Xcode => "xcode-xccov",
            Lang::Rust => "rust-llvm-cov",
        }
    }
}

/// Toolchain id of coverage.py reports.
pub const PYTHON_TOOLCHAIN: &str = "python-coverage-py";
/// Toolchain id of `go test -coverprofile` reports.
pub const GO_TOOLCHAIN: &str = "go-cover";

/// Repository-relative, forward-slash form of a report path.
fn rel_key(path: &str, root: &Path) -> String {
    let p = Path::new(path);
    let rel = p.strip_prefix(root).unwrap_or(p);
    rel.to_string_lossy()
        .replace('\\', "/")
        .trim_start_matches("./")
        .to_owned()
}

/// Parse a SimpleCov `.resultset.json`: per suite, `coverage` maps a file to line counts.
///
/// A file entry is an array of counts or an object with a `lines` array; array index `i` is line
/// `i + 1` and `null` marks a non-executable line, which stays absent. Suites add up.
///
/// # Errors
/// The reason when the text is not JSON or no suite has a `coverage` object.
pub fn parse_simplecov(text: &str, root: &Path) -> std::result::Result<Lcov, String> {
    let doc: Value = serde_json::from_str(text).map_err(|e| format!("unreadable report: {e}"))?;
    let suites = doc
        .as_object()
        .ok_or("unreadable report: not a SimpleCov resultset")?;
    let (mut out, mut seen) = (Lcov::new(), false);
    for suite in suites.values() {
        let Some(files) = suite["coverage"].as_object() else {
            continue;
        };
        seen = true;
        for (path, entry) in files {
            let counts = if entry.is_array() {
                entry
            } else {
                &entry["lines"]
            };
            let counts = counts
                .as_array()
                .ok_or_else(|| format!("unreadable report: {path} has no line counts"))?;
            let per_line = out.entry(rel_key(path, root)).or_default();
            for (i, c) in counts.iter().enumerate() {
                if let Some(c) = c.as_u64() {
                    *per_line.entry(i + 1).or_insert(0) += c;
                }
            }
        }
    }
    if !seen {
        return Err("unreadable report: no suite has a coverage object".into());
    }
    Ok(out)
}

/// Parse Istanbul `coverage-final.json` (c8, nyc): a statement counts on its start line.
///
/// # Errors
/// The reason when the text is not JSON, holds no file, or a file lacks `statementMap` or `s`.
pub fn parse_istanbul(text: &str, root: &Path) -> std::result::Result<Lcov, String> {
    let doc: Value = serde_json::from_str(text).map_err(|e| format!("unreadable report: {e}"))?;
    let files = doc
        .as_object()
        .filter(|f| !f.is_empty())
        .ok_or("unreadable report: no files (not Istanbul JSON)")?;
    let mut out = Lcov::new();
    for (key, entry) in files {
        let bad = |what: &str| format!("unreadable report: {key} {what}");
        let map = entry["statementMap"]
            .as_object()
            .ok_or_else(|| bad("has no statementMap"))?;
        let counts = entry["s"]
            .as_object()
            .ok_or_else(|| bad("has no s counts"))?;
        let path = entry["path"].as_str().unwrap_or(key);
        let per_line = out.entry(rel_key(path, root)).or_default();
        for (id, loc) in map {
            let line = loc["start"]["line"]
                .as_u64()
                .ok_or_else(|| bad("has a statement without a start line"))?;
            let count = counts
                .get(id)
                .and_then(Value::as_u64)
                .ok_or_else(|| bad("has a statement without a count"))?;
            *per_line.entry(line as usize).or_insert(0) += count;
        }
    }
    Ok(out)
}

/// One XML tag: name (a closing tag keeps its leading `/`), attributes, and whether it self-closes.
struct XmlTag {
    name: String,
    attrs: BTreeMap<String, String>,
    self_closed: bool,
}

/// Scan XML tags without a parser; enough for the flat report formats read here.
///
/// Declarations, comments and text are skipped. Attribute values are unescaped for the five
/// predefined entities.
fn xml_tags(text: &str) -> Vec<XmlTag> {
    let tag = Regex::new(r"<(/?[A-Za-z_][\w:.-]*)([^<>]*)>").expect("static regex");
    let attr = Regex::new(r#"([\w:.-]+)\s*=\s*"([^"]*)""#).expect("static regex");
    tag.captures_iter(text)
        .map(|c| XmlTag {
            name: c[1].to_owned(),
            self_closed: c[2].trim_end().ends_with('/'),
            attrs: attr
                .captures_iter(&c[2])
                .map(|a| {
                    let v = a[2]
                        .replace("&lt;", "<")
                        .replace("&gt;", ">")
                        .replace("&quot;", "\"")
                        .replace("&apos;", "'")
                        .replace("&amp;", "&");
                    (a[1].to_owned(), v)
                })
                .collect(),
        })
        .collect()
}

/// Value of a numeric attribute.
fn xml_num(tag: &XmlTag, key: &str) -> Option<u64> {
    tag.attrs.get(key)?.trim().parse().ok()
}

/// Parse Cobertura XML (coverlet): `<class filename>` then `<line number hits>`.
///
/// Lines listed under both a class and its methods add up; only "any hit" matters.
///
/// # Errors
/// The reason when there is no `<coverage>` root or no `<class>`.
pub fn parse_cobertura(text: &str, root: &Path) -> std::result::Result<Lcov, String> {
    let tags = xml_tags(text);
    if !tags.iter().any(|t| t.name == "coverage") || !tags.iter().any(|t| t.name == "class") {
        return Err("unreadable report: not Cobertura XML (no coverage root or class)".into());
    }
    let (mut out, mut file) = (Lcov::new(), None::<String>);
    for t in &tags {
        match t.name.as_str() {
            "class" if !t.self_closed => {
                file = t.attrs.get("filename").map(|f| rel_key(f, root));
            }
            "/class" => file = None,
            "line" => {
                if let (Some(f), Some(n), Some(h)) =
                    (&file, xml_num(t, "number"), xml_num(t, "hits"))
                {
                    *out.entry(f.clone())
                        .or_default()
                        .entry(n as usize)
                        .or_insert(0) += h;
                }
            }
            _ => {}
        }
    }
    Ok(out)
}

/// Parse JaCoCo XML: `<sourcefile name>` under `<package name>` with `<line nr mi ci>`.
///
/// A line with `ci > 0` ran; one with `mi > 0` and `ci = 0` did not; a line with neither is not
/// executable. The path is `package/File`, aligned later by suffix.
///
/// # Errors
/// The reason when there is no `<report>` root.
pub fn parse_jacoco(text: &str, root: &Path) -> std::result::Result<Lcov, String> {
    let tags = xml_tags(text);
    if !tags.iter().any(|t| t.name == "report") {
        return Err("unreadable report: not JaCoCo XML (no report root)".into());
    }
    let (mut out, mut package, mut file) = (Lcov::new(), String::new(), None::<String>);
    for t in &tags {
        match t.name.as_str() {
            "package" => package = t.attrs.get("name").cloned().unwrap_or_default(),
            "/package" => package.clear(),
            "sourcefile" if !t.self_closed => {
                file = t.attrs.get("name").map(|n| {
                    if package.is_empty() {
                        rel_key(n, root)
                    } else {
                        format!("{package}/{n}")
                    }
                });
            }
            "/sourcefile" => file = None,
            "line" => {
                let (Some(f), Some(n)) = (&file, xml_num(t, "nr")) else {
                    continue;
                };
                let (mi, ci) = (xml_num(t, "mi").unwrap_or(0), xml_num(t, "ci").unwrap_or(0));
                if ci > 0 || mi > 0 {
                    *out.entry(f.clone())
                        .or_default()
                        .entry(n as usize)
                        .or_insert(0) += ci;
                }
            }
            _ => {}
        }
    }
    Ok(out)
}

/// Parse PHPUnit Clover XML: `<file name|path>` then `<line num type="stmt" count>`.
///
/// Only `stmt` lines count; method and condition lines are not statements.
///
/// # Errors
/// The reason when there is no `<project>` root.
pub fn parse_clover(text: &str, root: &Path) -> std::result::Result<Lcov, String> {
    let tags = xml_tags(text);
    if !tags.iter().any(|t| t.name == "project") {
        return Err("unreadable report: not Clover XML (no project root)".into());
    }
    let (mut out, mut file) = (Lcov::new(), None::<String>);
    for t in &tags {
        match t.name.as_str() {
            "file" if !t.self_closed => {
                file = t
                    .attrs
                    .get("path")
                    .or_else(|| t.attrs.get("name"))
                    .map(|p| rel_key(p, root));
            }
            "/file" => file = None,
            "line" if t.attrs.get("type").is_some_and(|k| k == "stmt") => {
                if let (Some(f), Some(n), Some(c)) = (&file, xml_num(t, "num"), xml_num(t, "count"))
                {
                    *out.entry(f.clone())
                        .or_default()
                        .entry(n as usize)
                        .or_insert(0) += c;
                }
            }
            _ => {}
        }
    }
    Ok(out)
}

/// Parse `xccov view --report --json`: per file, `lines` with `line` and `executionCount`.
///
/// Files sit under `targets[].files[]` or a top-level `files[]`. A line with `executable` or
/// `isExecutable` false, or without `executionCount`, is non-executable.
///
/// # Errors
/// The reason when no file list exists or a file has no per-line data.
pub fn parse_xccov(text: &str, root: &Path) -> std::result::Result<Lcov, String> {
    let doc: Value = serde_json::from_str(text).map_err(|e| format!("unreadable report: {e}"))?;
    let mut files: Vec<&Value> = doc["files"].as_array().into_iter().flatten().collect();
    for target in doc["targets"].as_array().into_iter().flatten() {
        files.extend(target["files"].as_array().into_iter().flatten());
    }
    if files.is_empty() {
        return Err("unreadable report: no files (not an xccov report)".into());
    }
    let mut out = Lcov::new();
    for file in files {
        let path = file["path"]
            .as_str()
            .ok_or("unreadable report: file without path")?;
        let lines = file["lines"]
            .as_array()
            .ok_or_else(|| format!("unreadable report: {path} has no per-line data"))?;
        let per_line = out.entry(rel_key(path, root)).or_default();
        for l in lines {
            let executable = ["executable", "isExecutable"]
                .iter()
                .all(|k| l[*k].as_bool() != Some(false));
            if let (true, Some(n), Some(c)) =
                (executable, l["line"].as_u64(), l["executionCount"].as_u64())
            {
                *per_line.entry(n as usize).or_insert(0) += c;
            }
        }
    }
    Ok(out)
}

/// Parse LCOV and reject text that holds no `SF` record, so a wrong file is not read as "empty".
fn parse_lcov_checked(text: &str, root: &Path) -> std::result::Result<Lcov, String> {
    let out = parse_lcov(text, root);
    if out.is_empty() {
        return Err("unreadable report: no LCOV DA records".into());
    }
    Ok(out)
}

/// Read one language's report text into per-line counts.
///
/// # Parameters
/// - `lang`: Language whose format to read.
/// - `text`: Report contents.
/// - `root`: Repository root.
///
/// # Errors
/// The reason for `unavailable`.
pub fn parse_lang_report(lang: Lang, text: &str, root: &Path) -> std::result::Result<Lcov, String> {
    match lang {
        Lang::Ruby => parse_simplecov(text, root),
        Lang::Js if text.trim_start().starts_with('{') => parse_istanbul(text, root),
        Lang::Js | Lang::Dart | Lang::Rust => parse_lcov_checked(text, root),
        Lang::CSharp => parse_cobertura(text, root),
        Lang::Kotlin => parse_jacoco(text, root),
        Lang::Php => parse_clover(text, root),
        Lang::Xcode => parse_xccov(text, root),
    }
}

/// Run a probe command; `Err` is `tool missing: LABEL`. Returns stdout and stderr on success.
fn probe_tool(
    root: &Path,
    label: &str,
    program: &str,
    args: &[&str],
) -> std::result::Result<String, String> {
    let out = Command::new(program)
        .args(args)
        .current_dir(root)
        .output()
        .map_err(|e| format!("tool missing: {label} ({e})"))?;
    if !out.status.success() {
        return Err(format!(
            "tool missing: {label} ({program} {} exited {:?})",
            args.join(" "),
            out.status.code()
        ));
    }
    let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&out.stderr));
    Ok(text)
}

/// Run a measuring command in `root`, logging to `work/LOG.log`; `Err` is the `unavailable` reason.
fn run_logged(
    mut cmd: Command,
    root: &Path,
    work: &Path,
    log: &str,
) -> std::result::Result<(), String> {
    let run = cmd
        .current_dir(root)
        .output()
        .map_err(|e| format!("cannot run {log}: {e}"))?;
    let mut text = run.stdout.clone();
    text.extend_from_slice(&run.stderr);
    let path = work.join(format!("{log}.log"));
    let _ = fs::write(&path, text);
    if !run.status.success() {
        return Err(format!(
            "cited test did not pass ({log} exit {:?}); see {}",
            run.status.code(),
            path.display()
        ));
    }
    Ok(())
}

/// Recreate an empty work directory.
fn prepare(work: &Path) -> std::result::Result<(), String> {
    let _ = fs::remove_dir_all(work);
    fs::create_dir_all(work).map_err(|e| format!("cannot create {}: {e}", work.display()))
}

/// Read a report the measuring command was to write.
fn read_report(path: &Path) -> std::result::Result<String, String> {
    fs::read_to_string(path).map_err(|e| format!("no report at {}: {e}", path.display()))
}

/// A file named `name` below `dir`, searching depth first.
fn find_named(dir: &Path, name: &str) -> Option<PathBuf> {
    for path in fs::read_dir(dir)
        .ok()?
        .filter_map(|e| e.ok().map(|e| e.path()))
    {
        if path.is_dir() {
            if let Some(found) = find_named(&path, name) {
                return Some(found);
            }
        } else if path.file_name().is_some_and(|n| n == name) {
            return Some(path);
        }
    }
    None
}

/// Run a language's test tool with coverage and return the report text; `Err` is the
/// `unavailable` reason. Probes run first and never install anything; a missing tool is
/// `tool missing: ...`.
///
/// # Parameters
/// - `lang`: Language and tool to use.
/// - `root`: Repository root, used as the working directory.
/// - `selector`: Test selector passed to the tool (filter, name or path).
/// - `work`: Directory for logs and intermediate reports.
fn measure_lang(
    lang: Lang,
    root: &Path,
    selector: &str,
    work: &Path,
) -> std::result::Result<String, String> {
    let work = absolute(work);
    let w = work.to_string_lossy().into_owned();
    match lang {
        Lang::Ruby => {
            probe_tool(
                root,
                "ruby with the simplecov gem",
                "ruby",
                &["-e", "require 'simplecov'"],
            )?;
            probe_tool(root, "rspec", "rspec", &["--version"])?;
            let report = root.join("coverage/.resultset.json");
            let _ = fs::remove_file(&report);
            prepare(&work)?;
            let mut c = Command::new("rspec");
            c.arg(selector);
            run_logged(c, root, &work, "rspec")?;
            read_report(&report)
        }
        Lang::Js => {
            probe_tool(
                root,
                "c8 (npx --no-install c8)",
                "npx",
                &["--no-install", "c8", "--version"],
            )?;
            prepare(&work)?;
            let mut c = Command::new("npx");
            c.args(["--no-install", "c8", "--reporter=lcovonly"])
                .arg(format!("--reports-dir={w}"))
                .args(["npm", "test", "--", selector]);
            run_logged(c, root, &work, "c8")?;
            read_report(&work.join("lcov.info"))
        }
        Lang::CSharp => {
            probe_tool(root, "dotnet", "dotnet", &["--version"])?;
            prepare(&work)?;
            let mut c = Command::new("dotnet");
            c.args([
                "test",
                "--filter",
                selector,
                "--collect",
                "XPlat Code Coverage",
            ])
            .args(["--results-directory", &w]);
            run_logged(c, root, &work, "dotnet")?;
            let report = find_named(&work, "coverage.cobertura.xml")
                .ok_or("no coverage.cobertura.xml written: coverlet.collector is not referenced")?;
            read_report(&report)
        }
        Lang::Kotlin => {
            let wrapper = root.join("gradlew");
            let program = if wrapper.is_file() {
                wrapper.to_string_lossy().into_owned()
            } else {
                "gradle".to_owned()
            };
            probe_tool(root, "gradle or ./gradlew", &program, &["--version"])?;
            let report = root.join("build/reports/jacoco/test/jacocoTestReport.xml");
            let _ = fs::remove_file(&report);
            prepare(&work)?;
            let mut c = Command::new(&program);
            c.args(["test", "--tests", selector, "jacocoTestReport"]);
            run_logged(c, root, &work, "gradle")?;
            read_report(&report)
        }
        Lang::Php => {
            probe_tool(root, "php", "php", &["--version"])?;
            let modules = probe_tool(root, "php", "php", &["-m"])?.to_ascii_lowercase();
            if !modules
                .lines()
                .any(|m| matches!(m.trim(), "xdebug" | "pcov"))
            {
                return Err(
                    "tool missing: Xdebug or PCOV (no PHP coverage driver is loaded)".into(),
                );
            }
            if !root.join("vendor/bin/phpunit").is_file() {
                return Err("tool missing: vendor/bin/phpunit".into());
            }
            prepare(&work)?;
            let clover = work.join("clover.xml");
            let mut c = Command::new("php");
            c.env("XDEBUG_MODE", "coverage")
                .args([
                    "vendor/bin/phpunit",
                    "--filter",
                    selector,
                    "--coverage-clover",
                ])
                .arg(&clover);
            run_logged(c, root, &work, "phpunit")?;
            read_report(&clover)
        }
        Lang::Dart => {
            if probe_tool(root, "flutter", "flutter", &["--version"]).is_ok() {
                let report = root.join("coverage/lcov.info");
                let _ = fs::remove_file(&report);
                prepare(&work)?;
                let mut c = Command::new("flutter");
                c.args(["test", "--coverage", selector]);
                run_logged(c, root, &work, "flutter")?;
                read_report(&report)
            } else {
                probe_tool(root, "dart (or flutter)", "dart", &["--version"])?;
                prepare(&work)?;
                let mut c = Command::new("dart");
                c.args(["test", &format!("--coverage={w}/raw"), selector]);
                run_logged(c, root, &work, "dart-test")?;
                let lcov = work.join("lcov.info");
                let mut f = Command::new("dart");
                f.args(["run", "coverage:format_coverage", "--lcov"])
                    .arg(format!("--in={w}/raw"))
                    .arg(format!("--out={}", lcov.display()))
                    .arg("--report-on=lib");
                run_logged(f, root, &work, "dart-format")?;
                read_report(&lcov)
            }
        }
        Lang::Xcode => {
            probe_tool(
                root,
                "xcrun xccov (macOS with Xcode only)",
                "xcrun",
                &["--find", "xccov"],
            )?;
            let has_project = fs::read_dir(root).is_ok_and(|d| {
                d.filter_map(|e| e.ok()).any(|e| {
                    let n = e.file_name().to_string_lossy().into_owned();
                    n.ends_with(".xcodeproj") || n.ends_with(".xcworkspace") || n == "Package.swift"
                })
            });
            if !has_project {
                return Err(
                    "no Xcode project, workspace or Package.swift in the repository".into(),
                );
            }
            prepare(&work)?;
            let bundle = work.join("result.xcresult");
            let mut c = Command::new("xcodebuild");
            c.args(["test", "-enableCodeCoverage", "YES", "-resultBundlePath"])
                .arg(&bundle)
                .arg(format!("-only-testing:{selector}"));
            run_logged(c, root, &work, "xcodebuild")?;
            let out = Command::new("xcrun")
                .args(["xccov", "view", "--report", "--json"])
                .arg(&bundle)
                .output()
                .map_err(|e| format!("cannot run xccov: {e}"))?;
            if !out.status.success() {
                return Err(format!("xccov failed (exit {:?})", out.status.code()));
            }
            Ok(String::from_utf8_lossy(&out.stdout).into_owned())
        }
        Lang::Rust => {
            probe_tool(root, "cargo llvm-cov", "cargo", &["llvm-cov", "--version"])?;
            prepare(&work)?;
            let lcov = work.join("lcov.info");
            let mut c = Command::new("cargo");
            c.args(["llvm-cov", "--lcov", "--output-path"])
                .arg(&lcov)
                .args(["--", selector]);
            run_logged(c, root, &work, "cargo-llvm-cov")?;
            read_report(&lcov)
        }
    }
}

/// Split `LANG:ID=VALUE` into the language and the `ID=VALUE` remainder.
fn split_lang(spec: &str) -> Result<(Lang, &str)> {
    let (name, rest) = spec
        .split_once(':')
        .ok_or("coverage --lang-report and --lang-test values use LANG:ID=VALUE")?;
    let lang = Lang::from_name(name).ok_or_else(|| {
        format!("unknown coverage language {name:?}; use ruby, js, csharp, kotlin, php, dart, objc or rust")
    })?;
    Ok((lang, rest))
}

/// Requirement id to `coverage_paths` from the active task's contract.
///
/// Reads the active-task pointer from the resolved runtime directory and the task input it names.
/// A missing active task, another checkout's pointer, or an unreadable or malformed contract
/// yields no scopes: the check is advisory and keeps the whole-diff behavior. Requirements without
/// `coverage_paths` are absent.
pub fn contract_scopes(root: &Path) -> BTreeMap<String, Vec<String>> {
    let read = |p: &Path| -> Option<Value> { serde_json::from_slice(&fs::read(p).ok()?).ok() };
    let mut scopes = BTreeMap::new();
    let Some(active) = read(&harness_core::state::directory(root).join("active-task.json")) else {
        return scopes;
    };
    let same_checkout = active["checkout"].as_str().is_some_and(|c| {
        Path::new(c) == root
            || matches!((harness_core::paths::canonicalize(c), harness_core::paths::canonicalize(root)), (Ok(a), Ok(b)) if a == b)
    });
    let Some(input) = active["input"].as_str().filter(|_| same_checkout) else {
        return scopes;
    };
    let Some(task) = read(&root.join(input)) else {
        return scopes;
    };
    for r in task["requirements"].as_array().into_iter().flatten() {
        let (Some(id), Some(paths)) = (r["id"].as_str(), r["coverage_paths"].as_array()) else {
            continue;
        };
        let paths: Vec<String> = paths
            .iter()
            .filter_map(|p| p.as_str().map(str::to_owned))
            .collect();
        if !paths.is_empty() {
            scopes.insert(id.to_owned(), paths);
        }
    }
    scopes
}

/// How one requirement obtains its per-line report.
enum Source {
    /// Existing language report.
    LangReport(Lang, PathBuf),
    /// Language tests measured with that language's coverage tool.
    LangTest(Lang),
    /// LCOV: measure through the caller's closure, or read `file` when supplied.
    Lcov(Option<PathBuf>),
    /// Existing coverage.py JSON report.
    PyReport(PathBuf),
    /// pytest `-k` selection measured under coverage.py.
    PyTest,
    /// Existing Go cover profile.
    GoReport(PathBuf),
    /// Go package patterns measured with `go test -coverprofile`.
    GoTest,
}

/// Options of one advisory coverage run: the `ID=VALUE` requirement lists and the report target.
#[derive(Debug, Clone, Default)]
pub struct Request {
    /// `ID=REGEX` requirements measured through the caller's `measure_lcov`.
    pub requirement: Vec<String>,
    /// `ID=FILE` precomputed LCOV reports that skip measurement.
    pub lcov: Vec<String>,
    /// `ID=FILE` precomputed coverage.py JSON reports.
    pub coverage_json: Vec<String>,
    /// `ID=FILE` precomputed Go cover profiles.
    pub go_profile: Vec<String>,
    /// `ID=EXPRESSION` pytest `-k` selections measured under coverage.py.
    pub pytest: Vec<String>,
    /// `ID=PACKAGES` Go package patterns measured with `go test -coverprofile`.
    pub go_test: Vec<String>,
    /// `LANG:ID=FILE` precomputed language reports.
    pub lang_report: Vec<String>,
    /// `LANG:ID=SELECTOR` tests measured with the language's coverage tool.
    pub lang_test: Vec<String>,
    /// `ID=PATH` scope that replaces the active task contract's `coverage_paths` for the id.
    pub coverage_path: Vec<String>,
    /// Report file to write.
    pub report: Option<String>,
    /// Diff base; used as given when `base_given`, else `HARNESS_BASE`, then this value.
    pub base: String,
    /// Whether the base was given explicitly.
    pub base_given: bool,
}

/// Measures one LCOV requirement: `(ctest-style selector, work directory)` to LCOV text and the
/// id of the toolchain that produced it, or the `unavailable` reason.
pub type MeasureLcov<'a> = &'a dyn Fn(&str, &Path) -> std::result::Result<(String, String), String>;

/// Run the advisory coverage check and write its report. Returns 0 once options are valid.
///
/// # Parameters
/// - `root`: Repository root.
/// - `o`: Parsed requirement lists, report path and base.
/// - `source_roots`: Repository-relative production roots limiting the changed-line set.
/// - `measure_lcov`: Builds and runs a requirement's cited tests and returns LCOV text.
pub fn run(
    root: &Path,
    o: &Request,
    source_roots: &[String],
    measure_lcov: MeasureLcov,
) -> Result<i32> {
    let report = PathBuf::from(o.report.as_deref().ok_or("coverage requires --report")?);
    let mut specs: Vec<(String, String, Source)> = vec![];
    for s in &o.requirement {
        let (id, regex) = split_spec(s)?;
        specs.push((id, regex, Source::Lcov(None)));
    }
    for s in &o.lcov {
        let (id, file) = split_spec(s)?;
        let file = root.join(file);
        match specs
            .iter_mut()
            .find(|(i, _, src)| *i == id && matches!(src, Source::Lcov(_)))
        {
            Some(spec) => spec.2 = Source::Lcov(Some(file)),
            None => specs.push((id, "supplied LCOV".into(), Source::Lcov(Some(file)))),
        }
    }
    for s in &o.coverage_json {
        let (id, file) = split_spec(s)?;
        specs.push((
            id,
            "supplied coverage.py JSON".into(),
            Source::PyReport(root.join(file)),
        ));
    }
    for s in &o.pytest {
        let (id, expr) = split_spec(s)?;
        specs.push((id, expr, Source::PyTest));
    }
    for s in &o.go_profile {
        let (id, file) = split_spec(s)?;
        specs.push((
            id,
            "supplied Go cover profile".into(),
            Source::GoReport(root.join(file)),
        ));
    }
    for s in &o.go_test {
        let (id, pkgs) = split_spec(s)?;
        specs.push((id, pkgs, Source::GoTest));
    }
    for s in &o.lang_report {
        let (lang, rest) = split_lang(s)?;
        let (id, file) = split_spec(rest)?;
        specs.push((
            id,
            "supplied language report".into(),
            Source::LangReport(lang, root.join(file)),
        ));
    }
    for s in &o.lang_test {
        let (lang, rest) = split_lang(s)?;
        let (id, selector) = split_spec(rest)?;
        specs.push((id, selector, Source::LangTest(lang)));
    }
    if specs.is_empty() {
        return Err("coverage requires --requirement, --lcov, --pytest, --go-test, --coverage-json, --go-profile, --lang-report or --lang-test (ID=VALUE)".into());
    }
    // The active task's `coverage_paths` scope requirements by id; `--coverage-path` replaces the
    // contract's paths for the same id.
    let mut scopes: BTreeMap<String, Vec<String>> = contract_scopes(root)
        .into_iter()
        .filter(|(id, _)| specs.iter().any(|(spec_id, _, _)| spec_id == id))
        .collect();
    let mut manual: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for s in &o.coverage_path {
        let (id, path) = split_spec(s)?;
        manual.entry(id).or_default().push(path);
    }
    scopes.extend(manual);
    let base = if o.base_given {
        o.base.clone()
    } else {
        env::var("HARNESS_BASE").unwrap_or_else(|_| o.base.clone())
    };
    let changed = changed_lines(root, &base, source_roots);
    let dir = report
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| root.to_path_buf());
    let stem = report
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("coverage")
        .to_owned();
    let mut results = vec![];
    for (id, regex, source) in &specs {
        let changed = match &changed {
            Ok(c) => c,
            Err(e) => {
                results.push(unavailable(
                    id,
                    regex,
                    &format!("changed lines unreadable: {e}"),
                ));
                continue;
            }
        };
        let scoped;
        let changed = match scopes.get(id) {
            Some(paths) => {
                scoped = scope_changed(changed, paths);
                &scoped
            }
            None => changed,
        };
        let work = dir.join(format!("{stem}-{id}"));
        let read = |path: &Path, what: &str| {
            fs::read_to_string(path)
                .map_err(|e| format!("cannot read {what} {}: {e}", path.display()))
        };
        // A supplied LCOV does not say which toolchain wrote it, so it stays `unknown`.
        let mut toolchain = UNKNOWN_TOOLCHAIN.to_owned();
        let lines = match source {
            Source::Lcov(Some(path)) => read(path, "LCOV").map(|t| parse_lcov(&t, root)),
            Source::Lcov(None) => measure_lcov(regex, &work).map(|(lcov, id_of_toolchain)| {
                let _ = fs::write(dir.join(format!("{stem}-{id}.lcov")), &lcov);
                toolchain = id_of_toolchain;
                parse_lcov(&lcov, root)
            }),
            Source::PyReport(path) => {
                toolchain = PYTHON_TOOLCHAIN.into();
                read(path, "report")
                    .and_then(|t| parse_python_json(&t, root))
                    .map(|l| align(l, changed))
            }
            Source::PyTest => {
                toolchain = PYTHON_TOOLCHAIN.into();
                measure_python(root, regex, &work)
                    .and_then(|t| parse_python_json(&t, root))
                    .map(|l| align(l, changed))
            }
            Source::GoReport(path) => {
                toolchain = GO_TOOLCHAIN.into();
                read(path, "profile")
                    .and_then(|t| parse_go_profile(&t))
                    .map(|l| align(l, changed))
            }
            Source::GoTest => {
                toolchain = GO_TOOLCHAIN.into();
                measure_go(root, regex, &work)
                    .and_then(|t| parse_go_profile(&t))
                    .map(|l| align(l, changed))
            }
            Source::LangReport(lang, path) => {
                toolchain = lang.toolchain_id().into();
                read(path, "report")
                    .and_then(|t| parse_lang_report(*lang, &t, root))
                    .map(|l| align(l, changed))
            }
            Source::LangTest(lang) => {
                toolchain = lang.toolchain_id().into();
                measure_lang(*lang, root, regex, &work)
                    .and_then(|t| parse_lang_report(*lang, &t, root))
                    .map(|l| align(l, changed))
            }
        };
        let mut entry = match lines {
            Ok(l) => evaluate(id, regex, changed, &l),
            Err(reason) => unavailable(id, regex, &reason),
        };
        entry["toolchain"] = json!(toolchain);
        results.push(entry);
    }
    // Outside lines are judged only when every requirement is scoped; an unscoped requirement
    // still claims the whole diff.
    let mut outside = vec![];
    if !scopes.is_empty() && specs.iter().all(|(id, _, _)| scopes.contains_key(id)) {
        if let Ok(c) = &changed {
            let all: Vec<String> = scopes.values().flatten().cloned().collect();
            for (file, lines) in c {
                if !all.iter().any(|s| in_scope(file, s)) {
                    outside.push(json!({"file":file,"changed_lines":lines.len(),"result":OUTSIDE}));
                }
            }
        }
    }
    if !outside.is_empty() {
        println!(
            "coverage: {} changed file(s) {OUTSIDE}; no verdict, not claimed",
            outside.len()
        );
    }
    for r in &results {
        println!(
            "coverage {}: {} ({} covered, {} not covered){}",
            r["id"].as_str().unwrap_or(""),
            r["result"].as_str().unwrap_or(""),
            r["covered_lines"],
            r["not_covered_lines"],
            r["reason"]
                .as_str()
                .filter(|s| !s.is_empty())
                .map(|s| format!(": {s}"))
                .unwrap_or_default()
        );
    }
    println!("coverage is advisory: it never fails the run; only a requirement with coverage_mode gate reads the report in complete");
    let mut doc = json!({
        "kind": REPORT_KIND,
        "advisory": true,
        "base": base,
        "requirements": results,
    });
    if !scopes.is_empty() {
        doc["outside_requirements"] = json!(outside);
    }
    if let Err(e) = write_json(&report, &doc) {
        eprintln!("coverage report not written: {e}");
    }
    Ok(0)
}
