//! Reusable C/C++ compilation-database and CTest support; no repository symbols or paths.
use harness_core::{git, paths, Result};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::BTreeSet,
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};
pub const SOURCE_SUFFIXES: &[&str] = &[
    "c", "h", "cpp", "cc", "cxx", "hpp", "hh", "hxx", "ipp", "tpp",
];
pub const HEADER_SUFFIXES: &[&str] = &["h", "hpp", "hh", "hxx", "ipp", "tpp"];
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
/// Translation-unit language classification used to keep C-only checks out of C++.
pub enum Language {
    C,
    Cpp,
    Other,
}
#[derive(Debug, Clone, Deserialize)]
/// One compile_commands.json entry; arguments take precedence over command text.
pub struct Entry {
    pub directory: PathBuf,
    pub file: PathBuf,
    pub arguments: Option<Vec<String>>,
    pub command: Option<String>,
}
impl Entry {
    /// Read compilation arguments, preferring the argument array over a platform-aware split of command text.
    ///
    /// # Parameters
    /// - `self`: Current entry or analysis state.
    pub fn argv(&self) -> Result<Vec<String>> {
        if let Some(args) = &self.arguments {
            if args.is_empty() {
                return Err("empty compilation arguments".into());
            }
            return Ok(args.clone());
        }
        let command = self
            .command
            .as_deref()
            .ok_or("compilation entry has neither arguments nor command")?;
        if cfg!(windows) || self.directory.to_string_lossy().as_bytes().get(1) == Some(&b':') {
            return windows_argv(command);
        }
        Ok(shell_words::split(command)?)
    }
    /// Classify a translation unit using explicit language switches, suffixes, compiler driver and standard flags.
    ///
    /// # Parameters
    /// - `self`: Current entry or analysis state.
    /// # Example
    /// ```text
    /// language(Path::new("client.c"), &["cc".into(), "-x".into(), "c++".into()])?
    /// // Explicit -x c++ classifies this .c file as C++.
    /// ```
    pub fn language(&self) -> Result<Language> {
        language(&self.file, &self.argv()?)
    }
}
// CommandLineToArgvW-style escaping; unlike POSIX shell splitting, backslashes survive.
/// Split Windows-style command text while preserving quoted paths and backslash/quote escaping.
///
/// # Parameters
/// - `input`: Windows-style compilation command text to split.
pub fn windows_argv(input: &str) -> Result<Vec<String>> {
    let chars: Vec<char> = input.chars().collect();
    let (mut i, mut quote, mut word) = (0, false, String::new());
    let mut out = vec![];
    let mut started = false;
    while i < chars.len() {
        let c = chars[i];
        if c == '\\' {
            let start = i;
            while i < chars.len() && chars[i] == '\\' {
                i += 1;
            }
            let count = i - start;
            if i < chars.len() && chars[i] == '"' {
                word.extend(std::iter::repeat_n('\\', count / 2));
                if count % 2 == 0 {
                    quote = !quote;
                } else {
                    word.push('"');
                }
                i += 1;
            } else {
                word.extend(std::iter::repeat_n('\\', count));
            }
            started = true;
            continue;
        }
        if c == '"' {
            quote = !quote;
            started = true;
        } else if c.is_whitespace() && !quote {
            if started {
                out.push(std::mem::take(&mut word));
                started = false;
            }
        } else {
            word.push(c);
            started = true;
        }
        i += 1;
    }
    if quote {
        return Err("unbalanced Windows compilation command quotes".into());
    }
    if started {
        out.push(word);
    }
    if out.is_empty() {
        return Err("empty compilation command".into());
    }
    Ok(out)
}
/// Classify a translation unit using explicit language switches, suffixes, compiler driver and standard flags.
///
/// # Parameters
/// - `file`: Source file path.
/// - `args`: Arguments for this operation; passed as separate strings.
pub fn language(file: &Path, args: &[String]) -> Result<Language> {
    let mut explicit = None;
    for (i, arg) in args.iter().enumerate() {
        let val = if arg == "-x" {
            args.get(i + 1).map(String::as_str)
        } else {
            arg.strip_prefix("-x").filter(|s| !s.is_empty())
        };
        if let Some(v) = val {
            explicit = Some(match v {
                "c" | "c-header" => Language::C,
                "c++" | "c++-header" => Language::Cpp,
                "none" => continue,
                _ => Language::Other,
            });
        }
        if arg == "/TP" || arg.starts_with("/Tp") {
            explicit = Some(Language::Cpp);
        }
        if arg == "/TC" || arg.starts_with("/Tc") {
            explicit = Some(Language::C);
        }
    }
    if let Some(v) = explicit {
        return Ok(v);
    }
    let ext = file.extension().and_then(|s| s.to_str()).unwrap_or("");
    if ["cpp", "cc", "cxx", "C", "hpp", "hh", "hxx", "ipp", "tpp"].contains(&ext) {
        return Ok(Language::Cpp);
    }
    let driver = args
        .get(compiler_driver_index(args))
        .map(|s| {
            Path::new(s)
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
        })
        .unwrap_or_default();
    if driver.contains("++")
        || args.iter().any(|s| {
            s.starts_with("-std=c++") || s.starts_with("-std=gnu++") || s.starts_with("/std:c++")
        })
    {
        return Ok(Language::Cpp);
    }
    Ok(if ext == "c" || ext == "h" {
        Language::C
    } else {
        Language::Other
    })
}
/// Load a build compilation database, resolve relative paths and canonicalize source files.
///
/// # Parameters
/// - `root`: Repository root used to resolve paths and execute commands.
/// - `build`: Build directory containing the compilation database.
pub fn entries(root: &Path, build: &str) -> Result<Vec<Entry>> {
    let mut entries: Vec<Entry> =
        serde_json::from_slice(&fs::read(root.join(build).join("compile_commands.json"))?)?;
    for e in &mut entries {
        if e.directory.is_relative() {
            e.directory = root.join(&e.directory);
        }
        if e.file.is_relative() {
            e.file = e.directory.join(&e.file);
        }
        e.file = harness_core::paths::canonicalize(&e.file)?;
        // Keep directory and file in one path form, so a symlinked checkout path such as
        // macOS /tmp compares equal to the canonical source path.
        if let Ok(directory) = harness_core::paths::canonicalize(&e.directory) {
            e.directory = directory;
        }
    }
    Ok(entries)
}
/// Select explicit files, runner-provided changed paths or the HEAD diff plus untracked files; nonexistent explicit files are errors.
///
/// # Parameters
/// - `root`: Repository root used to resolve paths and execute commands.
/// - `explicit`: Explicit file arguments; an empty slice selects automatic change discovery.
pub fn selected_files(root: &Path, explicit: &[String]) -> Result<Vec<PathBuf>> {
    let names = if !explicit.is_empty() {
        explicit.to_vec()
    } else if let Ok(path) = env::var("HARNESS_CHANGED_JSON") {
        serde_json::from_slice(&fs::read(path)?)?
    } else {
        let mut p = paths(git(root, &["diff", "--name-only", "-z", "HEAD", "--"])?);
        p.extend(paths(git(
            root,
            &["ls-files", "--others", "--exclude-standard", "-z"],
        )?));
        p
    };
    let names: BTreeSet<_> = names.into_iter().map(|s| root.join(s)).collect();
    if !explicit.is_empty() {
        for p in &names {
            if !p.is_file() {
                return Err(format!("explicit input does not exist: {}", p.display()).into());
            }
        }
    }
    Ok(names.into_iter().collect())
}
/// Return half-open changed-line ranges; new files cover all lines. Uses HARNESS_BASE or HEAD for tracked diffs.
///
/// # Parameters
/// - `root`: Repository root used to resolve paths and execute commands.
/// - `path`: Input or output path for this operation.
pub fn changed_ranges(root: &Path, path: &Path) -> Result<Vec<(usize, usize)>> {
    let rel = path
        .strip_prefix(root)?
        .to_string_lossy()
        .replace('\\', "/");
    let tracked = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["ls-files", "--error-unmatch", "--", &rel])
        .output()?
        .status
        .success();
    if !tracked {
        return Ok(vec![(1, usize::MAX)]);
    }
    let base = env::var("HARNESS_BASE").unwrap_or_else(|_| "HEAD".into());
    let patch = String::from_utf8(git(root, &["diff", "--unified=0", &base, "--", &rel])?)?;
    let re = Regex::new(r"(?m)^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")?;
    Ok(re
        .captures_iter(&patch)
        .map(|c| {
            let start = c[1].parse::<usize>().unwrap_or(0);
            let count = c
                .get(2)
                .map(|n| n.as_str().parse().unwrap_or(0))
                .unwrap_or(1);
            (start, start + count)
        })
        .collect())
}
/// Test whether an entry lies in configured production roots and outside _deps.
///
/// # Parameters
/// - `e`: Compilation database entry with its working directory.
/// - `root`: Repository root used to resolve paths and execute commands.
/// - `source_roots`: Repository-relative production roots used to filter analysis.
pub fn production(e: &Entry, root: &Path, source_roots: &[String]) -> bool {
    source_roots
        .iter()
        .any(|p| e.file.starts_with(root.join(p)))
        && !e.file.components().any(|p| p.as_os_str() == "_deps")
}
/// Choose production compilation entries and return coverage details, including sources inactive in this configuration.
///
/// A changed header (or `.h.in`) under one of `source_roots`, or a CMake file anywhere, selects
/// every production entry; other changed files select only their own entries.
///
/// # Parameters
/// - `root`: Repository root used to resolve paths and execute commands.
/// - `build`: Build directory containing the compilation database.
/// - `files`: Selected changed file paths.
/// - `all`: Select every applicable entry/profile instead of only the requested subset.
/// - `source_roots`: Repository-relative production roots used to filter analysis.
pub fn affected(
    root: &Path,
    build: &str,
    files: &[PathBuf],
    all: bool,
    source_roots: &[String],
) -> Result<(Vec<Entry>, Value)> {
    let entries: Vec<_> = entries(root, build)?
        .into_iter()
        .filter(|e| production(e, root, source_roots))
        .collect();
    // A changed header can reach production entries only from a production root; a test header
    // does not select them all. CMake files can change any entry, wherever they are.
    let broad = all
        || files.iter().any(|p| {
            ((HEADER_SUFFIXES.contains(&p.extension().and_then(|s| s.to_str()).unwrap_or(""))
                || p.to_string_lossy().ends_with(".h.in"))
                && source_roots.iter().any(|r| p.starts_with(root.join(r))))
                || p.extension().is_some_and(|s| s == "cmake")
                || p.file_name()
                    .is_some_and(|s| s == "CMakeLists.txt" || s == "CMakePresets.json")
        });
    let inactive: Vec<_> = files
        .iter()
        .filter(|p| {
            SOURCE_SUFFIXES.contains(&p.extension().and_then(|s| s.to_str()).unwrap_or(""))
                && source_roots.iter().any(|r| p.starts_with(root.join(r)))
                && !HEADER_SUFFIXES.contains(&p.extension().and_then(|s| s.to_str()).unwrap_or(""))
                && !entries.iter().any(|e| e.file == **p)
        })
        .map(|p| {
            p.strip_prefix(root)
                .unwrap_or(p)
                .to_string_lossy()
                .replace('\\', "/")
        })
        .collect();
    let selected: Vec<_> = entries
        .into_iter()
        .filter(|e| broad || files.contains(&e.file))
        .collect();
    let names: BTreeSet<_> = selected
        .iter()
        .map(|e| e.file.to_string_lossy().into_owned())
        .collect();
    let details = json!({"analyzed_translation_units":names,"compilation_entries":selected.len(),"not_covered":inactive,"header_fallback":if broad{"all production entries in this configuration"}else{"changed translation units"}});
    Ok((selected, details))
}
/// Remove compilation/output flags and add syntax-only arguments; optionally require strict C99 diagnostics.
///
/// # Parameters
/// - `e`: Compilation database entry with its working directory.
/// - `c99`: Replace standard flags with strict C99 syntax-check flags.
pub fn syntax_args(e: &Entry, c99: bool) -> Result<Vec<String>> {
    let original = e.argv()?;
    let mut out = vec![];
    let mut skip = false;
    for (i, arg) in original.iter().enumerate() {
        if skip {
            skip = false;
            continue;
        }
        if matches!(arg.as_str(), "-o" | "-MF" | "-MT" | "-MQ") {
            skip = true;
            continue;
        }
        if matches!(arg.as_str(), "-c" | "-MD" | "-MMD" | "-MP")
            || arg.starts_with("-MF")
            || arg.starts_with("-MT")
            || arg.starts_with("-MQ")
        {
            continue;
        }
        if i > 0 && !arg.starts_with('-') && {
            let joined = e.directory.join(arg);
            harness_core::paths::canonicalize(&joined).unwrap_or(joined) == e.file
        } {
            continue;
        }
        if c99 && (arg.starts_with("-std=") || arg.starts_with("-Werror")) {
            continue;
        }
        out.push(arg.clone());
    }
    if c99 {
        out.extend(
            [
                "-std=c99",
                "-pedantic-errors",
                "-Wall",
                "-Wextra",
                "-Werror",
            ]
            .map(str::to_string),
        );
    }
    out.push("-fsyntax-only".into());
    out.push(e.file.to_string_lossy().into_owned());
    Ok(out)
}

/// Find the first non-launcher, non-environment-assignment argument; return zero if none is identified.
///
/// # Parameters
/// - `args`: Arguments for this operation; passed as separate strings.
pub fn compiler_driver_index(args: &[String]) -> usize {
    args.iter()
        .position(|s| {
            let name = Path::new(s)
                .file_name()
                .unwrap_or_default()
                .to_string_lossy();
            !matches!(
                name.as_ref(),
                "ccache" | "sccache" | "distcc" | "icecc" | "env" | "ccache.exe" | "sccache.exe"
            ) && !s.contains('=')
        })
        .unwrap_or(0)
}

fn execute(root: &Path, args: &[String]) -> Result<i32> {
    if harness_core::process::CANCELLED.load(std::sync::atomic::Ordering::SeqCst) {
        return Ok(130);
    }
    let (program, args) = args.split_first().ok_or("empty command")?;
    Ok(harness_core::process::command(program, args)?
        .current_dir(root)
        .status()?
        .code()
        .unwrap_or(1))
}
/// Write structured adapter output when a report path was requested; otherwise do nothing.
///
/// # Parameters
/// - `path`: Input or output path for this operation.
/// - `value`: Structured JSON value to validate or persist.
fn write_report(path: Option<&str>, value: &Value) -> Result<()> {
    if let Some(path) = path {
        harness_core::write_json(Path::new(path), value)?;
    }
    Ok(())
}

/// Native CTest scope. Label names and suite selections belong to repository policy.
pub struct CtestOptions<'a> {
    pub build: Option<String>,
    pub report: Option<String>,
    pub timeout: u64,
    pub jobs: usize,
    pub integration: bool,
    pub integration_label: &'a str,
    pub tests: Option<String>,
    pub exclude_tests: Option<String>,
}
/// Strictly compile C entries as C99, excluding C++ rather than forcing its language.
pub fn c99(entries: Vec<Entry>) -> Result<i32> {
    let mut count = 0;
    let mut failed = false;
    for e in entries {
        if e.language()? != Language::C {
            continue;
        }
        count += 1;
        failed |= execute(&e.directory, &syntax_args(&e, true)?)? != 0;
    }
    println!("C99: {count} C compilation entries; C++ excluded");
    Ok(i32::from(failed || count == 0))
}
pub fn ctest(root: &Path, o: &CtestOptions) -> Result<i32> {
    let build = o.build.as_deref().ok_or("test requires --build")?;
    let report = PathBuf::from(o.report.as_deref().ok_or("test requires --report")?);
    let xml = report.with_extension("xml");
    // Delete prior XML before launch: a failed CTest invocation cannot reuse stale results.
    if xml.exists() {
        fs::remove_file(&xml)?;
    }
    let mut argv: Vec<String> = vec![
        "ctest".into(),
        "--test-dir".into(),
        root.join(build).to_string_lossy().into(),
        "--output-on-failure".into(),
        "--no-tests=error".into(),
        "--timeout".into(),
        o.timeout.to_string(),
        "--parallel".into(),
        o.jobs.to_string(),
        "--output-junit".into(),
        xml.to_string_lossy().into(),
        if o.integration { "-L" } else { "-LE" }.into(),
        o.integration_label.to_string(),
    ];
    if let Some(regex) = &o.tests {
        argv.push("-R".into());
        argv.push(regex.clone());
    }
    if let Some(regex) = &o.exclude_tests {
        argv.extend(["-E".into(), regex.clone()]);
    }
    let code = execute(root, &argv)?;
    match harness_core::junit::parse(&xml) {
        Ok((data, bad)) => {
            write_report(o.report.as_deref(), &data)?;
            println!("{data}");
            Ok(if code != 0 { code } else { i32::from(bad) })
        }
        Err(error) => {
            write_report(o.report.as_deref(), &json!({"error":error}))?;
            eprintln!("BLOCKED report: {error}");
            Ok(if code != 0 { code } else { 2 })
        }
    }
}
#[cfg(all(test, unix))]
mod tests {
    use super::*;
    #[test]
    /// A compilation database that reaches the source through a symlinked directory keeps one source argument.
    fn symlinked_directory_drops_the_source_argument_once() {
        let dir = tempfile::tempdir().unwrap();
        let root = harness_core::paths::canonicalize(dir.path()).unwrap();
        let real = root.join("real");
        fs::create_dir(&real).unwrap();
        fs::write(real.join("a.c"), "int a;\n").unwrap();
        let link = root.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        fs::create_dir(root.join("build")).unwrap();
        let database = serde_json::json!([{
            "directory": link,
            "file": link.join("a.c"),
            "arguments": ["cc", "-c", "a.c", "-o", "a.o"]
        }]);
        fs::write(
            root.join("build/compile_commands.json"),
            serde_json::to_vec(&database).unwrap(),
        )
        .unwrap();
        let loaded = entries(&root, "build").unwrap();
        assert_eq!(loaded[0].directory, real);
        assert_eq!(loaded[0].file, real.join("a.c"));
        let args = syntax_args(&loaded[0], false).unwrap();
        assert!(!args.iter().any(|a| a == "a.c"), "{args:?}");
        let source = real.join("a.c").to_string_lossy().into_owned();
        assert_eq!(args.iter().filter(|a| **a == source).count(), 1, "{args:?}");
    }
}
