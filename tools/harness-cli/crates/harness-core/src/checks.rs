//! Repository-independent index, report and maintenance checks.
use crate::*;
use std::process::Command;
fn execute(root: &Path, argv: Vec<String>) -> Result<i32> {
    let dir = crate::state::directory(root).join("commands").join(format!(
        "check-{}-{}",
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos(),
        std::process::id()
    ));
    fs::create_dir_all(&dir)?;
    let result = process::run(
        "check",
        &Stage {
            description: None,
            argv,
            needs: vec![],
            timeout_seconds: 600,
            require_env: vec![],
            env: BTreeMap::new(),
            coverage: vec![],
            report: None,
            collect: vec![],
        },
        root,
        &dir,
        1,
    );
    for line in &result.diagnostics {
        eprintln!("{line}");
    }
    println!(
        "{} check; logs={} / {}",
        result.status.to_uppercase(),
        result.stdout,
        result.stderr
    );
    Ok(if result.status == "passed" { 0 } else { 1 })
}
/// Shared maintenance checks `check ACTION` runs in every repository; `help --json` lists them as
/// `shared_checks`, so documents and tools need not copy the names.
pub const SHARED_CHECKS: [&str; 5] = ["rustfmt", "markdown", "index", "junit", "config"];

/// Prettier version `check markdown` requires when the repository policy sets none.
pub const PRETTIER_VERSION: &str = "3.6.2";

/// The prettier version `check markdown` and `doctor --tools` require: the repository policy's
/// `repository_tool.options.prettier_version`, which is the single source of the pin, else
/// [`PRETTIER_VERSION`]. The pre-commit hook pin must match it (a repository contract test).
pub fn pinned_prettier(root: &Path) -> String {
    crate::load(root)
        .ok()
        .and_then(|c| c.repository_tool)
        .and_then(|tool| {
            tool.options
                .get("prettier_version")
                .and_then(|v| v.as_str().map(str::to_owned))
        })
        .unwrap_or_else(|| PRETTIER_VERSION.to_owned())
}
/// Stable reason codes of a blocked markdown check; `check --json` reports them as `reason`.
pub const REASON_PRETTIER_MISSING: &str = "prettier-missing";
pub const REASON_PRETTIER_VERSION: &str = "prettier-version";

/// A usable prettier executable and where the lookup found it.
pub struct Prettier {
    pub program: String,
    /// `HARNESS_PRETTIER`, `PATH` or `local` (under the runtime directory).
    pub source: &'static str,
    /// Version the executable printed, or None when it did not run.
    pub version: Option<String>,
}

fn prettier_version(program: &str) -> Option<String> {
    let out = Command::new(program).arg("--version").output().ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

/// Repository-local formatter path under the resolved runtime directory.
pub fn local_prettier(root: &Path) -> PathBuf {
    let name = if cfg!(windows) {
        "prettier.cmd"
    } else {
        "prettier"
    };
    crate::state::directory(root)
        .join("tools/node_modules/.bin")
        .join(name)
}

/// The formatter executables that the `PATH` folders `dirs` and the local path `local` hold, in
/// lookup order; with `windows` true the name is `prettier.cmd`, else `prettier`.
pub fn prettier_candidates_in(dirs: &[PathBuf], windows: bool, local: &Path) -> Vec<PathBuf> {
    let name = if windows { "prettier.cmd" } else { "prettier" };
    let mut found: Vec<PathBuf> = dirs
        .iter()
        .map(|dir| dir.join(name))
        .filter(|path| path.is_file())
        .collect();
    if local.is_file() {
        found.push(local.to_path_buf());
    }
    found
}

/// Candidates in lookup order: `HARNESS_PRETTIER`, `prettier` on PATH, then the repository-local
/// install under the resolved runtime directory. The first candidate that exists is
/// the one used, so an explicit environment choice is never silently replaced.
pub fn prettier_candidates(root: &Path) -> Vec<(String, &'static str)> {
    let mut found = vec![];
    if let Some(explicit) = env::var_os("HARNESS_PRETTIER").filter(|v| !v.is_empty()) {
        found.push((explicit.to_string_lossy().into_owned(), "HARNESS_PRETTIER"));
    }
    let dirs: Vec<PathBuf> = env::split_paths(&env::var_os("PATH").unwrap_or_default()).collect();
    let local = local_prettier(root);
    let mut on_path = false;
    for path in prettier_candidates_in(&dirs, cfg!(windows), &local) {
        if path == local {
            found.push((local.to_string_lossy().into_owned(), "local"));
        } else if !on_path {
            on_path = true;
            let name = if cfg!(windows) {
                "prettier.cmd"
            } else {
                "prettier"
            };
            found.push((name.to_owned(), "PATH"));
        }
    }
    found
}

/// Find prettier for `pinned`. Blocked errors start with a stable `[reason]` code that
/// `check --json` turns into the envelope's `reason`.
pub fn locate_prettier(root: &Path, pinned: &str) -> Result<Prettier> {
    let local = local_prettier(root);
    let lookup = format!("HARNESS_PRETTIER, then PATH, then {}", local.display());
    let Some((program, source)) = prettier_candidates(root).into_iter().next() else {
        return Err(format!(
            "[{REASON_PRETTIER_MISSING}] markdown requires prettier {pinned}, which was not found (lookup order: {lookup}). Run {} doctor --tools or install it; no implicit install (the engineer may set HARNESS_PRETTIER in their own terminal)",
            launcher_label()
        )
        .into());
    };
    let version = prettier_version(&program);
    if version.as_deref() != Some(pinned) {
        let reason = if version.is_some() {
            REASON_PRETTIER_VERSION
        } else {
            REASON_PRETTIER_MISSING
        };
        return Err(format!(
            "[{reason}] markdown requires prettier {pinned}, but {source} ({program}) {} (lookup order: {lookup}); no implicit install",
            match &version {
                Some(v) => format!("reports {v}"),
                None => "did not run".to_owned(),
            }
        )
        .into());
    }
    Ok(Prettier {
        program,
        source,
        version,
    })
}

/// Shared check arguments, also consumed by JSON discovery.
pub fn maintenance_options(action: &str) -> Option<&'static [&'static str]> {
    match action {
        "rustfmt" => Some(&["--write", "--manifest-path"]),
        "markdown" => Some(&["--write", "--file"]),
        "index" | "junit" => Some(&[]),
        "config" => Some(&["--json"]),
        _ => None,
    }
}
/// Check the staged snapshot against the worktree and configured source/control paths.
pub fn index(root: &Path, roots: &[String]) -> Result<i32> {
    if !Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["diff", "--quiet", "--"])
        .status()?
        .success()
    {
        return Err("unstaged tracked changes exist; stage the intended snapshot or stash them before commit verification".into());
    }
    let mut prefixes = roots.to_vec();
    prefixes.extend(["tests".into(), "tools".into()]);
    let config = load(root)?;
    prefixes.extend(config.hooks.protected_prefixes);
    prefixes.extend(config.hooks.control_paths);
    let names = config.hooks.protected_names;
    let policy = policy_path(root);
    let policy = policy
        .strip_prefix(root)
        .unwrap_or(&policy)
        .to_string_lossy();
    let untracked = paths(git(
        root,
        &["ls-files", "--others", "--exclude-standard", "-z"],
    )?);
    let unsafe_inputs: Vec<_> = untracked
        .into_iter()
        .filter(|p| {
            !ignored(p)
                && (p == policy.as_ref()
                    || names
                        .iter()
                        .any(|n| Path::new(p).file_name().is_some_and(|v| v == n.as_str()))
                    || prefixes
                        .iter()
                        .any(|x| p == x || p.starts_with(&format!("{}/", x.trim_end_matches('/')))))
        })
        .collect();
    if !unsafe_inputs.is_empty() {
        return Err(format!(
            "untracked source/build/policy inputs could contaminate staged verification: {}",
            unsafe_inputs.join(", ")
        )
        .into());
    }
    println!("PASS index: staged content matches tracked worktree; no untracked build inputs");
    Ok(0)
}
/// Return None for language/project checks, otherwise execute the shared check implementation.
pub fn dispatch(root: &Path, args: &[String], roots: &[String]) -> Option<Result<i32>> {
    let action = args.first()?.as_str();
    if !["index", "junit", "rustfmt", "markdown"].contains(&action) {
        return None;
    }
    Some((|| {
        if action == "index" {
            if args.len() != 1 {
                return Err("index takes no arguments".into());
            }
            return index(root, roots);
        }
        if action == "junit" {
            if args.len() != 2 {
                return Err("junit requires exactly one report path".into());
            }
            let (v, bad) = junit::parse(&root.join(&args[1]))?;
            println!("{v}");
            return Ok(i32::from(bad));
        }
        let mut files = vec![];
        let mut write = false;
        let mut manifest = None;
        let mut i = 1;
        while i < args.len() {
            if !maintenance_options(action)
                .unwrap_or(&[])
                .contains(&args[i].as_str())
            {
                return Err(format!("unsupported check argument {}", args[i]).into());
            }
            match args[i].as_str() {
                "--write" if !write => write = true,
                "--file" if action == "markdown" => {
                    i += 1;
                    files.push(args.get(i).ok_or("missing --file")?.clone());
                }
                "--manifest-path" if action == "rustfmt" && manifest.is_none() => {
                    i += 1;
                    manifest = Some(args.get(i).ok_or("missing --manifest-path")?.clone());
                }
                _ => return Err(format!("unsupported check argument {}", args[i]).into()),
            }
            i += 1;
        }
        if action == "rustfmt" {
            let m = manifest.ok_or(
                "check rustfmt requires --manifest-path FILE; the engine does not assume a repository layout",
            )?;
            let mut a = vec![
                "cargo".into(),
                "fmt".into(),
                "--all".into(),
                "--manifest-path".into(),
                root.join(m).to_string_lossy().into(),
            ];
            if !write {
                a.push("--check".into());
            }
            return execute(root, a);
        }
        if files.is_empty() {
            return Err(
                "markdown requires explicit --file paths to avoid unrelated reformatting".into(),
            );
        }
        let found = locate_prettier(root, &pinned_prettier(root))?;
        let mut a = vec![
            found.program,
            if write {
                "--write".into()
            } else {
                "--check".into()
            },
        ];
        for name in files {
            let path = crate::paths::canonicalize(root.join(name))?;
            if !path.starts_with(root)
                || !path.is_file()
                || path.extension().is_none_or(|e| e != "md")
            {
                return Err("markdown file must be an existing repository .md file".into());
            }
            a.push(path.to_string_lossy().into());
        }
        execute(root, a)
    })())
}
