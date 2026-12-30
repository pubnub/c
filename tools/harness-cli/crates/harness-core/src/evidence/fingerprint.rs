//! Source identity, Git input selection and baseline resolution.
//!
//! `fingerprint(root, policy)` binds freshness to source bytes, policy fragments, selected
//! environment/tool metadata and this runner. It is not a hermetic build attestation.
//! `changed(root, Some("HEAD"), false)` supplies a sorted worktree input scope.

use crate::{
    config::{policy_path, policy_sources},
    model::Config,
    Result,
};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    env,
    fs::{self, File},
    io::Read,
    path::Path,
    process::Command,
    time::UNIX_EPOCH,
};

/// Encode bytes as lowercase hexadecimal without relying on digest formatting traits.
///
/// # Parameters
/// - `bytes`: Bytes to encode or decode.
///
/// # Example
/// ```text
/// assert_eq!(lower_hex([0x00, 0xff]), "00ff");
/// ```
pub fn lower_hex(bytes: impl AsRef<[u8]>) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let bytes = bytes.as_ref();
    let mut output = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

/// Run Git in the selected checkout and return raw stdout; reject unsuccessful commands.
///
/// # Parameters
/// - `root`: Repository root used to resolve paths and execute commands.
/// - `args`: Arguments for this operation; passed as separate strings.
pub fn git(root: &Path, args: &[&str]) -> Result<Vec<u8>> {
    let out = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .output()?;
    if !out.status.success() {
        return Err(format!(
            "git {} failed (check repository and baseline)",
            args.join(" ")
        )
        .into());
    }
    Ok(out.stdout)
}

/// Decode NUL-separated Git paths without splitting filenames containing whitespace.
///
/// # Parameters
/// - `bytes`: Bytes to encode or decode.
pub fn paths(bytes: Vec<u8>) -> Vec<String> {
    bytes
        .split(|b| *b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect()
}

/// Identify runner outputs and personal files excluded from source fingerprints.
///
/// # Parameters
/// - `path`: Input or output path for this operation.
pub fn ignored(path: &str) -> bool {
    path.contains("/target/")
        || path.contains("/agent-memory/")
        || crate::extensions::client().ignored(path)
        || path.ends_with(".pyc")
        || path.contains("/__pycache__/")
}

/// Hash tracked/non-ignored inputs, configured environment, tool metadata and runner bytes. This is freshness evidence, not a hermetic build attestation.
///
/// # Parameters
/// - `root`: Repository root used to resolve paths and execute commands.
/// - `config`: Loaded repository policy.
pub fn fingerprint(root: &Path, config: &Config) -> Result<String> {
    let mut hash = Sha256::new();
    hash.update(b"harness-v3\0");
    for (name, digest) in fingerprint_parts(root, config)? {
        hash.update(name.as_bytes());
        hash.update([0]);
        hash.update(digest.as_bytes());
        hash.update([0]);
    }
    Ok(lower_hex(hash.finalize()))
}

/// Digest of each named part of the source fingerprint (part name to hex SHA-256), so a change
/// can be traced to the part that moved without exposing any value. The client adapter takes no
/// part. Parts: `policy`, `platform`, `env:KEY`, `tool:NAME`, `binary` and `tree`.
///
/// # Parameters
/// - `root`: Repository root used to resolve paths and execute commands.
/// - `config`: Loaded repository policy.
pub fn fingerprint_parts(root: &Path, config: &Config) -> Result<BTreeMap<String, String>> {
    let mut parts = BTreeMap::new();
    let mut names = paths(git(
        root,
        &[
            "ls-files",
            "--cached",
            "--others",
            "--exclude-standard",
            "-z",
        ],
    )?);
    if let Some(repo) = crate::extensions::repository() {
        names.extend(repo.extra_inputs(root));
    }
    names.extend(config.fingerprint_files.iter().cloned());
    names.sort();
    names.dedup();
    let mut hash = Sha256::new();
    crate::repository_tool::fingerprint(&mut hash)?;
    hash.update(
        crate::extensions::repository()
            .map(|r| r.name())
            .unwrap_or("none")
            .as_bytes(),
    );
    hash.update([0]);
    let policy = policy_path(root);
    hash.update(policy.to_string_lossy().as_bytes());
    hash.update(fs::read(policy)?);
    for path in policy_sources(root)? {
        hash.update(path.to_string_lossy().as_bytes());
        hash.update(fs::read(path)?);
    }
    parts.insert("policy".to_string(), lower_hex(hash.finalize()));
    let mut hash = Sha256::new();
    hash.update(env::consts::OS);
    hash.update(env::consts::ARCH);
    parts.insert("platform".to_string(), lower_hex(hash.finalize()));
    for key in &config.fingerprint_env {
        let mut hash = Sha256::new();
        hash.update(key.as_bytes());
        hash.update([0]);
        hash.update(env::var(key).unwrap_or_default().as_bytes());
        hash.update([0]);
        parts.insert(format!("env:{key}"), lower_hex(hash.finalize()));
    }
    // Detect replaced tools without running expensive version commands at every hook.
    for tool in &config.fingerprint_tools {
        let mut hash = Sha256::new();
        hash.update(tool.as_bytes());
        let selected = config.adapter_tools.get(tool).unwrap_or(tool);
        let p = Path::new(selected);
        let resolved = if p.is_absolute() {
            Some(p.to_path_buf())
        } else if p.components().count() > 1 {
            Some(root.join(p))
        } else {
            env::split_paths(&env::var_os("PATH").unwrap_or_default())
                .map(|p| p.join(selected))
                .find(|p| p.is_file())
        };
        if let Some(path) = resolved {
            hash.update(path.to_string_lossy().as_bytes());
            if let Ok(meta) = fs::metadata(&path) {
                hash.update(meta.len().to_le_bytes());
                if let Ok(time) = meta.modified() {
                    if let Ok(d) = time.duration_since(UNIX_EPOCH) {
                        hash.update(d.as_nanos().to_le_bytes());
                    }
                }
            }
        } else {
            hash.update(b"unavailable");
        }
        parts.insert(format!("tool:{tool}"), lower_hex(hash.finalize()));
    }
    // Bind evidence to the runner executable; rebuilding invalidates old records.
    let mut hash = Sha256::new();
    if let Ok(exe) = env::current_exe() {
        if let Ok(bytes) = fs::read(exe) {
            hash.update(bytes);
        }
    }
    parts.insert("binary".to_string(), lower_hex(hash.finalize()));
    let mut hash = Sha256::new();
    for name in names.into_iter().filter(|p| !ignored(p)) {
        hash.update(name.as_bytes());
        hash.update([0]);
        let path = root.join(&name);
        if let Ok(meta) = fs::symlink_metadata(&path) {
            if meta.file_type().is_symlink() {
                hash.update(b"symlink");
                hash.update(fs::read_link(&path)?.to_string_lossy().as_bytes());
                if fs::metadata(&path)?.is_dir() {
                    return Err(format!(
                        "directory symlink input needs explicit materialization: {name}"
                    )
                    .into());
                }
                hash.update(fs::read(&path)?);
            } else if meta.is_file() {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    hash.update((meta.permissions().mode() & 0o111).to_le_bytes());
                }
                let mut file = File::open(path)?;
                let mut buffer = [0u8; 65536];
                loop {
                    let n = file.read(&mut buffer)?;
                    if n == 0 {
                        break;
                    }
                    hash.update(&buffer[..n]);
                }
            }
        } else {
            hash.update(b"missing");
        }
        hash.update([0]);
    }
    parts.insert("tree".to_string(), lower_hex(hash.finalize()));
    Ok(parts)
}

/// Hash of the working tree alone: the tracked and untracked non-ignored paths of
/// `ls-files --cached --others --exclude-standard`, minus [`ignored`] paths, sorted, each as its
/// name, a NUL byte and its bytes. A listed file that is missing hashes as `missing`, a symbolic
/// link as its target text. Nothing else enters: not the policy, the environment or the running
/// binary, so two different programs that see the same tree compute the same value. Red evidence
/// binds a run to the tree with it (`tree_before` and `tree_after`).
pub fn tree_state(root: &Path) -> Result<String> {
    let mut names = paths(git(
        root,
        &[
            "ls-files",
            "--cached",
            "--others",
            "--exclude-standard",
            "-z",
        ],
    )?);
    names.retain(|p| !ignored(p));
    names.sort();
    names.dedup();
    let mut hash = Sha256::new();
    hash.update(b"tree-state-v1\0");
    for name in names {
        hash.update(name.as_bytes());
        hash.update([0]);
        let path = root.join(&name);
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                hash.update(fs::read_link(&path)?.to_string_lossy().as_bytes());
            }
            Ok(meta) if meta.is_file() => hash.update(fs::read(&path)?),
            Ok(_) => {}
            Err(_) => hash.update(b"missing"),
        }
        hash.update([0]);
    }
    Ok(lower_hex(hash.finalize()))
}

/// List sorted, unique changed paths for the baseline or index; include untracked inputs in worktree mode.
///
/// # Parameters
/// - `root`: Repository root used to resolve paths and execute commands.
/// - `since`: Optional Git baseline; None selects HEAD.
/// - `staged`: Use index path selection rather than worktree change selection.
pub fn changed(root: &Path, since: Option<&str>, staged: bool) -> Result<Vec<String>> {
    let bytes = if staged {
        git(
            root,
            &[
                "diff",
                "--cached",
                "--name-only",
                "--no-renames",
                "--diff-filter=ACMRD",
                "-z",
            ],
        )?
    } else {
        git(
            root,
            &[
                "diff",
                "--name-only",
                "--no-renames",
                "--diff-filter=ACMRD",
                "-z",
                since.unwrap_or("HEAD"),
                "--",
            ],
        )?
    };
    let mut files = paths(bytes);
    if !staged {
        let base = since.unwrap_or("HEAD");
        // An untracked file whose bytes equal the baseline's copy was not changed by the task
        // (it was untracked before the task began); it is no change relative to the baseline.
        let unchanged_untracked = |path: &str| {
            git(root, &["rev-parse", "--verify", &format!("{base}:{path}")])
                .ok()
                .is_some_and(|in_base| {
                    git(root, &["hash-object", "--no-filters", "--", path]).ok() == Some(in_base)
                })
        };
        files.extend(
            paths(git(
                root,
                &["ls-files", "--others", "--exclude-standard", "-z"],
            )?)
            .into_iter()
            .filter(|path| !unchanged_untracked(path)),
        );
    }
    files.retain(|p| !ignored(p));
    files.sort();
    files.dedup();
    Ok(files)
}

/// Resolve an explicit baseline or HEAD to a commit; never silently substitute an invalid reference.
///
/// # Parameters
/// - `root`: Repository root used to resolve paths and execute commands.
/// - `since`: Optional Git baseline; None selects HEAD.
pub fn base_commit(root: &Path, since: Option<&str>) -> Result<String> {
    let reference = since.unwrap_or("HEAD");
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args([
            "rev-parse",
            "--verify",
            "--end-of-options",
            &format!("{reference}^{{commit}}"),
        ])
        .output()?;
    if !output.status.success() {
        let hint = if since.is_some() {
            "The supplied --since reference does not resolve to a commit. Check the ref or fetch the required history; it will not be replaced silently."
        } else {
            "No default baseline could be resolved: HEAD normally selects the current checkout's latest commit, including detached HEAD. Check this directory's Git metadata, whether an initial commit exists, and whether GIT_DIR/GIT_WORK_TREE redirect Git. An extracted archive may lack usable Git history. Run in your original clone, or explicitly establish an initial snapshot commit for a new repository."
        };
        return Err(format!(
            "cannot resolve verification baseline {reference:?} in {}. {hint} Git: {}",
            root.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        )
        .into());
    }
    Ok(String::from_utf8(output.stdout)?.trim().into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_git(root: &Path, args: &[&str]) {
        assert!(Command::new("git")
            .arg("-C")
            .arg(root)
            .args(args)
            .status()
            .unwrap()
            .success());
    }

    #[test]
    fn tree_state_ignores_the_binary_and_ignored_files() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        run_git(root, &["init", "-q"]);
        fs::write(root.join(".gitignore"), "build/\n").unwrap();
        fs::write(root.join("a.c"), "int a;\n").unwrap();
        run_git(root, &["add", "."]);
        let first = tree_state(root).unwrap();
        assert_eq!(first.len(), 64, "{first}");
        fs::create_dir_all(root.join("build")).unwrap();
        fs::write(root.join("build/out.o"), "object").unwrap();
        assert_eq!(tree_state(root).unwrap(), first);
        fs::write(root.join("a.c"), "int a = 1;\n").unwrap();
        assert_ne!(tree_state(root).unwrap(), first);
    }
}
