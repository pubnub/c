//! Recovery safeguards for edits to protected source: per-edit backups, restore, a large-deletion
//! tripwire, an uncommitted-work report and whole-tree checkpoints.
//!
//! Git cannot restore uncommitted work, and one mistaken edit can delete a lot of it. These helpers
//! keep byte-exact copies in `backups` of the runtime directory (inside the Git directory) and in private refs under
//! `refs/harness/checkpoint/`. They add no trust: a caller can still delete either location.

use super::*;
use std::process::Command;

/// Count lines like `wc -l`, counting a final line that lacks a newline.
pub fn count_lines(bytes: &[u8]) -> usize {
    let newlines = bytes.iter().filter(|b| **b == b'\n').count();
    if bytes.is_empty() || bytes.last() == Some(&b'\n') {
        newlines
    } else {
        newlines + 1
    }
}

/// Whether going from `old` to `new` lines crosses the configured deletion threshold.
pub fn large_deletion(guard: &DeletionGuard, old: usize, new: usize) -> bool {
    let removed = old.saturating_sub(new);
    removed >= guard.min_lines && removed * 100 >= old * guard.percent
}

/// Directory holding the backups of one repository-relative file.
fn backup_dir(root: &Path, rel: &Path) -> PathBuf {
    let key = lower_hex(Sha256::digest(
        crate::paths::shown(rel).to_string_lossy().as_bytes(),
    ));
    crate::state::directory(root)
        .join("backups")
        .join(&key[..16])
}

/// Backup IDs of a directory, oldest first. The `path` marker file is not a backup.
fn backup_ids(dir: &Path) -> Vec<String> {
    let mut ids: Vec<String> = fs::read_dir(dir)
        .map(|entries| {
            entries
                .filter_map(|e| e.ok())
                .filter_map(|e| e.file_name().into_string().ok())
                .filter(|n| n != "path")
                .collect()
        })
        .unwrap_or_default();
    ids.sort();
    ids
}

/// Keep a byte-exact copy of `actual` before an edit. Returns the backup ID and its line count.
///
/// An unchanged file is not copied twice, so the newest backup always equals the file as it was
/// before the latest edit. Only the newest `keep_backups` copies are retained.
pub fn backup_before_edit(
    root: &Path,
    c: &Config,
    rel: &Path,
    actual: &Path,
) -> Result<Option<(String, usize)>> {
    let Ok(bytes) = fs::read(actual) else {
        return Ok(None);
    };
    let dir = backup_dir(root, rel);
    fs::create_dir_all(&dir)?;
    fs::write(
        dir.join("path"),
        crate::paths::shown(rel).to_string_lossy().as_bytes(),
    )?;
    let digest = lower_hex(Sha256::digest(&bytes));
    let tag = &digest[..12];
    let mut ids = backup_ids(&dir);
    if let Some(last) = ids.last() {
        if last.ends_with(&format!("-{tag}")) {
            return Ok(Some((last.clone(), count_lines(&bytes))));
        }
    }
    let id = format!(
        "{:020}-{tag}",
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
    );
    fs::write(dir.join(&id), &bytes)?;
    ids.push(id.clone());
    let keep = c.hooks.deletion_guard.keep_backups.max(1);
    while ids.len() > keep {
        let oldest = ids.remove(0);
        let _ = fs::remove_file(dir.join(oldest));
    }
    Ok(Some((id, count_lines(&bytes))))
}

/// Line count of the newest backup of `rel`, i.e. of the file before its latest edit.
pub fn latest_backup_lines(root: &Path, rel: &Path) -> Option<usize> {
    let dir = backup_dir(root, rel);
    let id = backup_ids(&dir).pop()?;
    fs::read(dir.join(id)).ok().map(|b| count_lines(&b))
}

/// Whether Git sees uncommitted changes (or an untracked file) at `rel`.
fn has_uncommitted(root: &Path, rel: &Path) -> bool {
    git(
        root,
        &["status", "--porcelain", "--", &rel.to_string_lossy()],
    )
    .map(|out| !out.is_empty())
    .unwrap_or(false)
}

/// Deny reason when a whole-file `Write` would drop much of a file that holds uncommitted work.
pub fn write_shrink_reason(
    root: &Path,
    c: &Config,
    rel: &Path,
    actual: &Path,
    content: &str,
) -> Option<String> {
    let old = count_lines(&fs::read(actual).ok()?);
    let new = count_lines(content.as_bytes());
    if !large_deletion(&c.hooks.deletion_guard, old, new) || !has_uncommitted(root, rel) {
        return None;
    }
    Some(format!(
        "Write would cut {} of {} lines from {}, which holds uncommitted work Git cannot restore. Use Edit for targeted changes. A backup of the current file was kept; list it with `{launcher} restore {} --list`.",
        old - new,
        old,
        crate::paths::shown(rel).display(),
        crate::paths::shown(rel).display(),
        launcher = crate::cli::launcher_label()
    ))
}

/// Warning text for the post-edit tripwire, or `None` when the edit removed little.
pub fn shrink_warning(root: &Path, c: &Config, rel: &Path, current: &Path) -> Option<String> {
    let old = latest_backup_lines(root, rel)?;
    let new = count_lines(&fs::read(current).ok()?);
    if !large_deletion(&c.hooks.deletion_guard, old, new) {
        return None;
    }
    Some(format!(
        "WARNING: {} shrank from {} to {} lines ({} removed). If that was not intended, stop and run `{launcher} restore {} --list`, then `--apply ID`, before any other change.",
        crate::paths::shown(rel).display(),
        old,
        new,
        old - new,
        crate::paths::shown(rel).display(),
        launcher = crate::cli::launcher_label()
    ))
}

/// Protected-source files with uncommitted changes or untracked content, sorted.
///
/// A worker that edits one of these files can destroy work that exists nowhere else. The
/// coordinator passes this list to the worker and relies on the checkpoint for recovery.
pub fn dirty_protected(root: &Path, c: &Config) -> Vec<String> {
    let Ok(out) = git(
        root,
        &["status", "--porcelain=v1", "-z", "--untracked-files=all"],
    ) else {
        return vec![];
    };
    let text = String::from_utf8_lossy(&out).into_owned();
    let mut parts = text.split('\0').filter(|s| !s.is_empty());
    let mut files = BTreeSet::new();
    while let Some(entry) = parts.next() {
        if entry.len() < 4 || !entry.is_char_boundary(3) {
            continue;
        }
        let (status, path) = (&entry[..2], &entry[3..]);
        if status.contains('R') || status.contains('C') {
            let _origin = parts.next();
        }
        if protected_source(Path::new(path), c) {
            files.insert(path.to_string());
        }
    }
    files.into_iter().collect()
}

/// Names become part of a ref, so keep them to a conservative alphabet.
fn clean_name(name: &str) -> Result<String> {
    if name.is_empty()
        || name.len() > 80
        || name.contains("..")
        || name.starts_with('.')
        || !name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.'))
    {
        return Err(
            "checkpoint name must be 1-80 of A-Z a-z 0-9 - _ . and not start with '.'".into(),
        );
    }
    Ok(name.to_string())
}

/// Turn a task ID into a valid checkpoint name.
pub fn name_from(id: &str) -> String {
    let cleaned: String = id
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.') {
                ch
            } else {
                '_'
            }
        })
        .take(80)
        .collect();
    cleaned.trim_start_matches('.').to_string()
}

/// Commit the whole working tree (tracked changes and untracked, non-ignored files) to a private
/// ref without touching the index, the working tree, the current branch or the stash.
///
/// Snapshots are create-only per name: an existing ref is never overwritten, so the first
/// snapshot (the `task-init` baseline) stays the pre-task copy. Recover a file with the Edit tool
/// or `restore FILE --checkpoint NAME`; the hook denies `git checkout REF -- FILE` for SDK sources.
pub fn checkpoint(root: &Path, c: &Config, name: &str) -> Result<Value> {
    let name = clean_name(name)?;
    let refname = format!("refs/harness/checkpoint/{name}");
    let exists_error = || {
        crate::blocked::Blocked::new(
            "checkpoint_exists",
            format!("checkpoint {name} exists: use a new name, or restore before re-snapshotting"),
        )
        .detail("ref", refname.clone())
        .next(["checkpoint", "--id", &format!("{name}-2")])
    };
    if git(root, &["rev-parse", "--verify", "--quiet", &refname]).is_ok() {
        return Err(exists_error().into());
    }
    fs::create_dir_all(crate::state::directory(root))?;
    let index =
        crate::state::directory(root).join(format!("checkpoint-index-{}", std::process::id()));
    let _ = fs::remove_file(&index);
    let run = |args: &[&str]| -> Result<String> {
        let out = Command::new("git")
            .arg("-C")
            .arg(root)
            .args(args)
            .env("GIT_INDEX_FILE", &index)
            .env("GIT_AUTHOR_NAME", "harness")
            .env("GIT_AUTHOR_EMAIL", "harness@localhost")
            .env("GIT_COMMITTER_NAME", "harness")
            .env("GIT_COMMITTER_EMAIL", "harness@localhost")
            .output()?;
        if !out.status.success() {
            return Err(format!(
                "git {} failed: {}",
                args.first().copied().unwrap_or(""),
                String::from_utf8_lossy(&out.stderr).trim()
            )
            .into());
        }
        Ok(String::from_utf8(out.stdout)?.trim().to_string())
    };
    let result = (|| -> Result<String> {
        let head = run(&["rev-parse", "--verify", "-q", "HEAD"]).ok();
        if head.is_some() {
            run(&["read-tree", "HEAD"])?;
        }
        run(&["add", "-A", "--", "."])?;
        let tree = run(&["write-tree"])?;
        let mut args = vec!["commit-tree", tree.as_str(), "-m", "harness checkpoint"];
        if let Some(parent) = head.as_deref() {
            args.extend(["-p", parent]);
        }
        let commit = run(&args)?;
        // The empty old value makes update-ref fail when the ref exists, which also covers a
        // concurrent writer that created it after the check above.
        run(&["update-ref", &refname, &commit, ""]).map_err(|_| exists_error())?;
        Ok(commit)
    })();
    let _ = fs::remove_file(&index);
    let commit = result?;
    Ok(json!({
        "ref": format!("refs/harness/checkpoint/{name}"),
        "commit": commit,
        "dirty_protected_files": dirty_protected(root, c),
        "restore": format!("{} restore FILE --checkpoint {name}", crate::cli::launcher_label()),
    }))
}

/// Files in `files` that lost many lines relative to `baseline`, for the reviewer handoff.
pub fn deletion_report(
    root: &Path,
    c: &Config,
    baseline: &str,
    files: &BTreeSet<String>,
) -> Vec<Value> {
    if files.is_empty() {
        return vec![];
    }
    let mut args = vec!["diff", "--numstat", baseline, "--"];
    args.extend(files.iter().map(String::as_str));
    let Ok(out) = git(root, &args) else {
        return vec![];
    };
    String::from_utf8_lossy(&out)
        .lines()
        .filter_map(|line| {
            let mut cols = line.splitn(3, '\t');
            let added = cols.next()?.parse::<usize>().ok()?;
            let deleted = cols.next()?.parse::<usize>().ok()?;
            let file = cols.next()?;
            (deleted >= c.hooks.deletion_guard.min_lines)
                .then(|| json!({"file":file,"added":added,"deleted":deleted}))
        })
        .collect()
}

/// Resolve a user-supplied file to a repository-relative path inside the checkout.
fn relative_target(root: &Path, file: &str) -> Result<PathBuf> {
    let path = Path::new(file);
    let rel = if path.is_absolute() {
        path.strip_prefix(root)
            .map_err(|_| "file is outside the checkout")?
            .to_path_buf()
    } else {
        path.to_path_buf()
    };
    if rel
        .components()
        .any(|p| !matches!(p, std::path::Component::Normal(_)))
        || rel
            .components()
            .next()
            .is_some_and(|p| p.as_os_str() == ".git")
    {
        return Err("file must be a plain path inside the checkout".into());
    }
    Ok(rel)
}

/// `restore FILE (--list | --apply ID | --checkpoint NAME)` and
/// `checkpoint [--id NAME | --list | --dirty]`.
pub fn operate(root: &Path, c: &Config, command: &str, args: &[String]) -> Result<i32> {
    if command == "checkpoint" {
        if args.iter().any(|a| a == "--list") {
            let refs = git(
                root,
                &[
                    "for-each-ref",
                    "--format=%(refname:short) %(objectname) %(creatordate:iso8601)",
                    "refs/harness/checkpoint",
                ],
            )?;
            println!(
                "{}",
                json!({"checkpoints":String::from_utf8_lossy(&refs).lines().collect::<Vec<_>>()})
            );
            return Ok(0);
        }
        if args.iter().any(|a| a == "--dirty") {
            // Read-only refresh of the dirty list: no ref, no objects, no state files.
            println!(
                "{}",
                json!({"dirty_protected_files": dirty_protected(root, c)})
            );
            return Ok(0);
        }
        let name = value(args, "--id").unwrap_or_else(|| {
            format!(
                "manual-{}",
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs())
            )
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&checkpoint(root, c, &name)?)?
        );
        return Ok(0);
    }
    let file = args
        .iter()
        .enumerate()
        .find(|(i, a)| {
            !a.starts_with("--")
                && (*i == 0 || !matches!(args[i - 1].as_str(), "--apply" | "--checkpoint"))
        })
        .map(|(_, a)| a.clone())
        .ok_or("restore requires FILE")?;
    let rel = relative_target(root, &file)?;
    let actual = root.join(&rel);
    let dir = backup_dir(root, &rel);
    let (bytes, source) = if let Some(id) = value(args, "--apply") {
        if !id.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '-') || id == "path" {
            return Err("invalid backup ID".into());
        }
        (
            fs::read(dir.join(&id)).map_err(|_| "no such backup; use --list")?,
            format!("backup {id}"),
        )
    } else if let Some(name) = value(args, "--checkpoint") {
        let name = clean_name(&name)?;
        (
            git(
                root,
                &[
                    "show",
                    &format!(
                        "refs/harness/checkpoint/{name}:{}",
                        crate::paths::shown(&rel).to_string_lossy()
                    ),
                ],
            )
            .map_err(|_| "file not found in that checkpoint; use `checkpoint --list`")?,
            format!("checkpoint {name}"),
        )
    } else if args.iter().any(|a| a == "--list") {
        let entries: Vec<Value> = backup_ids(&dir)
            .into_iter()
            .map(|id| {
                let data = fs::read(dir.join(&id)).unwrap_or_default();
                let nanos = id.split('-').next().and_then(|n| n.parse::<u128>().ok());
                json!({"id":id,"time_unix_ms":nanos.map(|n| (n / 1_000_000) as u64),"lines":count_lines(&data),"bytes":data.len()})
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(
                &json!({"file":crate::paths::shown(&rel),"backups":entries,"order":"oldest first","restore":format!("{} restore {} --apply ID",crate::cli::launcher_label(),crate::paths::shown(&rel).display())})
            )?
        );
        return Ok(0);
    } else {
        return Err("restore needs --list, --apply ID or --checkpoint NAME".into());
    };
    // Keep the current content too, so a restore can itself be undone.
    backup_before_edit(root, c, &rel, &actual)?;
    if let Some(parent) = actual.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&actual, &bytes)?;
    println!(
        "{}",
        json!({"restored":crate::paths::shown(&rel),"from":source,"lines":count_lines(&bytes),"note":"The previous content was backed up first; list it with --list."})
    );
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    /// Line counting matches `wc -l`, plus a final partial line.
    fn counts_lines_like_wc() {
        assert_eq!(count_lines(b""), 0);
        assert_eq!(count_lines(b"a\n"), 1);
        assert_eq!(count_lines(b"a\nb"), 2);
        assert_eq!(count_lines(b"\n\n"), 2);
    }

    #[test]
    /// A deletion needs both the absolute and the relative size to count as large.
    fn large_deletion_needs_lines_and_share() {
        let g = DeletionGuard::default();
        assert!(large_deletion(&g, 400, 10));
        assert!(
            !large_deletion(&g, 400, 300),
            "100 lines is below the minimum"
        );
        assert!(
            !large_deletion(&g, 5000, 4700),
            "300 lines is only 6% of the file"
        );
        assert!(!large_deletion(&g, 10, 400), "growth is never a deletion");
    }

    #[test]
    /// Task IDs become valid ref names.
    fn checkpoint_names_are_sanitized() {
        assert_eq!(name_from("GH-9.11"), "GH-9.11");
        assert_eq!(name_from("a b/c"), "a_b_c");
        assert!(clean_name("a b").is_err());
        assert!(clean_name("..x").is_err());
        assert!(clean_name("ok-1_2.3").is_ok());
    }
}
