//! Reviewer patch handoff: a diff from the task baseline to the worktree, built without
//! touching the real Git index, with a sidecar that binds the patch to the verified source.
//!
//! Reviewers have no shell, so the coordinator hands them `changes.diff`. `changes.json` records
//! the source fingerprint, sha256 and sizes; `task-review` copies the sha256 into the review and
//! `complete` rejects a review whose patch no longer matches the sidecar.

use crate::{
    evidence::{lower_hex, paths, write_json},
    Result,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

/// Sidecar file name inside the task directory.
const SIDECAR: &str = "changes.json";

/// Task directory for patch files: the directory of `task.json` when it is `<drafts root>/ID`,
/// otherwise a stable directory derived from the task hash.
pub(super) fn task_dir(root: &Path, input: &str, task_hash: &str) -> PathBuf {
    let tasks = super::documents::drafts_root(root);
    let tasks = fs::canonicalize(&tasks).unwrap_or(tasks);
    let input = fs::canonicalize(input).unwrap_or_else(|_| PathBuf::from(input));
    match input.parent() {
        Some(parent) if parent.parent() == Some(tasks.as_path()) => parent.to_path_buf(),
        _ => tasks.join(format!("adhoc-{}", &task_hash[..task_hash.len().min(12)])),
    }
}

/// Read the sidecar of a task directory; None when no patch was built.
pub(super) fn sidecar(dir: &Path) -> Option<Value> {
    fs::read(dir.join(SIDECAR))
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
}

/// sha256 of the `changes.diff` now on disk, computed with the digest `build` records in
/// `changes.json`; None when the file is missing or unreadable.
pub(super) fn disk_sha256(dir: &Path) -> Option<String> {
    fs::read(dir.join("changes.diff"))
        .ok()
        .map(|bytes| digest(&bytes))
}

/// Split group files that `changes.json` lists and whose bytes on disk no longer match.
pub(super) fn split_mismatches(side: &Value) -> Vec<String> {
    side["split"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|group| {
            let file = group["file"].as_str()?;
            let disk = fs::read(file).ok().map(|bytes| digest(&bytes));
            (disk.as_deref() != group["sha256"].as_str()).then(|| file.to_owned())
        })
        .collect()
}

/// Why the reviewer patch of a task directory cannot stand as the patch under review, or None.
///
/// A task with review scopes needs `changes.diff` and a readable `changes.json` whose sha256 is
/// the one of the diff on disk. Each entry starts with `patch missing:` and says how to rebuild it.
pub(super) fn binding_problem(dir: &Path) -> Option<String> {
    let rebuild = "run task-brief --patch";
    let json_present = dir.join(SIDECAR).exists();
    let diff_present = dir.join("changes.diff").exists();
    if !json_present && !diff_present {
        return Some(format!("patch missing: {rebuild}"));
    }
    let Some(side) = sidecar(dir) else {
        return Some(if json_present {
            format!("patch missing: changes.json is unreadable; {rebuild}")
        } else {
            format!("patch missing: changes.json is missing; {rebuild}")
        });
    };
    match disk_sha256(dir) {
        None => Some(format!("patch missing: changes.diff is missing; {rebuild}")),
        Some(disk) if side["sha256"].as_str() != Some(disk.as_str()) => Some(format!(
            "patch missing: changes.diff on disk differs from changes.json; {rebuild}"
        )),
        Some(_) => None,
    }
}

/// Every way the patch material of a task directory disagrees with a recorded review of `scope`.
/// Each entry starts with `review patch mismatch: SCOPE` and is one `missing` line of `complete`.
pub(super) fn review_problems(dir: &Path, scope: &str, review: &Value) -> Vec<String> {
    let side = sidecar(dir);
    let json_present = dir.join(SIDECAR).exists();
    let mut out = vec![];
    if json_present && side.is_none() {
        out.push(format!(
            "review patch mismatch: {scope} changes.json is unreadable; rerun task-brief --patch and re-review"
        ));
    }
    match review["patch_sha256"].as_str() {
        Some(seen) => {
            let matches = side.as_ref().is_some_and(|side| {
                side["sha256"] == json!(seen)
                    && side["source_fingerprint"] == review["source_fingerprint"]
            });
            if !matches {
                out.push(format!(
                    "review patch mismatch: {scope} reviewed patch sha256 {seen}, which differs from changes.json or its source fingerprint; rerun task-brief --patch and re-review"
                ));
            }
            let disk = disk_sha256(dir);
            let recorded = side.as_ref().and_then(|side| side["sha256"].as_str());
            if disk.as_deref() != Some(seen)
                || recorded.is_some_and(|sha| Some(sha) != disk.as_deref())
            {
                out.push(format!(
                    "review patch mismatch: {scope} changes.diff on disk has sha256 {}, which differs from the reviewed patch sha256 {seen} or changes.json; rerun task-brief --patch and re-review",
                    disk.as_deref().unwrap_or("(missing file)")
                ));
            }
        }
        None if json_present || dir.join("changes.diff").exists() => out.push(format!(
            "review patch mismatch: {scope} the review records no patch_sha256 although a patch exists in the task directory; rerun task-brief --patch and re-review"
        )),
        None => {}
    }
    if let Some(side) = &side {
        for file in split_mismatches(side) {
            out.push(format!(
                "review patch mismatch: {scope} split patch {file} on disk differs from changes.json; rerun task-brief --patch and re-review"
            ));
        }
    }
    out
}

/// Run Git against a private index file; the checkout's real index is never named.
fn run(root: &Path, index: &Path, args: &[&str]) -> Result<Vec<u8>> {
    let out = Command::new("git")
        .arg("-C")
        .arg(root)
        .env("GIT_INDEX_FILE", index)
        .args(args)
        .output()?;
    if !out.status.success() {
        return Err(format!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        )
        .into());
    }
    Ok(out.stdout)
}

/// Top-level directory of a path, or `_root` for a file at the repository root.
fn group(path: &str) -> String {
    let name = path.split_once('/').map_or("_root", |(first, _)| first);
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || "-_.".contains(c) {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn digest(bytes: &[u8]) -> String {
    lower_hex(Sha256::digest(bytes))
}

/// Everything the caller binds the patch to.
pub(super) struct Binding<'a> {
    pub baseline: &'a str,
    pub task_hash: &'a Value,
    pub plan_hash: &'a Value,
    /// Fingerprint of the fresh completion-profile record; None when none is fresh.
    pub fingerprint: Option<&'a str>,
}

/// Write `changes.diff` and `changes.json` (plus one `changes-GROUP.diff` per top-level directory
/// with `split`). Untracked, non-ignored files are included; `.harness` is excluded.
pub(super) fn build(root: &Path, dir: &Path, bind: &Binding, split: bool) -> Result<Value> {
    fs::create_dir_all(dir)?;
    let index = dir.join("review.index");
    let _ = fs::remove_file(&index);
    let pieces = (|| -> Result<Vec<(String, Vec<u8>)>> {
        run(root, &index, &["read-tree", bind.baseline])?;
        run(root, &index, &["add", "-A", "--", "."])?;
        // Harness state never belongs in a review patch, ignored or not. An exclude pathspec
        // would make `add` fail when .harness is ignored, so remove it from the private index.
        run(
            root,
            &index,
            &[
                "rm",
                "-r",
                "-q",
                "--cached",
                "--ignore-unmatch",
                "--",
                ".harness",
            ],
        )?;
        let names = paths(run(
            root,
            &index,
            &[
                "--literal-pathspecs",
                "diff",
                "--cached",
                "--name-only",
                "-z",
                "--no-renames",
                bind.baseline,
            ],
        )?);
        let mut pieces = Vec::new();
        for name in names {
            let diff = run(
                root,
                &index,
                &[
                    "--literal-pathspecs",
                    "diff",
                    "--cached",
                    "--binary",
                    "--no-color",
                    "--no-ext-diff",
                    "--no-renames",
                    bind.baseline,
                    "--",
                    &name,
                ],
            )?;
            pieces.push((name, diff));
        }
        Ok(pieces)
    })();
    let _ = fs::remove_file(&index);
    let pieces = pieces?;
    let whole: Vec<u8> = pieces.iter().flat_map(|(_, d)| d.iter().copied()).collect();
    let sha256 = digest(&whole);
    let mut written = vec![dir.join("changes.diff")];
    fs::write(&written[0], &whole)?;
    let mut groups: Vec<(String, Vec<u8>, Vec<String>)> = Vec::new();
    if split {
        for (name, diff) in &pieces {
            let key = group(name);
            match groups.iter_mut().find(|g| g.0 == key) {
                Some(entry) => {
                    entry.1.extend_from_slice(diff);
                    entry.2.push(name.clone());
                }
                None => groups.push((key, diff.clone(), vec![name.clone()])),
            }
        }
    }
    let mut parts = Vec::new();
    for (key, bytes, members) in &groups {
        let path = dir.join(format!("changes-{key}.diff"));
        fs::write(&path, bytes)?;
        parts.push(json!({"group":key,"file":path,"bytes":bytes.len(),"sha256":digest(bytes),"paths":members}));
        written.push(path);
    }
    let per_path: Vec<Value> = pieces
        .iter()
        .map(|(name, diff)| json!({"path":name,"bytes":diff.len()}))
        .collect();
    let sidecar_path = dir.join(SIDECAR);
    let sidecar = json!({"schema_version":1,"task_hash":bind.task_hash,"plan_hash":bind.plan_hash,"baseline":bind.baseline,"source_fingerprint":bind.fingerprint,"sha256":sha256,"bytes":whole.len(),"file":written[0],"paths":per_path,"split":parts});
    write_json(&sidecar_path, &sidecar)?;
    Ok(
        json!({"written":written,"sidecar":sidecar_path,"sha256":sha256,"bytes":whole.len(),"path_count":pieces.len(),"source_fingerprint":bind.fingerprint,"fresh_verification":bind.fingerprint.is_some()}),
    )
}
