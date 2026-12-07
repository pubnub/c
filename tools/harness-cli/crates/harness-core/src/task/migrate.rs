//! `task-migrate-drafts`: move task folders from `.harness/tasks` into the drafts root.
//!
//! Drafts live under the runtime directory (`<git-dir>/harness/tasks` for a repository with
//! worktree-private state). A folder left in the old checkout-local location is not read; this
//! operation moves it and rewrites each recorded approval path to the form relative to the drafts
//! root. Document digests are not touched, so a moved task keeps its approvals; the plan binds
//! the approvals block and the task.json path, so each moved task needs a new `task-plan`.

use super::documents::drafts_root;
use crate::{evidence::write_json, Result};
use serde_json::{json, Value};
use std::{
    fs,
    path::{Path, PathBuf},
};

/// Prefix an approval path carries when it was recorded relative to the checkout.
const LEGACY_PREFIX: &str = ".harness/tasks/";

/// Copy `from` into `to` recursively, for a move across filesystems.
fn copy_tree(from: &Path, to: &Path) -> Result<()> {
    fs::create_dir_all(to)?;
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let target = to.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_tree(&entry.path(), &target)?;
        } else {
            fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
}

/// Move one folder; fall back to copy and remove when a rename cannot cross filesystems.
fn move_folder(from: &Path, to: &Path) -> Result<()> {
    if let Some(parent) = to.parent() {
        fs::create_dir_all(parent)?;
    }
    if fs::rename(from, to).is_ok() {
        return Ok(());
    }
    copy_tree(from, to)?;
    fs::remove_dir_all(from)?;
    Ok(())
}

/// Rewrite `approvals.*.path` of a moved task.json to the drafts-relative form; returns the
/// stages that changed.
fn rewrite_approvals(task_json: &Path) -> Result<Vec<String>> {
    let mut doc: Value = serde_json::from_slice(&fs::read(task_json)?)?;
    let mut rewritten = vec![];
    if let Some(approvals) = doc.get_mut("approvals").and_then(Value::as_object_mut) {
        for (stage, record) in approvals.iter_mut() {
            let Some(path) = record["path"].as_str() else {
                continue;
            };
            if let Some(stripped) = path.strip_prefix(LEGACY_PREFIX) {
                record["path"] = json!(stripped);
                rewritten.push(stage.clone());
            }
        }
    }
    if !rewritten.is_empty() {
        write_json(task_json, &doc)?;
    }
    Ok(rewritten)
}

/// Move every folder of `.harness/tasks` into the drafts root. Exit 0 when nothing is left to
/// move; exit 2 (an error) before any move when a folder name already exists in the drafts root.
pub(super) fn run(root: &Path, _args: &[String]) -> Result<i32> {
    let drafts = drafts_root(root);
    let legacy = root.join(".harness/tasks");
    let same = match (fs::canonicalize(&legacy), fs::canonicalize(&drafts)) {
        (Ok(a), Ok(b)) => a == b,
        _ => legacy == drafts,
    };
    let mut folders: Vec<PathBuf> = if same {
        vec![]
    } else {
        fs::read_dir(&legacy)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
            .map(|entry| entry.path())
            .collect()
    };
    folders.sort();
    let collisions: Vec<String> = folders
        .iter()
        .filter_map(|folder| folder.file_name())
        .filter(|name| drafts.join(name).exists())
        .map(|name| name.to_string_lossy().into_owned())
        .collect();
    if !collisions.is_empty() {
        return Err(format!(
            "cannot migrate drafts: already in {}: {}; nothing was moved",
            drafts.display(),
            collisions.join(", ")
        )
        .into());
    }
    let mut moved = vec![];
    for folder in &folders {
        let Some(name) = folder.file_name() else {
            continue;
        };
        let target = drafts.join(name);
        move_folder(folder, &target)?;
        let task_json = target.join("task.json");
        let rewritten = if task_json.is_file() {
            rewrite_approvals(&task_json)?
        } else {
            vec![]
        };
        moved.push(json!({
            "id": name.to_string_lossy(),
            "from": folder,
            "to": target,
            "approvals_rewritten": rewritten,
            "next": "rerun task-plan",
        }));
    }
    if !same {
        // Leaves the directory alone when something else still lives in it.
        let _ = fs::remove_dir(&legacy);
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({"drafts_dir": drafts, "moved": moved}))?
    );
    Ok(0)
}
