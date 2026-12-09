//! `task-waive` and the contract-gate state the pre-tool hook reads.
//!
//! A waiver records the engineer's decision text and the paths it opens. It lives in the harness
//! state directory beside the other runtime records, never under the task drafts that agents may
//! write, and the hook denies Edit, Write and shell redirects into that directory. Without a
//! `hooks.contract_gate` policy the command records nothing and the gate does not exist.

use super::status::{archived_ids, drafts};
use crate::{
    cli::value,
    evidence::{lower_hex, write_json},
    model::Config,
    Result,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
};

/// Directory holding one `<task id>.json` waiver record per task.
pub fn waiver_dir(root: &Path) -> PathBuf {
    crate::state::directory(root).join("waivers")
}

/// Whether a draft or the active task of this checkout is at `ready`.
///
/// Archived drafts never count. The active task counts while its task folder name is not in the
/// shared completion history.
pub fn contract_ready(root: &Path) -> bool {
    if drafts(root)
        .iter()
        .any(|draft| !draft.archived && draft.stage == "ready")
    {
        return true;
    }
    let Some(active) = fs::read(crate::state::directory(root).join("active-task.json"))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
    else {
        return false;
    };
    let here = fs::canonicalize(root).ok();
    let stored = active["checkout"].as_str().map(PathBuf::from);
    if stored.and_then(|path| fs::canonicalize(path).ok()) != here {
        return false;
    }
    let id = active["input"]
        .as_str()
        .map(Path::new)
        .and_then(Path::parent)
        .and_then(Path::file_name)
        .and_then(|name| name.to_str());
    id.is_some_and(|id| !archived_ids(root).iter().any(|archived| archived == id))
}

/// Paths listed by every waiver whose task is not archived. A non-empty result also means that
/// implementation dispatch is waived.
pub fn active_paths(root: &Path) -> Vec<String> {
    let archived = archived_ids(root);
    let mut paths = Vec::new();
    for entry in fs::read_dir(waiver_dir(root))
        .into_iter()
        .flatten()
        .flatten()
    {
        let Some(record) = fs::read(entry.path())
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        else {
            continue;
        };
        let task = record["task"].as_str().unwrap_or("");
        if task.is_empty() || archived.iter().any(|id| id == task) {
            continue;
        }
        paths.extend(
            record["paths"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|path| path.as_str().map(str::to_owned)),
        );
    }
    paths
}

/// Record or revoke a waiver. `args`: `--task ID --decision TEXT --path P [--path P ...]`, or
/// `--task ID --revoke`.
///
/// Errors (exit 2): missing or unsafe task id, empty decision, no path or an empty path. With no
/// `hooks.contract_gate` policy nothing is validated or written and the command exits 0.
pub(super) fn run(root: &Path, c: &Config, args: &[String]) -> Result<i32> {
    if c.hooks.contract_gate.is_none() {
        println!(
            "{}",
            json!({"waived":false,"inert":true,"reason":"no hooks.contract_gate policy"})
        );
        return Ok(0);
    }
    let task = value(args, "--task").ok_or("task-waive requires --task ID")?;
    let safe = !task.is_empty()
        && !task.starts_with('.')
        && task
            .chars()
            .all(|x| x.is_ascii_alphanumeric() || matches!(x, '-' | '_' | '.'));
    if !safe {
        return Err("--task must be a task folder name".into());
    }
    let file = waiver_dir(root).join(format!("{task}.json"));
    if args.iter().any(|arg| arg == "--revoke") {
        let removed = fs::remove_file(&file).is_ok();
        println!("{}", json!({"task":task,"waived":false,"revoked":removed}));
        return Ok(0);
    }
    let decision = value(args, "--decision").unwrap_or_default();
    if decision.trim().is_empty() {
        return Err("--decision must state the engineer's decision".into());
    }
    let paths: Vec<String> = args
        .windows(2)
        .filter(|pair| pair[0] == "--path")
        .map(|pair| pair[1].trim().replace('\\', "/"))
        .map(|path| path.strip_prefix("./").unwrap_or(&path).to_owned())
        .collect();
    let unusable = |path: &String| path.is_empty() || path.starts_with('/');
    if paths.is_empty() || paths.iter().any(unusable) {
        return Err("--path is required and must be a repository-relative path".into());
    }
    let record = json!({
        "task": task,
        "decision": decision,
        "paths": paths,
        "decision_sha256": lower_hex(Sha256::digest(decision.as_bytes())),
    });
    fs::create_dir_all(waiver_dir(root))?;
    write_json(&file, &record)?;
    println!(
        "{}",
        json!({"task":task,"waived":true,"paths":paths,"record":file})
    );
    Ok(0)
}
