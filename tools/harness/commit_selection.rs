//! Commit selection record: proof that the entries for the staged file set were chosen.
//!
//! Why: the commit gate must refuse a `git commit` whose message was not drafted for exactly the
//! files being committed. `record` stores a digest of the staged set in the runtime directory;
//! `verify` recomputes it. Any change to a staged path, mode or content makes the record stale.
//! The skill name and denial text are SDK policy and stay out of the shared engine.
use harness_core::*;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{path::Path, process::Command};

const RECORD_FILE: &str = "commit-selection.json";

/// Digest of the exact staged set: paths, modes and blob ids from `git diff --cached --raw`.
fn staged_digest(root: &Path) -> Result<(String, usize)> {
    let out = Command::new("git")
        .arg("-C")
        .arg(root)
        .args([
            "diff",
            "--cached",
            "--raw",
            "-z",
            "--no-abbrev",
            "--no-renames",
        ])
        .output()?;
    if !out.status.success() {
        return Err(format!(
            "git diff --cached failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )
        .into());
    }
    let files = out
        .stdout
        .split(|b| *b == 0)
        .filter(|s| s.starts_with(b":"))
        .count();
    let mut hash = Sha256::new();
    hash.update(&out.stdout);
    Ok((format!("{:x}", hash.finalize()), files))
}

fn record_path(root: &Path) -> std::path::PathBuf {
    state::directory(root).join(RECORD_FILE)
}

/// Write the record for the current staged set. Refuses an empty set: nothing to commit.
pub fn record(root: &Path) -> Result<i32> {
    let (digest, files) = staged_digest(root)?;
    if files == 0 {
        eprintln!("BLOCKED: no staged files; stage the change before recording a selection");
        return Ok(1);
    }
    let path = record_path(root);
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(
        &path,
        serde_json::to_vec_pretty(&json!({"version":1,"staged_digest":digest,"files":files}))?,
    )?;
    println!("{}", json!({"status":"recorded","files":files}));
    Ok(0)
}

/// Compare the record with the staged set: `ok`, `stale` or `missing`. Non-ok exits 1.
pub fn verify(root: &Path) -> Result<i32> {
    let (digest, _) = staged_digest(root)?;
    let status = match std::fs::read(record_path(root)) {
        Err(_) => "missing",
        Ok(bytes) => match serde_json::from_slice::<serde_json::Value>(&bytes) {
            Ok(v) if v["staged_digest"] == digest.as_str() => "ok",
            Ok(_) => "stale",
            Err(_) => "missing",
        },
    };
    println!("{}", json!({"status":status}));
    Ok(if status == "ok" { 0 } else { 1 })
}

/// Dispatch `commit-selection record|verify [--json]`.
pub fn dispatch(root: &Path, args: &[String]) -> Result<i32> {
    match args.first().map(String::as_str) {
        Some("record") => record(root),
        Some("verify") => verify(root),
        _ => Err("commit-selection requires record or verify".into()),
    }
}
