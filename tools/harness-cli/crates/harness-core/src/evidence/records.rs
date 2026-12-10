//! Atomic report storage and verification-record selection.
//!
//! `fresh_record(root, policy, "phase", Some("HEAD"), false)` checks source identity,
//! baseline coverage and required stages; newer failures invalidate older passing records.

use super::fingerprint::{base_commit, fingerprint};
use crate::{
    config::select,
    model::{Config, Record},
    Result,
};
use std::{
    collections::BTreeMap,
    fs,
    path::Path,
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

/// Serialize JSON to a sibling temporary file and rename it over the destination.
///
/// # Parameters
/// - `path`: Input or output path for this operation.
/// - `value`: Structured JSON value to validate or persist.
pub fn write_json(path: &Path, value: &impl serde::Serialize) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!(
        "{}.{}.tmp",
        std::process::id(),
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
    ));
    fs::write(&tmp, serde_json::to_vec_pretty(value)?)?;
    fs::rename(tmp, path)?;
    Ok(())
}

/// Read the last run pointer and deserialize its verification record; validate the pointer before joining paths.
///
/// # Parameters
/// - `root`: Repository root used to resolve paths and execute commands.
pub fn latest(root: &Path) -> Result<Record> {
    let id = fs::read_to_string(crate::state::directory(root).join("latest"))?;
    if !id
        .trim()
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-')
    {
        return Err("invalid run id".into());
    }
    Ok(serde_json::from_slice(&fs::read(
        crate::state::directory(root)
            .join("runs")
            .join(id.trim())
            .join("verify.json"),
    )?)?)
}

/// Newest recorded run of exactly this profile, whatever its verdict: `(run_id, status)`.
///
/// A record is a finished run (`verify.json` exists); a run still in progress has none. Focused
/// `--tests` runs are recorded under another profile name and never match here.
///
/// # Parameters
/// - `root`: Repository root used to resolve paths and execute commands.
/// - `profile`: Configured profile name.
pub fn profile_last_run(root: &Path, profile: &str) -> Option<(String, String)> {
    let read = |dir: &Path| -> Option<(String, String)> {
        let record: crate::model::Record =
            serde_json::from_slice(&fs::read(dir.join("verify.json")).ok()?).ok()?;
        (record.profile == profile).then_some((record.run_id, record.status))
    };
    let runs = crate::state::directory(root).join("runs");
    // `verify` writes one pointer per profile when a run finishes, so the common case is one file
    // read, never a read of every run record.
    if safe_name(profile) {
        let pointer = crate::state::directory(root)
            .join("latest-profile")
            .join(profile);
        if let Ok(id) = fs::read_to_string(pointer) {
            return safe_name(id.trim())
                .then(|| read(&runs.join(id.trim())))
                .flatten();
        }
    }
    // No pointer yet (runs recorded before pointers existed) or a name that is no file name:
    // scan only the newest runs, never the whole history.
    let mut dirs: Vec<_> = fs::read_dir(&runs)
        .ok()?
        .filter_map(std::result::Result::ok)
        .map(|e| e.path())
        .collect();
    dirs.sort();
    dirs.reverse();
    dirs.into_iter().take(50).find_map(|dir| read(&dir))
}

/// A name that is safe to use as one file name under the runtime directory.
fn safe_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// Record that `run_id` is the newest finished run of `profile`; best effort, see [`profile_last_run`].
///
/// # Parameters
/// - `root`: Repository root used to resolve paths.
/// - `profile`: Configured profile name; a name that is not a safe file name is skipped.
/// - `run_id`: The run that just finished.
pub fn note_profile_run(root: &Path, profile: &str, run_id: &str) {
    if !safe_name(profile) {
        return;
    }
    let dir = crate::state::directory(root).join("latest-profile");
    if fs::create_dir_all(&dir).is_ok() {
        let tmp = dir.join(format!("{profile}.{}.tmp", std::process::id()));
        if fs::write(&tmp, run_id).is_ok() {
            let _ = fs::rename(tmp, dir.join(profile));
        }
    }
}

/// Check staged-mode equality and whether recorded analysis starts at the requested base or an ancestor.
///
/// # Parameters
/// - `root`: Repository root used to resolve paths and execute commands.
/// - `record`: Verification record whose identity and scope are being checked.
/// - `requested`: Resolved commit for the requested analysis baseline.
/// - `staged`: Use index path selection rather than worktree change selection.
pub fn scope_covers(root: &Path, record: &Record, requested: &str, staged: bool) -> bool {
    record.staged == staged
        && (record.base_commit == requested
            || Command::new("git")
                .arg("-C")
                .arg(root)
                .args([
                    "merge-base",
                    "--is-ancestor",
                    &record.base_commit,
                    requested,
                ])
                .output()
                .is_ok_and(|s| s.status.success()))
}

/// Find a complete passing record for current inputs and scope. Newer failures of required stages supersede older passes.
///
/// # Parameters
/// - `root`: Repository root used to resolve paths and execute commands.
/// - `c`: Loaded repository policy.
/// - `profile`: Configured profile name.
/// - `since`: Optional Git baseline; None selects HEAD.
/// - `staged`: Use index path selection rather than worktree change selection.
pub fn fresh_record(
    root: &Path,
    c: &Config,
    profile: &str,
    since: Option<&str>,
    staged: bool,
) -> Result<Option<Record>> {
    let required = select(c, profile)?;
    let requested_base = base_commit(root, since)?;
    let hash = fingerprint(root, c)?;
    let mut dirs: Vec<_> = match fs::read_dir(crate::state::directory(root).join("runs")) {
        Ok(entries) => entries
            .filter_map(std::result::Result::ok)
            .map(|e| e.path())
            .collect(),
        Err(_) => return Ok(None),
    };
    dirs.sort();
    dirs.reverse();
    let mut newest: BTreeMap<String, bool> = BTreeMap::new();
    for dir in dirs {
        let Ok(bytes) = fs::read(dir.join("verify.json")) else {
            continue;
        };
        let Ok(record) = serde_json::from_slice::<Record>(&bytes) else {
            continue;
        };
        // Evidence from a binary older than the harness sources is never current.
        if record.fingerprint != hash || record.stale_binary {
            continue;
        }
        let covers = scope_covers(root, &record, &requested_base, staged);
        for stage in &record.stages {
            if required.contains(&stage.id) && (!stage.non_failing() || covers) {
                newest.entry(stage.id.clone()).or_insert(
                    stage.non_failing()
                        && record.after_fingerprint == hash
                        && record.status != "stale",
                );
            }
        }
        if newest.values().any(|passed| !*passed) {
            return Ok(None);
        }
        if covers
            && record.status == "passed"
            && record.after_fingerprint == hash
            && required.iter().all(|id| {
                record.stages.iter().any(|s| {
                    s.id == *id
                        && s.non_failing()
                        && s.details["focused"] != serde_json::json!(true)
                })
            })
        {
            return Ok(Some(record));
        }
    }
    Ok(None)
}

/// Report whether a current passing record covers the requested profile and analysis scope.
///
/// # Parameters
/// - `root`: Repository root used to resolve paths and execute commands.
/// - `c`: Loaded repository policy.
/// - `profile`: Configured profile name.
/// - `since`: Optional Git baseline; None selects HEAD.
/// - `staged`: Use index path selection rather than worktree change selection.
pub fn fresh(
    root: &Path,
    c: &Config,
    profile: &str,
    since: Option<&str>,
    staged: bool,
) -> Result<bool> {
    Ok(fresh_record(root, c, profile, since, staged)?.is_some())
}
