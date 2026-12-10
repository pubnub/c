//! Read-only state of every draft task folder, shared by the hooks that report or check the
//! approval workflow.
//!
//! The reader never runs `assess`, which is too slow for a hook. It reads each `task.json`
//! approvals block, hashes the stage documents with the digest `task-approve` recorded, and
//! compares. A folder without a readable `task.json` is skipped.

use super::{
    contract::{file_digest, Approvals, STAGES},
    documents::drafts_root,
};
use serde_json::Value;
use std::{fs, path::Path, time::SystemTime};

/// How one stage's approval compares with the document now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApprovalState {
    /// Recorded, well formed, prerequisites current and the document bytes unchanged.
    Ok,
    /// Recorded but invalid now: changed bytes, stale prerequisites or a bad record.
    Stale,
    /// No record for the stage.
    Missing,
}

impl ApprovalState {
    /// Lowercase word used in status lines: `ok`, `stale` or `missing`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Stale => "stale",
            Self::Missing => "missing",
        }
    }
}

/// State of one draft task folder.
#[derive(Clone, Debug)]
pub struct DraftState {
    /// Folder name under the drafts root.
    pub id: String,
    /// First stage whose approval is not `Ok` (`intent`, `spec` or `plan`), else `ready`.
    pub stage: &'static str,
    /// Artifact to write for the open stage: `intent.md`, `spec.md` or `plan.md`; None at ready.
    pub next_artifact: Option<&'static str>,
    /// Whether the next artifact file exists. False at ready.
    pub artifact_exists: bool,
    /// Digest of the next artifact (the one `task-approve` records); None when it is absent.
    pub artifact_digest: Option<String>,
    /// Approval state per stage, in `intent`, `spec`, `plan` order.
    pub approvals: [(&'static str, ApprovalState); 3],
    /// Newest modification time of the folder or any file inside it.
    pub modified: Option<SystemTime>,
    /// Whether the shared history holds a completion for this task id.
    pub archived: bool,
}

/// Read every draft folder under the drafts root, sorted by id.
///
/// Read-only and tolerant: unreadable folders, a missing drafts root and malformed `task.json`
/// approvals yield fewer or emptier entries, never an error.
pub fn drafts(root: &Path) -> Vec<DraftState> {
    let archived = archived_ids(root);
    let mut names: Vec<_> = fs::read_dir(drafts_root(root))
        .into_iter()
        .flatten()
        .flatten()
        .filter(|entry| entry.path().join("task.json").is_file())
        .filter_map(|entry| entry.file_name().into_string().ok())
        .collect();
    names.sort();
    names
        .into_iter()
        .filter_map(|id| read_one(root, &id, archived.contains(&id)))
        .collect()
}

/// Task ids that have an entry in the shared completion history.
pub(super) fn archived_ids(root: &Path) -> Vec<String> {
    let dir = crate::operations::shared_dir(root).join("history");
    fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|entry| entry.path().extension().is_some_and(|ext| ext == "json"))
        .filter_map(|entry| fs::read(entry.path()).ok())
        .filter_map(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .filter_map(|row| row["task_id"].as_str().map(str::to_owned))
        .collect()
}

fn read_one(root: &Path, id: &str, archived: bool) -> Option<DraftState> {
    let dir = drafts_root(root).join(id);
    let doc: Value = serde_json::from_slice(&fs::read(dir.join("task.json")).ok()?).ok()?;
    let recorded: Option<Approvals> = doc
        .get("approvals")
        .cloned()
        .and_then(|value| serde_json::from_value(value).ok());
    let mut states = [("intent", ApprovalState::Missing); 3];
    let mut prerequisites = Vec::new();
    for (slot, stage) in states.iter_mut().zip(STAGES) {
        slot.0 = stage;
        let Some(approval) = recorded.as_ref().and_then(|a| a.get(stage)) else {
            continue;
        };
        slot.1 = if Approvals::record_problem(root, stage, approval, &prerequisites).is_some() {
            ApprovalState::Stale
        } else {
            ApprovalState::Ok
        };
        prerequisites.push(approval.digest.clone());
    }
    let open = states.iter().find(|(_, state)| *state != ApprovalState::Ok);
    let stage = open.map_or("ready", |(stage, _)| *stage);
    let next_artifact = STAGES
        .iter()
        .position(|s| *s == stage)
        .map(|at| ["intent.md", "spec.md", "plan.md"][at]);
    let path = next_artifact.map(|name| dir.join(name));
    let artifact_exists = path.as_ref().is_some_and(|p| p.is_file());
    let artifact_digest = path
        .filter(|p| p.is_file())
        .and_then(|p| file_digest(root, &p.to_string_lossy()));
    Some(DraftState {
        id: id.to_owned(),
        stage,
        next_artifact,
        artifact_exists,
        artifact_digest,
        approvals: states,
        modified: newest(&dir, 0),
        archived,
    })
}

/// Newest modification time of `dir` and the files below it, to a depth of three.
fn newest(dir: &Path, depth: usize) -> Option<SystemTime> {
    let mut best = fs::metadata(dir).and_then(|m| m.modified()).ok();
    if depth >= 3 {
        return best;
    }
    for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
        let path = entry.path();
        let time = if path.is_dir() {
            newest(&path, depth + 1)
        } else {
            fs::metadata(&path).and_then(|m| m.modified()).ok()
        };
        best = best.max(time);
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::time::Duration;

    fn draft(root: &Path, id: &str) -> std::path::PathBuf {
        let dir = drafts_root(root).join(id);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("task.json"), "{}").unwrap();
        dir
    }

    /// Write `STAGE.md` with `text` and record an approval for it in task.json.
    fn approve(root: &Path, id: &str, stage: &str, text: &str, prerequisites: &[&str]) -> String {
        let dir = drafts_root(root).join(id);
        let file = dir.join(format!("{stage}.md"));
        fs::write(&file, text).unwrap();
        let digest = file_digest(root, &file.to_string_lossy()).unwrap();
        let path = dir.join("task.json");
        let mut doc: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        doc["approvals"][stage] = json!({
            "path": format!("{id}/{stage}.md"),
            "digest": digest,
            "approver_ref": "test",
            "prerequisites": prerequisites,
        });
        fs::write(&path, doc.to_string()).unwrap();
        digest
    }

    fn states(draft: &DraftState) -> Vec<&'static str> {
        draft.approvals.iter().map(|(_, s)| s.as_str()).collect()
    }

    #[test]
    fn no_drafts_root_yields_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(drafts(tmp.path()).is_empty());
    }

    #[test]
    fn fresh_draft_waits_for_intent() {
        let tmp = tempfile::tempdir().unwrap();
        draft(tmp.path(), "t1");
        let all = drafts(tmp.path());
        assert_eq!(all.len(), 1);
        let d = &all[0];
        assert_eq!(d.id, "t1");
        assert_eq!(d.stage, "intent");
        assert_eq!(d.next_artifact, Some("intent.md"));
        assert!(!d.artifact_exists);
        assert!(d.artifact_digest.is_none());
        assert_eq!(states(d), ["missing", "missing", "missing"]);
        assert!(!d.archived);
        assert!(d.modified.is_some());
    }

    #[test]
    fn existing_next_artifact_is_hashed() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = draft(tmp.path(), "t1");
        fs::write(dir.join("intent.md"), "goal").unwrap();
        let d = &drafts(tmp.path())[0];
        assert!(d.artifact_exists);
        let digest = file_digest(tmp.path(), &dir.join("intent.md").to_string_lossy());
        assert_eq!(d.artifact_digest, digest);
        assert!(d.artifact_digest.is_some());
    }

    #[test]
    fn approval_advances_stage_and_next_artifact() {
        let tmp = tempfile::tempdir().unwrap();
        draft(tmp.path(), "t1");
        approve(tmp.path(), "t1", "intent", "goal", &[]);
        let d = &drafts(tmp.path())[0];
        assert_eq!(d.stage, "spec");
        assert_eq!(d.next_artifact, Some("spec.md"));
        assert!(!d.artifact_exists);
        assert_eq!(states(d), ["ok", "missing", "missing"]);
    }

    #[test]
    fn all_stages_approved_is_ready_without_artifact() {
        let tmp = tempfile::tempdir().unwrap();
        draft(tmp.path(), "t1");
        let a = approve(tmp.path(), "t1", "intent", "i", &[]);
        let b = approve(tmp.path(), "t1", "spec", "s", &[&a]);
        approve(tmp.path(), "t1", "plan", "p", &[&a, &b]);
        let d = &drafts(tmp.path())[0];
        assert_eq!(d.stage, "ready");
        assert_eq!(d.next_artifact, None);
        assert!(!d.artifact_exists);
        assert!(d.artifact_digest.is_none());
        assert_eq!(states(d), ["ok", "ok", "ok"]);
    }

    #[test]
    fn edited_document_is_stale_and_reopens_its_stage() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = draft(tmp.path(), "t1");
        let a = approve(tmp.path(), "t1", "intent", "i", &[]);
        approve(tmp.path(), "t1", "spec", "s", &[&a]);
        fs::write(dir.join("intent.md"), "changed").unwrap();
        let d = &drafts(tmp.path())[0];
        assert_eq!(d.stage, "intent");
        assert_eq!(d.next_artifact, Some("intent.md"));
        assert!(d.artifact_exists);
        assert_eq!(states(d), ["stale", "ok", "missing"]);
    }

    #[test]
    fn wrong_prerequisites_are_stale() {
        let tmp = tempfile::tempdir().unwrap();
        draft(tmp.path(), "t1");
        approve(tmp.path(), "t1", "intent", "i", &[]);
        approve(tmp.path(), "t1", "spec", "s", &["not-the-digest"]);
        let d = &drafts(tmp.path())[0];
        assert_eq!(states(d), ["ok", "stale", "missing"]);
        assert_eq!(d.stage, "spec");
    }

    #[test]
    fn malformed_approvals_count_as_missing_and_bad_folders_are_skipped() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = draft(tmp.path(), "t1");
        fs::write(dir.join("task.json"), r#"{"approvals":{"intent":5}}"#).unwrap();
        fs::create_dir_all(drafts_root(tmp.path()).join("no-task")).unwrap();
        let bad = draft(tmp.path(), "bad");
        fs::write(bad.join("task.json"), "not json").unwrap();
        let all = drafts(tmp.path());
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].id, "t1");
        assert_eq!(states(&all[0]), ["missing", "missing", "missing"]);
    }

    #[test]
    fn modified_is_newest_file_time() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = draft(tmp.path(), "t1");
        let late = SystemTime::now() + Duration::from_secs(3600);
        let file = fs::File::create(dir.join("note.md")).unwrap();
        file.set_modified(late).unwrap();
        assert_eq!(drafts(tmp.path())[0].modified, Some(late));
    }

    #[test]
    fn history_entry_marks_task_archived() {
        let tmp = tempfile::tempdir().unwrap();
        draft(tmp.path(), "done");
        draft(tmp.path(), "open");
        let history = crate::operations::shared_dir(tmp.path()).join("history");
        fs::create_dir_all(&history).unwrap();
        fs::write(
            history.join("e.json"),
            json!({"task_id": "done"}).to_string(),
        )
        .unwrap();
        let all = drafts(tmp.path());
        let flags: Vec<_> = all.iter().map(|d| (d.id.as_str(), d.archived)).collect();
        assert_eq!(flags, [("done", true), ("open", false)]);
    }
}
