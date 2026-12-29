//! Strict task-contract types and structural input validation.
//!
//! The coordinator authors decisions and observable requirements. `read(path)` rejects
//! malformed contracts; it never infers missing ticket details or accepts user exceptions.
//! Which requirements are tested and by which CTest target is not a contract field: it is derived
//! from plan.md (see `proof`).

use crate::{model::Config, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

/// Current `schema_version` of task.json.
pub(super) const SCHEMA_VERSION: u32 = 1;
/// Requirement keys that task.json no longer carries; plan.md owns them.
const REMOVED_KEYS: [&str; 3] = ["tests", "verification", "exception_reason"];

/// One observable acceptance criterion and the check labels that support it. Whether it is tested
/// and by which tests comes from plan.md; see `proof::Resolved`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Requirement {
    pub id: String,
    pub outcome: String,
    #[serde(default)]
    pub evidence_required: Vec<String>,
    /// Repository-relative paths or directory prefixes this requirement's changed lines live in.
    /// Optional; when present it must name at least one nonempty path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage_paths: Option<Vec<String>>,
    /// `advisory` (default when absent): the coverage check never blocks `complete`. `gate`:
    /// `complete` reads a coverage report from a fresh run and requires every changed executable
    /// line in `coverage_paths` to be covered by a verified toolchain. Needs `coverage_paths` and
    /// at least one planned test (assessment checks both).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage_mode: Option<String>,
}
impl Requirement {
    /// Whether `complete` gates this requirement on coverage.
    pub fn is_gate(&self) -> bool {
        self.coverage_mode.as_deref() == Some(GATE)
    }
    /// The effective coverage mode: `advisory` unless `coverage_mode` says `gate`.
    pub fn mode(&self) -> &str {
        if self.is_gate() {
            GATE
        } else {
            ADVISORY
        }
    }
}
/// `coverage_mode` value for the default, non-blocking behavior.
pub const ADVISORY: &str = "advisory";
/// `coverage_mode` value that makes `complete` judge changed-line coverage.
pub const GATE: &str = "gate";
/// A coordinator-recorded human approval of exact Markdown bytes.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactApproval {
    pub path: String,
    pub digest: String,
    pub approver_ref: String,
    pub prerequisites: Vec<String>,
    /// The human's decision text recorded by `task-approve`; absent in older records.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision: Option<String>,
    /// Who decided; absent in older records, which read as [`AUTHORITY_ENGINEER`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority: Option<String>,
    /// How the approval is known; absent in older records, which read as
    /// [`PROVENANCE_CALLER_ATTESTED`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<String>,
    /// Plan stage only: [`selection_digest`] of task.json when the plan was approved. Absent in
    /// older records, which the selection check never stales.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selection_digest: Option<String>,
    /// Intent stage only: the CLI's rules version (`red::RULES_VERSION`) when the intent was first
    /// approved, carried forward on re-approval. Absent means 0: gates that need a later version
    /// do not apply to the task.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rules: Option<u32>,
}

/// The verification selection of a parsed task.json, in canonical form: sorted
/// `breaking_changes`, sorted `profiles`, and per requirement (sorted by `id`) `coverage_mode`, sorted
/// `coverage_paths` and sorted `evidence_required`; a missing optional field is null. None when
/// `profiles` or `requirements` is missing. `serde_json` keeps object keys in alphabetical order.
/// From rules version [`SELECTION_RULES`] (`rules` is the task's rules version) the selection also
/// holds `kind`, `baseline` and sorted `review_scopes`, so that changing them makes a plan approval
/// stale; a task at an older version keeps the older form, so its approval stays current.
pub(super) fn selection(task: &serde_json::Value, rules: u32) -> Option<serde_json::Value> {
    use serde_json::{json, Value};
    let sorted = |value: Option<&Value>, missing: Value| match value {
        Some(Value::Array(items)) if items.iter().all(Value::is_string) => {
            let mut items = items.clone();
            items.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
            Value::Array(items)
        }
        Some(other) => other.clone(),
        None => missing,
    };
    let profiles = sorted(Some(task.get("profiles")?), Value::Null);
    let mut requirements: Vec<Value> = task
        .get("requirements")?
        .as_array()?
        .iter()
        .map(|r| {
            json!({
                "coverage_mode": r.get("coverage_mode").cloned().unwrap_or(Value::Null),
                "coverage_paths": sorted(r.get("coverage_paths"), Value::Null),
                "evidence_required": sorted(r.get("evidence_required"), json!([])),
                "id": r.get("id").cloned().unwrap_or(Value::Null),
            })
        })
        .collect();
    requirements.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
    // Each element keeps every declared key (alphabetical, as serde_json orders them) with
    // `requirements` sorted; the list is sorted by kind, then subject. Absent is `[]`.
    let mut breaking: Vec<Value> = match task.get("breaking_changes") {
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| {
                let mut item = item.clone();
                if let Some(object) = item.as_object_mut() {
                    if let Some(list) = object.get("requirements").cloned() {
                        object.insert("requirements".into(), sorted(Some(&list), Value::Null));
                    }
                }
                item
            })
            .collect(),
        Some(other) => vec![other.clone()],
        None => vec![],
    };
    breaking.sort_by(|a, b| {
        (a["kind"].as_str(), a["subject"].as_str())
            .cmp(&(b["kind"].as_str(), b["subject"].as_str()))
    });
    let mut selection = json!({
        "breaking_changes": breaking,
        "profiles": profiles,
        "requirements": requirements,
    });
    if rules >= SELECTION_RULES {
        selection["kind"] = task.get("kind").cloned().unwrap_or(Value::Null);
        selection["baseline"] = task.get("baseline").cloned().unwrap_or(Value::Null);
        selection["review_scopes"] = sorted(task.get("review_scopes"), json!([]));
    }
    Some(selection)
}

/// The rules version from which [`selection`] holds `kind`, `baseline` and `review_scopes`.
pub(super) const SELECTION_RULES: u32 = 3;

/// A task's rules version: the `rules` value of its intent approval record, else 0.
pub(super) fn rules_version(approvals: Option<&Approvals>) -> u32 {
    approvals
        .and_then(|a| a.intent.as_ref())
        .and_then(|i| i.rules)
        .unwrap_or(0)
}

/// Lower-case hex SHA-256 of the compact bytes of a [`selection`] value.
pub(super) fn digest_of_selection(selection: &serde_json::Value) -> String {
    let bytes = serde_json::to_vec(selection).unwrap_or_default();
    crate::evidence::lower_hex(<sha2::Sha256 as sha2::Digest>::digest(bytes))
}

/// [`digest_of_selection`] of the [`selection`] of a parsed task.json at rules version `rules`;
/// None when it has none.
pub(super) fn selection_digest(task: &serde_json::Value, rules: u32) -> Option<String> {
    selection(task, rules).map(|s| digest_of_selection(&s))
}

/// The only authority `task-approve` writes: the engineer decided.
pub(super) const AUTHORITY_ENGINEER: &str = "engineer";
/// Provenance of an approval the caller states: the engineer's decision as the caller reports it.
pub(super) const PROVENANCE_CALLER_ATTESTED: &str = "caller-attested";
/// Provenance of an approval whose exact bytes the engineer approved in the host's plan dialog:
/// a plan receipt with the document's blob hash was found and used.
pub(super) const PROVENANCE_HOST_APPROVED: &str = "host-approved";
/// The `provenance` values an approval record may hold; any other makes the record file invalid.
///
/// Provenance is display data: a hand-written record can claim `host-approved` without a receipt.
/// No gate may read it unless the gate also runs a check that a hand-written record cannot pass.
const PROVENANCES: [&str; 2] = [PROVENANCE_CALLER_ATTESTED, PROVENANCE_HOST_APPROVED];
/// Gap of a plan approval whose recorded selection digest differs from the current one.
const SELECTION_STALE: &str = "stale human approval: plan; the verification selection changed since approval (profiles, evidence labels, coverage paths or declared breaking changes). Review the plan again.";

impl ArtifactApproval {
    /// Who decided, with the default of an older record. Never written back on load.
    pub(super) fn authority(&self) -> &str {
        self.authority.as_deref().unwrap_or(AUTHORITY_ENGINEER)
    }

    /// How the approval is known, with the default of an older record. Never written back on load.
    pub(super) fn provenance(&self) -> &str {
        self.provenance
            .as_deref()
            .unwrap_or(PROVENANCE_CALLER_ATTESTED)
    }
}

/// Approval stages in dependency order.
pub(super) const STAGES: [&str; 3] = ["intent", "spec", "plan"];

/// Ordered checkpoint records. Missing stages may be saved while review is pending.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Approvals {
    pub intent: Option<ArtifactApproval>,
    pub spec: Option<ArtifactApproval>,
    pub plan: Option<ArtifactApproval>,
}

/// Git blob digest (`hash-object --no-filters`) of a file; sha256 of the bytes outside Git.
///
/// `path` is checkout-relative or absolute. None when the file cannot be read.
pub(super) fn file_digest(root: &std::path::Path, path: &str) -> Option<String> {
    match crate::evidence::git(root, &["hash-object", "--no-filters", "--", path]) {
        Ok(bytes) => Some(String::from_utf8_lossy(&bytes).trim_end().to_owned()),
        Err(_) => fs::read(root.join(path))
            .ok()
            .map(|bytes| crate::evidence::lower_hex(<sha2::Sha256 as sha2::Digest>::digest(bytes))),
    }
}

/// Git blob digest (`hash-object --no-filters --stdin`, run in `root`) of the exact bytes of
/// `text`: the value [`file_digest`] gives for a file holding them. None when Git cannot hash it.
pub fn text_digest(root: &Path, text: &str) -> Option<String> {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let mut child = Command::new("git")
        .args(["hash-object", "--no-filters", "--stdin"])
        .current_dir(root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let written = child
        .stdin
        .take()
        .map(|mut stdin| stdin.write_all(text.as_bytes()).is_ok());
    let output = child.wait_with_output().ok()?;
    if written != Some(true) || !output.status.success() {
        return None;
    }
    let digest = String::from_utf8(output.stdout).ok()?.trim_end().to_owned();
    (!digest.is_empty()).then_some(digest)
}

/// Folder of the approval record files and of the plan receipts: `<runtime>/records/approvals/`.
fn approvals_folder(root: &Path) -> PathBuf {
    crate::state::directory(root)
        .join("records")
        .join("approvals")
}

/// What the `plan-approved` hook writes when the engineer approves a plan in the host's dialog.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PlanReceipt {
    schema_version: u32,
    blob: String,
    permission_mode: String,
    recorded_at: String,
}

/// Whether `text` is `len` lower-case hex digits.
fn lower_hex_of(text: &str, len: usize) -> bool {
    text.len() == len && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The blob prefix of a plan receipt file name `<64 hex>-<16 hex>.json`; None for any other name,
/// so an approval record file `<task id>.json` is never read as a receipt.
fn receipt_prefix(name: &str) -> Option<&str> {
    let stem = name.strip_suffix(".json")?;
    let (session, prefix) = stem.split_once('-')?;
    (lower_hex_of(session, 64) && lower_hex_of(prefix, 16)).then_some(prefix)
}

/// Path of the plan receipt of `session` (lower-case hex SHA-256 of the session id) for `blob`.
pub fn plan_receipt_file(root: &Path, session: &str, blob: &str) -> PathBuf {
    let prefix: String = blob.chars().take(16).collect();
    approvals_folder(root).join(format!("{session}-{prefix}.json"))
}

/// A plan receipt for the document with Git blob hash `digest`, from any session: a regular file
/// named as [`receipt_prefix`] accepts, of the exact receipt shape, `schema_version` 1, and `blob`
/// equal to `digest`. An unreadable, invalid or misnamed file is never returned.
pub(super) fn find_receipt(root: &Path, digest: &str) -> Option<PathBuf> {
    let mut paths: Vec<PathBuf> = fs::read_dir(approvals_folder(root))
        .ok()?
        .filter_map(|entry| entry.ok())
        .filter(|entry| entry.file_type().is_ok_and(|t| t.is_file()))
        .map(|entry| entry.path())
        .collect();
    paths.sort();
    paths.into_iter().find(|path| {
        let Some(prefix) = path
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(receipt_prefix)
        else {
            return false;
        };
        if !digest.starts_with(prefix) {
            return false;
        }
        fs::read(path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<PlanReceipt>(&bytes).ok())
            .is_some_and(|receipt| {
                receipt.schema_version == 1
                    && receipt.blob == digest
                    && !receipt.permission_mode.is_empty()
                    && receipt.recorded_at.ends_with('Z')
            })
    })
}

/// Recorded value for a file that did not exist when its blob hash was taken.
pub(super) const DELETED: &str = "deleted";

/// Current Git blob hash of a checkout-relative file, or [`DELETED`] when it cannot be read.
pub(super) fn current_blob(root: &std::path::Path, path: &str) -> String {
    file_digest(root, path).unwrap_or_else(|| DELETED.to_owned())
}

impl Approvals {
    /// Whether every stage's `authority` is absent or [`AUTHORITY_ENGINEER`] and its `provenance`
    /// absent or one of [`PROVENANCES`]. A record with any other value is invalid.
    fn labels_known(&self) -> bool {
        [&self.intent, &self.spec, &self.plan]
            .into_iter()
            .flatten()
            .all(|approval| {
                approval
                    .authority
                    .as_deref()
                    .is_none_or(|a| a == AUTHORITY_ENGINEER)
                    && approval
                        .provenance
                        .as_deref()
                        .is_none_or(|p| PROVENANCES.contains(&p))
            })
    }

    /// The record of one stage, or None when it is absent.
    pub(super) fn get(&self, stage: &str) -> Option<&ArtifactApproval> {
        match stage {
            "intent" => self.intent.as_ref(),
            "spec" => self.spec.as_ref(),
            "plan" => self.plan.as_ref(),
            _ => None,
        }
    }

    /// Why one present record is not valid now: bad shape, stale prerequisites, changed bytes or,
    /// for the plan, a changed verification selection. `prerequisites` are the digests of the
    /// earlier stages, in order; `selection` is the current [`selection_digest`] of the task, None
    /// when it has none (then the selection check does not apply).
    pub(super) fn record_problem(
        root: &std::path::Path,
        stage: &str,
        approval: &ArtifactApproval,
        prerequisites: &[String],
        selection: Option<&str>,
    ) -> Option<String> {
        let relative = std::path::Path::new(&approval.path);
        // The path is relative to the drafts root; the document must stay inside it.
        let drafts = super::documents::drafts_root(root);
        let drafts = crate::paths::canonicalize(&drafts).unwrap_or(drafts);
        let resolved = crate::paths::canonicalize(drafts.join(relative));
        let root = crate::paths::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
        if approval.approver_ref.trim().is_empty()
            || relative.file_name().and_then(|name| name.to_str())
                != Some(match stage {
                    "intent" => "intent.md",
                    "spec" => "spec.md",
                    _ => "plan.md",
                })
            || !relative
                .components()
                .all(|c| matches!(c, std::path::Component::Normal(_)))
            || !resolved
                .as_ref()
                .is_ok_and(|path| crate::paths::below(path, &drafts).is_some() && path.is_file())
        {
            return Some(format!("invalid human approval record: {stage}"));
        }
        if approval.prerequisites != prerequisites {
            return Some(format!("stale human approval prerequisites: {stage}"));
        }
        let document = resolved.ok()?.to_string_lossy().into_owned();
        if file_digest(&root, &document).as_deref() != Some(approval.digest.as_str()) {
            return Some(format!(
                "stale human approval: {stage}; review it and its dependents again"
            ));
        }
        if let (Some(recorded), Some(current)) = (approval.selection_digest.as_deref(), selection) {
            if stage == "plan" && recorded != current {
                return Some(SELECTION_STALE.to_owned());
            }
        }
        None
    }

    /// First stage whose approval is absent or stale, or `ready` when all three are current.
    /// `selection` as in [`Self::record_problem`].
    pub(super) fn open_stage(
        approvals: Option<&Self>,
        root: &std::path::Path,
        selection: Option<&str>,
    ) -> &'static str {
        let mut prerequisites = Vec::new();
        for stage in STAGES {
            let Some(approval) = approvals.and_then(|a| a.get(stage)) else {
                return stage;
            };
            if Self::record_problem(root, stage, approval, &prerequisites, selection).is_some() {
                return stage;
            }
            prerequisites.push(approval.digest.clone());
        }
        "ready"
    }

    /// Report the first absent or stale checkpoint. Its dependents must be reviewed again.
    /// `selection` as in [`Self::record_problem`].
    pub(super) fn gap(&self, root: &std::path::Path, selection: Option<&str>) -> Option<String> {
        let mut prerequisites = Vec::new();
        for stage in STAGES {
            let Some(approval) = self.get(stage) else {
                return Some(format!("human approval required: {stage}"));
            };
            if let Some(problem) =
                Self::record_problem(root, stage, approval, &prerequisites, selection)
            {
                return Some(problem);
            }
            prerequisites.push(approval.digest.clone());
        }
        None
    }
}

/// Gap of a task.json that still carries approvals: they are not read.
pub(super) const TASK_JSON_APPROVALS: &str =
    "approvals in task.json are not read; run task-approve for each stage again";

/// Approval record file of the task at `input`: `<runtime>/records/approvals/<task id>.json`.
///
/// The task id is the name of the folder that holds task.json: the draft folder under the drafts
/// root, or for a task.json kept elsewhere its parent folder. Only `task-approve` writes the file
/// (through [`write_approvals`]); agents cannot, because the runtime folder is closed to them.
pub(super) fn approvals_file(root: &Path, input: &str) -> Option<PathBuf> {
    record_file(root, input, "approvals")
}

/// Record file of kind `kind` for the task at `input`: `<runtime>/records/<kind>/<task id>.json`,
/// the task id named as in [`approvals_file`].
pub(super) fn record_file(root: &Path, input: &str, kind: &str) -> Option<PathBuf> {
    let path = crate::paths::canonicalize(input).unwrap_or_else(|_| PathBuf::from(input));
    let id = path.parent()?.file_name()?.to_str()?.to_owned();
    Some(
        crate::state::directory(root)
            .join("records")
            .join(kind)
            .join(format!("{id}.json")),
    )
}

/// Write a whole record of kind `kind` for the task at `input`: to a temporary file in the same
/// folder, then renamed over the record file.
pub(super) fn write_record(
    root: &Path,
    input: &str,
    kind: &str,
    records: &serde_json::Value,
) -> Result<()> {
    let file = record_file(root, input, kind).ok_or("cannot name the record file")?;
    let folder = file.parent().ok_or("record file has no folder")?;
    fs::create_dir_all(folder)?;
    let temporary = folder.join(format!(
        ".{}.{}.tmp",
        file.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("records"),
        std::process::id()
    ));
    fs::write(&temporary, serde_json::to_vec_pretty(records)?)?;
    fs::rename(&temporary, &file)?;
    Ok(())
}

/// What the approval record file of a task holds.
pub(super) enum Records {
    /// No record file: no stage is approved.
    Absent,
    /// Unreadable, not JSON or not an approvals object: no stage is approved.
    Invalid,
    /// The parsed records and the JSON value exactly as stored.
    Present(Box<Approvals>, serde_json::Value),
}

/// The one reader of approval records. Never reads task.json.
pub(super) fn load_approvals(root: &Path, input: &str) -> Records {
    let Some(file) = approvals_file(root, input) else {
        return Records::Absent;
    };
    let bytes = match fs::read(&file) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Records::Absent,
        Err(_) => return Records::Invalid,
    };
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return Records::Invalid;
    };
    if !value.is_object() {
        return Records::Invalid;
    }
    match serde_json::from_value::<Approvals>(value.clone()) {
        Ok(approvals) if approvals.labels_known() => Records::Present(Box::new(approvals), value),
        Ok(_) | Err(_) => Records::Invalid,
    }
}

/// The one writer of approval records: the whole object, written to a temporary file in the same
/// folder and renamed over the record file.
pub(super) fn write_approvals(root: &Path, input: &str, records: &serde_json::Value) -> Result<()> {
    write_record(root, input, "approvals", records)
}

/// Remove the approval record file of the task at `input`. True when one existed.
pub(super) fn remove_approvals(root: &Path, input: &str) -> Result<bool> {
    let Some(file) = approvals_file(root, input) else {
        return Ok(false);
    };
    match fs::remove_file(&file) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

/// `task` with its approvals taken from the record file of `input`, never from task.json.
pub(super) fn with_records(root: &Path, input: &str, mut task: Contract) -> Contract {
    task.approvals_in_task_json = task
        .approvals
        .take()
        .is_some_and(|a| STAGES.iter().any(|stage| a.get(stage).is_some()));
    match load_approvals(root, input) {
        Records::Present(approvals, _) => task.approvals = Some(*approvals),
        Records::Invalid => task.invalid_approval_records = true,
        Records::Absent => {}
    }
    task
}

/// Task-specific decisions, verification profiles and mandatory review scopes.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Contract {
    pub schema_version: u32,
    pub kind: String,
    pub baseline: String,
    pub profiles: Vec<String>,
    pub requirements: Vec<Requirement>,
    pub decisions: BTreeMap<String, String>,
    pub unresolved: Vec<String>,
    pub review_scopes: Vec<String>,
    /// Approval records. [`read_for`] and [`with_records`] replace whatever task.json holds under
    /// this key with the record file (see [`approvals_file`]); the key in task.json is kept loadable
    /// for older files and never read for a decision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approvals: Option<Approvals>,
    /// task.json held a non-empty `approvals` key, which was ignored. Set by [`with_records`].
    #[serde(skip)]
    pub approvals_in_task_json: bool,
    /// The approval record file exists but is unreadable, not JSON or of the wrong shape: no stage
    /// counts as approved. Set by [`with_records`].
    #[serde(skip)]
    pub invalid_approval_records: bool,
    /// Files that were already changed when the task began and were kept out of its scope with
    /// `task-init --preexisting carry`: path to the Git blob hash recorded at init.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub preexisting: BTreeMap<String, String>,
    /// Breaking changes the task declares, from the approved spec's compatibility section. Part
    /// of the selection digest, so a change after plan approval makes the plan stale.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub breaking_changes: Vec<BreakingChange>,
}

/// One declared breaking change. Only kind `abi-layout` is confirmed by a check (`check
/// abi-layout --from-task`); other kinds stay declared.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BreakingChange {
    pub kind: String,
    /// What breaks; for `abi-layout` the struct name exactly as the layout report spells it.
    pub subject: String,
    /// One line for SDK users: what breaks and what to do.
    pub description: String,
    pub requirements: Vec<String>,
}

/// Status of each declared breaking change, from the ABI record
/// `<runtime>/records/abi/<task id>.json` that `check abi-layout --from-task` writes:
/// `confirmed` with the check's finding, `declared-not-observed`, or `declared` when the record
/// does not name the subject. An unreadable record counts as none.
pub(super) fn breaking_statuses(
    root: &Path,
    input: &str,
    task: &Contract,
) -> Vec<serde_json::Value> {
    let record: serde_json::Value = record_file(root, input, "abi")
        .and_then(|file| fs::read(file).ok())
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default();
    task.breaking_changes
        .iter()
        .map(|change| {
            let entry = record["declared"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|d| d["subject"].as_str() == Some(change.subject.as_str()))
                .filter(|_| change.kind == "abi-layout");
            let status = entry
                .and_then(|d| d["status"].as_str())
                .filter(|s| matches!(*s, "confirmed" | "declared-not-observed"))
                .unwrap_or("declared");
            let finding = entry
                .and_then(|d| d["finding"].as_str())
                .filter(|f| status == "confirmed" && !f.is_empty());
            serde_json::json!({"subject":change.subject,"kind":change.kind,"status":status,"finding":finding})
        })
        .collect()
}
/// The `comparison` object of the task's ABI record (`status` `COMPARED` or `NOT-COMPARED` with its
/// `reason`), as `check abi-layout --from-task` writes it; null without a record or that key.
pub(super) fn abi_comparison(root: &Path, input: &str) -> serde_json::Value {
    record_file(root, input, "abi")
        .and_then(|file| fs::read(file).ok())
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
        .map(|record| record["comparison"].clone())
        .filter(serde_json::Value::is_object)
        .unwrap_or_default()
}

/// Refuse a document that still carries a removed requirement key.
///
/// The message names the moves; ignoring the keys would leave a stale second source of proof.
fn refuse_removed_keys(doc: &serde_json::Value) -> Result<()> {
    for r in doc["requirements"].as_array().into_iter().flatten() {
        if REMOVED_KEYS.iter().any(|k| r.get(*k).is_some()) {
            return Err(format!(
                "requirement {}: remove verification and exception_reason; put the proof in plan.md P4/P5 test mappings or P4/P6 review steps",
                r["id"].as_str().unwrap_or("?")
            )
            .into());
        }
    }
    Ok(())
}
const MALFORMED: &str =
    "task requires schema_version 1, kind, baseline, profiles, requirements and review_scopes";
/// Read a task and apply the policy-dependent review scope rule.
///
/// Empty `review_scopes` is valid only for a registered kind whose policy lists no
/// `required_reviews`; an unregistered kind or one that requires reviews is refused.
pub(super) fn read_for(root: &Path, path: &str, c: &Config) -> Result<Contract> {
    let task = with_records(root, path, read(path)?);
    let optional = c
        .task_types
        .get(&task.kind)
        .is_some_and(|p| p.required_reviews.is_empty());
    if task.review_scopes.is_empty() && !optional {
        return Err(MALFORMED.into());
    }
    Ok(task)
}
/// Read and validate a task document. Relative input paths follow the process working directory.
///
/// Review scope presence depends on policy; callers with a `Config` use `read_for`.
pub(super) fn read(path: &str) -> Result<Contract> {
    let bytes = fs::read(path)?;
    refuse_removed_keys(&serde_json::from_slice(&bytes)?)?;
    let task: Contract = serde_json::from_slice(&bytes)?;
    if task.schema_version != SCHEMA_VERSION
        || task.kind.trim().is_empty()
        || task.baseline.trim().is_empty()
        || task.profiles.is_empty()
        || task.requirements.is_empty()
    {
        return Err(MALFORMED.into());
    }
    let mut ids = BTreeSet::new();
    for r in &task.requirements {
        if r.id.trim().is_empty()
            || r.outcome.trim().is_empty()
            || r.evidence_required.iter().any(|s| s.trim().is_empty())
            || !ids.insert(&r.id)
        {
            return Err("requirements need unique IDs, outcomes and nonempty labels".into());
        }
        if let Some(paths) = &r.coverage_paths {
            let unique: BTreeSet<_> = paths.iter().collect();
            if paths.is_empty()
                || paths.iter().any(|p| p.trim().is_empty())
                || unique.len() != paths.len()
            {
                return Err(format!(
                    "requirement {} coverage_paths must be nonempty, unique, nonblank paths",
                    r.id
                )
                .into());
            }
        }
        match r.coverage_mode.as_deref() {
            None | Some(ADVISORY) => {}
            // The gate's cross-field needs (paths and a planned test) are assessment gaps.
            Some(GATE) => {}
            Some(other) => {
                return Err(format!(
                    "requirement {} coverage_mode must be advisory or gate, not {other}",
                    r.id
                )
                .into())
            }
        }
    }
    let scopes: BTreeSet<_> = task.review_scopes.iter().collect();
    if scopes.len() != task.review_scopes.len() || scopes.iter().any(|s| s.trim().is_empty()) {
        return Err("review scopes must be nonempty and unique".into());
    }
    Ok(task)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn task_file(dir: &tempfile::TempDir, requirements: serde_json::Value) -> String {
        let path = dir.path().join("task.json");
        let doc = json!({"schema_version":1,"kind":"sdk","baseline":"HEAD","profiles":["phase"],
            "requirements":requirements,"decisions":{},"unresolved":[],"review_scopes":["review-scope-a"]});
        fs::write(&path, doc.to_string()).unwrap();
        path.to_string_lossy().into_owned()
    }

    #[test]
    fn text_digest_equals_git_hash_object_stdin_and_file_digest() {
        let d = tempfile::tempdir().unwrap();
        for text in ["", "# Intent\n", "no newline", "crlf\r\nline\r\n"] {
            let mut git = std::process::Command::new("git")
                .args(["hash-object", "--no-filters", "--stdin"])
                .current_dir(d.path())
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            std::io::Write::write_all(&mut git.stdin.take().unwrap(), text.as_bytes()).unwrap();
            let expected = String::from_utf8(git.wait_with_output().unwrap().stdout).unwrap();
            assert_eq!(
                text_digest(d.path(), text).as_deref(),
                Some(expected.trim())
            );
            let file = d.path().join("doc.md");
            fs::write(&file, text).unwrap();
            assert_eq!(
                text_digest(d.path(), text),
                file_digest(d.path(), &file.to_string_lossy()),
                "{text:?}"
            );
        }
    }

    #[test]
    fn receipt_names_are_session_and_blob_hex_only() {
        let session = "a".repeat(64);
        let prefix = "0123456789abcdef";
        assert_eq!(
            receipt_prefix(&format!("{session}-{prefix}.json")),
            Some(prefix)
        );
        for name in [
            "LOCAL-1.json".to_owned(),
            "fixture.json".to_owned(),
            format!("{session}-{prefix}.json.tmp"),
            format!("{}-{prefix}.json", "A".repeat(64)),
            format!("{session}-{}.json", "0".repeat(15)),
            format!("{session}{prefix}.json"),
        ] {
            assert_eq!(receipt_prefix(&name), None, "{name}");
        }
    }

    #[test]
    fn removed_requirement_keys_are_refused_with_the_moves() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("task.json");
        for key in REMOVED_KEYS {
            let mut doc = json!({"schema_version":1,"kind":"sdk","baseline":"HEAD","profiles":["phase"],
                "requirements":[{"id":"R1","outcome":"o"}],
                "decisions":{},"unresolved":[],"review_scopes":["s"]});
            doc["requirements"][0][key] = json!("x");
            fs::write(&path, doc.to_string()).unwrap();
            let message = read(path.to_str().unwrap()).unwrap_err().to_string();
            assert_eq!(
                message,
                "requirement R1: remove verification and exception_reason; put the proof in plan.md P4/P5 test mappings or P4/P6 review steps"
            );
        }
    }

    #[test]
    fn removed_keys_are_not_cross_checked_any_more() {
        let d = tempfile::tempdir().unwrap();
        let ok = task_file(
            &d,
            json!([{"id":"R1","outcome":"o","coverage_mode":"gate"}]),
        );
        // Gate prerequisites and labels are assessment gaps, not read errors.
        assert!(read(&ok).unwrap().requirements[0].is_gate());
    }

    #[test]
    fn coverage_paths_are_optional_but_never_empty() {
        let d = tempfile::tempdir().unwrap();
        let ok = task_file(
            &d,
            json!([{"id":"R1","outcome":"o","evidence_required":["e"],
            "coverage_paths":["src/features/presence/"]}]),
        );
        let task = read(&ok).unwrap();
        assert_eq!(
            task.requirements[0].coverage_paths.as_deref(),
            Some(&["src/features/presence/".to_string()][..])
        );
        for bad in [json!([]), json!([" "]), json!(["a", "a"])] {
            let p = task_file(
                &d,
                json!([{"id":"R1","outcome":"o","evidence_required":["e"],"coverage_paths":bad}]),
            );
            assert!(read(&p).is_err());
        }
        let unknown = task_file(
            &d,
            json!([{"id":"R1","outcome":"o","evidence_required":["e"],"coverage_path":["x"]}]),
        );
        assert!(read(&unknown).is_err());
    }

    #[test]
    fn coverage_mode_defaults_to_advisory_and_unknown_modes_are_refused() {
        let d = tempfile::tempdir().unwrap();
        let plain = task_file(
            &d,
            json!([{"id":"R1","outcome":"o","evidence_required":["e"]}]),
        );
        assert_eq!(read(&plain).unwrap().requirements[0].mode(), ADVISORY);
        let gate = json!({"id":"R1","outcome":"o","evidence_required":["e"],
            "coverage_paths":["src/"],"coverage_mode":"gate"});
        assert!(read(&task_file(&d, json!([gate.clone()])))
            .unwrap()
            .requirements[0]
            .is_gate());
        let mut unknown = gate;
        unknown["coverage_mode"] = json!("strict");
        assert!(read(&task_file(&d, json!([unknown]))).is_err());
    }
}
