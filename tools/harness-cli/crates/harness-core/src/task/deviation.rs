//! Deviation entries of a task and the reviewer verdicts recorded for their exact text.
//!
//! The architect writes `## D-n rK` blocks in the task's `deviations.md`. `task-deviation` reads
//! the deviation reviewer's stored final reply (the SubagentStop hook stored it; the coordinator
//! cannot supply it), checks that it names the hash of the newest block, and appends the verdict
//! to `<runtime>/records/deviations/<task id>.json`. Only `task-deviation` writes that file.
//! `complete` refuses an entry whose newest block is `applied` without a recorded APPROVE of that
//! block's hash, or of its hash with status `proposed` or `approved`, and an entry whose newest
//! block lacks exactly one valid status line.

use super::{
    contract::{record_file, write_record},
    documents,
    review::{active, envelope, stored_reports_since},
};
use crate::{cli::value, model::Config, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fs, path::Path};

/// Record kind folder under `<runtime>/records/`.
const KIND: &str = "deviations";

/// The one role whose reply judges a deviation.
const ROLE: &str = "harness-deviation-reviewer";

/// One `## D-n rK` block of `deviations.md`.
#[derive(Clone, Debug)]
pub(super) struct Block {
    pub id: u32,
    pub revision: u32,
    pub class: String,
    pub status: String,
    pub changes: String,
    pub sha256: String,
    /// Whether the block holds exactly one status line with a known value.
    pub valid_status: bool,
    /// Hashes of this block with the value of its status line replaced by `proposed` and by
    /// `approved`; empty unless the status is valid.
    pub earlier_sha256: Vec<String>,
    /// Hash of this block with the value of its status line replaced by `applied`; empty unless
    /// the status is valid.
    pub applied_sha256: String,
    /// The block's lines without trailing blanks.
    pub lines: Vec<String>,
}

impl Block {
    pub(super) fn entry(&self) -> String {
        format!("D-{}", self.id)
    }

    /// Whether a verdict recorded for `sha256` is about this block: its exact text, or for an
    /// `applied` block the same text with status `proposed` or `approved`.
    fn covered_by(&self, sha256: &str) -> bool {
        sha256 == self.sha256
            || (self.status == "applied" && self.earlier_sha256.iter().any(|h| h == sha256))
    }

    /// Whether `sha256` is the hash of this block's text up to the status line: the block as it
    /// is, or with status `proposed`, `approved` or `applied`.
    fn same_text(&self, sha256: &str) -> bool {
        sha256 == self.sha256
            || sha256 == self.applied_sha256
            || self.earlier_sha256.iter().any(|h| h == sha256)
    }

    /// The refusal for a block without exactly one valid status line.
    fn status_error(&self) -> String {
        format!(
            "deviation {} has no valid status line; write exactly one `- **Status:**` line with proposed, approved, applied, rejected or abandoned",
            self.entry()
        )
    }
}

/// The values a status line may hold.
const STATUSES: [&str; 5] = ["proposed", "approved", "applied", "rejected", "abandoned"];

/// Label of the status line.
const STATUS_LABEL: &str = "- **Status:**";

/// The status of a block and the hashes of the block with that status replaced by `proposed`, by
/// `approved` and by `applied`, in that order. `None` unless exactly one line outside fenced code, after leading spaces and
/// tabs, starts with the status label and its trimmed value is a known status.
fn status_of(lines: &[&str]) -> Option<(String, Vec<String>)> {
    let mut fenced = false;
    let mut found: Vec<(usize, usize)> = vec![];
    for (index, line) in lines.iter().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            fenced = !fenced;
            continue;
        }
        if fenced {
            continue;
        }
        let item = line.trim_start_matches([' ', '\t']);
        if let Some(rest) = item.strip_prefix(STATUS_LABEL) {
            // Byte offset of the value: the label and the blanks after it stay as written.
            found.push((index, line.len() - rest.trim_start().len()));
        }
    }
    let [(index, start)] = found[..] else {
        return None;
    };
    let status = lines[index][start..].trim();
    if !STATUSES.contains(&status) {
        return None;
    }
    let earlier = ["proposed", "approved", "applied"]
        .iter()
        .map(|value| {
            let line = format!("{}{value}", &lines[index][..start]);
            let mut replaced = lines.to_vec();
            replaced[index] = &line;
            block_hash(&replaced)
        })
        .collect();
    Some((status.to_owned(), earlier))
}

/// What `deviations.md` of a task holds.
pub(super) enum Entries {
    /// No file.
    Absent,
    /// A file without any `## D-n rK` block: an older free-form file.
    Unclassified,
    /// The newest block of each entry, by entry number.
    Blocks(BTreeMap<u32, Block>),
    /// The file cannot be read, or its revisions repeat or go backwards.
    Invalid(String),
}

/// `- **Name:** value` of a block, trimmed; empty when absent.
fn field(lines: &[String], name: &str) -> String {
    let prefix = format!("- **{name}:**");
    lines
        .iter()
        .find_map(|l| l.strip_prefix(&prefix))
        .map(|v| v.trim().to_owned())
        .unwrap_or_default()
}

/// Lower-case hex SHA-256 of a block: each line without one trailing `\r` and trailing spaces and
/// tabs, trailing blank lines dropped, joined with `\n`, one final `\n`.
pub(super) fn block_hash(lines: &[&str]) -> String {
    let mut lines: Vec<&str> = lines
        .iter()
        .map(|l| {
            l.strip_suffix('\r')
                .unwrap_or(l)
                .trim_end_matches([' ', '\t'])
        })
        .collect();
    while lines.last().is_some_and(|l| l.is_empty()) {
        lines.pop();
    }
    crate::evidence::lower_hex(Sha256::digest(format!("{}\n", lines.join("\n")).as_bytes()))
}

/// `(id, revision)` of a block heading `## D-n rK`.
fn heading(line: &str) -> Option<(u32, u32)> {
    let rest = line
        .strip_suffix('\r')
        .unwrap_or(line)
        .trim_end_matches([' ', '\t'])
        .strip_prefix("## D-")?;
    let (id, revision) = rest.split_once(" r")?;
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    (digits(id) && digits(revision)).then(|| Some((id.parse().ok()?, revision.parse().ok()?)))?
}

/// Parse the blocks of a `deviations.md` text. Headings inside fenced code do not count; a block
/// ends before the next `## ` line outside fenced code.
pub(super) fn parse(text: &str) -> std::result::Result<Vec<Block>, String> {
    let mut blocks: Vec<(u32, u32, Vec<&str>)> = vec![];
    let mut fenced = false;
    let mut open = false;
    for line in text.split('\n') {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            fenced = !fenced;
        }
        if !fenced && line.starts_with("## ") {
            open = false;
            if let Some((id, revision)) = heading(line) {
                blocks.push((id, revision, vec![]));
                open = true;
            }
        }
        if open {
            if let Some(block) = blocks.last_mut() {
                block.2.push(line);
            }
        }
    }
    let mut newest: BTreeMap<u32, u32> = BTreeMap::new();
    let mut out = vec![];
    for (id, revision, lines) in blocks {
        if let Some(previous) = newest.get(&id) {
            if revision <= *previous {
                return Err(format!(
                    "D-{id} r{revision} follows r{previous}; each revision needs the next number"
                ));
            }
        }
        newest.insert(id, revision);
        let owned: Vec<String> = lines.iter().map(|l| l.trim_end().to_owned()).collect();
        let status = status_of(&lines);
        let valid_status = status.is_some();
        let (status, mut earlier_sha256) =
            status.unwrap_or_else(|| (field(&owned, "Status"), vec![]));
        let applied_sha256 = if earlier_sha256.len() == 3 {
            earlier_sha256.pop().unwrap_or_default()
        } else {
            String::new()
        };
        out.push(Block {
            id,
            revision,
            class: field(&owned, "Class"),
            status,
            changes: field(&owned, "Changes"),
            sha256: block_hash(&lines),
            valid_status,
            earlier_sha256,
            applied_sha256,
            lines: owned,
        });
    }
    Ok(out)
}

/// `deviations.md` of the task at `input`: `<document directory>/deviations.md`.
fn entry_file(root: &Path, input: &str) -> Option<std::path::PathBuf> {
    documents::document_directory(root, input).map(|d| d.join("deviations.md"))
}

/// The newest block of each entry of the task at `input`.
pub(super) fn entries(root: &Path, input: &str) -> Entries {
    match entry_file(root, input) {
        Some(file) => entries_in(&file),
        None => Entries::Absent,
    }
}

/// The newest block of each entry of the `deviations.md` at `file`.
fn entries_in(file: &Path) -> Entries {
    let text = match fs::read_to_string(file) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Entries::Absent,
        Err(error) => return Entries::Invalid(error.to_string()),
    };
    match parse(&text) {
        Ok(blocks) if blocks.is_empty() => Entries::Unclassified,
        Ok(blocks) => Entries::Blocks(blocks.into_iter().map(|b| (b.id, b)).collect()),
        Err(error) => Entries::Invalid(error),
    }
}

/// One recorded verdict.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Verdict {
    pub entry: String,
    pub revision: u32,
    pub revision_sha256: String,
    pub verdict: String,
    pub within_intent: bool,
    pub intent_requirements: Vec<String>,
    pub reviewer_agent_id: String,
    pub reviewer_report_sha256: String,
    pub recorded_at: String,
}

/// The deviation record of one task.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DeviationRecord {
    pub task: String,
    pub records: Vec<Verdict>,
    /// Amendments revoked with `task-deviation --revoke`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub revocations: Vec<Revocation>,
}

/// `{"entry","revision","event":"amendment_revoked","recorded_at"}`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Revocation {
    pub entry: String,
    pub revision: u32,
    pub event: String,
    pub recorded_at: String,
}

/// The newest block of `entry`, refused when absent or without a valid status line.
pub(super) fn newest_block(root: &Path, input: &str, entry: &str) -> Result<Block> {
    let not_found = || format!("entry {entry} not found in deviations.md");
    let block = match entries(root, input) {
        Entries::Blocks(blocks) => blocks
            .into_values()
            .find(|b| b.entry() == entry)
            .ok_or_else(not_found)?,
        Entries::Invalid(error) => return Err(format!("deviations.md is invalid: {error}").into()),
        Entries::Absent | Entries::Unclassified => return Err(not_found().into()),
    };
    if !block.valid_status {
        return Err(block.status_error().into());
    }
    Ok(block)
}

/// The newest recorded verdict that covers the text of `block`, when it is an APPROVE: a later
/// REVISE or REJECT of the same text outweighs an earlier APPROVE.
pub(super) fn approve_for(root: &Path, input: &str, block: &Block) -> Option<Verdict> {
    verdict_for(&verdicts(root, input), block)
        .filter(|v| v.verdict == "APPROVE")
        .cloned()
}

/// The newest verdict recorded for `entry` at the block hash `sha256`. When the newest block of
/// `entry` has that hash, the verdict that covers its text counts, as the gap check reads it
/// ([`Block::covered_by`]): an APPROVE of the `approved` text covers the `applied` block.
pub(super) fn verdict_of_hash(
    root: &Path,
    input: &str,
    entry: &str,
    sha256: &str,
) -> Option<String> {
    let verdicts = verdicts(root, input);
    if let Entries::Blocks(blocks) = entries(root, input) {
        if let Some(block) = blocks
            .values()
            .find(|b| b.entry() == entry && b.sha256 == sha256 && b.valid_status)
        {
            return verdict_for(&verdicts, block).map(|v| v.verdict.clone());
        }
    }
    verdicts
        .into_iter()
        .rev()
        .find(|v| v.entry == entry && v.revision_sha256 == sha256)
        .map(|v| v.verdict)
}

/// Append an `amendment_revoked` record to the deviation record of the task.
pub(super) fn record_revocation(
    root: &Path,
    input: &str,
    entry: &str,
    revision: u32,
) -> Result<()> {
    let mut record = match load(root, input) {
        Loaded::Present(record) => record,
        _ => DeviationRecord {
            task: task_id(root, input),
            records: vec![],
            revocations: vec![],
        },
    };
    record.revocations.push(Revocation {
        entry: entry.to_owned(),
        revision,
        event: "amendment_revoked".into(),
        recorded_at: crate::process::utc_timestamp(),
    });
    write_record(root, input, KIND, &serde_json::to_value(&record)?)
}

fn task_id(root: &Path, input: &str) -> String {
    record_file(root, input, KIND)
        .and_then(|f| f.file_stem().map(|s| s.to_string_lossy().into_owned()))
        .unwrap_or_default()
}

/// What the deviation record file of a task holds.
pub(super) enum Loaded {
    Absent,
    /// Unreadable or not a record: no verdict counts.
    Invalid,
    Present(DeviationRecord),
}

/// The one reader of deviation records; fails closed on a file it cannot read.
pub(super) fn load(root: &Path, input: &str) -> Loaded {
    let Some(file) = record_file(root, input, KIND) else {
        return Loaded::Absent;
    };
    match fs::read(&file) {
        Ok(bytes) => match serde_json::from_slice::<DeviationRecord>(&bytes) {
            Ok(record) => Loaded::Present(record),
            Err(_) => Loaded::Invalid,
        },
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Loaded::Absent,
        Err(_) => Loaded::Invalid,
    }
}

/// Remove the deviation record of the task at `input`. True when one existed.
pub(super) fn remove(root: &Path, input: &str) -> Result<bool> {
    let Some(file) = record_file(root, input, KIND) else {
        return Ok(false);
    };
    match fs::remove_file(file) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

/// Position of the reviewer receipt with `digest` among `reports`, which are in the order they
/// were written.
fn receipt_position(reports: &[super::review::StoredReport], digest: &str) -> Option<usize> {
    reports.iter().rposition(|r| r.digest == digest)
}

/// `records` in the order their reviewer receipts were written, oldest first. The position in
/// the record does not decide: a verdict whose receipt is gone stays next to the one before it.
fn by_receipt_time(root: &Path, records: Vec<Verdict>) -> Vec<Verdict> {
    let reports = stored_reports_since(root, 0, ROLE);
    let mut last = 0;
    let mut keyed: Vec<(usize, Verdict)> = records
        .into_iter()
        .map(|v| {
            if let Some(at) = receipt_position(&reports, &v.reviewer_report_sha256) {
                last = at + 1;
            }
            (last, v)
        })
        .collect();
    keyed.sort_by_key(|(at, _)| *at);
    keyed.into_iter().map(|(_, v)| v).collect()
}

/// Verdicts recorded for the task, ordered by receipt time; none for an absent or invalid record.
fn verdicts(root: &Path, input: &str) -> Vec<Verdict> {
    match load(root, input) {
        Loaded::Present(record) => by_receipt_time(root, record.records),
        _ => vec![],
    }
}

/// Newest recorded verdict for the text of `block`; see [`Block::covered_by`].
fn verdict_for<'a>(verdicts: &'a [Verdict], block: &Block) -> Option<&'a Verdict> {
    verdicts
        .iter()
        .rev()
        .find(|v| v.entry == block.entry() && block.covered_by(&v.revision_sha256))
}

/// Whether the newest verdict recorded for the text of `block` is an APPROVE; see
/// [`Block::covered_by`].
fn approved(verdicts: &[Verdict], block: &Block) -> bool {
    verdict_for(verdicts, block).is_some_and(|v| v.verdict == "APPROVE")
}

/// Gaps of the task's deviations: an entry without exactly one valid status line, an applied entry
/// without an APPROVE of its text (as it is, or as it was with status `proposed` or `approved`) or
/// whose newest such APPROVE has `within_intent: false`, an
/// unreadable `deviations.md`, an unreadable record. Rejected, abandoned and unclassified entries
/// are never a gap.
pub(super) fn gaps(root: &Path, input: &str) -> Vec<String> {
    let mut gaps = vec![];
    let verdicts = match load(root, input) {
        Loaded::Present(record) => by_receipt_time(root, record.records),
        Loaded::Absent => vec![],
        Loaded::Invalid => {
            gaps.push(format!(
                "deviation record is invalid: {}; record the verdicts again with task-deviation",
                record_file(root, input, KIND)
                    .map(|f| f.display().to_string())
                    .unwrap_or_default()
            ));
            vec![]
        }
    };
    match entries(root, input) {
        Entries::Blocks(blocks) => {
            for block in blocks.values() {
                if !block.valid_status {
                    gaps.push(block.status_error());
                } else if block.status == "applied" && !approved(&verdicts, block) {
                    gaps.push(format!(
                        "deviation {} is applied without an APPROVE of this revision; run the reviewer on the current text and record it with task-deviation",
                        block.entry()
                    ));
                } else if block.status == "applied"
                    && verdict_for(&verdicts, block).is_some_and(|v| !v.within_intent)
                {
                    gaps.push(format!(
                        "deviation {} is applied, but the reviewer did not find it within the intent; revise the entry or run the reviewer again and record the new verdict with task-deviation",
                        block.entry()
                    ));
                }
            }
        }
        Entries::Invalid(error) => gaps.push(format!("deviations.md is invalid: {error}")),
        Entries::Absent | Entries::Unclassified => {}
    }
    gaps.extend(super::amendment::gaps(root, input));
    gaps.extend(super::attempt::gaps(root, input));
    gaps
}

/// Brief rows: per entry its class, status, newest revision and hash, the verdict for that text
/// and whether it covers it.
pub(super) fn summary(root: &Path, input: &str) -> Vec<Value> {
    let verdicts = verdicts(root, input);
    match entries(root, input) {
        Entries::Blocks(blocks) => blocks
            .values()
            .map(|block| {
                let verdict = verdict_for(&verdicts, block);
                let newest_any = verdicts.iter().rev().find(|v| v.entry == block.entry());
                json!({
                    "entry": block.entry(),
                    "class": block.class,
                    "status": block.status,
                    "revision": block.revision,
                    "revision_sha256": block.sha256,
                    "verdict": verdict.or(newest_any).map(|v| v.verdict.clone()),
                    "verdict_covers_current_text": verdict.is_some(),
                    "history": matches!(block.status.as_str(), "rejected" | "abandoned"),
                })
            })
            .collect(),
        Entries::Unclassified => vec![json!({"entry": null, "status": "unclassified"})],
        Entries::Invalid(error) => {
            vec![json!({"entry": null, "status": "invalid", "error": error})]
        }
        Entries::Absent => vec![],
    }
}

/// Resume rows of the task's entries: per entry its status, the verdict of the newest record for
/// the entry (whichever revision it covers) and whether a recorded verdict covers the newest
/// revision. Blocks without a valid status line are left out; they are a gap of their own.
pub(super) fn resume_rows(root: &Path, input: &str) -> Vec<Value> {
    let verdicts = verdicts(root, input);
    let Entries::Blocks(blocks) = entries(root, input) else {
        return vec![];
    };
    blocks
        .values()
        .filter(|block| block.valid_status)
        .map(|block| {
            let newest = verdicts.iter().rev().find(|v| v.entry == block.entry());
            json!({
                "entry": block.entry(),
                "status": block.status,
                "verdict": newest.map(|v| v.verdict.clone()),
                "current": verdict_for(&verdicts, block).is_some(),
            })
        })
        .collect()
}

/// Outcome lines for the `deviations.md` at `file`: one per entry (id, class, what changed,
/// verdict), or one line for a file without entries. Verdicts come from the record of `input`.
pub(super) fn outcome_lines(root: &Path, input: &str, file: &Path) -> Vec<String> {
    let verdicts = verdicts(root, input);
    match entries_in(file) {
        Entries::Blocks(blocks) => blocks
            .values()
            .map(|block| {
                let verdict = verdict_for(&verdicts, block)
                    .map_or("no verdict for this revision", |v| v.verdict.as_str());
                format!(
                    "{} r{} (class {}, {}): {}; verdict {}",
                    block.entry(),
                    block.revision,
                    block.class,
                    block.status,
                    block.changes,
                    verdict
                )
            })
            .collect(),
        Entries::Unclassified => vec!["deviations.md holds no D-n entries (unclassified)".into()],
        Entries::Invalid(error) => vec![format!("deviations.md is invalid: {error}")],
        Entries::Absent => vec![],
    }
}

/// `task-deviation --entry D-n [--reviewer-report AGENT_ID] [--json]`: record the deviation
/// reviewer's verdict on the newest block of the entry. Every refusal writes nothing.
/// With `--apply` or `--revoke` the entry is applied as an amendment or revoked
/// ([`super::amendment::run`]).
pub(super) fn run(root: &Path, _c: &Config, args: &[String]) -> Result<i32> {
    let entry = value(args, "--entry").ok_or("task-deviation requires --entry D-n")?;
    let selector = value(args, "--reviewer-report");
    let json_output = args.iter().any(|a| a == "--json");
    let active = active(root)?;
    let input = active["input"]
        .as_str()
        .ok_or("active task missing input")?
        .to_owned();
    let apply = args.iter().any(|a| a == "--apply");
    let revoke = args.iter().any(|a| a == "--revoke");
    if apply && revoke {
        return Err("task-deviation takes --apply or --revoke, not both".into());
    }
    if apply || revoke {
        return super::amendment::run(root, _c, &input, &entry, apply, json_output);
    }
    let not_found = || format!("entry {entry} not found in deviations.md");
    let block = match entries(root, &input) {
        Entries::Blocks(blocks) => blocks
            .into_values()
            .find(|b| b.entry() == entry)
            .ok_or_else(not_found)?,
        Entries::Invalid(error) => return Err(format!("deviations.md is invalid: {error}").into()),
        Entries::Absent | Entries::Unclassified => return Err(not_found().into()),
    };
    if !block.valid_status {
        return Err(block.status_error().into());
    }
    let all = stored_reports_since(root, 0, ROLE);
    let reports: Vec<_> = match &selector {
        Some(id) => {
            let chosen: Vec<_> = all.iter().filter(|r| &r.agent_id == id).collect();
            if chosen.is_empty() {
                let ids: Vec<&str> = all.iter().map(|r| r.agent_id.as_str()).collect();
                return Err(
                    format!("no receipt for agent {id}; candidates: {}", ids.join(", ")).into(),
                );
            }
            chosen
        }
        None => all.iter().collect(),
    };
    // Newest first: replies of this entry, parsed from the stored text.
    let replies: Vec<(&super::review::StoredReport, Value)> = reports
        .iter()
        .rev()
        .filter_map(|r| envelope(&r.text).ok().map(|v| (*r, v)))
        .filter(|(_, v)| v["entry"] == json!(entry))
        .collect();
    let Some((report, reply)) = replies
        .iter()
        .find(|(_, v)| v["revision_sha256"] == json!(block.sha256))
    else {
        if let Some((_, reply)) = replies.first() {
            return Err(format!(
                "reply for {entry} names revision hash {}, but the entry text now hashes to {}; the proposal changed after review",
                reply["revision_sha256"].as_str().unwrap_or("none"),
                block.sha256
            )
            .into());
        }
        return Err(format!(
            "no {ROLE} receipt holds a reply for {entry} at this revision; run the reviewer on the current text"
        )
        .into());
    };
    if selector.is_some() {
        // The newest reply for this text decides; an older receipt cannot be chosen over it.
        let newest = all
            .iter()
            .rev()
            .filter_map(|r| envelope(&r.text).ok().map(|v| (r, v)))
            .find(|(_, v)| {
                v["entry"] == json!(entry) && v["revision_sha256"] == json!(block.sha256)
            });
        if let Some((newer, _)) = newest.filter(|(n, _)| n.digest != report.digest) {
            return Err(format!(
                "a newer receipt of agent {} holds a reply for {entry} at this revision; record that one",
                newer.agent_id
            )
            .into());
        }
    }
    let role = reply["role"].as_str().unwrap_or("none");
    if role != ROLE {
        return Err(format!("reply role is {role}; a deviation is judged by {ROLE}").into());
    }
    let verdict = reply["verdict"].as_str().unwrap_or_default();
    if !matches!(verdict, "APPROVE" | "REVISE" | "REJECT") {
        return Err(format!(
            "reply verdict is {}; it must be APPROVE, REVISE or REJECT",
            reply["verdict"]
        )
        .into());
    }
    let within_intent = reply["within_intent"].as_bool().unwrap_or(false);
    let intent_requirements: Vec<String> = reply["intent_requirements"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect();
    let mut record = match load(root, &input) {
        Loaded::Present(record) => record,
        Loaded::Absent => DeviationRecord {
            task: task_id(root, &input),
            records: vec![],
            revocations: vec![],
        },
        Loaded::Invalid => {
            return Err(format!(
                "deviation record is invalid: {}; it is not changed",
                record_file(root, &input, KIND)
                    .map(|f| f.display().to_string())
                    .unwrap_or_default()
            )
            .into())
        }
    };
    // A receipt older than the newest verdict recorded for this text, whatever its status line
    // was, is not recorded: it would stand after that verdict.
    let chosen = receipt_position(&all, &report.digest);
    let newer = record
        .records
        .iter()
        .filter(|v| v.entry == entry && block.same_text(&v.revision_sha256))
        .filter_map(|v| receipt_position(&all, &v.reviewer_report_sha256).map(|at| (at, v)))
        .max_by_key(|(at, _)| *at)
        .filter(|(at, _)| chosen.is_some_and(|chosen| *at > chosen));
    if let Some((_, v)) = newer {
        return Err(format!(
            "a newer verdict ({} of agent {}) is recorded for the text of {entry}; the receipt of agent {} is older and is not recorded",
            v.verdict, v.reviewer_agent_id, report.agent_id
        )
        .into());
    }
    // A repeat only when the newest verdict of this text is the same; a verdict that differs from
    // the newest one is recorded again, so it decides.
    let repeat = record
        .records
        .iter()
        .rev()
        .find(|v| v.entry == entry && v.revision_sha256 == block.sha256)
        .is_some_and(|v| v.verdict == verdict);
    if !repeat {
        record.records.push(Verdict {
            entry: entry.clone(),
            revision: block.revision,
            revision_sha256: block.sha256.clone(),
            verdict: verdict.to_owned(),
            within_intent,
            intent_requirements,
            reviewer_agent_id: report.agent_id.clone(),
            reviewer_report_sha256: report.digest.clone(),
            recorded_at: crate::process::utc_timestamp(),
        });
        write_record(root, &input, KIND, &serde_json::to_value(&record)?)?;
    }
    if json_output {
        println!(
            "{}",
            json!({"entry": entry, "revision": block.revision, "revision_sha256": block.sha256,
                "verdict": verdict, "within_intent": within_intent,
                "reviewer_agent_id": report.agent_id, "recorded": !repeat})
        );
    } else if repeat {
        println!("{entry} r{}: already recorded", block.revision);
    } else {
        println!("{entry} r{}: {verdict} recorded", block.revision);
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_hash_their_normalized_text_and_skip_fenced_headings() {
        let text = "# Deviations\n\n## D-1 r1\n\n- **Status:** proposed  \r\n\n```\n## D-9 r1\n```\n\n## D-1 r2\n- **Status:** applied\n\n\n## Notes\n";
        let blocks = parse(text).unwrap();
        assert_eq!(blocks.len(), 2);
        assert_eq!(blocks[0].status, "proposed");
        assert_eq!(
            blocks[0].sha256,
            block_hash(&[
                "## D-1 r1",
                "",
                "- **Status:** proposed",
                "",
                "```",
                "## D-9 r1",
                "```",
                ""
            ])
        );
        assert_eq!(
            (blocks[1].revision, blocks[1].status.as_str()),
            (2, "applied")
        );
        assert_eq!(
            blocks[1].sha256,
            block_hash(&["## D-1 r2", "- **Status:** applied"])
        );
        assert!(parse("## D-1 r2\n## D-1 r2\n").is_err());
        assert!(parse("## D-1 r2\n## D-1 r1\n").is_err());
    }
}
