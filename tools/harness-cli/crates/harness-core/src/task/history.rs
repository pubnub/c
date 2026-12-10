//! Historical task handoffs shared by all linked worktrees in one repository.

use crate::{cli::value, evidence::write_json, model::Config, operations, Result};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{ErrorKind, Read},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

fn valid_entry(id: &str) -> bool {
    id.len() == 64 && id.bytes().all(|byte| byte.is_ascii_hexdigit())
}

pub(super) fn archive(root: &Path, config: &Config, args: &[String]) -> Result<i32> {
    let id = value(args, "--id").ok_or("task-archive requires --id TASK")?;
    if id.trim().is_empty() {
        return Err("task-archive requires a nonempty task ID".into());
    }
    let summary_file = value(args, "--summary").ok_or("task-archive requires --summary FILE")?;
    let mut summary = String::new();
    fs::File::open(summary_file)?
        .take(65_537)
        .read_to_string(&mut summary)?;
    if summary.trim().is_empty() || summary.len() > 65_536 {
        return Err("task handoff must be nonempty UTF-8 Markdown of at most 64 KiB".into());
    }
    let pointer = crate::state::directory(root).join("active-task.json");
    let active = fs::read(&pointer)?;
    let selection: Value = serde_json::from_slice(&active)?;
    let plan_path = selection["plan"]
        .as_str()
        .ok_or("active task missing plan")?;
    let result = super::completion(root, config)?;
    // The outcome step runs first and is stored before anything else changes, so a refused
    // archive still leaves the outcome of the work done so far. A task without a drafts folder
    // keeps its outcome only in the archive entry.
    let input = selection["input"]
        .as_str()
        .ok_or("active task missing input")?;
    let outcome = super::outcome::render(root, config, &id, input, &result)?;
    super::outcome::store(root, &id, &outcome, false)?;
    if result["complete"] != true {
        println!("{}", serde_json::to_string_pretty(&result)?);
        return Ok(1);
    }
    let plan: Value = serde_json::from_slice(&fs::read(plan_path)?)?;
    let plan_hash = result["plan_hash"]
        .as_str()
        .filter(|id| valid_entry(id))
        .ok_or("completion missing a valid plan hash")?;
    if fs::read(&pointer)? != active || plan["plan_hash"] != plan_hash {
        return Err("active task changed while archiving; retry from the current checkout".into());
    }

    let entry = crate::evidence::lower_hex(Sha256::digest(serde_json::to_vec(&(plan_hash, &id))?));
    let shared = operations::shared_dir(root);
    let path = shared.join("history").join(format!("{entry}.json"));
    fs::create_dir_all(&shared)?;
    let _lock = operations::shared_lock(&shared)?;
    let created = !path.try_exists()?;
    if created {
        let task_file = selection["input"].as_str().and_then(|p| fs::read(p).ok());
        let task_json: Value = task_file
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or(Value::Null);
        let superseded = superseded_records(root, &id, &task_json);
        write_json(
            &path,
            &json!({
                "schema_version": 1,
                "entry": entry,
                "task_id": id,
                "completed_at_ms": SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis(),
                "baseline": plan["baseline"],
                "source_fingerprint": plan["source_fingerprint"],
                "profiles": plan["profiles"],
                "summary": summary,
                "outcome": outcome,
                "verdict": "passed",
                "requirement_count": result["requirements"].as_array().map_or(0, Vec::len),
                "summary_kind": "historical_handoff",
                "superseded": superseded,
                "approvals": task_json["approvals"],
            }),
        )?;
    }
    // The archived task is finished: drop the pointer so `complete` no longer reads its plan.
    // The pointer was verified above to be the bytes this call evaluated.
    match fs::remove_file(&pointer) {
        Ok(()) => {}
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    println!("{}", json!({"entry": entry, "created": created}));
    Ok(0)
}

/// Records in `<drafts root>/ID/superseded/` as `{name, text[, approval]}`, sorted by name. The
/// approval block comes from the matching `superseded:STAGE:STAMP` entry in task.json decisions.
fn superseded_records(root: &Path, id: &str, task: &Value) -> Vec<Value> {
    let folder = super::documents::drafts_root(root)
        .join(id)
        .join(super::approve::SUPERSEDED);
    let mut names: Vec<String> = fs::read_dir(folder.as_path())
        .into_iter()
        .flatten()
        .flatten()
        .filter(|file| file.path().is_file())
        .filter_map(|file| file.file_name().into_string().ok())
        .collect();
    names.sort();
    names
        .into_iter()
        .filter_map(|name| {
            let text = fs::read_to_string(folder.join(&name)).ok()?;
            let stem = name
                .rsplit_once('.')
                .map_or(name.as_str(), |(stem, _)| stem);
            let key = stem
                .split_once('-')
                .map(|(stage, stamp)| format!("{}{stage}:{stamp}", super::approve::SUPERSEDED_KEY));
            let approval = key
                .and_then(|key| task["decisions"][key].as_str().map(str::to_owned))
                .and_then(|raw| serde_json::from_str::<Value>(&raw).ok());
            let mut row = json!({"name": name, "text": text});
            if let Some(approval) = approval {
                row["approval"] = approval;
            }
            Some(row)
        })
        .collect()
}

fn entries(dir: &Path, task: Option<&str>) -> Result<Vec<Value>> {
    let mut entries = Vec::new();
    match fs::read_dir(dir) {
        Ok(files) => {
            for file in files {
                let file = file?;
                let name = file.file_name();
                if !name
                    .to_str()
                    .and_then(|name| name.strip_suffix(".json"))
                    .is_some_and(valid_entry)
                {
                    continue;
                }
                if !file.file_type()?.is_file() {
                    continue;
                }
                let row: Value = serde_json::from_slice(&fs::read(file.path())?)?;
                let entry_id = name.to_str().and_then(|name| name.strip_suffix(".json"));
                if row["entry"].as_str() != entry_id || !row["completed_at_ms"].is_u64() {
                    return Err(format!("invalid history entry: {}", file.path().display()).into());
                }
                if task.is_some_and(|id| row["task_id"] != id) {
                    continue;
                }
                entries.push(json!({
                    "entry": row["entry"],
                    "task_id": row["task_id"],
                    "completed_at_ms": row["completed_at_ms"],
                    "profiles": row["profiles"],
                }));
            }
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    entries.sort_by(|a, b| {
        b["completed_at_ms"]
            .as_u64()
            .cmp(&a["completed_at_ms"].as_u64())
            .then_with(|| a["entry"].as_str().cmp(&b["entry"].as_str()))
    });
    Ok(entries)
}

fn prune(root: &Path, keep: usize, apply: bool) -> Result<Value> {
    let store = operations::shared_dir(root);
    let dir = store.join("history");
    let _lock = if dir.is_dir() {
        Some(operations::shared_lock(&store)?)
    } else {
        None
    };
    let entries = entries(&dir, None)?;
    let candidates = &entries[keep.min(entries.len())..];
    let mut removed = Vec::new();
    if apply {
        for row in candidates.iter().rev() {
            let id = row["entry"].as_str().ok_or("missing history entry id")?;
            fs::remove_file(dir.join(format!("{id}.json")))?;
            removed.push(id);
        }
    }
    Ok(json!({"keep": keep, "preview": !apply, "candidates": candidates, "removed": removed}))
}

pub(crate) fn list(root: &Path, args: &[String]) -> Result<i32> {
    let apply = args.iter().any(|arg| arg == "--apply");
    if let Some(keep) = value(args, "--prune-keep") {
        if ["--entry", "--limit", "--task"]
            .iter()
            .any(|flag| value(args, flag).is_some())
        {
            return Err("--prune-keep cannot be combined with listing or entry options".into());
        }
        let keep = keep.parse::<usize>()?;
        println!(
            "{}",
            serde_json::to_string_pretty(&prune(root, keep, apply)?)?
        );
        return Ok(0);
    }
    if apply {
        return Err("--apply requires --prune-keep".into());
    }
    let dir = operations::shared_dir(root).join("history");
    let task = value(args, "--task");
    let result = if let Some(id) = value(args, "--entry") {
        if !valid_entry(&id) || value(args, "--limit").is_some() || task.is_some() {
            return Err("pass a 64-digit --entry ID by itself, or use --limit / --task".into());
        }
        let record: Value = serde_json::from_slice(&fs::read(dir.join(format!("{id}.json")))?)?;
        json!({"entries": [record]})
    } else {
        let limit = value(args, "--limit")
            .unwrap_or_else(|| "20".into())
            .parse::<usize>()?
            .min(200);
        let mut entries = entries(&dir, task.as_deref())?;
        entries.truncate(limit);
        json!({"entries": entries})
    };
    println!("{}", serde_json::to_string_pretty(&result)?);
    Ok(0)
}
