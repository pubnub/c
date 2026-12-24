//! Local installation checks, activity receipts, progress and measured output comparisons.
//! No provider calls or token-price estimates occur here. Benchmark argv runs twice;
//! supply read-only commands or disposable fixtures because commands are not sandboxed.
use super::*;
use serde::Deserialize;

/// Path of a subagent's final text relative to `shared_dir`, or `None` when the host-supplied
/// `agent_id` is not a safe file name (empty, long, or outside `[A-Za-z0-9_-]`).
///
/// The SubagentStop hook writes it and `task-review`/`complete` read it, so both derive the path
/// from the id instead of trusting a path stored in a receipt.
pub fn reviewer_text_path(agent_id: &str) -> Option<String> {
    let safe = !agent_id.is_empty()
        && agent_id.len() <= 128
        && agent_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    safe.then(|| format!("reviews/{agent_id}.final.txt"))
}
/// Directory shared by the main checkout and every linked worktree: `<git common dir>/harness-shared`.
///
/// Hook receipts for reviewers and their final texts go here because the hook runs in the session's
/// project root, which is not necessarily the worktree whose task is being reviewed. Outside Git the
/// store falls back to `harness-shared` beside the runtime directory.
pub fn shared_dir(root: &Path) -> PathBuf {
    let common = std::process::Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["rev-parse", "--path-format=absolute", "--git-common-dir"])
        .output()
        .ok()
        .filter(|out| out.status.success())
        .and_then(|out| String::from_utf8(out.stdout).ok())
        .map(|text| PathBuf::from(text.trim()));
    match common {
        Some(git_dir) => git_dir.join("harness-shared"),
        None => root.join(".git").join("harness-shared"),
    }
}
/// Append one non-sensitive receipt under the checkout lock. Never record prompts, argv or env values.
pub fn activity(root: &Path, operation: &str, status: &str) -> Result<()> {
    activity_with(root, operation, status, json!({}))
}
/// Append a receipt with extra object fields, for example a hook `decision` and `rule`.
/// The four base fields (time, pid, operation, status) cannot be overridden.
pub fn activity_with(root: &Path, operation: &str, status: &str, extra: Value) -> Result<()> {
    fs::create_dir_all(crate::state::directory(root))?;
    append_row(
        &crate::state::directory(root).join("activity.jsonl"),
        receipt_row(operation, status, extra)?,
    )
}
/// Append a receipt to the store shared by all worktrees of this repository, under the store lock.
pub fn shared_receipt(root: &Path, operation: &str, status: &str, extra: Value) -> Result<()> {
    let dir = shared_dir(root);
    fs::create_dir_all(&dir)?;
    let _lock = shared_lock(&dir)?;
    append_row(
        &dir.join("receipts.jsonl"),
        receipt_row(operation, status, extra)?,
    )
}
/// Exclusive lock on the shared store; held by appends and by pruning so a rewrite cannot drop rows.
pub(crate) fn shared_lock(dir: &Path) -> Result<File> {
    let file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(dir.join(".lock"))?;
    file.lock_exclusive()?;
    Ok(file)
}
/// Remove shared receipts and final texts older than `max_age`, except those of `keep` agents.
///
/// A receipt is kept when its row time is recent or its `agent_id` is in `keep`. A final text is kept
/// when its agent is in `keep` or its file was modified recently. Returns the number of removed items.
pub fn prune_shared(
    root: &Path,
    keep: &BTreeSet<String>,
    max_age: std::time::Duration,
) -> Result<usize> {
    let dir = shared_dir(root);
    if !dir.is_dir() {
        return Ok(0);
    }
    let _lock = shared_lock(&dir)?;
    let cutoff_ms = SystemTime::now()
        .checked_sub(max_age)
        .unwrap_or(UNIX_EPOCH)
        .duration_since(UNIX_EPOCH)?
        .as_millis();
    let mut removed = 0;
    let receipts = dir.join("receipts.jsonl");
    if let Ok(text) = fs::read_to_string(&receipts) {
        let mut kept = String::new();
        for line in text.lines() {
            let row: Option<Value> = serde_json::from_str(line).ok();
            let recent = row.as_ref().is_some_and(|row| {
                row["time_unix_ms"]
                    .as_u64()
                    .is_none_or(|time| u128::from(time) >= cutoff_ms)
                    || row["agent_id"]
                        .as_str()
                        .is_some_and(|agent| keep.contains(agent))
            });
            if recent {
                kept.push_str(line);
                kept.push('\n');
            } else {
                removed += 1;
            }
        }
        let tmp = dir.join("receipts.jsonl.tmp");
        fs::write(&tmp, kept)?;
        fs::rename(&tmp, &receipts)?;
    }
    for entry in fs::read_dir(dir.join("reviews"))
        .into_iter()
        .flatten()
        .flatten()
    {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(agent) = name.strip_suffix(".final.txt") else {
            continue;
        };
        if keep.contains(agent) {
            continue;
        }
        let modified = entry
            .metadata()
            .and_then(|meta| meta.modified())
            .ok()
            .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |elapsed| elapsed.as_millis());
        if modified < cutoff_ms && fs::remove_file(entry.path()).is_ok() {
            removed += 1;
        }
    }
    Ok(removed)
}
/// Parse the shared receipt store, skipping malformed lines; empty when nothing was recorded yet.
pub fn shared_receipts(root: &Path) -> Vec<Value> {
    fs::read_to_string(shared_dir(root).join("receipts.jsonl"))
        .unwrap_or_default()
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect()
}
/// Base receipt row: the caller's object fields plus time, pid, operation and status.
fn receipt_row(operation: &str, status: &str, extra: Value) -> Result<Value> {
    let mut row = extra;
    if !row.is_object() {
        row = json!({});
    }
    row["time_unix_ms"] = json!(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis());
    row["pid"] = json!(std::process::id());
    row["operation"] = json!(operation);
    row["status"] = json!(status);
    Ok(row)
}
/// Append one JSON line to `path` while holding its exclusive lock.
fn append_row(path: &Path, row: Value) -> Result<()> {
    use std::io::Write;
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    // Windows grants the lock only to a handle with read or write access, and append is neither.
    #[cfg(windows)]
    options.read(true);
    let mut file = options.open(path)?;
    file.lock_exclusive()?;
    writeln!(file, "{row}")?;
    FileExt::unlock(&file)?;
    Ok(())
}
/// Persist an atomic stage snapshot for external UI watchers; never invent test counts.
pub fn progress(
    run: &Path,
    id: &str,
    profile: &str,
    selected: &BTreeSet<String>,
    done: &BTreeMap<String, StageResult>,
    running: &[String],
    status: &str,
) -> Result<()> {
    let stages: Vec<_>=selected.iter().map(|name|json!({"id":name,"status":done.get(name).map(|s|s.status.as_str()).unwrap_or(if running.contains(name){"running"}else{"pending"})})).collect();
    write_json(
        &run.join("progress.json"),
        &json!({"run_id":id,"profile":profile,"owner_pid":std::process::id(),"owner_context":process::owner_context(),"updated_unix_ms":SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis(),"status":status,"finished_stages":done.len(),"total_stages":selected.len(),"stages":stages,"note":"Stage counts are not test counts. Read final verification reports for test totals."}),
    )
}
/// Render the default `progress` output: one verdict line in the `verify` style and, for a failed
/// run, one line per failed stage with the `explain` command. The full snapshot stays behind `--json`.
///
/// # Parameters
/// - `root`: Repository root.
/// - `snapshot`: Final snapshot, possibly marked `orphaned` or `timed_out` by the waiter.
fn compact_progress(root: &Path, snapshot: &Value) -> String {
    let id = snapshot["run_id"].as_str().unwrap_or("unknown");
    let run = crate::state::directory(root).join("runs").join(id);
    let record: Option<Value> = fs::read(run.join("verify.json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok());
    let stages = record
        .as_ref()
        .and_then(|r| r["stages"].as_array())
        .cloned()
        .unwrap_or_default();
    let status = if snapshot["orphaned"] == true {
        "ORPHANED".to_string()
    } else if snapshot["timed_out"] == true {
        "TIMED_OUT".to_string()
    } else {
        let status = snapshot["status"].as_str().unwrap_or("unknown");
        let skipped = stages
            .iter()
            .filter(|s| s["status"] == crate::model::NOT_APPLICABLE)
            .count();
        if status == "passed" && skipped > 0 {
            format!("PASSED ({} stages, {skipped} not applicable)", stages.len())
        } else {
            status.to_uppercase()
        }
    };
    let profile = snapshot["profile"]
        .as_str()
        .or_else(|| record.as_ref().and_then(|r| r["profile"].as_str()))
        .unwrap_or("unknown");
    let evidence = if record.is_some() {
        run.join("verify.json")
    } else {
        run.join("progress.json")
    };
    let mut out = format!(
        "{status} profile={profile} run={id} stages={}/{}; evidence={}",
        snapshot["finished_stages"],
        snapshot["total_stages"],
        crate::paths::shown(&evidence).display()
    );
    if let Some(error) = snapshot["error"].as_str() {
        out.push_str(&format!("\nerror: {error}"));
    }
    for stage in stages.iter().filter(|s| s["status"] == "failed") {
        let stage_id = stage["id"].as_str().unwrap_or("unknown");
        out.push_str(&format!(
            "\nFAILED {stage_id} {:.2}s; explain: {launcher} explain {id} --stage {stage_id}",
            stage["seconds"].as_f64().unwrap_or(0.0),
            launcher = crate::cli::launcher_label()
        ));
    }
    out
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Comparison {
    cases: Vec<Case>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    id: String,
    plain: Vec<String>,
    filtered: Vec<String>,
    exit_code: i32,
    #[serde(default)]
    required_strings: Vec<String>,
}
/// Compare explicit command pairs on exit status, selected information, output bytes and wall time.
/// Logs remain untouched; byte savings are not tokenizer or provider-billing measurements.
fn compare(root: &Path, input: &str) -> Result<Value> {
    let manifest: Comparison = serde_json::from_slice(&fs::read(input)?)?;
    if manifest.cases.is_empty() {
        return Err("comparison requires cases".into());
    }
    let dir = crate::state::directory(root)
        .join("benchmarks")
        .join(format!(
            "trial-{}",
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
        ));
    fs::create_dir_all(&dir)?;
    let mut cases = Vec::new();
    for (index, case) in manifest.cases.iter().enumerate() {
        let mut measurements = BTreeMap::new();
        for (kind, argv) in [("plain", &case.plain), ("filtered", &case.filtered)] {
            if argv.is_empty() {
                return Err("comparison argv cannot be empty".into());
            }
            let stage = Stage {
                description: None,
                argv: argv.clone(),
                needs: vec![],
                timeout_seconds: 600,
                require_env: vec![],
                env: BTreeMap::new(),
                coverage: vec![],
                report: None,
                collect: vec![],
            };
            let result = process::run(&format!("case-{index}-{kind}"), &stage, root, &dir, 1);
            let mut bytes = fs::read(&result.stdout).unwrap_or_default();
            bytes.extend(fs::read(&result.stderr).unwrap_or_default());
            let text = String::from_utf8_lossy(&bytes);
            let missing: Vec<_> = case
                .required_strings
                .iter()
                .filter(|needle| !text.contains(needle.as_str()))
                .collect();
            measurements.insert(kind,json!({"bytes":bytes.len(),"seconds":result.seconds,"exit_code":result.exit_code,"expected_exit":case.exit_code,"information_checks_passed":missing.is_empty(),"missing_strings":missing,"stdout":result.stdout,"stderr":result.stderr,"sha256":lower_hex(Sha256::digest(&bytes))}));
        }
        let raw = measurements["plain"]["bytes"].as_f64().unwrap();
        let compact = measurements["filtered"]["bytes"].as_f64().unwrap();
        let valid = measurements
            .values()
            .all(|v| v["exit_code"] == case.exit_code && v["information_checks_passed"] == true);
        cases.push(json!({"id":case.id,"checks_passed":valid,"byte_reduction_percent":if raw>0.0 {Some(100.0*(raw-compact)/raw)}else{None},"measurements":measurements}));
    }
    Ok(
        json!({"schema_version":1,"all_checks_passed":cases.iter().all(|v|v["checks_passed"]==true),"cases":cases,"log_directory":dir,"note":"Explicit string checks do not prove semantic equivalence. Output bytes are not exact tokens or bill savings. Commands run sequentially; timings include warm-cache effects."}),
    )
}
/// Aggregate actual externally measured task costs, including failed attempts.
fn cost_report(input: &str) -> Result<Value> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Attempt {
        task: String,
        strategy: String,
        cost_usd: f64,
        verified: bool,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Costs {
        attempts: Vec<Attempt>,
    }
    let data: Costs = serde_json::from_slice(&fs::read(input)?)?;
    let mut strategies: BTreeMap<String, (f64, BTreeSet<String>)> = BTreeMap::new();
    for row in data.attempts {
        if !row.cost_usd.is_finite()
            || row.cost_usd < 0.0
            || row.task.is_empty()
            || row.strategy.is_empty()
        {
            return Err(
                "cost rows require task, strategy and finite nonnegative actual cost_usd".into(),
            );
        }
        let entry = strategies.entry(row.strategy).or_default();
        entry.0 += row.cost_usd;
        if row.verified {
            entry.1.insert(row.task);
        }
    }
    Ok(
        json!({"strategies":strategies.into_iter().map(|(strategy,(cost,tasks))|json!({"strategy":strategy,"total_cost_usd":cost,"verified_tasks":tasks.len(),"cost_per_verified_task_usd":if tasks.is_empty(){None}else{Some(cost/tasks.len() as f64)}})).collect::<Vec<_>>(),"note":"Uses supplied actual costs, including failed attempts. Does not estimate provider usage or certify supplied verification flags."}),
    )
}
/// Dispatch local operations. `--output` writes the same JSON that is printed.
pub fn dispatch(root: &Path, c: &Config, command: &str, args: &[String]) -> Result<i32> {
    let result = match command {
        "self-check" => {
            let mut report = extensions::client().self_check(root, c)?;
            report["command_drift"] = extensions::command_drift(root, c);
            report
        }
        "complete" => task::completion(root, c)?,
        "activity" => {
            let limit = value(args, "--limit")
                .unwrap_or("20".into())
                .parse::<usize>()?
                .min(200);
            // Local receipts of this checkout and shared receipts of all worktrees, each tagged with
            // its store, newest `limit` kept, oldest first.
            let mut rows: Vec<Value> =
                fs::read_to_string(crate::state::directory(root).join("activity.jsonl"))
                    .unwrap_or_default()
                    .lines()
                    .map(|line| {
                        serde_json::from_str::<Value>(line).map(|mut row| {
                            row["store"] = json!("local");
                            row
                        })
                    })
                    .collect::<std::result::Result<_, _>>()?;
            rows.extend(shared_receipts(root).into_iter().map(|mut row| {
                row["store"] = json!("shared");
                row
            }));
            rows.sort_by_key(|row| row["time_unix_ms"].as_u64().unwrap_or(0));
            let rows = rows.split_off(rows.len().saturating_sub(limit));
            json!({"events":rows})
        }
        "progress" => {
            let wait = args.iter().any(|arg| arg == "--wait");
            let limit = value(args, "--timeout")
                .unwrap_or_else(|| "1800".into())
                .parse::<u64>()?;
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(limit);
            // Optional RUN: the first bare word that is not the value of --timeout.
            let named = args
                .iter()
                .enumerate()
                .find(|(i, a)| !a.starts_with('-') && (*i == 0 || args[*i - 1] != "--timeout"))
                .map(|(_, a)| a.clone());
            let id = match &named {
                Some(id) => id.clone(),
                None => fs::read_to_string(crate::state::directory(root).join("current"))?,
            };
            loop {
                if !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
                    return Err("invalid current run".into());
                }
                let mut snapshot: Value = serde_json::from_slice(&fs::read(
                    crate::state::directory(root)
                        .join("runs")
                        .join(&id)
                        .join("progress.json"),
                )?)?;
                if !wait || snapshot["status"] != "running" {
                    break snapshot;
                }
                // A crashed runner leaves a running snapshot; stop waiting for a dead owner.
                let owner = snapshot["owner_pid"].as_i64().unwrap_or(0) as i32;
                // The probe answers alive whenever it cannot tell (on Windows: `tasklist` missing,
                // failing, slow or unreadable), so the wait then runs to its timeout and never
                // calls a live run orphaned.
                let alive = crate::jobs::alive(i64::from(owner));
                let observable = snapshot["owner_context"]
                    .as_str()
                    .is_none_or(|context| process::owner_context().as_deref() == Some(context));
                snapshot["owner_observable"] = json!(observable);
                if observable && !alive {
                    snapshot["orphaned"] = json!(true);
                    break snapshot;
                }
                if std::time::Instant::now() >= deadline {
                    snapshot["timed_out"] = json!(true);
                    break snapshot;
                }
                std::thread::sleep(std::time::Duration::from_secs(2));
            }
        }
        "compare" => compare(
            root,
            &value(args, "--input").ok_or("compare requires --input")?,
        )?,
        "cost-report" => {
            cost_report(&value(args, "--input").ok_or("cost-report requires --input")?)?
        }
        _ => return Err("unknown local operation".into()),
    };
    if let Some(output) = value(args, "--output") {
        write_json(Path::new(&output), &result)?;
    }
    if command == "progress" && !args.iter().any(|arg| arg == "--json") {
        println!("{}", compact_progress(root, &result));
    } else {
        println!("{}", serde_json::to_string_pretty(&result)?);
    }
    Ok(
        if result.get("complete") == Some(&json!(false))
            || result.get("ready") == Some(&json!(false))
            || result.get("all_checks_passed") == Some(&json!(false))
            || result.get("orphaned") == Some(&json!(true))
            || result.get("timed_out") == Some(&json!(true))
            || (command == "progress"
                && args.iter().any(|arg| arg == "--wait")
                && result["status"] != "passed")
        {
            1
        } else {
            0
        },
    )
}

#[cfg(test)]
mod prune_tests {
    use super::*;
    use std::time::Duration;

    fn backdate(path: &Path) {
        let file = OpenOptions::new().write(true).open(path).unwrap();
        file.set_modified(UNIX_EPOCH + Duration::from_secs(1))
            .unwrap();
    }

    /// Each append takes the file's exclusive lock. Windows refuses that lock on a handle opened
    /// for appending only, so every command that logs its activity failed there.
    #[test]
    fn append_row_locks_and_appends_one_line_per_call() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("activity.jsonl");
        append_row(&path, json!({"n": 1})).unwrap();
        append_row(&path, json!({"n": 2})).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "{\"n\":1}\n{\"n\":2}\n");
    }

    #[test]
    fn prune_drops_only_old_unkept_rows_and_texts() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let store = shared_dir(root);
        fs::create_dir_all(store.join("reviews")).unwrap();
        let kept_row =
            json!({"time_unix_ms": 1, "operation": "hook-stop:r", "agent_id": "old-kept"});
        let gone_row =
            json!({"time_unix_ms": 1, "operation": "hook-stop:r", "agent_id": "old-gone"});
        fs::write(
            store.join("receipts.jsonl"),
            format!("{kept_row}\n{gone_row}\n"),
        )
        .unwrap();
        shared_receipt(root, "hook-role:r", "reported", json!({})).unwrap();
        for agent in ["old-kept", "old-gone"] {
            let file = store.join(format!("reviews/{agent}.final.txt"));
            fs::write(&file, "text").unwrap();
            backdate(&file);
        }
        fs::write(store.join("reviews/new.final.txt"), "text").unwrap();
        fs::write(store.join("reviews/stray.tmp"), "not a text").unwrap();
        backdate(&store.join("reviews/stray.tmp"));

        let keep: BTreeSet<String> = ["old-kept".to_owned()].into();
        let removed = prune_shared(root, &keep, Duration::from_secs(24 * 60 * 60)).unwrap();

        assert_eq!(removed, 2, "one old row and one old text");
        let rows = fs::read_to_string(store.join("receipts.jsonl")).unwrap();
        assert!(rows.contains("old-kept"));
        assert!(!rows.contains("old-gone"));
        assert!(rows.contains("hook-role:r"));
        assert!(store.join("reviews/old-kept.final.txt").is_file());
        assert!(!store.join("reviews/old-gone.final.txt").exists());
        assert!(store.join("reviews/new.final.txt").is_file());
        assert!(store.join("reviews/stray.tmp").is_file());
    }
}
