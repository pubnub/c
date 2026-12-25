//! Optional aggregate usage accounting from a Claude SessionEnd transcript.
//!
//! Repeated/partial usage events merge by message ID and maximum observed counters. Missing
//! usage remains unavailable; transcript text and fabricated per-phase costs are not stored.
//!
//! # Usage
//! Invoked by `tools/harness.sh hook session-end` with hook JSON on standard input.

use crate::Result;
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{BufRead, BufReader, Write},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
/// Append aggregate observed transcript usage to local telemetry; absent transcripts produce unavailable usage rather than an estimate.
///
/// # Parameters
/// - `root`: Repository root used to resolve paths and execute commands.
/// - `event`: Hook name, or structured lifecycle event for telemetry.
pub fn record(root: &Path, event: &Value) -> Result<()> {
    let mut records: BTreeMap<String, BTreeMap<String, u64>> = BTreeMap::new();
    if let Some(path) = event["transcript_path"].as_str() {
        if let Ok(file) = File::open(path) {
            for line in BufReader::new(file)
                .lines()
                .map_while(std::result::Result::ok)
            {
                let Ok(value) = serde_json::from_str::<Value>(&line) else {
                    continue;
                };
                let message = &value["message"];
                let Some(id) = message["id"].as_str() else {
                    continue;
                };
                let Some(usage) = message["usage"].as_object() else {
                    continue;
                };
                for key in [
                    "input_tokens",
                    "output_tokens",
                    "cache_read_input_tokens",
                    "cache_creation_input_tokens",
                ] {
                    if let Some(n) = usage.get(key).and_then(Value::as_u64) {
                        let counter = records
                            .entry(id.into())
                            .or_default()
                            .entry(key.into())
                            .or_default();
                        *counter = (*counter).max(n);
                    }
                }
            }
        }
    }
    let mut totals: BTreeMap<String, u64> = BTreeMap::new();
    for record in records.values() {
        for (key, n) in record {
            *totals.entry(key.clone()).or_default() += n;
        }
    }
    let value = json!({"time":SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs_f64(),"session_id":event["session_id"],"available":!records.is_empty(),"messages_with_usage":records.len(),"usage":totals,"scope":"main transcript only; per-phase usage unavailable"});
    fs::create_dir_all(crate::state::directory(root))?;
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(crate::state::directory(root).join("telemetry.jsonl"))?;
    writeln!(file, "{value}")?;
    Ok(())
}

/// Summarize observed message usage across explicitly supplied JSONL files without storing text.
/// IDs are deduplicated across files; cumulative/partial counters use maxima, not sums.
/// This reports observed steps, not network retries, authoritative billing or proven final output.
pub fn report(paths: &[String]) -> Result<i32> {
    let mut records: BTreeMap<String, BTreeMap<String, u64>> = BTreeMap::new();
    let mut files = std::collections::BTreeSet::new();
    for path in paths {
        let path = crate::paths::canonicalize(path)?;
        if !files.insert(path.clone()) {
            continue;
        }
        for line in BufReader::new(File::open(path)?).lines() {
            let line = line?;
            let Ok(row) = serde_json::from_str::<Value>(&line) else {
                continue;
            };
            let message = &row["message"];
            let (Some(id), Some(usage)) = (message["id"].as_str(), message["usage"].as_object())
            else {
                continue;
            };
            for key in [
                "input_tokens",
                "output_tokens",
                "cache_read_input_tokens",
                "cache_creation_input_tokens",
            ] {
                if let Some(value) = usage.get(key).and_then(Value::as_u64) {
                    let slot = records
                        .entry(id.into())
                        .or_default()
                        .entry(key.into())
                        .or_default();
                    *slot = (*slot).max(value);
                }
            }
        }
    }
    let mut totals: BTreeMap<String, u64> = BTreeMap::new();
    for counters in records.values() {
        for (key, value) in counters {
            *totals.entry(key.clone()).or_default() += value;
        }
    }
    println!(
        "{}",
        json!({"observed_message_steps":records.len(),"files":files.len(),"usage":totals,
        "api_request_count":null,"actual_cost":null,"note":"Observed usage only. Repeated IDs merge maxima. Tool-call count is not request count. Output counters can be partial/placeholders; compare final result/provider usage without summing cumulative session totals. Only supplied streams are covered."})
    );
    Ok(0)
}
