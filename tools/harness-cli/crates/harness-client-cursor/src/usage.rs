//! Cursor rows of the measurement ledger: which hook stores which rows.
//!
//! Measurement only. Nothing here returns an error or prints, so no hook decision, output or exit
//! code depends on it, and nothing reads the ledger to allow or refuse anything. No transcript is
//! read for usage: a Cursor transcript holds no token counts. The counters come from the `stop`
//! hook alone and are those of the main conversation's generation. Cursor reports no tokens of a
//! subagent, so none are stored; whether they are inside the numbers of `stop` is not known.
//!
//! - `prompt-start`: a `turn-start` row.
//! - `stop`: a `turn-end` row and, when `input_tokens` is a number, one `usage` row.
//! - `subagent-start`: an `agent-start` row; `subagent-stop`: an `agent-end` row.
//! - `post-edit` (`postToolUse`) and `tool-failure` (`postToolUseFailure`): one `tool` row with the
//!   tool name, its id, the generation, the size of a string output that is not redacted, the
//!   duration, the error flag of a failure and the harness command word of a `Shell` call. No
//!   text of an input, a command or an output is stored.

use harness_core::{measure, splits};
use serde_json::Value;
use std::path::Path;

/// Client name in the ledger.
const CLIENT: &str = "cursor";

/// Agent label of a subagent whose type the hook did not report.
const UNKNOWN_AGENT: &str = "subagent";

/// Store what the hook `event` with the Cursor input `data` observed. Never fails.
pub(crate) fn record(root: &Path, event: &str, data: &Value) {
    let text = |key: &str| data[key].as_str().filter(|text| !text.is_empty());
    let session = text("session_id").or(text("conversation_id")).unwrap_or("");
    let now = measure::now_ms();
    let moment = |kind: &str, agent: Option<(&str, &str)>| {
        measure::append(
            root,
            &[measure::event_row(kind, now, CLIENT, session, agent)],
        );
    };
    let agent = (
        text("subagent_id").unwrap_or(""),
        text("subagent_type").unwrap_or(UNKNOWN_AGENT),
    );
    match event {
        "prompt-start" => moment("turn-start", None),
        "stop" => {
            moment("turn-end", None);
            if let Some(row) = usage_row(data, session, now) {
                measure::append(root, &[row]);
            }
        }
        "subagent-start" => moment("agent-start", Some(agent)),
        "subagent-stop" => moment("agent-end", Some(agent)),
        "post-edit" | "tool-failure" => {
            if let Some(row) = tool_row(data, session, now, event) {
                measure::append(root, &[row]);
            }
        }
        _ => {}
    }
}

/// The usage row of one `stop` input; none when `input_tokens` is not a number.
///
/// Cursor counts the tokens read from the cache inside `input_tokens`. The row stores the
/// uncached part (`input_tokens` minus `cache_read_tokens`, not below 0) as `input_tokens`, so
/// that the column means the same for every client: `cache_read_tokens` is stored as
/// `cache_read_input_tokens` and `cache_write_tokens` as `cache_creation_input_tokens`. The agent
/// is the main conversation and the message id is `generation_id`.
fn usage_row(data: &Value, session: &str, now: u64) -> Option<Value> {
    let input = data["input_tokens"].as_u64()?;
    let counter = |name: &str| data[name].as_u64().unwrap_or(0);
    let text = |key: &str| data[key].as_str().filter(|text| !text.is_empty());
    let cached = counter("cache_read_tokens");
    Some(measure::usage_row(
        now,
        CLIENT,
        session,
        measure::MAIN,
        None,
        text("model"),
        text("generation_id").unwrap_or(""),
        [
            input.saturating_sub(cached),
            counter("output_tokens"),
            cached,
            counter("cache_write_tokens"),
        ],
    ))
}

/// The `tool` row of one `postToolUse` (`event` is `post-edit`) or `postToolUseFailure` (`event`
/// is `tool-failure`) input; none without a `tool_name`.
///
/// Holds the tool name, the tool-use id, the generation as the turn id, the size of a string
/// `tool_output` that is not redacted, the duration and, for a failure, the error flag. No text of
/// the input or of the output is kept.
pub(crate) fn tool_row(data: &Value, session: &str, now: u64, event: &str) -> Option<Value> {
    let text = |key: &str| data[key].as_str().filter(|text| !text.is_empty());
    let name = text("tool_name")?;
    let failed = event == "tool-failure";
    let result_bytes = data["tool_output"]
        .as_str()
        .filter(|output| !failed && !redacted(output))
        .and_then(|output| u64::try_from(output.len()).ok());
    // Milliseconds as a non-negative number; a fraction is rounded.
    let duration_ms = data["duration"].as_u64().or_else(|| {
        data["duration"]
            .as_f64()
            .filter(|millis| millis.is_finite() && *millis >= 0.0 && *millis < 1.0e15)
            .map(|millis| millis.round() as u64)
    });
    let word = (name == "Shell")
        .then(|| data["tool_input"]["command"].as_str())
        .flatten()
        .and_then(splits::harness_word);
    Some(measure::tool_row(
        now,
        CLIENT,
        session,
        measure::MAIN,
        None,
        &measure::ToolKeys {
            tool: Some(name),
            tool_use_id: text("tool_use_id"),
            turn_id: text("generation_id"),
            harness_command: word,
            result_bytes,
            error: failed.then_some(true),
            duration_ms,
            ..measure::ToolKeys::default()
        },
    ))
}

/// Whether `output` is the marker that Cursor puts in place of a result it keeps back: a JSON
/// object whose `redacted` is `true`.
fn redacted(output: &str) -> bool {
    serde_json::from_str::<Value>(output).is_ok_and(|value| value["redacted"] == true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn usage_row_stores_the_uncached_input_and_maps_the_cache_counters() {
        let data = json!({"model":"m","generation_id":"g1","input_tokens":120,"cache_read_tokens":100,"cache_write_tokens":7,"output_tokens":40});
        let row = usage_row(&data, "s1", 5).unwrap();
        assert_eq!(row["kind"], "usage");
        assert_eq!(row["client"], "cursor");
        assert_eq!(row["agent"], "main");
        assert_eq!(row["agent_id"], Value::Null);
        assert_eq!(row["message_id"], "g1");
        assert_eq!(row["time_unix_ms"], 5);
        assert_eq!(row["input_tokens"], 20);
        assert_eq!(row["output_tokens"], 40);
        assert_eq!(row["cache_read_input_tokens"], 100);
        assert_eq!(row["cache_creation_input_tokens"], 7);
    }

    #[test]
    fn cursor_tool_rows_store_size_duration_and_failures() {
        let output = "x".repeat(120);
        let row = tool_row(
            &json!({"tool_name":"Write","tool_use_id":"u1","generation_id":"g1","tool_output":output,"duration":40}),
            "c1",
            5,
            "post-edit",
        )
        .unwrap_or(Value::Null);
        assert_eq!(
            (
                row["kind"].clone(),
                row["client"].clone(),
                row["session"].clone(),
                row["tool"].clone(),
                row["tool_use_id"].clone(),
                row["turn_id"].clone(),
                row["result_bytes"].clone(),
                row["duration_ms"].clone()
            ),
            (
                json!("tool"),
                json!("cursor"),
                json!("c1"),
                json!("Write"),
                json!("u1"),
                json!("g1"),
                json!(120),
                json!(40)
            ),
            "cursor tool row wrong: {row}"
        );
        assert!(
            row.get("error").is_none(),
            "cursor tool row wrong: an error flag on a success: {row}"
        );
        // A redacted result has no size, whether it comes as an object or as its JSON text.
        for redacted in [json!({"redacted":true}), json!("{\"redacted\":true}")] {
            let row = tool_row(
                &json!({"tool_name":"mcp","tool_output":redacted}),
                "c1",
                5,
                "post-edit",
            )
            .unwrap_or(Value::Null);
            assert!(
                row["tool"] == "mcp" && row.get("result_bytes").is_none(),
                "cursor tool row wrong: redacted output has a size: {row}"
            );
        }
        // A failure has the error flag and the duration.
        let row = tool_row(
            &json!({"tool_name":"Shell","tool_use_id":"u2","failure_type":"error","duration":15}),
            "c1",
            5,
            "tool-failure",
        )
        .unwrap_or(Value::Null);
        assert_eq!(
            (row["error"].clone(), row["duration_ms"].clone()),
            (json!(true), json!(15)),
            "cursor tool row wrong: {row}"
        );
        // A shell call that runs the harness has the command word and none of its text.
        let row = tool_row(
            &json!({"tool_name":"Shell","tool_input":{"command":"bash tools/harness.sh task-open zzname"}}),
            "c1",
            5,
            "post-edit",
        )
        .unwrap_or(Value::Null);
        assert_eq!(
            row["harness_command"], "task-open",
            "cursor tool row wrong: {row}"
        );
        assert!(
            !row.to_string().contains("zzname"),
            "cursor tool row wrong: command text stored: {row}"
        );
    }

    #[test]
    fn usage_row_is_absent_without_input_tokens_and_never_goes_below_zero() {
        assert!(usage_row(&json!({"input_tokens":null}), "s", 1).is_none());
        assert!(usage_row(&json!({"output_tokens":4}), "s", 1).is_none());
        let row = usage_row(&json!({"input_tokens":5,"cache_read_tokens":9}), "s", 1).unwrap();
        assert_eq!(row["input_tokens"], 0);
        assert_eq!(row["cache_read_input_tokens"], 9);
    }
}
