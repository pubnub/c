//! Codex rows of the measurement ledger: which hook stores which rows.
//!
//! Measurement only. Nothing here returns an error or prints, so no hook decision, output or exit
//! code depends on it, and nothing reads the ledger to allow or refuse anything. No transcript is
//! read for Codex: the token counters come from the `PostModelRequest` hook alone.
//!
//! - `prompt-start`: a `turn-start` row.
//! - `stop`: a `turn-end` row, also for a Stop that follows a blocked one.
//! - `subagent-start`: an `agent-start` row; `subagent-stop`: an `agent-end` row.
//! - `model-request`: one `usage` row when `token_usage` is an object.
//! - `post-edit` (`PostToolUse`, registered for every tool): one `tool` row with the tool name, its
//!   id, the turn, the size of the response and the harness command word of a `Bash` call. No
//!   text of an input, a command or a response is stored.

use harness_core::{measure, splits};
use serde_json::Value;
use std::path::Path;

/// Client name in the ledger.
const CLIENT: &str = "codex";

/// Agent label of a subagent whose type the hook did not report.
const UNKNOWN_AGENT: &str = "subagent";

/// Store what the hook `event` with the Codex input `data` observed. Never fails.
pub(crate) fn record(root: &Path, event: &str, data: &Value) {
    let text = |key: &str| data[key].as_str().filter(|text| !text.is_empty());
    let session = text("session_id").or(text("thread_id")).unwrap_or("");
    let now = measure::now_ms();
    let moment = |kind: &str, agent: Option<(&str, &str)>| {
        measure::append(
            root,
            &[measure::event_row(kind, now, CLIENT, session, agent)],
        );
    };
    let agent = (
        text("agent_id").unwrap_or(""),
        text("agent_type").unwrap_or(UNKNOWN_AGENT),
    );
    match event {
        "prompt-start" => moment("turn-start", None),
        "stop" => moment("turn-end", None),
        "subagent-start" => moment("agent-start", Some(agent)),
        "subagent-stop" => moment("agent-end", Some(agent)),
        "model-request" => {
            if let Some(row) = usage_row(data, session, now) {
                measure::append(root, &[row]);
            }
        }
        "post-edit" => {
            if let Some(row) = tool_row(data, session, now) {
                measure::append(root, &[row]);
            }
        }
        _ => {}
    }
}

/// The usage row of one `PostModelRequest` input; none when `token_usage` is not an object.
///
/// The vendor counts cached input inside `input_tokens`. The row stores the uncached part
/// (`input_tokens` minus `cached_input_tokens`, not below 0) as `input_tokens`, so that the
/// column means the same for every client: `cached_input_tokens` is stored as
/// `cache_read_input_tokens` and `cache_write_input_tokens` as `cache_creation_input_tokens`.
/// `reasoning_output_tokens` is part of `output_tokens` and is not stored on its own. The message
/// id is `response_id`, else `request_id` with the attempt number (`REQUEST#ATTEMPT`).
fn usage_row(data: &Value, session: &str, now: u64) -> Option<Value> {
    let usage = data["token_usage"].as_object()?;
    let counter = |name: &str| usage.get(name).and_then(Value::as_u64).unwrap_or(0);
    let text = |key: &str| data[key].as_str().filter(|text| !text.is_empty());
    let message_id = match text("response_id") {
        Some(id) => id.to_owned(),
        None => {
            let attempt = &data["attempt_number"];
            let attempt = attempt
                .as_u64()
                .map(|number| number.to_string())
                .or_else(|| attempt.as_str().map(str::to_owned))
                .unwrap_or_else(|| "0".into());
            format!("{}#{attempt}", text("request_id").unwrap_or(""))
        }
    };
    let cached = counter("cached_input_tokens");
    Some(measure::usage_row(
        now,
        CLIENT,
        session,
        text("agent_type").unwrap_or(measure::MAIN),
        text("agent_id"),
        text("model"),
        &message_id,
        [
            counter("input_tokens").saturating_sub(cached),
            counter("output_tokens"),
            cached,
            counter("cache_write_input_tokens"),
        ],
    ))
}

/// The `tool` row of one `PostToolUse` input; none without a `tool_name`.
///
/// Holds the tool name, the tool-use id, the turn id, the size of `tool_response` and, for a
/// `Bash` call that runs the harness, the harness command word. Codex gives no error flag and no
/// duration, so none is stored. No text of the input or of the response is kept.
pub(crate) fn tool_row(data: &Value, session: &str, now: u64) -> Option<Value> {
    let text = |key: &str| data[key].as_str().filter(|text| !text.is_empty());
    let name = text("tool_name")?;
    let response = &data["tool_response"];
    let result_bytes = match response {
        Value::Null => None,
        Value::String(text) => u64::try_from(text.len()).ok(),
        other => u64::try_from(other.to_string().len()).ok(),
    };
    let word = (name == "Bash")
        .then(|| data["tool_input"]["command"].as_str())
        .flatten()
        .and_then(splits::harness_word);
    Some(measure::tool_row(
        now,
        CLIENT,
        session,
        text("agent_type").unwrap_or(measure::MAIN),
        text("agent_id"),
        &measure::ToolKeys {
            tool: Some(name),
            tool_use_id: text("tool_use_id"),
            turn_id: text("turn_id"),
            harness_command: word,
            result_bytes,
            ..measure::ToolKeys::default()
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn usage_row_stores_the_uncached_input_and_maps_the_cache_counters() {
        let data = json!({"model":"m","response_id":"r1","request_id":"q1","attempt_number":1,
            "token_usage":{"input_tokens":120,"cached_input_tokens":100,"cache_write_input_tokens":7,"output_tokens":40,"reasoning_output_tokens":30,"total_tokens":160}});
        let row = usage_row(&data, "s1", 5).unwrap();
        assert_eq!(row["kind"], "usage");
        assert_eq!(row["client"], "codex");
        assert_eq!(row["agent"], "main");
        assert_eq!(row["agent_id"], Value::Null);
        assert_eq!(row["message_id"], "r1");
        assert_eq!(row["time_unix_ms"], 5);
        assert_eq!(row["input_tokens"], 20);
        assert_eq!(row["output_tokens"], 40);
        assert_eq!(row["cache_read_input_tokens"], 100);
        assert_eq!(row["cache_creation_input_tokens"], 7);
        assert!(row.get("reasoning_output_tokens").is_none());
    }

    #[test]
    fn codex_tool_rows_store_name_id_turn_and_size_without_error_or_duration() {
        let row = tool_row(
            &json!({"tool_name":"update_plan","tool_use_id":"u1","turn_id":"t1","tool_response":"Done"}),
            "s1",
            5,
        )
        .unwrap_or(Value::Null);
        assert_eq!(
            (
                row["kind"].clone(),
                row["client"].clone(),
                row["session"].clone(),
                row["time_unix_ms"].clone(),
                row["tool"].clone(),
                row["tool_use_id"].clone(),
                row["turn_id"].clone(),
                row["result_bytes"].clone()
            ),
            (
                json!("tool"),
                json!("codex"),
                json!("s1"),
                json!(5),
                json!("update_plan"),
                json!("u1"),
                json!("t1"),
                json!(4)
            ),
            "codex tool row wrong: {row}"
        );
        assert!(
            row.get("error").is_none() && row.get("duration_ms").is_none(),
            "codex tool row wrong: error or duration invented: {row}"
        );
        // An object response is measured by its compact JSON text.
        let row = tool_row(
            &json!({"tool_name":"update_plan","tool_response":{"ok":true}}),
            "s1",
            5,
        )
        .unwrap_or(Value::Null);
        assert_eq!(row["result_bytes"], 11, "codex tool row wrong: {row}");
        // No response: no size.
        let row = tool_row(&json!({"tool_name":"update_plan"}), "s1", 5).unwrap_or(Value::Null);
        assert!(
            row["tool"] == "update_plan" && row.get("result_bytes").is_none(),
            "codex tool row wrong: {row}"
        );
        // A shell call that runs the harness has the command word and none of its text.
        let row = tool_row(
            &json!({"tool_name":"Bash","tool_input":{"command":"bash tools/harness.sh verify --profile zzprofile"},"tool_response":"x"}),
            "s1",
            5,
        )
        .unwrap_or(Value::Null);
        assert_eq!(
            row["harness_command"], "verify",
            "codex tool row wrong: {row}"
        );
        assert!(
            !row.to_string().contains("zzprofile"),
            "codex tool row wrong: command text stored: {row}"
        );
        assert!(
            tool_row(&json!({"tool_use_id":"u1"}), "s1", 5).is_none(),
            "codex tool row wrong: a row without a name"
        );
    }

    #[test]
    fn usage_row_is_absent_without_a_usage_object_and_never_goes_below_zero() {
        assert!(usage_row(&json!({"token_usage":null}), "s", 1).is_none());
        assert!(usage_row(&json!({}), "s", 1).is_none());
        let data = json!({"request_id":"q1","attempt_number":3,"token_usage":{"input_tokens":5,"cached_input_tokens":9}});
        let row = usage_row(&data, "s", 1).unwrap();
        assert_eq!(row["input_tokens"], 0);
        assert_eq!(row["message_id"], "q1#3");
    }
}
