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

use harness_core::measure;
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
    fn usage_row_is_absent_without_input_tokens_and_never_goes_below_zero() {
        assert!(usage_row(&json!({"input_tokens":null}), "s", 1).is_none());
        assert!(usage_row(&json!({"output_tokens":4}), "s", 1).is_none());
        let row = usage_row(&json!({"input_tokens":5,"cache_read_tokens":9}), "s", 1).unwrap();
        assert_eq!(row["input_tokens"], 0);
        assert_eq!(row["cache_read_input_tokens"], 9);
    }
}
