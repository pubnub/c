//! Cursor event translation, not a workflow engine.
//!
//! Cursor names its hook events and tools in its own way, sends no `cwd` and no role with a tool
//! call, and reads answers of another shape than Claude Code. This crate translates the input
//! into the shape the shared decisions read, runs them, and prints their answers in the shape
//! Cursor reads. It holds no decision of its own. It keeps one piece of state: which subagent
//! type each started subagent has, because a tool call inside a Cursor subagent names only the
//! call that started it.
//!
//! The input fields, the tools `Shell`, `Write`, `Delete`, `Read`, `Grep` and `Task`, the answers
//! of `sessionStart`, `beforeSubmitPrompt`, `preToolUse`, `postToolUse` and `stop`, and the place
//! of a subagent's transcript were seen in a live session of Cursor 3.36.16. Not seen: an answer
//! on `subagentStart` and on `subagentStop`, and whether the subagent's transcript is complete
//! when `subagentStop` fires. Token usage of a subagent is not available from Cursor.
use harness_core::{extensions, operations, policy_path, Config, Result};
use serde_json::Value;
use std::{
    env, fs,
    io::{self, Read},
    path::Path,
};
mod installation;
mod price;
pub use price::PRICES;
mod store;
mod translate;
mod usage;

pub struct Cursor;
pub static CURSOR: Cursor = Cursor;
/// The project hooks file of Cursor, which `doctor` reports and repairs.
pub static HOOKS: installation::Hooks = installation::Hooks;

impl extensions::ClientAdapter for Cursor {
    fn name(&self) -> &'static str {
        "cursor"
    }
    /// Translate the Cursor input on standard input, judge it as the shared decisions do and
    /// answer in the shape Cursor reads. `plan-approved` and `model-request` have no Cursor event.
    /// Under the word `event` the input names its event (see [`named`]).
    fn hook(&self, root: &Path, c: &Config, event: &str) -> Result<i32> {
        if matches!(event, "plan-approved" | "model-request") {
            return Ok(0);
        }
        let data = harness_client_claude::input()?;
        let Some(event) = named(root, event, &data) else {
            return Ok(0);
        };
        // Measurement only: it returns nothing and prints nothing.
        usage::record(root, event, &data);
        if event == TOOL_FAILURE {
            return Ok(0);
        }
        answer(root, event, &data, &|input| {
            harness_client_claude::hook_event(root, c, event, input, &|_, _, _| {})
        })
    }
    /// The answers of a policy that did not load, for the translated input.
    fn degraded(&self, root: &Path, event: &str, error: &str) -> Result<i32> {
        if matches!(event, "plan-approved" | "model-request") {
            return Ok(0);
        }
        let mut raw = String::new();
        let _ = io::stdin().read_to_string(&mut raw);
        let data: Value = serde_json::from_str(&raw).unwrap_or(Value::Null);
        let one_command = event == ONE_COMMAND;
        let Some(event) = named(root, event, &data) else {
            return Ok(0);
        };
        if one_command && event != "pre-tool" && !policy_path(root).exists() {
            // Without the policy file only a tool call is judged; the word of every other
            // event gets the notice of the shared CLI, and so does the event named in the input.
            return harness_core::cli::missing_policy_notice(root, event);
        }
        usage::record(root, event, &data);
        if event == TOOL_FAILURE {
            return Ok(0);
        }
        answer(root, event, &data, &|input| {
            harness_client_claude::degraded_event(root, event, error, input)
        })
    }
    fn self_check(&self, root: &Path, c: &Config) -> Result<Value> {
        installation::self_check(root, c)
    }
}

/// The word of `postToolUseFailure`: the call is measured and no decision or answer follows.
const TOOL_FAILURE: &str = "tool-failure";

/// The word that stands for "the input names the event". Cursor approves hook commands one by
/// one and cannot ask for the approval of a command whose event fires after the turn ended, so a
/// checkout registers one command text for every event.
const ONE_COMMAND: &str = "event";

/// The hook word to answer: `event` itself, or under the word `event` the word of the Cursor
/// event that `hook_event_name` of `data` names. A name that is missing or that no word stands
/// for gives none: the activity row `hook:event` with the status `unknown-cursor-event` is
/// stored, and the caller ends silently with exit code 0.
fn named<'a>(root: &Path, event: &'a str, data: &Value) -> Option<&'a str> {
    if event != ONE_COMMAND {
        return Some(event);
    }
    let word = data["hook_event_name"]
        .as_str()
        .and_then(installation::word);
    if word.is_none() {
        let _ = operations::activity(root, "hook:event", "unknown-cursor-event");
    }
    word
}

/// Answer `event` for the Cursor input `data`: translate it, run `judge` on what it becomes and
/// print the one answer Cursor reads.
///
/// A `Task` call and a `subagentStart` event store the type of the subagent they start; a call
/// with a parent is judged with the stored type. At `subagent-stop` the last assistant text of
/// the subagent's transcript is read and handed on; a transcript that is missing gives no text.
fn answer(
    root: &Path,
    event: &str,
    data: &Value,
    judge: &dyn Fn(&Value) -> Result<i32>,
) -> Result<i32> {
    if let Some((id, kind)) = translate::started(event, data) {
        store::remember(root, &id, &kind);
    }
    let stored = translate::parent(data).and_then(|id| store::kind_of(root, id));
    let final_text = (event == "subagent-stop")
        .then(|| subagent_text(data))
        .flatten();
    let input = translate::input(event, data, stored.as_deref(), final_text.as_deref());
    let activity = harness_core::state::directory(root).join("activity.jsonl");
    let before = fs::metadata(&activity).map_or(0, |file| file.len());
    let (code, answers) = harness_client_claude::captured(|| judge(&input));
    let code = code?;
    if code != 0 {
        return Ok(code);
    }
    let rule = translate::denial(&answers).and_then(|_| decision_rule(&activity, before));
    if let Some(answer) = translate::answer(event, &answers, rule.as_deref()) {
        println!("{answer}");
    }
    Ok(0)
}

/// The last assistant text of the transcript of the subagent that `data` ends, from the first
/// place of [`translate::transcripts`] that can be read.
fn subagent_text(data: &Value) -> Option<String> {
    let session = env::var("CURSOR_TRANSCRIPT_PATH").ok();
    let home = env::var("HOME").ok();
    translate::transcripts(data, session.as_deref(), home.as_deref())
        .iter()
        .find_map(|path| fs::read_to_string(path).ok())
        .and_then(|raw| translate::final_text(&raw))
}

/// Rule of the newest decision row that the activity log gained after `before` bytes. It is shown
/// to the user beside a denial and decides nothing.
fn decision_rule(activity: &Path, before: u64) -> Option<String> {
    let bytes = fs::read(activity).ok()?;
    let added = bytes.get(usize::try_from(before).ok()?..)?;
    String::from_utf8_lossy(added)
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|row| row["operation"] == "hook-decision")
        .filter_map(|row| row["rule"].as_str().map(str::to_owned))
        .next_back()
}
