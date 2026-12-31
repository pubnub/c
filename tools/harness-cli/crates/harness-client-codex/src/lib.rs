//! Codex event translation, not a workflow engine.
//!
//! Codex sends the hook events of Claude Code under the same names and reads the same answers.
//! Its input differs in three places: a file change is one `apply_patch` call with the paths
//! inside the patch text, a subagent is started with `spawn_agent`, and token usage arrives in a
//! `PostModelRequest` hook. This crate translates that input into the shape the shared decisions
//! read and runs them; it holds no decision of its own but one: a patch whose files cannot be
//! read is denied.
//!
//! The integration follows the published hook schemas and was checked in a live session of Codex
//! 0.180.0: the shell and patch inputs, a denial, the context of every event that gives one, the
//! continuation after a blocked Stop, the subagent fields and the usage of a model request.
use harness_core::{extensions, Config, Result};
use serde_json::{json, Value};
use std::{
    io::{self, Read},
    path::Path,
};
mod installation;
mod price;
pub use price::PRICES;
mod translate;
mod usage;
use translate::Translation;

pub struct Codex;
pub static CODEX: Codex = Codex;
/// The project hooks file of Codex, which `doctor` reports and repairs.
pub static HOOKS: installation::Hooks = installation::Hooks;

/// Rule of the denial of a patch in which no file header was found.
const PATCH_UNREAD: &str = "patch-unread";
const PATCH_UNREAD_REASON: &str = "The harness could not read which files this patch changes, so it cannot check them. Send the change as a standard patch with `*** Add File`, `*** Update File` or `*** Delete File` headers.";

/// Most characters of the joined context of one answer, as for a single edit.
const CONTEXT_LIMIT: usize = 6000;

impl extensions::ClientAdapter for Codex {
    fn name(&self) -> &'static str {
        "codex"
    }
    /// Translate the Codex input on standard input and answer as the shared decisions do.
    /// `model-request` only stores a usage row; `plan-approved` has no Codex event, and `event`
    /// is the word of another client: nothing is read for it.
    fn hook(&self, root: &Path, c: &Config, event: &str) -> Result<i32> {
        match event {
            "plan-approved" | "event" => return Ok(0),
            "model-request" => {
                usage::record(root, event, &lenient_input());
                return Ok(0);
            }
            _ => {}
        }
        let data = harness_client_claude::input()?;
        // Measurement only: it returns nothing and prints nothing.
        usage::record(root, event, &data);
        if unjudged(event, &data) {
            return Ok(0);
        }
        answer(
            event,
            &data,
            &|input| harness_client_claude::hook_event(root, c, event, input, &|_, _, _| {}),
            &|| {
                harness_client_claude::deny_unread(
                    root,
                    Some(c),
                    &data,
                    PATCH_UNREAD,
                    PATCH_UNREAD_REASON,
                )
            },
        )
    }
    /// The answers of a policy that did not load, for the translated input.
    fn degraded(&self, root: &Path, event: &str, error: &str) -> Result<i32> {
        if event == "event" {
            return Ok(0);
        }
        let data = lenient_input();
        usage::record(root, event, &data);
        if matches!(event, "plan-approved" | "model-request") || unjudged(event, &data) {
            return Ok(0);
        }
        answer(
            event,
            &data,
            &|input| harness_client_claude::degraded_event(root, event, error, input),
            &|| {
                harness_client_claude::deny_unread(
                    root,
                    None,
                    &data,
                    PATCH_UNREAD,
                    PATCH_UNREAD_REASON,
                )
            },
        )
    }
    fn self_check(&self, root: &Path, c: &Config) -> Result<Value> {
        installation::self_check(root, c)
    }
}

/// The tools of Codex whose calls the `pre-tool` and `post-edit` hooks judge.
const JUDGED_TOOLS: [&str; 4] = [
    "Bash",
    "apply_patch",
    "spawn_agent",
    "collaborationspawn_agent",
];

/// Whether `event` is a `post-edit` of a tool that the edit checks never ran for. `PostToolUse`
/// is registered for every tool so that each call is measured; such a call is not judged and
/// gets no answer. An input without a tool name is judged as before.
fn unjudged(event: &str, data: &Value) -> bool {
    event == "post-edit"
        && data["tool_name"]
            .as_str()
            .is_some_and(|name| !JUDGED_TOOLS.contains(&name))
}

/// The hook input on standard input; null when it is missing or not JSON.
fn lenient_input() -> Value {
    let mut raw = String::new();
    let _ = io::stdin().read_to_string(&mut raw);
    serde_json::from_str(&raw).unwrap_or(Value::Null)
}

/// Answer `event` for the Codex input `data`: translate it and run `judge` on what it becomes.
///
/// A patch of several files is judged file by file, in the order of the patch, and gives one
/// answer. Before the tool runs, the first denial is the answer and the files after it are not
/// judged. Without a denial, and after the tool ran, the context lines of all files are joined.
/// A patch whose files cannot be read is denied through `unread` before the tool runs; after it
/// ran there is nothing to check. After the tool ran, a file that does not exist (a deleted file,
/// the old name of a moved one) is left out.
fn answer(
    event: &str,
    data: &Value,
    judge: &dyn Fn(&Value) -> Result<i32>,
    unread: &dyn Fn() -> Result<()>,
) -> Result<i32> {
    if !matches!(event, "pre-tool" | "post-edit") {
        return judge(data);
    }
    let mut inputs = match translate::translate(data) {
        Translation::Inputs(inputs) => inputs,
        Translation::Unread => {
            if event == "pre-tool" {
                unread()?;
            }
            return Ok(0);
        }
    };
    let patch = data["tool_name"].as_str() == Some("apply_patch");
    if patch && event == "post-edit" {
        inputs.retain(|input| {
            input["tool_input"]["file_path"]
                .as_str()
                .is_some_and(|path| Path::new(path).exists())
        });
    }
    if let [input] = inputs.as_slice() {
        return judge(input);
    }
    let mut contexts: Vec<String> = Vec::new();
    let mut others: Vec<Value> = Vec::new();
    for input in &inputs {
        let (code, answers) = harness_client_claude::captured(|| judge(input));
        let code = code?;
        for answer in answers {
            let output = &answer["hookSpecificOutput"];
            if output["permissionDecision"] == "deny" {
                println!("{answer}");
                return Ok(code);
            }
            match output["additionalContext"].as_str() {
                Some(text) if contexts.iter().any(|known| known == text) => {}
                Some(text) => contexts.push(text.to_owned()),
                None => others.push(answer),
            }
        }
        if code != 0 {
            return Ok(code);
        }
    }
    if !contexts.is_empty() {
        let name = if event == "pre-tool" {
            "PreToolUse"
        } else {
            "PostToolUse"
        };
        let text: String = contexts.join("\n").chars().take(CONTEXT_LIMIT).collect();
        println!(
            "{}",
            json!({"hookSpecificOutput":{"hookEventName":name,"additionalContext":text}})
        );
    } else if let Some(answer) = others.first() {
        println!("{answer}");
    }
    Ok(0)
}
