//! Cursor hook input in the shape the shared hook decisions read, and their answers in the shape
//! Cursor reads.
//!
//! Pure: no file is read and nothing is printed. The decisions know the tools `Bash`, `Edit`,
//! `Write`, `Read` and `Agent` and the role field `agent_type`; Cursor sends `Shell`, `Write`,
//! `Delete`, `Read` and `Task`, and a call inside a subagent names only the call that started it.

use serde_json::{json, Map, Value};
use std::path::{Path, PathBuf};

/// Role of a call inside a subagent whose type is not known. Never the empty role: the empty
/// role is the main conversation.
pub(crate) const UNKNOWN_SUBAGENT: &str = "unknown-subagent";

/// Tools with a `file_path` that only read.
const READING_TOOLS: [&str; 4] = ["Read", "Grep", "Glob", "LS"];

/// The text of `value`; an empty one counts as absent.
fn text(value: &Value) -> Option<&str> {
    value.as_str().filter(|text| !text.is_empty())
}

/// The id of the call that started the subagent in which this call runs; none in the main
/// conversation.
pub(crate) fn parent(data: &Value) -> Option<&str> {
    data["parent_tool_call_id"]
        .as_str()
        .filter(|id| !id.is_empty())
}

/// The subagent that a `Task` call or a `subagentStart` event starts, as `(id, type)`: the id is
/// `tool_use_id` of the call or `subagent_id` of the event. A missing type is
/// [`UNKNOWN_SUBAGENT`]. None for any other input and for an input without the id.
pub(crate) fn started(event: &str, data: &Value) -> Option<(String, String)> {
    let (id, kind) = match event {
        "pre-tool" if data["tool_name"] == "Task" => (
            text(&data["tool_use_id"])?,
            text(&data["tool_input"]["subagent_type"]),
        ),
        "subagent-start" => (text(&data["subagent_id"])?, text(&data["subagent_type"])),
        _ => return None,
    };
    Some((id.to_owned(), kind.unwrap_or(UNKNOWN_SUBAGENT).to_owned()))
}

/// Translate one Cursor hook input of `event`. Fields that are not named here are kept.
///
/// - `cwd` is the first of `workspace_roots` when the input has none.
/// - A call with `parent_tool_call_id` runs inside a subagent: `agent_type` is `stored`, the type
///   kept for that parent, else [`UNKNOWN_SUBAGENT`]; `agent_id` is the parent id.
/// - `pre-tool` and `post-edit`: `Shell` becomes `Bash`; `Delete` becomes `Bash` with the command
///   `rm -- 'PATH'`; `Task` becomes `Agent`; `Write` and `Read` stay; any other tool with a
///   string `tool_input.file_path`, the reading tools excepted, becomes `Edit`.
/// - `stop` with `loop_count` above 0 gets `stop_hook_active: true`.
/// - `subagent-start` and `subagent-stop`: `agent_id` is `subagent_id` and `agent_type` is
///   `subagent_type`. `subagent-stop`: `last_assistant_message` is `final_text`, the last text of
///   the subagent's transcript, and `agent_transcript_path` is left out, because the shared code
///   reads another line shape.
pub(crate) fn input(
    event: &str,
    data: &Value,
    stored: Option<&str>,
    final_text: Option<&str>,
) -> Value {
    let Some(fields) = data.as_object() else {
        return data.clone();
    };
    let mut out = fields.clone();
    if !out.get("cwd").is_some_and(Value::is_string) {
        if let Some(root) = data["workspace_roots"][0].as_str() {
            out.insert("cwd".into(), json!(root));
        }
    }
    if let Some(parent) = parent(data) {
        let kind = stored.filter(|kind| !kind.is_empty());
        out.insert("agent_type".into(), json!(kind.unwrap_or(UNKNOWN_SUBAGENT)));
        out.insert("agent_id".into(), json!(parent));
    }
    match event {
        "pre-tool" | "post-edit" => tool(&mut out),
        "stop" => {
            if data["loop_count"].as_u64().is_some_and(|count| count > 0) {
                out.insert("stop_hook_active".into(), json!(true));
            }
        }
        "subagent-start" | "subagent-stop" => {
            for (from, to) in [("subagent_id", "agent_id"), ("subagent_type", "agent_type")] {
                if let Some(value) = data[from].as_str() {
                    out.insert(to.into(), json!(value));
                }
            }
            if event == "subagent-stop" {
                out.remove("agent_transcript_path");
                out.insert(
                    "last_assistant_message".into(),
                    json!(final_text.unwrap_or("")),
                );
            }
        }
        _ => {}
    }
    Value::Object(out)
}

/// Rename the tool of a call to the name the decisions know.
fn tool(out: &mut Map<String, Value>) {
    let name = out
        .get("tool_name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let path = out
        .get("tool_input")
        .and_then(|input| input["file_path"].as_str())
        .map(str::to_owned);
    match (name.as_str(), path) {
        ("Shell", _) => {
            out.insert("tool_name".into(), json!("Bash"));
        }
        ("Task", _) => {
            out.insert("tool_name".into(), json!("Agent"));
        }
        ("Delete", Some(path)) => {
            out.insert("tool_name".into(), json!("Bash"));
            out.insert(
                "tool_input".into(),
                json!({"command": format!("rm -- '{}'", path.replace('\'', "'\\''"))}),
            );
        }
        ("Write", _) => {}
        (name, Some(_)) if !READING_TOOLS.contains(&name) => {
            out.insert("tool_name".into(), json!("Edit"));
        }
        _ => {}
    }
}

/// Where the transcript of the subagent that a `subagentStop` input ends may be, the first that
/// can be read wins: the input's `agent_transcript_path`; `subagents/CHILD.jsonl` in the folder
/// of `session_transcript` (the environment's `CURSOR_TRANSCRIPT_PATH`) and of the input's
/// `transcript_path`; `HOME/.cursor/projects/SLUG/agent-transcripts/SESSION/subagents/CHILD.jsonl` (the editor) and
/// the same below `HOME/.grok/agent-host-daemon/projects` (the agents window), where `SLUG` is the project root (the first of `workspace_roots`, else `cwd`) without its
/// leading `/` and with every `/` replaced by `-`. `CHILD` is `child_conversation_id`; an id that
/// is no plain file name gives only the first place.
pub(crate) fn transcripts(
    data: &Value,
    session_transcript: Option<&str>,
    home: Option<&str>,
) -> Vec<PathBuf> {
    let mut places = Vec::new();
    if let Some(path) = text(&data["agent_transcript_path"]) {
        places.push(PathBuf::from(path));
    }
    let plain = |name: &&str| !name.contains(['/', '\\']) && *name != "." && *name != "..";
    let Some(child) = text(&data["child_conversation_id"]).filter(plain) else {
        return places;
    };
    let file = format!("{child}.jsonl");
    for transcript in [session_transcript, text(&data["transcript_path"])]
        .into_iter()
        .flatten()
        .filter(|path| !path.is_empty())
    {
        if let Some(folder) = Path::new(transcript).parent() {
            places.push(folder.join("subagents").join(&file));
        }
    }
    let root = text(&data["workspace_roots"][0]).or(text(&data["cwd"]));
    let session = text(&data["session_id"])
        .or(text(&data["conversation_id"]))
        .filter(plain);
    if let (Some(home), Some(root), Some(session)) = (home, root, session) {
        let slug = root.trim_start_matches('/').replace('/', "-");
        // The editor keeps its transcripts under the first folder, the agents window under the
        // second (both seen in live sessions).
        for store in [".cursor/projects", ".grok/agent-host-daemon/projects"] {
            places.push(
                Path::new(home)
                    .join(store)
                    .join(&slug)
                    .join("agent-transcripts")
                    .join(session)
                    .join("subagents")
                    .join(&file),
            );
        }
    }
    places
}

/// The last assistant text of a Cursor transcript: of the last line with the role `assistant`
/// that has text, the `text` items of `message.content` joined by a newline. None when no such
/// line exists.
pub(crate) fn final_text(raw: &str) -> Option<String> {
    let mut last = None;
    for line in raw.lines() {
        let Ok(row) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if row["role"] != "assistant" {
            continue;
        }
        let parts: Vec<&str> = row["message"]["content"]
            .as_array()
            .map(|items| {
                items
                    .iter()
                    .filter(|item| item["type"] == "text")
                    .filter_map(|item| item["text"].as_str())
                    .collect()
            })
            .unwrap_or_default();
        let text = parts.join("\n");
        if !text.trim().is_empty() {
            last = Some(text);
        }
    }
    last
}

/// The reason of the denial among the answers of a `pre-tool` event, if one denied.
pub(crate) fn denial(answers: &[Value]) -> Option<&str> {
    answers
        .iter()
        .map(|answer| &answer["hookSpecificOutput"])
        .find(|output| output["permissionDecision"] == "deny")
        .map(|output| output["permissionDecisionReason"].as_str().unwrap_or(""))
}

/// The answer Cursor reads for `event`, made of the answers the shared decisions gave in the
/// shape of Claude Code; none when nothing is to be printed.
///
/// - `pre-tool`: a denial becomes `permission: deny` with the reason as `agent_message` and
///   `harness: RULE` as `user_message` (`harness: denied` without a rule); no denial becomes
///   `permission: allow`, and a context of this event has no place in the answer.
/// - `session-start`, `post-edit`, `subagent-start`: the contexts become `additional_context`.
/// - `prompt-start`: always `continue: true`, with the contexts as `additional_context`.
/// - `stop`, `subagent-stop`: a blocking answer becomes `followup_message`.
/// - A `systemMessage` is dropped.
pub(crate) fn answer(event: &str, answers: &[Value], rule: Option<&str>) -> Option<Value> {
    let contexts: Vec<&str> = answers
        .iter()
        .filter_map(|answer| answer["hookSpecificOutput"]["additionalContext"].as_str())
        .collect();
    let context = (!contexts.is_empty()).then(|| contexts.join("\n"));
    match event {
        "pre-tool" => Some(match denial(answers) {
            Some(reason) => json!({
                "permission": "deny",
                "agent_message": reason,
                "user_message": format!("harness: {}", rule.filter(|rule| !rule.is_empty()).unwrap_or("denied")),
            }),
            None => json!({"permission": "allow"}),
        }),
        "session-start" | "post-edit" | "subagent-start" => {
            context.map(|text| json!({"additional_context": text}))
        }
        "prompt-start" => Some(match context {
            Some(text) => json!({"continue": true, "additional_context": text}),
            None => json!({"continue": true}),
        }),
        "stop" | "subagent-stop" => answers
            .iter()
            .find(|answer| answer["decision"] == "block")
            .map(|answer| json!({"followup_message": answer["reason"].as_str().unwrap_or("")})),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(tool: &str, fields: Value) -> Value {
        json!({"session_id":"s","conversation_id":"s","hook_event_name":"preToolUse","workspace_roots":["/work/repo","/other"],"tool_name":tool,"tool_use_id":"u","tool_input":fields})
    }

    fn pre(data: &Value) -> Value {
        input("pre-tool", data, None, None)
    }

    #[test]
    fn the_working_folder_is_the_first_workspace_root_when_the_input_has_none() {
        let out = pre(&call("Shell", json!({"command":"ls","cwd":"","timeout":1})));
        assert_eq!(out["cwd"], "/work/repo");
        assert_eq!(out["session_id"], "s");
        let mut given = call("Shell", json!({"command":"ls"}));
        given["cwd"] = json!("/given");
        assert_eq!(pre(&given)["cwd"], "/given");
        let bare = json!({"hook_event_name":"stop"});
        assert!(input("stop", &bare, None, None).get("cwd").is_none());
    }

    #[test]
    fn shell_becomes_bash_with_the_same_command() {
        let out = pre(&call(
            "Shell",
            json!({"command":"git status","cwd":"","timeout":1}),
        ));
        assert_eq!(out["tool_name"], "Bash");
        assert_eq!(out["tool_input"]["command"], "git status");
    }

    #[test]
    fn write_and_read_stay_and_task_becomes_agent() {
        let write = call(
            "Write",
            json!({"file_path":"/work/repo/a.c","content":"x\n"}),
        );
        assert_eq!(pre(&write)["tool_name"], "Write");
        assert_eq!(pre(&write)["tool_input"], write["tool_input"]);
        for tool in ["Read", "Grep", "Glob", "LS"] {
            let read = call(tool, json!({"file_path":"/work/repo/a.c"}));
            assert_eq!(pre(&read)["tool_name"], tool);
        }
        let task = call("Task", json!({"subagent_type":"reviewer","prompt":"p"}));
        let out = pre(&task);
        assert_eq!(out["tool_name"], "Agent");
        assert_eq!(out["tool_input"]["subagent_type"], "reviewer");
    }

    #[test]
    fn delete_becomes_a_quoted_shell_removal() {
        let out = pre(&call("Delete", json!({"file_path":"/work/repo/a b.c"})));
        assert_eq!(out["tool_name"], "Bash");
        assert_eq!(
            out["tool_input"],
            json!({"command":"rm -- '/work/repo/a b.c'"})
        );
        let out = pre(&call("Delete", json!({"file_path":"/work/it's; rm -rf x"})));
        assert_eq!(
            out["tool_input"]["command"],
            "rm -- '/work/it'\\''s; rm -rf x'"
        );
        // Without a path there is nothing to name.
        let bare = call("Delete", json!({}));
        assert_eq!(pre(&bare)["tool_name"], "Delete");
    }

    #[test]
    fn an_unseen_tool_with_a_file_path_becomes_an_edit_of_it() {
        let out = pre(&call(
            "StrReplace",
            json!({"file_path":"/work/repo/a.c","new_string":"y"}),
        ));
        assert_eq!(out["tool_name"], "Edit");
        assert_eq!(out["tool_input"]["file_path"], "/work/repo/a.c");
        assert_eq!(out["tool_input"]["new_string"], "y");
        // After the tool ran it is the same edit.
        let post = input(
            "post-edit",
            &call("StrReplace", json!({"file_path":"/a"})),
            None,
            None,
        );
        assert_eq!(post["tool_name"], "Edit");
        // A tool without a path string passes through.
        for data in [
            call("Grep", json!({"pattern":"x","glob":"*.c"})),
            call("mcp__files__write", json!({"path":"/abs/a"})),
            call("Other", json!({"file_path":7})),
        ] {
            assert_eq!(pre(&data)["tool_name"], data["tool_name"]);
            assert_eq!(pre(&data)["tool_input"], data["tool_input"]);
        }
    }

    #[test]
    fn a_call_inside_a_subagent_gets_the_stored_type_or_the_unknown_role() {
        let mut data = call("Write", json!({"file_path":"/a","content":""}));
        assert!(pre(&data).get("agent_type").is_none());
        assert_eq!(parent(&data), None);
        data["parent_tool_call_id"] = json!("task-1");
        assert_eq!(parent(&data), Some("task-1"));
        let known = input("pre-tool", &data, Some("writer"), None);
        assert_eq!(known["agent_type"], "writer");
        assert_eq!(known["agent_id"], "task-1");
        for stored in [None, Some("")] {
            let unknown = input("pre-tool", &data, stored, None);
            assert_eq!(unknown["agent_type"], UNKNOWN_SUBAGENT);
        }
        data["parent_tool_call_id"] = json!("");
        assert!(input("pre-tool", &data, Some("writer"), None)
            .get("agent_type")
            .is_none());
    }

    #[test]
    fn a_task_call_and_a_subagent_start_name_the_started_subagent() {
        let task = call("Task", json!({"subagent_type":"reviewer"}));
        assert_eq!(
            started("pre-tool", &task),
            Some(("u".into(), "reviewer".into()))
        );
        assert_eq!(started("post-edit", &task), None);
        let untyped = call("Task", json!({"prompt":"p"}));
        assert_eq!(
            started("pre-tool", &untyped),
            Some(("u".into(), UNKNOWN_SUBAGENT.into()))
        );
        assert_eq!(started("pre-tool", &call("Shell", json!({}))), None);
        let start = json!({"subagent_id":"s1","subagent_type":"generalPurpose"});
        assert_eq!(
            started("subagent-start", &start),
            Some(("s1".into(), "generalPurpose".into()))
        );
        assert_eq!(
            started("subagent-start", &json!({"subagent_type":"x"})),
            None
        );
    }

    #[test]
    fn a_stop_after_a_continuation_is_marked_active() {
        let stop = |count: Value| input("stop", &json!({"loop_count":count}), None, None);
        assert_eq!(stop(json!(1))["stop_hook_active"], true);
        assert_eq!(stop(json!(3))["stop_hook_active"], true);
        assert!(stop(json!(0)).get("stop_hook_active").is_none());
        assert!(stop(Value::Null).get("stop_hook_active").is_none());
        // Only the stop of the main conversation counts loops.
        let other = input("subagent-stop", &json!({"loop_count":1}), None, None);
        assert!(other.get("stop_hook_active").is_none());
    }

    #[test]
    fn a_subagent_stop_names_the_agent_and_carries_the_final_text() {
        let data = json!({"subagent_id":"a1","subagent_type":"reviewer","agent_transcript_path":"/t.jsonl","child_conversation_id":"c1"});
        let out = input("subagent-stop", &data, None, Some("final"));
        assert_eq!(out["agent_id"], "a1");
        assert_eq!(out["agent_type"], "reviewer");
        assert_eq!(out["last_assistant_message"], "final");
        assert!(out.get("agent_transcript_path").is_none());
        let empty = input("subagent-stop", &data, None, None);
        assert_eq!(empty["last_assistant_message"], "");
        let start = input("subagent-start", &data, None, None);
        assert_eq!(start["agent_id"], "a1");
        assert_eq!(start["agent_type"], "reviewer");
        assert!(start.get("last_assistant_message").is_none());
    }

    #[test]
    fn the_agents_window_keeps_its_transcripts_in_another_folder() {
        let data = json!({"session_id":"s1","workspace_roots":["/Users/me/my/repo"],"child_conversation_id":"c1"});
        assert!(transcripts(&data, None, Some("/home/me")).contains(&PathBuf::from(
            "/home/me/.grok/agent-host-daemon/projects/Users-me-my-repo/agent-transcripts/s1/subagents/c1.jsonl"
        )));
    }

    #[test]
    fn the_transcript_of_a_subagent_is_looked_for_in_order() {
        let data = json!({"session_id":"s1","workspace_roots":["/Users/me/my/repo"],"child_conversation_id":"c1","agent_transcript_path":null,"transcript_path":null});
        assert_eq!(
            transcripts(&data, None, Some("/home/me")),
            [
                PathBuf::from(
                    "/home/me/.cursor/projects/Users-me-my-repo/agent-transcripts/s1/subagents/c1.jsonl"
                ),
                PathBuf::from(
                    "/home/me/.grok/agent-host-daemon/projects/Users-me-my-repo/agent-transcripts/s1/subagents/c1.jsonl"
                ),
            ]
        );
        let mut full = data.clone();
        full["agent_transcript_path"] = json!("/given.jsonl");
        full["transcript_path"] = json!("/t/s1/s1.jsonl");
        assert_eq!(
            transcripts(&full, Some("/env/s1/s1.jsonl"), None),
            [
                PathBuf::from("/given.jsonl"),
                PathBuf::from("/env/s1/subagents/c1.jsonl"),
                PathBuf::from("/t/s1/subagents/c1.jsonl"),
            ]
        );
        // An id that is no file name is never joined to a folder.
        for child in ["../x", "a/b", "..", ""] {
            let mut odd = full.clone();
            odd["child_conversation_id"] = json!(child);
            assert_eq!(
                transcripts(&odd, Some("/env/s1/s1.jsonl"), Some("/home/me")),
                [PathBuf::from("/given.jsonl")],
                "{child}"
            );
        }
        assert!(transcripts(&data, None, None).is_empty());
    }

    #[test]
    fn the_final_text_is_the_last_assistant_text_of_the_transcript() {
        let raw = [
            json!({"role":"user","message":{"content":[{"type":"text","text":"go"}]}}),
            json!({"role":"assistant","message":{"content":[{"type":"text","text":"first"}]}}),
            json!({"role":"assistant","message":{"content":[{"type":"text","text":"one"},{"type":"tool_use","name":"Read"},{"type":"text","text":"two"}]}}),
            json!({"role":"assistant","message":{"content":[{"type":"tool_use","name":"Read"}]}}),
            json!({"role":"assistant","message":{"content":[{"type":"text","text":"  "}]}}),
            json!({"type":"turn_ended"}),
        ]
        .iter()
        .map(|line| format!("{line}\n"))
        .collect::<String>();
        assert_eq!(final_text(&raw).as_deref(), Some("one\ntwo"));
        assert_eq!(final_text("not json\n{\"type\":\"turn_ended\"}\n"), None);
        assert_eq!(final_text(""), None);
    }

    fn context(event: &str, text: &str) -> Value {
        json!({"hookSpecificOutput":{"hookEventName":event,"additionalContext":text}})
    }

    #[test]
    fn a_denial_becomes_a_refused_permission_with_the_rule_for_the_user() {
        let denied = json!({"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"why"}});
        let answers = [context("PreToolUse", "note"), denied];
        assert_eq!(
            answer("pre-tool", &answers, Some("protected-route")),
            Some(
                json!({"permission":"deny","agent_message":"why","user_message":"harness: protected-route"})
            )
        );
        for rule in [None, Some("")] {
            assert_eq!(
                answer("pre-tool", &answers, rule).unwrap()["user_message"],
                "harness: denied"
            );
        }
    }

    #[test]
    fn no_denial_becomes_an_allowed_permission_and_drops_the_context() {
        assert_eq!(
            answer("pre-tool", &[], None),
            Some(json!({"permission":"allow"}))
        );
        assert_eq!(
            answer("pre-tool", &[context("PreToolUse", "note")], None),
            Some(json!({"permission":"allow"}))
        );
    }

    #[test]
    fn contexts_become_additional_context() {
        for (event, name) in [
            ("session-start", "SessionStart"),
            ("post-edit", "PostToolUse"),
            ("subagent-start", "SubagentStart"),
        ] {
            assert_eq!(
                answer(event, &[context(name, "text")], None),
                Some(json!({"additional_context":"text"})),
                "{event}"
            );
            assert_eq!(answer(event, &[], None), None, "{event}");
        }
        assert_eq!(
            answer(
                "post-edit",
                &[context("PostToolUse", "a"), context("PostToolUse", "b")],
                None
            ),
            Some(json!({"additional_context":"a\nb"}))
        );
    }

    #[test]
    fn a_prompt_always_continues() {
        assert_eq!(
            answer("prompt-start", &[], None),
            Some(json!({"continue":true}))
        );
        assert_eq!(
            answer("prompt-start", &[context("UserPromptSubmit", "line")], None),
            Some(json!({"continue":true,"additional_context":"line"}))
        );
    }

    #[test]
    fn a_blocked_stop_becomes_a_follow_up_and_a_system_message_is_dropped() {
        let block = json!({"decision":"block","reason":"finish it"});
        for event in ["stop", "subagent-stop"] {
            assert_eq!(
                answer(event, std::slice::from_ref(&block), None),
                Some(json!({"followup_message":"finish it"})),
                "{event}"
            );
            assert_eq!(answer(event, &[json!({"systemMessage":"m"})], None), None);
            assert_eq!(answer(event, &[], None), None);
        }
        assert_eq!(answer("session-end", &[block], None), None);
    }
}
