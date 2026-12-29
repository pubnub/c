//! Codex tool calls in the input shape the shared hook decisions read.
//!
//! Pure: no file is read and nothing is printed. The decisions know the tools `Bash`, `Edit`,
//! `Write` and `Agent`; Codex sends a file change as one `apply_patch` call whose paths stand only
//! inside the patch text, and starts a subagent with a tool whose name ends in `spawn_agent`.

use serde_json::{json, Value};
use std::path::Path;

/// What a Codex hook input becomes.
#[derive(Debug, PartialEq)]
pub(crate) enum Translation {
    /// The inputs to judge, in the order of the patch; one input for every tool but a patch.
    Inputs(Vec<Value>),
    /// An `apply_patch` call in which no file header was found: its files are unknown.
    Unread,
}

/// Translate one Codex hook input. Common fields are kept as they are.
///
/// - `apply_patch`: the patch text is `tool_input.command`, else `tool_input.input`, else
///   `tool_input.patch`. Each `*** Add File: P` becomes a `Write` of `P` whose `content` is the
///   added lines; each `*** Update File: P` an `Edit` of `P` whose `new_string` is the added
///   lines; each `*** Delete File: P` an `Edit` of `P`; a `*** Move to: Q` adds an `Edit` of `Q`
///   with the added lines of its update. A relative path is joined to `cwd`.
/// - The tool that starts a subagent (`spawn_agent`, in a live session `collaborationspawn_agent`:
///   any name that ends in `spawn_agent`) becomes `Agent`, with `tool_input.subagent_type` taken from
///   `tool_input.agent_type`, else `tool_input.agent`, else `tool_input.name`. A call that
///   already arrives as `Agent` gets the same field when it has none.
/// - Every other tool, and an event without a tool, is returned unchanged.
pub(crate) fn translate(data: &Value) -> Translation {
    match data["tool_name"].as_str() {
        Some("apply_patch") => patch_inputs(data),
        Some(name) if name == "Agent" || name.ends_with("spawn_agent") => {
            let mut out = data.clone();
            out["tool_name"] = json!("Agent");
            let input = &data["tool_input"];
            let known = input["subagent_type"].as_str().is_some();
            let kind = ["agent_type", "agent", "name"]
                .iter()
                .find_map(|key| input[*key].as_str().filter(|text| !text.is_empty()))
                .filter(|_| !known);
            if let (Some(kind), Some(fields)) = (kind, out["tool_input"].as_object_mut()) {
                fields.insert("subagent_type".into(), json!(kind));
            }
            Translation::Inputs(vec![out])
        }
        _ => Translation::Inputs(vec![data.clone()]),
    }
}

/// One file operation of a patch.
struct Operation {
    tool: &'static str,
    path: String,
    moved_to: Option<String>,
    added: Vec<String>,
}

/// The file operations of an `apply_patch` call as `Write` and `Edit` inputs.
fn patch_inputs(data: &Value) -> Translation {
    let input = &data["tool_input"];
    let text = ["command", "input", "patch"]
        .iter()
        .find_map(|key| input[*key].as_str())
        .unwrap_or("");
    let mut operations: Vec<Operation> = Vec::new();
    for line in text.lines() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        let header = line.trim();
        let named = |prefix: &str| {
            header
                .strip_prefix(prefix)
                .map(str::trim)
                .filter(|path| !path.is_empty())
        };
        let started = [
            ("*** Add File:", "Write"),
            ("*** Update File:", "Edit"),
            ("*** Delete File:", "Edit"),
        ]
        .iter()
        .find_map(|(prefix, tool)| named(prefix).map(|path| (*tool, path)));
        if let Some((tool, path)) = started {
            operations.push(Operation {
                tool,
                path: path.to_owned(),
                moved_to: None,
                added: Vec::new(),
            });
        } else if let Some(target) = named("*** Move to:") {
            if let Some(operation) = operations.last_mut() {
                operation.moved_to = Some(target.to_owned());
            }
        } else if let (Some(added), Some(operation)) =
            (line.strip_prefix('+'), operations.last_mut())
        {
            operation.added.push(added.to_owned());
        }
    }
    if operations.is_empty() {
        return Translation::Unread;
    }
    let cwd = data["cwd"].as_str().unwrap_or("");
    let absolute = |path: &str| {
        if cwd.is_empty() || Path::new(path).is_absolute() {
            path.to_owned()
        } else {
            Path::new(cwd).join(path).to_string_lossy().into_owned()
        }
    };
    let mut inputs = Vec::new();
    for operation in &operations {
        let mut text = operation.added.join("\n");
        if !text.is_empty() {
            text.push('\n');
        }
        let mut targets = vec![(operation.tool, operation.path.as_str())];
        if let Some(target) = &operation.moved_to {
            targets.push(("Edit", target.as_str()));
        }
        for (tool, path) in targets {
            let mut fields = json!({"file_path": absolute(path)});
            if tool == "Write" {
                fields["content"] = json!(text);
            } else if !text.is_empty() {
                fields["new_string"] = json!(text);
            }
            let mut out = data.clone();
            out["tool_name"] = json!(tool);
            out["tool_input"] = fields;
            inputs.push(out);
        }
    }
    Translation::Inputs(inputs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn patch(text: &str) -> Value {
        json!({"session_id":"s","cwd":"/work/repo","hook_event_name":"PreToolUse","turn_id":"t","tool_name":"apply_patch","tool_use_id":"u","tool_input":{"command":text}})
    }

    fn inputs(data: &Value) -> Vec<Value> {
        match translate(data) {
            Translation::Inputs(inputs) => inputs,
            Translation::Unread => panic!("unread: {data}"),
        }
    }

    /// `(tool, file_path, content, new_string)` of one translated input.
    fn shape(input: &Value) -> (&str, &str, Option<&str>, Option<&str>) {
        (
            input["tool_name"].as_str().unwrap(),
            input["tool_input"]["file_path"].as_str().unwrap(),
            input["tool_input"]["content"].as_str(),
            input["tool_input"]["new_string"].as_str(),
        )
    }

    #[test]
    fn add_file_becomes_a_write_with_the_added_lines() {
        let out = inputs(&patch(
            "*** Begin Patch\n*** Add File: /abs/new.md\n+# Title\n+\n+text\n*** End Patch\n",
        ));
        assert_eq!(out.len(), 1);
        assert_eq!(
            shape(&out[0]),
            ("Write", "/abs/new.md", Some("# Title\n\ntext\n"), None)
        );
        // Common fields are kept.
        assert_eq!(out[0]["session_id"], "s");
        assert_eq!(out[0]["turn_id"], "t");
        assert_eq!(out[0]["hook_event_name"], "PreToolUse");
    }

    #[test]
    fn update_file_becomes_an_edit_with_the_added_lines() {
        let out = inputs(&patch(
            "*** Begin Patch\n*** Update File: /abs/a.c\n@@ int f()\n-old\n+new one\n context\n+new two\n*** End Patch",
        ));
        assert_eq!(out.len(), 1);
        assert_eq!(
            shape(&out[0]),
            ("Edit", "/abs/a.c", None, Some("new one\nnew two\n"))
        );
    }

    #[test]
    fn delete_file_becomes_an_edit_of_the_path() {
        let out = inputs(&patch(
            "*** Begin Patch\n*** Delete File: /abs/a.c\n*** End Patch\n",
        ));
        assert_eq!(out.len(), 1);
        assert_eq!(shape(&out[0]), ("Edit", "/abs/a.c", None, None));
    }

    #[test]
    fn move_adds_an_edit_of_the_target() {
        let out = inputs(&patch(
            "*** Begin Patch\n*** Update File: /abs/a.c\n*** Move to: /abs/b.c\n@@\n-x\n+y\n*** End Patch\n",
        ));
        let shapes: Vec<_> = out.iter().map(shape).collect();
        assert_eq!(
            shapes,
            [
                ("Edit", "/abs/a.c", None, Some("y\n")),
                ("Edit", "/abs/b.c", None, Some("y\n")),
            ]
        );
    }

    #[test]
    fn two_files_in_one_patch_give_two_inputs_in_order() {
        let out = inputs(&patch(
            "*** Begin Patch\r\n*** Add File: /abs/one.txt\r\n+1\r\n  *** Delete File: /abs/two.txt  \r\n*** End Patch\r\n",
        ));
        let shapes: Vec<_> = out.iter().map(shape).collect();
        assert_eq!(
            shapes,
            [
                ("Write", "/abs/one.txt", Some("1\n"), None),
                ("Edit", "/abs/two.txt", None, None),
            ]
        );
    }

    #[test]
    fn a_relative_path_is_joined_to_the_working_folder() {
        let out = inputs(&patch(
            "*** Begin Patch\n*** Update File: src/a.c\n@@\n+x\n*** End Patch\n",
        ));
        assert_eq!(
            Path::new(out[0]["tool_input"]["file_path"].as_str().unwrap()),
            Path::new("/work/repo").join("src/a.c")
        );
        // Without a working folder the path stays as written.
        let mut bare = patch("*** Update File: src/a.c\n+x\n");
        bare.as_object_mut().unwrap().remove("cwd");
        assert_eq!(inputs(&bare)[0]["tool_input"]["file_path"], "src/a.c");
    }

    #[test]
    fn the_patch_text_is_read_from_three_fields() {
        for key in ["command", "input", "patch"] {
            let mut data = patch("");
            data["tool_input"] = json!({});
            data["tool_input"][key] =
                json!("*** Begin Patch\n*** Delete File: /abs/a\n*** End Patch");
            assert_eq!(inputs(&data).len(), 1, "{key}");
        }
    }

    #[test]
    fn a_patch_without_a_file_header_is_unread() {
        for text in [
            "",
            "*** Begin Patch\n*** End Patch\n",
            "--- a/x\n+++ b/x\n@@\n-a\n+b\n",
            "*** Update File:   \n+x\n",
            "+*** Add File: /abs/a\n",
        ] {
            assert_eq!(translate(&patch(text)), Translation::Unread, "{text}");
        }
        let mut other = patch("");
        other["tool_input"] = json!({"command":["apply_patch","*** Add File: /abs/a"]});
        assert_eq!(translate(&other), Translation::Unread);
    }

    #[test]
    fn the_spawn_tool_of_a_live_session_becomes_agent() {
        let data = json!({"session_id":"s","tool_name":"collaborationspawn_agent","tool_input":{"agent_type":"file-helper","task_name":"t","message":"m"}});
        let Translation::Inputs(out) = translate(&data) else {
            panic!("unread")
        };
        assert_eq!(out[0]["tool_name"], "Agent");
        assert_eq!(out[0]["tool_input"]["subagent_type"], "file-helper");
        // A tool that only waits for a subagent is no start of one.
        let wait = json!({"tool_name":"collaborationwait_agent","tool_input":{"timeout_ms":1}});
        assert_eq!(translate(&wait), Translation::Inputs(vec![wait.clone()]));
    }

    #[test]
    fn spawn_agent_becomes_agent_with_the_type_of_the_subagent() {
        for (fields, kind) in [
            (
                json!({"agent_type":"reviewer","agent":"b","name":"c","model":"m1"}),
                "reviewer",
            ),
            (json!({"agent":"b","name":"c","model":"m1"}), "b"),
            (json!({"name":"c","model":"m1"}), "c"),
        ] {
            let data = json!({"session_id":"s","tool_name":"spawn_agent","tool_input":fields});
            let out = inputs(&data);
            assert_eq!(out.len(), 1);
            assert_eq!(out[0]["tool_name"], "Agent");
            assert_eq!(out[0]["tool_input"]["subagent_type"], kind);
            assert_eq!(out[0]["tool_input"]["model"], "m1");
            assert_eq!(out[0]["session_id"], "s");
        }
        let data = json!({"tool_name":"spawn_agent","tool_input":{"message":"go"}});
        let out = inputs(&data);
        assert_eq!(out[0]["tool_name"], "Agent");
        assert!(out[0]["tool_input"].get("subagent_type").is_none());
    }

    #[test]
    fn an_agent_call_without_a_subagent_type_takes_it_from_the_codex_fields() {
        let data = json!({"session_id":"s","tool_name":"Agent","tool_input":{"agent_type":"reviewer","message":"go"}});
        let out = inputs(&data);
        assert_eq!(out[0]["tool_name"], "Agent");
        assert_eq!(out[0]["tool_input"]["subagent_type"], "reviewer");
        // A type that is already there is kept.
        let data = json!({"tool_name":"Agent","tool_input":{"subagent_type":"writer","agent_type":"reviewer"}});
        assert_eq!(translate(&data), Translation::Inputs(vec![data.clone()]));
    }

    #[test]
    fn other_tools_and_events_pass_through_unchanged() {
        for data in [
            json!({"session_id":"s","cwd":"/w","tool_name":"Bash","tool_input":{"command":"*** Add File: x"}}),
            json!({"session_id":"s","tool_name":"mcp__files__write","tool_input":{"path":"/abs/a","patch":"*** Add File: x"}}),
            json!({"session_id":"s","hook_event_name":"Stop","stop_hook_active":false}),
        ] {
            assert_eq!(translate(&data), Translation::Inputs(vec![data.clone()]));
        }
    }
}
