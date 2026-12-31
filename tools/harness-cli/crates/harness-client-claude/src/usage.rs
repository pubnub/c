//! Claude Code reader of the measurement ledger: which hook stores which rows.
//!
//! Measurement only. Nothing here returns an error or prints, so no hook decision, output or exit
//! code depends on it, and nothing reads the ledger to allow or refuse anything. A transcript that
//! is missing, unreadable or of another shape gives no rows. The transcript format is internal to
//! the client: a line is used only when it holds `message.id` and `message.usage`.
//!
//! Numbers and names only: of a transcript line the reader keeps the timestamp, the message id,
//! the model name and four counters; of a tool call the tool name, its id, the skill name of a
//! `Skill` call, the allowlisted path or `other` of a `Read`, the harness command word of a
//! `Bash` call that runs the harness, the size of its result and its error flag; of a nested
//! memory the allowlisted path or `other` and the size. No message text, tool input, command,
//! tool result, file content or prompt is stored.
//!
//! - `prompt-start`: a `turn-start` row.
//! - `stop`: a `turn-end` row, then the new lines of the session's transcript as agent `main` and
//!   of every `agent-*.jsonl` under `<folder of the transcript>/<session id>/subagents/`.
//! - `subagent-start`: an `agent-start` row.
//! - `subagent-stop`: an `agent-end` row, then the new lines of the subagent's transcript.
//! - `session-end`: the same reading as `stop`, without a turn row.

use crate::*;

/// Client name in the ledger; the same name the task timeline uses.
const CLIENT: &str = "claude-code";

/// Agent label of a subagent whose type no hook reported.
const UNKNOWN_AGENT: &str = "subagent";

/// Store what the hook `event` with input `data` observed. Never fails.
pub(crate) fn record(root: &Path, event: &str, data: &Value) {
    let session = data["session_id"].as_str().unwrap_or("");
    let now = measure::now_ms();
    let text = |key: &str| data[key].as_str().filter(|text| !text.is_empty());
    let agent_type = text("agent_type").unwrap_or(UNKNOWN_AGENT);
    let moment = |kind: &str, agent: Option<(&str, &str)>| {
        measure::append(
            root,
            &[measure::event_row(kind, now, CLIENT, session, agent)],
        );
    };
    match event {
        "prompt-start" => moment("turn-start", None),
        "stop" => {
            moment("turn-end", None);
            read_session(root, data, session, now);
        }
        "session-end" => read_session(root, data, session, now),
        "subagent-start" => moment(
            "agent-start",
            Some((text("agent_id").unwrap_or(""), agent_type)),
        ),
        "subagent-stop" => {
            moment(
                "agent-end",
                Some((text("agent_id").unwrap_or(""), agent_type)),
            );
            if let Some(path) = text("agent_transcript_path") {
                read(
                    root,
                    Path::new(path),
                    session,
                    agent_type,
                    text("agent_id"),
                    now,
                );
            }
        }
        _ => {}
    }
}

/// The new lines of the session's transcript and of its subagent transcripts.
fn read_session(root: &Path, data: &Value, session: &str, now: u64) {
    let Some(transcript) = data["transcript_path"]
        .as_str()
        .filter(|path| !path.is_empty())
    else {
        return;
    };
    let transcript = Path::new(transcript);
    read(root, transcript, session, measure::MAIN, None, now);
    let Some(folder) = transcript.parent().filter(|_| {
        !session.is_empty() && !session.contains(['/', '\\']) && session != "." && session != ".."
    }) else {
        return;
    };
    let Ok(files) = fs::read_dir(folder.join(session).join("subagents")) else {
        return;
    };
    let mut files: Vec<PathBuf> = files.flatten().map(|file| file.path()).collect();
    files.sort();
    // Agent types that `subagent-start` stored; read only when a subagent file exists.
    let mut types: Option<BTreeMap<String, String>> = None;
    for file in files {
        let Some(id) = file
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_prefix("agent-")?.strip_suffix(".jsonl"))
            .map(str::to_owned)
        else {
            continue;
        };
        let types =
            types.get_or_insert_with(|| measure::agent_types(&measure::entries(root), session));
        let agent = types.get(&id).map_or(UNKNOWN_AGENT, String::as_str);
        read(root, &file, session, agent, Some(&id), now);
    }
}

/// Rows of the new lines of one transcript, labelled with `agent`: the usage row of a line with
/// `message.id` and `message.usage`, a `tool` row for each `tool_use` block, a `tool` row for each
/// `tool_result` block of a user line and an `instruction` row for each `nested_memory`
/// attachment. A block without the strings it needs gives no row.
fn read(root: &Path, path: &Path, session: &str, agent: &str, agent_id: Option<&str>, now: u64) {
    measure::ingest_rows(root, path, &mut |line: &Value| {
        let time = line["timestamp"]
            .as_str()
            .and_then(measure::iso_ms)
            .unwrap_or(now);
        let session = if session.is_empty() {
            line["sessionId"].as_str().unwrap_or("")
        } else {
            session
        };
        let mut rows: Vec<Value> = Vec::new();
        rows.extend(usage_row(line, time, session, agent, agent_id));
        rows.extend(tool_rows(root, line, time, session, agent, agent_id));
        rows.extend(instruction_row(root, line, time, session, agent));
        rows
    });
}

/// The `instruction` row of an `attachment` line of type `nested_memory`: the allowlisted path or
/// `other` and the size of the content. None for any other line and for a line without a path.
fn instruction_row(
    root: &Path,
    line: &Value,
    time: u64,
    session: &str,
    agent: &str,
) -> Option<Value> {
    let attachment = &line["attachment"];
    if line["type"] != "attachment" || attachment["type"] != "nested_memory" {
        return None;
    }
    let path = attachment["path"]
        .as_str()
        .filter(|path| !path.is_empty())?;
    let bytes = attachment["content"]
        .as_str()
        .and_then(|content| u64::try_from(content.len()).ok());
    Some(measure::instruction_row(
        time,
        CLIENT,
        session,
        agent,
        &splits::instruction_path(root, path),
        bytes,
    ))
}

/// The size in bytes of the content of a `tool_result` block: the length of a string, or the sum of
/// the lengths of the `text` of its text blocks. None for any other shape.
fn result_size(content: &Value) -> Option<u64> {
    match content {
        Value::String(text) => u64::try_from(text.len()).ok(),
        Value::Array(blocks) => blocks
            .iter()
            .filter(|block| block["type"] == "text")
            .filter_map(|block| block["text"].as_str())
            .try_fold(0u64, |sum, text| {
                Some(sum.saturating_add(u64::try_from(text.len()).ok()?))
            }),
        _ => None,
    }
}

/// The `tool` rows of the content blocks of one transcript line.
fn tool_rows(
    root: &Path,
    line: &Value,
    time: u64,
    session: &str,
    agent: &str,
    agent_id: Option<&str>,
) -> Vec<Value> {
    let message = &line["message"];
    let Some(blocks) = message["content"].as_array() else {
        return Vec::new();
    };
    let user = line["type"] == "user";
    let mut rows = Vec::new();
    for block in blocks {
        let keys = match block["type"].as_str() {
            Some("tool_use") => {
                let (Some(id), Some(name)) = (block["id"].as_str(), block["name"].as_str()) else {
                    continue;
                };
                let input = &block["input"];
                let text = |key: &str| input[key].as_str();
                // Only a name, a word, a skill name or an allowlisted path is kept of the input.
                let path = (name == "Read")
                    .then(|| text("file_path"))
                    .flatten()
                    .map(|path| splits::instruction_path(root, path));
                let word = (name == "Bash")
                    .then(|| text("command"))
                    .flatten()
                    .and_then(splits::harness_word);
                (
                    measure::ToolKeys {
                        tool: Some(name),
                        tool_use_id: Some(id),
                        message_id: message["id"].as_str(),
                        harness_command: word,
                        skill: (name == "Skill").then(|| text("skill")).flatten(),
                        ..measure::ToolKeys::default()
                    },
                    path,
                )
            }
            Some("tool_result") if user => {
                let Some(id) = block["tool_use_id"].as_str() else {
                    continue;
                };
                (
                    measure::ToolKeys {
                        tool_use_id: Some(id),
                        result_bytes: result_size(&block["content"]),
                        error: Some(block["is_error"] == true),
                        ..measure::ToolKeys::default()
                    },
                    None,
                )
            }
            _ => continue,
        };
        let (mut keys, path) = keys;
        keys.path = path.as_deref();
        rows.push(measure::tool_row(
            time, CLIENT, session, agent, agent_id, &keys,
        ));
    }
    rows
}

/// The usage row of a transcript line; none for a line without `message.id` and `message.usage`.
fn usage_row(
    line: &Value,
    time: u64,
    session: &str,
    agent: &str,
    agent_id: Option<&str>,
) -> Option<Value> {
    let message = &line["message"];
    let id = message["id"].as_str()?;
    let usage = message["usage"].as_object()?;
    let counter = |name: &str| usage.get(name).and_then(Value::as_u64).unwrap_or(0);
    let counters = measure::COUNTERS.map(counter);
    let mut row = measure::usage_row(
        time,
        CLIENT,
        session,
        agent,
        agent_id,
        message["model"].as_str(),
        id,
        counters,
    );
    // Only two unsigned integers are read from `cache_creation`; anything else means the
    // lifetime is unknown and no field is stored.
    let lifetime = usage.get("cache_creation");
    let part = |name: &str| lifetime.and_then(|l| l.get(name)).and_then(Value::as_u64);
    let (five, hour) = (
        part("ephemeral_5m_input_tokens"),
        part("ephemeral_1h_input_tokens"),
    );
    if five.is_some() || hour.is_some() {
        let total = counters[3];
        let five = five.unwrap_or(0).min(total);
        let hour = hour.unwrap_or(0).min(total - five);
        measure::set_lifetime(&mut row, five, hour);
    }
    Some(row)
}
