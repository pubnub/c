//! Claude Code reader of the measurement ledger: which hook stores which rows.
//!
//! Measurement only. Nothing here returns an error or prints, so no hook decision, output or exit
//! code depends on it, and nothing reads the ledger to allow or refuse anything. A transcript that
//! is missing, unreadable or of another shape gives no rows. The transcript format is internal to
//! the client: a line is used only when it holds `message.id` and `message.usage`.
//!
//! Numbers only: of a transcript line the reader keeps the timestamp, the message id, the model
//! name and four counters. No message text, tool input or prompt is stored.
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

/// Usage rows of the new lines of one transcript, labelled with `agent`.
fn read(root: &Path, path: &Path, session: &str, agent: &str, agent_id: Option<&str>, now: u64) {
    measure::ingest(root, path, &mut |line: &Value| {
        let message = &line["message"];
        let id = message["id"].as_str()?;
        let usage = message["usage"].as_object()?;
        let counter = |name: &str| usage.get(name).and_then(Value::as_u64).unwrap_or(0);
        let time = line["timestamp"]
            .as_str()
            .and_then(measure::iso_ms)
            .unwrap_or(now);
        let session = if session.is_empty() {
            line["sessionId"].as_str().unwrap_or("")
        } else {
            session
        };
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
    });
}
