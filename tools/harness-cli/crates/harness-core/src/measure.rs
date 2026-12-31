//! Measurement ledger of a checkout: token usage and turn times that client hooks observed.
//!
//! Measurement only. Nothing reads these files to allow or refuse anything, and no function here
//! returns an error: a row that cannot be stored is dropped, a line that cannot be parsed is
//! skipped, and the caller keeps its result, output and exit code.
//!
//! Numbers and names only. A row holds a time, counters and these strings: session id, agent id,
//! agent type, model name, message id, client name and, on a `tool` or `instruction` row, a tool
//! name, a tool-use id, a turn id, a harness command word, a skill name and a path that is an
//! allowlisted instruction file or `other`, with a size, an error flag and a duration. The offsets
//! file also holds the path of each transcript that was read. No text of a message, tool input,
//! tool result, command, prompt or file and no other repository path is stored.
//!
//! Files, both under `<runtime>/measure/` and written under the lock file `lock` of that folder:
//! - `ledger.jsonl`: append-only, one JSON object per line. Kind `usage` is one observation of a
//!   model response; `tool` is a part of one tool call (a call and its result merge by tool-use
//!   id when read) and `instruction` one load of an instruction file; `turn-start`, `turn-end`,
//!   `agent-start` and `agent-end` are moments.
//! - `offsets.json`: resolved transcript path to the byte offset already read.
//!
//! The client-specific part, which lines of which file hold usage, lives in the client's crate.

use fs2::FileExt;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

/// The four counters of a usage row, in the order every list of counters here uses.
pub const COUNTERS: [&str; 4] = [
    "input_tokens",
    "output_tokens",
    "cache_read_input_tokens",
    "cache_creation_input_tokens",
];

/// Agent label of the session's own transcript.
pub const MAIN: &str = "main";

/// One ledger row as read back. Fields that a kind does not carry are empty.
#[derive(Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Entry {
    pub kind: String,
    pub time_unix_ms: u64,
    #[serde(default)]
    pub client: String,
    #[serde(default)]
    pub session: String,
    #[serde(default)]
    pub agent: Option<String>,
    #[serde(default)]
    pub agent_id: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub message_id: Option<String>,
    #[serde(default)]
    pub input_tokens: u64,
    #[serde(default)]
    pub output_tokens: u64,
    #[serde(default)]
    pub cache_read_input_tokens: u64,
    #[serde(default)]
    pub cache_creation_input_tokens: u64,
    /// Cache-write tokens of the 5-minute lifetime; 0 when the client did not say.
    #[serde(default)]
    pub cache_creation_5m_input_tokens: u64,
    /// Cache-write tokens of the 1-hour lifetime; 0 when the client did not say.
    #[serde(default)]
    pub cache_creation_1h_input_tokens: u64,
    /// `tool` row: the tool name as the client reports it.
    #[serde(default)]
    pub tool: Option<String>,
    /// `tool` row: the id that ties the call of a tool to its result.
    #[serde(default)]
    pub tool_use_id: Option<String>,
    /// `tool` row: the turn that made the call (Codex, Cursor).
    #[serde(default)]
    pub turn_id: Option<String>,
    /// `tool` row: the harness command word of a shell call that runs the harness.
    #[serde(default)]
    pub harness_command: Option<String>,
    /// `tool` row: the skill name of a `Skill` call.
    #[serde(default)]
    pub skill: Option<String>,
    /// `tool` and `instruction` rows: an allowlisted repository path, or `other`.
    #[serde(default)]
    pub path: Option<String>,
    /// `tool` and `instruction` rows: the size of the result or of the file in bytes.
    #[serde(default)]
    pub result_bytes: Option<u64>,
    /// `tool` row: whether the call failed, when the client says.
    #[serde(default)]
    pub error: Option<bool>,
    /// `tool` row: the duration of the call in milliseconds, when it is known.
    #[serde(default)]
    pub duration_ms: Option<u64>,
}

impl Entry {
    fn counters(&self) -> [u64; 4] {
        [
            self.input_tokens,
            self.output_tokens,
            self.cache_read_input_tokens,
            self.cache_creation_input_tokens,
        ]
    }

    /// The four counters and the two lifetime numbers, the lifetime cut to the cache-write total
    /// with the 5-minute part first, so that a row can never count more than it wrote.
    fn buckets(&self) -> [u64; 6] {
        let total = self.cache_creation_input_tokens;
        let five = self.cache_creation_5m_input_tokens.min(total);
        let hour = self.cache_creation_1h_input_tokens.min(total - five);
        let [a, b, c, d] = self.counters();
        [a, b, c, d, five, hour]
    }
}

/// A part of a task's time window and the stage it counts for.
#[derive(Clone, Debug)]
pub struct Interval {
    pub start: u64,
    pub end: u64,
    pub stage: String,
}

/// Now in Unix milliseconds; 0 when the clock is before the epoch.
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|time| u64::try_from(time.as_millis()).ok())
        .unwrap_or(0)
}

/// Unix milliseconds of an ISO 8601 time such as `2026-12-03T20:04:39.476Z`; an offset `+hh:mm`
/// is accepted in place of `Z`. None for any other text.
pub fn iso_ms(text: &str) -> Option<u64> {
    let bytes = text.as_bytes();
    if bytes.len() < 20 || !text.is_ascii() {
        return None;
    }
    let number = |from: usize, to: usize| text.get(from..to)?.parse::<i64>().ok();
    let separators = [(4, b'-'), (7, b'-'), (13, b':'), (16, b':')];
    if separators.iter().any(|(at, byte)| bytes[*at] != *byte) || !matches!(bytes[10], b'T' | b' ')
    {
        return None;
    }
    let (year, month, day) = (number(0, 4)?, number(5, 7)?, number(8, 10)?);
    let (hour, minute, second) = (number(11, 13)?, number(14, 16)?, number(17, 19)?);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 {
        return None;
    }
    let mut at = 19;
    let mut millis = 0i64;
    if bytes[at] == b'.' {
        at += 1;
        let digits = bytes[at..]
            .iter()
            .take_while(|b| b.is_ascii_digit())
            .count();
        let fraction = format!("{:0<3}", text.get(at..at + digits.min(3))?);
        millis = fraction.parse().ok()?;
        at += digits;
    }
    let zone_minutes = match *bytes.get(at)? {
        b'Z' if at + 1 == bytes.len() => 0,
        sign @ (b'+' | b'-') if at + 6 == bytes.len() && bytes[at + 3] == b':' => {
            let minutes = number(at + 1, at + 3)? * 60 + number(at + 4, at + 6)?;
            if sign == b'+' {
                minutes
            } else {
                -minutes
            }
        }
        _ => return None,
    };
    // Days since 1970-01-01 of a date in the proleptic Gregorian calendar.
    let shifted_year = if month <= 2 { year - 1 } else { year };
    let era = shifted_year.div_euclid(400);
    let year_of_era = shifted_year.rem_euclid(400);
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + day_of_era - 719_468;
    let seconds = days * 86_400 + hour * 3_600 + minute * 60 + second - zone_minutes * 60;
    u64::try_from(seconds * 1_000 + millis).ok()
}

/// A `usage` row. `counters` are in the order of [`COUNTERS`].
#[allow(clippy::too_many_arguments)]
pub fn usage_row(
    time_unix_ms: u64,
    client: &str,
    session: &str,
    agent: &str,
    agent_id: Option<&str>,
    model: Option<&str>,
    message_id: &str,
    counters: [u64; 4],
) -> Value {
    let mut row = json!({
        "kind": "usage",
        "time_unix_ms": time_unix_ms,
        "client": client,
        "session": session,
        "agent": agent,
        "agent_id": agent_id,
        "model": model,
        "message_id": message_id,
    });
    for (name, count) in COUNTERS.iter().zip(counters) {
        row[*name] = json!(count);
    }
    row
}

/// Store the cache-write lifetime of a usage row: `five` tokens of the 5-minute lifetime and `hour`
/// tokens of the 1-hour lifetime, as the two keys `cache_creation_5m_input_tokens` and
/// `cache_creation_1h_input_tokens`. A value that is not a JSON object is left alone.
pub fn set_lifetime(row: &mut Value, five: u64, hour: u64) {
    if let Some(map) = row.as_object_mut() {
        map.insert("cache_creation_5m_input_tokens".to_owned(), json!(five));
        map.insert("cache_creation_1h_input_tokens".to_owned(), json!(hour));
    }
}

/// A moment row of `kind` (`turn-start`, `turn-end`, `agent-start`, `agent-end`). `agent` is the
/// `(agent id, agent type)` of the two agent kinds.
pub fn event_row(
    kind: &str,
    time_unix_ms: u64,
    client: &str,
    session: &str,
    agent: Option<(&str, &str)>,
) -> Value {
    let mut row = json!({
        "kind": kind,
        "time_unix_ms": time_unix_ms,
        "client": client,
        "session": session,
    });
    if let Some((id, name)) = agent {
        row["agent_id"] = json!(id);
        row["agent"] = json!(name);
    }
    row
}

/// The keys of a `tool` row besides its kind, time, client, session and agent. A key that is
/// `None` is not stored. Nothing here holds text of an input, a result or a command: names, ids,
/// a harness command word, a skill name, an allowlisted path, sizes, a flag and a duration.
#[derive(Clone, Copy, Debug, Default)]
pub struct ToolKeys<'a> {
    pub tool: Option<&'a str>,
    pub tool_use_id: Option<&'a str>,
    pub message_id: Option<&'a str>,
    pub turn_id: Option<&'a str>,
    pub harness_command: Option<&'a str>,
    pub skill: Option<&'a str>,
    pub path: Option<&'a str>,
    pub result_bytes: Option<u64>,
    pub error: Option<bool>,
    pub duration_ms: Option<u64>,
}

/// A `tool` row: one part of one tool call. A call and its result may arrive as two rows with the
/// same `tool_use_id`; [`parse`] merges them.
pub fn tool_row(
    time_unix_ms: u64,
    client: &str,
    session: &str,
    agent: &str,
    agent_id: Option<&str>,
    keys: &ToolKeys,
) -> Value {
    let mut row = json!({
        "kind": "tool",
        "time_unix_ms": time_unix_ms,
        "client": client,
        "session": session,
        "agent": agent,
        "agent_id": agent_id,
    });
    let texts = [
        ("tool", keys.tool),
        ("tool_use_id", keys.tool_use_id),
        ("message_id", keys.message_id),
        ("turn_id", keys.turn_id),
        ("harness_command", keys.harness_command),
        ("skill", keys.skill),
        ("path", keys.path),
    ];
    for (name, text) in texts {
        if let Some(text) = text {
            row[name] = json!(text);
        }
    }
    if let Some(bytes) = keys.result_bytes {
        row["result_bytes"] = json!(bytes);
    }
    if let Some(error) = keys.error {
        row["error"] = json!(error);
    }
    if let Some(millis) = keys.duration_ms {
        row["duration_ms"] = json!(millis);
    }
    row
}

/// An `instruction` row: one load of an instruction file into the context of a session. `path` is
/// an allowlisted repository path or `other`; `result_bytes` is the size of the file's content.
pub fn instruction_row(
    time_unix_ms: u64,
    client: &str,
    session: &str,
    agent: &str,
    path: &str,
    result_bytes: Option<u64>,
) -> Value {
    let mut row = json!({
        "kind": "instruction",
        "time_unix_ms": time_unix_ms,
        "client": client,
        "session": session,
        "agent": agent,
        "path": path,
    });
    if let Some(bytes) = result_bytes {
        row["result_bytes"] = json!(bytes);
    }
    row
}

fn folder(root: &Path) -> PathBuf {
    crate::state::directory(root).join("measure")
}

/// Run `work` with the measurement folder while holding its lock file. None when the folder
/// cannot be had or the lock stays taken for about two seconds.
fn locked<T>(root: &Path, work: impl FnOnce(&Path) -> Option<T>) -> Option<T> {
    let folder = folder(root);
    fs::create_dir_all(&folder).ok()?;
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(folder.join("lock"))
        .ok()?;
    // A hook must not wait on another hook without bound: give up after about two seconds.
    let mut tries = 0;
    while lock.try_lock_exclusive().is_err() {
        tries += 1;
        if tries > 200 {
            return None;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let result = work(&folder);
    let _ = FileExt::unlock(&lock);
    result
}

fn append_in(folder: &Path, rows: &[Value]) -> Option<()> {
    if rows.is_empty() {
        return Some(());
    }
    let mut text = String::new();
    for row in rows {
        text.push_str(&row.to_string());
        text.push('\n');
    }
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(folder.join("ledger.jsonl"))
        .ok()?;
    file.write_all(text.as_bytes()).ok()
}

/// Append `rows` to the ledger. A failure stores nothing and is not reported.
pub fn append(root: &Path, rows: &[Value]) {
    let _ = locked(root, |folder| append_in(folder, rows));
}

/// Complete lines of `path` after `offset`, and the offset after them. An offset beyond the
/// length of the file starts again from 0.
fn new_lines(path: &Path, offset: u64) -> Option<(Vec<u8>, u64)> {
    let mut file = File::open(path).ok()?;
    let length = file.metadata().ok()?.len();
    let offset = if offset > length { 0 } else { offset };
    file.seek(SeekFrom::Start(offset)).ok()?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).ok()?;
    let complete = bytes.iter().rposition(|byte| *byte == b'\n')? + 1;
    bytes.truncate(complete);
    Some((bytes, offset + u64::try_from(complete).ok()?))
}

/// Read the complete lines of the JSON Lines file `path` that were not read before, and append
/// the row that `parse` makes of each line that is JSON. `parse` returns None for a line without
/// usage. The offset moves only when the rows were stored. A failure is not reported.
pub fn ingest(root: &Path, path: &Path, parse: &mut dyn FnMut(&Value) -> Option<Value>) {
    ingest_rows(root, path, &mut |line| parse(line).into_iter().collect());
}

/// Like [`ingest`], with a parse function that returns every row of a line (none, one or several).
/// All rows of the new lines are appended under one lock, and the offset moves only when they
/// were stored. A failure is not reported.
pub fn ingest_rows(root: &Path, path: &Path, parse: &mut dyn FnMut(&Value) -> Vec<Value>) {
    let _ = locked(root, |folder| {
        let file = folder.join("offsets.json");
        let mut offsets: Map<String, Value> = fs::read(&file)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        // One file has one offset, however the caller spells its path (a host names a file with
        // other separators or path parts than a folder listing gives).
        let key = fs::canonicalize(path)
            .unwrap_or_else(|_| path.to_path_buf())
            .to_string_lossy()
            .into_owned();
        let offset = offsets.get(&key).and_then(Value::as_u64).unwrap_or(0);
        let (bytes, next) = new_lines(path, offset)?;
        let rows: Vec<Value> = bytes
            .split(|byte| *byte == b'\n')
            .filter_map(|line| serde_json::from_slice::<Value>(line).ok())
            .flat_map(|line| parse(&line))
            .collect();
        append_in(folder, &rows)?;
        offsets.insert(key, json!(next));
        let temporary = folder.join("offsets.json.tmp");
        fs::write(&temporary, Value::Object(offsets).to_string()).ok()?;
        fs::rename(&temporary, &file).ok()
    });
}

/// What `parse` knows of the merged `tool` row of one `(session, tool-use id)`.
struct ToolPart {
    /// Index of the merged row in the rows that `parse` collects.
    at: usize,
    /// The latest time of the parts merged so far.
    latest: u64,
    /// Whether a part carried its own `duration_ms`; else the duration is the time spread.
    own_duration: bool,
}

/// Add the `tool` row `row` to `rows`: into the row of the same `(session, tool-use id)` when one
/// exists, else as a new row. A row without a tool-use id is never merged.
///
/// A key that the first row lacks is taken from the later row; `result_bytes`, `error` and
/// `duration_ms` come from the later row when it has them; the time stays the earliest. When no
/// part carries a duration, it is the time between the earliest and the latest part.
fn merge_tool(rows: &mut Vec<Entry>, tools: &mut BTreeMap<(String, String), ToolPart>, row: Entry) {
    let Some(id) = row.tool_use_id.clone().filter(|id| !id.is_empty()) else {
        rows.push(row);
        return;
    };
    let key = (row.session.clone(), id);
    let Some(part) = tools.get_mut(&key) else {
        tools.insert(
            key,
            ToolPart {
                at: rows.len(),
                latest: row.time_unix_ms,
                own_duration: row.duration_ms.is_some(),
            },
        );
        rows.push(row);
        return;
    };
    let Some(first) = rows.get_mut(part.at) else {
        return;
    };
    first.time_unix_ms = first.time_unix_ms.min(row.time_unix_ms);
    part.latest = part.latest.max(row.time_unix_ms);
    first.tool = first.tool.take().or(row.tool);
    first.message_id = first.message_id.take().or(row.message_id);
    first.turn_id = first.turn_id.take().or(row.turn_id);
    first.harness_command = first.harness_command.take().or(row.harness_command);
    first.skill = first.skill.take().or(row.skill);
    first.path = first.path.take().or(row.path);
    first.agent_id = first.agent_id.take().or(row.agent_id);
    first.result_bytes = row.result_bytes.or(first.result_bytes);
    first.error = row.error.or(first.error);
    if row.duration_ms.is_some() {
        first.duration_ms = row.duration_ms;
        part.own_duration = true;
    }
    if !part.own_duration {
        first.duration_ms = Some(part.latest.saturating_sub(first.time_unix_ms));
    }
}

/// Rows of ledger text. Usage rows of one `(session, message id)` become one row with the largest
/// value of each counter and the earliest time; `tool` rows of one `(session, tool-use id)` become
/// one row (see [`merge_tool`]); a line that is not a row is skipped. Sorted by time.
pub fn parse(text: &str) -> Vec<Entry> {
    let mut rows: Vec<Entry> = Vec::new();
    let mut seen: BTreeMap<(String, String), usize> = BTreeMap::new();
    let mut tools: BTreeMap<(String, String), ToolPart> = BTreeMap::new();
    for line in text.lines() {
        let Ok(row) = serde_json::from_str::<Entry>(line) else {
            continue;
        };
        if row.kind == "tool" {
            merge_tool(&mut rows, &mut tools, row);
            continue;
        }
        let id = row.message_id.clone().filter(|_| row.kind == "usage");
        let Some(id) = id else {
            rows.push(row);
            continue;
        };
        match seen.get(&(row.session.clone(), id.clone())) {
            Some(at) => {
                let first = &mut rows[*at];
                first.time_unix_ms = first.time_unix_ms.min(row.time_unix_ms);
                first.input_tokens = first.input_tokens.max(row.input_tokens);
                first.output_tokens = first.output_tokens.max(row.output_tokens);
                first.cache_read_input_tokens = first
                    .cache_read_input_tokens
                    .max(row.cache_read_input_tokens);
                first.cache_creation_input_tokens = first
                    .cache_creation_input_tokens
                    .max(row.cache_creation_input_tokens);
                first.cache_creation_5m_input_tokens = first
                    .cache_creation_5m_input_tokens
                    .max(row.cache_creation_5m_input_tokens);
                first.cache_creation_1h_input_tokens = first
                    .cache_creation_1h_input_tokens
                    .max(row.cache_creation_1h_input_tokens);
                if first.model.is_none() {
                    first.model = row.model;
                }
            }
            None => {
                seen.insert((row.session.clone(), id), rows.len());
                rows.push(row);
            }
        }
    }
    rows.sort_by_key(|row| row.time_unix_ms);
    rows
}

/// The merged rows of the checkout's ledger; none when it cannot be read.
pub fn entries(root: &Path) -> Vec<Entry> {
    fs::read(folder(root).join("ledger.jsonl"))
        .map(|bytes| parse(&String::from_utf8_lossy(&bytes)))
        .unwrap_or_default()
}

/// Agent type by agent id, from the `agent-start` rows of `session`.
pub fn agent_types(rows: &[Entry], session: &str) -> BTreeMap<String, String> {
    rows.iter()
        .filter(|row| row.kind == "agent-start" && row.session == session)
        .filter_map(|row| Some((row.agent_id.clone()?, row.agent.clone()?)))
        .collect()
}

/// Stage of the interval that holds `time`. A time on the border of two intervals counts for the
/// earlier one, as the command that closed it.
pub(crate) fn stage_at(intervals: &[Interval], time: u64) -> Option<&str> {
    intervals
        .iter()
        .find(|interval| interval.start <= time && time <= interval.end)
        .map(|interval| interval.stage.as_str())
}

/// The element of `usage` for one bucket: the four counters, and the two lifetime keys only when
/// some cache-write tokens have a known lifetime.
fn counters_value(label: Option<(&str, &str)>, counters: [u64; 6]) -> Value {
    let mut value = Map::new();
    if let Some((key, name)) = label {
        value.insert(key.to_owned(), json!(name));
    }
    for (name, count) in COUNTERS.iter().zip(counters) {
        value.insert((*name).to_owned(), json!(count));
    }
    let (five, hour) = (counters[4], counters[5]);
    if five.saturating_add(hour) > 0 {
        value.insert("cache_creation_5m_input_tokens".to_owned(), json!(five));
        value.insert("cache_creation_1h_input_tokens".to_owned(), json!(hour));
    }
    Value::Object(value)
}

fn add(total: &mut [u64; 6], counters: [u64; 6]) {
    for (sum, count) in total.iter_mut().zip(counters) {
        *sum = sum.saturating_add(count);
    }
}

/// Token usage of the rows inside `intervals`: totals, per stage in the order of `order`, per
/// agent (`main` first) and per model, with what the numbers cover. Not available without a usage
/// row inside the intervals.
pub fn usage(intervals: &[Interval], order: &[&str], rows: &[Entry]) -> Value {
    let mut totals = [0u64; 6];
    let mut stages: BTreeMap<&str, [u64; 6]> = BTreeMap::new();
    let mut agents: BTreeMap<&str, [u64; 6]> = BTreeMap::new();
    let mut models: BTreeMap<&str, [u64; 6]> = BTreeMap::new();
    let mut client_models: BTreeMap<(&str, &str), [u64; 6]> = BTreeMap::new();
    let mut clients = BTreeSet::new();
    let mut sessions = BTreeSet::new();
    let mut subagents = false;
    for row in rows.iter().filter(|row| row.kind == "usage") {
        let Some(stage) = stage_at(intervals, row.time_unix_ms) else {
            continue;
        };
        let agent = row.agent.as_deref().unwrap_or(MAIN);
        let counters = row.buckets();
        add(&mut totals, counters);
        add(stages.entry(stage).or_default(), counters);
        add(agents.entry(agent).or_default(), counters);
        add(
            models
                .entry(row.model.as_deref().unwrap_or("unknown"))
                .or_default(),
            counters,
        );
        add(
            client_models
                .entry((
                    row.client.as_str(),
                    row.model.as_deref().unwrap_or("unknown"),
                ))
                .or_default(),
            counters,
        );
        clients.insert(row.client.as_str());
        sessions.insert(row.session.as_str());
        subagents |= agent != MAIN;
    }
    if sessions.is_empty() {
        return json!({"available": false, "reason": "no usage rows inside the task's time window"});
    }
    let by_stage: Vec<Value> = order
        .iter()
        .filter_map(|stage| Some(counters_value(Some(("stage", stage)), *stages.get(stage)?)))
        .collect();
    let mut by_agent: Vec<Value> = Vec::new();
    if let Some(counters) = agents.remove(MAIN) {
        by_agent.push(counters_value(Some(("agent", MAIN)), counters));
    }
    by_agent.extend(
        agents
            .iter()
            .map(|(agent, counters)| counters_value(Some(("agent", agent)), *counters)),
    );
    let by_model: Vec<Value> = models
        .iter()
        .map(|(model, counters)| counters_value(Some(("model", model)), *counters))
        .collect();
    // One element per client and model, so that a model is priced under its own client.
    let by_model_client: Vec<Value> = client_models
        .iter()
        .map(|((client, model), counters)| {
            let mut value = counters_value(None, *counters);
            if let Some(map) = value.as_object_mut() {
                map.insert("client".to_owned(), json!(client));
                map.insert("model".to_owned(), json!(model));
            }
            value
        })
        .collect();
    json!({
        "available": true,
        "totals": counters_value(None, totals),
        "by_stage": by_stage,
        "by_agent": by_agent,
        "by_model": by_model,
        "by_model_client": by_model_client,
        "coverage": {"clients": clients, "sessions": sessions.len(), "subagents": subagents},
        "splits": crate::splits::compute(intervals, rows),
    })
}

/// Whether the row of `session` counts: every row does when `sessions` is empty, else only a row of
/// one of the named sessions.
fn counted(sessions: &[String], session: &str) -> bool {
    sessions.is_empty() || sessions.iter().any(|name| name == session)
}

/// The turns of the counted sessions as `(start, end)`, overlapping ones joined, sorted by start.
///
/// For one session a turn runs from a `turn-start` to the last `turn-end` before the next
/// `turn-start` of that session. Without such a `turn-end` it runs to the last usage row of the
/// session before the next `turn-start`; without that either it has no length and is left out.
fn turn_spans(rows: &[Entry], only: &[String]) -> Vec<(u64, u64)> {
    let mut sessions: BTreeMap<&str, Vec<&Entry>> = BTreeMap::new();
    for row in rows {
        if matches!(row.kind.as_str(), "turn-start" | "turn-end" | "usage")
            && counted(only, &row.session)
        {
            sessions.entry(row.session.as_str()).or_default().push(row);
        }
    }
    let mut spans: Vec<(u64, u64)> = Vec::new();
    for rows in sessions.values_mut() {
        rows.sort_by_key(|row| row.time_unix_ms);
        let starts: Vec<u64> = rows
            .iter()
            .filter(|row| row.kind == "turn-start")
            .map(|row| row.time_unix_ms)
            .collect();
        for (index, start) in starts.iter().enumerate() {
            let next = starts.get(index + 1).copied().unwrap_or(u64::MAX);
            let last = |kind: &str| {
                rows.iter()
                    .filter(|row| row.kind == kind)
                    .map(|row| row.time_unix_ms)
                    .filter(|time| start <= time && (*time < next || next == *start))
                    .max()
            };
            if let Some(end) = last("turn-end").or_else(|| last("usage")) {
                spans.push((*start, end));
            }
        }
    }
    spans.sort_unstable();
    let mut joined: Vec<(u64, u64)> = Vec::new();
    for (start, end) in spans {
        match joined.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => joined.push((start, end)),
        }
    }
    joined
}

/// The length that two spans share; 0 when they do not meet.
fn overlap(a: (u64, u64), b: (u64, u64)) -> u64 {
    a.1.min(b.1).saturating_sub(a.0.max(b.0))
}

/// The spans `[time, time + duration]` of the `tool` rows of the counted sessions that have a
/// duration, joined where they overlap and cut to the agent `spans` (both sorted and disjoint).
/// None when no such row has a duration.
fn tool_spans(
    rows: &[Entry],
    sessions: &[String],
    spans: &[(u64, u64)],
) -> Option<Vec<(u64, u64)>> {
    let mut found: Vec<(u64, u64)> = rows
        .iter()
        .filter(|row| row.kind == "tool" && counted(sessions, &row.session))
        .filter_map(|row| {
            let duration = row.duration_ms?;
            Some((row.time_unix_ms, row.time_unix_ms.saturating_add(duration)))
        })
        .collect();
    if found.is_empty() {
        return None;
    }
    found.sort_unstable();
    let mut joined: Vec<(u64, u64)> = Vec::new();
    for (start, end) in found {
        match joined.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => joined.push((start, end)),
        }
    }
    let mut cut: Vec<(u64, u64)> = Vec::new();
    for tool in &joined {
        for span in spans {
            if overlap(*tool, *span) > 0 {
                cut.push((tool.0.max(span.0), tool.1.min(span.1)));
            }
        }
    }
    cut.sort_unstable();
    Some(cut)
}

/// Agent-working time, tool time and waiting time of `intervals`, in total and per stage in the
/// order of `order`. Agent time is the part of the turns of the counted sessions inside a stage's
/// intervals (every session counts when `sessions` is empty); waiting time is the rest of those
/// intervals; tool time is the part of the agent time that the tool calls with a duration cover,
/// or null when none has one. Not available without a turn row inside the intervals.
pub fn turns(intervals: &[Interval], order: &[&str], rows: &[Entry], sessions: &[String]) -> Value {
    let inside = rows.iter().any(|row| {
        matches!(row.kind.as_str(), "turn-start" | "turn-end")
            && counted(sessions, &row.session)
            && stage_at(intervals, row.time_unix_ms).is_some()
    });
    if !inside {
        return json!({"available": false, "reason": "no turn events inside the task's time window"});
    }
    let spans = turn_spans(rows, sessions);
    let tools = tool_spans(rows, sessions, &spans);
    // (wall, agent, tool) milliseconds per stage.
    let mut stages: BTreeMap<&str, (u64, u64, u64)> = BTreeMap::new();
    for interval in intervals {
        let total = stages.entry(interval.stage.as_str()).or_default();
        let window = (interval.start, interval.end);
        total.0 = total
            .0
            .saturating_add(interval.end.saturating_sub(interval.start));
        total.1 = total
            .1
            .saturating_add(spans.iter().map(|span| overlap(*span, window)).sum::<u64>());
        total.2 = total.2.saturating_add(
            tools
                .iter()
                .flatten()
                .map(|span| overlap(*span, window))
                .sum::<u64>(),
        );
    }
    let seconds = |ms: u64| ms as f64 / 1000.0;
    let (mut agent_total, mut waiting_total, mut tool_total) = (0u64, 0u64, 0u64);
    let by_stage: Vec<Value> = order
        .iter()
        .filter_map(|stage| {
            let (wall, agent, tool) = *stages.get(stage)?;
            let agent = agent.min(wall);
            let tool = tool.min(agent);
            agent_total = agent_total.saturating_add(agent);
            waiting_total = waiting_total.saturating_add(wall - agent);
            tool_total = tool_total.saturating_add(tool);
            Some(json!({
                "stage": stage,
                "agent_seconds": seconds(agent),
                "waiting_seconds": seconds(wall - agent),
                "tool_seconds": tools.as_ref().map(|_| seconds(tool)),
            }))
        })
        .collect();
    json!({
        "available": true,
        "agent_seconds": seconds(agent_total),
        "waiting_seconds": seconds(waiting_total),
        "tool_seconds": tools.as_ref().map(|_| seconds(tool_total)),
        "by_stage": by_stage,
    })
}

/// Tokens and agent time of the rows inside one window: `{"tokens": totals or null,
/// "agent_seconds": number or null}`, where each is null when no row of its kind lies inside.
pub fn window(start_ms: u64, end_ms: u64, rows: &[Entry]) -> Value {
    let interval = Interval {
        start: start_ms,
        end: end_ms.max(start_ms),
        stage: "window".to_owned(),
    };
    let used = usage(std::slice::from_ref(&interval), &["window"], rows);
    let worked = turns(std::slice::from_ref(&interval), &["window"], rows, &[]);
    json!({
        "tokens": if used["available"] == true { used["totals"].clone() } else { Value::Null },
        "agent_seconds": if worked["available"] == true {
            worked["agent_seconds"].clone()
        } else {
            Value::Null
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn usage_text(
        session: &str,
        id: &str,
        time: u64,
        agent: &str,
        model: &str,
        out: u64,
    ) -> String {
        usage_row(
            time,
            "claude-code",
            session,
            agent,
            (agent != MAIN).then_some("a1"),
            Some(model),
            id,
            [1, out, 10, 2],
        )
        .to_string()
    }

    fn moment(kind: &str, session: &str, time: u64) -> String {
        event_row(kind, time, "claude-code", session, None).to_string()
    }

    fn intervals() -> Vec<Interval> {
        [
            (1_000, 5_000, "intent"),
            (5_000, 9_000, "plan"),
            (9_000, 20_000, "in-progress"),
        ]
        .into_iter()
        .map(|(start, end, stage)| Interval {
            start,
            end,
            stage: stage.to_owned(),
        })
        .collect()
    }

    const ORDER: [&str; 3] = ["intent", "plan", "in-progress"];

    #[test]
    fn merge_takes_the_largest_counters_and_skips_what_is_not_a_row() {
        let text = [
            usage_text("s", "m1", 2_000, MAIN, "a", 5),
            "not json".to_owned(),
            "{\"kind\":\"usage\"}".to_owned(),
            usage_text("s", "m1", 1_500, MAIN, "a", 40),
            usage_text("s", "m1", 3_000, MAIN, "a", 7),
            usage_text("other", "m1", 2_500, MAIN, "a", 3),
            moment("turn-start", "s", 100),
            String::new(),
        ]
        .join("\n");
        let rows = parse(&text);
        let kinds: Vec<&str> = rows.iter().map(|row| row.kind.as_str()).collect();
        assert_eq!(kinds, ["turn-start", "usage", "usage"]);
        assert_eq!(rows[1].time_unix_ms, 1_500);
        assert_eq!(rows[1].counters(), [1, 40, 10, 2]);
        assert_eq!(rows[2].session, "other");
        assert_eq!(rows[2].output_tokens, 3);
    }

    #[test]
    fn tool_rows_of_one_call_merge_into_one_row() {
        let text = [
            // The call and its result: one row, with the call's name and id and the result's size,
            // error flag and a duration from the two times.
            json!({"kind":"tool","time_unix_ms":1000,"client":"claude-code","session":"s","agent":"main",
                "tool":"Bash","tool_use_id":"u1","message_id":"m1"})
            .to_string(),
            json!({"kind":"tool","time_unix_ms":1900,"client":"claude-code","session":"s","agent":"main",
                "tool_use_id":"u1","result_bytes":2000,"error":true})
            .to_string(),
            // A row without an id is never merged.
            json!({"kind":"tool","time_unix_ms":1500,"client":"claude-code","session":"s","agent":"main",
                "tool":"Read"})
            .to_string(),
            json!({"kind":"tool","time_unix_ms":1600,"client":"claude-code","session":"s","agent":"main",
                "tool":"Read"})
            .to_string(),
            // The same id in another session is another call.
            json!({"kind":"tool","time_unix_ms":1700,"client":"claude-code","session":"t","agent":"main",
                "tool":"Grep","tool_use_id":"u1"})
            .to_string(),
            // A row of an older ledger has only the old keys.
            usage_text("s", "m1", 1_200, MAIN, "a", 5),
        ]
        .join("\n");
        let rows = parse(&text);
        let tools: Vec<&Entry> = rows.iter().filter(|row| row.kind == "tool").collect();
        assert_eq!(tools.len(), 4, "tool rows not merged: {rows:?}");
        let merged: Vec<&&Entry> = tools
            .iter()
            .filter(|row| row.session == "s" && row.tool_use_id.as_deref() == Some("u1"))
            .collect();
        assert_eq!(merged.len(), 1, "tool rows not merged: {rows:?}");
        let call = merged[0];
        assert_eq!(
            (
                call.tool.as_deref(),
                call.message_id.as_deref(),
                call.result_bytes,
                call.error,
                call.duration_ms,
                call.time_unix_ms
            ),
            (
                Some("Bash"),
                Some("m1"),
                Some(2000),
                Some(true),
                Some(900),
                1000
            ),
            "tool rows not merged: {call:?}"
        );
        let reads = tools
            .iter()
            .filter(|row| row.tool.as_deref() == Some("Read") && row.tool_use_id.is_none())
            .count();
        assert_eq!(reads, 2, "tool rows not merged: {rows:?}");
        let old = rows.iter().find(|row| row.kind == "usage");
        assert_eq!(
            old.map(|row| (row.tool.clone(), row.result_bytes, row.error)),
            Some((None, None, None)),
            "tool rows not merged: the older row did not load: {rows:?}"
        );
    }

    #[test]
    fn iso_times_become_unix_milliseconds() {
        assert_eq!(iso_ms("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(iso_ms("2026-12-03T20:04:39.476Z"), Some(1_796_328_279_476));
        assert_eq!(
            iso_ms("2026-12-03T22:04:39.4+02:00"),
            Some(1_796_328_279_400)
        );
        assert_eq!(
            iso_ms("2024-02-29T12:00:00.123456Z"),
            Some(1_709_208_000_123)
        );
        for bad in [
            "",
            "yesterday",
            "2026-12-03",
            "2026-13-03T20:04:39Z",
            "2026-12-03T20:04:39",
        ] {
            assert_eq!(iso_ms(bad), None, "{bad}");
        }
    }

    #[test]
    fn usage_sums_rows_inside_the_window_by_stage_agent_and_model() {
        let text = [
            usage_text("s", "before", 500, MAIN, "a", 100),
            usage_text("s", "m1", 2_000, MAIN, "a", 5),
            usage_text("s", "m2", 5_000, "explorer", "b", 7),
            usage_text("s", "m3", 6_000, MAIN, "a", 11),
            usage_text("t", "m4", 15_000, "reviewer", "b", 13),
            usage_text("s", "after", 20_001, MAIN, "a", 100),
        ]
        .join("\n");
        let value = usage(&intervals(), &ORDER, &parse(&text));
        assert_eq!(value["available"], true);
        assert_eq!(
            value["totals"],
            json!({"input_tokens":4,"output_tokens":36,"cache_read_input_tokens":40,"cache_creation_input_tokens":8})
        );
        let pairs = |list: &str, key: &str| -> Vec<(String, u64)> {
            value[list]
                .as_array()
                .unwrap()
                .iter()
                .map(|row| {
                    (
                        row[key].as_str().unwrap().to_owned(),
                        row["output_tokens"].as_u64().unwrap(),
                    )
                })
                .collect()
        };
        let named = |rows: &[(&str, u64)]| -> Vec<(String, u64)> {
            rows.iter()
                .map(|(name, n)| ((*name).to_owned(), *n))
                .collect()
        };
        // A row on the border of two stages counts for the earlier one.
        assert_eq!(
            pairs("by_stage", "stage"),
            named(&[("intent", 12), ("plan", 11), ("in-progress", 13)])
        );
        assert_eq!(
            pairs("by_agent", "agent"),
            named(&[("main", 16), ("explorer", 7), ("reviewer", 13)])
        );
        assert_eq!(pairs("by_model", "model"), named(&[("a", 16), ("b", 20)]));
        assert_eq!(
            value["coverage"],
            json!({"clients":["claude-code"],"sessions":2,"subagents":true})
        );
        assert_eq!(
            usage(
                &intervals()[..1],
                &ORDER,
                &parse(&usage_text("s", "x", 9_000, MAIN, "a", 1))
            ),
            json!({"available":false,"reason":"no usage rows inside the task's time window"})
        );
    }

    #[test]
    fn window_sums_what_the_stage_functions_sum() {
        let rows = parse(
            &[
                usage_text("s", "before", 500, MAIN, "a", 100),
                usage_text("s", "m1", 2_000, MAIN, "a", 5),
                usage_text("s", "m2", 6_000, "explorer", "b", 7),
                usage_text("s", "after", 9_500, MAIN, "a", 100),
                moment("turn-start", "s", 1_500),
                moment("turn-end", "s", 3_500),
                moment("turn-start", "s", 5_500),
                moment("turn-end", "s", 7_000),
            ]
            .join("\n"),
        );
        let interval = Interval {
            start: 1_000,
            end: 9_000,
            stage: "window".to_owned(),
        };
        let usage = usage(std::slice::from_ref(&interval), &["window"], &rows);
        let turns = turns(std::slice::from_ref(&interval), &["window"], &rows, &[]);
        let value = window(1_000, 9_000, &rows);
        assert_eq!(
            value["tokens"], usage["totals"],
            "window tokens missing: {value}"
        );
        assert_eq!(
            value["agent_seconds"], turns["agent_seconds"],
            "window tokens missing: {value}"
        );
        assert!(
            value["tokens"].is_object() && value["agent_seconds"].is_number(),
            "window tokens missing: {value}"
        );
        // No row inside the window: both are null.
        assert_eq!(
            window(30_000, 40_000, &rows),
            json!({"tokens": null, "agent_seconds": null}),
            "window tokens missing"
        );
    }

    #[test]
    fn a_turn_ends_at_its_last_turn_end_and_an_open_turn_at_its_last_usage_row() {
        let text = [
            // A blocked stop and then a second stop: one turn, to the last turn-end.
            moment("turn-start", "s", 2_000),
            moment("turn-end", "s", 3_000),
            moment("turn-end", "s", 4_000),
            // An open turn: it ends at the last usage row of its session.
            moment("turn-start", "s", 6_000),
            usage_text("s", "m1", 7_000, MAIN, "a", 1),
            usage_text("s", "m2", 8_000, "explorer", "a", 1),
            usage_text("other", "m3", 19_000, MAIN, "a", 1),
            // A turn with nothing after it has no length.
            moment("turn-start", "s", 12_000),
        ]
        .join("\n");
        let rows = parse(&text);
        assert_eq!(turn_spans(&rows, &[]), [(2_000, 4_000), (6_000, 8_000)]);
        let value = turns(&intervals(), &ORDER, &rows, &[]);
        assert_eq!(
            value,
            json!({
                "available": true,
                "agent_seconds": 4.0,
                "waiting_seconds": 15.0,
                "tool_seconds": null,
                "by_stage": [
                    {"stage":"intent","agent_seconds":2.0,"waiting_seconds":2.0,"tool_seconds":null},
                    {"stage":"plan","agent_seconds":2.0,"waiting_seconds":2.0,"tool_seconds":null},
                    {"stage":"in-progress","agent_seconds":0.0,"waiting_seconds":11.0,"tool_seconds":null},
                ],
            })
        );
        // Turns of two sessions at the same time are counted once.
        let both = parse(
            &[
                moment("turn-start", "s", 1_000),
                moment("turn-end", "s", 4_000),
                moment("turn-start", "t", 2_000),
                moment("turn-end", "t", 5_000),
            ]
            .join("\n"),
        );
        assert_eq!(
            turns(&intervals(), &ORDER, &both, &[])["agent_seconds"],
            4.0
        );
        assert_eq!(
            turns(
                &intervals(),
                &ORDER,
                &parse(&moment("turn-start", "s", 30_000)),
                &[]
            ),
            json!({"available":false,"reason":"no turn events inside the task's time window"})
        );
    }

    /// A `tool` row text of `session` at `time` that ran for `duration` milliseconds.
    fn tool_text(session: &str, time: u64, duration: Option<u64>) -> String {
        tool_row(
            time,
            "claude-code",
            session,
            MAIN,
            None,
            &ToolKeys {
                tool: Some("Bash"),
                duration_ms: duration,
                ..ToolKeys::default()
            },
        )
        .to_string()
    }

    fn one_interval(end: u64) -> Vec<Interval> {
        vec![Interval {
            start: 0,
            end,
            stage: "window".to_owned(),
        }]
    }

    #[test]
    fn turns_count_only_the_given_sessions() {
        let rows = parse(
            &[
                moment("turn-start", "a", 0),
                moment("turn-end", "a", 10_000),
                moment("turn-start", "b", 5_000),
                moment("turn-end", "b", 20_000),
            ]
            .join("\n"),
        );
        let agent = |sessions: &[&str]| {
            let sessions: Vec<String> = sessions.iter().map(|s| (*s).to_owned()).collect();
            turns(&one_interval(20_000), &["window"], &rows, &sessions)["agent_seconds"].clone()
        };
        assert_eq!(agent(&["a"]), 10.0, "session filter wrong: one session");
        assert_eq!(agent(&["b"]), 15.0, "session filter wrong: other session");
        assert_eq!(agent(&[]), 20.0, "session filter wrong: empty list");
        assert_eq!(
            turns(
                &one_interval(20_000),
                &["window"],
                &rows,
                &["nobody".to_owned()]
            )["available"],
            false,
            "session filter wrong: unknown session"
        );
    }

    #[test]
    fn turns_report_tool_time_apart_from_agent_time() {
        let with = |durations: [Option<u64>; 3]| {
            parse(
                &[
                    moment("turn-start", "a", 0),
                    moment("turn-end", "a", 10_000),
                    tool_text("a", 1_000, durations[0]),
                    tool_text("a", 3_000, durations[1]),
                    tool_text("a", 9_000, durations[2]),
                    // A session that is not counted adds nothing.
                    tool_text("b", 2_000, Some(5_000)),
                ]
                .join("\n"),
            )
        };
        let sessions = ["a".to_owned()];
        let rows = with([Some(3_000), Some(3_000), Some(5_000)]);
        let value = turns(&one_interval(20_000), &["window"], &rows, &sessions);
        // 1000 to 6000 (two overlapping calls) and 9000 to 10000 (cut to the turn end).
        assert_eq!(value["tool_seconds"], 6.0, "tool time wrong: {value}");
        assert_eq!(
            value["by_stage"][0]["tool_seconds"], 6.0,
            "tool time wrong: {value}"
        );
        assert_eq!(value["agent_seconds"], 10.0, "tool time wrong: {value}");
        let plain = with([None, None, None]);
        let value = turns(&one_interval(20_000), &["window"], &plain, &sessions);
        assert!(
            value["tool_seconds"].is_null()
                && value["by_stage"][0]["tool_seconds"].is_null()
                && value["agent_seconds"] == 10.0,
            "tool time wrong: {value}"
        );
    }

    #[test]
    fn new_lines_are_read_once_and_only_when_complete() {
        let folder = tempfile::tempdir().unwrap();
        let file = folder.path().join("t.jsonl");
        fs::write(&file, "one\ntwo\nthr").unwrap();
        let (bytes, next) = new_lines(&file, 0).unwrap();
        assert_eq!((bytes.as_slice(), next), (&b"one\ntwo\n"[..], 8));
        assert!(new_lines(&file, 8).is_none());
        fs::write(&file, "one\ntwo\nthree\n").unwrap();
        assert_eq!(new_lines(&file, 8).unwrap(), (b"three\n".to_vec(), 14));
        // An offset beyond the file starts again from 0.
        assert_eq!(new_lines(&file, 99).unwrap().1, 14);
        assert!(new_lines(&folder.path().join("absent"), 0).is_none());
    }

    /// A usage row text with `creation` cache-write tokens, of which `lifetime` (5 minutes, 1
    /// hour) is stored as the row keys when it is given.
    fn life_text(
        id: &str,
        model: &str,
        time: u64,
        creation: u64,
        lifetime: Option<(u64, u64)>,
    ) -> String {
        let mut row = usage_row(
            time,
            "claude-code",
            "s",
            MAIN,
            None,
            Some(model),
            id,
            [1, 1, 1, creation],
        );
        if let Some((five, hour)) = lifetime {
            row["cache_creation_5m_input_tokens"] = json!(five);
            row["cache_creation_1h_input_tokens"] = json!(hour);
        }
        row.to_string()
    }

    /// The pair of lifetime numbers of a `usage` element; None when it holds neither key.
    fn life_of(element: &Value) -> Option<(u64, u64)> {
        let five = element.get("cache_creation_5m_input_tokens");
        let hour = element.get("cache_creation_1h_input_tokens");
        match (five, hour) {
            (None, None) => None,
            _ => Some((
                five.and_then(Value::as_u64).unwrap_or(u64::MAX),
                hour.and_then(Value::as_u64).unwrap_or(u64::MAX),
            )),
        }
    }

    fn element_of<'a>(list: &'a Value, key: &str, name: &str) -> &'a Value {
        list.as_array()
            .and_then(|items| items.iter().find(|item| item[key] == name))
            .unwrap_or(&Value::Null)
    }

    #[test]
    fn parse_merges_the_lifetime_by_the_largest_value() {
        let text = [
            life_text("m1", "a", 2_000, 140, Some((10, 0))),
            life_text("m1", "a", 2_100, 140, Some((100, 40))),
        ]
        .join("\n");
        let rows = parse(&text);
        assert_eq!(rows.len(), 1, "lifetime merge wrong: {rows:?}");
        assert_eq!(
            (
                rows[0].cache_creation_5m_input_tokens,
                rows[0].cache_creation_1h_input_tokens
            ),
            (100, 40),
            "lifetime merge wrong: {rows:?}"
        );
    }

    #[test]
    fn usage_counts_the_lifetime_cut_to_the_total_and_omits_zero() {
        let text = [
            life_text("m1", "model-a", 2_000, 140, Some((100, 40))),
            life_text("m2", "model-b", 2_100, 50, None),
            life_text("m3", "model-c", 2_200, 150, Some((100, 80))),
        ]
        .join("\n");
        let value = usage(&intervals(), &ORDER, &parse(&text));
        assert_eq!(
            life_of(&value["totals"]),
            Some((200, 90)),
            "usage lifetime wrong: totals {value}"
        );
        for (list, key, name, want) in [
            ("by_model", "model", "model-a", Some((100, 40))),
            ("by_model", "model", "model-b", None),
            ("by_model", "model", "model-c", Some((100, 50))),
            ("by_model_client", "model", "model-a", Some((100, 40))),
            ("by_model_client", "model", "model-b", None),
            ("by_model_client", "model", "model-c", Some((100, 50))),
            ("by_stage", "stage", "intent", Some((200, 90))),
            ("by_agent", "agent", MAIN, Some((200, 90))),
        ] {
            assert_eq!(
                life_of(element_of(&value[list], key, name)),
                want,
                "usage lifetime wrong: {list} {name}: {value}"
            );
        }
    }

    #[test]
    fn old_and_new_rows_mix_with_the_old_one_unknown() {
        let text = [
            life_text("old", "model-b", 2_000, 50, None),
            life_text("new", "model-a", 2_100, 140, Some((100, 40))),
        ]
        .join("\n");
        let rows = parse(&text);
        let old = rows
            .iter()
            .find(|row| row.model.as_deref() == Some("model-b"));
        assert_eq!(
            old.map(|row| {
                (
                    row.cache_creation_5m_input_tokens,
                    row.cache_creation_1h_input_tokens,
                )
            }),
            Some((0, 0)),
            "old row mix wrong: the old row did not load with 0 and 0: {rows:?}"
        );
        let value = usage(&intervals(), &ORDER, &rows);
        assert_eq!(
            life_of(&value["totals"]),
            Some((100, 40)),
            "old row mix wrong: totals {value}"
        );
        assert_eq!(
            life_of(element_of(&value["by_model"], "model", "model-a")),
            Some((100, 40)),
            "old row mix wrong: model-a {value}"
        );
        assert_eq!(
            life_of(element_of(&value["by_model"], "model", "model-b")),
            None,
            "old row mix wrong: model-b {value}"
        );
    }
}
