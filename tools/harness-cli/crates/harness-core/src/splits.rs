//! Splits of the token counters of a task window by tool, harness command, skill and instruction
//! file, computed from the `usage`, `tool` and `instruction` rows of the measurement ledger.
//!
//! Estimates, not measurements: the client reports tokens per request, never per tool, so a split
//! row names the method that made it. Numbers only; no function here reads or keeps any text of
//! a command, an input or a result.
use crate::command_policy;
use crate::measure::{stage_at, Entry, Interval, MAIN};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Row of the tokens of requests that made no tool call.
const NO_TOOL: &str = "no tool";
/// Row of the cached input that requests read again.
const CONTEXT: &str = "context";
/// Row of the tokens of a client whose requests cannot be tied to its tool calls.
const NOT_ATTRIBUTED: &str = "not attributed";
/// Element of `by_harness_command` for a shell call that does not run the harness.
const OTHER_SHELL: &str = "other shell";
/// Name of a path that is not an allowlisted instruction file.
const OTHER: &str = "other";
/// Tool names of the shell of each client.
const SHELLS: [&str; 2] = ["Bash", "Shell"];
/// Clients whose usage rows are per turn, not per request: a tool row of such a client is never
/// placed by order, so all its tokens stay in `not attributed` and its tools show no tokens.
const PER_TURN_CLIENTS: [&str; 1] = ["cursor"];

/// Tokens read from a request as they are.
const EXACT: &str = "exact";
/// Tokens shared equally among calls.
const EQUAL_SPLIT: &str = "equal-split";
/// Tokens shared among calls in proportion to the size of their results.
const BY_SIZE: &str = "by-size";
/// A call that was placed with a request by time, as its row names no request.
const BY_ORDER: &str = "by-order";
/// No token number is attached.
const COUNTS_ONLY: &str = "counts-only";

/// The path prefixes of the instruction files that the ledger may name.
const ALLOWED_PREFIXES: [&str; 5] = [
    ".claude/",
    "docs/development/",
    "docs/engineering/",
    "tools/harness/docs/",
    "tools/harness-cli/docs/",
];

/// The four counters in the order of [`COUNTERS`].
type Counters = [u64; 4];

/// Who made a request: client, session, agent type and agent id.
type Key<'a> = (&'a str, &'a str, &'a str, &'a str);

fn key(row: &Entry) -> Key<'_> {
    (
        row.client.as_str(),
        row.session.as_str(),
        row.agent.as_deref().unwrap_or(MAIN),
        row.agent_id.as_deref().unwrap_or(""),
    )
}

fn add(total: &mut Counters, more: Counters) {
    for (sum, count) in total.iter_mut().zip(more) {
        *sum = sum.saturating_add(count);
    }
}

fn plus(total: &mut Option<u64>, more: Option<u64>) {
    if let Some(more) = more {
        *total = Some(total.unwrap_or(0).saturating_add(more));
    }
}

/// One element of a split while it is being summed.
#[derive(Default)]
struct Part {
    calls: u64,
    errors: Option<u64>,
    bytes: Option<u64>,
    millis: Option<u64>,
    counters: Counters,
    methods: BTreeSet<&'static str>,
}

impl Part {
    fn tokens(&self) -> u64 {
        self.counters
            .iter()
            .fold(0, |sum, count| sum.saturating_add(*count))
    }

    /// Count one tool call with the tokens and methods it was given.
    fn call(&mut self, row: &Entry, counters: Counters, methods: &BTreeSet<&'static str>) {
        self.calls = self.calls.saturating_add(1);
        if let Some(error) = row.error {
            plus(&mut self.errors, Some(u64::from(error)));
        }
        plus(&mut self.bytes, row.result_bytes);
        plus(&mut self.millis, row.duration_ms);
        add(&mut self.counters, counters);
        self.methods.extend(methods.iter().copied());
    }

    /// Count one load of an instruction file.
    fn load(&mut self, row: &Entry) {
        self.calls = self.calls.saturating_add(1);
        plus(&mut self.bytes, row.result_bytes);
        self.methods.insert(COUNTS_ONLY);
    }

    fn value(&self, name: &str) -> Value {
        json!({
            "name": name,
            "calls": self.calls,
            "errors": self.errors,
            "result_bytes": self.bytes,
            "duration_ms": self.millis,
            "input_tokens": self.counters[0],
            "output_tokens": self.counters[1],
            "cache_read_input_tokens": self.counters[2],
            "cache_creation_input_tokens": self.counters[3],
            "methods": self.methods,
        })
    }
}

/// One tool call and what it was given.
struct Call<'a> {
    row: &'a Entry,
    /// Index of the request that made the call.
    owner: Option<usize>,
    counters: Counters,
    methods: BTreeSet<&'static str>,
}

/// `total` in `count` shares that sum to `total`, the remainder going to the first shares.
fn equal(total: u64, count: usize) -> Vec<u64> {
    let Ok(count64) = u64::try_from(count) else {
        return Vec::new();
    };
    if count64 == 0 {
        return Vec::new();
    }
    let (base, rest) = (total / count64, total % count64);
    (0..count64)
        .map(|at| base.saturating_add(u64::from(at < rest)))
        .collect()
}

/// `total` in shares that sum to `total`, in proportion to `weights`, the remainder going to the
/// first shares. Equal shares when no weight is above 0.
fn weighted(total: u64, weights: &[u64]) -> Vec<u64> {
    let sum: u128 = weights.iter().map(|weight| u128::from(*weight)).sum();
    if sum == 0 {
        return equal(total, weights.len());
    }
    let mut shares: Vec<u64> = weights
        .iter()
        .map(|weight| {
            let share = u128::from(total) * u128::from(*weight) / sum;
            u64::try_from(share).unwrap_or(u64::MAX)
        })
        .collect();
    let given = shares
        .iter()
        .fold(0u64, |sum, share| sum.saturating_add(*share));
    let mut rest = total.saturating_sub(given);
    for share in &mut shares {
        if rest == 0 {
            break;
        }
        *share = share.saturating_add(1);
        rest -= 1;
    }
    shares
}

/// The weights of the calls `ids` by result size: a call without a size weighs the mean size of
/// the others (1 when none has one). The second value tells whether sizes decided anything.
fn weights(calls: &[Call], ids: &[usize]) -> (Vec<u64>, bool) {
    let sizes: Vec<Option<u64>> = ids
        .iter()
        .map(|at| calls.get(*at).and_then(|call| call.row.result_bytes))
        .collect();
    let known: Vec<u128> = sizes
        .iter()
        .flatten()
        .map(|size| u128::from(*size))
        .collect();
    let mean = match u128::try_from(known.len()) {
        Ok(count) if count > 0 => {
            u64::try_from(known.iter().sum::<u128>() / count).unwrap_or(u64::MAX)
        }
        _ => 1,
    };
    let weights: Vec<u64> = sizes.iter().map(|size| size.unwrap_or(mean)).collect();
    let by_size = !known.is_empty() && weights.iter().any(|weight| *weight > 0);
    (weights, by_size)
}

/// The request of `list` (indices into `requests`, in time order) that a tool row belongs to: the
/// one whose message id the row names, else the latest one not later than the row.
fn owner(tool: &Entry, list: &[usize], requests: &[&Entry]) -> Option<usize> {
    let id = tool.message_id.as_deref().filter(|id| !id.is_empty());
    match id {
        Some(id) => list.iter().copied().find(|at| {
            requests
                .get(*at)
                .is_some_and(|request| request.message_id.as_deref() == Some(id))
        }),
        None => list.iter().rev().copied().find(|at| {
            requests
                .get(*at)
                .is_some_and(|request| request.time_unix_ms <= tool.time_unix_ms)
        }),
    }
}

/// The elements of a split as values, the largest first.
fn listing(parts: BTreeMap<String, Part>) -> Vec<Value> {
    let mut parts: Vec<(String, Part)> = parts.into_iter().collect();
    parts.sort_by(|(left_name, left), (right_name, right)| {
        right
            .tokens()
            .cmp(&left.tokens())
            .then(right.calls.cmp(&left.calls))
            .then(left_name.cmp(right_name))
    });
    parts.iter().map(|(name, part)| part.value(name)).collect()
}

/// The split of the four counters of the usage rows inside `intervals` by the tool rows inside
/// them. `{"available": false, "reason": ...}` when there is no tool row.
///
/// A request is a usage row; its calls are the tool rows that name it or, without a name, come
/// after it and before the next request of the same client, session and agent. Output is shared
/// equally among the calls of a request, the new input of a request (input and cache writes) by
/// result size among the calls of the request before it, cache reads go to `context` and the rest
/// to `no tool`. A client none of whose calls can be tied to a request has all its tokens in
/// `not attributed`. Every share is an integer and the shares of a split add up to the totals.
pub fn compute(intervals: &[Interval], rows: &[Entry]) -> Value {
    let inside = |row: &&Entry| stage_at(intervals, row.time_unix_ms).is_some();
    let mut tools: Vec<&Entry> = rows
        .iter()
        .filter(|row| row.kind == "tool" && row.tool.is_some())
        .filter(inside)
        .collect();
    if tools.is_empty() {
        return json!({"available": false, "reason": "no tool rows inside the task's time window"});
    }
    tools.sort_by_key(|row| row.time_unix_ms);
    let mut requests: Vec<&Entry> = rows
        .iter()
        .filter(|row| row.kind == "usage")
        .filter(inside)
        .collect();
    requests.sort_by_key(|row| row.time_unix_ms);
    // The requests of each agent in time order, and the request before each one.
    let mut lists: BTreeMap<Key, Vec<usize>> = BTreeMap::new();
    for (at, request) in requests.iter().enumerate() {
        lists.entry(key(request)).or_default().push(at);
    }
    let mut before: Vec<Option<usize>> = vec![None; requests.len()];
    for list in lists.values() {
        for pair in list.windows(2) {
            if let [earlier, later] = pair {
                before[*later] = Some(*earlier);
            }
        }
    }
    let mut calls: Vec<Call> = tools
        .iter()
        .map(|row| Call {
            row,
            owner: lists
                .get(&key(row))
                .filter(|_| !PER_TURN_CLIENTS.contains(&row.client.as_str()))
                .and_then(|list| owner(row, list, &requests)),
            counters: [0; 4],
            methods: BTreeSet::new(),
        })
        .collect();
    let mut owned: Vec<Vec<usize>> = vec![Vec::new(); requests.len()];
    for (at, call) in calls.iter().enumerate() {
        if let Some(request) = call.owner {
            owned[request].push(at);
        }
    }
    let linked: BTreeSet<&str> = calls
        .iter()
        .filter(|call| call.owner.is_some())
        .map(|call| call.row.client.as_str())
        .collect();

    let (mut no_tool, mut context, mut lost) = (Part::default(), Part::default(), Part::default());
    for (at, request) in requests.iter().enumerate() {
        let [input, output, read, write] = [
            request.input_tokens,
            request.output_tokens,
            request.cache_read_input_tokens,
            request.cache_creation_input_tokens,
        ];
        if !linked.contains(request.client.as_str()) {
            add(&mut lost.counters, [input, output, read, write]);
            lost.methods.insert(COUNTS_ONLY);
            continue;
        }
        // Output: equally among the calls of the request.
        if owned[at].is_empty() {
            add(&mut no_tool.counters, [0, output, 0, 0]);
            no_tool.methods.insert(EXACT);
        } else {
            for (call, share) in owned[at].iter().zip(equal(output, owned[at].len())) {
                calls[*call].counters[1] = calls[*call].counters[1].saturating_add(share);
                calls[*call].methods.insert(EQUAL_SPLIT);
            }
        }
        // New input: by result size among the calls of the request before this one.
        let earlier = before[at].map(|request| owned[request].as_slice());
        match earlier.filter(|ids| !ids.is_empty()) {
            Some(ids) => {
                let (sizes, by_size) = weights(&calls, ids);
                let method = if by_size { BY_SIZE } else { EQUAL_SPLIT };
                for ((call, new), cached) in ids
                    .iter()
                    .zip(weighted(input, &sizes))
                    .zip(weighted(write, &sizes))
                {
                    add(&mut calls[*call].counters, [new, 0, 0, cached]);
                    calls[*call].methods.insert(method);
                }
            }
            None => {
                add(&mut no_tool.counters, [input, 0, 0, write]);
                no_tool.methods.insert(EXACT);
            }
        }
        add(&mut context.counters, [0, 0, read, 0]);
        context.methods.insert(EXACT);
    }
    for call in &mut calls {
        if call.owner.is_none() || call.methods.is_empty() {
            call.methods.insert(COUNTS_ONLY);
        } else if call.row.message_id.as_deref().is_none_or(str::is_empty) {
            call.methods.insert(BY_ORDER);
        }
    }

    let mut by_tool: BTreeMap<String, Part> = BTreeMap::new();
    let mut by_command: BTreeMap<String, Part> = BTreeMap::new();
    let mut by_skill: BTreeMap<String, Part> = BTreeMap::new();
    let mut by_instruction: BTreeMap<String, Part> = BTreeMap::new();
    for call in &calls {
        let row = call.row;
        let Some(name) = row.tool.as_deref() else {
            continue;
        };
        let count = |parts: &mut BTreeMap<String, Part>, name: &str| {
            parts
                .entry(name.to_owned())
                .or_default()
                .call(row, call.counters, &call.methods);
        };
        count(&mut by_tool, name);
        if SHELLS.contains(&name) {
            count(
                &mut by_command,
                row.harness_command.as_deref().unwrap_or(OTHER_SHELL),
            );
        }
        if let Some(skill) = row.skill.as_deref().filter(|_| name == "Skill") {
            count(&mut by_skill, skill);
        }
        if let Some(path) = row.path.as_deref() {
            count(&mut by_instruction, path);
        }
    }
    for row in rows
        .iter()
        .filter(|row| row.kind == "instruction")
        .filter(inside)
    {
        if let Some(path) = row.path.as_deref() {
            by_instruction.entry(path.to_owned()).or_default().load(row);
        }
    }
    for (name, part) in [
        (NO_TOOL, no_tool),
        (CONTEXT, context),
        (NOT_ATTRIBUTED, lost),
    ] {
        if part.tokens() > 0 {
            let into = by_tool.entry(name.to_owned()).or_default();
            add(&mut into.counters, part.counters);
            into.methods.extend(part.methods);
        }
    }
    json!({
        "available": true,
        "by_tool": listing(by_tool),
        "by_harness_command": listing(by_command),
        "by_skill": listing(by_skill),
        "by_instruction": listing(by_instruction),
    })
}

/// `root_relative`, a path relative to the checkout root, when it is an allowlisted instruction
/// file (`AGENTS.md`, `CLAUDE.md`, or a file under `.claude/`, `docs/development/`,
/// `docs/engineering/`, `tools/harness/docs/` or `tools/harness-cli/docs/`), else `other`. The
/// result has `/` separators.
pub fn allowed_path(root_relative: &str) -> String {
    let path = root_relative.replace('\\', "/");
    let path = path.trim_start_matches("./");
    let plain =
        !path.is_empty() && !path.starts_with('/') && path.split('/').all(|part| part != "..");
    let allowed = path == "AGENTS.md"
        || path == "CLAUDE.md"
        || ALLOWED_PREFIXES
            .iter()
            .any(|prefix| path.starts_with(prefix));
    if plain && allowed {
        path.to_owned()
    } else {
        OTHER.to_owned()
    }
}

/// The allowlisted repository-relative path of `path` (absolute or relative to `root`), or `other`
/// for any other file, for a path outside the checkout and for a path that cannot be made
/// relative.
pub fn instruction_path(root: &Path, path: &str) -> String {
    let given = Path::new(path);
    if !given.is_absolute() {
        return allowed_path(path);
    }
    let roots = [Some(root.to_path_buf()), std::fs::canonicalize(root).ok()];
    let targets = [Some(given.to_path_buf()), std::fs::canonicalize(given).ok()];
    for base in roots.iter().flatten() {
        for target in targets.iter().flatten() {
            if let Ok(relative) = target.strip_prefix(base) {
                return allowed_path(&relative.to_string_lossy());
            }
        }
    }
    OTHER.to_owned()
}

/// The harness command word of the first clause of the shell command line `command`: a word of
/// the harness command table or `other`; none when the clause does not run the harness. No wrapper
/// of a policy is read, so a wrapped call reads as a plain shell call.
pub fn harness_word(command: &str) -> Option<&'static str> {
    let words = command_policy::clauses(command).ok()?.into_iter().next()?;
    let further = command_policy::further_readings(&words, &[]);
    let reading = further.last().unwrap_or(&words);
    let argv = command_policy::command_argv(reading, &[]).0;
    let launched = command_policy::strip_launchers(argv);
    let first = launched.first()?;
    if !command_policy::HARNESS_PROGRAMS.contains(&command_policy::program_file(first)) {
        return None;
    }
    let word = command_policy::harness_command(launched)?;
    Some(
        crate::machine::COMMANDS
            .iter()
            .chain(command_policy::LAUNCHER_COMMANDS.iter())
            .find(|known| **known == word)
            .copied()
            .unwrap_or("other"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::measure::COUNTERS;

    /// One interval that holds every time.
    fn window() -> Vec<Interval> {
        vec![Interval {
            start: 0,
            end: u64::MAX,
            stage: "work".to_owned(),
        }]
    }

    /// A usage row; `counters` are input, output, cache read and cache write.
    fn request(client: &str, id: &str, time: u64, counters: [u64; 4]) -> Entry {
        Entry {
            kind: "usage".to_owned(),
            time_unix_ms: time,
            client: client.to_owned(),
            session: "s".to_owned(),
            message_id: Some(id.to_owned()),
            input_tokens: counters[0],
            output_tokens: counters[1],
            cache_read_input_tokens: counters[2],
            cache_creation_input_tokens: counters[3],
            ..Entry::default()
        }
    }

    /// A merged `tool` row of the request `message` (none: no request id), with a result size.
    fn call(
        client: &str,
        name: &str,
        id: &str,
        message: Option<&str>,
        time: u64,
        size: Option<u64>,
    ) -> Entry {
        Entry {
            kind: "tool".to_owned(),
            time_unix_ms: time,
            client: client.to_owned(),
            session: "s".to_owned(),
            tool: Some(name.to_owned()),
            tool_use_id: Some(id.to_owned()),
            message_id: message.map(str::to_owned),
            result_bytes: size,
            ..Entry::default()
        }
    }

    fn instruction(path: &str, size: u64) -> Entry {
        Entry {
            kind: "instruction".to_owned(),
            time_unix_ms: 15,
            client: "claude-code".to_owned(),
            session: "s".to_owned(),
            path: Some(path.to_owned()),
            result_bytes: Some(size),
            ..Entry::default()
        }
    }

    /// The element of `split` named `name`; null when there is none.
    fn element<'a>(split: &'a Value, name: &str) -> &'a Value {
        split
            .as_array()
            .and_then(|items| items.iter().find(|item| item["name"] == name))
            .unwrap_or(&Value::Null)
    }

    /// The four counters of an element in the order of `COUNTERS`.
    fn counters(element: &Value) -> [u64; 4] {
        COUNTERS.map(|name| element[name].as_u64().unwrap_or(u64::MAX))
    }

    fn methods(element: &Value) -> Vec<&str> {
        element["methods"]
            .as_array()
            .map(|items| items.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default()
    }

    #[test]
    fn output_is_split_equally_and_new_input_by_result_size() {
        let rows = [
            request("claude-code", "a", 10, [0, 300, 0, 0]),
            call("claude-code", "Read", "u1", Some("a"), 11, Some(100)),
            call("claude-code", "Bash", "u2", Some("a"), 12, Some(300)),
            request("claude-code", "b", 20, [600, 5, 0, 300]),
        ];
        let value = compute(&window(), &rows);
        let read = element(&value["by_tool"], "Read");
        let bash = element(&value["by_tool"], "Bash");
        assert_eq!(
            counters(read),
            [150, 150, 0, 75],
            "split numbers wrong: Read {value}"
        );
        assert_eq!(
            counters(bash),
            [450, 150, 0, 225],
            "split numbers wrong: Bash {value}"
        );
        assert_eq!(
            methods(read),
            ["by-size", "equal-split"],
            "split numbers wrong: methods {value}"
        );
        assert_eq!(
            counters(element(&value["by_tool"], "no tool")),
            [0, 5, 0, 0],
            "split numbers wrong: no tool {value}"
        );
    }

    #[test]
    fn the_rows_of_a_split_add_up_to_the_totals() {
        let rows = [
            request("claude-code", "a", 10, [7, 301, 50, 9]),
            call("claude-code", "Read", "u1", Some("a"), 11, Some(1)),
            call("claude-code", "Bash", "u2", Some("a"), 12, Some(2)),
            request("claude-code", "b", 20, [1001, 11, 60, 4]),
            request("claude-code", "c", 30, [5, 6, 70, 3]),
            // A client without any request id for its calls: all of its tokens are not attributed.
            request("cursor", "g", 100, [9, 8, 7, 6]),
            call("cursor", "Shell", "x1", None, 50, None),
        ];
        let value = compute(&window(), &rows);
        let mut want = [0u64; 4];
        for row in rows.iter().filter(|row| row.kind == "usage") {
            for (sum, count) in want.iter_mut().zip([
                row.input_tokens,
                row.output_tokens,
                row.cache_read_input_tokens,
                row.cache_creation_input_tokens,
            ]) {
                *sum += count;
            }
        }
        let mut got = [0u64; 4];
        for element in value["by_tool"].as_array().into_iter().flatten() {
            for (sum, count) in got.iter_mut().zip(counters(element)) {
                *sum += count;
            }
        }
        assert_eq!(got, want, "split does not add up: {value}");
        // The remainders go to the first calls.
        assert_eq!(
            counters(element(&value["by_tool"], "Read")),
            [334, 151, 0, 2],
            "split does not add up: Read {value}"
        );
        assert_eq!(
            counters(element(&value["by_tool"], "Bash")),
            [667, 150, 0, 2],
            "split does not add up: Bash {value}"
        );
        // The parts that no call explains.
        assert_eq!(
            counters(element(&value["by_tool"], "context")),
            [0, 0, 180, 0],
            "split does not add up: context {value}"
        );
        assert_eq!(
            counters(element(&value["by_tool"], "no tool")),
            [7 + 5, 11 + 6, 0, 9 + 3],
            "split does not add up: no tool {value}"
        );
    }

    #[test]
    fn a_call_without_a_request_id_goes_with_the_latest_request_before_it() {
        let rows = [
            request("codex", "a", 10, [0, 90, 0, 0]),
            request("codex", "b", 50, [30, 7, 0, 0]),
            call("codex", "first", "u1", None, 12, None),
            call("codex", "second", "u2", None, 40, None),
            call("codex", "third", "u3", None, 55, None),
        ];
        let value = compute(&window(), &rows);
        let output = |name: &str| element(&value["by_tool"], name)["output_tokens"].clone();
        assert_eq!(output("first"), 45, "order placement wrong: {value}");
        assert_eq!(output("second"), 45, "order placement wrong: {value}");
        assert_eq!(output("third"), 7, "order placement wrong: {value}");
        // The new input of the second request goes to the calls of the first.
        assert_eq!(
            element(&value["by_tool"], "first")["input_tokens"],
            15,
            "order placement wrong: {value}"
        );
        for name in ["first", "second", "third"] {
            assert!(
                methods(element(&value["by_tool"], name)).contains(&"by-order"),
                "order placement wrong: {name} {value}"
            );
        }
    }

    #[test]
    fn tokens_that_cannot_be_tied_are_not_attributed() {
        let mut failed = call("cursor", "Shell", "x1", None, 50, None);
        failed.error = Some(true);
        failed.duration_ms = Some(15);
        let mut fine = call("cursor", "Write", "x2", None, 60, Some(10));
        fine.error = Some(false);
        fine.duration_ms = Some(5);
        let rows = [request("cursor", "g", 100, [20, 40, 100, 7]), failed, fine];
        let value = compute(&window(), &rows);
        let lost = element(&value["by_tool"], "not attributed");
        assert_eq!(
            counters(lost),
            [20, 40, 100, 7],
            "not attributed wrong: {value}"
        );
        assert_eq!(
            methods(lost),
            ["counts-only"],
            "not attributed wrong: {value}"
        );
        let shell = element(&value["by_tool"], "Shell");
        assert_eq!(
            (
                shell["calls"].clone(),
                shell["errors"].clone(),
                shell["duration_ms"].clone(),
                counters(shell)
            ),
            (json!(1), json!(1), json!(15), [0, 0, 0, 0]),
            "not attributed wrong: {value}"
        );
        assert!(
            element(&value["by_tool"], "no tool").is_null()
                && element(&value["by_tool"], "context").is_null(),
            "not attributed wrong: {value}"
        );
        // Cursor usage is per turn: tool rows after a usage row are never placed by order.
        let mut later = call("cursor", "Shell", "x3", None, 12, Some(30));
        later.duration_ms = Some(4);
        let last = call("cursor", "Write", "x4", None, 20, Some(10));
        let rows = [request("cursor", "t", 10, [20, 40, 100, 7]), later, last];
        let value = compute(&window(), &rows);
        for name in ["Shell", "Write"] {
            let tool = element(&value["by_tool"], name);
            assert_eq!(
                counters(tool),
                [0, 0, 0, 0],
                "not attributed wrong: {name} {value}"
            );
            assert_eq!(
                methods(tool),
                ["counts-only"],
                "not attributed wrong: {name} {value}"
            );
        }
        assert_eq!(
            counters(element(&value["by_tool"], "not attributed")),
            [20, 40, 100, 7],
            "not attributed wrong: {value}"
        );
        assert!(
            element(&value["by_tool"], "no tool").is_null()
                && element(&value["by_tool"], "context").is_null(),
            "not attributed wrong: {value}"
        );
    }

    #[test]
    fn command_skill_and_instruction_splits_are_derived_from_the_rows() {
        let shell = |id: &str, time: u64, word: Option<&str>| {
            let mut row = call("claude-code", "Bash", id, Some("r"), time, None);
            row.harness_command = word.map(str::to_owned);
            row
        };
        let skill = |id: &str, time: u64, name: &str| {
            let mut row = call("claude-code", "Skill", id, Some("r"), time, None);
            row.skill = Some(name.to_owned());
            row
        };
        let read = |id: &str, time: u64, path: &str, size: u64| {
            let mut row = call("claude-code", "Read", id, Some("r"), time, Some(size));
            row.path = Some(path.to_owned());
            row
        };
        let rows = [
            request("claude-code", "r", 10, [0, 9, 0, 0]),
            shell("b1", 11, Some("verify")),
            shell("b2", 12, Some("verify")),
            shell("b3", 13, Some("task-open")),
            shell("b4", 14, None),
            skill("k1", 15, "intent-authoring"),
            skill("k2", 16, "spec-authoring"),
            read("r1", 17, "AGENTS.md", 100),
            read("r2", 18, "AGENTS.md", 200),
            read("r3", 19, "other", 30),
            instruction("AGENTS.md", 50),
            instruction("other", 7),
        ];
        let value = compute(&window(), &rows);
        let calls = |split: &str, name: &str| element(&value[split], name)["calls"].clone();
        assert_eq!(
            calls("by_harness_command", "verify"),
            2,
            "derived split wrong: {value}"
        );
        assert_eq!(
            calls("by_harness_command", "task-open"),
            1,
            "derived split wrong: {value}"
        );
        assert_eq!(
            calls("by_harness_command", "other shell"),
            1,
            "derived split wrong: {value}"
        );
        assert_eq!(
            value["by_harness_command"].as_array().map(Vec::len),
            Some(3),
            "derived split wrong: {value}"
        );
        assert_eq!(
            counters(element(&value["by_harness_command"], "verify")),
            [0, 2, 0, 0],
            "derived split wrong: {value}"
        );
        assert_eq!(
            calls("by_skill", "intent-authoring"),
            1,
            "derived split wrong: {value}"
        );
        assert_eq!(
            calls("by_skill", "spec-authoring"),
            1,
            "derived split wrong: {value}"
        );
        // Two reads and a load of AGENTS.md; a read and a load of another file.
        let agents = element(&value["by_instruction"], "AGENTS.md");
        assert_eq!(
            (agents["calls"].clone(), agents["result_bytes"].clone()),
            (json!(3), json!(350)),
            "derived split wrong: {value}"
        );
        assert!(
            methods(agents).contains(&"counts-only") && methods(agents).contains(&"equal-split"),
            "derived split wrong: {value}"
        );
        assert_eq!(
            calls("by_instruction", "other"),
            2,
            "derived split wrong: {value}"
        );
        assert_eq!(
            counters(agents),
            [0, 2, 0, 0],
            "derived split wrong: {value}"
        );
    }
}
