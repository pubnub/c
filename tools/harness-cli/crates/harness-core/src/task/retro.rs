//! `task-retro`: the conclusions of a task's retrospective, one per failure episode.
//!
//! The command validates the conclusion of one episode and stores it in the task's record
//! `<runtime>/records/retro/<task id>.json`; the outcome renders the record and `task-archive`
//! moves it into the archive entry. The only text the harness stores here is the text of the
//! conclusion that a call of the command names, within fixed limits; reasons and categories are
//! fixed identifiers.

use super::{
    contract::{record_file, write_record},
    documents, episodes, timeline,
};
use crate::{cli::value, model::Config, Result};
use serde_json::{json, Value};
use std::{fs, io::ErrorKind, path::Path};

/// The error of a refusal.
type Failure = Box<dyn std::error::Error>;

/// Record kind folder under `<runtime>/records/`.
pub(super) const KIND: &str = "retro";

/// Categories of an improvement, as the retrospective names them.
const CATEGORIES: [&str; 9] = [
    "stale-binary",
    "test-run-setup",
    "test-defect",
    "agent-deviation",
    "enforcement-gap",
    "cli-gap",
    "wrong-instruction",
    "missing-instruction",
    "unclear-instruction",
];

/// Classes of a policy change.
const CLASSES: [&str; 3] = ["none", "applied", "weakening"];

/// Longest free text of a conclusion, in characters.
const TEXT_MAX: usize = 400;

/// Longest heading of a target, in characters.
const HEADING_MAX: usize = 120;

/// Separator between the path and the heading of a target.
const SEPARATOR: &str = " § ";

/// What the retro record of a task holds.
enum Loaded {
    Absent,
    /// Unreadable, not JSON or another shape: no conclusion counts and none is stored over it.
    Invalid,
    Present(Vec<Value>),
}

fn load(root: &Path, input: &str) -> Loaded {
    let Some(file) = record_file(root, input, KIND) else {
        return Loaded::Absent;
    };
    match fs::read(file) {
        Ok(bytes) => match serde_json::from_slice::<Value>(&bytes) {
            Ok(record) if record["schema_version"] == 1 => match record["conclusions"].as_array() {
                Some(list) => Loaded::Present(list.clone()),
                None => Loaded::Invalid,
            },
            _ => Loaded::Invalid,
        },
        Err(error) if error.kind() == ErrorKind::NotFound => Loaded::Absent,
        Err(_) => Loaded::Invalid,
    }
}

/// The stored conclusions of the task at `input` as an array; null when there is no readable
/// record.
pub(super) fn conclusions(root: &Path, input: &str) -> Value {
    match load(root, input) {
        Loaded::Present(list) => Value::Array(list),
        _ => Value::Null,
    }
}

/// Remove the retro record of the task at `input`. True when one existed.
pub(super) fn remove(root: &Path, input: &str) -> Result<bool> {
    let Some(file) = record_file(root, input, KIND) else {
        return Ok(false);
    };
    match fs::remove_file(file) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

/// A free text of 1 to [`TEXT_MAX`] characters without a control character (a newline included).
fn free_text(option: &str, text: &str) -> Result<String> {
    let length = text.chars().count();
    if length == 0 || length > TEXT_MAX || text.chars().any(char::is_control) {
        return Err(format!(
            "task-retro: {option} must be 1 to {TEXT_MAX} characters on one line without control characters"
        )
        .into());
    }
    Ok(text.to_owned())
}

/// A repository path: letters, digits, `.`, `_`, `-` and `/` only.
fn path_text(option: &str, text: &str) -> Result<String> {
    if text.is_empty()
        || !text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/'))
    {
        return Err(format!(
            "task-retro: {option} must be a path of letters, digits, '.', '_', '-' and '/'"
        )
        .into());
    }
    Ok(text.to_owned())
}

/// `none`, or `PATH § HEADING`.
fn target_text(text: &str) -> Result<String> {
    if text == "none" {
        return Ok(text.to_owned());
    }
    let refusal = || -> Failure {
        format!(
            "task-retro: --target must be none or PATH{SEPARATOR}HEADING (a heading of 1 to {HEADING_MAX} characters)"
        )
        .into()
    };
    let (path, heading) = text.split_once(SEPARATOR).ok_or_else(refusal)?;
    let length = heading.chars().count();
    if length == 0 || length > HEADING_MAX || heading.chars().any(char::is_control) {
        return Err(refusal());
    }
    path_text("--target", path).map_err(|_| refusal())?;
    Ok(text.to_owned())
}

/// Validate the options of one conclusion and make its record element, without the episode check.
fn conclusion_of(args: &[String], now_ms: u64) -> Result<Value> {
    let required = |name: &str| {
        value(args, name).ok_or_else(|| -> Failure {
            "task-retro requires --episode, --failed, --should-have-been and --category".into()
        })
    };
    let episode = required("--episode")?;
    let failed = free_text("--failed", &required("--failed")?)?;
    let should_have_been = free_text("--should-have-been", &required("--should-have-been")?)?;
    let category = required("--category")?;
    if !CATEGORIES.contains(&category.as_str()) {
        return Err(format!(
            "task-retro: --category must be one of {}",
            CATEGORIES.join(", ")
        )
        .into());
    }
    let target = target_text(&value(args, "--target").unwrap_or_else(|| "none".to_owned()))?;
    let class = value(args, "--change-class").unwrap_or_else(|| "none".to_owned());
    if !CLASSES.contains(&class.as_str()) {
        return Err(format!(
            "task-retro: --change-class must be one of {}",
            CLASSES.join(", ")
        )
        .into());
    }
    let file = value(args, "--change-file");
    let replay = value(args, "--replay");
    let (change_file, replay) = if class == "none" {
        if file.is_some() || replay.is_some() {
            return Err(
                "task-retro: --change-file and --replay need --change-class applied or weakening"
                    .into(),
            );
        }
        (None, None)
    } else {
        let (Some(file), Some(replay)) = (file, replay) else {
            return Err(
                "task-retro: --change-class applied or weakening requires --change-file and --replay"
                    .into(),
            );
        };
        (
            Some(path_text("--change-file", &file)?),
            Some(free_text("--replay", &replay)?),
        )
    };
    Ok(json!({
        "episode": episode,
        "failed": failed,
        "should_have_been": should_have_been,
        "category": category,
        "target": target,
        "change_class": class,
        "change_file": change_file,
        "replay": replay,
        "recorded_at_ms": now_ms,
    }))
}

/// Validate the conclusion that `args` name, check that its episode is one of `stats`, and store
/// it at `now_ms` in the record of the task at `input`, replacing the conclusion of the same
/// episode. A refusal stores nothing.
pub(super) fn store(
    root: &Path,
    input: &str,
    stats: &Value,
    args: &[String],
    now_ms: u64,
) -> Result<()> {
    let conclusion = conclusion_of(args, now_ms)?;
    let known = stats["episodes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|episode| {
            episode["id"]
                .as_str()
                .map(str::to_owned)
                .or_else(|| episodes::id_of(episode))
        })
        .any(|id| conclusion["episode"] == json!(id));
    if !known {
        return Err("task-retro: unknown episode; list the ids with --list".into());
    }
    let mut list = match load(root, input) {
        Loaded::Absent => Vec::new(),
        Loaded::Present(list) => list,
        Loaded::Invalid => {
            return Err(format!(
                "task-retro: the retro record is invalid: {}; only the engineer can repair or remove it",
                record_file(root, input, KIND)
                    .map(|file| file.display().to_string())
                    .unwrap_or_default()
            )
            .into())
        }
    };
    match list
        .iter_mut()
        .find(|old| old["episode"] == conclusion["episode"])
    {
        Some(old) => *old = conclusion,
        None => list.push(conclusion),
    }
    write_record(
        root,
        input,
        KIND,
        &json!({"schema_version": 1, "conclusions": list}),
    )
}

/// `task-retro --id TASK --list [--json]` prints the episodes of the task; `task-retro --id TASK
/// --episode ID --failed TEXT --should-have-been TEXT --category CATEGORY [--target TARGET]
/// [--change-class CLASS --change-file PATH --replay TEXT] [--json]` stores one conclusion. A
/// refusal is an error (exit 2) and stores nothing.
pub(super) fn run(root: &Path, _c: &Config, args: &[String]) -> Result<i32> {
    let id = value(args, "--id").ok_or("task-retro requires --id TASK")?;
    let flag = |name: &str| args.iter().any(|arg| arg == name);
    let json_output = flag("--json");
    let input = documents::drafts_root(root).join(&id).join("task.json");
    let input = input.to_string_lossy().into_owned();
    if flag("--list") {
        let stats = timeline::stats_of(root, &id, true)?;
        let stored = match stats["retro"].as_array() {
            Some(list) => list.clone(),
            None => load_list(root, &input),
        };
        let listed: Vec<Value> = stats["episodes"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|episode| {
                let id = episode["id"]
                    .as_str()
                    .map(str::to_owned)
                    .or_else(|| episodes::id_of(episode))?;
                Some(json!({
                    "id": id,
                    "kind": episode["kind"],
                    "event": episode["event"],
                    "state": episode["state"],
                    "concluded": stored.iter().any(|c| c["episode"] == json!(id)),
                }))
            })
            .collect();
        if json_output {
            println!(
                "{}",
                json!({"schema_version": 1, "task_id": id, "episodes": listed})
            );
        } else {
            for episode in &listed {
                println!(
                    "{} {} {}",
                    episode["id"].as_str().unwrap_or("?"),
                    episode["state"].as_str().unwrap_or("?"),
                    if episode["concluded"] == true {
                        "concluded"
                    } else {
                        "no conclusion"
                    }
                );
            }
        }
        return Ok(0);
    }
    // A conclusion is stored for a task whose timeline is still a draft's.
    let stats = timeline::stats_of(root, &id, false)?;
    store(root, &input, &stats, args, crate::measure::now_ms())?;
    let episode = value(args, "--episode").unwrap_or_default();
    let count = load_list(root, &input).len();
    if json_output {
        println!(
            "{}",
            json!({"schema_version": 1, "task_id": id, "episode": episode, "stored": true, "conclusions": count})
        );
    } else {
        println!("task-retro: stored the conclusion of {episode} ({count} in the record)");
    }
    Ok(0)
}

/// The stored conclusions as a list; empty for no readable record.
fn load_list(root: &Path, input: &str) -> Vec<Value> {
    match load(root, input) {
        Loaded::Present(list) => list,
        _ => Vec::new(),
    }
}

/// A text on one line: a control character reads as a space.
fn one_line(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// The sections `## Retrospective` and `## Policy changes` of the outcome, made of the stored
/// `conclusions` (an array, or null) and the episodes of `stats`.
pub(super) fn section(conclusions: &Value, stats: &Value) -> String {
    let list: &[Value] = conclusions.as_array().map_or(&[], Vec::as_slice);
    let text = |value: &Value| one_line(value.as_str().unwrap_or("?"));
    let mut out = String::from("\n## Retrospective\n\n");
    let found: &[Value] = stats["episodes"].as_array().map_or(&[], Vec::as_slice);
    if found.is_empty() {
        out.push_str("None recorded.\n\n");
    }
    for episode in found {
        let Some(id) = episode["id"]
            .as_str()
            .map(str::to_owned)
            .or_else(|| episodes::id_of(episode))
        else {
            continue;
        };
        let concluded = list.iter().find(|c| c["episode"] == json!(id));
        let state = episode["state"].as_str().unwrap_or("?");
        let tries = episode["failures"].as_u64().unwrap_or(0);
        let tokens = if episode["tokens"].is_object() {
            let count = |name: &str| episode["tokens"][name].as_u64().unwrap_or(0);
            format!(
                "tokens: input {}, output {}, cache read {}, cache write {}",
                count("input_tokens"),
                count("output_tokens"),
                count("cache_read_input_tokens"),
                count("cache_creation_input_tokens")
            )
        } else {
            "tokens not recorded".to_owned()
        };
        let agent = episode["agent_seconds"].as_f64().map_or_else(
            || "agent time not recorded".to_owned(),
            |seconds| format!("agent {}", timeline::duration_text(seconds)),
        );
        out.push_str(&format!("### {id}\n"));
        match concluded {
            Some(conclusion) => out.push_str(&format!(
                "- **What failed:** {}\n- **Tries:** {tries} ({state})\n- **Cost:** {tokens}; {agent}\n- **Should have been:** {}\n- **Improvement:** {}, {}\n\n",
                text(&conclusion["failed"]),
                text(&conclusion["should_have_been"]),
                text(&conclusion["category"]),
                text(&conclusion["target"]),
            )),
            None => out.push_str(&format!(
                "- **Tries:** {tries} ({state})\n- **Cost:** {tokens}; {agent}\n- No conclusion recorded.\n\n"
            )),
        }
    }
    out.push_str("## Policy changes\n\n");
    let mut changes = String::new();
    for conclusion in list {
        let class = match conclusion["change_class"].as_str() {
            Some("applied") => "applied",
            Some("weakening") => "weakening, pending the engineer",
            _ => continue,
        };
        changes.push_str(&format!(
            "- {class}: {} (replay: {}), episode {}\n",
            text(&conclusion["change_file"]),
            text(&conclusion["replay"]),
            text(&conclusion["episode"]),
        ));
    }
    out.push_str(if changes.is_empty() {
        "None.\n"
    } else {
        &changes
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|text| (*text).to_owned()).collect()
    }

    /// The statistics of a task with the episodes of the given ids.
    fn stats_of(ids: &[&str]) -> Value {
        let episodes: Vec<Value> = ids
            .iter()
            .map(|id| {
                json!({"id": id, "kind": "command", "event": "task-red", "state": "resolved",
                    "failures": 2, "reasons": ["exit-1", "exit-1"], "started_at_ms": 1_000,
                    "ended_at_ms": 2_000, "wall_seconds": 1.0,
                    "tokens": {"input_tokens": 1, "output_tokens": 2,
                        "cache_read_input_tokens": 3, "cache_creation_input_tokens": 4},
                    "agent_seconds": 5.0})
            })
            .collect();
        json!({"episodes": episodes})
    }

    #[test]
    fn a_conclusion_is_validated_stored_and_replaced() {
        let root = tempfile::tempdir().unwrap();
        let input = root.path().join("tasks/t1/task.json");
        let input = input.to_string_lossy().into_owned();
        let stats = stats_of(&["command:task-red:1000", "verify:harness:3000"]);
        // The valid options, with `changes` replacing a value or adding an option.
        let valid = |changes: &[(&str, &str)]| -> Vec<String> {
            let mut pairs: Vec<(String, String)> = [
                ("--id", "t1"),
                ("--episode", "command:task-red:1000"),
                ("--failed", "the command was refused"),
                ("--should-have-been", "run after the plan"),
                ("--category", "test-defect"),
            ]
            .iter()
            .map(|(name, text)| ((*name).to_owned(), (*text).to_owned()))
            .collect();
            for (name, text) in changes {
                match pairs.iter_mut().find(|(known, _)| known == name) {
                    Some(pair) => pair.1 = (*text).to_owned(),
                    None => pairs.push(((*name).to_owned(), (*text).to_owned())),
                }
            }
            pairs
                .into_iter()
                .flat_map(|(name, text)| [name, text])
                .collect()
        };
        let stored = || conclusions(root.path(), &input);
        let long = "x".repeat(401);
        let refused: Vec<(&str, Vec<String>)> = vec![
            ("long text", valid(&[("--failed", &long)])),
            ("newline", valid(&[("--should-have-been", "two\nlines")])),
            ("category", valid(&[("--category", "bogus")])),
            (
                "target without heading",
                valid(&[("--target", "docs/x.md Heading")]),
            ),
            (
                "target path with a space",
                valid(&[("--target", "docs/my file.md § Heading")]),
            ),
            (
                "weakening without file",
                valid(&[("--change-class", "weakening")]),
            ),
            (
                "applied without replay",
                valid(&[
                    ("--change-class", "applied"),
                    ("--change-file", "docs/x.md"),
                ]),
            ),
            (
                "unknown episode",
                valid(&[("--episode", "command:task-red:9")]),
            ),
            ("no episode", args(&["--id", "t1", "--failed", "x"])),
        ];
        for (name, list) in &refused {
            let outcome = store(root.path(), &input, &stats, list, 10);
            assert!(
                outcome.is_err() && stored().is_null(),
                "conclusion handling wrong: {name} was stored: {:?}",
                stored()
            );
        }
        store(
            root.path(),
            &input,
            &stats,
            &valid(&[("--target", "docs/x.md § Heading")]),
            10,
        )
        .expect("conclusion handling wrong: a valid call was refused");
        let first = stored();
        assert_eq!(
            first.as_array().map(Vec::len),
            Some(1),
            "conclusion handling wrong: {first}"
        );
        assert_eq!(first[0]["episode"], "command:task-red:1000");
        assert_eq!(first[0]["category"], "test-defect");
        assert_eq!(first[0]["target"], "docs/x.md § Heading");
        assert_eq!(first[0]["recorded_at_ms"], 10);
        // A second call for the same episode replaces the first.
        let again = valid(&[("--failed", "a better text")]);
        store(root.path(), &input, &stats, &again, 20).unwrap();
        let second = stored();
        assert!(
            second.as_array().map(Vec::len) == Some(1)
                && second[0]["failed"] == "a better text"
                && second[0]["target"] == "none"
                && second[0]["recorded_at_ms"] == 20,
            "conclusion handling wrong: {second}"
        );
        // Another episode adds one; a refusal after that changes nothing.
        let other = valid(&[("--episode", "verify:harness:3000")]);
        store(root.path(), &input, &stats, &other, 30).unwrap();
        assert_eq!(
            stored().as_array().map(Vec::len),
            Some(2),
            "conclusion handling wrong"
        );
        let before = stored();
        let bad = valid(&[("--category", "x")]);
        assert!(store(root.path(), &input, &stats, &bad, 40).is_err());
        assert_eq!(
            stored(),
            before,
            "conclusion handling wrong: changed by a refusal"
        );
    }

    #[test]
    fn the_sections_render_from_the_conclusions() {
        let mut stats = stats_of(&[
            "command:task-red:1000",
            "review:sdk:2000",
            "verify:harness:3000",
        ]);
        stats["episodes"][2]["tokens"] = Value::Null;
        stats["episodes"][2]["agent_seconds"] = Value::Null;
        stats["episodes"][2]["state"] = json!("open");
        stats["episodes"][2]["failures"] = json!(1);
        let conclusions = json!([
            {"episode": "command:task-red:1000", "failed": "the red command refused",
             "should_have_been": "run it after the plan", "category": "test-run-setup",
             "target": "docs/x.md § Heading", "change_class": "applied",
             "change_file": "docs/x.md", "replay": "replay one", "recorded_at_ms": 5},
            {"episode": "review:sdk:2000", "failed": "a revise", "should_have_been": "read first",
             "category": "wrong-instruction", "target": "none", "change_class": "weakening",
             "change_file": "docs/y.md", "replay": "replay two", "recorded_at_ms": 6},
        ]);
        let text = section(&conclusions, &stats);
        let want = [
            "\n## Retrospective\n\n### command:task-red:1000\n- **What failed:** the red command refused\n- **Tries:** 2 (resolved)\n- **Cost:** tokens: input 1, output 2, cache read 3, cache write 4; agent 5 s\n- **Should have been:** run it after the plan\n- **Improvement:** test-run-setup, docs/x.md § Heading\n",
            "### review:sdk:2000\n- **What failed:** a revise\n",
            "- **Improvement:** wrong-instruction, none\n",
            "### verify:harness:3000\n- **Tries:** 1 (open)\n- **Cost:** tokens not recorded; agent time not recorded\n- No conclusion recorded.\n",
            "\n## Policy changes\n\n- applied: docs/x.md (replay: replay one), episode command:task-red:1000\n",
            "- weakening, pending the engineer: docs/y.md (replay: replay two), episode review:sdk:2000\n",
        ];
        for piece in want {
            assert!(
                text.contains(piece),
                "retro sections wrong: {piece:?} missing in {text}"
            );
        }
        let none = section(&Value::Null, &json!({"episodes": []}));
        assert!(
            none.contains("## Retrospective\n\nNone recorded.\n")
                && none.contains("## Policy changes\n\nNone.\n"),
            "retro sections wrong: {none}"
        );
        // Episodes without any stored record list as having none; no change gives `None.`.
        let bare = section(&Value::Null, &stats_of(&["command:task-red:1000"]));
        assert!(
            bare.contains("- No conclusion recorded.\n")
                && bare.contains("## Policy changes\n\nNone.\n"),
            "retro sections wrong: {bare}"
        );
    }
}
