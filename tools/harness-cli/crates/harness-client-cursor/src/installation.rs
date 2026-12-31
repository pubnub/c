//! What a checkout registers for Cursor: the project hooks file, observed and reported.

use harness_core::extensions::{HooksReport, HooksSetup};
use harness_core::{git, policy_path, Config, Result};
use serde_json::{json, Map, Value};
use std::{fs, path::Path};

/// Project hooks file of Cursor, relative to the checkout root.
const HOOKS_FILE: &str = ".cursor/hooks.json";

/// Cursor hook events and the launcher word each one calls.
pub(crate) const EVENTS: [(&str, &str); 9] = [
    ("sessionStart", "session-start"),
    ("beforeSubmitPrompt", "prompt-start"),
    ("preToolUse", "pre-tool"),
    ("postToolUse", "post-edit"),
    ("postToolUseFailure", "tool-failure"),
    ("stop", "stop"),
    ("subagentStart", "subagent-start"),
    ("subagentStop", "subagent-stop"),
    ("sessionEnd", "session-end"),
];

/// The launcher word of the Cursor hook event `name`; none for a name that is no event of
/// [`EVENTS`].
pub(crate) fn word(name: &str) -> Option<&'static str> {
    EVENTS
        .iter()
        .find(|(event, _)| *event == name)
        .map(|(_, word)| *word)
}

/// Report whether `.cursor/hooks.json` exists and reads as JSON and, per event, whether a command
/// that ends in `hook event` (the one command of every event) or in `hook <word>` is registered. A report only: `ready` does not depend on the hooks,
/// and no file here shows whether Cursor loaded them.
pub(crate) fn self_check(root: &Path, c: &Config) -> Result<Value> {
    let raw = fs::read(root.join(HOOKS_FILE)).ok();
    let settings: Option<Value> = raw
        .as_deref()
        .and_then(|bytes| serde_json::from_slice(bytes).ok());
    let mut hooks = Map::new();
    for (event, word) in EVENTS {
        let configured = settings
            .as_ref()
            .and_then(|settings| settings["hooks"][event].as_array())
            .is_some_and(|entries| {
                entries.iter().any(|entry| {
                    entry["command"]
                        .as_str()
                        .is_some_and(|command| registered(command, word))
                })
            });
        hooks.insert(event.into(), json!({"configured": configured}));
    }
    let git_ok = git(root, &["rev-parse", "--verify", "HEAD^{commit}"]).is_ok();
    Ok(json!({
        "ready": git_ok,
        "client": "cursor",
        "version": env!("CARGO_PKG_VERSION"),
        "policy": policy_path(root),
        "git_baseline": git_ok,
        "hooks_file": {"path": HOOKS_FILE, "exists": raw.is_some(), "valid": settings.is_some()},
        "hooks": hooks,
        "repair_extensions": c.repair_extensions,
        "profiles": c.profiles.keys().collect::<Vec<_>>(),
        "note": "Configured means the hooks file names the command; it is not proof that Cursor loaded it. Readiness does not depend on these hooks.",
    }))
}

/// Whether the hook command `command` ends in the word `hook` and then `word` or `event`, the
/// word under which the input names the event.
fn registered(command: &str, word: &str) -> bool {
    let mut words = command.split_whitespace().rev();
    words
        .next()
        .is_some_and(|last| last == word || last == "event")
        && words.next() == Some("hook")
}

/// The command that every Cursor event runs.
const COMMAND: &str = "bash \"tools/harness.sh\" --client cursor hook event";

/// The project hooks file of Cursor as `doctor` reports and repairs it.
pub struct Hooks;

/// The state of the hooks file and, when it is readable, its value. A file is readable when it is
/// a JSON object whose `hooks` is absent or an object, and whose events are arrays or absent.
fn read_hooks(root: &Path) -> (&'static str, Option<Value>) {
    let bytes = match fs::read(root.join(HOOKS_FILE)) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return ("absent", None),
        Err(_) => return ("unreadable", None),
    };
    match serde_json::from_slice::<Value>(&bytes) {
        Ok(value)
            if value.is_object()
                && value["hooks"]
                    .as_object()
                    .map_or(value["hooks"].is_null(), |hooks| {
                        EVENTS
                            .iter()
                            .all(|(event, _)| hooks.get(*event).is_none_or(Value::is_array))
                    }) =>
        {
            ("readable", Some(value))
        }
        _ => ("unreadable", None),
    }
}

/// The events of [`EVENTS`] with no entry whose command `registered` accepts.
fn missing_events(settings: &Value) -> Vec<String> {
    EVENTS
        .iter()
        .filter(|(event, word)| {
            !settings["hooks"][*event].as_array().is_some_and(|entries| {
                entries.iter().any(|entry| {
                    entry["command"]
                        .as_str()
                        .is_some_and(|command| registered(command, word))
                })
            })
        })
        .map(|(event, _)| (*event).to_owned())
        .collect()
}

impl HooksSetup for Hooks {
    fn client(&self) -> &'static str {
        "cursor"
    }

    fn file(&self) -> &'static str {
        HOOKS_FILE
    }

    fn report(&self, root: &Path) -> Result<HooksReport> {
        Ok(match read_hooks(root) {
            ("absent", _) => HooksReport {
                state: "absent",
                missing: EVENTS
                    .iter()
                    .map(|(event, _)| (*event).to_owned())
                    .collect(),
            },
            ("readable", Some(settings)) => HooksReport {
                state: "readable",
                missing: missing_events(&settings),
            },
            _ => HooksReport {
                state: "unreadable",
                missing: vec![],
            },
        })
    }

    fn repair(&self, root: &Path) -> Result<Vec<String>> {
        let (state, settings) = read_hooks(root);
        let (mut value, missing) = match (state, settings) {
            ("readable", Some(value)) => {
                let missing = missing_events(&value);
                (value, missing)
            }
            ("absent", _) => (
                json!({"version": 1, "hooks": {}}),
                EVENTS
                    .iter()
                    .map(|(event, _)| (*event).to_owned())
                    .collect(),
            ),
            _ => return Err(format!("{HOOKS_FILE} is not readable as a hooks file").into()),
        };
        if missing.is_empty() {
            return Ok(missing);
        }
        if !value["hooks"].is_object() {
            value["hooks"] = json!({});
        }
        let hooks = value["hooks"].as_object_mut().expect("hooks is an object");
        for event in &missing {
            let mut entry = json!({"command": COMMAND});
            if event == "preToolUse" {
                entry["failClosed"] = json!(true);
            }
            hooks
                .entry(event.clone())
                .or_insert_with(|| json!([]))
                .as_array_mut()
                .expect("event is an array")
                .push(entry);
        }
        let path = root.join(HOOKS_FILE);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(
            &path,
            format!("{}\n", serde_json::to_string_pretty(&value)?),
        )?;
        Ok(missing)
    }
}

#[cfg(test)]
mod tests {
    use super::{registered, word};

    #[test]
    fn an_event_name_has_the_word_of_its_command() {
        assert_eq!(word("beforeSubmitPrompt"), Some("prompt-start"));
        assert_eq!(word("postToolUse"), Some("post-edit"));
        assert_eq!(word("stop"), Some("stop"));
        assert_eq!(word("pre-tool"), None);
        assert_eq!(word("PreToolUse"), None);
        assert_eq!(word(""), None);
    }

    #[test]
    fn a_registration_is_a_command_that_ends_in_the_hook_word() {
        assert!(registered(
            "env HARNESS_CLIENT=cursor bash \"tools/harness.sh\" hook pre-tool",
            "pre-tool"
        ));
        assert!(registered("bash x hook  stop \n", "stop"));
        assert!(registered(
            "bash \"tools/harness.sh\" --client cursor hook event",
            "stop"
        ));
        assert!(!registered("bash x hook pre-tool", "stop"));
        assert!(!registered("bash x hook stop --json", "stop"));
        assert!(!registered("bash x stop", "stop"));
        assert!(registered("bash x hook event", "stop"));
        assert!(registered("bash x hook event", "pre-tool"));
        assert!(!registered("bash x event", "stop"));
        assert!(!registered("bash x hook event --json", "stop"));
    }
}
