//! What a checkout registers for Cursor: the project hooks file, observed and reported.

use harness_core::{git, policy_path, Config, Result};
use serde_json::{json, Map, Value};
use std::{fs, path::Path};

/// Project hooks file of Cursor, relative to the checkout root.
const HOOKS_FILE: &str = ".cursor/hooks.json";

/// Cursor hook events and the launcher word each one calls.
pub(crate) const EVENTS: [(&str, &str); 8] = [
    ("sessionStart", "session-start"),
    ("beforeSubmitPrompt", "prompt-start"),
    ("preToolUse", "pre-tool"),
    ("postToolUse", "post-edit"),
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
        assert!(!registered("bash x hook pre-tool", "stop"));
        assert!(!registered("bash x hook stop --json", "stop"));
        assert!(!registered("bash x stop", "stop"));
        assert!(registered("bash x hook event", "stop"));
        assert!(registered("bash x hook event", "pre-tool"));
        assert!(!registered("bash x event", "stop"));
        assert!(!registered("bash x hook event --json", "stop"));
    }
}
