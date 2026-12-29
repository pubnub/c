//! What a checkout registers for Codex: the project hooks file, observed and reported.

use harness_core::{git, policy_path, Config, Result};
use serde_json::{json, Map, Value};
use std::{fs, path::Path};

/// Project hooks file of Codex, relative to the checkout root.
const HOOKS_FILE: &str = ".codex/hooks.json";

/// Codex hook events and the launcher word each one calls.
pub(crate) const EVENTS: [(&str, &str); 9] = [
    ("SessionStart", "session-start"),
    ("UserPromptSubmit", "prompt-start"),
    ("PreToolUse", "pre-tool"),
    ("PostToolUse", "post-edit"),
    ("Stop", "stop"),
    ("SubagentStart", "subagent-start"),
    ("SubagentStop", "subagent-stop"),
    ("SessionEnd", "session-end"),
    ("PostModelRequest", "model-request"),
];

/// Report whether `.codex/hooks.json` exists and reads as JSON and, per event, whether a command
/// that ends in `hook <word>` is registered. A report only: `ready` does not depend on the hooks,
/// and Codex runs a project hook only after the user trusted it, which no file here shows.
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
                    entry["hooks"].as_array().is_some_and(|hooks| {
                        hooks.iter().any(|hook| {
                            hook["command"]
                                .as_str()
                                .is_some_and(|command| registered(command, word))
                        })
                    })
                })
            });
        hooks.insert(event.into(), json!({"configured": configured}));
    }
    let git_ok = git(root, &["rev-parse", "--verify", "HEAD^{commit}"]).is_ok();
    Ok(json!({
        "ready": git_ok,
        "client": "codex",
        "version": env!("CARGO_PKG_VERSION"),
        "policy": policy_path(root),
        "git_baseline": git_ok,
        "hooks_file": {"path": HOOKS_FILE, "exists": raw.is_some(), "valid": settings.is_some()},
        "hooks": hooks,
        "repair_extensions": c.repair_extensions,
        "profiles": c.profiles.keys().collect::<Vec<_>>(),
        "note": "Configured means the hooks file names the command; it is not proof that Codex loaded or trusted it. Trust project hooks with /hooks in Codex, again after every change of the file. Readiness does not depend on these hooks.",
    }))
}

/// Whether the hook command `command` ends in the two words `hook` and `word`.
fn registered(command: &str, word: &str) -> bool {
    let mut words = command.split_whitespace().rev();
    words.next() == Some(word) && words.next() == Some("hook")
}

#[cfg(test)]
mod tests {
    use super::registered;

    #[test]
    fn a_registration_is_a_command_that_ends_in_the_hook_word() {
        assert!(registered(
            "HARNESS_CLIENT=codex bash \"tools/harness.sh\" hook pre-tool",
            "pre-tool"
        ));
        assert!(registered("bash x hook  stop \n", "stop"));
        assert!(!registered("bash x hook pre-tool", "stop"));
        assert!(!registered("bash x hook stop --json", "stop"));
        assert!(!registered("bash x stop", "stop"));
    }
}
