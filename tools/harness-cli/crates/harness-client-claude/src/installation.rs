//! Client-specific installation and receipt observations.
use crate::*;
use harness_core::model::RequiredMatcher;

/// Inspect hook configuration and actual observed events separately; registration is not execution proof.
pub fn self_check(root: &Path, c: &Config) -> Result<Value> {
    let settings: Value = fs::read(root.join(".claude/settings.json"))
        .ok()
        .and_then(|v| serde_json::from_slice(&v).ok())
        .unwrap_or(json!({}));
    // Hook events are local to this checkout; reviewer receipts come from the shared store too.
    let mut receipts: Vec<Value> =
        fs::read_to_string(harness_core::state::directory(root).join("activity.jsonl"))
            .unwrap_or_default()
            .lines()
            .filter_map(|line| serde_json::from_str(line).ok())
            .collect();
    receipts.extend(harness_core::operations::shared_receipts(root));
    let mut hooks = BTreeMap::new();
    for (event, operation) in [
        ("SessionStart", "session-start"),
        ("UserPromptSubmit", "prompt-start"),
        ("PreToolUse", "pre-tool"),
        ("PostToolUse", "post-edit"),
        ("Stop", "stop"),
        ("SessionEnd", "session-end"),
        ("SubagentStart", "subagent-start"),
        ("SubagentStop", "subagent-stop"),
    ] {
        let configured = settings["hooks"][event].as_array().is_some_and(|entries| {
            entries.iter().any(|entry| {
                entry["hooks"].as_array().is_some_and(|hooks| {
                    hooks.iter().any(|hook| {
                        hook["command"]
                            .as_str()
                            .is_some_and(|cmd| registered(cmd, operation))
                    })
                })
            })
        });
        let observed = receipts
            .iter()
            .any(|v| v["operation"] == format!("hook:{operation}"));
        hooks.insert(event, json!({"configured":configured,"observed":observed}));
    }
    let reported_roles: BTreeSet<String> = receipts
        .iter()
        .filter_map(|v| {
            v["operation"]
                .as_str()
                .and_then(|s| s.strip_prefix("hook-role:"))
                .map(str::to_owned)
        })
        .collect();
    let local: Value = fs::read(root.join(".claude/settings.local.json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or(Value::Null);
    let broad_local_allows = local["permissions"]["allow"].as_array().map_or(0, |a| {
        a.iter()
            .filter(|v| {
                v.as_str().is_some_and(|s| {
                    matches!(
                        s,
                        "Bash(*)" | "Bash(git *)" | "Bash(rm *)" | "Bash(git:*)" | "Bash(rm:*)"
                    )
                })
            })
            .count()
    });
    let git_ok = git(root, &["rev-parse", "--verify", "HEAD^{commit}"]).is_ok();
    let launcher = (!c.launcher_required) || root.join(&c.launcher).is_file();
    let required_hook_tools: BTreeMap<_, _> = c
        .hooks
        .require_tools
        .iter()
        .map(|program| (program.clone(), tool_exists(program)))
        .collect();
    let matcher_gaps = matcher_gaps(&settings, &c.hooks.required_matchers);
    let role_gaps = role_gaps(root, c);
    // A role on both lists can edit the policy that restricts it; report it, do not block.
    let role_warnings: Vec<&String> = c
        .hooks
        .editing_roles
        .iter()
        .filter(|role| !role.is_empty() && c.hooks.control_editing_roles.contains(role))
        .collect();
    let ok = git_ok
        && launcher
        && (!c.client_hooks_required || hooks.values().all(|v| v["configured"] == true))
        && (!c.client_hooks_required || matcher_gaps.is_empty())
        && required_hook_tools.values().all(|present| *present);
    Ok(
        json!({"ready":ok,"version":env!("CARGO_PKG_VERSION"),"policy":policy_path(root),"git_baseline":git_ok,"launcher":launcher,"required_hook_tools":required_hook_tools,"hooks":hooks,"matcher_gaps":matcher_gaps,"role_gaps":role_gaps,"role_warnings":role_warnings,"reported_roles":reported_roles,"broad_local_bash_allow_count":broad_local_allows,"profiles":c.profiles.keys().collect::<Vec<_>>(),"note":"Configured hooks are not proof your client loaded them. Observed means a hook invocation reached this CLI; manually replayed events also count. Reported roles are caller claims, not authenticated identities. Broad local allows are advisory and never pruned automatically. Run doctor for build prerequisites."}),
    )
}

/// Compare every role named in policy with the agent definitions. A role needs a file
/// `<agents_dir>/<role>.md` whose frontmatter `name` equals the role. The empty role (main
/// conversation) needs no file. Check-only: nothing is written and readiness is not affected.
fn role_gaps(root: &Path, c: &Config) -> Vec<Value> {
    let dir = c
        .hooks
        .agent_model_guard
        .as_ref()
        .map_or(".claude/agents", |guard| guard.agents_dir.as_str());
    let roles: BTreeSet<&str> = c
        .hooks
        .editing_roles
        .iter()
        .chain(c.hooks.control_editing_roles.iter())
        .chain(c.hooks.known_roles.iter())
        .chain(c.hooks.test_editing_roles.iter())
        .chain(c.hooks.repair_roles.iter())
        .chain(c.review_roles.values())
        .map(String::as_str)
        .filter(|role| !role.is_empty())
        .collect();
    let mut gaps = Vec::new();
    for role in roles {
        if !role
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_')
        {
            gaps.push(json!({"role":role,"problem":"invalid role name"}));
            continue;
        }
        let path = root.join(dir).join(format!("{role}.md"));
        match fs::read_to_string(&path) {
            Err(_) => gaps.push(json!({"role":role,"problem":"missing agent file","path":dir.to_owned() + "/" + role + ".md"})),
            Ok(text) => match frontmatter_name(&text) {
                Some(name) if name == role => {}
                found => gaps.push(json!({"role":role,"problem":"frontmatter name differs from file name","found":found}))
            },
        }
    }
    gaps
}

/// The `name:` value from a Markdown file's leading YAML frontmatter block, if present.
fn frontmatter_name(text: &str) -> Option<String> {
    let mut lines = text.lines();
    if lines.next()? != "---" {
        return None;
    }
    for line in lines {
        if line == "---" {
            break;
        }
        if let Some(value) = line.strip_prefix("name:") {
            return Some(
                value
                    .trim()
                    .trim_matches(|c| c == '"' || c == '\'')
                    .to_owned(),
            );
        }
    }
    None
}

/// Claude Code tool names that this adapter's hook code reads. Policy may name only these; any
/// other name is a configuration error reported by self-check.
const HOST_TOOLS: &[&str] = &[
    "Edit",
    "MultiEdit",
    "Write",
    "NotebookEdit",
    "Read",
    "Bash",
    "Agent",
];

/// Compare each policy-required hook registration with the host settings. A registration is found by
/// its command marker; its matcher must name every required tool. Unknown tool names are reported
/// even when the hook is absent. Absent hooks are otherwise covered by `configured`. Check-only:
/// settings are never written.
fn matcher_gaps(settings: &Value, required: &[RequiredMatcher]) -> Vec<Value> {
    let mut gaps = Vec::new();
    for rule in required {
        let entries = settings["hooks"][rule.event.as_str()]
            .as_array()
            .cloned()
            .unwrap_or_default();
        let mut names = BTreeSet::new();
        let mut found = false;
        for entry in &entries {
            let invokes = entry["hooks"].as_array().is_some_and(|hooks| {
                hooks.iter().any(|hook| {
                    hook["command"]
                        .as_str()
                        .is_some_and(|c| c.contains(rule.marker.as_str()))
                })
            });
            if invokes {
                found = true;
                names.extend(
                    entry["matcher"]
                        .as_str()
                        .unwrap_or("")
                        .split('|')
                        .map(str::to_owned),
                );
            }
        }
        let missing: Vec<&str> = rule
            .tools
            .iter()
            .map(String::as_str)
            .filter(|tool| !names.contains(*tool))
            .collect();
        let unknown: Vec<&str> = rule
            .tools
            .iter()
            .map(String::as_str)
            .filter(|tool| !HOST_TOOLS.contains(tool))
            .collect();
        if (found && !missing.is_empty()) || !unknown.is_empty() {
            gaps.push(json!({"event": rule.event, "hook": rule.marker, "missing": missing, "unknown": unknown}));
        }
    }
    gaps
}

/// Recognize script wrappers and installed binaries without confusing configuration with observation.
fn registered(command: &str, event: &str) -> bool {
    harness_core::command_policy::clauses(command)
        .ok()
        .is_some_and(|clauses| {
            clauses.iter().any(|words| {
                words.iter().enumerate().any(|(i, word)| {
                    let name = std::path::Path::new(word)
                        .file_name()
                        .unwrap_or_default()
                        .to_string_lossy();
                    [
                        "harness.sh",
                        "harness",
                        "harness.exe",
                        "sdk-harness",
                        "sdk-harness.exe",
                    ]
                    .contains(&name.as_ref())
                        && words[i + 1..]
                            .windows(2)
                            .any(|w| w[0] == "hook" && w[1] == event)
                })
            })
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The repository's expected registrations, as policy supplies them.
    fn rules() -> Vec<RequiredMatcher> {
        serde_json::from_value(json!([
            {"event": "PreToolUse", "marker": "protect-files.sh", "tools": ["Edit", "MultiEdit", "Write", "NotebookEdit"]},
            {"event": "PreToolUse", "marker": "hook pre-tool", "tools": ["Edit", "MultiEdit", "Write", "NotebookEdit", "Read", "Bash", "Agent"]},
            {"event": "PostToolUse", "marker": "hook post-edit", "tools": ["Edit", "Write"]}
        ]))
        .unwrap()
    }

    fn settings(pre: Value, post: Value) -> Value {
        json!({"hooks": {"PreToolUse": pre, "PostToolUse": post}})
    }

    fn complete_pre() -> Value {
        json!([
            {"matcher": "Edit|MultiEdit|Write|NotebookEdit", "hooks": [{"command": "bash \"x/.claude/hooks/protect-files.sh\""}]},
            {"matcher": "Edit|MultiEdit|Write|NotebookEdit|Read|Bash|Agent", "hooks": [{"command": "bash \"x/tools/harness.sh\" hook pre-tool"}]}
        ])
    }

    fn complete_post() -> Value {
        json!([{"matcher": "Edit|Write", "hooks": [{"command": "bash \"x/tools/harness.sh\" hook post-edit"}]}])
    }

    #[test]
    fn complete_matchers_report_no_gaps() {
        assert!(matcher_gaps(&settings(complete_pre(), complete_post()), &rules()).is_empty());
    }

    #[test]
    fn missing_notebook_matcher_is_reported_per_hook() {
        let pre = json!([
            {"matcher": "Edit|MultiEdit|Write", "hooks": [{"command": "bash x/protect-files.sh"}]},
            {"matcher": "Edit|MultiEdit|Write|Read|Bash|Agent", "hooks": [{"command": "bash x/tools/harness.sh\" hook pre-tool"}]}
        ]);
        let gaps = matcher_gaps(&settings(pre, complete_post()), &rules());
        assert_eq!(gaps.len(), 2);
        assert!(gaps
            .iter()
            .any(|g| g["hook"] == "protect-files.sh" && g["missing"] == json!(["NotebookEdit"])));
        assert!(gaps
            .iter()
            .any(|g| g["hook"] == "hook pre-tool" && g["missing"] == json!(["NotebookEdit"])));
    }

    #[test]
    fn absent_hook_is_not_a_matcher_gap() {
        assert!(matcher_gaps(&settings(json!([]), json!([])), &rules()).is_empty());
    }

    #[test]
    fn unknown_host_tool_name_in_policy_is_reported_even_without_a_hook() {
        let policy: Vec<RequiredMatcher> = serde_json::from_value(json!([
            {"event": "Stop", "marker": "hook stop", "tools": ["Notebok"]}
        ]))
        .unwrap();
        let gaps = matcher_gaps(&settings(json!([]), json!([])), &policy);
        assert_eq!(gaps.len(), 1);
        assert_eq!(gaps[0]["unknown"], json!(["Notebok"]));
    }
}
