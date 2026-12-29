//! Client-specific installation and receipt observations.
use crate::*;
use harness_core::model::{RequiredMatcher, RequiredPermissions};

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
    let (mut local_settings, local) =
        read_local_settings(&root.join(".claude/settings.local.json"));
    let mut broad_local_categories = broad_local_allow_categories(&local);
    if let Some(file) = main_checkout_local_settings(root) {
        let (state, main) = read_local_settings(&file);
        if matches!(state, "unreadable" | "invalid")
            && !matches!(local_settings, "unreadable" | "invalid")
        {
            local_settings = state;
        }
        for (category, count) in broad_local_allow_categories(&main) {
            *broad_local_categories.entry(category).or_insert(0) += count;
        }
    }
    // The older field is the `shell` count of the categories.
    let broad_local_allows = broad_local_categories.get("shell").copied().unwrap_or(0);
    let missing_permissions = missing_permission_rules(&settings, &c.hooks.required_permissions);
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
        && required_hook_tools.values().all(|present| *present)
        // Not gated by client_hooks_required: a required rule applies whenever policy names one,
        // and a broad local allow rule always counts.
        && missing_permissions.is_empty()
        && broad_local_categories.is_empty()
        // The host skips a local settings file it cannot read, with the rules added to it.
        && !matches!(local_settings, "unreadable" | "invalid");
    Ok(
        json!({"ready":ok,"version":env!("CARGO_PKG_VERSION"),"policy":policy_path(root),"git_baseline":git_ok,"launcher":launcher,"required_hook_tools":required_hook_tools,"hooks":hooks,"matcher_gaps":matcher_gaps,"role_gaps":role_gaps,"role_warnings":role_warnings,"reported_roles":reported_roles,"broad_local_bash_allow_count":broad_local_allows,"broad_local_allow_categories":broad_local_categories,"local_settings":local_settings,"missing_permission_rules":missing_permissions,"repair_extensions":c.repair_extensions,"profiles":c.profiles.keys().collect::<Vec<_>>(),"note":"Configured hooks are not proof your client loaded them. Observed means a hook invocation reached this CLI; manually replayed events also count. Reported roles are caller claims, not authenticated identities. Broad local allow rules make ready false; they are reported by category and count, never printed and never pruned automatically. Run doctor for build prerequisites."}),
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
    "ExitPlanMode",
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
        // An empty, `*` or absent matcher matches every tool.
        let mut all = false;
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
                let matcher = entry["matcher"].as_str().unwrap_or("");
                all |= matches!(matcher.trim(), "" | "*");
                names.extend(matcher.split('|').map(str::to_owned));
            }
        }
        let missing: Vec<&str> = rule
            .tools
            .iter()
            .map(String::as_str)
            .filter(|tool| !all && !names.contains(*tool))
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

/// Programs whose allow rule with a bare wildcard grants a whole shell, interpreter, version-control,
/// removal, network or remote-shell command.
const BROAD_PROGRAMS: &[&str] = &[
    "bash", "sh", "zsh", "python", "python3", "node", "perl", "ruby", "git", "rm", "curl", "wget",
    "ssh", "scp",
];

/// Read rules that grant the home directory or more: the bare tool name matches every read, some
/// host versions treat `Read(*)` as the bare name, and `//` anchors at the filesystem root.
const HOME_READS: &[&str] = &[
    "Read",
    "Read(*)",
    "Read(//**)",
    "Read(~/**)",
    "Read(//Users/**)",
    "Read(//home/**)",
];

/// Edit rules that grant writes anywhere or in the home directory: the bare names of the file
/// tools match every call; their `(*)` forms are the bare name in host versions before v2.1.317 and
/// may be again; `Edit(//**)` anchors at the filesystem root and `Edit(~/**)` at the home
/// directory. `Write(path)` with another path matches no write, so it is not listed.
const BROAD_EDITS: &[&str] = &[
    "Edit",
    "Write",
    "MultiEdit",
    "NotebookEdit",
    "Edit(*)",
    "Write(*)",
    "MultiEdit(*)",
    "NotebookEdit(*)",
    "Edit(//**)",
    "Edit(~/**)",
];

/// Shells: with only option words between the program and the wildcard, their allow rule grants
/// every command.
const SHELLS: &[&str] = &["bash", "sh", "zsh", "dash", "ksh", "fish"];

/// Programs that run the command given to them: the name, the options that take a separate value
/// word, and the options that take none. Any other option word cannot be placed.
const WRAPPERS: &[(&str, &[&str], &[&str])] = &[
    (
        "env",
        &["-u", "-C", "-S"],
        &["-i", "-0", "-v", "--ignore-environment"],
    ),
    (
        "sudo",
        &["-u", "-g", "-h", "-p", "-C", "-D"],
        &["-E", "-H", "-n", "-S", "-i", "-s", "-b", "-k", "-A", "-P"],
    ),
    ("doas", &["-u", "-C"], &["-n", "-s"]),
    (
        "xargs",
        &["-n", "-I", "-P", "-L", "-s", "-d", "-E"],
        &["-0", "-r", "-t", "-x"],
    ),
    ("nice", &["-n"], &[]),
    (
        "timeout",
        &["-s", "-k"],
        &["-v", "--foreground", "--preserve-status"],
    ),
    ("stdbuf", &["-i", "-o", "-e"], &[]),
    ("command", &[], &["-p"]),
    ("time", &[], &["-p"]),
    ("nohup", &[], &[]),
    ("exec", &[], &[]),
    ("eval", &[], &[]),
];

/// Whether `command`, the text of a `Bash(...)` allow rule, plainly grants every command. It must
/// end in a wildcard (` *`, `:*`, or `*` attached to the last word). Wrappers are stripped first,
/// each with its options, the `NAME=VALUE` words of `env` and the one duration word of `timeout`.
/// Then: nothing left means the wrapper runs anything; a shell followed by option words only runs
/// anything; any other program is judged as without a wrapper, by `BROAD_PROGRAMS` with no word
/// after it. A word that cannot be placed (an option outside the table, an option without its
/// value, `timeout` options without a duration, a wildcard attached to an option) is not broad:
/// the count flags rules that plainly allow everything and does not guess.
fn runs_any_command(command: &str) -> bool {
    let (head, attached) = match command
        .strip_suffix(" *")
        .or_else(|| command.strip_suffix(":*"))
    {
        Some(head) => (head, false),
        None => match command.strip_suffix('*') {
            Some(head) => (head, true),
            None => return false,
        },
    };
    let words: Vec<&str> = head.split_whitespace().collect();
    let base = |word: &str| word.rsplit('/').next().unwrap_or(word).to_owned();
    let assignment = |word: &str| {
        word.split_once('=').is_some_and(|(name, _)| {
            !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        })
    };
    let mut at = 0;
    // No word followed the last wrapper's name.
    let mut bare = true;
    while let Some((name, valued, flags)) = words
        .get(at)
        .and_then(|word| WRAPPERS.iter().find(|(name, ..)| *name == base(word)))
    {
        at += 1;
        let start = at;
        let mut duration = *name != "timeout";
        while let Some(word) = words.get(at) {
            if *name == "env" && assignment(word) {
                at += 1;
            } else if word.starts_with('-') {
                if valued.contains(word) {
                    if at + 1 >= words.len() {
                        return false;
                    }
                    at += 2;
                } else if flags.contains(word)
                    || *word == "--"
                    || (word.starts_with("--") && word.contains('='))
                    || valued.iter().any(|option| word.starts_with(option))
                {
                    at += 1;
                } else {
                    return false;
                }
            } else if !duration && word.starts_with(|c: char| c.is_ascii_digit()) {
                duration = true;
                at += 1;
            } else {
                break;
            }
        }
        bare = at == start;
        if !duration && !bare && at == words.len() {
            return false;
        }
    }
    let Some((first, rest)) = words[at..].split_first() else {
        return at > 0 && (bare || !attached);
    };
    let program = base(first);
    if SHELLS.contains(&program.as_str()) {
        return rest.iter().all(|word| word.starts_with('-')) && (rest.is_empty() || !attached);
    }
    rest.is_empty() && BROAD_PROGRAMS.contains(&program.as_str())
}

/// Whether `inner` of `Read(inner)` or `Edit(inner)` names a whole home folder by its own path:
/// `//Users/NAME/**` or `//home/NAME/**`, NAME one path component (a `*` included). The `~/**`
/// spelling is listed in `HOME_READS` and `BROAD_EDITS`; a folder below the home folder, as
/// `~/project/**`, is not broad.
fn own_home(inner: &str) -> bool {
    ["//Users/", "//home/"].iter().any(|base| {
        inner
            .strip_prefix(base)
            .and_then(|rest| rest.strip_suffix("/**"))
            .is_some_and(|name| !name.is_empty() && !name.contains('/'))
    })
}

/// The category of a broad local allow rule: `shell` for the bare `Bash` and `Bash(*)` (the host
/// treats them alike) and for a `Bash(...)` rule whose command `runs_any_command`; `home-read` for
/// `HOME_READS` and a read of a whole home folder by its own path; `edit` for `BROAD_EDITS` and an
/// edit of such a folder; otherwise none.
fn broad_local_category(rule: &str) -> Option<&'static str> {
    if HOME_READS.contains(&rule)
        || rule
            .strip_prefix("Read(")
            .and_then(|r| r.strip_suffix(')'))
            .is_some_and(own_home)
    {
        return Some("home-read");
    }
    if BROAD_EDITS.contains(&rule)
        || rule
            .strip_prefix("Edit(")
            .and_then(|r| r.strip_suffix(')'))
            .is_some_and(own_home)
    {
        return Some("edit");
    }
    if rule == "Bash" {
        return Some("shell");
    }
    let inner = rule.strip_prefix("Bash(")?.strip_suffix(')')?;
    (inner == "*" || runs_any_command(inner)).then_some("shell")
}

/// Count the broad allow rules of the local host settings by category. Only counts leave this
/// function: a local rule is never printed.
fn broad_local_allow_categories(local: &Value) -> BTreeMap<&'static str, usize> {
    let mut categories = BTreeMap::new();
    for rule in local["permissions"]["allow"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
    {
        if let Some(category) = broad_local_category(rule) {
            *categories.entry(category).or_insert(0) += 1;
        }
    }
    categories
}

/// `missing`, `ok`, `unreadable` or `invalid` (not JSON) for a local settings file, with its
/// content; null for every state but `ok`.
fn read_local_settings(file: &Path) -> (&'static str, Value) {
    match fs::read(file) {
        Ok(bytes) => match serde_json::from_slice(&bytes) {
            Ok(value) => ("ok", value),
            Err(_) => ("invalid", Value::Null),
        },
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => ("missing", Value::Null),
        Err(_) => ("unreadable", Value::Null),
    }
}

/// The local host settings file of the main checkout when `root` is a linked worktree: the host
/// keeps that file at the main checkout's root and applies it in every worktree, while it still
/// reads a file left in the worktree itself. The main checkout is the parent of a common Git
/// directory named `.git`, else the `core.worktree` that a submodule's Git directory records.
/// `None` in the main checkout, which `root` already covers, in a bare repository, outside Git,
/// and for a common directory that records no checkout (`git init --separate-git-dir`).
pub(crate) fn main_checkout_local_settings(root: &Path) -> Option<PathBuf> {
    // The shared store lives in the common Git directory.
    let shared = harness_core::operations::shared_dir(root);
    let common = shared.parent()?;
    let main = if common.file_name()? == ".git" {
        common.parent()?.to_path_buf()
    } else {
        let out = std::process::Command::new("git")
            .arg("--git-dir")
            .arg(common)
            .args(["config", "--get", "core.worktree"])
            .output()
            .ok()
            .filter(|out| out.status.success())?;
        let worktree = String::from_utf8(out.stdout).ok()?;
        common.join(worktree.trim())
    };
    let main = harness_core::paths::canonicalize(main).ok()?;
    if harness_core::paths::canonicalize(root).ok()? == main {
        return None;
    }
    Some(main.join(".claude/settings.local.json"))
}

/// Compare each policy-required permission list, as a set of exact strings, with the list of the
/// same kind in the project host settings. Reports a count per kind, never the rule text.
fn missing_permission_rules(settings: &Value, required: &RequiredPermissions) -> Vec<Value> {
    [
        ("allow", &required.allow),
        ("ask", &required.ask),
        ("deny", &required.deny),
    ]
    .into_iter()
    .filter_map(|(kind, rules)| {
        let present: BTreeSet<&str> = settings["permissions"][kind]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        let count = rules
            .iter()
            .map(String::as_str)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .filter(|rule| !present.contains(rule))
            .count();
        (count > 0).then(|| json!({"kind": kind, "count": count}))
    })
    .collect()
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
                    ["harness.sh", "harness", "harness.exe"].contains(&name.as_ref())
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
            {"event": "PostToolUse", "marker": "hook post-edit", "tools": ["Edit", "MultiEdit", "Write", "NotebookEdit"]},
            {"event": "PostToolUse", "marker": "hook plan-approved", "tools": ["ExitPlanMode"]}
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
        json!([
            {"matcher": "Edit|MultiEdit|Write|NotebookEdit", "hooks": [{"command": "bash \"x/tools/harness.sh\" hook post-edit"}]},
            {"matcher": "ExitPlanMode", "hooks": [{"command": "bash \"x/tools/harness.sh\" hook plan-approved"}]}
        ])
    }

    #[test]
    fn broad_local_rules_are_shell_or_home_read_and_narrow_rules_are_neither() {
        for rule in [
            "Bash",
            "Bash(*)",
            "Bash(git *)",
            "Bash(git:*)",
            "Bash(git*)",
            "Bash(rm *)",
            "Bash(rm*)",
            "Bash(python3:*)",
            "Bash(python3*)",
            "Bash(curl *)",
            "Bash(scp *)",
        ] {
            assert_eq!(broad_local_category(rule), Some("shell"), "{rule}");
        }
        for rule in [
            "Read",
            "Read(*)",
            "Read(//**)",
            "Read(~/**)",
            "Read(//Users/**)",
            "Read(//home/**)",
        ] {
            assert_eq!(broad_local_category(rule), Some("home-read"), "{rule}");
        }
        for rule in [
            "Edit",
            "Write",
            "MultiEdit",
            "NotebookEdit",
            "Edit(*)",
            "Write(*)",
            "MultiEdit(*)",
            "NotebookEdit(*)",
            "Edit(//**)",
            "Edit(~/**)",
        ] {
            assert_eq!(broad_local_category(rule), Some("edit"), "{rule}");
        }
        for rule in [
            "Bash(git status)",
            "Bash(git status *)",
            "Bash(git status*)",
            "Bash(cmake --version)",
            "Bash(cmake*)",
            "Bash(gitk *)",
            "Bash(bash tools/harness.sh *)",
            "Read(/docs/**)",
            "Read(~/project/**)",
            "Edit(/docs/**)",
            "Write(/src/x.c)",
            "Edit(~/project/**)",
            // The host matches no write against a `Write(path)` rule other than `Write(*)`.
            "Write(//**)",
            "Write(~/**)",
            "Editor",
            "Bashful",
        ] {
            assert_eq!(broad_local_category(rule), None, "{rule}");
        }
        let local = json!({"permissions": {"allow": ["Bash(*)", "Bash(sh *)", "Read(~/**)", 7]}});
        assert_eq!(
            broad_local_allow_categories(&local),
            BTreeMap::from([("home-read", 1), ("shell", 2)])
        );
        assert!(broad_local_allow_categories(&Value::Null).is_empty());
    }

    #[test]
    fn wrappers_shells_by_path_and_own_home_folders_are_broad() {
        for rule in [
            "Bash(env *)",
            "Bash(env:*)",
            "Bash(env FOO=1 *)",
            "Bash(/usr/bin/env *)",
            "Bash(sudo *)",
            "Bash(sudo -u root *)",
            "Bash(xargs *)",
            "Bash(nice -n 5 *)",
            "Bash(timeout 10 *)",
            "Bash(command *)",
            "Bash(exec *)",
            "Bash(nohup *)",
            "Bash(/bin/bash *)",
            "Bash(bash -c *)",
            "Bash(sh -c:*)",
            "Bash(/bin/zsh -lc *)",
            "Bash(dash *)",
            "Bash(/usr/bin/git *)",
        ] {
            assert_eq!(broad_local_category(rule), Some("shell"), "{rule}");
        }
        for rule in [
            "Read(//Users/NAME/**)",
            "Read(//home/NAME/**)",
            "Read(//Users/*/**)",
        ] {
            assert_eq!(broad_local_category(rule), Some("home-read"), "{rule}");
        }
        for rule in ["Edit(//Users/NAME/**)", "Edit(//home/NAME/**)"] {
            assert_eq!(broad_local_category(rule), Some("edit"), "{rule}");
        }
        for rule in [
            "Bash(env FOO=1 make test)",
            "Bash(env FOO=1 make *)",
            "Bash(sudo make install)",
            "Bash(timeout 10 ctest *)",
            "Bash(bash tools/harness.sh *)",
            "Bash(/bin/bash tools/harness.sh *)",
            "Bash(environment *)",
            "Bash(envy *)",
            "Read(//Users/NAME/project/**)",
            "Read(//home/NAME/project/**)",
            "Edit(//Users/NAME/project/**)",
            "Write(//Users/NAME/**)",
        ] {
            assert_eq!(broad_local_category(rule), None, "{rule}");
        }
    }

    #[test]
    fn a_wrapper_is_judged_by_the_command_it_runs() {
        let cases = [
            // One fixed program behind a wrapper is narrow, whatever options the wrapper has.
            ("xargs -n1 echo *", false),
            ("env -i make *", false),
            ("sudo -E make *", false),
            ("timeout -s ls *", false),
            ("timeout 5 ls *", false),
            ("env FOO=1 make test", false),
            ("nice -n 5 make *", false),
            ("sudo -u build make *", false),
            ("env -u HOME make *", false),
            // A wrapper before the wildcard, or before a shell, runs anything.
            ("env *", true),
            ("sudo *", true),
            ("xargs *", true),
            ("sudo -u root *", true),
            ("/usr/bin/env bash -c *", true),
            ("sudo bash *", true),
            ("timeout 10 sh -c *", true),
            ("xargs sh -c *", true),
            ("/bin/bash *", true),
            ("bash -c *", true),
            ("nice bash *", true),
            ("env FOO=1 *", true),
            ("sudo env -i nice -n 5 /bin/zsh -lc *", true),
            // The program behind a wrapper is judged as it is without one.
            ("rm *", true),
            ("git *", true),
            ("make *", false),
            ("cmake *", false),
            ("sudo rm *", true),
            ("sudo git *", true),
            ("sudo make *", false),
            ("sudo cmake *", false),
            ("env -i rm *", true),
            ("env -i git *", true),
            ("env -i make *", false),
            ("env -i cmake *", false),
            ("sudo git status *", false),
            // A word that cannot be placed never produces a count.
            ("sudo --unknown-option *", false),
            ("sudo --unknown-option git *", false),
            ("sudo -u *", false),
            ("timeout -s KILL *", false),
            ("env -i*", false),
            ("bash -x script *", false),
        ];
        let wrong: Vec<String> = cases
            .iter()
            .filter(|(command, counted)| {
                let category = broad_local_category(&format!("Bash({command})"));
                assert_eq!(category.is_some(), runs_any_command(command), "{command}");
                (category == Some("shell")) != *counted
            })
            .map(|(command, counted)| {
                if *counted {
                    format!("Bash({command}): expected counted, was not counted")
                } else {
                    format!("Bash({command}): expected not counted, was counted")
                }
            })
            .collect();
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    #[test]
    fn missing_permission_rules_are_counted_per_kind_as_exact_strings() {
        let required: RequiredPermissions = serde_json::from_value(json!({
            "allow": ["Bash(bash tools/harness.sh *)"],
            "ask": ["Bash(git commit *)", "Bash(git * commit *)"],
            "deny": ["Read(/.env)"]
        }))
        .unwrap();
        let settings = json!({"permissions": {
            "allow": ["Bash(bash tools/harness.sh *)"],
            "ask": ["Bash(git commit  *)", "Bash(git * commit *)"],
            "deny": []
        }});
        assert_eq!(
            missing_permission_rules(&settings, &required),
            vec![
                json!({"kind": "ask", "count": 1}),
                json!({"kind": "deny", "count": 1})
            ]
        );
        assert!(missing_permission_rules(&settings, &RequiredPermissions::default()).is_empty());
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
    fn post_edit_matcher_covers_multiedit_and_notebookedit() {
        let post = |matcher: &str| json!([{"matcher": matcher, "hooks": [{"command": "bash \"x/tools/harness.sh\" hook post-edit"}]}]);
        let full = post("Edit|MultiEdit|Write|NotebookEdit");
        assert!(matcher_gaps(&settings(complete_pre(), full), &rules()).is_empty());
        let gaps = matcher_gaps(
            &settings(complete_pre(), post("Edit|MultiEdit|Write")),
            &rules(),
        );
        assert_eq!(gaps.len(), 1, "{gaps:?}");
        assert_eq!(gaps[0]["hook"], "hook post-edit");
        assert_eq!(gaps[0]["missing"], json!(["NotebookEdit"]));
    }

    /// A matcher that is empty, `*` or absent matches every tool, so it leaves no gap; a name in
    /// the settings that the policy does not require (`mcp__.*`) is none either.
    #[test]
    fn a_match_all_matcher_or_an_extra_name_leaves_no_gap() {
        for matcher in [
            json!(""),
            json!("*"),
            Value::Null,
            json!("Edit|MultiEdit|Write|NotebookEdit|Read|Bash|Agent|mcp__.*"),
        ] {
            let mut entry =
                json!({"hooks": [{"command": "bash \"x/tools/harness.sh\" hook pre-tool"}]});
            if !matcher.is_null() {
                entry["matcher"] = matcher.clone();
            }
            let pre = json!([complete_pre()[0].clone(), entry]);
            let gaps = matcher_gaps(&settings(pre, complete_post()), &rules());
            assert!(gaps.is_empty(), "{matcher}: {gaps:?}");
        }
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
