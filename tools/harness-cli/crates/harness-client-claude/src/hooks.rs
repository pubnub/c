//! Claude lifecycle protocol adapters and bounded edit feedback.
//!
//! Private runner implementation; invoked by CLI dispatch rather than a public library API.

use crate::*;

/// One status line for the most recently modified unarchived draft, with a re-approval request
/// for every unarchived draft that holds stale approvals. `None` when no unarchived draft exists.
fn draft_status_line(root: &Path) -> Option<String> {
    let open: Vec<_> = task::drafts(root)
        .into_iter()
        .filter(|draft| !draft.archived)
        .collect();
    let newest = open.iter().max_by_key(|draft| draft.modified)?;
    let state_of = |stage: &str| {
        newest
            .approvals
            .iter()
            .find(|(name, _)| *name == stage)
            .map_or("-", |(_, state)| match state {
                task::ApprovalState::Missing => "-",
                other => other.as_str(),
            })
    };
    let next = match newest.next_artifact {
        Some(name) if newest.artifact_exists => format!("{name} (exists)"),
        Some(name) => format!("{name} (missing)"),
        None => "none".to_owned(),
    };
    let mut line = format!(
        "Task {}: stage {}; next {}; approvals intent={} spec={} plan={}",
        newest.id,
        newest.stage,
        next,
        state_of("intent"),
        state_of("spec"),
        state_of("plan"),
    );
    for draft in &open {
        let stale: Vec<&str> = draft
            .approvals
            .iter()
            .skip_while(|(_, state)| *state != task::ApprovalState::Stale)
            .filter(|(_, state)| *state == task::ApprovalState::Stale)
            .map(|(name, _)| *name)
            .collect();
        if let Some(first) = stale.first() {
            line.push_str(&format!(
                ". Stale approvals in task {}: {}; ask the engineer to re-approve {} first.",
                draft.id,
                stale.join(", "),
                first
            ));
        }
    }
    Some(line)
}

/// Map a caller-supplied `agent_type` to the role name recorded in receipts: a configured role,
/// `unattributed` when empty or `other` when unknown.
fn reported_role<'a>(c: &Config, role: &'a str) -> &'a str {
    let known = c
        .hooks
        .editing_roles
        .iter()
        .chain(c.hooks.control_editing_roles.iter())
        .chain(c.hooks.known_roles.iter())
        .chain(c.hooks.test_editing_roles.iter())
        .chain(c.review_roles.values())
        .any(|r| r == role);
    if role.is_empty() {
        "unattributed"
    } else if known {
        role
    } else {
        "other"
    }
}

/// Final assistant text of a subagent transcript (JSON Lines), or `None` when it has none.
///
/// Only rows with `type == "assistant"` count (other row types such as request blobs also carry a
/// `message.role`). For each such row the text is the `input.message` of a `SubagentHandback`
/// tool call when present, otherwise the `text` blocks of `message.content` joined with a single
/// newline (a plain string `content` is used as is). The last row that yields non-blank text
/// wins; the text is returned exactly, without trimming.
fn transcript_final_text(raw: &str) -> Option<String> {
    let mut last = None;
    for row in raw
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
    {
        if row["type"] != "assistant" {
            continue;
        }
        let content = &row["message"]["content"];
        let candidate = if let Some(text) = content.as_str() {
            Some(text.to_owned())
        } else if let Some(blocks) = content.as_array() {
            let handback = blocks
                .iter()
                .rev()
                .find(|b| b["type"] == "tool_use" && b["name"] == "SubagentHandback")
                .and_then(|b| b["input"]["message"].as_str());
            match handback {
                Some(text) => Some(text.to_owned()),
                None => {
                    let texts: Vec<&str> = blocks
                        .iter()
                        .filter(|b| b["type"] == "text")
                        .filter_map(|b| b["text"].as_str())
                        .collect();
                    (!texts.is_empty()).then(|| texts.join("\n"))
                }
            }
        } else {
            None
        };
        if let Some(text) = candidate.filter(|text| !text.trim().is_empty()) {
            last = Some(text);
        }
    }
    last
}

/// Read one JSON hook event from standard input; reject missing or malformed JSON.
pub fn input() -> Result<Value> {
    let mut s = String::new();
    io::stdin().read_to_string(&mut s)?;
    Ok(serde_json::from_str(&s)?)
}
/// Target path of an edit tool call: `file_path` for Edit, Write and MultiEdit, `notebook_path` for
/// NotebookEdit. Empty when the event carries neither.
fn tool_path(data: &Value) -> &str {
    data["tool_input"]["file_path"]
        .as_str()
        .or_else(|| data["tool_input"]["notebook_path"].as_str())
        .unwrap_or("")
}

/// Handle a configured Claude lifecycle event and emit hook-protocol JSON when feedback is needed. Stop is a continuation reminder, not an absolute completion barrier.
///
/// # Parameters
/// - `root`: Repository root used to resolve paths and execute commands.
/// - `c`: Loaded repository policy.
/// - `event`: Hook name, or structured lifecycle event for telemetry.
pub fn hook(root: &Path, c: &Config, event: &str) -> Result<i32> {
    let data = input()?;
    // A repeated Stop must be allowed before any receipts or filesystem inspection.
    if event == "stop" && data["stop_hook_active"] == true {
        return Ok(0);
    }
    operations::activity(root, &format!("hook:{event}"), "received")?;
    match event {
        "session-start" | "prompt-start" | "start-record" => {
            if event != "session-start" || !session_marker(root, &data).exists() {
                checkpoint(root, c, &data)?;
            }
            if event == "prompt-start" {
                if let Some(line) = draft_status_line(root) {
                    println!(
                        "{}",
                        json!({"hookSpecificOutput":{"hookEventName":"UserPromptSubmit","additionalContext":line}})
                    );
                }
            }
            if event == "session-start" {
                let context = if c.hooks.shell_rules.is_empty() {
                    c.hooks.session_context.clone()
                } else {
                    format!("{}\n\n{}", c.hooks.session_context, c.hooks.shell_rules)
                };
                println!(
                    "{}",
                    json!({"hookSpecificOutput":{"hookEventName":"SessionStart","additionalContext":context}})
                );
            }
        }
        // Guidance only: a subagent starts with the shell rules; the hook cannot block it.
        "subagent-start" => {
            if !c.hooks.shell_rules.is_empty() {
                println!(
                    "{}",
                    json!({"hookSpecificOutput":{"hookEventName":"SubagentStart","additionalContext":c.hooks.shell_rules}})
                );
            }
        }
        "stop" => {
            let marker = session_marker(root, &data);
            let prior: Value = fs::read(&marker)
                .ok()
                .and_then(|b| serde_json::from_slice(&b).ok())
                .unwrap_or(json!({}));
            // A stage that advanced this turn without its next artifact ends the turn once. This
            // runs before the approval-only early return below and shares its `prompted` budget.
            if prior["prompted"] != true {
                if let Some(reason) = stalled_advance(root, &prior["drafts"]) {
                    let mut prior = prior;
                    prior["prompted"] = json!(true);
                    write_json(&marker, &prior)?;
                    println!("{}", json!({"decision":"block","reason":reason}));
                    return Ok(0);
                }
            }
            // A dirty checkout or old active task is not evidence of work in this turn.
            // Without a baseline, observation is unavailable; explicit complete stays strict.
            if prior["start"].as_str().is_none() {
                println!(
                    "{}",
                    json!({"systemMessage":"Harness turn baseline unavailable; automatic completion reminder skipped. Run explicit verification/complete for implementation work; this is not verification success."})
                );
                return Ok(0);
            }
            let current = completion_input_fingerprint(root, c)?;
            let task = task_activation(root)?;
            if prior["start"] == current && prior["task"] == task {
                return Ok(0);
            }
            if if c.hooks.require_task {
                task::completion(root, c).is_ok_and(|v| v["complete"] == true)
            } else {
                fresh(root, c, &c.completion_profile, None, false)?
            } {
                return Ok(0);
            }
            // At most one reminder per user turn, even when work continues to change.
            if prior["prompted"] == true {
                return Ok(0);
            }
            let mut prior = prior;
            prior["prompted"] = json!(true);
            write_json(&marker, &prior)?;
            if c.hooks.require_task {
                let result = task::completion(root, c).unwrap_or_else(
                    |error| json!({"complete":false,"missing":[error.to_string()]}),
                );
                println!(
                    "{}",
                    json!({"decision":"block","reason":format!("Task completion evidence is incomplete: {}. Use {launcher} complete. Resolve evidence gaps or report blocked work honestly; a green phase alone is insufficient.",result["missing"],launcher=harness_core::cli::launcher_label())})
                );
                return Ok(0);
            }
            println!(
                "{}",
                json!({"decision":"block","reason":format!("Current changes lack fresh completion evidence. Run {} verify --profile {}. If blocked by environment, report that limitation and do not claim verified completion.",if c.hooks.verification_command.is_empty(){"harness"}else{&c.hooks.verification_command}, c.completion_profile)})
            );
        }
        "session-end" => telemetry::record(root, &data)?,
        // Binds a subagent's final text to its role. The text comes from the subagent's own
        // transcript (a handback tool call leaves `last_assistant_message` empty), is stored
        // under the shared review store and is referenced by its digest in the receipt.
        "subagent-stop" => {
            let reported = reported_role(c, data["agent_type"].as_str().unwrap_or(""));
            let agent_id = data["agent_id"].as_str().unwrap_or("");
            let from_transcript = data["agent_transcript_path"]
                .as_str()
                .filter(|path| !path.is_empty())
                .and_then(|path| fs::read_to_string(path).ok())
                .and_then(|raw| transcript_final_text(&raw));
            let (source, text) = match from_transcript {
                Some(text) => ("transcript", text),
                None => match data["last_assistant_message"].as_str() {
                    Some(text) if !text.is_empty() => ("last_assistant_message", text.to_owned()),
                    _ => ("empty", String::new()),
                },
            };
            // An unsafe or missing agent_id cannot name a file, so nothing is stored and the
            // receipt is recorded as empty: it can never satisfy task-review.
            let text_path = operations::reviewer_text_path(agent_id).filter(|_| source != "empty");
            let source = if text_path.is_none() { "empty" } else { source };
            if let Some(path) = &text_path {
                // Write-then-rename so a reader never sees a partly written final text.
                let file = operations::shared_dir(root).join(path);
                if let Some(parent) = file.parent() {
                    fs::create_dir_all(parent)?;
                }
                let tmp = PathBuf::from(format!("{}.tmp", file.display()));
                fs::write(&tmp, text.as_bytes())?;
                fs::rename(&tmp, &file)?;
            }
            let text = if text_path.is_some() {
                text
            } else {
                String::new()
            };
            operations::shared_receipt(
                root,
                &format!("hook-stop:{reported}"),
                "reported",
                json!({"agent_id":agent_id,"message_sha256":lower_hex(Sha256::digest(text.as_bytes())),"text_path":text_path,"source":source}),
            )?;
        }
        "pre-tool" => {
            let tool = data["tool_name"].as_str().unwrap_or("");
            let file = tool_path(&data);
            let role = data["agent_type"].as_str().unwrap_or("");
            let reported = reported_role(c, role);
            operations::activity(root, &format!("hook-role:{reported}"), "reported")?;
            // Reviewer-role receipts also go to the shared store that `task-review` reads, so a
            // reviewer's tool use is visible from every worktree of this repository.
            if c.review_roles.values().any(|role| role == reported) {
                operations::shared_receipt(
                    root,
                    &format!("hook-role:{reported}"),
                    "reported",
                    json!({}),
                )?;
            }
            if tool == "Bash" {
                if c.hooks.test_editing_roles.iter().any(|name| name == role) {
                    deny_rule(root, "test-write-scope", tool, "The tests role has no shell access. Ask the coordinator to run the harness.");
                    return Ok(0);
                }
                // Every role, subagents included: the CLI is the only sanctioned route to
                // build, test, format and lint tools. Commands the harness spawns never pass here.
                if let Some(reason) = crate::command_policy::tool_reason_with(
                    data["tool_input"]["command"].as_str().unwrap_or(""),
                    &c.hooks.tool_guard,
                    &|cond| crate::extensions::condition_holds(root, cond),
                )? {
                    deny_rule(root, "tool-guard", tool, &reason);
                    return Ok(0);
                }
                if let Some(reason) = crate::command_policy::protected_bash_reason(
                    data["tool_input"]["command"].as_str().unwrap_or(""),
                    &c.hooks.protected_bash_paths,
                )? {
                    deny_rule(root, "protected-read", tool, &reason);
                    return Ok(0);
                }
                if let Some((rule, reason)) = crate::command_policy::harness_output_denial_in(
                    data["tool_input"]["command"].as_str().unwrap_or(""),
                    &crate::command_policy::RuntimeDir::new(
                        root,
                        &harness_core::state::directory(root),
                    ),
                )? {
                    deny_rule(root, rule, tool, &reason);
                    return Ok(0);
                }
                if let Some(reason) = shell_reason(
                    root,
                    c,
                    data["tool_input"]["command"].as_str().unwrap_or(""),
                )? {
                    deny_rule(root, "shell", tool, reason);
                }
                return Ok(0);
            }
            if matches!(tool, "Agent" | "Task") {
                if let Some(reason) = dispatch_gate_reason(root, c, &data["tool_input"]) {
                    deny_rule(root, "contract-gate", tool, &reason);
                    return Ok(0);
                }
                if let Some(guard) = &c.hooks.agent_model_guard {
                    agent_model_check(root, guard, &data["tool_input"]);
                }
                return Ok(0);
            }
            if tool == "Read" {
                if data["tool_input"]["limit"].is_null() && !file.is_empty() {
                    if let Ok(meta) = fs::metadata(file) {
                        if meta.len() > 65536 {
                            println!(
                                "{}",
                                json!({"hookSpecificOutput":{"hookEventName":"PreToolUse","additionalContext":"Large file: use bounded reads or search for the relevant symbol. Logs remain available for investigation."}})
                            );
                        }
                    }
                }
                return Ok(0);
            }
            if file.is_empty() {
                return Ok(0);
            }
            let path = PathBuf::from(file);
            let path = if path.is_absolute() {
                path
            } else {
                root.join(path)
            };
            let lexical = path.strip_prefix(root).ok();
            // macOS /var aliases and symlinked checkouts need the same root spelling.
            // Keep the lexical check too: resolving aliases must not weaken protected writes.
            let normalized = normalized_parent(&path)?;
            let protected = lexical.is_some_and(|p| protected_source(p, c))
                || normalized
                    .strip_prefix(root)
                    .ok()
                    .is_some_and(|p| protected_source(p, c));
            if control_source(&path, root, c)?
                && !c.hooks.control_editing_roles.iter().any(|r| r == role)
            {
                deny_rule(root, "control-path", tool, "Harness control files require coordinator/architect maintenance; fast workers cannot change their own policy");
                return Ok(0);
            }
            if c.hooks.contract_gate.is_some() && waiver_record_path(&path, root)? {
                deny_rule(
                    root,
                    "waiver-record",
                    tool,
                    "Waiver records are written only by task-waive on the engineer's decision",
                );
                return Ok(0);
            }
            if metadata_path(&path, root)? {
                // Task drafts live in the Git directory (`<git-dir>/harness/tasks`); the
                // coordinator and the task editing roles may write them, nothing else there.
                let task_role = role.is_empty()
                    || c.hooks.editing_roles.iter().any(|r| r == role)
                    || c.hooks.test_editing_roles.iter().any(|r| r == role);
                if task_role && task_draft_path(&path, root)? {
                    return Ok(0);
                }
                deny_rule(
                    root,
                    "git-metadata",
                    tool,
                    "Direct writes to Git metadata are not allowed through agent editing tools",
                );
                return Ok(0);
            }
            let tests_role = c.hooks.test_editing_roles.iter().any(|name| name == role);
            let tests_allowed = tests_role
                && lexical.is_some_and(test_source)
                && normalized.strip_prefix(root).ok().is_some_and(test_source)
                && !fs::symlink_metadata(&path).is_ok_and(|meta| meta.file_type().is_symlink());
            if tests_role && !tests_allowed {
                deny_rule(root, "test-write-scope", tool, "The tests role can edit test sources only. Ask the coordinator to change shared support, registration or production code.");
                return Ok(0);
            }
            if protected && !tests_allowed && !c.hooks.editing_roles.iter().any(|r| r == role) {
                record_decision(root, "protected-route", tool);
                println!(
                    "{}",
                    json!({"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"Repository policy routes protected writes through configured editing agents. Delegate the edit; do not bypass through Bash. Check agent_type support in the installed client."}})
                );
                return Ok(0);
            }
            if protected && matches!(tool, "Edit" | "Write" | "MultiEdit" | "NotebookEdit") {
                if let Some(reason) = edit_gate_reason(root, c, role, &path)? {
                    deny_rule(root, "contract-gate", tool, &reason);
                    return Ok(0);
                }
            }
            // Keep a byte-exact copy of every protected or control file before an edit tool changes
            // it, and refuse a whole-file Write that would drop much of uncommitted work.
            if (protected || control_source(&path, root, c)?)
                && matches!(tool, "Edit" | "Write" | "MultiEdit" | "NotebookEdit")
            {
                if let Ok(actual) = fs::canonicalize(&path) {
                    if let Ok(rel) = actual.strip_prefix(root) {
                        let _ = safeguard::backup_before_edit(root, c, rel, &actual);
                        if tool == "Write" {
                            let content = data["tool_input"]["content"].as_str().unwrap_or("");
                            if let Some(reason) =
                                safeguard::write_shrink_reason(root, c, rel, &actual, content)
                            {
                                deny_rule(root, "write-shrink", tool, &reason);
                                return Ok(0);
                            }
                        }
                    }
                }
            }
            if protected && c.hooks.snapshot_role.as_deref() == Some(role) {
                let actual = fs::canonicalize(&path)?;
                if !actual.starts_with(root) {
                    return Err("snapshot path escapes repository".into());
                }
                let key = format!(
                    "{}:{}",
                    data["session_id"].as_str().unwrap_or("unknown"),
                    data["agent_id"].as_str().unwrap_or("unknown")
                );
                let group = harness_core::state::directory(root)
                    .join("edits")
                    .join(lower_hex(Sha256::digest(key.as_bytes())));
                fs::create_dir_all(&group)?;
                let previous = fs::read_to_string(group.join("current")).unwrap_or_default();
                let valid = !previous.is_empty()
                    && previous
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '-');
                let dir = if valid && !group.join(&previous).join(".verified").exists() {
                    group.join(&previous)
                } else {
                    let name = format!(
                        "batch-{}",
                        SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
                    );
                    fs::write(group.join("current"), &name)?;
                    group.join(name)
                };
                let rel = actual.strip_prefix(root)?;
                let target = dir.join(rel);
                fs::create_dir_all(target.parent().ok_or("invalid snapshot path")?)?;
                use std::io::Write;
                match OpenOptions::new().write(true).create_new(true).open(target) {
                    Ok(mut f) => f.write_all(&fs::read(actual)?)?,
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(error) => return Err(error.into()),
                }
                println!(
                    "{}",
                    json!({"hookSpecificOutput":{"hookEventName":"PreToolUse","additionalContext":format!("Comment-edit baseline directory: {}. Verify with --before-dir before reporting.",dir.display())}})
                );
            }
        }
        "post-edit" => {
            let file = tool_path(&data);
            if file.is_empty() {
                return Ok(0);
            }
            let path = PathBuf::from(file);
            let path = if path.is_absolute() {
                path
            } else {
                root.join(path)
            };
            // Repository post-edit checks do not own external scratch files, even if deleted.
            if !path.starts_with(root)
                && relative_forms(&path, root).map_or(true, |forms| forms.is_empty())
            {
                return Ok(0);
            }
            let path = fs::canonicalize(path)?;
            if !path.starts_with(root) {
                return Ok(0);
            }
            let name = path.to_string_lossy();
            let basename = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
            let run = harness_core::state::directory(root)
                .join("edit-calls")
                .join(format!(
                    "edit-{}-{}",
                    SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos(),
                    std::process::id()
                ));
            let mut feedback = vec![];
            // Large-deletion tripwire: compare with the backup taken just before this edit.
            if let Ok(rel) = path.strip_prefix(root) {
                if protected_source(rel, c) || control_source(&path, root, c)? {
                    if let Some(warning) = safeguard::shrink_warning(root, c, rel, &path) {
                        operations::activity(root, "edit-large-deletion", "warned")?;
                        feedback.push(warning);
                    }
                }
            }
            for (i, action) in c.hooks.edit_actions.iter().enumerate() {
                if !action.suffixes.iter().any(|suffix| name.ends_with(suffix))
                    && !action.names.iter().any(|n| n == basename)
                {
                    continue;
                }
                fs::create_dir_all(&run)?;
                let stage = Stage {
                    description: None,
                    argv: action
                        .argv
                        .iter()
                        .map(|a| a.replace("{file}", &name))
                        .collect(),
                    needs: vec![],
                    timeout_seconds: action.timeout_seconds,
                    require_env: vec![],
                    env: BTreeMap::new(),
                    coverage: vec![],
                    report: None,
                    collect: vec![],
                };
                if stage.argv.is_empty() {
                    return Err("empty edit action argv".into());
                }
                let result = process::run(&format!("action-{i}"), &stage, root, &run, 1);
                if !result.non_failing() {
                    feedback.push(format!(
                        "Edit check {}: {}. Logs: {} / {}",
                        i, result.status, result.stdout, result.stderr
                    ));
                    feedback.extend(result.diagnostics);
                }
            }
            if !feedback.is_empty() {
                println!(
                    "{}",
                    json!({"hookSpecificOutput":{"hookEventName":"PostToolUse","additionalContext":feedback.join("\n").chars().take(6000).collect::<String>()}})
                );
            }
        }
        _ => return Err("unknown hook event".into()),
    }
    Ok(0)
}

/// Locate this session's current turn checkpoint without storing prompt text or raw IDs.
fn session_marker(root: &Path, data: &Value) -> PathBuf {
    harness_core::state::directory(root)
        .join("sessions")
        .join(lower_hex(Sha256::digest(
            data["session_id"].as_str().unwrap_or("unknown").as_bytes(),
        )))
}

/// Observe explicit task activation, independently of SDK source edits.
/// `task-open` writes a new activation ID even when selecting the same contract again.
fn task_activation(root: &Path) -> Result<Value> {
    match fs::read(harness_core::state::directory(root).join("active-task.json")) {
        Ok(bytes) => Ok(json!(lower_hex(Sha256::digest(bytes)))),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Value::Null),
        Err(error) => Err(error.into()),
    }
}

/// Hash task-required implementation inputs; documentation-only work does not demand SDK reviews.
/// Generic profile-only repositories retain their configured whole-tree fingerprint behavior.
fn completion_input_fingerprint(root: &Path, c: &Config) -> Result<Value> {
    if !c.hooks.require_task {
        return Ok(json!(fingerprint(root, c)?));
    }
    let mut names = paths(git(
        root,
        &[
            "ls-files",
            "--cached",
            "--others",
            "--exclude-standard",
            "-z",
        ],
    )?);
    names.sort();
    names.dedup();
    let mut hash = Sha256::new();
    for name in names
        .into_iter()
        .filter(|n| !ignored(n) && protected_source(Path::new(n), c))
    {
        hash.update((name.len() as u64).to_le_bytes());
        hash.update(name.as_bytes());
        match fs::read(root.join(&name)) {
            Ok(bytes) => {
                hash.update([1]);
                hash.update(Sha256::digest(bytes));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => hash.update([0]),
            Err(error) => return Err(error.into()),
        }
    }
    Ok(json!(lower_hex(hash.finalize())))
}

/// Reset the baseline for a new user prompt; continuations do not reset the reminder budget.
/// SessionStart/start-record remain compatibility fallbacks when UserPromptSubmit is unavailable.
fn checkpoint(root: &Path, c: &Config, data: &Value) -> Result<()> {
    write_json(
        &session_marker(root, data),
        &json!({
            "start":completion_input_fingerprint(root, c)?,
            "task":task_activation(root)?,
            "drafts":draft_snapshot(root),
            "prompted":false
        }),
    )
}

/// Workflow stages in approval order; a higher index is a later stage.
fn stage_rank(stage: &str) -> Option<usize> {
    ["intent", "spec", "plan", "ready"]
        .iter()
        .position(|name| *name == stage)
}

/// Content digest of a stage document in a draft folder; `Null` when it cannot be read.
fn document_digest(dir: &Path, name: &str) -> Value {
    fs::read(dir.join(name)).map_or(Value::Null, |bytes| json!(lower_hex(Sha256::digest(bytes))))
}

/// Stage and stage-document digests of every unarchived draft, keyed by task id.
fn draft_snapshot(root: &Path) -> Value {
    let tasks = harness_core::state::directory(root).join("tasks");
    let mut snapshot = serde_json::Map::new();
    for draft in task::drafts(root).into_iter().filter(|d| !d.archived) {
        let dir = tasks.join(&draft.id);
        snapshot.insert(
            draft.id,
            json!({
                "stage": draft.stage,
                "digests": {
                    "intent.md": document_digest(&dir, "intent.md"),
                    "spec.md": document_digest(&dir, "spec.md"),
                    "plan.md": document_digest(&dir, "plan.md"),
                },
            }),
        );
    }
    Value::Object(snapshot)
}

/// Block reason for drafts whose stage advanced since `snapshot` while the next artifact is
/// missing or unchanged since the approval. Regressions, new drafts, drafts that reached `ready`
/// and archived drafts never count; a marker without a snapshot skips the check.
fn stalled_advance(root: &Path, snapshot: &Value) -> Option<String> {
    let snapshot = snapshot.as_object()?;
    let tasks = harness_core::state::directory(root).join("tasks");
    let reasons: Vec<String> = task::drafts(root)
        .into_iter()
        .filter(|draft| !draft.archived)
        .filter_map(|draft| {
            let before = snapshot.get(&draft.id)?;
            let was = stage_rank(before["stage"].as_str()?)?;
            let now = stage_rank(draft.stage)?;
            let artifact = draft.next_artifact?;
            if now <= was {
                return None;
            }
            let digest = document_digest(&tasks.join(&draft.id), artifact);
            let problem = if !draft.artifact_exists {
                "is missing. Write it now"
            } else if digest == before["digests"][artifact] {
                "is unchanged since the approval. Update it now"
            } else {
                return None;
            };
            Some(format!(
                "Task {} advanced to {}; {artifact} {problem} and present it, or report BLOCKED with the reason.",
                draft.id, draft.stage
            ))
        })
        .collect();
    (!reasons.is_empty()).then(|| reasons.join(" "))
}

/// Resolve existing parent aliases while preserving a possibly new file or directory suffix.
/// The final file is not followed here: routing precedes the snapshot's canonical escape check.
fn normalized_parent(path: &Path) -> Result<PathBuf> {
    let mut ancestor = path.parent().ok_or("edit path has no parent")?;
    let mut suffix = vec![path.file_name().ok_or("edit path has no filename")?];
    loop {
        match fs::canonicalize(ancestor) {
            Ok(mut canonical) => {
                for component in suffix.into_iter().rev() {
                    canonical.push(component);
                }
                return Ok(canonical);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                suffix.push(
                    ancestor
                        .file_name()
                        .ok_or("edit path has no existing ancestor")?,
                );
                ancestor = ancestor
                    .parent()
                    .ok_or("edit path has no existing ancestor")?;
            }
            Err(error) => return Err(error.into()),
        }
    }
}

/// Roles allowed to repair a broken policy, read from the raw file. The policy cannot be loaded
/// here, so only a tolerant JSON read is possible; a missing or unparsable file grants no role.
fn raw_repair_roles(root: &Path) -> Vec<String> {
    let Ok(text) = fs::read_to_string(harness_core::config::policy_path(root)) else {
        return Vec::new();
    };
    serde_json::from_str::<Value>(&text)
        .ok()
        .and_then(|v| v["hooks"]["repair_roles"].as_array().cloned())
        .map(|roles| {
            roles
                .iter()
                .filter_map(|r| r.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

/// True only for `bash tools/harness.sh bootstrap|self-check` followed by plain `--option` words.
/// Any shell metacharacter, quote, second command or non-option argument makes it false.
fn repair_launcher_call(command: &str) -> bool {
    let words: Vec<&str> = command.split_whitespace().collect();
    if words.len() < 3 || words[0] != "bash" || words[1] != "tools/harness.sh" {
        return false;
    }
    if !matches!(words[2], "bootstrap" | "self-check") {
        return false;
    }
    let plain = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';
    words[3..]
        .iter()
        .all(|w| w.starts_with("--") && w.chars().all(plain))
}

/// Handle a hook event when the policy file exists but cannot be loaded.
///
/// Routing needs the policy, so a broken file must not lock out the edit that repairs it. In the
/// main conversation or the main code generator only, reads and edits beneath `tools/harness/`
/// stay allowed; `bash tools/harness.sh bootstrap` and `self-check` stay allowed for every role;
/// every other PreToolUse request is denied with the load error. Other lifecycle
/// events report the problem without blocking. This is not verification success.
///
/// # Parameters
/// - `root`: Canonical repository root used to resolve paths.
/// - `event`: Hook name from the command line.
/// - `error`: Policy load error text.
pub fn degraded(root: &Path, event: &str, error: &str) -> Result<i32> {
    let mut raw = String::new();
    let _ = io::stdin().read_to_string(&mut raw);
    let data: Value = serde_json::from_str(&raw).unwrap_or(Value::Null);
    let notice = format!(
        "Harness policy is invalid and routing is unavailable: {error}. Repair tools/harness/ and run self-check; this is not verification success."
    );
    match event {
        "pre-tool" => {
            let tool = data["tool_name"].as_str().unwrap_or("");
            let file = tool_path(&data);
            let role = data["agent_type"].as_str().unwrap_or("");
            let mut repair = false;
            // The two launcher calls that fix a broken install stay reachable for every role, or an
            // agent that added a policy key before rebuilding the runner could not run `bootstrap`.
            if tool == "Bash"
                && repair_launcher_call(data["tool_input"]["command"].as_str().unwrap_or(""))
            {
                println!(
                    "{}",
                    json!({"hookSpecificOutput":{"hookEventName":"PreToolUse","additionalContext":notice}})
                );
                return Ok(0);
            }
            if matches!(tool, "Read" | "Edit" | "Write")
                && (role.is_empty() || raw_repair_roles(root).iter().any(|r| r == role))
                && !file.is_empty()
            {
                let path = PathBuf::from(file);
                let path = if path.is_absolute() {
                    path
                } else {
                    root.join(path)
                };
                let forms = relative_forms(&path, root)?;
                repair = !forms.is_empty() && forms.iter().all(|p| p.starts_with("tools/harness"));
            }
            if repair {
                println!(
                    "{}",
                    json!({"hookSpecificOutput":{"hookEventName":"PreToolUse","additionalContext":notice}})
                );
            } else {
                deny(&format!(
                    "{notice} Until the policy loads, only reads and edits under tools/harness/, `bash tools/harness.sh bootstrap` and `bash tools/harness.sh self-check` are allowed."
                ));
            }
        }
        "session-start" => println!(
            "{}",
            json!({"hookSpecificOutput":{"hookEventName":"SessionStart","additionalContext":notice}})
        ),
        "post-edit" => println!(
            "{}",
            json!({"hookSpecificOutput":{"hookEventName":"PostToolUse","additionalContext":notice}})
        ),
        "stop" => println!("{}", json!({"systemMessage":notice})),
        "prompt-start" | "start-record" | "session-end" | "subagent-start" | "subagent-stop" => {}
        _ => return Err("unknown hook event".into()),
    }
    Ok(0)
}

/// Extract the `model:` value from the leading `---` frontmatter block of an agent definition.
/// Quotes and a trailing ` #` comment are stripped; body text after the block is ignored.
fn frontmatter_model(text: &str) -> Option<String> {
    let mut lines = text.lines();
    if lines.next()?.trim_end() != "---" {
        return None;
    }
    for line in lines {
        if line.trim_end() == "---" {
            return None;
        }
        if let Some(rest) = line.strip_prefix("model:") {
            let value = rest.split(" #").next().unwrap_or("");
            let value = value
                .trim()
                .trim_matches(|ch| ch == '"' || ch == '\'')
                .trim();
            return (!value.is_empty()).then(|| value.to_string());
        }
    }
    None
}

/// Deny an Agent dispatch whose `model` differs from the model pinned in the agent definition.
/// Fails open: an unreadable definition only produces a passive warning. Unpinned, unknown and
/// namespaced (plugin) agent types are never restricted.
fn agent_model_check(root: &Path, guard: &AgentModelGuard, input: &Value) {
    let kind = input["subagent_type"].as_str().unwrap_or("");
    let requested = input["model"].as_str().unwrap_or("").trim();
    // Only plain definition names map to a file; this also keeps `..` and `:` out of the path.
    if requested.is_empty()
        || kind.is_empty()
        || !kind
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_')
    {
        return;
    }
    let path = root.join(&guard.agents_dir).join(format!("{kind}.md"));
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return,
        Err(error) => {
            println!(
                "{}",
                json!({"hookSpecificOutput":{"hookEventName":"PreToolUse","additionalContext":format!("Agent model guard skipped: cannot read definition of '{kind}' ({error}). This is not an approval of the override.")}})
            );
            return;
        }
    };
    let Some(pinned) = frontmatter_model(&text) else {
        return;
    };
    if pinned.eq_ignore_ascii_case(requested) {
        return;
    }
    deny_rule(root, "agent-model", "Agent", &format!(
        "Agent '{kind}' pins model '{pinned}' in its definition; the override '{requested}' is rejected. Omit `model` to use the pinned model, or ask the maintainer for an explicit decision."
    ));
}

/// Receipt for a pre-tool denial: `decision` and the `rule` that fired, so denial counts can be
/// measured from `activity`. Never records the command text or the denial explanation.
fn record_decision(root: &Path, rule: &str, tool: &str) {
    let _ = operations::activity_with(
        root,
        "hook-decision",
        "pre-tool",
        json!({"decision":"deny","rule":rule,"tool":tool}),
    );
}

/// Record the decision, then emit the native PreToolUse denial.
fn deny_rule(root: &Path, rule: &str, tool: &str, reason: &str) {
    record_decision(root, rule, tool);
    deny(reason);
}

/// Emit a native PreToolUse denial; explanations contain no command text or credential values.
fn deny(reason: &str) {
    println!(
        "{}",
        json!({"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":reason}})
    );
}

/// Check lexical and canonical parent paths so alias resolution cannot weaken routing.
fn relative_forms(path: &Path, root: &Path) -> Result<Vec<PathBuf>> {
    let mut forms = vec![];
    for candidate in [path.to_path_buf(), normalized_parent(path)?] {
        if let Ok(p) = candidate.strip_prefix(root) {
            forms.push(p.to_path_buf());
        }
    }
    Ok(forms)
}
fn control_source(path: &Path, root: &Path, c: &Config) -> Result<bool> {
    Ok(relative_forms(path, root)?.iter().any(|p| {
        let p = p.to_string_lossy().replace('\\', "/");
        c.hooks.control_paths.iter().any(|n| {
            p == *n
                || (n.ends_with('/')
                    && (p.starts_with(n) || p.trim_end_matches('/') == n.trim_end_matches('/')))
        })
    }))
}
/// Test whether a path is an SDK source or lies under a protected prefix.
fn sdk_source_path(path: &Path, root: &Path, c: &Config) -> Result<bool> {
    Ok(relative_forms(path, root)?.iter().any(|p| {
        let n = p.to_string_lossy().replace('\\', "/");
        protected_source(p, c)
            || c.hooks.protected_prefixes.iter().any(|prefix| {
                n.trim_end_matches('/') == prefix.trim_end_matches('/') || n.starts_with(prefix)
            })
    }))
}
/// Test whether a directory pathspec contains a control or SDK source path, so restoring it
/// would overwrite protected files. The repository root covers everything.
fn covers_protected(path: &Path, root: &Path, c: &Config) -> Result<bool> {
    Ok(relative_forms(path, root)?.iter().any(|p| {
        let n = p.to_string_lossy().replace('\\', "/");
        let n = n.trim_matches('/');
        n.is_empty()
            || n == "."
            || c.hooks
                .control_paths
                .iter()
                .chain(c.hooks.protected_prefixes.iter())
                .any(|inner| inner.starts_with(&format!("{n}/")))
    }))
}
const PATCH_WRITES: &str =
    "Patch application writes files; use Edit or Write. git apply is denied for every role.";
const TREE_REWRITES: &str = "This Git command rewrites working-tree files (reset --hard, clean -f, merge, cherry-pick, revert, read-tree -u, checkout-index, or mv of SDK or control paths); use Edit or Write. It is denied for every role.";
const TREE_RESTORE_WRITES: &str = "Restoring tracked paths overwrites files; use Edit or Write. git checkout/restore of SDK sources or control paths is denied for every role.";
/// Classify Git commands that overwrite working-tree files: patch application and stash
/// replay are always denied, path restores only when they name (or cover) SDK or control paths.
/// Dry-run apply flags (`--check`, `--stat`, `--numstat`, `--summary`) write nothing.
fn git_tree_write(
    root: &Path,
    c: &Config,
    cwd: Option<&Path>,
    argv: &[String],
) -> Result<Option<&'static str>> {
    let mut i = 1;
    while let Some(a) = argv.get(i) {
        if matches!(
            a.as_str(),
            "-C" | "-c" | "--git-dir" | "--work-tree" | "--config-env"
        ) {
            i += 2;
        } else if a.starts_with('-') {
            i += 1;
        } else {
            break;
        }
    }
    let Some(action) = argv.get(i).map(String::as_str) else {
        return Ok(None);
    };
    let args = &argv[(i + 1).min(argv.len())..];
    let has = |flag: &str| args.iter().any(|a| a == flag);
    match action {
        "apply" => {
            let dry_run = has("--check") || has("--stat") || has("--numstat") || has("--summary");
            return Ok((!dry_run || has("--apply")).then_some(PATCH_WRITES));
        }
        "am" => return Ok(Some(PATCH_WRITES)),
        "stash" => {
            return Ok(
                matches!(args.first().map(String::as_str), Some("pop" | "apply"))
                    .then_some(PATCH_WRITES),
            );
        }
        "reset" => {
            return Ok((has("--hard") || has("--merge") || has("--keep")).then_some(TREE_REWRITES));
        }
        "clean" => {
            let short = |flag: char| {
                args.iter()
                    .any(|a| a.starts_with('-') && !a.starts_with("--") && a[1..].contains(flag))
            };
            let forced = has("--force") || short('f');
            let dry = has("--dry-run") || short('n');
            return Ok((forced && !dry).then_some(TREE_REWRITES));
        }
        "merge" | "cherry-pick" | "revert" => return Ok(Some(TREE_REWRITES)),
        "read-tree" => {
            let updates = args
                .iter()
                .any(|a| a.starts_with('-') && !a.starts_with("--") && a[1..].contains('u'));
            return Ok((updates && !has("--dry-run")).then_some(TREE_REWRITES));
        }
        "mv" | "checkout-index" => {
            if action == "checkout-index" {
                if args.iter().any(|a| a.starts_with("--prefix")) {
                    return Ok(None);
                }
                if has("-a") || has("--all") {
                    return Ok(Some(TREE_REWRITES));
                }
            }
            for spec in args.iter().filter(|a| !a.starts_with('-')) {
                let path = if Path::new(spec).is_absolute() {
                    PathBuf::from(spec)
                } else if let Some(cwd) = cwd {
                    cwd.join(spec)
                } else {
                    return Ok(Some(TREE_REWRITES));
                };
                if control_source(&path, root, c)?
                    || sdk_source_path(&path, root, c)?
                    || covers_protected(&path, root, c)?
                {
                    return Ok(Some(TREE_REWRITES));
                }
            }
            return Ok(None);
        }
        "restore" | "checkout" => {}
        _ => return Ok(None),
    }
    if args
        .iter()
        .any(|a| a == "--pathspec-from-file" || a.starts_with("--pathspec-from-file="))
    {
        return Ok(Some(TREE_RESTORE_WRITES));
    }
    let dashdash = args.iter().position(|a| a == "--");
    let mut specs: Vec<&String> = vec![];
    if action == "checkout" {
        match dashdash {
            Some(p) => specs.extend(&args[p + 1..]),
            None => specs.extend(
                args.iter()
                    .filter(|a| !a.starts_with('-'))
                    .filter(|a| cwd.is_some_and(|d| d.join(a).exists())),
            ),
        }
        if dashdash.is_some() && specs.is_empty() {
            return Ok(Some(TREE_RESTORE_WRITES));
        }
    } else {
        let worktree = args.iter().any(|a| {
            a == "--worktree" || (a.starts_with('-') && !a.starts_with("--") && a.contains('W'))
        });
        let staged = args.iter().any(|a| {
            a == "--staged" || (a.starts_with('-') && !a.starts_with("--") && a.contains('S'))
        });
        if staged && !worktree {
            return Ok(None);
        }
        let mut j = 0;
        while j < args.len() {
            let a = &args[j];
            if a == "--" {
                specs.extend(&args[j + 1..]);
                break;
            }
            if a == "-s" || a == "--source" {
                j += 2;
                continue;
            }
            if !a.starts_with('-') {
                specs.push(a);
            }
            j += 1;
        }
        if specs.is_empty() {
            return Ok(Some(TREE_RESTORE_WRITES));
        }
    }
    for spec in specs {
        let literal = spec.trim_start_matches(":(top)");
        if literal.starts_with(':') || literal.contains(['*', '?', '[']) {
            return Ok(Some(TREE_RESTORE_WRITES));
        }
        let path = if Path::new(literal).is_absolute() {
            PathBuf::from(literal)
        } else if let Some(cwd) = cwd {
            cwd.join(literal)
        } else {
            return Ok(Some(TREE_RESTORE_WRITES));
        };
        if control_source(&path, root, c)?
            || sdk_source_path(&path, root, c)?
            || covers_protected(&path, root, c)?
        {
            return Ok(Some(TREE_RESTORE_WRITES));
        }
    }
    Ok(None)
}
fn test_source(path: &Path) -> bool {
    path.starts_with("tests")
        && !path.starts_with("tests/support")
        && !path.starts_with("tests/ci")
        && matches!(
            path.extension().and_then(|extension| extension.to_str()),
            Some("c" | "h" | "cpp" | "cc" | "cxx" | "hpp" | "hh" | "hxx")
        )
}

fn metadata_path(path: &Path, root: &Path) -> Result<bool> {
    Ok(relative_forms(path, root)?.iter().any(|p| {
        p.components()
            .next()
            .is_some_and(|n| n.as_os_str() == ".git")
    }))
}

/// Whether `path` is a file below the harness runtime directories of the Git directory
/// (`.git/harness/` or `.git/harness-shared/`), where a shell redirect may write harness output.
/// Task drafts (`.git/harness/tasks/`) stay Edit/Write-only, and every other Git path stays denied.
fn runtime_output_path(path: &Path, root: &Path) -> Result<bool> {
    Ok(relative_forms(path, root)?.iter().all(|p| {
        let names: Vec<_> = p.components().map(|c| c.as_os_str()).collect();
        names.len() > 2
            && names[0] == ".git"
            && (names[1] == "harness" || names[1] == "harness-shared")
            && !(names[1] == "harness"
                && (names[2] == "tasks"
                    || names[2].to_string_lossy().starts_with("active-task.json")))
            && p.components()
                .all(|c| matches!(c, std::path::Component::Normal(_)))
    }))
}

/// Whether `path` lies inside the waiver directory of the harness state directory.
fn waiver_record_path(path: &Path, root: &Path) -> Result<bool> {
    let dir = task::waiver_dir(root);
    // Resolve aliases (such as /var on macOS) even before the directory exists.
    let dir = normalized_parent(&dir.join("x"))
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or(dir);
    Ok(normalized_parent(path)?.starts_with(&dir))
}

/// Whether a repository-relative form of the path is listed by a waiver: an exact path, or a
/// listed prefix that ends in `/`.
fn waiver_lists(listed: &[String], forms: &[PathBuf]) -> bool {
    forms.iter().any(|form| {
        let name = form.to_string_lossy().replace('\\', "/");
        listed
            .iter()
            .any(|item| name == *item || (item.ends_with('/') && name.starts_with(item.as_str())))
    })
}

/// Denial text when the contract gate blocks an edit of a protected path, else `None`. The gate is
/// open for a draft or the active task at `ready`, for a path a waiver lists, and for roles the
/// policy exempts for comment-only work.
fn edit_gate_reason(root: &Path, c: &Config, role: &str, path: &Path) -> Result<Option<String>> {
    let Some(gate) = &c.hooks.contract_gate else {
        return Ok(None);
    };
    if gate.comment_only_agents.iter().any(|name| name == role) || task::contract_ready(root) {
        return Ok(None);
    }
    if waiver_lists(&task::waived_paths(root), &relative_forms(path, root)?) {
        return Ok(None);
    }
    Ok(Some(
        "Editing SDK sources, tests and build inputs needs a draft or active task at stage ready \
         (intent, spec and plan approved). Finish the approvals, or ask the engineer to waive the \
         gate with task-waive."
            .to_owned(),
    ))
}

/// Denial text when the contract gate blocks dispatch of an implementation agent, else `None`.
/// Any waiver that is still active opens dispatch.
fn dispatch_gate_reason(root: &Path, c: &Config, input: &Value) -> Option<String> {
    let gate = c.hooks.contract_gate.as_ref()?;
    let kind = input["subagent_type"].as_str().unwrap_or("");
    if !gate.implementation_agents.iter().any(|name| name == kind)
        || task::contract_ready(root)
        || !task::waived_paths(root).is_empty()
    {
        return None;
    }
    Some(format!(
        "Dispatching {kind} needs a draft or active task at stage ready (intent, spec and plan \
         approved). Finish the approvals, or ask the engineer to waive the gate with task-waive."
    ))
}

/// Whether `path` is a regular file location strictly inside the task drafts root
/// (`<runtime dir>/tasks`). A symlink at the final component is refused so a draft path cannot
/// redirect a write elsewhere in the Git directory.
fn task_draft_path(path: &Path, root: &Path) -> Result<bool> {
    let drafts = harness_core::state::directory(root).join("tasks");
    // Resolve aliases (such as /var on macOS) even before the drafts folder exists.
    let drafts = normalized_parent(&drafts.join("x"))
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or(drafts);
    let resolved = normalized_parent(path)?;
    let linked = fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink());
    Ok(resolved.starts_with(&drafts) && resolved != drafts && !linked)
}

/// Best-effort check for an interpreter running inline code (`-c`, `-e`, stdin or a heredoc) that
/// both names a protected or control path and contains a file-write idiom. Such a write bypasses
/// the Edit/Write snapshot and exact-match behavior, whatever the caller's role. Running a script
/// file or only reading a path is not flagged. Interpreters can still hide the path (variables,
/// concatenation), so this is a mistake guard, not a boundary.
fn interpreter_writes_inputs(c: &Config, name: &str, argv: &[String], command: &str) -> bool {
    const INTERPRETERS: [&str; 7] = [
        "python", "python2", "python3", "perl", "ruby", "node", "php",
    ];
    const WRITE_IDIOMS: [&str; 14] = [
        ".write(",
        "write_text",
        "write_bytes",
        "writeFile",
        "File.write",
        "shutil.",
        "os.replace",
        "os.rename",
        "os.remove",
        "unlink",
        "'w'",
        "\"w\"",
        "'wb'",
        "\"wb\"",
    ];
    if !INTERPRETERS.contains(&name) {
        return false;
    }
    let inline = command.contains("<<")
        || argv
            .iter()
            .skip(1)
            .any(|a| matches!(a.as_str(), "-" | "-c" | "-e" | "-E"));
    if !inline {
        return false;
    }
    let names_input = c
        .hooks
        .protected_prefixes
        .iter()
        .chain(c.hooks.control_paths.iter())
        .any(|p| command.contains(p.as_str()));
    names_input && WRITE_IDIOMS.iter().any(|w| command.contains(w))
}

/// Inspect common literal shell writes and Git argv. This is a mistake guard, not a shell sandbox.
/// Interpreters, shell functions, aliases, expansions and subprocesses can write indirectly.
fn shell_reason(root: &Path, c: &Config, command: &str) -> Result<Option<&'static str>> {
    shell_reason_at(root, c, command, 0)
}

/// [`shell_reason`] for a script nested `depth` levels deep in `bash -c` style invocations.
fn shell_reason_at(
    root: &Path,
    c: &Config,
    command: &str,
    depth: usize,
) -> Result<Option<&'static str>> {
    let mut cwd = Some(root.to_path_buf());
    let mut head_observation_valid = true;
    for words in crate::command_policy::clauses(command)? {
        // Wrappers (`time`, `nice`, `sudo`, `xargs`, `find -exec`) hide the program that writes.
        let (argv, find_paths) = unwrap_command(crate::command_policy::invocation(&words));
        let name = argv
            .first()
            .and_then(|s| Path::new(s).file_name())
            .and_then(|s| s.to_str())
            .unwrap_or("");
        if depth < 3 {
            if let Some(script) = crate::command_policy::shell_script(argv) {
                if let Ok(Some(reason)) = shell_reason_at(root, c, &script, depth + 1) {
                    return Ok(Some(reason));
                }
            }
        }
        if name == "git" {
            let head = cwd
                .as_deref()
                .filter(|_| head_observation_valid)
                .and_then(|cwd| git(cwd, &["symbolic-ref", "--quiet", "--short", "HEAD"]).ok())
                .and_then(|b| String::from_utf8(b).ok());
            if let Some(reason) =
                crate::command_policy::git_reason(&words, head.as_deref().map(str::trim)).or_else(
                    || crate::command_policy::git_reason(argv, head.as_deref().map(str::trim)),
                )
            {
                return Ok(Some(reason));
            }
            if let Some(reason) = git_tree_write(root, c, cwd.as_deref(), argv)? {
                return Ok(Some(reason));
            }
        }
        if name == "patch" && !argv.iter().any(|a| a == "--dry-run") {
            return Ok(Some(PATCH_WRITES));
        }
        if crate::command_policy::changes_head(&words) {
            head_observation_valid = false;
        }
        if interpreter_writes_inputs(c, name, argv, command) {
            return Ok(Some(
                "Interpreter-driven file writes to SDK inputs or harness controls skip edit snapshots and exact-match checks; use the Edit or Write tool",
            ));
        }
        if name == "cd" {
            let dir = argv.get(if argv.get(1).is_some_and(|s| s == "--") {
                2
            } else {
                1
            });
            cwd = dir
                .filter(|s| {
                    !s.starts_with('-')
                        && !s
                            .chars()
                            .any(|c| matches!(c, '$' | '`' | '~' | '*' | '?' | '['))
                })
                .and_then(|dir| {
                    let path = Path::new(dir);
                    if path.is_absolute() {
                        Some(path.to_path_buf())
                    } else {
                        cwd.as_ref().map(|cwd| cwd.join(path))
                    }
                })
                .and_then(|path| {
                    fs::canonicalize(&path)
                        .or_else(|_| normalized_parent(&path))
                        .ok()
                });
            continue;
        }
        let mut candidates = write_candidates(name, argv);
        if !candidates.is_empty() {
            // `find DIR -exec rm ...` writes beneath the find start paths.
            candidates.extend(find_paths.iter().map(|p| (p.clone(), false)));
        }
        for (i, token) in argv.iter().enumerate() {
            // A redirection target is a write for every program.
            if i > 0
                && argv[i - 1] == "__HARNESS_REDIRECT__"
                && token != "__HARNESS_REDIRECT__"
                && !token.starts_with('-')
            {
                candidates.push((token.clone(), false));
            }
        }
        for (token, directory) in &candidates {
            let token = token.as_str();
            let path = if Path::new(token).is_absolute() {
                PathBuf::from(token)
            } else if let Some(cwd) = &cwd {
                cwd.join(token)
            } else {
                return Ok(Some("Cannot resolve a relative shell write after dynamic cd; use an absolute destination or separate commands"));
            };
            if metadata_path(&path, root)? && !runtime_output_path(&path, root)? {
                return Ok(Some("Direct Git metadata writes are not allowed"));
            }
            if c.hooks.contract_gate.is_some() && waiver_record_path(&path, root)? {
                return Ok(Some(
                    "Waiver records are written only by task-waive on the engineer's decision",
                ));
            }
            // Shell writes skip the edit snapshot and exact-match check, so no role may use
            // them on control paths or SDK sources; editing roles use Edit or Write instead.
            if control_source(&path, root, c)? {
                return Ok(Some(
                    "Shell writes to harness control files are denied for every role; use Edit or Write",
                ));
            }
            if sdk_source_path(&path, root, c)? || (*directory && covers_protected(&path, root, c)?)
            {
                return Ok(Some(
                    "Shell writes to SDK sources are denied for every role; use Edit or Write",
                ));
            }
        }
    }
    Ok(None)
}

/// Program names that run another program; the wrapped command is the one classified.
const WRAPPERS: [&str; 9] = [
    "time", "nice", "nohup", "sudo", "exec", "xargs", "env", "command", "builtin",
];

/// Whether wrapper `wrapper` takes the next word as the value of `option`.
fn wrapper_option_takes_value(wrapper: &str, option: &str) -> bool {
    match wrapper {
        "nice" => option == "-n",
        "sudo" => matches!(
            option,
            "-u" | "-g" | "-h" | "-p" | "-C" | "-D" | "-R" | "-T" | "-U"
        ),
        "xargs" => matches!(
            option,
            "-n" | "-I" | "-L" | "-P" | "-s" | "-d" | "-E" | "-a"
        ),
        _ => false,
    }
}

/// The command a wrapper (`time`, `nice`, `nohup`, `sudo`, `exec`, `xargs`, `find -exec`) runs, and
/// the start paths of a `find -exec`, whose write targets are the paths it visits.
fn unwrap_command(mut argv: &[String]) -> (&[String], Vec<String>) {
    let mut start_paths = vec![];
    while let Some(first) = argv.first() {
        let wrapper = Path::new(first)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        if WRAPPERS.contains(&wrapper) {
            let mut i = 1;
            while let Some(a) = argv.get(i) {
                if a == "--" {
                    i += 1;
                    break;
                }
                if !a.starts_with('-') {
                    break;
                }
                i += if wrapper_option_takes_value(wrapper, a) {
                    2
                } else {
                    1
                };
            }
            argv = crate::command_policy::invocation(&argv[i.min(argv.len())..]);
        } else if wrapper == "find" {
            let Some(at) = argv
                .iter()
                .position(|a| matches!(a.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir"))
            else {
                break;
            };
            start_paths.extend(
                argv[1..]
                    .iter()
                    .take_while(|a| !a.starts_with('-') && !matches!(a.as_str(), "(" | "!"))
                    .cloned(),
            );
            let end = argv[at + 1..]
                .iter()
                .position(|a| a == ";" || a == "+")
                .map_or(argv.len(), |p| at + 1 + p);
            argv = &argv[at + 1..end];
        } else {
            break;
        }
    }
    (argv, start_paths)
}

/// True when a short-option cluster of `argv` (for example `-0pi` or `-ni`) contains `flag`. Parsing
/// of a cluster stops at an option that takes the rest of the word as its value.
fn cluster_has(argv: &[String], flag: char, value_options: &str) -> bool {
    argv.iter()
        .skip(1)
        .filter(|a| a.starts_with('-') && !a.starts_with("--"))
        .any(|a| {
            for ch in a[1..].chars() {
                if ch == flag {
                    return true;
                }
                if value_options.contains(ch) {
                    return false;
                }
            }
            false
        })
}

/// Value of `-X VALUE`, `-XVALUE`, `--long VALUE` or `--long=VALUE` in `argv`.
fn option_value(argv: &[String], short: &str, long: &str) -> Option<String> {
    for (i, a) in argv.iter().enumerate().skip(1) {
        if a == short || (!long.is_empty() && a == long) {
            return argv.get(i + 1).cloned();
        }
        if let Some(v) = (!long.is_empty())
            .then(|| a.strip_prefix(&format!("{long}=")))
            .flatten()
        {
            return Some(v.to_owned());
        }
        if a.len() > short.len() && a.starts_with(short) && !a.starts_with("--") {
            return Some(a[short.len()..].to_owned());
        }
    }
    None
}

/// Paths a shell command writes, as `(operand, is_directory)`; empty when it only reads. The
/// directory flag asks for a check that the directory does not cover protected paths. Covers the
/// literal option grammar of each writer; redirections are collected by the caller.
fn write_candidates(name: &str, argv: &[String]) -> Vec<(String, bool)> {
    let operands: Vec<&String> = argv
        .iter()
        .enumerate()
        .skip(1)
        .filter(|(i, a)| {
            !a.starts_with('-')
                && a.as_str() != "__HARNESS_REDIRECT__"
                && argv[i - 1] != "__HARNESS_REDIRECT__"
        })
        .map(|(_, a)| a)
        .collect();
    let all = |dir: bool| -> Vec<(String, bool)> {
        operands.iter().map(|a| ((*a).clone(), dir)).collect()
    };
    let last = |dir: bool| -> Vec<(String, bool)> {
        operands
            .last()
            .map(|a| vec![((*a).clone(), dir)])
            .unwrap_or_default()
    };
    let has = |flags: &[&str]| argv.iter().skip(1).any(|a| flags.contains(&a.as_str()));
    match name {
        "tee" | "rm" | "touch" | "truncate" | "unlink" | "ed" | "ex" => all(false),
        "mv" => {
            let mut v: Vec<(String, bool)> = all(false);
            v.extend(option_value(argv, "-t", "--target-directory").map(|t| (t, true)));
            v
        }
        "cp" | "install" | "ln" => match option_value(argv, "-t", "--target-directory") {
            Some(target) => vec![(target, true)],
            None => last(false),
        },
        "rsync" => {
            let dry = has(&["--dry-run"]) || cluster_has(argv, 'n', "e");
            if dry || operands.len() < 2 {
                vec![]
            } else {
                last(true)
            }
        }
        "dd" => argv
            .iter()
            .filter_map(|a| a.strip_prefix("of="))
            .map(|a| (a.to_owned(), false))
            .collect(),
        "sed" | "gsed"
            if cluster_has(argv, 'i', "ef") || argv.iter().any(|a| a.starts_with("--in-place")) =>
        {
            all(false)
        }
        "perl" if cluster_has(argv, 'i', "MmIeE") => all(false),
        "awk" | "gawk" | "mawk"
            if argv
                .windows(2)
                .any(|w| matches!(w[0].as_str(), "-i" | "--include") && w[1] == "inplace")
                || argv
                    .iter()
                    .any(|a| a == "-iinplace" || a == "--include=inplace") =>
        {
            all(false)
        }
        "vim" | "vi" | "nvim"
            if has(&["-c", "-es", "-s", "-S"]) || argv.iter().any(|a| a.starts_with('+')) =>
        {
            all(false)
        }
        "tar" => {
            let extract = has(&["--extract", "--get"])
                || argv
                    .get(1)
                    .is_some_and(|a| !a.starts_with('-') && a.contains('x'))
                || cluster_has(argv, 'x', "");
            if !extract {
                return vec![];
            }
            vec![(
                option_value(argv, "-C", "--directory").unwrap_or_else(|| ".".to_owned()),
                true,
            )]
        }
        "unzip" => {
            if has(&["-l", "-t", "-p", "-v", "-Z"]) {
                return vec![];
            }
            vec![(
                option_value(argv, "-d", "").unwrap_or_else(|| ".".to_owned()),
                true,
            )]
        }
        "find" if has(&["-delete"]) => argv[1..]
            .iter()
            .take_while(|a| !a.starts_with('-') && !matches!(a.as_str(), "(" | "!"))
            .map(|a| (a.clone(), true))
            .collect(),
        _ => vec![],
    }
}
