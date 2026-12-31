//! Claude lifecycle protocol adapters and bounded edit feedback.
//!
//! Private runner implementation; invoked by CLI dispatch rather than a public library API.

use crate::command_policy::unwrap_command;
use crate::*;

/// One status line for the most recently modified unarchived draft, with its repairs that need
/// action and a re-approval request for every unarchived draft that holds stale approvals. `None` when no unarchived draft exists.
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
        None => "no document; implement: execute plan.md P6 in order".to_owned(),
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
    line.push_str(&task::repairs_clause(root, &newest.id));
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

/// Session-start sentence for a binary that the launcher found older than its sources.
const STALE_NOTICE: &str = "The installed harness binary is older than its sources. Hooks use the installed guards. Run `bash tools/harness.sh bootstrap` before any verification.";

/// Handle a configured Claude lifecycle event and emit hook-protocol JSON when feedback is needed. Stop is a continuation reminder, not an absolute completion barrier.
///
/// # Parameters
/// - `root`: Repository root used to resolve paths and execute commands.
/// - `c`: Loaded repository policy.
/// - `event`: Hook name, or structured lifecycle event for telemetry.
pub fn hook(root: &Path, c: &Config, event: &str) -> Result<i32> {
    // The word of another client's usage hook, or the word under which another client names
    // its event in the input: nothing to do here, and nothing is read.
    if matches!(event, "model-request" | "event") {
        return Ok(0);
    }
    if event == "plan-approved" {
        plan_approved(root);
        return Ok(0);
    }
    let data = input()?;
    if ignored_cursor_input(root, event, &data) {
        return Ok(0);
    }
    hook_event(root, c, event, &data, &crate::usage::record)
}

/// Whether `data` is the hook input of Cursor, which has a string `cursor_version`. Cursor can run
/// the hooks registered for Claude Code with its own input shape, which the rules for Claude Code
/// would misread. Such an input is not judged here: the row `hook:<event>` with the status
/// `ignored-cursor-input` is stored and the hook ends silently with exit code 0. The Cursor hooks
/// of the project judge the call.
fn ignored_cursor_input(root: &Path, event: &str, data: &Value) -> bool {
    if !data["cursor_version"].is_string() {
        return false;
    }
    let _ = operations::activity(root, &format!("hook:{event}"), "ignored-cursor-input");
    true
}

/// Handle the lifecycle event `event` whose hook input is `data`, in the shape Claude Code sends:
/// the decisions, activity rows and printed answer of [`hook`], which reads the input from
/// standard input and calls this. A client adapter whose host sends another shape translates its
/// input first, so every client is judged by one set of rules.
///
/// # Parameters
/// - `measure`: stores the measurement rows of the event (root, event, input). It returns nothing
///   and no arm depends on it; an adapter that stores its own rows passes a function that does
///   nothing.
pub fn hook_event(
    root: &Path,
    c: &Config,
    event: &str,
    data: &Value,
    measure: &dyn Fn(&Path, &str, &Value),
) -> Result<i32> {
    // A repeated Stop must be allowed before any receipts or filesystem inspection.
    if event == "stop" && data["stop_hook_active"] == true {
        // Measurement only: the turn that went on after a blocked Stop ends here. It returns
        // nothing, prints nothing and waits for its lock a bounded time.
        measure(root, event, data);
        return Ok(0);
    }
    // Received receipts: a pre-tool call names its tool and session, a session start the hash of
    // the policy it loaded (the `policy_hash` that `task-plan` binds), when the policy reads.
    let received = match event {
        "pre-tool" => json!({
            "tool": data["tool_name"].as_str().unwrap_or(""),
            "session": session_key(data),
        }),
        "session-start" => harness_core::config::document(root)
            .and_then(|policy| harness_core::config::policy_digest(&policy))
            .map_or_else(|_| json!({}), |hash| json!({"policy_hash": hash})),
        _ => json!({}),
    };
    operations::activity_with(root, &format!("hook:{event}"), "received", received)?;
    // Measurement only: it returns nothing and prints nothing, so no arm below depends on it.
    measure(root, event, data);
    match event {
        "session-start" | "prompt-start" => {
            if event != "session-start" || !session_marker(root, data).exists() {
                checkpoint(root, c, data)?;
            }
            if event == "prompt-start" {
                if let Some(line) = draft_status_line(root) {
                    emit(
                        json!({"hookSpecificOutput":{"hookEventName":"UserPromptSubmit","additionalContext":line}}),
                    );
                }
            }
            if event == "session-start" {
                let mut context = if c.hooks.shell_rules.is_empty() {
                    c.hooks.session_context.clone()
                } else {
                    format!("{}\n\n{}", c.hooks.session_context, c.hooks.shell_rules)
                };
                // Set only by the launcher, for session start with a binary older than its sources.
                if std::env::var_os("HARNESS_STALE_NOTICE").is_some_and(|v| v == "1") {
                    context.push_str("\n\n");
                    context.push_str(STALE_NOTICE);
                }
                emit(
                    json!({"hookSpecificOutput":{"hookEventName":"SessionStart","additionalContext":context}}),
                );
            }
        }
        // Guidance only: a subagent starts with the shell rules; the hook cannot block it.
        "subagent-start" => {
            if !c.hooks.shell_rules.is_empty() {
                emit(
                    json!({"hookSpecificOutput":{"hookEventName":"SubagentStart","additionalContext":c.hooks.shell_rules}}),
                );
            }
        }
        "stop" => {
            let marker = session_marker(root, data);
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
                    emit(json!({"decision":"block","reason":reason}));
                    return Ok(0);
                }
            }
            // A dirty checkout or old active task is not evidence of work in this turn.
            // Without a baseline, observation is unavailable; explicit complete stays strict.
            if prior["start"].as_str().is_none() {
                emit(
                    json!({"systemMessage":"Harness turn baseline unavailable; automatic completion reminder skipped. Run explicit verification/complete for implementation work; this is not verification success."}),
                );
                return Ok(0);
            }
            let current = completion_input_fingerprint(root, c)?;
            let task = task_activation(root)?;
            if prior["start"] == current && prior["task"] == task {
                return Ok(0);
            }
            // At most one reminder per user turn, even when work continues to change.
            if prior["prompted"] == true {
                return Ok(0);
            }
            let completion = if c.hooks.require_task && !task.is_null() {
                if let Some(job) = harness_core::jobs::running_for_active_task(root) {
                    let mut prior = prior;
                    prior["prompted"] = json!(true);
                    write_json(&marker, &prior)?;
                    emit(json!({"systemMessage":format!(
                        "Task verification is in progress ({job}). Await the existing waiter before claiming completion."
                    )}));
                    return Ok(0);
                }
                let result = task::completion(root, c).unwrap_or_else(
                    |error| json!({"complete":false,"missing":[error.to_string()]}),
                );
                if result["complete"] == true {
                    return Ok(0);
                }
                result
            } else {
                if !c.hooks.require_task && fresh(root, c, &c.completion_profile, None, false)? {
                    return Ok(0);
                }
                Value::Null
            };
            let mut prior = prior;
            prior["prompted"] = json!(true);
            // An identical set of missing entries was already reported: end the turn silently.
            let digest = (c.hooks.require_task && !task.is_null())
                .then(|| missing_digest(&completion["missing"]));
            if digest
                .as_ref()
                .is_some_and(|d| prior["reported"].as_str() == Some(d.as_str()))
            {
                write_json(&marker, &prior)?;
                return Ok(0);
            }
            if let Some(digest) = digest {
                prior["reported"] = json!(digest);
            }
            write_json(&marker, &prior)?;
            if c.hooks.require_task {
                // Without an active task there is nothing to complete: note it once, never block.
                if task.is_null() {
                    emit(
                        json!({"systemMessage":"No active task; completion evidence is not tracked for this turn. Open a task before claiming verified completion."}),
                    );
                    return Ok(0);
                }
                let launcher = harness_core::cli::launcher_label();
                let plan = bound_plan_hash(root).unwrap_or_else(|| "none".into());
                let activation = task.as_str().unwrap_or("none");
                let time = utc_now();
                let wrap = |grouped: &str| {
                    format!(
                        "Task completion evidence is incomplete: {grouped}. Use {launcher} complete. \
                         Resolve evidence gaps or report blocked work honestly. Plan hash: {plan}. \
                         Activation digest: {activation}. Evaluated at: {time}."
                    )
                };
                let missing: Vec<String> = completion["missing"]
                    .as_array()
                    .map(|v| {
                        v.iter()
                            .map(|e| e.as_str().map_or_else(|| e.to_string(), str::to_owned))
                            .collect()
                    })
                    .unwrap_or_default();
                let comparison = &completion["plan_comparison"];
                let fixed = wrap("").chars().count();
                let grouped = group_missing(
                    &missing,
                    comparison,
                    STOP_REASON_LIMIT.saturating_sub(fixed),
                );
                let mut reason = wrap(&grouped);
                // The parts that differ are already in the stale cause; the rest only if it fits.
                if comparison["changed_fields"]
                    .as_array()
                    .is_some_and(|v| !v.is_empty())
                {
                    let suffix = format!(" Plan comparison: {comparison}.");
                    if reason.chars().count() + suffix.chars().count() <= STOP_REASON_LIMIT {
                        reason.push_str(&suffix);
                    }
                }
                emit(json!({"decision":"block","reason":reason}));
                return Ok(0);
            }
            emit(
                json!({"decision":"block","reason":format!("Current changes lack fresh completion evidence. Run {} verify --profile {}. If blocked by environment, report that limitation and do not claim verified completion.",if c.hooks.verification_command.is_empty(){"harness"}else{&c.hooks.verification_command}, c.completion_profile)}),
            );
        }
        "session-end" => telemetry::record(root, data)?,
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
            // The comment editor's batch must be proved by `check comment-only --before-dir`,
            // which writes `.verified`. One reminder, not a barrier: the receipt keeps the gap.
            let unverified = (c.hooks.snapshot_role.is_some()
                && c.hooks.snapshot_role.as_deref() == data["agent_type"].as_str())
            .then(|| unverified_batch(root, data))
            .flatten();
            let mut extra = json!({"agent_id":agent_id,"message_sha256":lower_hex(Sha256::digest(text.as_bytes())),"text_path":text_path,"source":source});
            if unverified.is_some() {
                extra["comment_only_verified"] = json!(false);
            }
            operations::shared_receipt(root, &format!("hook-stop:{reported}"), "reported", extra)?;
            if let Some((dir, files)) = unverified {
                if data["stop_hook_active"].as_bool() != Some(true) {
                    let reason = format!(
                        "Comment edits are not verified. Run `bash tools/harness.sh check comment-only --before-dir {} {}`, then finish. If a file changed more than comments, undo it and report ESCALATE.",
                        harness_core::paths::shown(&dir).display(),
                        files.join(" ")
                    );
                    emit(json!({"decision":"block","reason":reason}));
                    return Ok(0);
                }
            }
        }
        "pre-tool" => {
            let tool = data["tool_name"].as_str().unwrap_or("");
            let role = data["agent_type"].as_str().unwrap_or("");
            let reported = reported_role(c, role);
            let command = data["tool_input"]["command"].as_str().unwrap_or("");
            let (program, harness_command) = if tool == "Bash" {
                first_clause_program(command, &c.hooks.tool_guard.wrappers)
            } else {
                (String::new(), None)
            };
            let decision = Decision {
                session: session_key(data),
                role: reported,
                program,
                harness_command,
            };
            let decision = &decision;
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
            match &pre_tool_decision(root, c, data)? {
                PreToolVerdict::Allow => {}
                PreToolVerdict::Context(text) => emit(
                    json!({"hookSpecificOutput":{"hookEventName":"PreToolUse","additionalContext":text}}),
                ),
                PreToolVerdict::Deny {
                    rule,
                    reason_id,
                    reason,
                } => {
                    // The agent model guard has always recorded its tool as `Agent`.
                    let tool = if rule == "agent-model" { "Agent" } else { tool };
                    record_decision(root, decision, rule, reason_id, tool);
                    deny(reason);
                }
            }
        }
        "post-edit" => {
            let file = tool_path(data);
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
            // On Windows a path whose forms cannot all be brought into the comparison form is not
            // called outside: the checks below then run on it, or refuse it, as the pre-tool
            // decision does.
            let unreadable_is_outside = !cfg!(windows);
            if !path.starts_with(root)
                && relative_forms(&path, root)
                    .map_or(unreadable_is_outside, |forms| forms.is_empty())
            {
                return Ok(0);
            }
            let path = harness_core::paths::canonicalize(path)?;
            let compared =
                harness_core::paths::comparable(&path).ok_or_else(|| incomparable(&path))?;
            if !compared.starts_with(root) {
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
            if let Ok(rel) = compared.strip_prefix(root) {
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
                emit(
                    json!({"hookSpecificOutput":{"hookEventName":"PostToolUse","additionalContext":feedback.join("\n").chars().take(6000).collect::<String>()}}),
                );
            }
        }
        _ => return Err("unknown hook event".into()),
    }
    Ok(0)
}

/// The decision of a pre-tool event, as the `pre-tool` hook prints it: allowed, a context line,
/// or denied with the rule, the reason id and the reason text. The hook arm writes the activity
/// rows and prints; this function writes no activity row. An edit of a protected or control file
/// still takes its backup here, and the comment editor's snapshot is written here. Test support:
/// table tests call it in process.
#[doc(hidden)]
pub fn pre_tool_decision(root: &Path, c: &Config, data: &Value) -> Result<PreToolVerdict> {
    // Every path rule compares forms with the root, so the root must already be in that form;
    // elsewhere than on Windows it always is. A root that is not is refused, never compared.
    if harness_core::paths::comparable(root).as_deref() != Some(root) {
        return Err(incomparable(root).into());
    }
    let tool = data["tool_name"].as_str().unwrap_or("");
    let file = tool_path(data);
    let role = data["agent_type"].as_str().unwrap_or("");
    let command = data["tool_input"]["command"].as_str().unwrap_or("");
    // Before every other rule, whatever the role: an agent that could write the engineer's
    // approvals file would approve its own install.
    if approvals_file_write(tool, file, command) {
        return Ok(PreToolVerdict::rule(
            "approvals-file",
            APPROVALS_FILE_MESSAGE,
        ));
    }
    // The matcher names the judged tools. A settings file with a pattern in it sends others too
    // (`TodoWrite`, a tool of an MCP server): no rule judges them.
    if !tool.is_empty() && !JUDGED_TOOLS.contains(&tool) {
        return Ok(PreToolVerdict::Allow);
    }
    // A read-only role changes no file, whatever its agent file grants it.
    if !role.is_empty() && c.hooks.read_only_roles.iter().any(|name| name == role) {
        let writes = match tool {
            "Edit" | "Write" | "MultiEdit" | "NotebookEdit" => true,
            // The programs that write count in any letter case; the reading programs that the
            // role may run, judged last, only as written.
            "Bash" => {
                read_only_shell_write(root, c, command, 0)?
                    || read_only_shell_write(root, c, &lower_case_programs(c, command), 0)?
            }
            _ => false,
        };
        if writes {
            return Ok(PreToolVerdict::rule("read-only-role", READ_ONLY_ROLE));
        }
    }
    if tool == "Bash" {
        if c.hooks.test_editing_roles.iter().any(|name| name == role) {
            return Ok(PreToolVerdict::rule(
                "test-write-scope",
                "The tests role has no shell access. Ask the coordinator to run the harness.",
            ));
        }
        if let Some(denial) = bash_command_denial(root, c, command, false)? {
            return Ok(PreToolVerdict::denied(
                denial.rule,
                denial.reason_id,
                denial.message,
            ));
        }
        // After every other rule, so that an older, more specific rule keeps its message.
        if !role.is_empty()
            && c.hooks.read_only_roles.iter().any(|name| name == role)
            && read_only_shell_refused(root, c, command, 0)?
        {
            return Ok(PreToolVerdict::rule("read-only-role", READ_ONLY_SHELL));
        }
        return Ok(PreToolVerdict::Allow);
    }
    if matches!(tool, "Agent" | "Task") {
        if let Some(reason) = dispatch_gate_reason(root, c, &data["tool_input"]) {
            return Ok(PreToolVerdict::rule("contract-gate", reason));
        }
        if let Some(guard) = &c.hooks.agent_model_guard {
            return Ok(agent_model_check(root, guard, &data["tool_input"]));
        }
        return Ok(PreToolVerdict::Allow);
    }
    if tool == "Read" {
        if data["tool_input"]["limit"].is_null() && !file.is_empty() {
            if let Ok(meta) = fs::metadata(file) {
                if meta.len() > 65536 {
                    return Ok(PreToolVerdict::Context("Large file: use bounded reads or search for the relevant symbol. Logs remain available for investigation.".into()));
                }
            }
        }
        return Ok(PreToolVerdict::Allow);
    }
    if file.is_empty() {
        return Ok(PreToolVerdict::Allow);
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
    // The fully resolved form follows a link in the last component, and a path that does
    // not resolve is matched without regard to ASCII case.
    let normalized = normalized_parent(&path)?;
    let resolved = resolved_form(&path);
    let fold = folds_case(&path);
    let protected = lexical.is_some_and(|p| protected_source(p, c))
        || normalized
            .strip_prefix(root)
            .ok()
            .is_some_and(|p| protected_source(p, c))
        || relative_forms(&path, root)?
            .iter()
            .any(|p| protected_name(p, c, fold));
    // A later document's draft is refused at any path outside the task folders, except
    // the authoring skills, whose templates and examples carry the same keys.
    if matches!(tool, "Edit" | "Write" | "MultiEdit" | "NotebookEdit")
        && !task_draft_path(&path, root)?
    {
        let forms = relative_forms(&path, root)?;
        let skills = !forms.is_empty()
            && forms.iter().all(|p| {
                p.to_string_lossy()
                    .replace('\\', "/")
                    .starts_with(".claude/skills/")
            });
        if !skills {
            if let Some(reason) = declared_draft_denial(root, tool, data, &path) {
                return Ok(PreToolVerdict::rule("document-order", reason));
            }
        }
    }
    if matches!(tool, "Edit" | "Write" | "MultiEdit" | "NotebookEdit")
        && local_settings_path(&path, root)?
    {
        return Ok(PreToolVerdict::denied(
            "control-path",
            "host-local-settings",
            LOCAL_SETTINGS_MESSAGE,
        ));
    }
    if control_source(&path, root, c)? && !c.hooks.control_editing_roles.iter().any(|r| r == role) {
        return Ok(PreToolVerdict::rule("control-path", "Harness control files require coordinator/architect maintenance; fast workers cannot change their own policy. Edit as the coordinator, or dispatch a role listed under control_editing_roles by `bash tools/harness.sh inspect --section roles`."));
    }
    if metadata_path(&path, root)? {
        // Task drafts live in the Git directory (`<git-dir>/harness/tasks`); the
        // coordinator and the task editing roles may write them, nothing else there.
        let task_role = role.is_empty()
            || c.hooks.editing_roles.iter().any(|r| r == role)
            || c.hooks.test_editing_roles.iter().any(|r| r == role);
        if task_role {
            if let Some(inside) = task_draft_location(&path, root)? {
                if matches!(tool, "Edit" | "Write" | "MultiEdit" | "NotebookEdit") {
                    if let Some(reason) = draft_order_denial(root, &inside, &path) {
                        return Ok(PreToolVerdict::rule("document-order", reason));
                    }
                }
                return Ok(PreToolVerdict::Allow);
            }
        }
        return Ok(PreToolVerdict::rule(
            "git-metadata",
            "Direct writes to Git metadata are not allowed through agent editing tools",
        ));
    }
    let tests_role = c.hooks.test_editing_roles.iter().any(|name| name == role);
    let tests_allowed = tests_role
        && lexical.is_some_and(harness_core::hooks::test_source)
        && normalized
            .strip_prefix(root)
            .ok()
            .is_some_and(harness_core::hooks::test_source)
        && resolved.as_deref().is_none_or(|p| {
            p.strip_prefix(root)
                .ok()
                .is_some_and(harness_core::hooks::test_source)
        })
        && !fs::symlink_metadata(&path).is_ok_and(|meta| meta.file_type().is_symlink());
    if tests_role && !tests_allowed {
        return Ok(PreToolVerdict::rule("test-write-scope", "The tests role can edit test sources only. Ask the coordinator to change shared support, registration or production code."));
    }
    if protected && !tests_allowed && !c.hooks.editing_roles.iter().any(|r| r == role) {
        return Ok(PreToolVerdict::rule("protected-route", "Repository policy routes protected writes through configured editing agents. Delegate the edit; do not use Bash for it."));
    }
    if protected && matches!(tool, "Edit" | "Write" | "MultiEdit" | "NotebookEdit") {
        if let Some((rule, reason)) = edit_gate_reason(root, c, role, &path)? {
            return Ok(PreToolVerdict::rule(rule, reason));
        }
    }
    // Keep a byte-exact copy of every protected or control file before an edit tool changes
    // it, and refuse a whole-file Write that would drop much of uncommitted work.
    if (protected || control_source(&path, root, c)?)
        && matches!(tool, "Edit" | "Write" | "MultiEdit" | "NotebookEdit")
    {
        if let Ok(actual) = harness_core::paths::canonicalize(&path) {
            let compared =
                harness_core::paths::comparable(&actual).ok_or_else(|| incomparable(&actual))?;
            if let Ok(rel) = compared.strip_prefix(root) {
                let _ = safeguard::backup_before_edit(root, c, rel, &actual);
                if tool == "Write" {
                    let content = data["tool_input"]["content"].as_str().unwrap_or("");
                    if let Some(reason) =
                        safeguard::write_shrink_reason(root, c, rel, &actual, content)
                    {
                        return Ok(PreToolVerdict::rule("write-shrink", reason));
                    }
                }
            }
        }
    }
    if protected && c.hooks.snapshot_role.as_deref() == Some(role) {
        let actual = harness_core::paths::canonicalize(&path)?;
        let compared =
            harness_core::paths::comparable(&actual).ok_or_else(|| incomparable(&actual))?;
        if !compared.starts_with(root) {
            return Err("snapshot path escapes repository".into());
        }
        let group = edit_group(root, data);
        fs::create_dir_all(&group)?;
        fs::write(group.join("owner"), edit_owner(data))?;
        let previous = current_batch_name(&group);
        let dir = if previous
            .as_ref()
            .is_some_and(|name| !group.join(name).join(".verified").exists())
        {
            group.join(previous.unwrap_or_default())
        } else {
            let name = format!(
                "batch-{}",
                SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
            );
            fs::write(group.join("current"), &name)?;
            group.join(name)
        };
        let rel = compared.strip_prefix(root)?;
        let target = dir.join(rel);
        fs::create_dir_all(target.parent().ok_or("invalid snapshot path")?)?;
        use std::io::Write;
        match OpenOptions::new().write(true).create_new(true).open(target) {
            Ok(mut f) => f.write_all(&fs::read(actual)?)?,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.into()),
        }
        return Ok(PreToolVerdict::Context(format!(
            "Comment-edit baseline directory: {}. Verify with --before-dir before reporting.",
            dir.display()
        )));
    }
    Ok(PreToolVerdict::Allow)
}

/// What `pre_tool_decision` returns. Test support, not part of the machine interface.
#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreToolVerdict {
    /// Allowed without output.
    Allow,
    /// Allowed with an `additionalContext` line.
    Context(String),
    /// Denied: the rule and reason id of the activity row, and the reason text.
    Deny {
        rule: String,
        reason_id: String,
        reason: String,
    },
}

impl PreToolVerdict {
    /// A denial with separate rule and reason id.
    fn denied(rule: &str, reason_id: &str, reason: impl Into<String>) -> Self {
        PreToolVerdict::Deny {
            rule: rule.to_owned(),
            reason_id: reason_id.to_owned(),
            reason: reason.into(),
        }
    }
    /// A denial whose reason id is its rule name.
    fn rule(rule: &str, reason: impl Into<String>) -> Self {
        Self::denied(rule, rule, reason)
    }
}

/// Why an agent write to the engineer's approvals file is denied.
const APPROVALS_FILE_MESSAGE: &str =
    "The approvals file belongs to the engineer: create it yourself.";

/// Test whether `text` names a standing-approval file, `.config/FOLDER/approvals` under any
/// home folder (the launcher takes FOLDER from the policy, so no folder name is fixed here).
fn names_approvals_file(text: &str) -> bool {
    let text = text.replace('\\', "/");
    let mut rest = text.as_str();
    while let Some(at) = rest.find(".config/") {
        let after = &rest[at + ".config/".len()..];
        if let Some(next) = after
            .split_once('/')
            .and_then(|(_, tail)| tail.strip_prefix("approvals"))
        {
            let word = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.');
            if !next.starts_with(word) {
                return true;
            }
        }
        rest = after;
    }
    false
}

/// Test whether a tool call writes the approvals file: an edit tool with that path, a patch that
/// names it, or a shell command that names it beside a redirect or a writing program. A guard
/// against the plain forms, not a sandbox.
fn approvals_file_write(tool: &str, file: &str, command: &str) -> bool {
    match tool {
        "Edit" | "Write" | "MultiEdit" | "NotebookEdit" => names_approvals_file(file),
        "apply_patch" => names_approvals_file(command),
        "Bash" => {
            names_approvals_file(command)
                && [">", "tee", "cp ", "mv ", "sed -i", "dd ", "install ", "ln "]
                    .iter()
                    .any(|word| command.contains(word))
        }
        _ => false,
    }
}

/// The host tools the pre-tool hook judges; every other tool is allowed.
const JUDGED_TOOLS: [&str; 8] = [
    "Edit",
    "MultiEdit",
    "Write",
    "NotebookEdit",
    "Read",
    "Bash",
    "Agent",
    "Task",
];

/// `plan-approved`: the host's `PostToolUse` event for `ExitPlanMode`, sent when the engineer
/// approves a plan in the host's plan dialog. Writes the plan receipt
/// `<runtime>/records/approvals/<session digest>-<first 16 characters of blob>.json`, where `blob`
/// is the Git blob hash of the exact bytes of `tool_response.plan`; `task-approve` records an
/// approval of a document with that blob hash as `host-approved` and removes the receipt.
///
/// Writes nothing for another tool, a `tool_response.plan` that is absent or not a string, an
/// event without `session_id`, or text Git cannot hash. Never fails the host call and prints
/// nothing: an input or write error leaves no receipt, so the approval reads as caller-attested.
fn plan_approved(root: &Path) {
    let mut raw = String::new();
    if io::stdin().read_to_string(&mut raw).is_err() {
        return;
    }
    let Ok(data) = serde_json::from_str::<Value>(&raw) else {
        return;
    };
    let _ = operations::activity_with(root, "hook:plan-approved", "received", json!({}));
    if data["tool_name"].as_str() != Some("ExitPlanMode")
        || data["session_id"].as_str().is_none_or(str::is_empty)
    {
        return;
    }
    let Some(plan) = data["tool_response"]["plan"].as_str() else {
        return;
    };
    let Some(blob) = harness_core::task::text_digest(root, plan) else {
        return;
    };
    let receipt = json!({
        "schema_version": 1,
        "blob": blob,
        "permission_mode": data["permission_mode"].as_str().unwrap_or("unknown"),
        "recorded_at": utc_now(),
    });
    let file = harness_core::task::plan_receipt_file(root, &session_digest(&data), &blob);
    let _ = harness_core::evidence::write_json(&file, &receipt);
}

/// Lower-case hex SHA-256 of the event's `session_id` (`unknown` when absent): the file name of the
/// session's turn checkpoint and, cut to `SESSION_KEY_LEN`, the session key of receipts.
fn session_digest(data: &Value) -> String {
    lower_hex(Sha256::digest(
        data["session_id"].as_str().unwrap_or("unknown").as_bytes(),
    ))
}

/// Length of the session key that pre-tool receipts record.
const SESSION_KEY_LEN: usize = 16;

/// The session key of pre-tool receipts: the first `SESSION_KEY_LEN` characters of
/// `session_digest`. It groups the receipts of one session without storing its ID.
fn session_key(data: &Value) -> String {
    session_digest(data)[..SESSION_KEY_LEN].to_owned()
}

/// Locate this session's current turn checkpoint without storing prompt text or raw IDs.
fn session_marker(root: &Path, data: &Value) -> PathBuf {
    harness_core::state::directory(root)
        .join("sessions")
        .join(session_digest(data))
}

/// Digest that names one session and role: SHA-256 hex of "session_id:agent_type", each part
/// `unknown` when absent. Stored in the `owner` file of every edit-snapshot group of that pair.
fn edit_owner(data: &Value) -> String {
    let key = format!(
        "{}:{}",
        data["session_id"].as_str().unwrap_or("unknown"),
        data["agent_type"].as_str().unwrap_or("unknown")
    );
    lower_hex(Sha256::digest(key.as_bytes()))
}

/// Edit-snapshot group of one editor: `<runtime>/edits/<SHA-256 hex of
/// "session_id:agent_type:id:AGENT_ID">`, or of "session_id:agent_type:none" for an event without
/// an agent id. Each editor has its own batch, so one editor's `.verified` marker never covers
/// the files of another.
fn edit_group_of(root: &Path, data: &Value, agent: Option<&str>) -> PathBuf {
    let key = format!(
        "{}:{}:{}",
        data["session_id"].as_str().unwrap_or("unknown"),
        data["agent_type"].as_str().unwrap_or("unknown"),
        agent.map_or("none".to_owned(), |id| format!("id:{id}"))
    );
    harness_core::state::directory(root)
        .join("edits")
        .join(lower_hex(Sha256::digest(key.as_bytes())))
}

/// Agent id of a hook event; an empty one counts as absent.
fn event_agent(data: &Value) -> Option<&str> {
    data["agent_id"].as_str().filter(|id| !id.is_empty())
}

/// The group a pre-tool event snapshots into.
fn edit_group(root: &Path, data: &Value) -> PathBuf {
    edit_group_of(root, data, event_agent(data))
}

/// The groups a stop event answers for. The host may send the agent id in one event and not in
/// the other: a stop with an id takes the group of that id, or the group made without an id when
/// none exists under it; a stop without an id takes every group of its session and role.
fn stop_groups(root: &Path, data: &Value) -> Vec<PathBuf> {
    if let Some(id) = event_agent(data) {
        let own = edit_group_of(root, data, Some(id));
        return if current_batch_name(&own).is_some() {
            vec![own]
        } else {
            vec![edit_group_of(root, data, None)]
        };
    }
    let owner = edit_owner(data);
    let mut groups: Vec<PathBuf> = fs::read_dir(harness_core::state::directory(root).join("edits"))
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.path())
        .filter(|group| fs::read_to_string(group.join("owner")).is_ok_and(|text| text == owner))
        .collect();
    groups.sort();
    groups
}

/// Name of the group's current batch folder; a missing, empty or unsafe `current` file means none.
fn current_batch_name(group: &Path) -> Option<String> {
    let name = fs::read_to_string(group.join("current")).ok()?;
    (!name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))
        .then_some(name)
}

/// The first current batch folder among the groups this stop answers for that holds at least one
/// file and no `.verified` marker, with its files as sorted repo-relative paths.
fn unverified_batch(root: &Path, data: &Value) -> Option<(PathBuf, Vec<String>)> {
    fn collect(dir: &Path, base: &Path, out: &mut Vec<String>) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            if kind.is_dir() {
                collect(&path, base, out);
            } else if path != base.join(".verified") {
                if let Ok(rel) = path.strip_prefix(base) {
                    out.push(rel.to_string_lossy().replace('\\', "/"));
                }
            }
        }
    }
    stop_groups(root, data).into_iter().find_map(|group| {
        let dir = group.join(current_batch_name(&group)?);
        if !dir.is_dir() || dir.join(".verified").exists() {
            return None;
        }
        let mut files = vec![];
        collect(&dir, &dir, &mut files);
        files.sort();
        (!files.is_empty()).then_some((dir, files))
    })
}

/// Plan hash stored in the plan file the active task is bound to. `task::completion` reports the
/// recomputed hash, which changes with every source edit; the bound plan hash does not.
fn bound_plan_hash(root: &Path) -> Option<String> {
    let pointer = harness_core::state::directory(root).join("active-task.json");
    let active: Value = serde_json::from_slice(&fs::read(pointer).ok()?).ok()?;
    if let Some(hash) = active["plan_hash"].as_str() {
        return Some(hash.to_owned());
    }
    let plan: Value = serde_json::from_slice(&fs::read(active["plan"].as_str()?).ok()?).ok()?;
    plan["plan_hash"].as_str().map(str::to_owned)
}

/// Current UTC time as `YYYY-MM-DDTHH:MM:SSZ`.
fn utc_now() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // Civil date from days since 1970-01-01 (proleptic Gregorian calendar).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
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
/// SessionStart remains the compatibility fallback when UserPromptSubmit is unavailable.
fn checkpoint(root: &Path, c: &Config, data: &Value) -> Result<()> {
    let marker = session_marker(root, data);
    // `reported` survives a new turn: it is what the previous Stop already told the engineer.
    let reported = fs::read(&marker)
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .map_or(Value::Null, |prior| prior["reported"].clone());
    let mut fresh = json!({
        "start":completion_input_fingerprint(root, c)?,
        "task":task_activation(root)?,
        "drafts":draft_snapshot(root),
        "prompted":false
    });
    if !reported.is_null() {
        fresh["reported"] = reported;
    }
    write_json(&marker, &fresh)
}

/// Digest of a set of missing entries, order-independent: SHA-256 hex of the sorted entries joined
/// by line ends. Stop compares it with the digest of the last report to avoid repeating it.
fn missing_digest(missing: &Value) -> String {
    let mut entries: Vec<String> = missing
        .as_array()
        .map(|v| {
            v.iter()
                .map(|e| e.as_str().map_or_else(|| e.to_string(), str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    entries.sort();
    lower_hex(Sha256::digest(entries.join("\n").as_bytes()))
}

const STOP_REASON_LIMIT: usize = 1500;

/// The missing entries of a completion result in at most `budget` characters, grouped by cause:
/// plan stale (with the fingerprint parts that differ), unresolved decisions, fresh verification,
/// planned tests, coverage labels, reviews, other. Causes are numbered and joined by `; `; when
/// not all fit, the text ends at the last whole cause with `and K more causes`.
fn group_missing(missing: &[String], comparison: &Value, budget: usize) -> String {
    const STALE: &str = "plan is stale or modified; regenerate after final changes";
    const UNRESOLVED: &str = "task has unresolved decisions or coverage gaps";
    let (mut stale, mut unresolved) = (false, false);
    let (mut gaps, mut in_gaps) = (0usize, false);
    let (mut profiles, mut tests, mut labels, mut reviews) =
        (Vec::<&str>::new(), 0usize, 0usize, 0usize);
    let mut other: Vec<&str> = vec![];
    for entry in missing {
        let entry = entry.as_str();
        let known = if entry == STALE {
            stale = true;
            true
        } else if entry == UNRESOLVED {
            unresolved = true;
            in_gaps = true;
            continue;
        } else if let Some(profile) = entry.strip_prefix("missing fresh verification: ") {
            profiles.push(profile);
            true
        } else if entry.contains("planned test") && entry.contains("has no passing junit result") {
            tests += 1;
            true
        } else if entry.starts_with("no passing check produced") {
            labels += 1;
            true
        } else if entry.contains("review") || entry.contains("hook receipts since verification") {
            reviews += 1;
            true
        } else {
            false
        };
        if known {
            in_gaps = false;
        } else if in_gaps && entry != "requirements lack passing evidence" {
            gaps += 1;
        } else {
            in_gaps = false;
            other.push(entry);
        }
    }
    let mut causes: Vec<String> = vec![];
    if stale {
        let parts: Vec<&str> = comparison["fingerprint_parts"]
            .as_array()
            .map(|v| v.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        causes.push(if parts.is_empty() {
            STALE.to_owned()
        } else {
            format!("{STALE} (parts differ: {})", parts.join(", "))
        });
    }
    if unresolved {
        causes.push(format!("{UNRESOLVED} ({gaps} gaps)"));
    }
    if !profiles.is_empty() {
        causes.push(format!(
            "{} profiles lack fresh verification: {}",
            profiles.len(),
            profiles.join(", ")
        ));
    }
    if tests > 0 {
        causes.push(format!("{tests} planned tests have no passing result"));
    }
    if labels > 0 {
        causes.push(format!("{labels} coverage labels have no passing check"));
    }
    if reviews > 0 {
        causes.push(format!("{reviews} review items missing"));
    }
    if !other.is_empty() {
        let mut text = other.iter().take(5).copied().collect::<Vec<_>>().join("; ");
        if other.len() > 5 {
            text.push_str(&format!("; and {} more", other.len() - 5));
        }
        causes.push(text);
    }
    let numbered: Vec<String> = causes
        .iter()
        .enumerate()
        .map(|(i, cause)| format!("{}) {cause}", i + 1))
        .collect();
    for take in (0..=numbered.len()).rev() {
        let mut text = numbered[..take].join("; ");
        if take < numbered.len() {
            if take > 0 {
                text.push_str("; ");
            }
            text.push_str(&format!("and {} more causes", numbered.len() - take));
        }
        if text.chars().count() <= budget || take == 0 {
            return text;
        }
    }
    String::new()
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

/// Whether `path` steps up with `..` out of a folder that does not exist. The file system cannot
/// resolve such a path and no shell enters it, so [`normalized_parent`] refuses it; the path
/// rules cannot say where it points.
fn parent_step_after_missing(path: &Path) -> bool {
    use std::path::Component;
    let mut walked = PathBuf::new();
    let mut missing = false;
    for component in path.components() {
        if missing && component == Component::ParentDir {
            return true;
        }
        walked.push(component);
        if !missing && matches!(component, Component::Normal(_)) {
            missing = fs::symlink_metadata(&walked)
                .is_err_and(|error| error.kind() == io::ErrorKind::NotFound);
        }
    }
    false
}

/// Whether the system would resolve `path` although it steps up out of a missing folder: Windows
/// folds `..` by name before it reads the disk, so there `missing\..` resolves. Such a path is
/// refused there as the resolution refuses it elsewhere, where the missing folder stops it, so
/// that both systems judge the same paths the same way. Always false elsewhere.
fn folds_past_missing(path: &Path) -> bool {
    cfg!(windows) && parent_step_after_missing(path)
}

/// Resolve existing parent aliases while preserving a possibly new file or directory suffix.
/// The final file is not followed here: routing precedes the snapshot's canonical escape check.
fn normalized_parent(path: &Path) -> Result<PathBuf> {
    let mut ancestor = path.parent().ok_or("edit path has no parent")?;
    let mut suffix = vec![path.file_name().ok_or("edit path has no filename")?];
    if folds_past_missing(path) {
        return Err("edit path has no existing ancestor".into());
    }
    loop {
        match canonical(ancestor) {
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
    // The word of another client's usage hook, or the word under which another client names
    // its event in the input: nothing to do here.
    if matches!(event, "model-request" | "event") {
        return Ok(0);
    }
    let mut raw = String::new();
    let _ = io::stdin().read_to_string(&mut raw);
    let data: Value = serde_json::from_str(&raw).unwrap_or(Value::Null);
    if ignored_cursor_input(root, event, &data) {
        return Ok(0);
    }
    degraded_event(root, event, error, &data)
}

/// The answer of [`degraded`] for the hook input `data`, in the shape Claude Code sends.
/// [`degraded`] reads the input from standard input and calls this; an adapter of another client
/// translates its input first.
pub fn degraded_event(root: &Path, event: &str, error: &str, data: &Value) -> Result<i32> {
    let notice = format!(
        "Harness policy is invalid and routing is unavailable: {error}. Repair tools/harness/ and run self-check; this is not verification success."
    );
    match event {
        "pre-tool" => {
            let tool = data["tool_name"].as_str().unwrap_or("");
            // A tool that no rule judges (`TodoWrite`, a tool of an MCP server) stays allowed, as
            // when the matcher does not send it to the hook.
            if !tool.is_empty() && !JUDGED_TOOLS.contains(&tool) {
                return Ok(0);
            }
            let file = tool_path(data);
            let role = data["agent_type"].as_str().unwrap_or("");
            let mut repair = false;
            // The two launcher calls that fix a broken install stay reachable for every role, or an
            // agent that added a policy key before rebuilding the runner could not run `bootstrap`.
            if tool == "Bash"
                && repair_launcher_call(data["tool_input"]["command"].as_str().unwrap_or(""))
            {
                emit(
                    json!({"hookSpecificOutput":{"hookEventName":"PreToolUse","additionalContext":notice}}),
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
                // A repair names the area by the path as written or with its parents resolved.
                // The fully resolved form only adds a requirement: it cannot stand in for those
                // forms, and a link that leaves the area or the checkout is not a repair.
                let named = !written_forms(&path, root)?.is_empty();
                let stays = resolved_form(&path).is_none_or(|p| {
                    p.strip_prefix(root)
                        .is_ok_and(|p| p.starts_with("tools/harness"))
                });
                let forms = relative_forms(&path, root)?;
                repair = named && stays && forms.iter().all(|p| p.starts_with("tools/harness"));
            }
            if repair {
                emit(
                    json!({"hookSpecificOutput":{"hookEventName":"PreToolUse","additionalContext":notice}}),
                );
            } else {
                // The activity writer needs no policy; a failed write is ignored there.
                let decision = Decision {
                    session: session_key(data),
                    role,
                    program: String::new(),
                    harness_command: None,
                };
                deny_rule(
                    root,
                    &decision,
                    "policy-invalid",
                    tool,
                    &format!(
                        "{notice} Until the policy loads, only reads and edits under tools/harness/, `bash tools/harness.sh bootstrap` and `bash tools/harness.sh self-check` are allowed."
                    ),
                );
            }
        }
        "session-start" => emit(
            json!({"hookSpecificOutput":{"hookEventName":"SessionStart","additionalContext":notice}}),
        ),
        "post-edit" => emit(
            json!({"hookSpecificOutput":{"hookEventName":"PostToolUse","additionalContext":notice}}),
        ),
        "stop" => emit(json!({"systemMessage":notice})),
        "prompt-start" | "session-end" | "subagent-start" | "subagent-stop" | "plan-approved" => {}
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
fn agent_model_check(root: &Path, guard: &AgentModelGuard, input: &Value) -> PreToolVerdict {
    let kind = input["subagent_type"].as_str().unwrap_or("");
    let requested = input["model"].as_str().unwrap_or("").trim();
    // Only plain definition names map to a file; this also keeps `..` and `:` out of the path.
    if requested.is_empty()
        || kind.is_empty()
        || !kind
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_')
    {
        return PreToolVerdict::Allow;
    }
    let path = root.join(&guard.agents_dir).join(format!("{kind}.md"));
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return PreToolVerdict::Allow,
        Err(error) => {
            return PreToolVerdict::Context(format!("Agent model guard skipped: cannot read definition of '{kind}' ({error}). This is not an approval of the override."));
        }
    };
    let Some(pinned) = frontmatter_model(&text) else {
        return PreToolVerdict::Allow;
    };
    if pinned.eq_ignore_ascii_case(requested) {
        return PreToolVerdict::Allow;
    }
    PreToolVerdict::rule("agent-model", format!(
        "Agent '{kind}' pins model '{pinned}' in its definition; the override '{requested}' is rejected. Omit `model` to use the pinned model."
    ))
}

/// What a pre-tool denial receipt records about the call besides its rule and tool: the session
/// key, the reported role and, for Bash, the program and harness command word of the first clause.
/// None of them holds an argument, a path, command text or a raw session ID.
struct Decision<'a> {
    session: String,
    role: &'a str,
    program: String,
    harness_command: Option<&'static str>,
}

/// The program and the harness command word of the first clause of a Bash command line.
///
/// The program is the one the Bash checks find behind wrappers: the file name of the first word of
/// `command_argv` for the last of `clause_readings`, the reading with every wrapper rewritten, so
/// a wrapper's option or option value is never taken. `wrappers` is the policy's
/// `tool_guard.wrappers`. It is the empty string when the command does not split, no program is
/// left, or the name is not a plain program name. The command word is taken from the same argv
/// after `strip_launchers` when the program there is a harness program: a word of
/// `machine::COMMANDS` or `LAUNCHER_COMMANDS` by name, any other word `other`, and `None` without
/// a command word or without a harness program.
fn first_clause_program(command: &str, wrappers: &[String]) -> (String, Option<&'static str>) {
    let Some(words) = crate::command_policy::clauses(command)
        .ok()
        .and_then(|clauses| clauses.into_iter().next())
    else {
        return (String::new(), None);
    };
    let file_name = |word: &String| program_file(word);
    let readings = clause_readings(words, wrappers);
    let argv = readings
        .last()
        .map(|reading| crate::command_policy::command_argv(reading, wrappers).0)
        .unwrap_or_default();
    let program = argv
        .first()
        .map(file_name)
        .filter(|name| {
            !name.starts_with('-')
                && name
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '+' | '-'))
        })
        .unwrap_or_default();
    let launched = crate::command_policy::strip_launchers(argv);
    let harness = launched.first().is_some_and(|first| {
        crate::command_policy::HARNESS_PROGRAMS.contains(&file_name(first).as_str())
    });
    let command_word = harness
        .then(|| crate::command_policy::harness_command(launched))
        .flatten()
        .map(|word| {
            harness_core::machine::COMMANDS
                .iter()
                .chain(crate::command_policy::LAUNCHER_COMMANDS.iter())
                .find(|known| **known == word)
                .copied()
                .unwrap_or("other")
        });
    (program, command_word)
}

/// Receipt for a pre-tool denial: `decision`, the `rule` that fired and its `reason_id`, the tool,
/// and the fields of `Decision`, so denial counts can be measured from `activity`. Never records
/// the command text or the denial explanation.
fn record_decision(root: &Path, decision: &Decision, rule: &str, reason_id: &str, tool: &str) {
    let mut row = json!({
        "decision": "deny",
        "rule": rule,
        "reason_id": reason_id,
        "tool": tool,
        "session": decision.session,
        "role": decision.role,
        "program": decision.program,
    });
    if let Some(word) = decision.harness_command {
        row["harness_command"] = json!(word);
    }
    let _ = operations::activity_with(root, "hook-decision", "pre-tool", row);
}

/// Record the decision with the rule name as reason id, then emit the native PreToolUse denial.
fn deny_rule(root: &Path, decision: &Decision, rule: &str, tool: &str, reason: &str) {
    record_decision(root, decision, rule, rule, tool);
    deny(reason);
}

thread_local! {
    /// Answers held back by [`captured`]; `None` while answers go to standard output.
    static CAPTURED: std::cell::RefCell<Option<Vec<Value>>> = const { std::cell::RefCell::new(None) };
}

/// Give one hook answer to the host: a line on standard output, or the list of [`captured`]
/// while it runs.
fn emit(answer: Value) {
    let held = CAPTURED.with(|cell| match cell.borrow_mut().as_mut() {
        Some(list) => {
            list.push(answer.clone());
            true
        }
        None => false,
    });
    if !held {
        println!("{answer}");
    }
}

/// Run `work` and return its result with the hook answers it would have printed, in order;
/// nothing is printed. For an adapter whose host sends several file changes in one tool call and
/// reads one answer: it judges each change and prints the answer it chooses.
pub fn captured<T>(work: impl FnOnce() -> T) -> (T, Vec<Value>) {
    let outer = CAPTURED.with(|cell| cell.replace(Some(Vec::new())));
    let result = work();
    let answers = CAPTURED.with(|cell| cell.replace(outer));
    (result, answers.unwrap_or_default())
}

/// Deny a pre-tool event that no rule can judge because its targets cannot be read, with the
/// `received` row, the decision row and the printed denial of any other pre-tool denial. `c` is
/// absent when the policy did not load; the role is then recorded as the event names it.
pub fn deny_unread(
    root: &Path,
    c: Option<&Config>,
    data: &Value,
    rule: &str,
    reason: &str,
) -> Result<()> {
    let tool = data["tool_name"].as_str().unwrap_or("");
    let session = session_key(data);
    operations::activity_with(
        root,
        "hook:pre-tool",
        "received",
        json!({"tool": tool, "session": session}),
    )?;
    let role = data["agent_type"].as_str().unwrap_or("");
    let decision = Decision {
        session,
        role: c.map_or(role, |c| reported_role(c, role)),
        program: String::new(),
        harness_command: None,
    };
    deny_rule(root, &decision, rule, tool, reason);
    Ok(())
}

/// Emit a native PreToolUse denial; explanations contain no command text or credential values.
fn deny(reason: &str) {
    emit(
        json!({"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":reason}}),
    );
}

/// The fully resolved form of `path`, a symbolic link in the last component followed too:
/// `fs::canonicalize` when the path exists. A dangling link is judged by its target text made
/// absolute against the link's folder (that folder's aliases resolved), following further links of
/// the chain. `None` for a path that does not exist and is not a link.
fn resolved_form(path: &Path) -> Option<PathBuf> {
    if let Ok(resolved) = harness_core::paths::canonicalize(path) {
        return Some(harness_core::paths::comparable(&resolved).unwrap_or(resolved));
    }
    let mut current = path.to_path_buf();
    let mut resolved = None;
    // A chain longer than the system's own limit is a loop; its last target is judged.
    for _ in 0..40 {
        let Ok(target) = fs::read_link(&current) else {
            break;
        };
        let next = match current.parent() {
            Some(folder) => folder.join(target),
            None => target,
        };
        let next = normalized_parent(&next).unwrap_or(next);
        resolved = Some(next.clone());
        current = next;
    }
    resolved.map(|form| harness_core::paths::comparable(&form).unwrap_or(form))
}

/// The forms of `path` every path rule tests: the path as written, with the symbolic links of its
/// existing parents resolved, and fully resolved (last component included) when it exists or is a
/// dangling link; on Windows also the file that a write of the name reaches (`written_form`). A deny
/// matches when any form matches; an allow-exception needs every form.
fn path_forms(path: &Path) -> Result<Vec<PathBuf>> {
    let mut forms = vec![path.to_path_buf(), normalized_parent(path)?];
    if let Some(written) = written_form(&forms[1]) {
        forms.extend(resolved_form(&written));
        forms.push(written);
    }
    forms.extend(resolved_form(path));
    compared_forms(forms)
}

/// The file that Windows writes for `path` when a name in it is not the name of that file: every
/// component read by [`written_name`]. `None` when each of them is, and always elsewhere, where a
/// `:` and a dot at the end are characters of the name like any other.
fn written_form(path: &Path) -> Option<PathBuf> {
    use std::path::Component;
    if !cfg!(windows) {
        return None;
    }
    let written: PathBuf = path
        .components()
        .map(|component| match component {
            Component::Normal(name) => name
                .to_str()
                .map_or(name, |name| std::ffi::OsStr::new(written_name(name))),
            other => other.as_os_str(),
        })
        .collect();
    (written != path).then_some(written)
}

/// The name of the file that Windows writes for the path component `name`. A `:` starts the name
/// of a stream of the file (`x.c::$DATA` is `x.c`, `x.c:s` is a stream of it), and the dots and
/// spaces at the end are dropped (`x.c.` becomes `x.c`). A name of which nothing is left stays. The
/// drive of a path is no component of this kind.
fn written_name(name: &str) -> &str {
    let file = name.split(':').next().unwrap_or(name);
    let file = file.trim_end_matches(['.', ' ']);
    if file.is_empty() {
        name
    } else {
        file
    }
}

/// `forms` in the form the hook compares with the checkout root
/// ([`harness_core::paths::comparable`]); an error when one of them has none, so a path that
/// cannot be compared with the root is refused instead of judged outside the checkout.
fn compared_forms(forms: Vec<PathBuf>) -> Result<Vec<PathBuf>> {
    forms
        .into_iter()
        .map(|form| {
            harness_core::paths::comparable(&form).ok_or_else(|| incomparable(&form).into())
        })
        .collect()
}

/// `path` canonical, in the form the hook compares with the checkout root
/// ([`harness_core::paths::comparable`]). Both sides of every comparison come from here or are
/// joined onto the root. An existing path that has no such form is an error.
fn canonical(path: impl AsRef<Path>) -> io::Result<PathBuf> {
    let resolved = harness_core::paths::canonicalize(path)?;
    harness_core::paths::comparable(&resolved).ok_or_else(|| incomparable(&resolved))
}

/// The error for a path that cannot be brought into the form of the checkout root.
fn incomparable(path: &Path) -> io::Error {
    io::Error::other(format!(
        "{} cannot be compared with the checkout root: it has no drive form",
        path.display()
    ))
}

/// Whether names of `path` are compared without regard to ASCII case: the path does not fully
/// resolve (it does not exist yet, or is a dangling link), so no form carries the real spelling.
/// An existing path is compared exactly, through its resolved form.
fn folds_case(path: &Path) -> bool {
    canonical(path).is_err()
}

/// `name == expected`, or equal without regard to ASCII case when `fold` is set.
fn same_name(name: &str, expected: &str, fold: bool) -> bool {
    name == expected || (fold && name.eq_ignore_ascii_case(expected))
}

/// `text.starts_with(prefix)`, or without regard to ASCII case when `fold` is set.
fn begins_with(text: &str, prefix: &str, fold: bool) -> bool {
    text.starts_with(prefix)
        || (fold
            && text.len() >= prefix.len()
            && text.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes()))
}

/// `text.ends_with(suffix)`, or without regard to ASCII case when `fold` is set.
fn ends_with(text: &str, suffix: &str, fold: bool) -> bool {
    text.ends_with(suffix)
        || (fold
            && text.len() >= suffix.len()
            && text.as_bytes()[text.len() - suffix.len()..].eq_ignore_ascii_case(suffix.as_bytes()))
}

/// [`protected_source`], also without regard to ASCII case when `fold` is set.
fn protected_name(path: &Path, c: &Config, fold: bool) -> bool {
    if protected_source(path, c) {
        return true;
    }
    if !fold {
        return false;
    }
    let name = path.to_string_lossy().replace('\\', "/");
    let file = path.file_name().map(|f| f.to_string_lossy());
    c.hooks
        .protected_names
        .iter()
        .any(|n| file.as_deref().is_some_and(|f| same_name(f, n, true)))
        || (c
            .hooks
            .protected_suffixes
            .iter()
            .any(|s| ends_with(&name, s, true))
            && harness_core::hooks::prefix_protects(c, |p| begins_with(&name, p, true)))
}

/// `path` with its `.` and `..` components folded by name alone, without asking the file system.
fn folded(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                } else if !out.has_root() {
                    out.push("..");
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Root-relative forms of `path` as written and with the symbolic links of its existing parents
/// resolved: the forms that say where the caller named a path. An allow that asks whether the path
/// was named inside an area asks these forms; the fully resolved form of [`path_forms`] can only
/// add a requirement to such an allow.
fn written_forms(path: &Path, root: &Path) -> Result<Vec<PathBuf>> {
    Ok(
        compared_forms(vec![path.to_path_buf(), normalized_parent(path)?])?
            .iter()
            .filter_map(|form| form.strip_prefix(root).ok().map(Path::to_path_buf))
            .collect(),
    )
}

/// Root-relative forms of [`path_forms`], so alias resolution and links cannot weaken routing.
fn relative_forms(path: &Path, root: &Path) -> Result<Vec<PathBuf>> {
    Ok(path_forms(path)?
        .into_iter()
        .filter_map(|candidate| candidate.strip_prefix(root).ok().map(Path::to_path_buf))
        .collect())
}
fn control_source(path: &Path, root: &Path, c: &Config) -> Result<bool> {
    let fold = folds_case(path);
    Ok(relative_forms(path, root)?.iter().any(|p| {
        let p = p.to_string_lossy().replace('\\', "/");
        c.hooks.control_paths.iter().any(|n| {
            same_name(&p, n, fold)
                || (n.ends_with('/')
                    && (begins_with(&p, n, fold)
                        || same_name(p.trim_end_matches('/'), n.trim_end_matches('/'), fold)))
        })
    }))
}
/// The host's local settings file, relative to a checkout root. It holds the engineer's own
/// permission rules, so no role changes it, whatever the policy lists.
const LOCAL_SETTINGS: &str = ".claude/settings.local.json";
/// Why an edit or a shell write of [`LOCAL_SETTINGS`] is denied.
const LOCAL_SETTINGS_MESSAGE: &str = "`.claude/settings.local.json` is the engineer's local host settings file and holds their own permission rules; no agent role changes it. A permission rule is added by the engineer through the host's own permission prompt.";
/// Test whether a path is the host's local settings file of this checkout or, in a linked
/// worktree, of the main checkout, which the host applies in every worktree.
fn local_settings_path(path: &Path, root: &Path) -> Result<bool> {
    let fold = folds_case(path);
    let named = |root: &Path| -> Result<bool> {
        Ok(relative_forms(path, root)?.iter().any(|p| {
            same_name(
                &p.to_string_lossy().replace('\\', "/"),
                LOCAL_SETTINGS,
                fold,
            )
        }))
    };
    if named(root)? {
        return Ok(true);
    }
    match crate::installation::main_checkout_local_settings(root)
        .as_deref()
        .and_then(|file| file.parent()?.parent())
        .and_then(harness_core::paths::comparable)
    {
        Some(main) => named(&main),
        None => Ok(false),
    }
}
/// Test whether a path is an SDK source or lies under a protected prefix.
fn sdk_source_path(path: &Path, root: &Path, c: &Config) -> Result<bool> {
    let fold = folds_case(path);
    Ok(relative_forms(path, root)?.iter().any(|p| {
        let n = p.to_string_lossy().replace('\\', "/");
        protected_name(p, c, fold)
            || c.hooks.protected_prefixes.iter().any(|prefix| {
                same_name(n.trim_end_matches('/'), prefix.trim_end_matches('/'), fold)
                    || begins_with(&n, prefix, fold)
            })
    }))
}
/// Test whether a directory pathspec contains a control or SDK source path, so restoring it
/// would overwrite protected files. The repository root covers everything.
fn covers_protected(path: &Path, root: &Path, c: &Config) -> Result<bool> {
    let fold = folds_case(path);
    Ok(relative_forms(path, root)?.iter().any(|p| {
        let n = p.to_string_lossy().replace('\\', "/");
        let n = n.trim_matches('/');
        n.is_empty()
            || n == "."
            || c.hooks
                .control_paths
                .iter()
                .chain(c.hooks.protected_prefixes.iter())
                .any(|inner| begins_with(inner, &format!("{n}/"), fold))
    }))
}
/// A shell or Git denial: its stable reason id, which the hook-decision receipt records, and its
/// message. The id is never derived from the message.
type ShellReason = (&'static str, &'static str);
/// Denial of a shell write into the shared review store (`harness-shared`). Recorded under rule
/// `git-metadata`, whose receipts carry the rule name as reason id.
const SHARED_STORE_WRITES: ShellReason = ("shared-store-write", "Review receipts and review texts are written by the harness, not by hand. Run the review through its command.");
/// Denial of a shell write into the runtime directory outside its output folder. Recorded under
/// rule `git-metadata`, like `SHARED_STORE_WRITES`.
const RUNTIME_RECORD_WRITES: ShellReason = (
    "runtime-record-write",
    crate::command_policy::RUNTIME_RECORDS_MESSAGE,
);
const PATCH_WRITES: ShellReason = (
    "patch-apply",
    "Patch application writes files; use Edit or Write. git apply is denied for every role.",
);
const TREE_REWRITES: ShellReason = ("git-tree-rewrite", "This Git command rewrites working-tree files (reset --hard, clean -f, merge, cherry-pick, revert, read-tree -u, checkout-index, or mv of SDK or control paths); use Edit or Write. It is denied for every role.");
const TREE_RESTORE_WRITES: ShellReason = ("git-tree-restore", "Restoring tracked paths overwrites files; use Edit or Write. git checkout/restore of SDK sources or control paths is denied for every role.");
/// `git update-index --cacheinfo` or `--index-info`: staged content that is not the work tree's.
const INDEX_STAGES: ShellReason = ("git-tree-delete", "git update-index --cacheinfo and --index-info stage content that is not in the working tree. For SDK sources and control paths, and for paths read from standard input, it is denied for every role. Stage the file with git add.");
const TREE_DELETES: ShellReason = ("git-tree-delete", "git rm deletes working-tree files. For SDK sources and control paths it is denied for every role. Ask the engineer to delete the file in their own terminal.");
/// Classify Git commands that overwrite working-tree files: patch application and stash
/// replay are always denied, path restores, moves and `git rm` deletions (also staged with
/// `git update-index --force-remove` or `--remove`) only when they name (or cover) SDK or control
/// paths. Dry-run apply flags (`--check`, `--stat`, `--numstat`,
/// `--summary`) write nothing.
fn git_tree_write(
    root: &Path,
    c: &Config,
    cwd: Option<&Path>,
    argv: &[String],
) -> Result<Option<ShellReason>> {
    // Denied when any reading of the global options is denied, the plain reading first.
    for at in crate::command_policy::git_subcommand_readings(argv) {
        if let Some(reason) = git_tree_write_at(root, c, cwd, argv, at)? {
            return Ok(Some(reason));
        }
    }
    Ok(None)
}
/// `git_tree_write` for one reading: the subcommand stands at `argv[i]`.
fn git_tree_write_at(
    root: &Path,
    c: &Config,
    cwd: Option<&Path>,
    argv: &[String],
    i: usize,
) -> Result<Option<ShellReason>> {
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
        "rm" => {
            // Options end at `--`; every word after it is a pathspec, whatever it looks like.
            let dashdash = args.iter().position(|a| a == "--");
            let (options, after) = match dashdash {
                Some(p) => (&args[..p], &args[p + 1..]),
                None => (args, &args[..0]),
            };
            let has = |flag: &str| options.iter().any(|a| a == flag);
            // A dry run deletes nothing. `--cached` keeps the file but stages its deletion, which
            // the next commit records, so it is judged like a plain `git rm`.
            let dry = has("--dry-run")
                || options
                    .iter()
                    .any(|a| a.starts_with('-') && !a.starts_with("--") && a[1..].contains('n'));
            if dry {
                return Ok(None);
            }
            if options
                .iter()
                .any(|a| a == "--pathspec-from-file" || a.starts_with("--pathspec-from-file="))
            {
                return Ok(Some(TREE_DELETES));
            }
            for spec in options.iter().filter(|a| !a.starts_with('-')).chain(after) {
                // Pathspec magic and globs can name a protected path without spelling it.
                if spec.starts_with(':') || spec.contains(['*', '?', '[']) {
                    return Ok(Some(TREE_DELETES));
                }
                let path = if Path::new(spec).is_absolute() {
                    PathBuf::from(spec)
                } else if let Some(cwd) = cwd {
                    cwd.join(spec)
                } else {
                    return Ok(Some(TREE_DELETES));
                };
                if control_source(&path, root, c)?
                    || sdk_source_path(&path, root, c)?
                    || covers_protected(&path, root, c)?
                {
                    return Ok(Some(TREE_DELETES));
                }
            }
            return Ok(None);
        }
        "update-index" => {
            // `--force-remove`, and `--remove` when the file is missing in the working tree, stage
            // the deletion that `git rm --cached` stages. Git accepts unique abbreviations.
            let removes = args.iter().any(|a| {
                (a.starts_with("--force-r") && "--force-remove".starts_with(a.as_str()))
                    || (a.starts_with("--rem") && "--remove".starts_with(a.as_str()))
            });
            // `--index-info` reads index entries from standard input, which cannot be seen.
            if args
                .iter()
                .any(|a| a.len() >= 5 && "--index-info".starts_with(a.as_str()))
            {
                return Ok(Some(INDEX_STAGES));
            }
            // `--cacheinfo MODE,OBJECT,PATH`, `--cacheinfo=MODE,OBJECT,PATH` and
            // `--cacheinfo MODE OBJECT PATH` stage an object that need not be in the work tree.
            let mut at = 0;
            while at < args.len() {
                let a = &args[at];
                // Git takes a unique abbreviation: `--cac` and longer prefixes are `--cacheinfo`.
                let (name, attached) = match a.split_once('=') {
                    Some((name, value)) => (name, Some(value)),
                    None => (a.as_str(), None),
                };
                let cacheinfo = name.len() >= 5 && "--cacheinfo".starts_with(name);
                let path = if let (true, Some(value)) = (cacheinfo, attached) {
                    value.splitn(3, ',').nth(2).map(str::to_owned)
                } else if cacheinfo {
                    match args.get(at + 1) {
                        Some(value) if value.contains(',') => {
                            value.splitn(3, ',').nth(2).map(str::to_owned)
                        }
                        Some(_) => args.get(at + 3).cloned(),
                        None => None,
                    }
                } else {
                    at += 1;
                    continue;
                };
                at += 1;
                let Some(spec) = path else {
                    return Ok(Some(INDEX_STAGES));
                };
                let path = if Path::new(&spec).is_absolute() {
                    PathBuf::from(&spec)
                } else if let Some(cwd) = cwd {
                    cwd.join(&spec)
                } else {
                    return Ok(Some(INDEX_STAGES));
                };
                if spec.contains(['*', '?', '[', '$', '`'])
                    || control_source(&path, root, c)?
                    || sdk_source_path(&path, root, c)?
                    || covers_protected(&path, root, c)?
                {
                    return Ok(Some(INDEX_STAGES));
                }
            }
            if !removes {
                return Ok(None);
            }
            // Paths read from standard input cannot be seen.
            if has("--stdin") {
                return Ok(Some(TREE_DELETES));
            }
            for spec in args.iter().filter(|a| !a.starts_with('-')) {
                // The shell expands a glob before Git sees the word.
                if spec.contains(['*', '?', '[']) {
                    return Ok(Some(TREE_DELETES));
                }
                let path = if Path::new(spec).is_absolute() {
                    PathBuf::from(spec)
                } else if let Some(cwd) = cwd {
                    cwd.join(spec)
                } else {
                    return Ok(Some(TREE_DELETES));
                };
                if control_source(&path, root, c)?
                    || sdk_source_path(&path, root, c)?
                    || covers_protected(&path, root, c)?
                {
                    return Ok(Some(TREE_DELETES));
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
/// The checkout's Git directory and the common Git directory, canonical, asked from Git once per
/// process (one hook call). In a plain checkout both are `<root>/.git`; in a linked worktree both
/// lie outside the root. `None` when Git cannot name them.
fn git_directories(root: &Path) -> Option<[PathBuf; 2]> {
    static DIRECTORIES: std::sync::OnceLock<
        std::sync::Mutex<BTreeMap<PathBuf, Option<[PathBuf; 2]>>>,
    > = std::sync::OnceLock::new();
    let mut known = DIRECTORIES
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    known
        .entry(root.to_path_buf())
        .or_insert_with(|| {
            let out = git(
                root,
                &[
                    "rev-parse",
                    "--path-format=absolute",
                    "--absolute-git-dir",
                    "--git-common-dir",
                ],
            )
            .ok()?;
            let text = String::from_utf8(out).ok()?;
            let mut lines = text.lines().map(|line| {
                let dir = PathBuf::from(line);
                canonical(&dir).unwrap_or(dir)
            });
            let dirs = [lines.next()?, lines.next()?];
            dirs.iter().all(|dir| dir.is_absolute()).then_some(dirs)
        })
        .clone()
}

/// Whether `path` is Git metadata: its form relative to the root starts with `.git`, or, lexically
/// or with symbolic links of its existing parents resolved, it lies inside the Git directory or the
/// common Git directory (outside the root in a linked worktree). When Git cannot name those
/// directories, any component named `.git` counts (fail closed).
fn metadata_path(path: &Path, root: &Path) -> Result<bool> {
    let fold = folds_case(path);
    let dot_git = |name: &std::ffi::OsStr| same_name(&name.to_string_lossy(), ".git", fold);
    if relative_forms(path, root)?.iter().any(|p| {
        p.components()
            .next()
            .is_some_and(|n| dot_git(n.as_os_str()))
    }) {
        return Ok(true);
    }
    let forms = path_forms(path)?;
    Ok(match git_directories(root) {
        Some(dirs) => forms
            .iter()
            .any(|form| dirs.iter().any(|dir| form.starts_with(dir))),
        None => forms
            .iter()
            .any(|form| form.components().any(|c| dot_git(c.as_os_str()))),
    })
}

/// Whether one of the forms of `path` lies in the review store shared by all worktrees
/// (`.git/harness-shared`, in a linked worktree `<common dir>/harness-shared`). Only the harness
/// writes there; the name selects the denial text of a shell write.
fn shared_store_path(path: &Path, root: &Path) -> Result<bool> {
    let mut stores = vec![root.join(".git").join("harness-shared")];
    stores.extend(git_directories(root).map(|[_, common]| common.join("harness-shared")));
    Ok(path_forms(path)?
        .iter()
        .any(|form| stores.iter().any(|store| form.starts_with(store))))
}

/// A runtime name that is not a harness record for the denial text: task drafts and the active
/// task pointer, compared without regard to ASCII case. A shell write into them keeps the general
/// Git metadata text.
fn excluded_runtime_name(name: &std::ffi::OsStr) -> bool {
    let name = name.to_string_lossy();
    same_name(&name, "tasks", true) || begins_with(&name, "active-task.json", true)
}

/// Whether every form of [`path_forms`] of `path` (each first folded by name when `fold` is set)
/// lies below the harness runtime directory of the Git directory (`.git/harness/`) with names
/// that `accept` takes, given the names below the runtime directory. A form outside the root that
/// lies in the Git directories of a linked worktree is held to the same rule against the real
/// runtime directory; a form elsewhere outside the root is not Git metadata and is not judged.
fn runtime_forms(
    path: &Path,
    root: &Path,
    fold: bool,
    accept: impl Fn(&[&std::ffi::OsStr]) -> bool,
) -> Result<bool> {
    let normal = |p: &Path| {
        p.components()
            .all(|c| matches!(c, std::path::Component::Normal(_)))
    };
    let dirs = git_directories(root);
    // The runtime directory as `state::directory` gives it, with existing aliases resolved.
    let runtime = harness_core::state::directory(root);
    let runtime = normalized_parent(&runtime.join("x"))
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or(runtime);
    Ok(path_forms(path)?.iter().all(|form| {
        let form = if fold { folded(form) } else { form.clone() };
        if let Ok(p) = form.strip_prefix(root) {
            let names: Vec<_> = p.components().map(|c| c.as_os_str()).collect();
            return names.len() > 2
                && names[0] == ".git"
                && names[1] == "harness"
                && normal(p)
                && accept(&names[2..]);
        }
        // Outside the root: only the Git directories of a linked worktree are judged here;
        // other places are not Git metadata. Without the directories nothing counts.
        let Some([git_dir, common]) = &dirs else {
            return false;
        };
        if !form.starts_with(git_dir) && !form.starts_with(common) {
            return true;
        }
        form.strip_prefix(&runtime).is_ok_and(|rest| {
            let names: Vec<_> = rest.components().map(|c| c.as_os_str()).collect();
            !names.is_empty() && normal(rest) && accept(&names)
        })
    }))
}

/// Whether `path` is a file below the output folder of the harness runtime directory
/// (`.git/harness/out/`, `paths --json` field `output`), the only place in the Git directories
/// that a shell write may target. The rest of the runtime directory holds what the harness writes
/// and its gates read, the shared review store (`harness-shared`) is written only by the harness,
/// and every other Git path stays denied. Every form of [`path_forms`] must qualify, so `..`, a
/// link in the output folder or another spelling of its name do not reach outside it.
fn runtime_output_path(path: &Path, root: &Path) -> Result<bool> {
    runtime_forms(path, root, false, |names| {
        names.len() > 1 && names[0] == harness_core::state::OUTPUT_DIR
    })
}

/// Whether `path`, with `..` folded by name, lies in the runtime directory outside task drafts and
/// the active task pointer: a harness record. Only selects the denial text of a shell write that
/// [`runtime_output_path`] refused; the names that [`excluded_runtime_name`] matches keep the
/// general Git metadata text.
fn runtime_record_path(path: &Path, root: &Path) -> Result<bool> {
    runtime_forms(path, root, true, |names| !excluded_runtime_name(names[0]))
}

/// Whether a repository-relative form of the path is listed: an exact path, or a listed prefix
/// that ends in `/`.
fn path_listed(listed: &[String], forms: &[PathBuf]) -> bool {
    forms.iter().any(|form| {
        let name = form.to_string_lossy().replace('\\', "/");
        listed
            .iter()
            .any(|item| name == *item || (item.ends_with('/') && name.starts_with(item.as_str())))
    })
}

/// Require one ready draft and an approved edit path unless the comment route applies, then hold a
/// production path of a tested requirement until its Red is recorded, and while its repair loop is
/// blocked. Returns the rule name (`contract-gate`, `red-gate` or `repair-limit`) and the denial
/// text.
fn edit_gate_reason(
    root: &Path,
    c: &Config,
    role: &str,
    path: &Path,
) -> Result<Option<(&'static str, String)>> {
    let Some(gate) = &c.hooks.contract_gate else {
        return Ok(None);
    };
    if gate.comment_only_agents.iter().any(|name| name == role) {
        return Ok(None);
    }
    let forms = relative_forms(path, root)?;
    let Some(paths) = task::approved_edit_paths(root) else {
        return Ok(Some((
            "contract-gate",
            "Editing SDK sources, tests and build inputs needs one unarchived task at stage ready \
             (intent, spec and plan approved)."
                .to_owned(),
        )));
    };
    if !forms
        .iter()
        .all(|form| path_listed(&paths, std::slice::from_ref(form)))
    {
        return Ok(Some((
            "contract-gate",
            "Path is outside the ready task's approved Edit paths. Reopen plan review for a scope change."
                .to_owned(),
        )));
    }
    // A path is held when any of its forms is held.
    for form in &forms {
        let rel = form.to_string_lossy().replace('\\', "/");
        if let Some(held) = task::red_gate(root, &rel) {
            return Ok(Some(("red-gate", red_gate_message(&held))));
        }
    }
    // After Red: a requirement whose repair loop is blocked keeps its production paths closed, and
    // a blocked verification or review loop keeps every production path closed.
    for form in &forms {
        let rel = form.to_string_lossy().replace('\\', "/");
        if let Some(message) = task::repair_limit(root, c, &rel) {
            return Ok(Some(("repair-limit", message)));
        }
    }
    Ok(None)
}

/// Denial text of the Red gate.
fn red_gate_message(held: &task::RedGate) -> String {
    if held.requirements.is_empty() {
        return "The ready task's approval or Red records cannot be read, so production code stays \
                closed. Run `bash tools/harness.sh task-assess` and record Red again with task-red."
            .to_owned();
    }
    if held.tests.is_empty() {
        return format!(
            "{}: no planned test in plan.md P5 covers this requirement, so its production code \
             stays closed. Add the test to P5 and approve the plan again.",
            held.requirements.join(", ")
        );
    }
    format!(
        "{}: production code for this requirement opens after its Red is recorded. Write and \
         register the planned test ({}), run it focused, then \
         `bash tools/harness.sh task-red --input TASK.json --run RUN --case TEST=TEXT`.",
        held.requirements.join(", "),
        held.tests.join(", ")
    )
}

/// Denial text when the contract gate blocks dispatch of an implementation agent, else `None`.
fn dispatch_gate_reason(root: &Path, c: &Config, input: &Value) -> Option<String> {
    let gate = c.hooks.contract_gate.as_ref()?;
    let kind = input["subagent_type"].as_str().unwrap_or("");
    if !gate.implementation_agents.iter().any(|name| name == kind)
        || task::approved_edit_paths(root).is_some()
    {
        return None;
    }
    Some(format!(
        "Dispatching {kind} needs a task at stage ready (intent, spec and plan approved). Finish \
         the approvals."
    ))
}

/// Whether `path` is a regular file location strictly inside the task drafts root
/// (`<runtime dir>/tasks`). A symlink at the final component is refused so a draft path cannot
/// redirect a write elsewhere in the Git directory.
fn task_draft_path(path: &Path, root: &Path) -> Result<bool> {
    Ok(task_draft_location(path, root)?.is_some())
}

/// The part of `path` below the task drafts root when [`task_draft_path`] holds, such as
/// `ID/spec.md`; None otherwise.
fn task_draft_location(path: &Path, root: &Path) -> Result<Option<PathBuf>> {
    let drafts = harness_core::state::directory(root).join("tasks");
    // Resolve aliases (such as /var on macOS) even before the drafts folder exists.
    let drafts = normalized_parent(&drafts.join("x"))
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or(drafts);
    let resolved = normalized_parent(path)?;
    let linked = fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink());
    if linked || resolved == drafts {
        return Ok(None);
    }
    Ok(resolved.strip_prefix(&drafts).ok().map(Path::to_path_buf))
}

/// Markdown files a task folder may hold besides `task.json`, with the stage count whose
/// approvals must be current before each is written: the three documents in order, the files of
/// the implementation cycle after the plan, and the tooling-gap block, which any stage can need.
const TASK_FOLDER_FILES: [(&str, usize); 9] = [
    ("intent.md", 0),
    ("spec.md", 1),
    ("plan.md", 2),
    ("red-baseline.md", 3),
    ("red-record.md", 3),
    ("deviations.md", 3),
    ("attempts.md", 3),
    ("outcome.md", 3),
    ("tooling-gap.md", 0),
];

/// Denial text for a Markdown file of a task folder whose `task.json` is missing or is not a task.
const UNREADABLE_TASK: &str = "task.json of this task cannot be read. Repair it first; until then \
     only task.json, intent.md and tooling-gap.md can be written.";

/// Manifest of an external red run; the folder that holds it lies directly in the task folder.
const EXTERNAL_RUN_MANIFEST: &str = "external-run.json";

/// Denial text for a file that a task folder does not hold.
fn unknown_task_file() -> String {
    let names: Vec<&str> = std::iter::once("task.json")
        .chain(TASK_FOLDER_FILES.iter().map(|(name, _)| *name))
        .collect();
    format!(
        "Task folders hold only the workflow's documents ({}). Put notes elsewhere.",
        names.join(", ")
    )
}

/// Denial text for writing `file` of `draft` before the approvals it needs are current, or for a
/// Markdown name a task folder does not hold. None when the write is in order.
fn document_order_reason(draft: &task::DraftState, file: &str) -> Option<String> {
    const STAGES: [&str; 3] = ["intent", "spec", "plan"];
    let Some(&(_, needed)) = TASK_FOLDER_FILES.iter().find(|(name, _)| *name == file) else {
        return Some(unknown_task_file());
    };
    let current = STAGES
        .iter()
        .position(|stage| *stage == draft.stage)
        .unwrap_or(STAGES.len());
    if current >= needed {
        return None;
    }
    let next = match draft.approvals.get(current).map(|(_, state)| *state) {
        Some(task::ApprovalState::Stale) => format!("revise {}.md", draft.stage),
        _ => format!("present {}.md and wait for approval", draft.stage),
    };
    Some(format!(
        "Write {file} only after {} is approved and current. The task is at stage {}. Next: {next}.",
        STAGES[needed - 1],
        draft.stage
    ))
}

/// Write order inside a task folder (`inside` is the path below the drafts root, `path` the file
/// itself): a Markdown file directly in an unarchived task's folder is judged by
/// [`document_order_reason`]. In a folder without a readable `task.json` only the files no
/// approval gates are writable, so breaking the task file does not open the later documents. Any
/// other file directly in a task folder except `task.json` is refused like an unknown Markdown
/// name, and so is a file in a subfolder, with one exception one level down: a file of an
/// external-run folder, which is a folder whose `external-run.json` is the file written or is
/// already on disk. The `superseded` folder, in any case of its name, is never one: only plan
/// re-approval writes there, and a file system that ignores case takes `SUPERSEDED/` for it.
fn draft_order_denial(root: &Path, inside: &Path, path: &Path) -> Option<String> {
    let names: Vec<String> = inside
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    let unknown = || Some(unknown_task_file());
    let [id, file] = names.as_slice() else {
        let [_, folder, file] = names.as_slice() else {
            return (names.len() > 2).then(unknown).flatten();
        };
        let open = !folder.eq_ignore_ascii_case("superseded")
            && (file == EXTERNAL_RUN_MANIFEST
                || path
                    .parent()
                    .is_some_and(|dir| dir.join(EXTERNAL_RUN_MANIFEST).is_file()));
        return (!open).then(unknown).flatten();
    };
    let markdown = Path::new(file)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("md"));
    if !markdown {
        return (file != "task.json").then(unknown).flatten();
    }
    let Some(draft) = task::drafts(root).into_iter().find(|d| d.id == *id) else {
        let open = TASK_FOLDER_FILES
            .iter()
            .any(|(name, needed)| name == file && *needed == 0);
        return (!open).then(|| UNREADABLE_TASK.to_owned());
    };
    if draft.archived {
        return None;
    }
    document_order_reason(&draft, file)
}

/// Write order outside the task folders: text whose front matter declares a spec or plan draft is
/// judged as that document of every unarchived task that is not at `ready`, and refused when each
/// of them would refuse it. A Write is judged by its content; an Edit or MultiEdit by the first
/// 4 KiB of the file on disk and by each new text that begins a front matter block; a notebook by
/// the file on disk. Allowed with no such task, for a file that does not exist and for text
/// without front matter.
fn declared_draft_denial(root: &Path, tool: &str, data: &Value, path: &Path) -> Option<String> {
    let input = &data["tool_input"];
    let mut texts = vec![];
    if tool == "Write" {
        texts.push(input["content"].as_str().unwrap_or("").to_owned());
    } else {
        let mut head = Vec::new();
        if let Ok(file) = fs::File::open(path) {
            if file.take(4096).read_to_end(&mut head).is_ok() {
                texts.push(String::from_utf8_lossy(&head).into_owned());
            }
        }
        // A new text may hold only the opening of the block: close it so that it reads.
        let edits = input["edits"].as_array().into_iter().flatten();
        texts.extend(
            std::iter::once(&input["new_string"])
                .chain(edits.map(|edit| &edit["new_string"]))
                .filter_map(Value::as_str)
                .map(|new| format!("{new}\n---\n")),
        );
    }
    let kind = texts
        .iter()
        .find_map(|text| task::declared_draft_kind(text))?;
    let open: Vec<_> = task::drafts(root)
        .into_iter()
        .filter(|d| !d.archived && d.stage != "ready")
        .collect();
    let name = format!("{kind}.md");
    if open
        .iter()
        .any(|draft| document_order_reason(draft, &name).is_none())
    {
        return None;
    }
    let draft = open.first()?;
    let others = if open.len() > 1 {
        format!(
            " (and {} more open tasks, none of which may have one yet)",
            open.len() - 1
        )
    } else {
        String::new()
    };
    Some(format!(
        "This file declares a {kind} draft, and task {} is at stage {}{others}. Finish and approve {} first; drafts of a later document are not allowed at any path.",
        draft.id, draft.stage, draft.stage
    ))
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
        .map(String::as_str)
        .chain(c.hooks.control_paths.iter().map(String::as_str))
        .chain(std::iter::once(LOCAL_SETTINGS))
        .any(|p| command.contains(p));
    names_input && WRITE_IDIOMS.iter().any(|w| command.contains(w))
}

const RATCHET_ACK: &str = "Only the engineer acknowledges a weakening harness change. Report the list from `tools/check-harness-ratchet.py` and stop.";

/// Read-only programs, and the read-only `git` subcommands, that may name the acknowledgement
/// variable as data, for example to search for it.
const READ_ONLY_PROGRAMS: [&str; 7] = ["grep", "rg", "cat", "head", "tail", "less", "wc"];
const READ_ONLY_GIT: [&str; 4] = ["grep", "log", "show", "diff"];

const RATCHET_ACK_NAME: &str = "HARNESS_ALLOW_WEAKENING";

/// One clause and its further readings (`command_policy::further_readings`: `env -S STRING` and
/// the like), the clause first. Every Bash check reads each of them as a clause.
fn clause_readings(words: Vec<String>, wrappers: &[String]) -> Vec<Vec<String>> {
    let further = crate::command_policy::further_readings(&words, wrappers);
    let mut out = vec![words];
    out.extend(further);
    out
}

/// Whether `command` names the acknowledgement variable: in its raw text (heredoc bodies and
/// nested scripts included), or in a word after shell quote removal, so that a name split by
/// quotes or a backslash counts, directly or in a nested `bash -c` script up to depth 3. The word
/// scan covers the assignment and the `export` of the name. It reads the raw words, because
/// `invocation` strips leading assignments, as the `HUSKY=0` check in `git_reason` does.
fn names_ratchet_ack(command: &str, depth: usize) -> Result<bool> {
    if command.contains(RATCHET_ACK_NAME) {
        return Ok(true);
    }
    for clause in crate::command_policy::clauses(command)? {
        for words in clause_readings(clause, &[]) {
            if words.iter().any(|w| w.contains(RATCHET_ACK_NAME)) {
                return Ok(true);
            }
            if depth < 3 {
                for script in crate::command_policy::nested_scripts(&words, &[]) {
                    if names_ratchet_ack(&script, depth + 1).unwrap_or(false) {
                        return Ok(true);
                    }
                }
            }
        }
    }
    Ok(false)
}

/// Whether `command` could set the weakening acknowledgement that `tools/check-harness-ratchet.py`
/// reads. Any command that names the variable (see `names_ratchet_ack`) counts, unless every
/// clause is a plain read-only command: no leading assignment, no redirection, no command or
/// process substitution. Over-denial is the accepted cost.
fn sets_ratchet_ack(command: &str) -> Result<bool> {
    // An error here means the name is not in the raw text and the command cannot be split.
    if !names_ratchet_ack(command, 0)? {
        return Ok(false);
    }
    if ["`", "$(", "<(", ">("].iter().any(|s| command.contains(s)) {
        return Ok(true);
    }
    let Ok(clauses) = crate::command_policy::clauses(command) else {
        return Ok(true);
    };
    Ok(!clauses.iter().all(|words| {
        let program = words.first().map(String::as_str).unwrap_or("");
        let read_only = READ_ONLY_PROGRAMS.contains(&program)
            || (program == "git"
                && words.get(1).is_some_and(|sub| {
                    READ_ONLY_GIT.contains(&sub.as_str()) && !git_option_escapes(sub, &words[2..])
                }));
        read_only && !words.iter().any(|w| w == "__HARNESS_REDIRECT__")
    }))
}

/// Whether a read-only `git` subcommand carries an option that runs a program or writes a file:
/// `git grep -O` (also bundled with other short flags) or `--open-files-in-pager` and its
/// abbreviations, and `--output` of `git log`, `git diff` and `git show`.
fn git_option_escapes(sub: &str, args: &[String]) -> bool {
    args.iter().any(|a| {
        if sub == "grep" {
            a.starts_with("--op") || (a.starts_with('-') && !a.starts_with("--") && a.contains('O'))
        } else {
            a.starts_with("--output")
        }
    })
}

/// One refusal of a Bash command line: the rule that fired, the reason id that the hook-decision
/// receipt records (the rule name for every rule but `shell`) and the message.
struct Denial {
    rule: &'static str,
    reason_id: &'static str,
    message: String,
}

impl Denial {
    /// A denial whose reason id is its rule name.
    fn of(rule: &'static str, message: impl Into<String>) -> Self {
        Self {
            rule,
            reason_id: rule,
            message: message.into(),
        }
    }
}

/// The first denial of one Bash command line, with its rule, in the order of the checks: the
/// ratchet acknowledgement, the tool guard, protected files, filtered harness output, the shell
/// and Git rules, then the harness CLI rules, which are the only ones that read a `compare`
/// manifest. A typed command and every argv of a `compare` manifest get this same sequence;
/// `in_manifest` is set for such an argv.
fn bash_command_denial(
    root: &Path,
    c: &Config,
    command: &str,
    in_manifest: bool,
) -> Result<Option<Denial>> {
    command_denial_at(root, c, command, in_manifest, 0, &BTreeSet::new())
}

/// `command` with the program names in lower case that this system finds in any letter case
/// (`command_policy::with_lower_case_programs`).
fn lower_case_programs(c: &Config, command: &str) -> String {
    let guard = &c.hooks.tool_guard;
    crate::command_policy::with_lower_case_programs(command, guard, &BTreeSet::new()).0
}

/// `bash_command_denial` for a command line at `depth` substitutions below the typed one. After
/// its own checks allowed the line, the text of every command or process substitution in it
/// (`substitution_bodies`) is judged the same way, as a command line of its own: the shell runs
/// it. Below `NESTING_LIMIT` substitutions the line is refused as too deep to check. `functions`
/// are the shell functions that the lines around it define.
fn command_denial_at(
    root: &Path,
    c: &Config,
    command: &str,
    in_manifest: bool,
    depth: usize,
    functions: &BTreeSet<String>,
) -> Result<Option<Denial>> {
    let mut late = None;
    let denial = denial_before_late(root, c, command, in_manifest, depth, functions, &mut late)?;
    Ok(denial.or(late))
}

/// `command_denial_at` without its last answer: a harness verdict that only the consumed-verdict
/// reading finds, on this line or in a substitution of it, is kept in `late` and answers only
/// when no other rule denies the line.
fn denial_before_late(
    root: &Path,
    c: &Config,
    command: &str,
    in_manifest: bool,
    depth: usize,
    functions: &BTreeSet<String>,
    late: &mut Option<Denial>,
) -> Result<Option<Denial>> {
    // From here on every rule reads the program names as this system finds them.
    let guard = &c.hooks.tool_guard;
    let (command, functions) =
        &crate::command_policy::with_lower_case_programs(command, guard, functions);
    if let Some(denial) = line_denial(root, c, command, in_manifest)? {
        return Ok(Some(denial));
    }
    if late.is_none() {
        *late = crate::command_policy::consumed_verdict_denial(
            command,
            &crate::command_policy::RuntimeDir::new(root, &harness_core::state::directory(root)),
        )
        .map(|(rule, reason)| Denial::of(rule, reason));
    }
    for body in substitution_bodies(command) {
        if depth >= crate::command_policy::NESTING_LIMIT {
            return Ok(Some(Denial {
                rule: "shell",
                reason_id: NESTED_SHELL.0,
                message: NESTED_SHELL.1.into(),
            }));
        }
        // A body that the checks cannot split is skipped, as the script of a nested shell is.
        if let Ok(Some(denial)) =
            denial_before_late(root, c, &body, in_manifest, depth + 1, functions, late)
        {
            return Ok(Some(denial));
        }
    }
    if let Some(denial) = executed_denial(root, c, command, in_manifest, depth, functions)? {
        return Ok(Some(denial));
    }
    find_shell_denial(root, c, command)
}

/// The shells whose program text the checks read.
const SHELLS: [&str; 6] = ["bash", "sh", "zsh", "dash", "ksh", "fish"];
/// The largest script file whose lines the checks read, in bytes.
const SCRIPT_LIMIT: u64 = 256 * 1024;
const OPAQUE_COMMAND: ShellReason = (
    "opaque-command",
    "This command hides part of its text from the checks and names a protected target. Run the plain command through its harness route.",
);
/// Git commands the plain Git rules deny, as they appear in program text.
const GIT_DESTRUCTIVE: [&str; 8] = [
    "reset --hard",
    "clean -f",
    "clean -d",
    "clean -x",
    "push --force",
    "push -f",
    "checkout --",
    "--no-verify",
];

/// The Git subcommands that are built in or ship with Git (`git --list-cmds=builtins,main` of Git
/// 2.55, internal helpers with `--` left out), the commands Git distributions ship that a local
/// install may lack (`svn`, `survey`), and the external commands `lfs`, `gui` and `citool`, kept on
/// purpose; a `credential-NAME` helper is known by its prefix. Any other first word after `git` and its global options is an alias or an
/// external `git-NAME` program, which hides the command from the Git rules.
const GIT_SUBCOMMANDS: &[&str] = &[
    "svn",
    "survey",
    "add",
    "am",
    "annotate",
    "apply",
    "archimport",
    "archive",
    "backfill",
    "bisect",
    "blame",
    "branch",
    "bugreport",
    "bundle",
    "cat-file",
    "check-attr",
    "check-ignore",
    "check-mailmap",
    "check-ref-format",
    "checkout",
    "checkout-index",
    "cherry",
    "cherry-pick",
    "clean",
    "clone",
    "column",
    "commit",
    "commit-graph",
    "commit-tree",
    "config",
    "count-objects",
    "credential",
    "credential-cache",
    "credential-netrc",
    "credential-osxkeychain",
    "credential-store",
    "cvsexportcommit",
    "cvsimport",
    "cvsserver",
    "daemon",
    "describe",
    "diagnose",
    "diff",
    "diff-files",
    "diff-index",
    "diff-pairs",
    "diff-tree",
    "difftool",
    "fast-export",
    "fast-import",
    "fetch",
    "fetch-pack",
    "filter-branch",
    "fmt-merge-msg",
    "for-each-ref",
    "for-each-repo",
    "format-patch",
    "format-rev",
    "fsck",
    "fsck-objects",
    "gc",
    "get-tar-commit-id",
    "grep",
    "hash-object",
    "help",
    "history",
    "hook",
    "http-backend",
    "http-fetch",
    "http-push",
    "imap-send",
    "index-pack",
    "init",
    "init-db",
    "instaweb",
    "interpret-trailers",
    "jump",
    "last-modified",
    "log",
    "ls-files",
    "ls-remote",
    "ls-tree",
    "mailinfo",
    "mailsplit",
    "maintenance",
    "merge",
    "merge-base",
    "merge-file",
    "merge-index",
    "merge-octopus",
    "merge-one-file",
    "merge-ours",
    "merge-recursive",
    "merge-recursive-ours",
    "merge-recursive-theirs",
    "merge-resolve",
    "merge-subtree",
    "merge-tree",
    "mergetool",
    "mktag",
    "mktree",
    "multi-pack-index",
    "mv",
    "name-rev",
    "notes",
    "p4",
    "pack-objects",
    "pack-redundant",
    "pack-refs",
    "patch-id",
    "pickaxe",
    "prune",
    "prune-packed",
    "pull",
    "push",
    "quiltimport",
    "range-diff",
    "read-tree",
    "rebase",
    "receive-pack",
    "reflog",
    "refs",
    "remote",
    "remote-ext",
    "remote-fd",
    "remote-ftp",
    "remote-ftps",
    "remote-http",
    "remote-https",
    "repack",
    "replace",
    "replay",
    "repo",
    "request-pull",
    "rerere",
    "reset",
    "restore",
    "rev-list",
    "rev-parse",
    "revert",
    "rm",
    "send-email",
    "send-pack",
    "shell",
    "shortlog",
    "show",
    "show-branch",
    "show-index",
    "show-ref",
    "sparse-checkout",
    "stage",
    "stash",
    "status",
    "stripspace",
    "submodule",
    "subtree",
    "switch",
    "symbolic-ref",
    "tag",
    "unpack-file",
    "unpack-objects",
    "update-index",
    "update-ref",
    "update-server-info",
    "upload-archive",
    "upload-pack",
    "url-parse",
    "var",
    "verify-commit",
    "verify-pack",
    "verify-tag",
    "version",
    "whatchanged",
    "worktree",
    "write-tree",
    "lfs",
    "gui",
    "citool",
];

/// Whether the Git call `argv` names a subcommand that is not in `GIT_SUBCOMMANDS` in every
/// reading of its global options.
fn git_subcommand_unknown(argv: &[String]) -> bool {
    if argv.first().map(|w| program_file(w)).as_deref() != Some("git") {
        return false;
    }
    let readings = crate::command_policy::git_subcommand_readings(argv);
    let words: Vec<&String> = readings.iter().filter_map(|at| argv.get(*at)).collect();
    !words.is_empty()
        && words.iter().all(|w| {
            !w.starts_with('-')
                && !w.starts_with("credential-")
                && !GIT_SUBCOMMANDS.contains(&w.as_str())
        })
}

/// A Git call whose subcommand is not in `GIT_SUBCOMMANDS`: the use of an alias, of an external
/// `git-NAME` command or of a name held in a variable.
const GIT_UNKNOWN_SUBCOMMAND: ShellReason = (
    "git-alias",
    "This subcommand is not a Git command this check knows; an alias or an external git-NAME command hides what runs. Call the Git command itself.",
);
/// More script files on one line than the checks read.
const TOO_MANY_SCRIPTS: ShellReason = (
    "opaque-command",
    "This command runs too many script files to check. Run them as separate commands.",
);
/// A script that an earlier clause of the same line writes: it does not exist yet, or is stale,
/// when the hook reads the line.
const WRITE_THEN_RUN: ShellReason = (
    "opaque-command",
    "This command runs a file that the same command writes, so the checks cannot read it. Write the file first, then run it as a separate command.",
);
/// Program text from a place the checks cannot read: `bash -c` without a script word, or a
/// shell reading a pipe whose source is not literal text or a file.
const UNREADABLE_PROGRAM: ShellReason = (
    "opaque-command",
    "This command runs program text from a place the checks cannot read. Write the script out: save the text to a file, read it, and run that file as its own command.",
);
/// The most script files one command line may run and still have their text judged.
const SCRIPT_FILES_LIMIT: usize = 8;

/// What an earlier clause of a line writes into a file: text the line shows, a copy of another
/// file, or content the checks cannot know.
#[derive(Clone)]
enum Written {
    Text(String),
    Copy(PathBuf),
    Unknown,
}

/// What a command line runs that the line itself does not show as clauses: shell text (`eval`,
/// `trap`, `watch`, `su -c`, `ssh` to this host, a shell reading a here-document, a here-string,
/// a pipe or a script file Git does not vouch for), program text of an interpreter, and the marks
/// of words the reader cannot resolve.
#[derive(Default)]
struct Executed {
    lines: Vec<String>,
    programs: Vec<String>,
    /// Set while one clause is read when it holds a word the reader cannot resolve.
    unresolved: bool,
    /// The clauses that hold an unresolved word, and the assignments of the line.
    unresolved_texts: Vec<String>,
    assignments: Vec<String>,
    /// The distinct script files read and judged for this line; above `SCRIPT_FILES_LIMIT` the
    /// line is denied.
    scripts: Vec<PathBuf>,
    /// The directory the line's `cd` or `pushd` leads to, and the files earlier clauses write.
    cwd: Option<PathBuf>,
    written: Vec<(PathBuf, Written)>,
    /// Here-document bodies that `cat` or `tee` writes into a file: the target word and the body.
    heredoc_writes: Vec<(String, String)>,
    /// A script the same line writes is run; program text whose source the reader cannot read.
    write_then_run: bool,
    opaque: bool,
    unreadable: bool,
    forgery: bool,
    replaced_override: bool,
    git_alias: bool,
}

/// After the line's own checks and its substitutions allowed it: every shell text it runs is
/// judged as a command line (so every rule keeps its own name and message), and program text the
/// checks cannot parse is denied (`opaque-command`) when it names a protected target. Asked in
/// every reading of [`command_moves_readings`].
fn executed_denial(
    root: &Path,
    c: &Config,
    command: &str,
    in_manifest: bool,
    depth: usize,
    functions: &BTreeSet<String>,
) -> Result<Option<Denial>> {
    for command_moves in command_moves_readings(command) {
        let found = executed(root, c, command, *command_moves);
        if let Some(denial) = found_denial(root, c, found, in_manifest, depth, functions)? {
            return Ok(Some(denial));
        }
    }
    Ok(None)
}

/// The denial of what one reading of a command line `found`.
fn found_denial(
    root: &Path,
    c: &Config,
    found: Executed,
    in_manifest: bool,
    depth: usize,
    functions: &BTreeSet<String>,
) -> Result<Option<Denial>> {
    if found.forgery {
        return Ok(Some(Denial {
            rule: "shell",
            reason_id: HOOK_FORGERY.0,
            message: HOOK_FORGERY.1.into(),
        }));
    }
    if found.replaced_override {
        return Ok(Some(Denial::of("harness-override", HARNESS_OVERRIDE)));
    }
    if found.git_alias {
        return Ok(Some(Denial {
            rule: "shell",
            reason_id: GIT_UNKNOWN_SUBCOMMAND.0,
            message: GIT_UNKNOWN_SUBCOMMAND.1.into(),
        }));
    }
    if found.write_then_run {
        return Ok(Some(Denial {
            rule: "shell",
            reason_id: WRITE_THEN_RUN.0,
            message: WRITE_THEN_RUN.1.into(),
        }));
    }
    if found.opaque {
        return Ok(Some(Denial {
            rule: "shell",
            reason_id: OPAQUE_COMMAND.0,
            message: OPAQUE_COMMAND.1.into(),
        }));
    }
    if found.scripts.len() > SCRIPT_FILES_LIMIT {
        return Ok(Some(Denial {
            rule: "shell",
            reason_id: TOO_MANY_SCRIPTS.0,
            message: TOO_MANY_SCRIPTS.1.into(),
        }));
    }
    for line in &found.lines {
        if depth >= crate::command_policy::NESTING_LIMIT {
            return Ok(Some(Denial {
                rule: "shell",
                reason_id: NESTED_SHELL.0,
                message: NESTED_SHELL.1.into(),
            }));
        }
        if let Ok(Some(denial)) =
            command_denial_at(root, c, line, in_manifest, depth + 1, functions)
        {
            return Ok(Some(denial));
        }
    }
    // After the shell texts: a denied command in them keeps its own rule and message.
    if found.unreadable {
        return Ok(Some(Denial {
            rule: "shell",
            reason_id: UNREADABLE_PROGRAM.0,
            message: UNREADABLE_PROGRAM.1.into(),
        }));
    }
    if found
        .programs
        .iter()
        .any(|text| names_protected_target(text))
        || found
            .unresolved_texts
            .iter()
            .any(|text| names_protected_target(&with_assignments(text, &found.assignments)))
    {
        return Ok(Some(Denial {
            rule: "shell",
            reason_id: OPAQUE_COMMAND.0,
            message: OPAQUE_COMMAND.1.into(),
        }));
    }
    Ok(None)
}

/// Whether program text names a protected target: the Git directory other than the output
/// folder, the shared review store, `hook` with a harness program, a guard variable, or a Git
/// command the plain rules deny.
fn names_protected_target(text: &str) -> bool {
    // `.git/` that starts a path component: not the end of a name such as `c-core.git/`.
    if text.match_indices(".git/").any(|(at, _)| {
        let starts = text[..at]
            .chars()
            .next_back()
            .is_none_or(|ch| matches!(ch, '/' | '\'' | '"' | '=' | ' ' | '\t' | '\n'));
        starts && !text[at + 5..].starts_with("harness/out")
    }) || text.contains("harness-shared")
    {
        return true;
    }
    let parts: Vec<&str> = text
        .split(|ch: char| !(ch.is_alphanumeric() || matches!(ch, '.' | '_' | '-')))
        .collect();
    if parts.contains(&"hook")
        && parts
            .iter()
            .any(|p| crate::command_policy::HARNESS_PROGRAMS.contains(p))
    {
        return true;
    }
    if GUARD_VARIABLES
        .iter()
        .chain(
            LAUNCHER_GUARD_VARIABLES
                .iter()
                .filter(|v| !matches!(**v, "PATH" | "HOME")),
        )
        .chain([RATCHET_ACK_NAME].iter())
        .any(|name| text.contains(name))
    {
        return true;
    }
    // Quotes, commas, brackets and parentheses as spaces: a list of words is a command line.
    let flat: String = text
        .chars()
        .map(|ch| {
            if matches!(ch, '"' | '\'' | ',' | '[' | ']' | '(' | ')') {
                ' '
            } else {
                ch
            }
        })
        .collect();
    let words: Vec<&str> = flat.split_whitespace().collect();
    // `.git` as a whole path component at the end of a word, beside a call that removes, moves
    // or writes (`shutil.rmtree(".git")`); a bare `.git` in a read such as `exists(".git")` is not
    // a hit.
    let changes = [
        "rmtree", "rmdir", "remove", "unlink", "rmSync", "rm_rf", "rename", "move", "write",
        "chmod", "rm",
    ];
    if words.iter().any(|w| *w == ".git" || w.ends_with("/.git"))
        && flat
            .split(|ch: char| !ch.is_alphanumeric() && ch != '_')
            .any(|part| changes.iter().any(|c| part.starts_with(c)))
    {
        return true;
    }
    words.windows(2).any(|pair| {
        let (command, option) = (pair[0], pair[1]);
        GIT_DESTRUCTIVE.iter().any(|form| {
            form.split_once(' ')
                .is_some_and(|(c, o)| c == command && destructive_option(o, option))
        })
    }) || words.contains(&"--no-verify")
}

/// Whether the word `option` is the option `form` of a destructive Git command: `--` and
/// `--hard` whole, `-f` and the short forms of `clean` as the start of a short option group,
/// `--force` with any suffix.
fn destructive_option(form: &str, option: &str) -> bool {
    match form {
        "--" | "--hard" => option == form,
        "--force" => option.starts_with(form),
        _ => option.starts_with(form) && !option.starts_with("--"),
    }
}

/// A clause's text with the literal value of each assignment of the line put in where the clause
/// refers to it (`$NAME`, `${NAME}`, `${NAME:-…}`); an assignment the clause does not use is left
/// out.
fn with_assignments(text: &str, assignments: &[String]) -> String {
    let mut out = text.to_owned();
    for assignment in assignments {
        let Some((name, value)) = assignment.split_once('=') else {
            continue;
        };
        let value = value.trim_matches(['"', '\'']);
        let mut next = String::new();
        let mut rest = out.as_str();
        while let Some(at) = rest.find('$') {
            next.push_str(&rest[..at]);
            let after = &rest[at + 1..];
            if let Some(inner) = after.strip_prefix('{') {
                let end = inner.find('}');
                let head = inner[..end.unwrap_or(inner.len())]
                    .split(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '_'))
                    .next()
                    .unwrap_or_default();
                if head == name {
                    if let Some(end) = end {
                        next.push_str(value);
                        rest = &inner[end + 1..];
                        continue;
                    }
                }
            } else {
                let len = after
                    .find(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '_'))
                    .unwrap_or(after.len());
                if &after[..len] == name {
                    next.push_str(value);
                    rest = &after[len..];
                    continue;
                }
            }
            next.push('$');
            rest = after;
        }
        next.push_str(rest);
        out = next;
    }
    out
}

/// Whether a word holds an expansion the reader cannot resolve.
fn expands(word: &str) -> bool {
    word.contains(['$', '`'])
}

/// The redirection mark the clause splitter puts before a redirection target.
const REDIRECT: &str = "__HARNESS_REDIRECT__";

/// Whether a word is an input redirection operator followed by its file: `<` or `N<`.
fn input_redirect(word: &str) -> bool {
    word.strip_suffix('<')
        .is_some_and(|fd| fd.chars().all(|ch| ch.is_ascii_digit()))
}

/// The files of a word that is one `$(cat FILE…)` substitution.
fn cat_substitution(word: &str) -> Option<Vec<String>> {
    let inner = word.strip_prefix("$(")?.strip_suffix(')')?;
    if inner.contains(['$', '`', '(', ')', '|', ';', '&', '<', '>']) {
        return None;
    }
    let words = crate::command_policy::clauses(inner)
        .ok()?
        .into_iter()
        .next()?;
    (words.first().map(|w| program_file(w)).as_deref() == Some("cat")).then(|| {
        words[1..]
            .iter()
            .filter(|w| !w.starts_with('-'))
            .cloned()
            .collect()
    })
}

/// Whether `host` names this machine.
fn local_host(host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    host == "localhost"
        || host.ends_with(".localhost")
        || host.starts_with("127.")
        || matches!(host.as_str(), "::1" | "[::1]" | "0.0.0.0")
}

/// The program text of an interpreter call: an inline program, or a script file the checks
/// judge (an operand or the source of an input redirection). `Some(None)` when the program comes
/// from standard input or is not read; `None` when the call is not an interpreter's.
fn interpreter_program(root: &Path, argv: &[String], out: &mut Executed) -> Option<Option<String>> {
    let name = program_file(argv.first()?);
    let inline: &[&str] = match name.as_str() {
        n if n == "python"
            || n.starts_with("python2")
            || n.starts_with("python3")
            || n.starts_with("pypy") =>
        {
            &["-c"]
        }
        "perl" => &["-e", "-E"],
        "ruby" => &["-e"],
        "node" | "nodejs" | "bun" => &["-e", "--eval", "-p", "--print"],
        "deno" => &["eval"],
        "php" => &["-r"],
        "osascript" => &["-e"],
        n if n == "lua" || n == "luajit" || n.starts_with("lua5") => &["-e"],
        "Rscript" => &["-e"],
        "tclsh" | "wish" => &[],
        _ => return None,
    };
    let args = &argv[1..];
    let mut at = 0;
    while at < args.len() {
        let a = &args[at];
        let short = a.starts_with('-') && !a.starts_with("--");
        if inline.contains(&a.as_str())
            || (short && inline.iter().any(|o| o.len() == 2 && a.ends_with(&o[1..])))
        {
            return Some(args.get(at + 1).cloned());
        }
        if input_redirect(a) {
            return Some(
                args.get(at + 1)
                    .and_then(|file| unvouched_script(root, file, out)),
            );
        }
        if a == "-m" || a == "-" {
            return Some(None);
        }
        if a == REDIRECT {
            at += 2;
            continue;
        }
        if a.starts_with('-') || a.starts_with('<') || a == "<<<" {
            at += 1;
            continue;
        }
        if at > 0 && args[at - 1] == "<<<" {
            at += 1;
            continue;
        }
        return Some(unvouched_script(root, a, out));
    }
    Some(None)
}

/// The text of a script file the checks judge: a readable regular file of at most `SCRIPT_LIMIT`
/// bytes, without NUL bytes, that is inside the checkout and not tracked by Git (untracked or
/// ignored, or under `.git`), or that lies in a temporary folder. Every file Git tracks is trusted,
/// modified or not; any other file outside the checkout is not judged. One `git ls-files` call per
/// file inside the checkout; none outside it. Each file found counts toward `SCRIPT_FILES_LIMIT`.
fn unvouched_script(root: &Path, word: &str, out: &mut Executed) -> Option<String> {
    let base = out.cwd.clone().unwrap_or_else(|| root.to_path_buf());
    let path = script_path(&base, word);
    unvouched_path(root, &path, out, 0)
}

/// `unvouched_script` of a resolved path. A file an earlier clause writes is judged by what it
/// will hold: literal text (with the file's present text, for an append), the copied file, or,
/// when the content cannot be known, `write_then_run`.
fn unvouched_path(root: &Path, path: &Path, out: &mut Executed, depth: usize) -> Option<String> {
    if let Some((_, written)) = out.written.iter().rev().find(|(p, _)| p == path).cloned() {
        match written {
            Written::Unknown => {
                out.write_then_run = true;
                return None;
            }
            Written::Copy(source) => {
                let pending = out.written.iter().any(|(p, _)| *p == source);
                if depth >= 4 || (!pending && !source.is_file()) {
                    out.write_then_run = true;
                    return None;
                }
                return unvouched_path(root, &source, out, depth + 1);
            }
            Written::Text(text) => {
                let present = stored_script(root, path, out).unwrap_or_default();
                return Some(format!("{text}\n{present}"));
            }
        }
    }
    stored_script(root, path, out)
}

/// The text of a script file on disk that the checks judge, as `unvouched_script` describes it.
fn stored_script(root: &Path, path: &Path, out: &mut Executed) -> Option<String> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let file = canonical(path).ok()?;
    let inside = canonical(root)
        .ok()
        .and_then(|base| file.strip_prefix(&base).ok().map(Path::to_path_buf));
    match inside {
        Some(rel) if !rel.starts_with(".git") => {
            let rel = rel.to_string_lossy();
            if git(root, &["ls-files", "--error-unmatch", "--", &rel]).is_ok() {
                return None;
            }
        }
        Some(_) => {}
        None if !in_temporary_folder(&file) => return None,
        None => {}
    }
    if !out.scripts.contains(&file) {
        out.scripts.push(file.clone());
    }
    if out.scripts.len() > SCRIPT_FILES_LIMIT || meta.len() > SCRIPT_LIMIT {
        return None;
    }
    let bytes = fs::read(&file).ok()?;
    if bytes.contains(&0) {
        return None;
    }
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// A script operand as a path: `~` is the home directory, a relative path is read against
/// `base` (the checkout root, or where the line's `cd` leads); `.` and `..` are folded.
fn script_path(base: &Path, word: &str) -> PathBuf {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let joined = match (word.strip_prefix('~'), home) {
        (Some(rest), Some(home)) if rest.is_empty() || rest.starts_with('/') => {
            home.join(rest.trim_start_matches('/'))
        }
        _ => base.join(word),
    };
    let mut path = PathBuf::new();
    for part in joined.components() {
        match part {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                path.pop();
            }
            other => path.push(other),
        }
    }
    path
}

/// Whether a resolved path lies in a temporary folder: `/tmp`, `/var/tmp`, `/var/folders` (also
/// under `/private`), or the folder `TMPDIR` names.
fn in_temporary_folder(file: &Path) -> bool {
    let fixed = [
        "/tmp",
        "/private/tmp",
        "/var/tmp",
        "/private/var/tmp",
        "/var/folders",
        "/private/var/folders",
    ];
    fixed.iter().any(|dir| file.starts_with(dir))
        || std::env::var_os("TMPDIR")
            .filter(|dir| !dir.is_empty())
            .and_then(|dir| canonical(dir).ok())
            .is_some_and(|dir| file.starts_with(dir))
}

/// Whether a script's text is a copy of a harness launcher: it names the harness binary.
fn is_launcher_copy(text: &str) -> bool {
    text.contains("harness-cli/target/release/harness")
}

/// A script file run with `args`: a launcher copy whose command word is `hook` is a hook event,
/// any other script Git does not vouch for has its lines judged.
fn run_script(root: &Path, word: &str, args: &[String], out: &mut Executed) {
    if expands(word) {
        out.unresolved = true;
        return;
    }
    // A copy the same line makes runs as its source: a copy of the launcher is the launcher.
    let base = out.cwd.clone().unwrap_or_else(|| root.to_path_buf());
    let mut path = script_path(&base, word);
    for _ in 0..4 {
        match out.written.iter().rev().find(|(p, _)| *p == path) {
            Some((_, Written::Copy(source))) => path = source.clone(),
            _ => break,
        }
    }
    let source = path.to_string_lossy().into_owned();
    let is_program =
        crate::command_policy::HARNESS_PROGRAMS.contains(&program_file(&source).as_str());
    if is_program {
        if args
            .iter()
            .find(|a| !a.starts_with('-'))
            .is_some_and(|a| a == "hook")
        {
            out.forgery = true;
        }
        return;
    }
    let Some(text) = unvouched_script(root, word, out) else {
        return;
    };
    if is_launcher_copy(&text) {
        if args
            .iter()
            .find(|a| !a.starts_with('-'))
            .is_some_and(|a| a == "hook")
        {
            out.forgery = true;
        }
        return;
    }
    // The whole text, read as one command line: a here-document a script feeds to `cat` is data.
    out.lines.push(text);
}

/// The texts a command line runs beyond its clauses, as `Executed` describes them.
/// `command_moves`: see [`moved_directory`].
fn executed(root: &Path, c: &Config, command: &str, command_moves: bool) -> Executed {
    let mut out = Executed::default();
    let wrappers = &c.hooks.tool_guard.wrappers;
    let Ok(clauses) = crate::command_policy::clauses(command) else {
        heredoc_programs(command, true, &mut out);
        return out;
    };
    let runs_shell = clauses.iter().any(|words| runs_a_shell(words, wrappers));
    // A here-document is shell text only when a shell that reads its program from standard input
    // may receive it; a shell running a script file or a `-c` script does not.
    let stdin_shell = clauses
        .iter()
        .any(|words| reads_program_from_stdin(words, wrappers));
    heredoc_programs(command, stdin_shell, &mut out);
    if runs_shell {
        for inner in process_substitutions(command) {
            if let Ok(inner) = crate::command_policy::clauses(&inner) {
                let argvs: Vec<Vec<String>> = inner
                    .iter()
                    .map(|w| crate::command_policy::command_argv(w, wrappers).0.to_vec())
                    .collect();
                fed_text(root, &argvs, false, false, &mut out);
            }
        }
    }
    let piped = command.contains('|');
    let mut history: Vec<Vec<String>> = vec![];
    // `>|FILE` and `>&FILE` leave the splitter's marks around FILE and FILE again as the next
    // clause: that clause is the target, not a program.
    let mut hidden_target: Option<String> = None;
    for words in clauses {
        let argv = crate::command_policy::command_argv(&words, wrappers)
            .0
            .to_vec();
        let target = hidden_target.take();
        let n = words.len();
        if n >= 3 && words[n - 1] == REDIRECT && words[n - 3] == REDIRECT {
            hidden_target = Some(words[n - 2].clone());
        }
        if target.is_some() && words.first() == target.as_ref() {
            continue;
        }
        // `command_argv` takes the file after `.` and `source` as the program, and reads
        // through `xargs`: both are looked at in the clause's own words.
        let start = words.len().saturating_sub(argv.len());
        let feeding: &[Vec<String>] = if piped { &history } else { &[] };
        if start > 0 && matches!(words[start - 1].as_str(), "source" | ".") && !argv.is_empty() {
            run_script(root, &argv[0], &argv[1..], &mut out);
        } else {
            clause_texts(root, &argv, feeding, &mut out);
        }
        if let Some(at) = words.iter().position(|w| program_file(w) == "xargs") {
            xargs_texts(&words[at + 1..], &mut out);
        }
        // The protected-target scan of an unresolved word covers its own clause and the
        // assignments of the line, which may hold its value.
        out.assignments.extend(
            words
                .iter()
                .filter(|w| {
                    w.split_once('=').is_some_and(|(name, _)| {
                        !name.is_empty()
                            && name
                                .chars()
                                .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
                    })
                })
                .cloned(),
        );
        if std::mem::take(&mut out.unresolved) {
            out.unresolved_texts.push(words.join(" "));
        }
        let base = out.cwd.clone().unwrap_or_else(|| root.to_path_buf());
        for target in written_paths(&words, &argv) {
            if !expands(&target) {
                let content = written_content(&argv, &target, &base, &mut out);
                out.written.push((script_path(&base, &target), content));
            }
        }
        if let Some(moved) = moved_directory(&words, command_moves).filter(|m| m[0] != "popd") {
            match moved[1..].iter().find(|w| !w.starts_with('-')) {
                Some(dir) if !expands(dir) => out.cwd = Some(script_path(&base, dir)),
                _ => {}
            }
        }
        history.push(argv);
    }
    out
}

/// What a clause writes into `target`: the body of a here-document `cat` or `tee` reads, the
/// literal argument of `echo` or `printf`, the source of a `cp` or `mv` of one file; anything
/// else is unknown.
fn written_content(argv: &[String], target: &str, base: &Path, out: &mut Executed) -> Written {
    let name = argv.first().map(|w| program_file(w)).unwrap_or_default();
    let operands: Vec<&String> = argv
        .iter()
        .skip(1)
        .take_while(|w| *w != REDIRECT)
        .filter(|w| !w.starts_with('-') && !w.starts_with('<'))
        .collect();
    match name.as_str() {
        "cat" | "tee" => {
            let files = if name == "cat" { operands.len() } else { 0 };
            match out.heredoc_writes.iter().position(|(t, _)| t == target) {
                Some(at) if files == 0 => Written::Text(out.heredoc_writes.remove(at).1),
                _ => Written::Unknown,
            }
        }
        "echo" | "printf" => {
            let mut probe = Executed::default();
            if operands.iter().any(|w| expands(w))
                || !fed_text(
                    Path::new("/nonexistent"),
                    &[argv.to_vec()],
                    true,
                    false,
                    &mut probe,
                )
            {
                return Written::Unknown;
            }
            Written::Text(probe.lines.join("\n"))
        }
        "cp" | "mv" if operands.len() == 2 && !expands(operands[0]) => {
            Written::Copy(script_path(base, operands[0]))
        }
        _ => Written::Unknown,
    }
}

/// Whether a clause runs a shell that takes its program from standard input: a shell with no
/// script operand and no `-c` script (or with `-s`), `su` without `-c`, `sudo -s` or `-i`, a
/// shell in a group, `source` or `.` of `/dev/stdin`.
fn reads_program_from_stdin(words: &[String], wrappers: &[String]) -> bool {
    if !runs_a_shell(words, wrappers) {
        return false;
    }
    let bare = |w: &str| program_file(w.trim_matches(['(', ')', '{', '}', ';']));
    let Some(at) = words.iter().position(|w| {
        let name = bare(w);
        SHELLS.contains(&name.as_str()) || name == "su" || w == "source" || w == "."
    }) else {
        return true;
    };
    let name = bare(&words[at]);
    if words[at].ends_with([';', ')', '}']) {
        return true;
    }
    let rest = &words[at + 1..];
    if name == "source" || name == "." {
        return rest
            .first()
            .is_none_or(|w| matches!(w.as_str(), "/dev/stdin" | "-") || w.starts_with('<'));
    }
    let mut i = 0;
    while i < rest.len() {
        let a = rest[i].as_str();
        if a == REDIRECT || input_redirect(a) {
            i += 2;
            continue;
        }
        if a.starts_with('<') || matches!(a, "}" | ")" | ";") {
            i += 1;
            continue;
        }
        if a == "--" {
            return rest.get(i + 1).is_none_or(|w| w == "/dev/stdin");
        }
        if (a.starts_with('-') || a.starts_with('+')) && a != "-" {
            let short = !a.starts_with("--");
            if short && a.ends_with('c') {
                return false;
            }
            if short && a.contains('s') {
                return true;
            }
            i += if matches!(a, "-o" | "-O" | "+o" | "+O") {
                2
            } else {
                1
            };
            continue;
        }
        return a == "/dev/stdin" || a == "-" || a.chars().all(|ch| ch.is_ascii_digit());
    }
    true
}

/// Whether a clause runs a shell: a shell or `su` as its program, `sudo -s` or `sudo -i`, a
/// shell in a group (`{ bash; }`, `(bash)`), or `source` and `.`.
fn runs_a_shell(words: &[String], wrappers: &[String]) -> bool {
    let argv = crate::command_policy::command_argv(words, wrappers).0;
    let is_shell = |w: &str| {
        let name = program_file(w.trim_matches(['(', ')', '{', '}', ';']));
        SHELLS.contains(&name.as_str()) || name == "su"
    };
    argv.first().is_some_and(|w| is_shell(w))
        || words
            .iter()
            .take(2)
            .any(|w| is_shell(w) || w == "source" || w == ".")
        || (words.first().is_some_and(|w| program_file(w) == "sudo")
            && words.iter().any(|w| {
                matches!(w.as_str(), "--shell" | "--login")
                    || (w.starts_with('-') && !w.starts_with("--") && w.contains(['s', 'i']))
            }))
}

/// The bodies of the process substitutions `<(…)` of a command line.
fn process_substitutions(command: &str) -> Vec<String> {
    let mut found = vec![];
    let mut from = 0;
    while let Some(at) = command[from..].find("<(") {
        let start = from + at + 2;
        let mut depth = 1;
        let mut quote = None;
        let mut end = None;
        for (i, ch) in command[start..].char_indices() {
            match (quote, ch) {
                (Some(q), _) if ch == q => quote = None,
                (Some(_), _) => {}
                (None, '\'' | '"') => quote = Some(ch),
                (None, '(') => depth += 1,
                (None, ')') => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(start + i);
                        break;
                    }
                }
                _ => {}
            }
        }
        let Some(end) = end else {
            break;
        };
        found.push(command[start..end].to_owned());
        from = end;
    }
    found
}

/// The files a clause writes: redirection targets, the destination of `cp`, `mv`, `install`,
/// `ln` and `rsync`, the files of `tee`, `curl -o` and `wget -O`.
fn written_paths(words: &[String], argv: &[String]) -> Vec<String> {
    let mut found = vec![];
    for (at, w) in words.iter().enumerate() {
        if w == REDIRECT {
            if let Some(target) = words
                .get(at + 1)
                .filter(|t| *t != REDIRECT && !t.starts_with('&'))
            {
                found.push(target.clone());
            }
        }
    }
    let name = argv.first().map(|w| program_file(w)).unwrap_or_default();
    let args: Vec<&String> = argv.iter().skip(1).take_while(|w| *w != REDIRECT).collect();
    let operands: Vec<&String> = args
        .iter()
        .copied()
        .filter(|w| !w.starts_with('-'))
        .collect();
    match name.as_str() {
        "cp" | "mv" | "install" | "ln" | "rsync" if operands.len() >= 2 => {
            found.extend(operands.last().map(|w| (*w).clone()));
        }
        "tee" => found.extend(operands.iter().map(|w| (*w).clone())),
        "curl" | "wget" => {
            for (at, a) in args.iter().enumerate() {
                if matches!(a.as_str(), "-o" | "--output" | "-O" | "--output-document") {
                    found.extend(args.get(at + 1).map(|w| (*w).clone()));
                }
            }
        }
        _ => {}
    }
    found
}

/// The text the clauses in front of a pipe feed into it: the argument of `echo` or `printf`
/// (pushed as a command line, or as program text when `program`), or the files of `cat` (judged
/// as script files); a `cat` without files passes on what it reads. With `literal`, only `echo`
/// and `printf` count. False when no such source is found.
fn fed_text(
    root: &Path,
    history: &[Vec<String>],
    literal: bool,
    program: bool,
    out: &mut Executed,
) -> bool {
    for before in history.iter().rev() {
        let name = before.first().map(|w| program_file(w)).unwrap_or_default();
        let words: Vec<&String> = before
            .iter()
            .skip(1)
            .take_while(|w| *w != REDIRECT)
            .collect();
        let text = match name.as_str() {
            "echo" => words
                .iter()
                .filter(|w| !matches!(w.as_str(), "-n" | "-e" | "-E"))
                .map(|w| w.as_str())
                .collect::<Vec<_>>()
                .join(" "),
            "printf" => match words.first() {
                Some(format) if format.contains('%') => words[1..]
                    .iter()
                    .map(|w| w.as_str())
                    .collect::<Vec<_>>()
                    .join("\n"),
                Some(format) => format.replace("\\n", "\n"),
                None => String::new(),
            },
            "cat" => {
                let files: Vec<&String> = words
                    .iter()
                    .copied()
                    .filter(|w| !w.starts_with('-'))
                    .collect();
                if files.is_empty() {
                    continue;
                }
                if literal || files.iter().any(|f| f.starts_with("<(") || expands(f)) {
                    return false;
                }
                for file in files {
                    if program {
                        if let Some(text) = unvouched_script(root, file, out) {
                            out.programs.push(text);
                        }
                    } else {
                        run_script(root, file, &[], out);
                    }
                }
                return true;
            }
            _ => return false,
        };
        if program {
            out.programs.push(text);
        } else {
            out.lines.push(text);
        }
        return true;
    }
    false
}

/// Whether a `sed` script holds the `e` command, which runs its text in a shell.
fn sed_runs_command(script: &str) -> bool {
    script.split([';', '\n']).any(|part| {
        let rest = part.trim_start().trim_start_matches(|ch: char| {
            ch.is_ascii_digit() || matches!(ch, '$' | ',' | '!' | ' ')
        });
        rest == "e" || rest.starts_with("e ")
    })
}

/// The texts of one clause; `history` holds the clauses in front of it, read as the writers of
/// a pipe (empty when the line has no pipe).
fn clause_texts(root: &Path, argv: &[String], history: &[Vec<String>], out: &mut Executed) {
    let Some(first) = argv.first() else {
        return;
    };
    if expands(first) {
        out.unresolved = true;
        return;
    }
    let name = program_file(first);
    let args = &argv[1..];
    let joined = |words: &[String]| words.join(" ");
    match name.as_str() {
        "eval" => {
            for a in args {
                for file in cat_substitution(a).unwrap_or_default() {
                    run_script(root, &file, &[], out);
                }
            }
            if args.iter().any(|a| expands(a)) {
                out.unresolved = true;
            }
            out.lines.push(joined(args));
        }
        "git" => out.git_alias |= git_subcommand_unknown(argv),
        "trap" => {
            let args: Vec<&String> = args.iter().skip_while(|a| *a == "--").collect();
            if args.len() >= 2 && args[0] != "-" && !args[0].starts_with('-') {
                out.lines.push(args[0].clone());
            }
        }
        "watch" => {
            let mut at = 0;
            while at < args.len() && args[at].starts_with('-') {
                at += if matches!(args[at].as_str(), "-n" | "--interval" | "-q" | "--equexit") {
                    2
                } else {
                    1
                };
            }
            if at < args.len() {
                out.lines.push(joined(&args[at..]));
            }
        }
        "su" => {
            for (at, a) in args.iter().enumerate() {
                let short_c = a.starts_with('-') && !a.starts_with("--") && a.ends_with('c');
                if short_c || a == "--command" {
                    out.lines.extend(args.get(at + 1).cloned());
                } else if let Some(v) = a.strip_prefix("--command=") {
                    out.lines.push(v.to_owned());
                }
            }
        }
        "ssh" => {
            let mut at = 0;
            while at < args.len() && args[at].starts_with('-') {
                let valued = "bcDEeFIiJLlmOopQRSWwBP"
                    .chars()
                    .any(|o| args[at] == format!("-{o}"));
                at += if valued { 2 } else { 1 };
            }
            if let Some(host) = args.get(at) {
                let host = host.rsplit('@').next().unwrap_or(host);
                if !expands(host) && local_host(host) && at + 1 < args.len() {
                    out.lines.push(joined(&args[at + 1..]));
                }
            }
        }
        "awk" | "gawk" | "mawk" | "nawk" => {
            let mut at = 0;
            while at < args.len() && args[at].starts_with('-') {
                at += if matches!(args[at].as_str(), "-F" | "-v" | "-f") {
                    2
                } else {
                    1
                };
            }
            if let Some(program) = args.get(at) {
                if program.contains("system(") || program.contains('|') {
                    out.programs.push(program.clone());
                }
            }
        }
        "sed" | "gsed" => {
            let mut scripts = vec![];
            let mut at = 0;
            while at < args.len() {
                let a = &args[at];
                if a == "-e" || a == "--expression" {
                    scripts.extend(args.get(at + 1).cloned());
                    at += 2;
                    continue;
                }
                if let Some(v) = a.strip_prefix("--expression=") {
                    scripts.push(v.to_owned());
                } else if !a.starts_with('-') && scripts.is_empty() {
                    scripts.push(a.clone());
                    break;
                }
                at += 1;
            }
            out.programs
                .extend(scripts.into_iter().filter(|s| sed_runs_command(s)));
        }
        "vim" | "vi" | "nvim" | "ex" | "view" => {
            for (at, a) in args.iter().enumerate() {
                let command = if a == "-c" || a == "--cmd" {
                    args.get(at + 1).cloned()
                } else {
                    a.strip_prefix('+').map(str::to_owned)
                };
                out.programs
                    .extend(command.filter(|text| text.contains('!')));
            }
        }
        n if SHELLS.contains(&n) => shell_texts(root, args, history, out),
        _ => {
            if let Some(program) = interpreter_program(root, argv, out) {
                match program {
                    Some(text) => out.programs.push(text),
                    None => {
                        fed_text(root, history, false, true, out);
                    }
                }
                for (at, a) in args.iter().enumerate() {
                    if a == "<<<" {
                        out.programs.extend(args.get(at + 1).cloned());
                    }
                }
            } else if first.contains('/') {
                run_script(root, first, args, out);
            }
        }
    }
}

/// `xargs` whose replace string stands in the words of a harness call: the words come from
/// standard input, so they may set a guard variable (`env {}`) or be the command word `hook`.
fn xargs_texts(args: &[String], out: &mut Executed) {
    let mut replace = None;
    let mut at = 0;
    while let Some(a) = args.get(at) {
        if !a.starts_with('-') {
            break;
        }
        at += 1;
        if a == "--" {
            break;
        }
        if a == "-I" || a == "-J" {
            replace = args.get(at).cloned();
            at += 1;
        } else if let Some(v) = a.strip_prefix("--replace=") {
            replace = Some(v.to_owned());
        } else if a == "-i" || a == "--replace" {
            replace = Some("{}".to_owned());
        } else if let Some(v) = a.strip_prefix("-I").or(a.strip_prefix("-J")) {
            replace = Some(v.to_owned());
        } else if matches!(
            a.as_str(),
            "-L" | "-n" | "-P" | "-s" | "-d" | "-E" | "-a" | "-R" | "-S"
        ) {
            at += 1;
        }
    }
    let Some(replace) = replace.filter(|r| !r.is_empty()) else {
        return;
    };
    let command = &args[at.min(args.len())..];
    let Some(program) = command
        .iter()
        .position(|w| crate::command_policy::HARNESS_PROGRAMS.contains(&program_file(w).as_str()))
    else {
        return;
    };
    if command[..program]
        .iter()
        .any(|w| w.contains(replace.as_str()))
    {
        out.replaced_override = true;
    }
    if command
        .get(program + 1)
        .is_some_and(|w| w.contains(replace.as_str()))
    {
        out.forgery = true;
    }
}

/// The texts of a shell call (`args` after the shell's name): the script of `-c` (or, without
/// one, standard input), a script operand, or, with none or with `-s`, the program on standard
/// input from a here-string, a redirect or a pipe. `-n` only checks the syntax: nothing runs.
fn shell_texts(root: &Path, args: &[String], history: &[Vec<String>], out: &mut Executed) {
    let mut at = 0;
    let mut stdin = false;
    let mut operand = None;
    let mut redirect = None;
    let mut here = None;
    while at < args.len() {
        let a = args[at].as_str();
        if a == "<<<" {
            here = args.get(at + 1).cloned();
            at += 2;
            continue;
        }
        if input_redirect(a) {
            redirect = args.get(at + 1).cloned();
            at += 2;
            continue;
        }
        if let Some(file) = a
            .strip_prefix('<')
            .filter(|f| !f.is_empty() && !f.starts_with(['<', '(']))
        {
            redirect = Some(file.to_owned());
            at += 1;
            continue;
        }
        if a == REDIRECT {
            at += 2;
            continue;
        }
        if operand.is_none() && !stdin && (a.starts_with('-') || a.starts_with('+')) && a != "-" {
            let short = a.starts_with('-') && !a.starts_with("--");
            if short && a.ends_with('c') {
                // `sh -c SCRIPT`: the script gets the same judgement as a command line; without a
                // script word it comes from standard input.
                match args.get(at + 1) {
                    Some(script) => match cat_substitution(script) {
                        Some(files) => {
                            for file in files {
                                run_script(root, &file, &[], out);
                            }
                        }
                        None => out.lines.push(script.clone()),
                    },
                    None => {
                        if !fed_text(root, history, true, false, out) {
                            out.unreadable = true;
                        }
                    }
                }
                return;
            }
            if short && a.contains('n') {
                return;
            }
            // `--` ends the options: the next word is the operand.
            if short && a.contains('s') {
                stdin = true;
            } else if a == "-o" || a == "-O" || a == "+o" || a == "+O" {
                at += 1;
            }
            at += 1;
            continue;
        }
        if operand.is_none() && !stdin {
            if a == "/dev/stdin" {
                stdin = true;
            } else {
                operand = Some(at);
            }
        }
        at += 1;
    }
    if let Some(at) = operand {
        let rest: Vec<String> = args[at + 1..]
            .iter()
            .filter(|w| !w.starts_with('<') && *w != REDIRECT)
            .cloned()
            .collect();
        run_script(root, &args[at], &rest, out);
        return;
    }
    let positional: Vec<String> = args
        .iter()
        .filter(|w| !w.starts_with('-') && !w.starts_with('<') && *w != "/dev/stdin")
        .cloned()
        .collect();
    let here_string = here.is_some();
    if let Some(text) = here {
        out.lines.push(text);
    }
    let heredoc = args.iter().any(|a| a.starts_with("<<"));
    let from_file = redirect.is_some();
    if let Some(file) = redirect {
        run_script(root, &file, &positional, out);
    }
    // A pipe into the shell whose source is not literal text or a file the checks read.
    if !fed_text(root, history, false, false, out)
        && !history.is_empty()
        && !here_string
        && !from_file
        && !heredoc
        && !history
            .iter()
            .flatten()
            .any(|w| w.starts_with("<<") && w != "<<<")
    {
        out.unreadable = true;
    }
}

/// The bodies of here-documents: judged as a command line when a shell that takes its program
/// from standard input reads them, or when such a shell runs anywhere on the line (`runs_shell`:
/// the reader cannot always tell where a body goes); program text when an interpreter reads
/// them, data otherwise. A body that `cat` or `tee` writes into a file is kept as that file's
/// text. Every operator of a line counts.
fn heredoc_programs(command: &str, runs_shell: bool, out: &mut Executed) {
    let lines: Vec<&str> = command.lines().collect();
    let mut at = 0;
    while at < lines.len() {
        let line = lines[at];
        at += 1;
        let mut from = 0;
        while let Some(found) = line[from..].find("<<") {
            let pos = from + found;
            if line[pos..].starts_with("<<<") {
                from = pos + 3;
                continue;
            }
            from = pos + 2;
            let mut rest = &line[pos + 2..];
            let tabs = rest.starts_with('-');
            if tabs {
                rest = &rest[1..];
            }
            let rest = rest.trim_start();
            let delimiter: String = rest
                .trim_start_matches(['\'', '"', '\\'])
                .chars()
                .take_while(|ch| ch.is_alphanumeric() || matches!(ch, '_' | '-' | '.'))
                .collect();
            if delimiter.is_empty() {
                continue;
            }
            let mut body = vec![];
            while at < lines.len() {
                let text = if tabs {
                    lines[at].trim_start_matches('\t')
                } else {
                    lines[at]
                };
                at += 1;
                if text == delimiter {
                    break;
                }
                body.push(text.to_owned());
            }
            // The reader is the program of the last clause before the operator.
            let head = &line[..pos];
            let start = head.rfind(['|', ';', '&', '(']).map_or(0, |p| p + 1);
            let argv = crate::command_policy::clauses(&head[start..])
                .ok()
                .and_then(|all| all.into_iter().next())
                .map(|words| crate::command_policy::command_argv(&words, &[]).0.to_vec())
                .unwrap_or_default();
            let name = argv.first().map(|w| program_file(w)).unwrap_or_default();
            if matches!(name.as_str(), "cat" | "tee") {
                if let Some(words) = crate::command_policy::clauses(&head[start..])
                    .ok()
                    .and_then(|all| all.into_iter().next())
                {
                    for target in written_paths(&words, &argv) {
                        out.heredoc_writes.push((target, body.join("\n")));
                    }
                }
            }
            let shell_reader = SHELLS.contains(&name.as_str()) && {
                let operand = argv[1..]
                    .iter()
                    .any(|a| !a.starts_with('-') && !a.starts_with('+'));
                let script = argv[1..]
                    .iter()
                    .any(|a| a.starts_with('-') && !a.starts_with("--") && a.ends_with('c'));
                !operand && !script
            };
            if shell_reader || runs_shell {
                out.lines.push(body.join("\n"));
            } else if let Some(None) =
                interpreter_program(Path::new("/nonexistent"), &argv, &mut Executed::default())
            {
                out.programs.push(body.join("\n"));
            }
        }
    }
}

/// The first denial of one command line by the checks themselves, substitutions not opened.
fn line_denial(
    root: &Path,
    c: &Config,
    command: &str,
    in_manifest: bool,
) -> Result<Option<Denial>> {
    if sets_ratchet_ack(command)? {
        return Ok(Some(Denial::of("ratchet-ack", RATCHET_ACK)));
    }
    // Every role, subagents included: the CLI is the only sanctioned route to
    // build, test, format and lint tools. Commands the harness spawns never pass here.
    if let Some(denial) = tool_guard_denial(root, c, command)? {
        return Ok(Some(denial));
    }
    if let Some(reason) = crate::command_policy::protected_bash_reason_resolved(
        command,
        &c.hooks.protected_bash_paths,
        &|word, dirs| word_forms(root, word, dirs),
    )? {
        return Ok(Some(Denial::of("protected-read", reason)));
    }
    // A yielding state-discovery denial answers last: a rule below that denies the same command
    // line, such as a write into the runtime folder, keeps its own message and rule name.
    let mut yielding = None;
    if let Some((rule, reason, yields)) = crate::command_policy::harness_output_denial_ordered(
        command,
        &crate::command_policy::RuntimeDir::new(root, &harness_core::state::directory(root)),
    )? {
        if !yields {
            return Ok(Some(Denial::of(rule, reason)));
        }
        yielding = Some(Denial::of(rule, reason));
    }
    if let Some((id, message)) = shell_reason(root, c, command)? {
        // A shell write into the shared review store or a harness record is a Git metadata write.
        if id == SHARED_STORE_WRITES.0 || id == RUNTIME_RECORD_WRITES.0 {
            return Ok(Some(Denial::of("git-metadata", message)));
        }
        return Ok(Some(Denial {
            rule: "shell",
            reason_id: id,
            message: message.into(),
        }));
    }
    if let Some(denial) = harness_cli_denial(root, c, command, in_manifest)? {
        return Ok(Some(denial));
    }
    let wrappers = &c.hooks.tool_guard.wrappers;
    if option_not_literal(command, wrappers, 0, "task-attempt", "--extend") {
        return Ok(Some(Denial::of("repair-extend", REPAIR_EXTEND)));
    }
    if option_not_literal(command, wrappers, 0, "task-open", "--replace") {
        return Ok(Some(Denial::of("replace-literal", REPLACE_PRUNE_LITERAL)));
    }
    if option_not_literal(command, wrappers, 0, "prune", "--apply") {
        return Ok(Some(Denial::of("prune-literal", REPLACE_PRUNE_LITERAL)));
    }
    if replaces_active_task(root, command) {
        return Ok(Some(Denial::of("replace-same-task", REPLACE_SAME_TASK)));
    }
    Ok(suffix_denial(root, c, command, in_manifest)?.or(yielding))
}

const REPLACE_SAME_TASK: &str = "Drop --replace: refreshing the open task needs no flag. --replace is only for switching to another task.";
const REPLACE_PRUNE_LITERAL: &str = "Write task-open and prune options literally, without quotes, escapes or variables: the host must see --replace or --apply to ask.";

/// Whether a literal `task-open` clause of `command` passes `--replace` with the `--input` of the
/// active task of this checkout (rule `replace-same-task`). The input is compared as
/// `other_active_task` compares it: canonical paths.
fn replaces_active_task(root: &Path, command: &str) -> bool {
    let Ok(bytes) = std::fs::read(harness_core::state::directory(root).join("active-task.json"))
    else {
        return false;
    };
    let Ok(active) = serde_json::from_slice::<Value>(&bytes) else {
        return false;
    };
    let Some(named) = active["input"].as_str() else {
        return false;
    };
    let Ok(active_input) = harness_core::paths::canonicalize(named) else {
        return false;
    };
    raw_segments(command).iter().any(|words| {
        let plain: Vec<String> = words.iter().map(|w| raw_unquoted(w)).collect();
        let Some(at) = plain.iter().position(|w| w == "task-open") else {
            return false;
        };
        let rest = &plain[at + 1..];
        if !rest.iter().any(|w| w == "--replace") {
            return false;
        }
        let input = rest.iter().enumerate().find_map(|(i, w)| {
            if w == "--input" {
                rest.get(i + 1).cloned()
            } else {
                w.strip_prefix("--input=").map(str::to_owned)
            }
        });
        input.is_some_and(|input| {
            let path = Path::new(&input);
            let path = if path.is_absolute() {
                path.to_path_buf()
            } else {
                root.join(path)
            };
            harness_core::paths::canonicalize(path).is_ok_and(|p| p == active_input)
        })
    })
}

const REPAIR_EXTEND: &str = "Write task-attempt options literally, without quotes, escapes or variables: only the engineer may extend a blocked repair, and the host must see --extend to ask.";

/// The raw words of `command`, quotes and backslashes kept, grouped by clause: split at unquoted
/// `;`, `|`, `&`, parentheses and line ends, then at unquoted blanks. A backslash keeps the next
/// character in its word.
fn raw_segments(command: &str) -> Vec<Vec<String>> {
    let mut segments = vec![];
    let mut words: Vec<String> = vec![];
    let mut word = String::new();
    let mut quote: Option<char> = None;
    let mut chars = command.chars();
    while let Some(ch) = chars.next() {
        match quote {
            Some('\'') => {
                word.push(ch);
                if ch == '\'' {
                    quote = None;
                }
            }
            Some(_) => {
                word.push(ch);
                if ch == '\\' {
                    word.extend(chars.next());
                } else if ch == '"' {
                    quote = None;
                }
            }
            None => match ch {
                '\'' | '"' => {
                    quote = Some(ch);
                    word.push(ch);
                }
                '\\' => {
                    word.push(ch);
                    word.extend(chars.next());
                }
                ';' | '|' | '&' | '(' | ')' | '\n' => {
                    if !word.is_empty() {
                        words.push(std::mem::take(&mut word));
                    }
                    segments.push(std::mem::take(&mut words));
                }
                ' ' | '\t' => {
                    if !word.is_empty() {
                        words.push(std::mem::take(&mut word));
                    }
                }
                _ => word.push(ch),
            },
        }
    }
    if !word.is_empty() {
        words.push(word);
    }
    segments.push(words);
    segments
}

/// A raw word as the shell passes it when nothing expands: quotes and backslashes removed, a
/// backslash and line end pair removed whole.
fn raw_unquoted(word: &str) -> String {
    let mut out = String::new();
    let mut quote: Option<char> = None;
    let mut chars = word.chars();
    while let Some(ch) = chars.next() {
        match (quote, ch) {
            (Some('\''), '\'') | (Some('"'), '"') => quote = None,
            (Some('\''), _) => out.push(ch),
            (None, '\'' | '"') => quote = Some(ch),
            (_, '\\') => out.extend(chars.next().filter(|next| *next != '\n')),
            _ => out.push(ch),
        }
    }
    out
}

/// Whether a raw word, or a raw clause, holds something the shell expands: `$` or a backtick
/// outside single quotes, or an unquoted brace or glob character.
fn raw_expands(word: &str) -> bool {
    let mut quote: Option<char> = None;
    let mut chars = word.chars();
    while let Some(ch) = chars.next() {
        match (quote, ch) {
            (Some('\''), '\'') | (Some('"'), '"') => quote = None,
            (Some('\''), _) => {}
            (None, '\'' | '"') => quote = Some(ch),
            (_, '$' | '`') => return true,
            (None, '{' | '*' | '?' | '[') => return true,
            (_, '\\') => {
                chars.next();
            }
            _ => {}
        }
    }
    false
}

/// Whether a raw word is an option written literally: `--`, then lower-case letters and `-`.
fn literal_option(word: &str) -> bool {
    word.strip_prefix("--").is_some_and(|name| {
        name.starts_with(|ch: char| ch.is_ascii_lowercase())
            && name.chars().all(|ch| ch.is_ascii_lowercase() || ch == '-')
    })
}

/// Whether `command` holds a `task-attempt` call of the harness whose options the host cannot
/// read from the text (rule `repair-extend`). The call is found as every other Bash rule finds a
/// harness command (wrappers, further readings, nested scripts to depth 3). In the raw text of
/// its clause every word that starts with `-`, before or after quote removal, must be a literal
/// option, and the clause holds no `$` or backtick outside single quotes and no unquoted brace
/// or glob character. A harness command word that holds `$` or a backtick is refused, because it
/// could expand to `task-attempt`. `--extend` is refused in a nested script and in a clause that
/// does not start with `bash tools/harness.sh task-attempt`, the text of the host rule that asks
/// the engineer. Fails closed: over-denial is the accepted cost.
fn option_not_literal(
    command: &str,
    wrappers: &[String],
    depth: usize,
    name: &str,
    option: &str,
) -> bool {
    let short = &option[..option.len().min(5)];
    // `task-attempt` keeps the strict reading of every option; the others the narrow one.
    let narrow = name != "task-attempt";
    const VALUE_OPTIONS: [&str; 6] = [
        "--input",
        "--plan",
        "--reviews-dir",
        "--keep",
        "--id",
        "--summary",
    ];
    let Ok(clauses) = crate::command_policy::clauses(command) else {
        return false;
    };
    let mut found = false;
    for clause in clauses {
        for words in clause_readings(clause, wrappers) {
            if let Some(rest) = crate::command_policy::harness_invocation(&words) {
                match crate::command_policy::harness_command(rest) {
                    Some(word) if word == name => found = true,
                    Some(word) if word.contains('$') || word.contains('`') => return true,
                    _ => {}
                }
            }
            for script in crate::command_policy::nested_scripts(&words, wrappers) {
                if depth >= 3 {
                    if script.contains(name.strip_prefix("task-").unwrap_or(name)) {
                        return true;
                    }
                } else if option_not_literal(&script, wrappers, depth + 1, name, option) {
                    return true;
                }
            }
            if let Some(run) = crate::command_policy::harness_run_argv(&words) {
                if depth >= 3
                    || option_not_literal(
                        &crate::command_policy::join_words(&run),
                        wrappers,
                        depth + 1,
                        name,
                        option,
                    )
                {
                    return true;
                }
            }
        }
    }
    // The host asks before a typed `task-attempt … --extend` only when the call is the whole
    // command line: inside a substitution, a pipe or a list it would run unasked.
    // A redirection of the call's own output (`2>&1`, `&> FILE`, `>&2`) is not another command:
    // its `&` is read as part of the operator.
    let redirects_kept = command.replace(">&", "> ").replace("&>", " >");
    let all_segments: Vec<Vec<String>> = raw_segments(&redirects_kept)
        .into_iter()
        .filter(|words| !words.is_empty())
        .collect();
    if depth == 0
        && (all_segments.len() > 1 || command.contains('`'))
        && all_segments.iter().any(|words| {
            words.iter().any(|w| raw_unquoted(w) == name)
                && words.iter().any(|w| raw_unquoted(w).starts_with(short))
        })
    {
        return true;
    }
    if !found {
        return false;
    }
    let segments: Vec<Vec<String>> = raw_segments(command)
        .into_iter()
        .filter(|words| words.iter().any(|w| raw_unquoted(w) == name))
        .collect();
    if segments.is_empty() {
        return true;
    }
    segments.iter().any(|words| {
        let mut after_command = false;
        let mut extends = false;
        let mut previous = String::new();
        for word in words {
            let plain = raw_unquoted(word);
            if narrow {
                // `task-open` and `prune` are refused only when the command could carry the flag
                // in a hidden spelling: the flag with quotes or escapes, a bare variable or
                // substitution where an option may stand, or an expanding option word.
                if after_command {
                    let value_of_option = VALUE_OPTIONS.contains(&previous.as_str());
                    let own_value = VALUE_OPTIONS
                        .iter()
                        .any(|opt| plain.starts_with(&format!("{opt}=")));
                    if plain == option {
                        if word != option {
                            return true;
                        }
                        extends = true;
                    } else if !value_of_option
                        && !own_value
                        && (plain.starts_with('$')
                            || plain.starts_with('`')
                            || (plain.starts_with('-') && raw_expands(word)))
                    {
                        return true;
                    }
                }
                previous = plain.clone();
                after_command |= plain == name;
                continue;
            }
            if raw_expands(word) {
                return true;
            }
            if after_command && (word.starts_with('-') || plain.starts_with('-')) {
                if !literal_option(word) {
                    return true;
                }
                extends |= word == option;
            }
            after_command |= plain == name;
        }
        let host_reads = words.len() >= 3
            && words[0] == "bash"
            && words[1] == "tools/harness.sh"
            && words[2] == name;
        extends && (depth > 0 || !host_reads)
    })
}

/// The tool guard's denial of `command`, with its rule.
fn tool_guard_denial(root: &Path, c: &Config, command: &str) -> Result<Option<Denial>> {
    Ok(crate::command_policy::tool_reason_expanded(
        command,
        &c.hooks.tool_guard,
        &|cond| crate::extensions::condition_holds(root, cond),
        &|word| expand_word(root, word),
    )?
    .map(|denial| match denial {
        crate::command_policy::ToolDenial::Tool(reason) => Denial::of("tool-guard", reason),
        crate::command_policy::ToolDenial::TooDeep => Denial {
            rule: "shell",
            reason_id: NESTED_SHELL.0,
            message: NESTED_SHELL.1.into(),
        },
    }))
}

const GIT_ALIAS: (&str, &str) = (
    "git-alias",
    "Defining a Git alias here hides the command from the checks. Call the Git command itself.",
);

/// The same rule for a Git configuration given on the command line that runs a program or loads
/// more configuration.
const GIT_PROGRAM_CONFIG: (&str, &str) = (
    "git-alias",
    "Defining a Git alias, or a configuration that runs a program or loads more configuration, hides the command from the checks. The value of core.pager, pager.*, core.editor, sequence.editor, core.sshCommand, core.fsmonitor or diff.external, and of GIT_PAGER, PAGER, GIT_EDITOR, GIT_SEQUENCE_EDITOR, EDITOR, VISUAL, GIT_SSH_COMMAND, GIT_SSH, GIT_EXTERNAL_DIFF or GIT_ASKPASS for git, is judged as a command line: a program named there that is denied when run directly is denied here, and a value read from a variable is denied. include.path, includeIf.*, core.hooksPath, GIT_CONFIG_GLOBAL and GIT_CONFIG_SYSTEM are denied unless the value is /dev/null or empty. Call the Git command itself.",
);

/// Whether a Git configuration item names an alias (`alias.NAME`; the section is case-blind).
fn is_alias_key(key: &str) -> bool {
    key.get(..6)
        .is_some_and(|section| section.eq_ignore_ascii_case("alias."))
}

/// Whether a Git configuration key's value is a command that Git runs.
fn runs_program_name(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    key.starts_with("pager.")
        || matches!(
            key.as_str(),
            "core.pager"
                | "core.editor"
                | "sequence.editor"
                | "core.sshcommand"
                | "core.fsmonitor"
                | "diff.external"
        )
}

/// Whether a Git configuration item `KEY` or `KEY=VALUE` makes Git load more configuration or
/// other hooks; the values `/dev/null` and empty load nothing.
fn loads_config_item(item: &str) -> bool {
    let (key, value) = item.split_once('=').unwrap_or((item, ""));
    let key = key.to_ascii_lowercase();
    (matches!(key.as_str(), "include.path" | "core.hookspath") || key.starts_with("includeif."))
        && !(item.contains('=') && (value.is_empty() || value == "/dev/null"))
}

/// Environment variables whose value Git runs as a command.
const GIT_PROGRAM_VARIABLES: [&str; 10] = [
    "GIT_PAGER",
    "PAGER",
    "GIT_EDITOR",
    "GIT_SEQUENCE_EDITOR",
    "EDITOR",
    "VISUAL",
    "GIT_SSH_COMMAND",
    "GIT_SSH",
    "GIT_EXTERNAL_DIFF",
    "GIT_ASKPASS",
];

/// A value that runs no program: a boolean, empty, or `:`.
fn runs_nothing(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "true" | "false" | "0" | "1" | "yes" | "no" | "on" | "off" | "" | ":"
    )
}

/// The values that a `git` call in `words` runs as a command, from a program key given by `-c`,
/// `--config-env`, `GIT_CONFIG_KEY_n`/`GIT_CONFIG_VALUE_n`, `GIT_CONFIG_PARAMETERS` or written with
/// `git config KEY VALUE`, and from the program variables in front of it. `None` stands for a
/// value the hook cannot read (a variable named by `--config-env`, a parameter list).
fn git_program_values(words: &[String]) -> Vec<Option<String>> {
    let assignments: Vec<(&str, &str)> = words
        .iter()
        .map_while(|w| crate::command_policy::assignment(w))
        .collect();
    let argv = &words[assignments.len()..];
    if argv.first().map(|w| program_file(w)).as_deref() != Some("git") {
        return vec![];
    }
    let mut out = vec![];
    for (name, value) in &assignments {
        if GIT_PROGRAM_VARIABLES.contains(name) {
            out.push(Some((*value).to_owned()));
        } else if let Some(n) = name.strip_prefix("GIT_CONFIG_KEY_") {
            if runs_program_name(value) {
                let wanted = format!("GIT_CONFIG_VALUE_{n}");
                out.push(
                    assignments
                        .iter()
                        .find(|(other, _)| *other == wanted)
                        .map(|(_, v)| (*v).to_owned()),
                );
            }
        } else if *name == "GIT_CONFIG_PARAMETERS"
            && value
                .split(['\'', '"', ' ', '='])
                .any(|item| !item.is_empty() && runs_program_name(item))
        {
            out.push(None);
        }
    }
    let readings = crate::command_policy::git_subcommand_readings(argv);
    let end = readings.iter().copied().max().unwrap_or(1).min(argv.len());
    let global = &argv[1..end];
    for (i, word) in global.iter().enumerate() {
        let (item, from_variable) = match word.as_str() {
            "-c" => (global.get(i + 1).map(String::as_str), false),
            "--config-env" => (global.get(i + 1).map(String::as_str), true),
            _ => (word.strip_prefix("--config-env="), true),
        };
        let Some(item) = item else { continue };
        let (key, value) = item.split_once('=').unwrap_or((item, ""));
        if runs_program_name(key) {
            out.push((!from_variable).then(|| value.to_owned()));
        }
    }
    for &sub in &readings {
        if argv.get(sub).map(String::as_str) != Some("config") {
            continue;
        }
        let rest = &argv[sub + 1..];
        if let Some(key) = rest.iter().position(|w| runs_program_name(w)) {
            out.extend(
                rest[key + 1..]
                    .iter()
                    .find(|w| !w.starts_with('-'))
                    .map(|v| Some(v.clone())),
            );
        }
    }
    out
}

/// `defines_git_alias` with the message that fits: the alias text for an alias, the wider text
/// for a configuration that loads more configuration or runs a program that `denied` refuses.
fn git_config_denial(
    words: &[String],
    denied: &dyn Fn(&str) -> bool,
) -> Option<(&'static str, &'static str)> {
    if defines_git_alias(words, &is_alias_key) {
        return Some(GIT_ALIAS);
    }
    let assigns_file = words
        .iter()
        .take_while(|w| crate::command_policy::assignment(w).is_some())
        .filter_map(|w| crate::command_policy::assignment(w))
        .any(|(name, value)| {
            matches!(name, "GIT_CONFIG_GLOBAL" | "GIT_CONFIG_SYSTEM")
                && !(value.is_empty() || value == "/dev/null")
        });
    let runs_git = crate::command_policy::invocation(words)
        .first()
        .is_some_and(|w| program_file(w) == "git");
    if (assigns_file && runs_git) || defines_git_alias(words, &loads_config_item) {
        return Some(GIT_PROGRAM_CONFIG);
    }
    let program_denied = |value: &Option<String>| match value {
        None => true,
        Some(value) => !runs_nothing(value) && denied(value),
    };
    if git_program_values(words).iter().any(program_denied) {
        return Some(GIT_PROGRAM_CONFIG);
    }
    None
}

/// Whether `words`, one clause or a word suffix of it, defines a Git alias, which would hide the
/// command it runs from every check: an `alias.*` key in a leading `GIT_CONFIG_KEY_N=` or
/// `GIT_CONFIG_PARAMETERS=` assignment, behind `git -c` or `--config-env` in front of the
/// subcommand, or written with `git config` (with a value, `set` or `--add`; reading one is
/// allowed).
fn defines_git_alias(words: &[String], is_key: &dyn Fn(&str) -> bool) -> bool {
    let mut at = 0;
    while let Some((name, value)) = words.get(at).and_then(|w| w.split_once('=')) {
        if name.is_empty()
            || !name
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
        {
            break;
        }
        let key = name.strip_suffix('+').unwrap_or(name);
        let parameters = || {
            value
                .split(['\'', '"', ' '])
                .any(|item| !item.is_empty() && item != "=" && is_key(item))
        };
        if (key.starts_with("GIT_CONFIG_KEY_") && is_key(value))
            || (key == "GIT_CONFIG_PARAMETERS"
                && (value.to_ascii_lowercase().contains("alias.") && is_key("alias.x")
                    || parameters()))
        {
            return true;
        }
        at += 1;
    }
    let argv = &words[at..];
    if !argv.first().is_some_and(|w| program_file(w) == "git") {
        return false;
    }
    let readings = crate::command_policy::git_subcommand_readings(argv);
    let end = readings.iter().copied().max().unwrap_or(1).min(argv.len());
    let global = &argv[1..end];
    for (i, word) in global.iter().enumerate() {
        let value = match word.as_str() {
            "-c" | "--config-env" => global.get(i + 1).map(String::as_str),
            _ => word.strip_prefix("--config-env="),
        };
        if value.is_some_and(is_key) {
            return true;
        }
    }
    readings.iter().any(|&sub| {
        if argv.get(sub).map(String::as_str) != Some("config") {
            return false;
        }
        let rest = &argv[sub + 1..];
        let Some(key) = rest.iter().position(|w| is_key(w)) else {
            return false;
        };
        rest[..key]
            .iter()
            .any(|w| w == "set" || w == "--add" || w == "--replace-all")
            || rest[key + 1..].iter().any(|w| !w.starts_with('-'))
    })
}

/// Programs that look a program up by name or print their words and never run them
/// (`which cmake`, `echo gersemi clang-format`). With `READ_ONLY_PROGRAMS`, `OPERAND_PROGRAMS` and
/// the Git subcommands below they are the clauses whose later words are not read as a command
/// (`runs_no_argument`). A program missing here only makes the suffix reading deny more.
const LOOKUP_PROGRAMS: [&str; 10] = [
    "which", "whereis", "type", "whatis", "apropos", "info", "egrep", "fgrep", "echo", "printf",
];

/// Path and file utilities whose operands are paths, patterns or text and are never run
/// (`ls cmake`, `test -d cmake`, `diff make cmake`). The write rules still judge `cp`, `mv`, `ln`
/// and the others on the whole clause; only the reading from a later word is dropped.
const OPERAND_PROGRAMS: [&str; 28] = [
    "ls", "cd", "pushd", "test", "[", "[[", "stat", "file", "tree", "mkdir", "du", "df",
    "basename", "dirname", "realpath", "readlink", "diff", "cmp", "uniq", "cut", "tr", "comm",
    "touch", "jq", "cp", "mv", "ln", "chmod",
];

/// Git subcommands whose words are paths, revisions, names or messages, never a command: the Git
/// rules read them in full. A subcommand with any option or form that runs a program is not here
/// (`rebase`, `difftool`, `mergetool`, `bisect`, `submodule`, `filter-branch`, `clone`,
/// `ls-remote`, `archive`, `config`): Git takes abbreviated long options and bundled short ones,
/// so the option cannot be told by its spelling. `push`, `fetch` and `pull` are read by
/// `git_runs_no_argument`. A subcommand missing here, a Git alias included, is read from every
/// word.
const GIT_DATA_SUBCOMMANDS: [&str; 49] = [
    "add",
    "rm",
    "mv",
    "restore",
    "status",
    "ls-files",
    "blame",
    "shortlog",
    "commit",
    "branch",
    "tag",
    "checkout",
    "switch",
    "reset",
    "rev-parse",
    "update-index",
    "stash",
    "merge",
    "cherry-pick",
    "revert",
    "clean",
    "worktree",
    "remote",
    "describe",
    "rev-list",
    "ls-tree",
    "cat-file",
    "show-ref",
    "for-each-ref",
    "merge-base",
    "reflog",
    "diff-tree",
    "diff-index",
    "diff-files",
    "name-rev",
    "cherry",
    "range-diff",
    "format-patch",
    "apply",
    "am",
    "notes",
    "check-ignore",
    "check-attr",
    "symbolic-ref",
    "whatchanged",
    "sparse-checkout",
    "count-objects",
    "version",
    "init",
];

/// `gh` subcommands that pass their words to GitHub and run none; `alias` and `extension`, which
/// define and run commands, are not here.
const GH_DATA_SUBCOMMANDS: [&str; 16] = [
    "pr", "issue", "repo", "run", "workflow", "release", "api", "auth", "status", "search",
    "browse", "label", "gist", "cache", "variable", "ruleset",
];

/// Whether `args` hold a bundle of short options with one of `letters` in it (`-ix`, `-nOless`).
fn short_option_in(args: &[String], letters: &str) -> bool {
    args.iter().any(|a| {
        a.starts_with('-') && !a.starts_with("--") && a.contains(|ch| letters.contains(ch))
    })
}

/// Whether a Git subcommand and its words run none of the words as a command: a read-only
/// subcommand without `-O` or `--output` (`git_option_escapes`), `grep` also without any
/// spelling of `--open-files-in-pager` (a long option from `--op` on, `O` in a bundle of short
/// options), and a `GIT_DATA_SUBCOMMANDS` entry.
fn git_runs_no_argument(name: &str, args: &[String]) -> bool {
    // `push --receive-pack`/`--exec` and `fetch`/`pull --upload-pack` run a program, also
    // abbreviated (from `--e`, `--rec`, `--u` on): with any of them every word is read.
    if matches!(name, "push" | "fetch" | "pull") {
        return !args.iter().any(|a| {
            ["--e", "--rec", "--u"]
                .iter()
                .any(|prefix| a.starts_with(prefix))
        });
    }
    if name == "grep" && (args.iter().any(|a| a.starts_with("--op")) || short_option_in(args, "O"))
    {
        return false;
    }
    if READ_ONLY_GIT.contains(&name) {
        return !git_option_escapes(name, args);
    }
    GIT_DATA_SUBCOMMANDS.contains(&name)
}

/// The number of leading words of a clause that are shell syntax, not a program (`if`, `then`,
/// `do`, `!`, `{`, `time`, a `case` pattern, `function NAME`), so that the command after them is
/// judged as its own command. A clause that is only a word list (`for NAME in WORDS`,
/// `select NAME in WORDS`, `case WORD in`) counts in full: it holds no command. `case WORD in
/// PATTERN) COMMAND` counts up to the pattern's `)`.
fn keyword_words(words: &[String]) -> usize {
    const KEYWORDS: [&str; 15] = [
        "if", "then", "else", "elif", "fi", "do", "done", "while", "until", "esac", "!", "{", "}",
        "time", ";;",
    ];
    let name =
        |w: &String| !w.is_empty() && w.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '_');
    let mut at = 0;
    while let Some(word) = words.get(at) {
        let rest = &words[at..];
        match word.as_str() {
            "for" | "select"
                if rest.get(1).is_some_and(name) && rest.get(2).is_none_or(|w| w == "in") =>
            {
                return words.len();
            }
            "case" if rest.get(2).is_some_and(|w| w == "in") => {
                match rest.iter().skip(3).position(|w| w.ends_with(')')) {
                    Some(pattern) => at += 3 + pattern + 1,
                    None => at += 3,
                }
            }
            "function" if rest.get(1).is_some_and(name) => at += 2,
            "time" if rest.get(1).is_some_and(|w| w == "-p") => at += 2,
            keyword if KEYWORDS.contains(&keyword) => at += 1,
            // A later pattern of a `case`: `b) COMMAND`.
            pattern if at == 0 && pattern.len() > 1 && pattern.ends_with(')') => at += 1,
            _ => break,
        }
    }
    at.min(words.len())
}

/// Whether the program of a clause takes its words as data and could not run one as a command, so
/// that a later word that names a denied tool is an operand (`ls cmake`, `grep -rn make docs`,
/// `which cmake`), not a command behind an unknown program. Leading assignments are skipped. The
/// programs, each only in the form that runs nothing:
/// - `READ_ONLY_PROGRAMS`, `LOOKUP_PROGRAMS` and `OPERAND_PROGRAMS`; `rg` without `--pre`, `less`
///   without a `+` command, `man` without a pager or a browser (`-P`, `-H`, `-B` alone or in a
///   bundle, a long option from `--pag` or `--ht` on), `sort` without a long option from `--co`
///   on (`--compress-program`, abbreviated or not);
/// - `command` with `-v` or `-V`, `find` without `-exec`, `-execdir`, `-ok` or `-okdir`, `xcrun`
///   with `--find` or `-f`, `brew` for `info`, `list`, `search` and `--prefix`, `gh` for a
///   `GH_DATA_SUBCOMMANDS` entry;
/// - the harness launcher for every command but `run`, whose argv the harness rules judge;
/// - Git when every reading of the global options lands on a subcommand that
///   `git_runs_no_argument` accepts.
///
/// Only a program written as a bare name counts: `./ls` is some other program. Every list fails
/// closed: a program or a subcommand missing from it is read from every word.
fn runs_no_argument(words: &[String]) -> bool {
    let at = words
        .iter()
        .position(|w| {
            !w.split_once('=').is_some_and(|(name, _)| {
                !name.is_empty()
                    && name
                        .chars()
                        .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
            })
        })
        .unwrap_or(words.len());
    let argv = &words[at..];
    let Some(program) = argv.first().map(String::as_str) else {
        return false;
    };
    let args = &argv[1..];
    let first = args.first().map(String::as_str).unwrap_or("");
    let any = |prefixes: &[&str]| {
        args.iter()
            .any(|a| prefixes.iter().any(|prefix| a.starts_with(prefix)))
    };
    if let Some(rest) = crate::command_policy::harness_invocation(argv) {
        return crate::command_policy::harness_command(rest).is_some_and(|name| name != "run");
    }
    if program.contains('/') {
        return false;
    }
    match program {
        "rg" => !any(&["--pre"]),
        "less" => !any(&["+"]),
        "man" => !any(&["--pag", "--ht"]) && !short_option_in(args, "PHB"),
        "sort" => !any(&["--co"]),
        "command" | "xcrun" => crate::command_policy::looks_up_only(argv),
        "find" => !any(&["-exec", "-ok"]),
        "brew" => matches!(first, "info" | "list" | "search" | "--prefix"),
        "gh" => GH_DATA_SUBCOMMANDS.contains(&first),
        "git" => {
            let readings = crate::command_policy::git_subcommand_readings(argv);
            !readings.is_empty()
                && readings.iter().all(|&sub| {
                    argv.get(sub)
                        .is_some_and(|name| git_runs_no_argument(name, &argv[sub + 1..]))
                })
        }
        _ => {
            READ_ONLY_PROGRAMS.contains(&program)
                || LOOKUP_PROGRAMS.contains(&program)
                || OPERAND_PROGRAMS.contains(&program)
        }
    }
}

/// The text of every command substitution (`$( … )` and backticks) and process substitution
/// (`<( … )`, `>( … )`) that the shell runs when it expands `command`, outermost only: a
/// substitution inside one is found when that text is read in turn. Double-quoted text and the
/// body of a here-document with an unquoted delimiter are expanded and so are read;
/// single-quoted text and the body of a here-document with a quoted delimiter are not.
/// `$(( … ))` arithmetic and `${ … }` are not commands, but a substitution inside the arithmetic
/// is found. The text of a subshell group `( … )` is returned the same way, but not a `( … )`
/// inside `[[ … ]]` or the word list of an array assignment `NAME=( … )`, which run nothing.
///
/// Where the reader cannot be sure, it returns more text, never less: text that does not close
/// its substitution is read to its end; a body with the word `case` in it is returned twice, up
/// to the first `)` and up to the `)` after the matching `esac` (a pattern's `)` closes nothing);
/// a here-document whose end line is missing is read as command text; a `#` starts a comment
/// only as the first character of a word, outside `${ … }` and not after an escaped blank.
fn substitution_bodies(command: &str) -> Vec<String> {
    let text: Vec<char> = command.chars().collect();
    let mut out = vec![];
    scan_substitutions(&text, 0, None, false, false, &mut Some(&mut out));
    out
}

/// The body of the substitution or group that starts at `start`, pushed to `out` in both readings
/// of a `case` inside it, and the index of the first `)` that could close it.
fn push_body(text: &[char], start: usize, out: &mut Option<&mut Vec<String>>) -> usize {
    let end = scan_substitutions(text, start, Some(')'), false, false, &mut None);
    if let Some(out) = out.as_mut() {
        out.push(text[start..end].iter().collect());
        let whole = scan_substitutions(text, start, Some(')'), false, true, &mut None);
        if whole != end {
            out.push(text[start..whole].iter().collect());
        }
    }
    end
}

/// Whether the word `word` stands at `i` in `text`, as a word of its own.
fn word_at(text: &[char], i: usize, word: &str) -> bool {
    let edge = |ch: Option<&char>| ch.is_none_or(|ch| ch.is_whitespace() || ";&|()".contains(*ch));
    let end = i + word.chars().count();
    text.get(i..end)
        .is_some_and(|found| found.iter().copied().eq(word.chars()))
        && edge(i.checked_sub(1).and_then(|before| text.get(before)))
        && edge(text.get(end))
}

/// Whether the `(` at `i` opens the word list of an array assignment: `NAME=(` or `NAME+=(` with
/// the name at the start of a word.
fn array_assignment(text: &[char], i: usize) -> bool {
    let mut at = i;
    if at == 0 || text[at - 1] != '=' {
        return false;
    }
    at -= 1;
    if at > 0 && text[at - 1] == '+' {
        at -= 1;
    }
    let end = at;
    while at > 0 && (text[at - 1].is_ascii_alphanumeric() || text[at - 1] == '_') {
        at -= 1;
    }
    at < end
        && !text[at].is_ascii_digit()
        && (at == 0 || text[at - 1].is_whitespace() || ";&|(".contains(text[at - 1]))
}

/// The index of the unquoted `close` character that ends the text starting at `from` (the length
/// of `text` when there is none), with the outermost substitution bodies on the way pushed to
/// `out`. `expanded_only` reads a here-document body: quotes are literal there. With `cases`, a
/// `)` between `case` and its `esac` is a pattern's and closes nothing.
fn scan_substitutions(
    text: &[char],
    from: usize,
    close: Option<char>,
    expanded_only: bool,
    cases: bool,
    out: &mut Option<&mut Vec<String>>,
) -> usize {
    let at = |i: usize| text.get(i).copied();
    let mut i = from;
    let mut double = false;
    // Open `case` statements, open `${`, the `(` open inside a `[[ … ]]` test (`None` outside
    // one), and the index of the last character that a backslash escaped.
    let mut open_cases = 0usize;
    let mut braces = 0usize;
    let mut test: Option<usize> = None;
    let mut escaped: Option<usize> = None;
    // Here-documents opened on this line: delimiter, whether it was quoted, whether `<<-`.
    let mut pending: Vec<(String, bool, bool)> = vec![];
    while let Some(ch) = at(i) {
        let quoted = double || expanded_only;
        match ch {
            '\\' => {
                i += 1;
                escaped = Some(i);
            }
            // ANSI-C quoting: a backslash escapes the quote.
            '$' if !quoted && at(i + 1) == Some('\'') => {
                i += 2;
                while at(i).is_some_and(|ch| ch != '\'') {
                    i += if at(i) == Some('\\') { 2 } else { 1 };
                }
            }
            '$' if at(i + 1) == Some('{') => {
                braces += 1;
                i += 1;
            }
            '}' if braces > 0 => braces -= 1,
            'c' if cases && !quoted && word_at(text, i, "case") => open_cases += 1,
            'e' if !quoted && open_cases > 0 && word_at(text, i, "esac") => open_cases -= 1,
            '[' if !quoted && test.is_none() && word_at(text, i, "[[") => {
                test = Some(0);
                i += 1;
            }
            ']' if !quoted && test.is_some() && word_at(text, i, "]]") => {
                test = None;
                i += 1;
            }
            '(' if !quoted && test.is_some() => test = test.map(|open| open + 1),
            ')' if !quoted && test.is_some_and(|open| open > 0) => {
                test = test.map(|open| open - 1);
            }
            '\'' if !quoted => {
                i += 1;
                while at(i).is_some_and(|ch| ch != '\'') {
                    i += 1;
                }
            }
            '"' if !expanded_only => double = !double,
            '`' => {
                let start = i + 1;
                i = start;
                while at(i).is_some_and(|ch| ch != '`') {
                    i += if at(i) == Some('\\') { 2 } else { 1 };
                }
                let end = i.min(text.len());
                if let Some(out) = out.as_mut() {
                    let body: String = text[start..end].iter().collect();
                    out.push(body.replace("\\`", "`"));
                }
            }
            '$' | '<' | '>' if at(i + 1) == Some('(') && (ch == '$' || !quoted) => {
                let start = i + 2;
                let end = scan_substitutions(text, start, Some(')'), false, false, &mut None);
                // `$(( EXPRESSION ))`: the parenthesis after `$(` closes right before the end.
                let arithmetic = ch == '$'
                    && at(start) == Some('(')
                    && scan_substitutions(text, start + 1, Some(')'), false, false, &mut None) + 1
                        == end;
                if arithmetic {
                    scan_substitutions(text, start + 1, Some(')'), false, false, out);
                    i = end;
                } else {
                    i = push_body(text, start, out);
                }
            }
            // The word list of an array assignment, `NAME=( … )` at the start of a word, runs
            // nothing; a substitution inside it is found.
            '(' if !quoted && array_assignment(text, i) => {
                i = scan_substitutions(text, i + 1, Some(')'), false, false, out);
            }
            // A group that the shell runs in a subshell, `( … )`, is read as a substitution is.
            '(' if !quoted => i = push_body(text, i + 1, out),
            ')' if !quoted && close == Some(')') && open_cases == 0 => return i,
            '#' if !quoted
                && braces == 0
                && (i == from
                    || (at(i - 1).is_some_and(char::is_whitespace) && escaped != Some(i - 1))) =>
            {
                while at(i + 1).is_some_and(|ch| ch != '\n') {
                    i += 1;
                }
            }
            '<' if !quoted && at(i + 1) == Some('<') => {
                if at(i + 2) == Some('<') {
                    i += 2;
                } else {
                    let strip = at(i + 2) == Some('-');
                    i += if strip { 3 } else { 2 };
                    while at(i).is_some_and(|ch| ch == ' ' || ch == '\t') {
                        i += 1;
                    }
                    // The delimiter as the shell reads it: quotes removed, quoted blanks kept.
                    let mut word = String::new();
                    let mut literal = false;
                    let mut quote: Option<char> = None;
                    while let Some(ch) = at(i) {
                        match (quote, ch) {
                            (Some(open), _) if ch == open => quote = None,
                            (Some('\''), _) => word.push(ch),
                            (None, '\'' | '"') => {
                                quote = Some(ch);
                                literal = true;
                            }
                            (_, '\\') => {
                                literal = true;
                                i += 1;
                                word.extend(at(i));
                            }
                            (None, _) if ch.is_whitespace() || ";&|()<>".contains(ch) => break,
                            _ => word.push(ch),
                        }
                        i += 1;
                    }
                    pending.push((word, literal, strip));
                    continue;
                }
            }
            '\n' if !quoted => {
                for (delimiter, literal, strip) in pending.drain(..) {
                    let start = i + 1;
                    let mut line = start;
                    let mut ended = None;
                    while line < text.len() {
                        let stop = (line..text.len())
                            .find(|&j| text[j] == '\n')
                            .unwrap_or(text.len());
                        let mut content: String = text[line..stop].iter().collect();
                        if strip {
                            content = content.trim_start_matches('\t').to_owned();
                        }
                        if content == delimiter {
                            ended = Some((line, stop));
                            break;
                        }
                        line = stop + 1;
                    }
                    // No end line: the text that follows is read as command text.
                    let Some((end, next)) = ended else {
                        break;
                    };
                    if !literal {
                        scan_substitutions(&text[..end], start, None, true, false, out);
                    }
                    if next >= text.len() {
                        return text.len();
                    }
                    // The line break that ends the delimiter line.
                    i = next;
                }
            }
            _ => {}
        }
        i += 1;
    }
    text.len()
}

/// The first denial of a word suffix of a clause: after the checks of the whole command allowed
/// it, every clause (nested scripts and `harness.sh run --` argv included, as `walk_clauses`
/// finds them) is read again from each of its words on, as a command of its own, with the tool
/// guard, the shell and Git rules and the harness CLI rules. A program the checks do not know
/// (`stdbuf`, `arch`, `xargs` with options, a second `find -exec`) then cannot hide a denied
/// command; a denied command written as bare words after any other program is denied too, the
/// accepted cost. Shell syntax in front of a clause (`keyword_words`) is not its program: the
/// command after it is read as a whole, and the words of that syntax (a `case` word and pattern)
/// are not read as a command. A clause whose program runs none of its words (`runs_no_argument`),
/// as its first word or directly behind known wrappers with no option or other word between
/// (`bare_wrapped_argv`), is not read from a later word, nor is a clause inside `[[ … ]]` after its `&&` or `||`. A Git alias definition is denied by name in the clause and in every suffix.
/// Bounded: one reading per word, and the first denial ends the search.
fn suffix_denial(
    root: &Path,
    c: &Config,
    command: &str,
    in_manifest: bool,
) -> Result<Option<Denial>> {
    let mut all = vec![];
    walk_clauses(root, c, command, 0, &mut all)?;
    // A configuration value that Git runs is judged as a command line of its own.
    let denied = |script: &str| {
        matches!(
            bash_command_denial(root, c, script, in_manifest),
            Ok(Some(_)) | Err(_)
        )
    };
    // `export GIT_CONFIG_GLOBAL=FILE` or `export GIT_PAGER=CMD` in one clause and `git` in a
    // later one.
    let exports_config_file = all.iter().any(|words| {
        crate::command_policy::exported_assignments(words)
            .iter()
            .filter_map(|w| crate::command_policy::assignment(w))
            .any(|(name, value)| {
                (matches!(name, "GIT_CONFIG_GLOBAL" | "GIT_CONFIG_SYSTEM")
                    && !(value.is_empty() || value == "/dev/null"))
                    || (GIT_PROGRAM_VARIABLES.contains(&name)
                        && !runs_nothing(value)
                        && denied(value))
            })
    });
    if exports_config_file
        && all.iter().any(|words| {
            crate::command_policy::command_argv(words, &c.hooks.tool_guard.wrappers)
                .0
                .first()
                .is_some_and(|w| program_file(w) == "git")
        })
    {
        return Ok(Some(Denial {
            rule: "shell",
            reason_id: GIT_PROGRAM_CONFIG.0,
            message: GIT_PROGRAM_CONFIG.1.into(),
        }));
    }
    // Inside `[[ … ]]` the shell splits no command at `&&` or `||`: the clauses after a `[[`
    // that does not close in its own clause, up to the one that ends with `]]`, are operands.
    let mut in_test = false;
    for (index, words) in all.iter().enumerate() {
        let mut command_at = keyword_words(words);
        let closes = |words: &[String]| {
            let at = words.iter().position(|w| w == "]]");
            at.is_none() || at == Some(words.len() - 1)
        };
        if in_test {
            if words.iter().any(|w| w == "]]") {
                in_test = false;
            }
            if closes(words) {
                command_at = words.len();
            }
        } else if words.get(command_at).is_some_and(|w| w == "[[")
            && !words.iter().any(|w| w == "]]")
            && all[index + 1..]
                .iter()
                .any(|later| later.last().is_some_and(|w| w == "]]"))
        {
            in_test = true;
        }
        let rest = &words[command_at.min(words.len())..];
        // The program of the clause, or the one directly behind known wrappers with no word
        // between (`nice ls cmake`); behind a wrapper with an option (`xcrun -toolchain ls make`,
        // `nice -n 5 ls`) the supposed program may be an option value, and every word is read.
        let bare = crate::command_policy::bare_wrapped_argv(rest, &c.hooks.tool_guard.wrappers);
        let lookup = command_at >= words.len() || runs_no_argument(bare);
        for start in 0..words.len() {
            let suffix = &words[start..];
            if let Some((id, message)) = git_config_denial(suffix, &denied) {
                return Ok(Some(Denial {
                    rule: "shell",
                    reason_id: id,
                    message: message.into(),
                }));
            }
            // Shell syntax before the command (`case WORD in PATTERN)`, `if`, `!`) holds no
            // command of its own: the command starts at `command_at`.
            if start == 0
                || start < command_at
                || (lookup && (start > command_at || command_at >= words.len()))
            {
                continue;
            }
            let line = crate::command_policy::join_words(suffix);
            // A suffix that the checks cannot read adds nothing to the reading of the whole.
            if let Ok(Some(denial)) = tool_guard_denial(root, c, &line) {
                return Ok(Some(denial));
            }
            if let Ok(Some((id, message))) = shell_reason(root, c, &line) {
                if id == SHARED_STORE_WRITES.0 || id == RUNTIME_RECORD_WRITES.0 {
                    return Ok(Some(Denial::of("git-metadata", message)));
                }
                return Ok(Some(Denial {
                    rule: "shell",
                    reason_id: id,
                    message: message.into(),
                }));
            }
            if let Ok(Some(denial)) = harness_cli_denial(root, c, &line, in_manifest) {
                return Ok(Some(denial));
            }
        }
    }
    Ok(None)
}

/// One Bash word read as a path, for the protected Bash paths: its fully resolved forms (relative
/// to the root when inside it, a link in the last component followed, a dangling link by its
/// target; on Windows also those of the file that `written_form` names), and whether the word does
/// not resolve and is therefore compared without regard to ASCII case. A relative word is read
/// against the root and against every folder that the `cd` clauses before it (`dirs`, in order)
/// lead to; a match in any reading counts.
fn word_forms(root: &Path, word: &str, dirs: &[String]) -> (Vec<String>, bool) {
    if word.is_empty() {
        return (vec![], false);
    }
    let mut bases = vec![root.to_path_buf()];
    if Path::new(word).is_relative() {
        let mut folder = root.to_path_buf();
        for dir in dirs {
            folder = folder.join(dir);
            bases.push(folder.clone());
        }
    }
    let mut forms = vec![];
    let mut fold = false;
    for base in bases {
        let path = base.join(word);
        fold |= folds_case(&path);
        let mut named: Vec<PathBuf> = resolved_form(&path).into_iter().collect();
        if let Some(written) = written_form(&path) {
            named.extend(resolved_form(&written));
            named.push(written);
        }
        forms.extend(named.iter().map(|form| {
            form.strip_prefix(root)
                .unwrap_or(form)
                .to_string_lossy()
                .replace('\\', "/")
        }));
    }
    (forms, fold)
}

const HARNESS_OVERRIDE: &str = "Harness commands run against this repository's policy and installed binary. --config, --client, HARNESS_CONFIG, HARNESS_BIN, HARNESS_CLIENT and the tool selections HARNESS_PRETTIER and HARNESS_CLANG_TIDY are for the engineer's own terminal and for test fixtures.";
const LAUNCHER_OVERRIDE: &str = "Harness commands run against this repository's policy and installed binary. PATH, HOME and PRE_COMMIT_HOME in front of a harness command choose the programs that the launcher and every stage run, and HARNESS_BASE, HARNESS_TASK_JOB_ID, HARNESS_DETACHED_RUN and HARNESS_VERIFY_LOCK_FD are set by the harness itself: run the harness command without them.";
/// Variables that steer a harness command only when it runs on the same line: `PATH` chooses the
/// `jq`, `git`, `cargo` and `python3` that the launcher and every stage run, `HOME` the folder
/// where the launcher looks for `cargo` when the search path has none, `PRE_COMMIT_HOME` the
/// cache where the launcher looks for Prettier, and the other four are set by the harness for its
/// own detached child and stages (in the process environment, never on a command line).
const LAUNCHER_GUARD_VARIABLES: [&str; 7] = [
    "PATH",
    "HOME",
    "PRE_COMMIT_HOME",
    "HARNESS_BASE",
    "HARNESS_TASK_JOB_ID",
    "HARNESS_DETACHED_RUN",
    "HARNESS_VERIFY_LOCK_FD",
];
/// Environment variables of the CLI and the launcher that choose another binary or policy, or
/// switch off a refusal: `HARNESS_CLI_EXE` is the binary `{harness}` runs, `HARNESS_STALE_OK`
/// runs a stale binary, `HARNESS_CLIENT=none` turns the hook decisions and their self-check off,
/// and `HARNESS_PRETTIER` and `HARNESS_CLANG_TIDY` choose the formatter and linter binary that the
/// checks run (the launcher finds the pinned tools itself). An agent's command line may not set
/// them.
const GUARD_VARIABLES: [&str; 7] = [
    "HARNESS_BIN",
    "HARNESS_CONFIG",
    "HARNESS_CLI_EXE",
    "HARNESS_STALE_OK",
    "HARNESS_CLIENT",
    "HARNESS_PRETTIER",
    "HARNESS_CLANG_TIDY",
];
const ROOT_OTHER: &str =
    "The harness command names another checkout with --root. Run it in this checkout.";
const COMPARE_ALONE: &str = "Run compare as its own command, with nothing before or after it.";
const COMPARE_UNREADABLE: &str = "Cannot read the compare manifest to check its commands. Pass a readable `--input FILE` inside the repository.";

const PLACEHOLDER_UNEXPANDED: &str =
    "This route does not accept the placeholder {name} from an agent. Write the path out.";
const NESTED_TOO_DEEP: &str = crate::command_policy::NESTED_TOO_DEEP;
/// Through `harness.sh run --`, nested commands below this depth are opened by every check: there
/// the tool guard stops here.
const RUN_NESTING_LIMIT: usize = 2;
const MANIFEST_RUNS_COMPARE: &str =
    "A compare manifest may not run compare. Run the inner manifest directly.";
/// The largest `compare` manifest the hook checks, in bytes and in cases.
const MANIFEST_MAX_BYTES: u64 = 64 * 1024;
const MANIFEST_MAX_CASES: usize = 64;

/// One argv word of `harness.sh run --` or of a `compare` case as the CLI will run it: both
/// expand the placeholders of `process::expand` with one job. The run directory does not exist
/// before the run, so `{run}` stays as written and `unexpanded_placeholder` reports it.
fn expand_word(root: &Path, word: &str) -> String {
    harness_core::process::expand(word, root, Path::new("{run}"), 1)
}

/// The first placeholder that a word of an expanded argv still holds.
fn unexpanded_placeholder(argv: &[String]) -> Option<&'static str> {
    argv.iter().find_map(|word| {
        harness_core::process::PLACEHOLDERS
            .into_iter()
            .find(|name| word.contains(name))
    })
}

/// The argv that `harness.sh run --` runs, with its placeholders expanded as the CLI expands them.
fn run_argv(root: &Path, words: &[String]) -> Option<Vec<String>> {
    crate::command_policy::harness_run_argv(words)
        .map(|argv| argv.iter().map(|word| expand_word(root, word)).collect())
}

/// Every clause of `command`, and recursively of the script of a nested `bash -c` and of the argv
/// after `harness.sh run --`, up to depth 3. Nested text that cannot be split is skipped, as in
/// `shell_reason_at`; the command itself must split.
fn walk_clauses(
    root: &Path,
    c: &Config,
    command: &str,
    depth: usize,
    out: &mut Vec<Vec<String>>,
) -> Result<()> {
    for clause in crate::command_policy::clauses(command)? {
        for words in clause_readings(clause, &c.hooks.tool_guard.wrappers) {
            if depth < 3 {
                for script in
                    crate::command_policy::nested_scripts(&words, &c.hooks.tool_guard.wrappers)
                {
                    let _ = walk_clauses(root, c, &script, depth + 1, out);
                }
                if let Some(run) = run_argv(root, &words) {
                    let _ = walk_clauses(
                        root,
                        c,
                        &crate::command_policy::join_words(&run),
                        depth + 1,
                        out,
                    );
                }
            }
            out.push(words);
        }
    }
    Ok(())
}

/// Whether `--root VALUE` names the checkout the hook runs in: `VALUE`, relative to that checkout,
/// resolves to the same directory. A path that does not resolve names another one.
fn names_this_checkout(root: &Path, value: &str) -> bool {
    let path = Path::new(value);
    let path = if path.is_absolute() {
        path.to_path_buf()
    } else {
        root.join(path)
    };
    matches!((canonical(path), canonical(root)), (Ok(a), Ok(b)) if a == b)
}

/// Whether `command`, and every nested `bash -c` script and `harness.sh run --` argv in it, is a
/// single clause: no other command runs before or after the one it holds.
fn one_clause_at_every_level(root: &Path, c: &Config, command: &str, depth: usize) -> bool {
    // `2>&1` on the clause is a redirection of it, not a clause after it.
    let Ok(clauses) = crate::command_policy::clauses_keeping_stderr_dup(command) else {
        return false;
    };
    let [words] = clauses.as_slice() else {
        return false;
    };
    if depth >= 3 {
        return true;
    }
    clause_readings(words.clone(), &c.hooks.tool_guard.wrappers)
        .iter()
        .all(|words| {
            crate::command_policy::nested_scripts(words, &c.hooks.tool_guard.wrappers)
                .iter()
                .all(|script| one_clause_at_every_level(root, c, script, depth + 1))
                && run_argv(root, words).is_none_or(|run| {
                    let inner = crate::command_policy::join_words(&run);
                    one_clause_at_every_level(root, c, &inner, depth + 1)
                })
        })
}

/// Whether `command` holds a command, nested through `harness.sh run --`, that the depth limit of
/// the checks leaves unexamined: an argv after `run --` at or below the limit, or below a `run --`
/// a `bash -c` script at the limit. Plain `bash -c` nesting is not judged here, but it is followed
/// below the limit, so that a `run --` under any number of plain shells is found.
fn run_nesting_unchecked(
    root: &Path,
    c: &Config,
    command: &str,
    depth: usize,
    via_run: bool,
) -> bool {
    let Ok(clauses) = crate::command_policy::clauses(command) else {
        return false;
    };
    let wrappers = &c.hooks.tool_guard.wrappers;
    for words in clauses
        .into_iter()
        .flat_map(|clause| clause_readings(clause, wrappers))
    {
        // A nested shell as every Bash check finds it, and as the tool guard found it.
        let mut scripts = crate::command_policy::nested_scripts(&words, wrappers);
        let guarded = crate::command_policy::tool_guard_argv(&words, &c.hooks.tool_guard);
        if let Some(script) = crate::command_policy::shell_script(guarded) {
            if !scripts.contains(&script) {
                scripts.push(script);
            }
        }
        let run = run_argv(root, &words);
        if depth >= RUN_NESTING_LIMIT && (run.is_some() || (via_run && !scripts.is_empty())) {
            return true;
        }
        // Each script is shorter than the text that holds it, so this ends.
        if scripts
            .iter()
            .any(|script| run_nesting_unchecked(root, c, script, depth + 1, via_run))
        {
            return true;
        }
        if run.is_some_and(|run| {
            let inner = crate::command_policy::join_words(&run);
            run_nesting_unchecked(root, c, &inner, depth + 1, true)
        }) {
            return true;
        }
    }
    false
}

/// A harness call whose command word is `hook`, sent from a Bash command: hook input is
/// caller-supplied, so such a call could write what only the host writes (a subagent-stop or
/// plan-dialog receipt, session state). The host calls hooks itself, not through a Bash tool call.
/// The assignments of one simple command that reach the program it finally runs: the words in
/// front of it, and the operands of `env` (after its own options, also those with a value), found
/// behind the wrappers `nice`, `timeout`, `command`, `time`, `nohup`, `stdbuf` and `exec`.
fn reaching_assignments(words: &[String]) -> Vec<&str> {
    let mut out = vec![];
    let mut i = 0;
    let assignment = |w: &str| crate::command_policy::assignment(w).is_some();
    while i < words.len() && assignment(&words[i]) {
        out.push(words[i].as_str());
        i += 1;
    }
    // Skip the options of a wrapper; `valued` are the short options that take the next word.
    let skip_options = |i: &mut usize, valued: &[&str]| {
        while let Some(w) = words.get(*i) {
            if w == "--" {
                *i += 1;
                break;
            }
            if !w.starts_with('-') || w == "-" {
                break;
            }
            *i += 1;
            if valued.contains(&w.as_str()) {
                *i += 1;
            }
        }
    };
    while let Some(word) = words.get(i) {
        match program_file(word).as_str() {
            "env" => {
                i += 1;
                loop {
                    skip_options(&mut i, &["-u", "-C", "-S", "-P"]);
                    match words.get(i) {
                        Some(w) if assignment(w) => {
                            out.push(w.as_str());
                            i += 1;
                        }
                        Some(w) if w == "-" => i += 1,
                        _ => break,
                    }
                }
            }
            "nice" => {
                i += 1;
                skip_options(&mut i, &["-n"]);
            }
            "timeout" => {
                i += 1;
                skip_options(&mut i, &["-s", "-k"]);
                i += 1;
            }
            "stdbuf" => {
                i += 1;
                skip_options(&mut i, &["-i", "-o", "-e"]);
            }
            "exec" => {
                i += 1;
                skip_options(&mut i, &["-a"]);
            }
            "command" | "time" | "nohup" => {
                i += 1;
                skip_options(&mut i, &[]);
            }
            _ => break,
        }
    }
    out
}

/// Whether a clause may send a hook event although the command word read is not `hook`: the
/// program path is a glob that matches a harness program (`tools/harness.s*`), `xargs` supplies
/// the command word from standard input, or an option the reader does not know stands before
/// the command word and a later word is `hook`.
fn hook_word_hidden(words: &[String]) -> bool {
    if let Some(rest) = crate::command_policy::harness_invocation(words) {
        if crate::command_policy::harness_command(rest).is_none()
            && words.iter().any(|w| program_file(w) == "xargs")
        {
            return true;
        }
        let first = crate::command_policy::harness_command_words(rest);
        return first.first().is_some_and(|w| {
            w.starts_with('-') && !w.starts_with("--root=") && !w.starts_with("--config=")
        }) && first.iter().any(|w| w == "hook");
    }
    // A glob in the program word: the shell expands it to a file name the reader never sees.
    let mut argv = crate::command_policy::command_argv(words, &[]).0;
    if argv.first().is_some_and(|w| {
        matches!(
            program_file(w).as_str(),
            "bash" | "sh" | "zsh" | "dash" | "ksh"
        )
    }) {
        argv = &argv[1..];
        while argv.first().is_some_and(|w| w.starts_with('-')) {
            argv = &argv[1..];
        }
    }
    let Some(program) = argv.first().map(|w| program_file(w)) else {
        return false;
    };
    program.contains(['*', '?', '['])
        && crate::command_policy::HARNESS_PROGRAMS
            .iter()
            .any(|name| glob_matches(&program, name))
        && argv.iter().any(|w| w == "hook")
}

/// The path a shell word names. Git Bash on Windows opens `/c/rest` as `C:/rest` and passes that
/// spelling to native programs too; elsewhere the word is the path.
fn shell_path(word: &str) -> PathBuf {
    #[cfg(windows)]
    if let Some(path) = drive_path(word) {
        return path;
    }
    PathBuf::from(word)
}

/// `/c` or `/c/rest` (Git Bash's spelling of a drive) as `C:/` or `C:/rest`; `None` for any
/// other word.
#[cfg(any(windows, test))]
fn drive_path(word: &str) -> Option<PathBuf> {
    let rest = word.strip_prefix('/')?;
    let drive = rest.chars().next().filter(char::is_ascii_alphabetic)?;
    let tail = &rest[1..];
    if !(tail.is_empty() || tail.starts_with('/')) {
        return None;
    }
    let tail = tail.trim_start_matches('/');
    Some(PathBuf::from(format!(
        "{}:/{tail}",
        drive.to_ascii_uppercase()
    )))
}

/// The name of the program a word starts, as every program rule compares it.
fn program_file(word: &str) -> String {
    crate::command_policy::program_file(word).to_string()
}

/// Whether the shell glob `pattern` (`*`, `?`, and a `[...]` class read as any one character)
/// matches `name`.
fn glob_matches(pattern: &str, name: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let n: Vec<char> = name.chars().collect();
    fn at(p: &[char], n: &[char]) -> bool {
        match p.first() {
            None => n.is_empty(),
            Some('*') => (0..=n.len()).any(|k| at(&p[1..], &n[k..])),
            Some('?') => !n.is_empty() && at(&p[1..], &n[1..]),
            Some('[') => match p.iter().position(|c| *c == ']') {
                Some(end) => !n.is_empty() && at(&p[end + 1..], &n[1..]),
                None => n.first() == Some(&'[') && at(&p[1..], &n[1..]),
            },
            Some(c) => n.first() == Some(c) && at(&p[1..], &n[1..]),
        }
    }
    at(&p, &n)
}

const HOOK_FORGERY: ShellReason = (
    "hook-forgery",
    "Hook events are sent by the host, not by a command. Run the harness command that does the work; `bash tools/harness.sh help` lists them.",
);

/// Denials of harness CLI invocations, with their rule: a hook event sent from Bash (`shell`, reason
/// id `hook-forgery`), a policy or binary override (`harness-override`), a command the policy
/// denies to agents (`cli-command`), and a `compare`
/// manifest whose commands a direct call would be denied (with the rule of that denial), or that
/// cannot be read (`cli-command`). Also `cli-command`: an argv after `run --` that holds a
/// placeholder without a value, a command nested through `run --` too deeply to be checked, and,
/// when `in_manifest` says the command is a manifest case, any `compare`: no manifest is read
/// from inside a manifest.
fn harness_cli_denial(
    root: &Path,
    c: &Config,
    command: &str,
    in_manifest: bool,
) -> Result<Option<Denial>> {
    let mut all = vec![];
    walk_clauses(root, c, command, 0, &mut all)?;
    // The command word is the first word after the program and its global options.
    if all.iter().any(|words| {
        crate::command_policy::harness_invocation(words)
            .and_then(crate::command_policy::harness_command)
            .is_some_and(|word| word == "hook")
    }) || all.iter().any(|words| hook_word_hidden(words))
    {
        return Ok(Some(Denial {
            rule: "shell",
            reason_id: HOOK_FORGERY.0,
            message: HOOK_FORGERY.1.into(),
        }));
    }
    for words in &all {
        if let Some(rest) = crate::command_policy::harness_invocation(words) {
            let command_words = crate::command_policy::harness_command_words(rest);
            for entry in &c.hooks.denied_cli_commands {
                let entry_words: Vec<&str> = entry.split_whitespace().collect();
                if !entry_words.is_empty()
                    && command_words.len() >= entry_words.len()
                    && command_words.iter().zip(&entry_words).all(|(a, b)| a == b)
                {
                    let launcher = harness_core::cli::launcher_label();
                    return Ok(Some(Denial::of(
                        "cli-command",
                        format!(
                            "`{entry}` is not available to agents in this repository: it runs tools outside profiles and evidence. Use `{launcher} iterate …` or `verify --profile P` (`{launcher} help --json` lists operations)."
                        ),
                    )));
                }
            }
        }
    }
    for words in &all {
        if let Some(rest) = crate::command_policy::harness_invocation(words) {
            let command_words = crate::command_policy::harness_command_words(rest);
            if command_words.first().map(String::as_str) == Some("compare") {
                if in_manifest {
                    return Ok(Some(Denial::of("cli-command", MANIFEST_RUNS_COMPARE)));
                }
                // An earlier clause could write the manifest after the hook has read it.
                if !one_clause_at_every_level(root, c, command, 0) {
                    return Ok(Some(Denial::of("cli-command", COMPARE_ALONE)));
                }
                if let Some(denial) = compare_denial(root, c, &command_words[1..]) {
                    return Ok(Some(denial));
                }
            }
        }
    }
    // Only where the assignment reaches a harness call: in front of it or as an operand of `env`
    // in the same simple command, or set for the shell by an earlier clause.
    let launcher_guard = |name: &str| LAUNCHER_GUARD_VARIABLES.contains(&name);
    let mut shell_has_guard = false;
    for words in &all {
        let reaching = reaching_assignments(words)
            .into_iter()
            .filter_map(crate::command_policy::assignment)
            .any(|(name, _)| launcher_guard(name));
        let runs_harness = crate::command_policy::harness_invocation(words).is_some()
            || (reaching
                && crate::command_policy::nested_scripts(words, &c.hooks.tool_guard.wrappers)
                    .iter()
                    .any(|script| {
                        let mut inner = vec![];
                        walk_clauses(root, c, script, 1, &mut inner).is_ok()
                            && inner
                                .iter()
                                .any(|w| crate::command_policy::harness_invocation(w).is_some())
                    }));
        if runs_harness && (shell_has_guard || reaching) {
            return Ok(Some(Denial::of("harness-override", LAUNCHER_OVERRIDE)));
        }
        let bare = !words.is_empty()
            && words
                .iter()
                .all(|w| crate::command_policy::assignment(w).is_some());
        let for_shell = if bare {
            words.clone()
        } else {
            crate::command_policy::exported_assignments(words)
        };
        shell_has_guard |= for_shell
            .iter()
            .filter_map(|w| crate::command_policy::assignment(w))
            .any(|(name, _)| launcher_guard(name));
    }
    for words in &all {
        // A read-only program that only mentions the name in an argument (`grep HARNESS_CONFIG=
        // docs`) sets nothing: its words after the program are not assignments.
        let argv = crate::command_policy::command_argv(words, &c.hooks.tool_guard.wrappers).0;
        let program = argv.first().map(|w| program_file(w)).unwrap_or_default();
        let reads_only = READ_ONLY_PROGRAMS.contains(&program.as_str())
            && !words.iter().any(|w| w == "__HARNESS_REDIRECT__");
        // `argv` is a tail of `words` with the same words; where it starts, by its length.
        let start = words.len().saturating_sub(argv.len());
        let judged = if reads_only && !argv.is_empty() && words.ends_with(argv) {
            &words[..start.min(words.len())]
        } else {
            &words[..]
        };
        if judged.iter().any(|w| {
            GUARD_VARIABLES.iter().any(|name| {
                // `NAME=value` and the appending `NAME+=value`.
                w.strip_prefix(name)
                    .is_some_and(|v| v.starts_with('=') || v.starts_with("+="))
            })
        }) {
            return Ok(Some(Denial::of("harness-override", HARNESS_OVERRIDE)));
        }
        let Some(rest) = crate::command_policy::harness_invocation(words) else {
            continue;
        };
        let mut config = false;
        let mut options = rest.iter().skip(1);
        while let Some(word) = options.next() {
            if word == "--config" {
                config = true;
                options.next();
            } else if word.starts_with("--config=") {
                config = true;
            } else if word == "--client" || word.starts_with("--client=") {
                return Ok(Some(Denial::of("harness-override", HARNESS_OVERRIDE)));
            } else if word == "--root" || word.starts_with("--root=") {
                let value = match word.strip_prefix("--root=") {
                    Some(value) => Some(value.to_string()),
                    None => options.next().cloned(),
                };
                if !value.is_some_and(|value| names_this_checkout(root, &value)) {
                    return Ok(Some(Denial::of("harness-override", ROOT_OTHER)));
                }
            } else if !word.starts_with('-') {
                break;
            }
        }
        let command_words = crate::command_policy::harness_command_words(rest);
        let check_config = command_words.first().is_some_and(|w| w == "check")
            && command_words.get(1).is_some_and(|w| w == "config");
        if config && !check_config {
            return Ok(Some(Denial::of("harness-override", HARNESS_OVERRIDE)));
        }
    }
    for words in &all {
        if let Some(name) = run_argv(root, words).and_then(|argv| unexpanded_placeholder(&argv)) {
            return Ok(Some(Denial::of(
                "cli-command",
                PLACEHOLDER_UNEXPANDED.replace("{name}", name),
            )));
        }
    }
    if run_nesting_unchecked(root, c, command, 0, false) {
        return Ok(Some(Denial::of("cli-command", NESTED_TOO_DEEP)));
    }
    Ok(None)
}

/// The first denial for the commands of the `compare` manifest named by `--input FILE` or
/// `--input=FILE` in `args` (relative to the repository root): each `plain` and `filtered` argv,
/// with its placeholders expanded as the CLI expands them, gets every check of the same command
/// typed directly (`bash_command_denial`), except that it may not run `compare`. A manifest outside
/// the root, unreadable, not of the expected shape, larger than `MANIFEST_MAX_BYTES` or with more
/// than `MANIFEST_MAX_CASES` cases is denied, and so is a second `--input`: the CLI runs the first.
fn compare_denial(root: &Path, c: &Config, args: &[String]) -> Option<Denial> {
    let unreadable = || Some(Denial::of("cli-command", COMPARE_UNREADABLE));
    // `compare --help` alone prints the usage and runs no manifest.
    if args.len() == 1 && args[0] == "--help" {
        return None;
    }
    let mut inputs = vec![];
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--input" {
            inputs.push(args.get(i + 1).cloned());
            i += 1;
        } else if let Some(value) = args[i].strip_prefix("--input=") {
            inputs.push(Some(value.to_string()));
        }
        i += 1;
    }
    let [Some(input)] = inputs.as_slice() else {
        return unreadable();
    };
    let path = if Path::new(input).is_absolute() {
        PathBuf::from(input)
    } else {
        root.join(input)
    };
    let (Ok(path), Ok(base)) = (canonical(&path), canonical(root)) else {
        return unreadable();
    };
    if !path.starts_with(&base) {
        return unreadable();
    }
    // The size is checked before the file is read, and the read itself stops at the limit.
    if !fs::metadata(&path).is_ok_and(|m| m.is_file() && m.len() <= MANIFEST_MAX_BYTES) {
        return unreadable();
    }
    let mut bytes = vec![];
    let read = fs::File::open(&path)
        .and_then(|file| file.take(MANIFEST_MAX_BYTES + 1).read_to_end(&mut bytes));
    if read.is_err() || bytes.len() as u64 > MANIFEST_MAX_BYTES {
        return unreadable();
    }
    let Ok(manifest) = serde_json::from_slice::<Value>(&bytes) else {
        return unreadable();
    };
    let Some(cases) = manifest["cases"].as_array() else {
        return unreadable();
    };
    if cases.len() > MANIFEST_MAX_CASES {
        return unreadable();
    }
    for case in cases {
        for side in ["plain", "filtered"] {
            let Some(argv) = case[side].as_array() else {
                return unreadable();
            };
            let Some(argv) = argv
                .iter()
                .map(|w| w.as_str().map(str::to_owned))
                .collect::<Option<Vec<String>>>()
            else {
                return unreadable();
            };
            let argv: Vec<String> = argv.iter().map(|word| expand_word(root, word)).collect();
            if let Some(name) = unexpanded_placeholder(&argv) {
                return Some(Denial::of(
                    "cli-command",
                    PLACEHOLDER_UNEXPANDED.replace("{name}", name),
                ));
            }
            let line = crate::command_policy::join_words(&argv);
            match bash_command_denial(root, c, &line, true) {
                Ok(Some(denial)) => return Some(denial),
                Ok(None) => {}
                Err(_) => return unreadable(),
            }
        }
    }
    None
}

/// Inspect common literal shell writes and Git argv. This is a mistake guard, not a shell sandbox.
/// Interpreters, shell functions, aliases, expansions and subprocesses can write indirectly.
fn shell_reason(root: &Path, c: &Config, command: &str) -> Result<Option<ShellReason>> {
    shell_reason_read(root, c, command, false)
}

/// [`shell_reason_at`] of a typed line in every reading of [`command_moves_readings`]; the first
/// denial answers.
fn shell_reason_read(
    root: &Path,
    c: &Config,
    command: &str,
    find: bool,
) -> Result<Option<ShellReason>> {
    for command_moves in command_moves_readings(command) {
        let reason = shell_reason_at(root, c, command, 0, find, *command_moves)?;
        if reason.is_some() {
            return Ok(reason);
        }
    }
    Ok(None)
}

/// The readings of a line that may hold `command cd DIR`: Bash runs the builtin there and moves,
/// zsh starts the program `cd` and stays. The hook cannot tell which shell runs the line, so it is
/// judged both ways. One reading for every other line.
fn command_moves_readings(command: &str) -> &'static [bool] {
    let has = |names: &[&str]| names.iter().any(|name| command.contains(name));
    if has(&["cd", "pushd", "popd"]) && has(&["command", "builtin", "-p"]) {
        &[true, false]
    } else {
        &[true]
    }
}

/// The `cd`, `pushd` or `popd` of a clause that moves the shell, from that word on.
/// `command_moves` also counts the forms that only Bash runs as the builtin.
fn moved_directory(words: &[String], command_moves: bool) -> Option<&[String]> {
    crate::command_policy::directory_builtin(words)
        .filter(|(_, every_shell)| *every_shell || command_moves)
        .map(|(argv, _)| argv)
}

/// The `find` rule of [`find_action_reason`] over a command line, its nested scripts and
/// `run --` argv included. Asked after every other rule allowed the line, so that an older rule
/// that denies the same line keeps its message.
/// A line the reader cannot split is refused, as by the other rules.
fn find_shell_denial(root: &Path, c: &Config, command: &str) -> Result<Option<Denial>> {
    let Some((id, message)) = shell_reason_read(root, c, command, true)? else {
        return Ok(None);
    };
    if id == SHARED_STORE_WRITES.0 || id == RUNTIME_RECORD_WRITES.0 {
        return Ok(Some(Denial::of("git-metadata", message)));
    }
    Ok(Some(Denial {
        rule: "shell",
        reason_id: id,
        message: message.into(),
    }))
}

/// [`shell_reason`] for a script nested `depth` levels deep in `bash -c` style invocations.
/// `command_moves`: see [`moved_directory`].
fn shell_reason_at(
    root: &Path,
    c: &Config,
    command: &str,
    depth: usize,
    find: bool,
    command_moves: bool,
) -> Result<Option<ShellReason>> {
    let nested = |script: &str| shell_reason_at(root, c, script, depth + 1, find, command_moves);
    let mut cwd = Some(root.to_path_buf());
    // The directories that `pushd` left, newest last; `None` where the directory was not known.
    let mut left: Vec<Option<PathBuf>> = vec![];
    let mut head_observation_valid = true;
    let wrappers = &c.hooks.tool_guard.wrappers;
    // Each clause, then its further readings (`env -S STRING` and the like), which are checked
    // like the clause and where it stands.
    let clauses = crate::command_policy::clauses(command)?
        .into_iter()
        .flat_map(|clause| {
            clause_readings(clause, wrappers)
                .into_iter()
                .enumerate()
                .map(|(i, words)| (words, i > 0))
        });
    // The assignments that `export` or `declare -x` in an earlier clause hands to later programs.
    let mut exported: Vec<String> = vec![];
    // A `find` action that reaches the Git directory (with `find` only): answered when no other
    // rule of the line denies it.
    let mut find_reason = None;
    for (words, further) in clauses {
        if find && find_reason.is_none() {
            find_reason = find_action_reason(root, c, cwd.as_deref(), &words)?;
        }
        let earlier = exported.clone();
        exported.extend(crate::command_policy::exported_assignments(&words));
        // `harness.sh run -- ARGV` runs ARGV: check it like the same command run directly. Beyond
        // the depth limit it is not opened, and the command is refused instead of allowed unread.
        if let Some(argv) = run_argv(root, &words) {
            if depth >= 3 {
                return Ok(Some(NESTED_SHELL));
            }
            let inner = crate::command_policy::join_words(&argv);
            if let Ok(Some(reason)) = nested(&inner) {
                return Ok(Some(reason));
            }
        }
        // A nested `bash -c` script is checked like a command line of its own. Beyond the depth
        // limit it is not opened, and the command is refused instead of allowed unexamined.
        let scripts = crate::command_policy::nested_scripts(&words, wrappers);
        if depth >= 3 && !scripts.is_empty() {
            return Ok(Some(NESTED_SHELL));
        }
        for script in &scripts {
            if let Ok(Some(reason)) = nested(script) {
                return Ok(Some(reason));
            }
        }
        // Wrappers (`env -u X`, `timeout 60`, `nice -n 5`, `sudo`, `xargs`, `find -exec` ...)
        // hide the program that writes: find it as every Bash check does, and also as these rules
        // found it before `command_argv`, so that nothing denied then is allowed now.
        let found = crate::command_policy::command_argv(&words, wrappers);
        let legacy = unwrap_command(crate::command_policy::invocation(&words));
        let mut forms = vec![found];
        if legacy.0 != forms[0].0 {
            forms.push(legacy);
        }
        let program = |argv: &[String]| -> String {
            argv.first().map(|s| program_file(s)).unwrap_or_default()
        };
        let names: Vec<String> = forms.iter().map(|(argv, _)| program(argv)).collect();
        // `cmake -E env|chdir|time` runs another command line: it is checked as one, from the
        // folder this clause runs in (unknown folder: a `cd` that cannot be followed).
        for (argv, _) in &forms {
            if let Some(inner) = cmake_runs(argv) {
                if depth >= 3 {
                    return Ok(Some(NESTED_SHELL));
                }
                let here = match &cwd {
                    Some(dir) => crate::command_policy::join_words(&[
                        "cd".to_owned(),
                        dir.display().to_string(),
                    ]),
                    None => "cd $UNKNOWN_FOLDER".to_owned(),
                };
                let inner = format!("{here} && {inner}");
                if let Ok(Some(reason)) = nested(&inner) {
                    return Ok(Some(reason));
                }
            }
        }
        if names.iter().any(|name| name == "git") {
            let head = cwd
                .as_deref()
                .filter(|_| head_observation_valid)
                .and_then(|cwd| git(cwd, &["symbolic-ref", "--quiet", "--short", "HEAD"]).ok())
                .and_then(|b| String::from_utf8(b).ok());
            let head = head.as_deref().map(str::trim);
            // An exported `SKIP=` of an earlier clause reaches `git` like a prefix assignment.
            let with_env: Vec<String> = earlier.iter().chain(&words).cloned().collect();
            if let Some(reason) = crate::command_policy::git_reason(&with_env, head) {
                return Ok(Some(reason));
            }
            for ((argv, _), name) in forms.iter().zip(&names) {
                if name != "git" {
                    continue;
                }
                // With the words in front of the program: `SKIP=x xcrun git commit`.
                if let Some(reason) =
                    crate::command_policy::git_reason_behind(&with_env, argv, head)
                {
                    return Ok(Some(reason));
                }
                if let Some(reason) = git_tree_write(root, c, cwd.as_deref(), argv)? {
                    return Ok(Some(reason));
                }
            }
        }
        for ((argv, _), name) in forms.iter().zip(&names) {
            if name == "patch" && !argv.iter().any(|a| a == "--dry-run") {
                return Ok(Some(PATCH_WRITES));
            }
        }
        if crate::command_policy::changes_head(&words)
            || forms
                .iter()
                .any(|(argv, _)| crate::command_policy::changes_head(argv))
        {
            head_observation_valid = false;
        }
        for ((argv, _), name) in forms.iter().zip(&names) {
            if interpreter_writes_inputs(c, name, argv, command) {
                if command.contains(LOCAL_SETTINGS) {
                    return Ok(Some(LOCAL_SETTINGS_WRITES));
                }
                return Ok(Some(INTERPRETER_WRITES));
            }
        }
        // `cd` moves the shell only as its builtin: a program such as `env` or `nice` cannot run
        // it, so a clause behind one leaves the directory as it was. A further reading is what
        // `env` or `nice` runs, which is never the builtin.
        // `pushd DIR` moves like `cd DIR` and remembers the directory it left; `popd` returns to
        // it. `pushd` without a directory or with `+N`/`-N`, `popd` with an argument and `popd`
        // with nothing remembered leave the directory unknown, and a relative write is refused.
        if let Some(argv) = moved_directory(&words, command_moves).filter(|_| !further) {
            let builtin = argv[0].as_str();
            if builtin == "popd" {
                cwd = match argv.get(1) {
                    None => left.pop().flatten(),
                    Some(_) => None,
                };
                continue;
            }
            let dir = argv.get(if argv.get(1).is_some_and(|s| s == "--") {
                2
            } else {
                1
            });
            let entered = dir
                .filter(|s| {
                    !s.starts_with('-')
                        && !(builtin == "pushd" && s.starts_with('+'))
                        && !s
                            .chars()
                            .any(|c| matches!(c, '$' | '`' | '~' | '*' | '?' | '['))
                })
                .and_then(|dir| {
                    let path = shell_path(dir);
                    if path.is_absolute() {
                        Some(path)
                    } else {
                        cwd.as_ref().map(|cwd| cwd.join(path))
                    }
                })
                .filter(|path| !folds_past_missing(path))
                .and_then(|path| canonical(&path).or_else(|_| normalized_parent(&path)).ok());
            if builtin == "pushd" {
                // `pushd DIR` remembers the directory it leaves, also where DIR cannot be
                // followed. The other forms rotate the stack, so nothing is known after them.
                let names_directory =
                    dir.is_some_and(|s| !s.starts_with('-') && !s.starts_with('+'));
                left.push(cwd.take().filter(|_| names_directory));
            }
            cwd = entered;
            continue;
        }
        // The checkout root and the folders above it are never removed or moved whole.
        let mut removed = vec![];
        for ((argv, _), name) in forms.iter().zip(&names) {
            for token in removed_operands(name, argv) {
                let named = shell_path(&token);
                let path = if named.is_absolute() {
                    named
                } else if let Some(cwd) = &cwd {
                    cwd.join(&token)
                } else {
                    return Ok(Some(DYNAMIC_CD));
                };
                if holds_root(&path, root) {
                    return Ok(Some(ROOT_REMOVAL));
                }
                removed.push(path);
            }
        }
        let mut candidates = vec![];
        // What the links of an `ln` or `cp -l`/`cp -s` call would point to: judged like a write
        // to that place.
        let mut linked = vec![];
        for ((argv, find_paths), name) in forms.iter().zip(&names) {
            let mut writes = write_candidates(name, argv);
            if !writes.is_empty() {
                // `find DIR -exec rm ...` writes beneath the find start paths.
                writes.extend(find_paths.iter().map(|p| (p.clone(), false)));
            }
            candidates.extend(writes);
            // The file a command names as its output (`sort -o FILE`, `git diff --output=FILE`).
            candidates.extend(named_outputs(name, argv));
            // `cp -l` and `cp -s` make links as `ln` does, with the same operands.
            // `cmake -E create_symlink OLD NEW` and `create_hardlink` as `ln -s OLD NEW`.
            let cmake_link: Option<Vec<String>> = (name == "cmake"
                && argv.get(1).is_some_and(|a| a == "-E")
                && argv
                    .get(2)
                    .is_some_and(|m| m == "create_symlink" || m == "create_hardlink"))
            .then(|| {
                ["ln", "-s", "--"]
                    .iter()
                    .map(|w| (*w).to_owned())
                    .chain(argv[3..].iter().cloned())
                    .collect()
            });
            if name == "ln" || (name == "cp" && cp_makes_links(argv)) || cmake_link.is_some() {
                let argv = cmake_link.as_deref().unwrap_or(argv);
                let mut unreadable = false;
                let Some(targets) = link_targets(argv, cwd.as_deref(), &mut unreadable) else {
                    return Ok(Some(DYNAMIC_CD));
                };
                if unreadable {
                    return Ok(Some(LINK_UNREADABLE));
                }
                linked.extend(targets);
            }
        }
        // Over every word of the clause: a redirection between a wrapper's options is a write too.
        for (i, token) in words.iter().enumerate() {
            // A redirection target is a write for every program.
            if i > 0
                && words[i - 1] == "__HARNESS_REDIRECT__"
                && token != "__HARNESS_REDIRECT__"
                && !token.starts_with('-')
            {
                candidates.push((token.clone(), false));
            }
        }
        let mut judged = vec![];
        for (token, directory) in &candidates {
            let token = token.as_str();
            let named = shell_path(token);
            let path = if named.is_absolute() {
                named
            } else if let Some(cwd) = &cwd {
                cwd.join(token)
            } else {
                return Ok(Some(DYNAMIC_CD));
            };
            judged.push((path, *directory, false));
        }
        // A link may point to a folder, so it must not cover protected paths either.
        judged.extend(linked.into_iter().map(|path| (path, true, true)));
        for (path, directory, link) in &judged {
            // The file system root has no parent to resolve; only a link can name it here.
            if *link && path.parent().is_none() {
                return Ok(Some(SOURCE_WRITES));
            }
            if parent_step_after_missing(path) {
                return Ok(Some(UNRESOLVED_PARENT_STEP));
            }
            if metadata_path(path, root)? && !runtime_output_path(path, root)? {
                if shared_store_path(path, root)? {
                    return Ok(Some(SHARED_STORE_WRITES));
                }
                if runtime_record_path(path, root)? {
                    return Ok(Some(RUNTIME_RECORD_WRITES));
                }
                return Ok(Some(METADATA_WRITES));
            }
            if local_settings_path(path, root)? {
                return Ok(Some(LOCAL_SETTINGS_WRITES));
            }
            // Shell writes skip the edit snapshot and exact-match check, so no role may use
            // them on control paths or SDK sources; editing roles use Edit or Write instead.
            if control_source(path, root, c)? {
                return Ok(Some(CONTROL_WRITES));
            }
            // A link to a folder that holds the checkout opens every protected path below it.
            let holds_checkout =
                *link && path_forms(path)?.iter().any(|form| root.starts_with(form));
            if sdk_source_path(path, root, c)?
                || (*directory && covers_protected(path, root, c)?)
                || holds_checkout
            {
                return Ok(Some(SOURCE_WRITES));
            }
        }
        // A folder that holds SDK sources or control paths is not removed or moved whole either.
        for path in &removed {
            if !parent_step_after_missing(path) && covers_protected(path, root, c)? {
                return Ok(Some(FOLDER_REMOVAL));
            }
        }
    }
    Ok(find_reason)
}

/// Denial of a removal or move of the checkout root or a folder above it.
const ROOT_REMOVAL: ShellReason = (
    "checkout-root",
    "The checkout root and the folders above it are never removed or moved. Name the folder inside the checkout instead.",
);
/// Denial of a removal or move of a folder that holds SDK sources or harness control files.
const FOLDER_REMOVAL: ShellReason = (
    "protected-folder",
    "This folder holds SDK sources or harness control files, so it is not removed or moved whole by any role. Name the files inside it instead.",
);

/// The operands that `rm`, `rmdir` and `unlink` remove and that `mv` moves away (every operand
/// but the destination; with `-t DIR` every other operand).
fn removed_operands(name: &str, argv: &[String]) -> Vec<String> {
    let operands =
        argv.iter().enumerate().skip(1).filter(|(i, a)| {
            !a.starts_with('-') && a.as_str() != REDIRECT && argv[i - 1] != REDIRECT
        });
    match name {
        "rm" | "rmdir" | "unlink" => operands.map(|(_, a)| a.clone()).collect(),
        "mv" => {
            let target = option_value(argv, "-t", "--target-directory");
            let mut sources: Vec<String> = operands
                .map(|(_, a)| a.clone())
                .filter(|a| Some(a) != target.as_ref())
                .collect();
            if target.is_none() {
                sources.pop();
            }
            sources
        }
        _ => vec![],
    }
}

/// Whether `path` is the checkout root or a folder above it, by name or resolved.
fn holds_root(path: &Path, root: &Path) -> bool {
    let named = folded(path);
    (named.is_absolute() && root.starts_with(&named))
        || canonical(path).is_ok_and(|resolved| root.starts_with(resolved))
}

/// A `find` from the checkout root (`.`, `..` from a subfolder, the root's absolute path) that
/// removes files or runs a program that writes them reaches the Git directory.
const FIND_ANCESTOR: ShellReason = (
    "git-metadata-write",
    "A find from the checkout root that removes files or runs a writing program reaches the Git directory. Exclude it before the action (-not -path './.git/*', ! -path '*/.git/*' or -path ./.git -prune -o ...) or name the folder to search.",
);

/// Programs that change the files they are given, besides those whose targets `write_candidates`
/// reads.
const FIND_WRITERS: [&str; 8] = [
    "rm", "unlink", "chmod", "chown", "chgrp", "shred", "dd", "truncate",
];

/// Whether the program a `find -exec` runs (`argv`, behind wrappers) changes files: a writer that
/// `write_candidates` or `FIND_WRITERS` knows, or a shell whose `-c` script redirects into a file
/// or runs such a writer (read three shells deep; a shell that runs a file counts as a writer).
fn find_program_writes(argv: &[String], wrappers: &[String], depth: usize) -> bool {
    let program = crate::command_policy::command_argv(argv, wrappers).0;
    let name = program.first().map(|w| program_file(w)).unwrap_or_default();
    if !write_candidates(&name, program).is_empty() || FIND_WRITERS.contains(&name.as_str()) {
        return true;
    }
    if !SHELLS.contains(&name.as_str()) {
        return false;
    }
    let scripts = crate::command_policy::nested_scripts(program, wrappers);
    if scripts.is_empty() || depth >= 3 {
        return true;
    }
    scripts.iter().any(|script| {
        crate::command_policy::clauses(script).map_or(true, |clauses| {
            clauses.iter().any(|words| {
                words.windows(2).any(|w| {
                    w[0] == "__HARNESS_REDIRECT__" && !w[1].starts_with('&') && w[1] != "/dev/null"
                }) || find_program_writes(words, wrappers, depth + 1)
            })
        })
    })
}

/// Whether `pattern` of `-path`, `-wholename` or `-name` names the Git directory or what is in it
/// (`./.git/*`, `*/.git/*`, `./.git`, `.git`).
fn names_git_directory(pattern: &str) -> bool {
    let stem = pattern.trim_end_matches(['*', '/']);
    stem == ".git" || stem.ends_with("/.git")
}

/// The denial of a `find` clause whose start path is the Git directory or inside it (the output
/// folder excepted) with any action (`-delete`, `-exec`, `-execdir`, `-ok`, `-okdir`, `-fprint*`,
/// `-fls`): the message a plain `rm` there gets. A start path that holds the Git directory inside
/// the checkout (the root itself; no start path means `.`) is denied when the expression removes
/// (`-delete`) or runs a program that writes (`write_candidates`, `FIND_WRITERS`, a shell), unless
/// the Git directory is excluded before the first such action (`-not -path P`, `! -path P`,
/// `-path P -prune`, `-name .git -prune`, with P naming it). Other start paths are not judged
/// here. A start path with an expansion is not judged here either.
fn find_action_reason(
    root: &Path,
    c: &Config,
    cwd: Option<&Path>,
    words: &[String],
) -> Result<Option<ShellReason>> {
    let wrappers = &c.hooks.tool_guard.wrappers;
    let Some(argv) = crate::command_policy::find_argv(words, wrappers) else {
        return Ok(None);
    };
    let mut at = 1;
    while let Some(a) = argv.get(at) {
        match a.as_str() {
            "-H" | "-L" | "-P" => at += 1,
            "-D" => at += 2,
            o if o.starts_with("-O") => at += 1,
            _ => break,
        }
    }
    let rest = &argv[at.min(argv.len())..];
    let count = rest
        .iter()
        .take_while(|a| !a.starts_with('-') && !matches!(a.as_str(), "(" | "!" | ")"))
        .count();
    let mut paths: Vec<String> = rest[..count].to_vec();
    if paths.is_empty() {
        paths.push(".".to_owned());
    }
    let expression = &rest[count..];
    let action = |a: &str| {
        matches!(
            a,
            "-delete"
                | "-exec"
                | "-execdir"
                | "-ok"
                | "-okdir"
                | "-fprint"
                | "-fprint0"
                | "-fprintf"
                | "-fls"
        )
    };
    if !expression.iter().any(|a| action(a)) {
        return Ok(None);
    }
    // The first action that removes or runs a writing program.
    let mut writing = None;
    for (i, a) in expression.iter().enumerate() {
        let runs = matches!(a.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir");
        if a == "-delete" {
            writing = Some(i);
        } else if runs {
            let end = expression[i + 1..]
                .iter()
                .position(|w| w == ";" || w == "+")
                .map_or(expression.len(), |p| i + 1 + p);
            if find_program_writes(&expression[i + 1..end], wrappers, 0) {
                writing = Some(i);
            }
        }
        if writing.is_some() {
            break;
        }
    }
    let excluded = writing.is_some_and(|end| {
        let before = &expression[..end];
        before.windows(3).any(|w| {
            matches!(w[0].as_str(), "-not" | "!")
                && matches!(w[1].as_str(), "-path" | "-wholename" | "-ipath")
                && names_git_directory(&w[2])
        }) || before.windows(3).any(|w| {
            matches!(w[0].as_str(), "-path" | "-wholename" | "-ipath" | "-name")
                && names_git_directory(&w[1])
                && w[2] == "-prune"
        })
    });
    for word in &paths {
        if word.contains(['$', '`', '~', '*', '?', '[', '{']) {
            continue;
        }
        let named = shell_path(word);
        let path = if named.is_absolute() {
            named
        } else if let Some(cwd) = cwd {
            cwd.join(word)
        } else {
            return Ok(Some(DYNAMIC_CD));
        };
        // `.`, `..` and `./` name a folder by its parts; the path rules need its name.
        let path = canonical(&path).unwrap_or(path);
        if path.file_name().is_none() {
            continue;
        }
        if metadata_path(&path, root)? && !runtime_output_path(&path, root)? {
            if shared_store_path(&path, root)? {
                return Ok(Some(SHARED_STORE_WRITES));
            }
            if runtime_record_path(&path, root)? {
                return Ok(Some(RUNTIME_RECORD_WRITES));
            }
            return Ok(Some(METADATA_WRITES));
        }
        let holds_git = matches!(
            (canonical(&path), canonical(root)),
            (Ok(a), Ok(b)) if a == b
        );
        if holds_git && writing.is_some() && !excluded {
            return Ok(Some(FIND_ANCESTOR));
        }
    }
    Ok(None)
}

const READ_ONLY_ROLE: &str = "This role is read-only: it changes no file. Report what should change; send command output only to the output folder that `paths --json` reports (field output).";

/// Whether a shell command of a read-only role writes a file outside the output folder, by a
/// redirection or by a write command that the shell checks know (`write_candidates`,
/// `named_outputs`), also in a nested script or a substitution. A redirection into a device such
/// as `/dev/null` writes no file. Beyond the nesting limit the command counts as a write.
fn read_only_shell_write(root: &Path, c: &Config, command: &str, depth: usize) -> Result<bool> {
    if depth > crate::command_policy::NESTING_LIMIT {
        return Ok(true);
    }
    if depth == 0 && read_only_copy(root, command) {
        return Ok(false);
    }
    let wrappers = &c.hooks.tool_guard.wrappers;
    let nested = crate::command_policy::clauses(command)?
        .into_iter()
        .flat_map(|clause| clause_readings(clause, wrappers));
    for words in nested {
        for script in crate::command_policy::nested_scripts(&words, wrappers) {
            if read_only_shell_write(root, c, &script, depth + 1)? {
                return Ok(true);
            }
        }
        let (argv, _) = crate::command_policy::command_argv(&words, wrappers);
        let name = argv.first().map(|a| program_file(a)).unwrap_or_default();
        let mut targets: Vec<String> = write_candidates(&name, argv)
            .into_iter()
            .chain(named_outputs(&name, argv))
            .map(|(target, _)| target)
            .collect();
        targets.extend(
            words
                .windows(2)
                .filter(|w| w[0] == "__HARNESS_REDIRECT__" && w[1] != "__HARNESS_REDIRECT__")
                .map(|w| w[1].clone()),
        );
        for target in targets {
            if target.starts_with('&') || target.starts_with("/dev/") {
                continue;
            }
            let path = Path::new(&target);
            let path = if path.is_absolute() {
                path.to_path_buf()
            } else {
                root.join(path)
            };
            // `runtime_output_path` does not judge a place outside the Git directories.
            if !(metadata_path(&path, root)? && runtime_output_path(&path, root)?) {
                return Ok(true);
            }
        }
    }
    for body in substitution_bodies(command) {
        if read_only_shell_write(root, c, &body, depth + 1)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Why the shell refuses a command line of a read-only role that the other rules allow.
const READ_ONLY_SHELL: &str = "Rule read-only-role: in the shell a read-only role runs only harness commands through `bash tools/harness.sh`, the reading programs ls, cat, head, tail, wc, sort, uniq, cut, tr, grep, egrep, fgrep, rg, file, stat, pwd, echo, printf, true, false, test, [, basename, dirname, realpath, diff, cmp, which, command -v, date, uname, env (alone), jq, find without actions and cd, and Git in its reading forms (status, log, diff, show, grep, blame, rev-parse, ls-files, listing forms of branch and tag, config --get and the like), with no variable assignment and no option that writes a file or runs a program. Report what should change.";

/// The reading programs a read-only role runs in the shell, with any argument except those that
/// [`reader_writes_or_runs`] finds. `cd` is judged by the other rules.
const READ_ONLY_READERS: [&str; 34] = [
    "ls", "cat", "head", "tail", "wc", "sort", "uniq", "cut", "tr", "grep", "egrep", "fgrep", "rg",
    "file", "stat", "pwd", "echo", "printf", "true", "false", "test", "[", "[[", "basename",
    "dirname", "realpath", "diff", "cmp", "which", "date", "uname", "jq", "find", "cd",
];

/// The Git subcommands a read-only role runs with any argument except an option that writes a
/// file or runs a program ([`git_option_writes_or_runs`]).
const READ_ONLY_GIT_READS: [&str; 23] = [
    "status",
    "log",
    "diff",
    "show",
    "rev-parse",
    "rev-list",
    "ls-files",
    "ls-tree",
    "cat-file",
    "blame",
    "describe",
    "merge-base",
    "for-each-ref",
    "show-ref",
    "shortlog",
    "version",
    "grep",
    "whatchanged",
    "count-objects",
    "name-rev",
    "range-diff",
    "fsck",
    "help",
];

/// Whether the shell refuses `command` for a read-only role: deny-by-default. The line is allowed
/// only when every simple command in it, in every pipeline, list, group, subshell, loop body,
/// command or process substitution and `bash -c` script, is one of: a harness command through the
/// launcher (its `run --` argv judged the same way); a program of [`READ_ONLY_READERS`]; a Git
/// call in a reading form ([`read_only_git`]); `git commit`, which the commit guard judges; or a
/// version or help form that the repository's own tests ask for ([`read_only_tool_form`]). An
/// assignment, in front of a command or alone, is refused, and so is every other program: `eval`,
/// `trap`, `exec`, `xargs`, `source`, aliases, functions and interpreters without being listed.
/// Redirections are judged by [`read_only_shell_write`]. Beyond the nesting limit the line is
/// refused.
fn read_only_shell_refused(root: &Path, c: &Config, command: &str, depth: usize) -> Result<bool> {
    if depth > crate::command_policy::NESTING_LIMIT {
        return Ok(true);
    }
    if depth == 0 && read_only_copy(root, command) {
        return Ok(false);
    }
    let mut after_redirect = false;
    for clause in crate::command_policy::clauses_keeping_stderr_dup(command)? {
        let follows = std::mem::replace(
            &mut after_redirect,
            clause.last().is_some_and(|w| w == REDIRECT),
        );
        let mut words = without_redirections(&clause);
        // `>&2` ends a clause at its `&`: the descriptor after it is not a command.
        if follows
            && words.first().is_some_and(|w| {
                let digits = w.strip_suffix('-').unwrap_or(w);
                digits.chars().all(|ch| ch.is_ascii_digit())
            })
        {
            words.remove(0);
        }
        if !read_only_simple_command(root, c, words, depth)? {
            return Ok(true);
        }
    }
    for body in substitution_bodies(command) {
        if read_only_shell_refused(root, c, &body, depth + 1)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The words of a clause without its redirections: a `>` mark with its target and a descriptor
/// number in front of it, and every word that starts with `<` (an input file, a here-document or
/// here-string, a process substitution, whose body is judged on its own) with the target of a
/// lone `<`, `<<` or `<<<`.
fn without_redirections(words: &[String]) -> Vec<String> {
    let mut out: Vec<String> = vec![];
    let mut i = 0;
    while i < words.len() {
        let word = &words[i];
        if word == REDIRECT {
            if out
                .last()
                .is_some_and(|w| !w.is_empty() && w.chars().all(|ch| ch.is_ascii_digit()))
            {
                out.pop();
            }
            i += if words.get(i + 1).is_some_and(|w| w != REDIRECT) {
                2
            } else {
                1
            };
        } else if word.starts_with('<') {
            i += if matches!(word.as_str(), "<" | "<<" | "<<-" | "<<<") {
                2
            } else {
                1
            };
        } else {
            out.push(word.clone());
            i += 1;
        }
    }
    out
}

/// Whether one simple command of a read-only role's line is allowed (see
/// [`read_only_shell_refused`]). The words that open or close a compound command (`if`, `then`,
/// `do`, `!`, `{`, `(`, `fi`, `done`, `}`, `)`) are set aside, and `for NAME in WORDS` runs nothing.
fn read_only_simple_command(
    root: &Path,
    c: &Config,
    mut words: Vec<String>,
    depth: usize,
) -> Result<bool> {
    const OPENING: [&str; 9] = [
        "if", "then", "elif", "else", "do", "while", "until", "!", "{",
    ];
    const CLOSING: [&str; 5] = ["fi", "done", "esac", "}", ")"];
    while let Some(first) = words.first() {
        if first.starts_with("((") {
            return Ok(false);
        }
        if OPENING.contains(&first.as_str()) {
            words.remove(0);
        } else if let Some(rest) = first.strip_prefix('(') {
            if rest.is_empty() {
                words.remove(0);
            } else {
                words[0] = rest.to_owned();
            }
        } else {
            break;
        }
    }
    while let Some(last) = words.last() {
        if CLOSING.contains(&last.as_str()) {
            words.pop();
        } else if let Some(rest) = last.strip_suffix(')') {
            if rest.is_empty() {
                words.pop();
            } else {
                let rest = rest.to_owned();
                *words.last_mut().expect("a last word") = rest;
            }
        } else {
            break;
        }
    }
    let Some(name) = words.first().cloned() else {
        return Ok(true);
    };
    if crate::command_policy::assignment(&name).is_some() {
        return Ok(false);
    }
    if name == "for" {
        let named = words
            .get(1)
            .is_some_and(|w| crate::command_policy::assignment(&format!("{w}=")).is_some());
        return Ok(named && words.get(2).is_none_or(|w| w == "in"));
    }
    if let Some(rest) = crate::command_policy::harness_invocation(&words) {
        // The words in front of the harness program are the launcher and its wrappers; an
        // `xargs` or `sudo` there would hand it words that no check reads.
        let start = (rest.as_ptr() as usize).saturating_sub(words.as_ptr() as usize)
            / std::mem::size_of::<String>();
        if words[..start.min(words.len())]
            .iter()
            .any(|w| matches!(program_file(w).as_str(), "xargs" | "sudo"))
        {
            return Ok(false);
        }
        if let Some(run) = run_argv(root, &words) {
            let line = crate::command_policy::join_words(&run);
            return Ok(!read_only_shell_refused(root, c, &line, depth + 1)?);
        }
        return Ok(true);
    }
    if let Some(args) = repository_script_args(root, &words, "tools/clang-format.sh") {
        // The pinned formatter only reports without `-i`; with no argument it checks every file.
        let dry = args.iter().any(|a| a == "--dry-run" || a == "-n");
        let in_place = args
            .iter()
            .any(|a| a.starts_with("-i") || a.starts_with("--i"));
        return Ok(args.is_empty() || (dry && !in_place));
    }
    if matches!(name.as_str(), "bash" | "sh" | "zsh" | "dash" | "ksh") {
        // Only `bash -c SCRIPT`: the script is a command line of the role.
        let script_option = words.get(1).is_some_and(|o| {
            o.strip_prefix('-').is_some_and(|letters| {
                letters.ends_with('c') && letters.chars().all(|ch| "celux".contains(ch))
            })
        });
        return Ok(match words.get(2).filter(|_| script_option) {
            Some(script) => !read_only_shell_refused(root, c, script, depth + 1)?,
            None => false,
        });
    }
    if name.is_empty() || name.contains(['/', '$', '`', '\\', '=']) {
        return Ok(false);
    }
    let args = &words[1..];
    Ok(match name.as_str() {
        "git" => read_only_git(root, &words),
        "command" => args.len() == 2 && matches!(args[0].as_str(), "-v" | "-V"),
        "env" => args.is_empty(),
        "cmake" | "ctest" | "cargo" | "prettier" => read_only_tool_form(&name, args),
        _ => READ_ONLY_READERS.contains(&name.as_str()) && !reader_writes_or_runs(&name, args),
    })
}

/// The words after a repository script `script` (relative to the checkout) that `words` runs,
/// directly or as `bash SCRIPT` or `sh SCRIPT`; `None` when `words` runs something else.
fn repository_script_args<'a>(
    root: &Path,
    words: &'a [String],
    script: &str,
) -> Option<&'a [String]> {
    let at = usize::from(matches!(words.first()?.as_str(), "bash" | "sh"));
    let word = words.get(at)?;
    let named =
        word.strip_prefix("./").unwrap_or(word) == script || Path::new(word) == root.join(script);
    named.then(|| &words[at + 1..])
}

/// The version and help forms of build tools that the repository's own tests ask a read-only role
/// to run.
fn read_only_tool_form(name: &str, args: &[String]) -> bool {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    matches!(
        (name, words.as_slice()),
        (_, ["--version" | "--help"]) | ("cmake", ["--system-information"])
    )
}

/// The repository test's `cmake -E copy a b`, the one copy a read-only role runs: the whole command
/// line is `cmake -E copy SRC DST` with two bare names (letters, digits, `.`, `_`, `-`, not
/// starting with `.` or `-`), and DST is no entry of the checkout root and no name a tool loads:
/// lower-case letters, digits, `_` and `-` only (no extension), not ending in `file`.
fn read_only_copy(root: &Path, command: &str) -> bool {
    let bare = |name: &str| {
        !name.is_empty()
            && !name.starts_with(['.', '-'])
            && name
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'))
    };
    let unread = |name: &str| {
        !name.ends_with("file")
            && name
                .chars()
                .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || matches!(ch, '_' | '-'))
    };
    let Ok(clauses) = crate::command_policy::clauses(command) else {
        return false;
    };
    let [words] = clauses.as_slice() else {
        return false;
    };
    !command.contains(['$', '`', '\\', '(', '{', '\n'])
        && matches!(
            words.iter().map(String::as_str).collect::<Vec<_>>().as_slice(),
            ["cmake", "-E", "copy", from, to]
                if bare(from)
                    && bare(to)
                    && unread(to)
                    && root.join(to).symlink_metadata().is_err()
        )
}

/// Whether the arguments of a reading program of [`READ_ONLY_READERS`] make it write a file or run
/// another program: `sort -o`/`--output` and `--compress-program`, `uniq` with an output operand,
/// a `find` action that writes or runs ([`crate::command_policy::FIND_ACTIONS`]), `file -C`, `rg
/// --pre`, `date -s`.
fn reader_writes_or_runs(name: &str, args: &[String]) -> bool {
    let short_with = |letter: char| {
        args.iter().any(|a| {
            a.len() > 1 && a.starts_with('-') && !a.starts_with("--") && a.contains(letter)
        })
    };
    let long_of = |full: &str, shortest: usize| {
        args.iter().any(|a| {
            let name = a.split('=').next().unwrap_or(a);
            name.len() >= shortest && full.starts_with(name)
        })
    };
    match name {
        "sort" => short_with('o') || long_of("--output", 4) || long_of("--compress-program", 4),
        "uniq" => {
            let mut operands = 0;
            let mut words = args.iter();
            while let Some(a) = words.next() {
                if matches!(
                    a.as_str(),
                    "-f" | "-s" | "-w" | "--skip-fields" | "--skip-chars" | "--check-chars"
                ) {
                    words.next();
                } else if a == "-" || !a.starts_with('-') {
                    operands += 1;
                }
            }
            operands > 1
        }
        "find" => args
            .iter()
            .any(|a| crate::command_policy::FIND_ACTIONS.contains(&a.as_str())),
        "file" => short_with('C') || long_of("--compile", 4),
        "rg" => args.iter().any(|a| a == "--pre" || a.starts_with("--pre=")),
        "date" => short_with('s') || long_of("--set", 4),
        _ => false,
    }
}

/// Whether `dir` (a `git -C` value) lies inside the checkout, read without the file system.
fn inside_checkout(root: &Path, dir: &str) -> bool {
    if dir.is_empty() || dir.starts_with('~') || dir.contains(['$', '`']) {
        return false;
    }
    let mut path = std::path::PathBuf::new();
    for part in root.join(dir).components() {
        match part {
            std::path::Component::ParentDir => {
                if !path.pop() {
                    return false;
                }
            }
            std::path::Component::CurDir => {}
            other => path.push(other),
        }
    }
    path.starts_with(root)
}

/// Whether the Git call `words` (from the word `git` on) is a reading form for a read-only role.
/// Global options: only `-C DIR` inside the checkout and options that change no configuration,
/// program or directory (`--no-pager`, `-P`, `--no-optional-locks`, the pathspec options);
/// `--version` and `--help` alone. Then a subcommand of [`READ_ONLY_GIT_READS`] or one with its
/// own reading forms, without an option that writes a file or runs a program. `commit` is left to
/// the commit guard. An unknown subcommand, an alias or an unknown global option is not a reading
/// form.
fn read_only_git(root: &Path, words: &[String]) -> bool {
    let mut i = 1;
    while let Some(word) = words.get(i) {
        match word.as_str() {
            "-C" => {
                if !words
                    .get(i + 1)
                    .is_some_and(|dir| inside_checkout(root, dir))
                {
                    return false;
                }
                i += 2;
            }
            "--no-pager"
            | "-P"
            | "-p"
            | "--paginate"
            | "--no-optional-locks"
            | "--literal-pathspecs"
            | "--glob-pathspecs"
            | "--noglob-pathspecs"
            | "--icase-pathspecs"
            | "--no-replace-objects"
            | "--no-advice" => i += 1,
            "--version" | "-v" | "--help" | "-h" => return i + 1 == words.len(),
            _ if word.starts_with('-') => return false,
            _ => break,
        }
    }
    let Some(sub) = words.get(i).map(String::as_str) else {
        return true;
    };
    let args = &words[i + 1..];
    if sub == "commit" {
        return true;
    }
    if git_option_writes_or_runs(sub, args) {
        return false;
    }
    let first = args.first().map(String::as_str);
    match sub {
        "branch" => git_lists_only(args, false),
        "tag" => git_lists_only(args, true),
        "remote" => match first {
            None => true,
            Some("-v" | "--verbose") => args.len() == 1,
            Some("show") => one_name(&args[1..], &["-n"]),
            Some("get-url") => one_name(&args[1..], &["--push", "--all"]),
            _ => false,
        },
        "config" => git_config_reads(args),
        "stash" => matches!(first, Some("list" | "show")),
        "worktree" => first == Some("list"),
        "reflog" => first.is_none_or(|w| w == "show" || w.starts_with('-')),
        "notes" => matches!(first, None | Some("list" | "show")),
        "symbolic-ref" => one_name(
            args,
            &["-q", "--quiet", "--short", "--recurse", "--no-recurse"],
        ),
        "clean" => git_clean_dry_run(args),
        other => READ_ONLY_GIT_READS.contains(&other),
    }
}

/// Whether `args` hold exactly one word that is not an option, and no option but `options`.
fn one_name(args: &[String], options: &[&str]) -> bool {
    let mut names = 0;
    for a in args {
        if options.contains(&a.as_str()) {
            continue;
        }
        if a.starts_with('-') {
            return false;
        }
        names += 1;
    }
    names == 1
}

/// Whether the words after a Git subcommand hold an option that writes a file or runs a program,
/// up to `--`: `--output`, `--open-files-in-pager` and `-O`, `--ext-diff`, `--textconv`,
/// `--exec`, `--upload-pack`, `--receive-pack`, each also abbreviated; `cat-file --filters`,
/// `fsck --lost-found` and `help -w`/`--web`.
fn git_option_writes_or_runs(sub: &str, args: &[String]) -> bool {
    for a in args {
        if a == "--" {
            break;
        }
        if a.starts_with("--") {
            let name = a.split('=').next().unwrap_or(a);
            let names =
                |full: &str, shortest: usize| name.len() >= shortest && full.starts_with(name);
            if names("--output", 4)
                || names("--open-files-in-pager", 4)
                || names("--ext-diff", 5)
                || names("--textconv", 7)
                || names("--exec", 5)
                || names("--upload-pack", 5)
                || names("--receive-pack", 5)
                || (sub == "cat-file" && names("--filters", 5))
                || (sub == "fsck" && names("--lost-found", 4))
                || (sub == "help" && names("--web", 3))
            {
                return true;
            }
        } else if a.len() > 1
            && a.starts_with('-')
            && (a.starts_with("-O")
                || (sub == "grep" && a.contains('O'))
                || (sub == "help" && a.contains('w')))
        {
            return true;
        }
    }
    false
}

/// Whether `git branch ARGS` (`tag` when `tag`) only lists: options of the listing forms only,
/// and a word that is not an option only beside an option that makes the words patterns or
/// commits (`-l`/`--list`, `--contains`, `--merged`, `--points-at` and their negations; for `tag`
/// also `-n`).
fn git_lists_only(args: &[String], tag: bool) -> bool {
    const LISTS: [&str; 6] = [
        "--list",
        "--contains",
        "--no-contains",
        "--merged",
        "--no-merged",
        "--points-at",
    ];
    const VALUED: [&str; 2] = ["--format", "--sort"];
    const SHOWN: [&str; 6] = [
        "--ignore-case",
        "--column",
        "--no-column",
        "--color",
        "--no-color",
        "--omit-empty",
    ];
    const BRANCH: [&str; 6] = [
        "--all",
        "--remotes",
        "--verbose",
        "--show-current",
        "--abbrev",
        "--no-abbrev",
    ];
    let short = if tag { "li" } else { "arvli" };
    let mut listed = false;
    let mut positional = false;
    let mut words = args.iter();
    while let Some(word) = words.next() {
        let name = word.split('=').next().unwrap_or(word);
        if word == "--" {
            return false;
        } else if LISTS.contains(&name) {
            listed = true;
        } else if VALUED.contains(&name) {
            if !word.contains('=') {
                words.next();
            }
        } else if word.starts_with("--") {
            if !SHOWN.contains(&name) && (tag || !BRANCH.contains(&name)) {
                return false;
            }
        } else if let Some(letters) = word.strip_prefix('-').filter(|l| !l.is_empty()) {
            let mut chars = letters.chars();
            while let Some(ch) = chars.next() {
                if tag && ch == 'n' {
                    // `-n` or `-nN`: lines of each tag's message, a listing.
                    listed = true;
                    if !chars.all(|digit| digit.is_ascii_digit()) {
                        return false;
                    }
                    break;
                }
                if !short.contains(ch) {
                    return false;
                }
                listed |= ch == 'l';
            }
        } else {
            positional = true;
        }
    }
    !positional || listed
}

/// Whether `git config ARGS` only reads: `--get KEY`, `--get-all KEY`, `--get-regexp PATTERN`,
/// `--list`/`-l`, `get KEY`, `list`, or exactly one key, with only scope and display options
/// beside them; never a value, nothing after `--`.
fn git_config_reads(args: &[String]) -> bool {
    const MODIFIERS: [&str; 11] = [
        "--local",
        "--global",
        "--system",
        "--worktree",
        "--show-origin",
        "--show-scope",
        "-z",
        "--null",
        "--name-only",
        "--includes",
        "--no-includes",
    ];
    let (args, mut action) = match args.first().map(String::as_str) {
        Some(verb @ ("get" | "list")) => (&args[1..], Some(verb)),
        _ => (args, None),
    };
    let verb = action.is_some();
    let mut keys = 0;
    for a in args {
        if a == "--" {
            return false;
        }
        if !verb
            && matches!(
                a.as_str(),
                "--get" | "--get-all" | "--get-regexp" | "--list" | "-l"
            )
        {
            if action.is_some() {
                return false;
            }
            action = Some(a.as_str());
        } else if MODIFIERS.contains(&a.as_str()) {
        } else if a.starts_with('-') {
            return false;
        } else {
            keys += 1;
        }
    }
    match action {
        Some("--list" | "-l" | "list") => keys == 0,
        _ => keys == 1,
    }
}

/// Whether `git clean ARGS` is a dry run: `-n` or `--dry-run`, and no option but `-d`, `-x`, `-X`,
/// `-q`, `-e PATTERN` beside it, so never `-f` or `-i`.
fn git_clean_dry_run(args: &[String]) -> bool {
    let mut dry = false;
    let mut words = args.iter();
    while let Some(word) = words.next() {
        match word.as_str() {
            "--" => break,
            "--dry-run" => dry = true,
            "--quiet" => {}
            "-e" => {
                words.next();
            }
            _ if word.starts_with("--exclude=") => {}
            _ if word.starts_with("--") => return false,
            _ if word.len() > 1 && word.starts_with('-') => {
                for ch in word[1..].chars() {
                    match ch {
                        'n' => dry = true,
                        'd' | 'x' | 'X' | 'q' => {}
                        _ => return false,
                    }
                }
            }
            _ => {}
        }
    }
    dry
}

const SOURCE_WRITES: ShellReason = (
    "sdk-source-write",
    "Shell writes to SDK sources are denied for every role; use Edit or Write",
);
/// Why a relative write is refused after a `cd`, `pushd` or `popd` that cannot be followed.
const DYNAMIC_CD: ShellReason = (
    "dynamic-cd",
    "The working directory is not known at this point. Use a path from the checkout root.",
);
const UNRESOLVED_PARENT_STEP: ShellReason = (
    "unresolved-parent-step",
    "The path steps up with `..` out of a folder that does not exist, so it cannot be resolved. Name the folder it means directly.",
);
const INTERPRETER_WRITES: ShellReason = ("interpreter-write", "Interpreter-driven file writes to SDK inputs or harness controls skip edit snapshots and exact-match checks; use the Edit or Write tool");
/// A link whose source holds an expansion: the link rule cannot tell where it points.
const LINK_UNREADABLE: ShellReason = (
    "git-metadata-write",
    "A link's source must be written literally so that it can be checked (a leading $PWD, $(pwd) or $HOME is read).",
);
const METADATA_WRITES: ShellReason = (
    "git-metadata-write",
    "Direct Git metadata writes are not allowed",
);
const LOCAL_SETTINGS_WRITES: ShellReason = ("local-settings-write", LOCAL_SETTINGS_MESSAGE);
const CONTROL_WRITES: ShellReason = (
    "control-path-write",
    "Shell writes to harness control files are denied for every role; use Edit or Write",
);
/// A shell nested deeper than the checks read, refused under rule `shell`.
const NESTED_SHELL: ShellReason = ("nested-too-deep", NESTED_TOO_DEEP);

/// The places that the links made by one `ln` call would point to, each as an absolute path. A
/// link gives a second name to its source, so the caller judges every source like a write to it.
/// A source is read against the working directory (a hard link, and an absolute source). The
/// relative source of a symbolic link is also read against the folder of the link name, as the
/// link itself resolves: the folder that holds the last operand and, because that operand may be
/// or become a directory, the operand itself; with `-t DIR`, that directory. A leading `$PWD` is
/// the working directory. `None` when a relative operand cannot be placed after a dynamic `cd`.
fn link_targets(
    argv: &[String],
    cwd: Option<&Path>,
    unreadable: &mut bool,
) -> Option<Vec<PathBuf>> {
    let mut operands: Vec<&str> = vec![];
    let mut directory: Option<&str> = None;
    let mut symbolic = false;
    let mut literal = false;
    let mut i = 1;
    while i < argv.len() {
        let word = argv[i].as_str();
        i += 1;
        if word == "__HARNESS_REDIRECT__" {
            i += 1;
        } else if literal || !word.starts_with('-') || word == "-" {
            operands.push(word);
        } else if word == "--" {
            literal = true;
        } else if let Some(long) = word.strip_prefix("--") {
            let (name, value) = match long.split_once('=') {
                Some((name, value)) => (name, Some(value)),
                None => (long, None),
            };
            // GNU accepts an unambiguous abbreviation of a long option; `cp` spells it
            // `--symbolic-link`.
            if name.len() > 1 && "symbolic-link".starts_with(name) {
                symbolic = true;
            } else if "target-directory".starts_with(name) || "suffix".starts_with(name) {
                let value = value.or_else(|| {
                    i += 1;
                    argv.get(i - 1).map(String::as_str)
                });
                if name.starts_with('t') {
                    directory = value;
                }
            }
        } else {
            for (at, flag) in word.char_indices().skip(1) {
                match flag {
                    's' => symbolic = true,
                    // `-t DIR` and `-S SUFFIX` take the rest of the word or the next word.
                    't' | 'S' => {
                        let rest = &word[at + 1..];
                        let value = if rest.is_empty() {
                            i += 1;
                            argv.get(i - 1).map(String::as_str)
                        } else {
                            Some(rest)
                        };
                        if flag == 't' {
                            directory = value;
                        }
                        break;
                    }
                    _ => {}
                }
            }
        }
    }
    let place = |operand: &str| -> Option<PathBuf> {
        if Path::new(operand).is_absolute() {
            Some(PathBuf::from(operand))
        } else {
            cwd.map(|cwd| cwd.join(operand))
        }
    };
    // The folders that a symbolic link made by this call may lie in.
    let mut folders = vec![];
    if let Some(directory) = directory {
        folders.push(place(directory)?);
    } else if operands.len() > 1 {
        let name = place(operands.pop()?)?;
        folders.extend(name.parent().map(Path::to_path_buf));
        folders.push(name);
    } else {
        folders.extend(cwd.map(Path::to_path_buf));
    }
    // Keep `..` for the file system to resolve where it can; fold it by name where a folder on
    // the way does not exist yet, as one made earlier on the same command line.
    let settle = |path: PathBuf| {
        if normalized_parent(&path).is_ok() {
            path
        } else {
            folded(&path)
        }
    };
    let mut out = vec![];
    for source in operands {
        // A leading `$PWD`, `$(pwd)` or `` `pwd` `` is the working directory, a leading `$HOME`
        // or `~` the home directory of this process.
        let home = std::env::var("HOME").ok();
        let expanded = ["${PWD}", "$PWD", "$(pwd)", "`pwd`", "${HOME}", "$HOME", "~"]
            .iter()
            .find_map(|name| {
                let rest = source.strip_prefix(name)?;
                let base = match name.contains("HOME") || *name == "~" {
                    true => home.clone(),
                    false => cwd.map(|cwd| cwd.display().to_string()),
                };
                (rest.is_empty() || rest.starts_with('/'))
                    .then(|| base.map(|b| format!("{b}{rest}")))
            });
        let source = match &expanded {
            Some(expanded) => expanded.as_deref()?,
            None => source,
        };
        // A substitution or a variable left after that names a place the hook cannot see.
        if source.contains(['$', '`']) {
            *unreadable = true;
        }
        if Path::new(source).is_absolute() {
            out.push(settle(PathBuf::from(source)));
            continue;
        }
        out.push(settle(place(source)?));
        if symbolic {
            for folder in &folders {
                let folder = canonical(folder)
                    .or_else(|_| normalized_parent(folder))
                    .unwrap_or_else(|_| folder.clone());
                out.push(settle(folder.join(source)));
            }
        }
    }
    Some(out)
}

/// Whether a `cp` call makes links instead of copies: `-l`/`--link` (hard) or
/// `-s`/`--symbolic-link`, also in a cluster such as `-al`. `-t` and `-S` take a value.
fn cp_makes_links(argv: &[String]) -> bool {
    cluster_has(argv, 'l', "tS")
        || cluster_has(argv, 's', "tS")
        || argv.iter().skip(1).any(|a| {
            a.strip_prefix("--").is_some_and(|name| {
                name.len() > 1 && ("link".starts_with(name) || "symbolic-link".starts_with(name))
            })
        })
}

/// The value of the short option `flag` in `argv`, alone or last in a cluster (`-o FILE`,
/// `-oFILE`, `-uo FILE`): the rest of the word or the next word. Reading of a cluster stops at
/// another option of `value_options`, which takes the rest of the word as its value.
fn cluster_value(argv: &[String], flag: char, value_options: &str) -> Option<String> {
    for (i, a) in argv.iter().enumerate().skip(1) {
        if !a.starts_with('-') || a.starts_with("--") {
            continue;
        }
        for (at, ch) in a.char_indices().skip(1) {
            if ch == flag {
                let rest = &a[at + ch.len_utf8()..];
                return if rest.is_empty() {
                    argv.get(i + 1).cloned()
                } else {
                    Some(rest.to_owned())
                };
            }
            if value_options.contains(ch) {
                break;
            }
        }
    }
    None
}

/// The value of the long option `--name VALUE` or `--name=VALUE` in `argv`.
fn long_value(argv: &[String], name: &str) -> Option<String> {
    option_value(argv, name, name)
}

/// The last path segment of a URL, as `curl -O` names the file it writes.
fn url_file_name(url: &str) -> Option<&str> {
    let path = url.split_once("://")?.1;
    let path = path.split(['?', '#']).next().unwrap_or(path);
    let (_, name) = path.split_once('/')?;
    let name = name.rsplit('/').next().unwrap_or(name);
    (!name.is_empty()).then_some(name)
}

/// The file or folder that a command names as its output with an option or a fixed operand (not
/// by redirection), as `(operand, is_directory)`: `git … --output`, `git format-patch -o`,
/// `git archive -o`, `git bundle create`, `sort -o`, `curl -o`/`-O`, `wget -O`, `tar -f` when it
/// creates, appends or updates, `zip`, `openssl … -out`. Other options of these programs that
/// write a file are not read.
fn named_outputs(name: &str, argv: &[String]) -> Vec<(String, bool)> {
    let file = |value: Option<String>| -> Vec<(String, bool)> {
        value.map(|v| (v, false)).into_iter().collect()
    };
    match name {
        "git" => {
            // The subcommand, behind the global options; `-C DIR` moves git before it writes.
            let mut i = 1;
            let mut moved: Option<&str> = None;
            while let Some(a) = argv.get(i) {
                if matches!(
                    a.as_str(),
                    "-C" | "-c" | "--git-dir" | "--work-tree" | "--config-env"
                ) {
                    if a == "-C" {
                        moved = argv.get(i + 1).map(String::as_str);
                    }
                    i += 2;
                } else if a.starts_with('-') {
                    i += 1;
                } else {
                    break;
                }
            }
            let Some(action) = argv.get(i).map(String::as_str) else {
                return vec![];
            };
            let args = &argv[i..];
            let mut out = file(long_value(args, "--output"));
            match action {
                // One file per commit in the folder: judged by a file in it.
                "format-patch" => out.extend(
                    cluster_value(args, 'o', "")
                        .or_else(|| long_value(args, "--output-directory"))
                        .map(|dir| (format!("{dir}/0001.patch"), false)),
                ),
                "archive" => out.extend(file(cluster_value(args, 'o', ""))),
                "bundle" if args.get(1).is_some_and(|a| a == "create") => {
                    out.extend(file(
                        args[2..].iter().find(|a| !a.starts_with('-')).cloned(),
                    ));
                }
                _ => {}
            }
            // Read against the working directory and against the `-C` folder.
            let moved: Vec<(String, bool)> = moved
                .iter()
                .flat_map(|dir| out.iter().map(move |(v, d)| (format!("{dir}/{v}"), *d)))
                .collect();
            out.extend(moved);
            out
        }
        "sort" | "gsort" => {
            file(cluster_value(argv, 'o', "kStT").or_else(|| long_value(argv, "--output")))
        }
        "curl" => {
            // Short options of curl that take a value, so that a cluster is read to its end.
            const VALUES: &str = "AbcCdDeEFhHKmoPQrtTuUwxXYyz";
            let dir = long_value(argv, "--output-dir");
            let mut out =
                file(cluster_value(argv, 'o', VALUES).or_else(|| long_value(argv, "--output")));
            // The headers, cookies, trace, error output, ETag and HSTS cache that curl writes.
            out.extend(file(
                cluster_value(argv, 'D', VALUES).or_else(|| long_value(argv, "--dump-header")),
            ));
            out.extend(file(
                cluster_value(argv, 'c', VALUES).or_else(|| long_value(argv, "--cookie-jar")),
            ));
            for name in [
                "--trace",
                "--trace-ascii",
                "--stderr",
                "--etag-save",
                "--hsts",
            ] {
                out.extend(file(long_value(argv, name)));
            }
            if cluster_has(argv, 'O', VALUES) || argv.iter().any(|a| a == "--remote-name") {
                out.extend(
                    argv.iter()
                        .skip(1)
                        .filter_map(|a| url_file_name(a))
                        .map(|name| (name.to_owned(), false)),
                );
            }
            match dir {
                Some(dir) => out
                    .into_iter()
                    .map(|(v, d)| (format!("{dir}/{v}"), d))
                    .collect(),
                None => out,
            }
        }
        // `find -fprint FILE`, `-fprint0 FILE`, `-fls FILE` and `-fprintf FILE FORMAT` write FILE.
        "find" => argv
            .windows(2)
            .filter(|w| matches!(w[0].as_str(), "-fprint" | "-fprint0" | "-fls" | "-fprintf"))
            .map(|w| (w[1].clone(), false))
            .collect(),
        "wget" => {
            const VALUES: &str = "aAbBDeGiIlnoPQtTUwYR";
            let mut out = file(
                cluster_value(argv, 'O', VALUES).or_else(|| long_value(argv, "--output-document")),
            );
            // The log file (`-o`, `-a`), the cookie file, and the folder that `-P` writes into.
            out.extend(file(
                cluster_value(argv, 'o', VALUES).or_else(|| long_value(argv, "--output-file")),
            ));
            out.extend(file(
                cluster_value(argv, 'a', VALUES).or_else(|| long_value(argv, "--append-output")),
            ));
            out.extend(file(long_value(argv, "--save-cookies")));
            out.extend(
                cluster_value(argv, 'P', VALUES)
                    .or_else(|| long_value(argv, "--directory-prefix"))
                    .map(|dir| (dir, true)),
            );
            out
        }
        "tar" | "gtar" | "bsdtar" => {
            let old = argv.get(1).filter(|a| !a.starts_with('-'));
            let mode = |flag: char, long: &[&str]| {
                old.is_some_and(|a| a.contains(flag))
                    || cluster_has(argv, flag, "fbCTXI")
                    || argv.iter().skip(1).any(|a| long.contains(&a.as_str()))
            };
            let writes =
                mode('c', &["--create"]) || mode('r', &["--append"]) || mode('u', &["--update"]);
            if !writes {
                return vec![];
            }
            // Old style (`tar cbf 20 FILE`): the values follow in the order of their letters.
            let bundled = old.and_then(|a| {
                let at = a.find('f')?;
                let before = a[..at].chars().filter(|c| "bCTXI".contains(*c)).count();
                argv.get(2 + before).cloned()
            });
            file(
                bundled
                    .or_else(|| cluster_value(argv, 'f', "bCTXI"))
                    .or_else(|| long_value(argv, "--file")),
            )
        }
        "zip" => {
            // The archive is the first operand; `-b`, `-n`, `-t` and `-tt` take a value.
            let mut i = 1;
            let mut out = file(long_value(argv, "--output-file").or(long_value(argv, "--out")));
            while let Some(a) = argv.get(i) {
                if matches!(a.as_str(), "-b" | "-n" | "-t" | "-tt") {
                    i += 2;
                } else if a.starts_with('-') || a == "__HARNESS_REDIRECT__" {
                    i += 1;
                } else {
                    out.push((a.clone(), false));
                    break;
                }
            }
            out
        }
        "openssl" => argv
            .windows(2)
            .filter(|w| w[0] == "-out")
            .map(|w| (w[1].clone(), false))
            .collect(),
        _ => vec![],
    }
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
        "cmake" if argv.get(1).is_some_and(|a| a == "-E") => cmake_mode_writes(argv, &operands),
        _ => vec![],
    }
}

/// `cmake -E` modes that write no file. `env`, `chdir` and `time` run another command line, which
/// `shell_reason_at` reads as one.
const CMAKE_READING_MODES: [&str; 19] = [
    "echo",
    "echo_append",
    "cat",
    "compare_files",
    "capabilities",
    "environment",
    "md5sum",
    "sha1sum",
    "sha224sum",
    "sha256sum",
    "sha384sum",
    "sha512sum",
    "sleep",
    "true",
    "false",
    "help",
    "env",
    "chdir",
    "time",
];

/// The paths that `cmake -E MODE ...` writes (`argv` from `cmake` on; `operands` its words that
/// are no option and no redirection, the first of them `MODE`), as `write_candidates` gives them.
/// A copy writes its destination (`-t DIR` or the last operand), `rename`, `remove`, `rm`,
/// `touch` and `make_directory` every operand, a link its last operand (its target is judged by
/// `link_targets`), `tar` with `x` the working folder and with `c` the archive. A mode that is not
/// in `CMAKE_READING_MODES` is judged as a write to every operand.
fn cmake_mode_writes(argv: &[String], operands: &[&String]) -> Vec<(String, bool)> {
    let Some(mode) = operands.first().map(|m| m.as_str()) else {
        return vec![];
    };
    let rest = &operands[1..];
    let all =
        |dir: bool| -> Vec<(String, bool)> { rest.iter().map(|a| ((*a).clone(), dir)).collect() };
    let last = |dir: bool| -> Vec<(String, bool)> {
        rest.last()
            .map(|a| vec![((*a).clone(), dir)])
            .unwrap_or_default()
    };
    match mode {
        _ if CMAKE_READING_MODES.contains(&mode) => vec![],
        "copy" | "copy_if_different" | "copy_if_newer" => {
            match argv.iter().position(|a| a == "-t") {
                Some(at) => argv
                    .get(at + 1)
                    .map(|dir| vec![(dir.clone(), true)])
                    .unwrap_or_default(),
                None => last(false),
            }
        }
        "copy_directory" | "copy_directory_if_different" => last(true),
        "create_symlink" | "create_hardlink" => last(false),
        "rm" | "remove_directory" => all(true),
        "tar" => {
            let flags = argv.get(3).map(String::as_str).unwrap_or("");
            let mut out = vec![];
            if flags.contains('x') {
                out.push((".".to_owned(), true));
            }
            if flags.contains('c') {
                let archive = if flags.starts_with('-') {
                    rest.first()
                } else {
                    rest.get(1)
                };
                out.extend(archive.map(|a| ((*a).clone(), false)));
            }
            out
        }
        _ => all(false),
    }
}

/// The command line that `cmake -E env ...`, `cmake -E chdir DIR ...` or `cmake -E time ...` runs,
/// as shell text: `env` with its assignments in front, `chdir` as `cd DIR && ...`. `None` for
/// another clause, or one with nothing to run.
fn cmake_runs(argv: &[String]) -> Option<String> {
    if program_file(argv.first()?) != "cmake" || argv.get(1)? != "-E" {
        return None;
    }
    let join = crate::command_policy::join_words;
    let mode = argv.get(2)?.as_str();
    let rest = &argv[3..];
    match mode {
        "time" => (!rest.is_empty()).then(|| join(rest)),
        "chdir" => {
            (rest.len() > 1).then(|| format!("cd {} && {}", join(&rest[..1]), join(&rest[1..])))
        }
        "env" => {
            let mut i = 0;
            while let Some(a) = rest.get(i) {
                if a == "--" {
                    i += 1;
                    break;
                }
                if a == "--modify" {
                    i += 2;
                } else if a.starts_with("--unset=") || a.starts_with("--modify=") {
                    i += 1;
                } else if a.starts_with('-') || crate::command_policy::assignment(a).is_none() {
                    break;
                } else {
                    i += 1;
                }
            }
            let assignments: Vec<String> = rest[..i.min(rest.len())]
                .iter()
                .filter(|a| crate::command_policy::assignment(a).is_some())
                .cloned()
                .collect();
            let command = &rest[i.min(rest.len())..];
            (!command.is_empty()).then(|| join(&[assignments, command.to_vec()].concat()))
        }
        _ => None,
    }
}

#[cfg(test)]
mod written_name_tests {
    use super::written_name;

    /// Windows writes the file in front of a stream name and drops dots and spaces at the end.
    #[test]
    fn a_name_is_read_as_the_file_windows_writes() {
        for (name, file) in [
            ("x.c", "x.c"),
            ("x.c::$DATA", "x.c"),
            ("x.c:s", "x.c"),
            ("x.c:s:$DATA", "x.c"),
            (".git::$INDEX_ALLOCATION", ".git"),
            ("x.c.", "x.c"),
            ("x.c. .", "x.c"),
            ("x.c.::$DATA", "x.c"),
            ("x.c:s.", "x.c"),
            (".env", ".env"),
            ("a b.c", "a b.c"),
            (":s", ":s"),
            ("...", "..."),
            ("", ""),
        ] {
            assert_eq!(written_name(name), file, "{name}");
        }
    }
}

#[cfg(test)]
mod drive_path_tests {
    use super::drive_path;
    use std::path::PathBuf;

    /// Git Bash names a drive `/c`; only a single letter followed by `/` or the end is a drive.
    #[test]
    fn a_git_bash_drive_word_is_read_as_the_drive_path() {
        let drive = |word: &str| drive_path(word);
        assert_eq!(drive("/c/work/repo"), Some(PathBuf::from("C:/work/repo")));
        assert_eq!(drive("/D/x/"), Some(PathBuf::from("D:/x/")));
        assert_eq!(drive("/c"), Some(PathBuf::from("C:/")));
        assert_eq!(drive("/c/"), Some(PathBuf::from("C:/")));
        assert_eq!(drive("//c/x"), None);
        for word in ["/tmp/x", "/cd/x", "c/x", "/1/x", "/", "", "C:/x", "./c/x"] {
            assert_eq!(drive(word), None, "{word}");
        }
    }
}

#[cfg(test)]
mod raw_segments_tests {
    use super::raw_segments;

    /// The reader behind the `repair-extend` rule keeps quotes, escapes and variables in the word
    /// and splits clauses at unquoted separators only.
    #[test]
    fn raw_segments_keeps_spellings_and_splits_at_unquoted_separators() {
        let cases: [(&str, &[&[&str]]); 9] = [
            (r#"a "b c" 'd e'"#, &[&["a", r#""b c""#, "'d e'"]]),
            (r"a\ b c", &[&[r"a\ b", "c"]]),
            (r#"t --ext""end"#, &[&["t", r#"--ext""end"#]]),
            ("X=--extend; t $X", &[&["X=--extend"], &["t", "$X"]]),
            ("a | b && c", &[&["a"], &["b"], &[], &["c"]]),
            (r#"a "x;y|z" ; b"#, &[&["a", r#""x;y|z""#], &["b"]]),
            (
                "t $(printf -- --extend) y",
                &[&["t", "$"], &["printf", "--", "--extend"], &["y"]],
            ),
            ("a\nb", &[&["a"], &["b"]]),
            (r#""a\"b" c"#, &[&[r#""a\"b""#, "c"]]),
        ];
        for (command, want) in cases {
            let want: Vec<Vec<String>> = want
                .iter()
                .map(|words| words.iter().map(|w| (*w).to_owned()).collect())
                .collect();
            assert_eq!(raw_segments(command), want, "{command:?}");
        }
    }
}
