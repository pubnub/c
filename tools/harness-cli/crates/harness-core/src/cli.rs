//! CLI argument validation, root selection and command dispatch.
//!
//! Private runner implementation; invoked by CLI dispatch rather than a public library API.

use super::*;

/// Return the token immediately following the first occurrence of a named CLI option.
///
/// # Parameters
/// - `args`: Arguments for this operation; passed as separate strings.
/// - `name`: Option name or logical identifier.
pub fn value(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}
/// Job budget when `--jobs` is absent: the machine's available parallelism, at least 1, at most 8.
pub fn default_jobs() -> usize {
    std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1)
        .clamp(1, 8)
}
/// Reject unsupported CLI options and missing values; adapter and child argv have separate parsers.
///
/// # Parameters
/// - `command`: CLI command whose options are being validated.
/// - `args`: Arguments for this operation; passed as separate strings.
pub fn validate_options(command: &str, args: &[String]) -> Result<()> {
    if matches!(command, "run" | "check") {
        return Ok(());
    }
    let (values, flags) = argument_spec(command);
    let mut i = 0;
    let mut positional = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if values.contains(&arg) {
            i += 1;
            if i >= args.len() || args[i].starts_with("--") {
                return Err(format!("missing value for {arg}").into());
            }
        } else if flags.contains(&arg) {
        } else if !arg.starts_with('-')
            && matches!(command, "explain" | "hook" | "restore" | "progress" | "job")
            && positional < if command == "job" { 2 } else { 1 }
        {
            positional += 1;
        } else {
            return Err(format!("unsupported argument {arg} for {command}").into());
        }
        i += 1;
    }
    Ok(())
}
/// Canonical command-line option discovery; validation consumes the same tables.
pub fn argument_spec(command: &str) -> (&'static [&'static str], &'static [&'static str]) {
    let values: &[&str] = match command {
        "help" | "--help" => &["--command"],
        "schema" => &["--name"],
        "capabilities" => &["--adapter", "--operation"],
        "verify" => &["--profile", "--since", "--jobs", "--tests"],
        "compare" | "cost-report" => &["--input", "--output"],
        "activity" => &["--limit"],
        "task-history" => &["--limit", "--entry", "--task", "--prune-keep"],
        "task-archive" => &["--id", "--summary"],
        "task-outcome" | "task-stats" => &["--id"],
        "task-open" => &["--input", "--plan", "--reviews-dir"],
        "task-assess" => &["--input"],
        "task-plan" => &["--input", "--output"],
        "task-status" => &["--input", "--plan", "--review"],
        "task-init" => &["--kind", "--id", "--baseline", "--preexisting"],
        "task-approve" => &[
            "--input",
            "--stage",
            "--approver-ref",
            "--decision",
            "--expected-digest",
        ],
        "task-red" => &["--input", "--run", "--case"],
        "task-deviation" => &["--entry", "--reviewer-report"],
        "task-attempt" => &[
            "--input",
            "--loop",
            "--item",
            "--result",
            "--hypothesis",
            "--change",
            "--run",
            "--stage",
            "--decision",
            "--reviewer-report",
        ],
        "task-retro" => &[
            "--id",
            "--episode",
            "--failed",
            "--should-have-been",
            "--category",
            "--target",
            "--change-class",
            "--change-file",
            "--replay",
        ],
        "restore" => &["--apply", "--checkpoint"],
        "checkpoint" => &["--id"],
        "task-verify" => &["--jobs"],
        "task-brief" => &["--split"],
        "iterate" => &["--profile", "--target", "--tests", "--jobs"],
        "job" => &["--timeout", "--limit"],
        "timings" => &["--limit", "--run", "--stage", "--top"],
        "prune" => &[
            "--runs-keep",
            "--jobs-keep",
            "--iterations-keep",
            "--edit-calls-days",
            "--commands-days",
            "--activity-max-bytes",
        ],
        "usage-report" => &["--input"],
        "task-review" => &["--scope", "--status", "--findings", "--reviewer-report"],
        "progress" => &["--timeout"],
        "status" | "review-pack" | "review-status" => &["--profile", "--since"],
        "review-record" => &["--profile", "--since", "--input"],
        "explain" => &["--stage", "--offset", "--limit", "--tail"],
        "plan" | "doctor" => &["--profile"],
        "inspect" => &["--profile", "--section"],
        "recommend" => &["--since", "--intent"],
        _ => &[],
    };
    let flags: &[&str] = match command {
        "verify" => &["--json", "--staged", "--clean", "--detach"],
        "help" | "--help" => &["--json"],
        "capabilities" => &["--repository", "--summary", "--json"],
        "schema" => &["--json"],
        "explain" => &["--json"],
        "plan" | "inspect" => &["--all", "--details", "--summary", "--json"],
        "recommend" => &["--staged", "--json"],
        "progress" => &["--wait", "--json"],
        "task-verify" => &["--detach", "--reuse-fresh", "--json"],
        "doctor" => &[
            "--json",
            "--tools",
            "--fix",
            "--yes",
            "-y",
            "--allow-root",
            "--allow-modified-script",
            "--with-optional",
        ],
        "restore" => &["--list", "--json"],
        "checkpoint" => &["--list", "--dirty", "--json"],
        "status" | "review-pack" | "review-record" | "review-status" => &["--staged", "--json"],
        "task-brief" => &["--patch", "--json"],
        "task-history" => &["--apply", "--json"],
        "task-outcome" => &["--json"],
        "task-deviation" => &["--apply", "--revoke", "--json"],
        "task-attempt" => &["--diagnosis", "--extend", "--list", "--json"],
        "task-retro" => &["--list", "--json"],
        "version" | "iterate" | "run" | "check" | "adapter" | "hook" => &["--json"],
        "timings" => &["--steps", "--json"],
        "prune" => &["--apply", "--json"],
        "task-open" => &["--replace", "--json"],
        c if JSON_DEFAULT_COMMANDS.contains(&c) => &["--json"],
        _ => &[],
    };
    (values, flags)
}
/// Commands whose stdout is already JSON. `--json` is accepted there as a no-op and removed
/// before the operation parses its own arguments (restore/checkpoint/status/review-* have more
/// flags but share the same rule).
pub const JSON_DEFAULT_COMMANDS: &[&str] = &[
    "status",
    "task-init",
    "task-approve",
    "task-red",
    "paths",
    "task-history",
    "task-stats",
    "task-archive",
    "task-assess",
    "task-plan",
    "task-open",
    "task-brief",
    "task-review",
    "task-status",
    "complete",
    "review-pack",
    "review-record",
    "review-status",
    "job",
    "timings",
    "usage-report",
    "activity",
    "checkpoint",
    "restore",
    "self-check",
    "compare",
    "cost-report",
];
/// First line index and line count of an `explain` log excerpt: the last `tail` lines, or
/// `limit` lines from `offset`.
fn log_window(total: usize, offset: usize, limit: usize, tail: Option<usize>) -> (usize, usize) {
    match tail {
        Some(n) => (total.saturating_sub(n), n.min(total)),
        None => (offset, limit),
    }
}
/// Remove `--json` from `args[from..]` for commands where it selects no different output.
fn strip_json(args: &mut Vec<String>, from: usize) {
    let tail: Vec<String> = args
        .drain(from.min(args.len())..)
        .filter(|a| a != "--json")
        .collect();
    args.extend(tail);
}
/// Run a task command and store its timeline row. The row is measurement: the result of `run`
/// is returned unchanged whether or not a row was stored, and read-only commands store none.
fn timed(
    root: &Path,
    command: &str,
    rest: &[String],
    run: impl FnOnce(&[String]) -> Result<i32>,
) -> Result<i32> {
    let result = run(rest);
    task::record_event(root, command, rest, &result);
    result
}
/// Answer the hook word `word` when the policy file is missing: a passive notice for the events
/// that can carry one, nothing for the others. It reads no input. A tool call is not answered
/// here; it goes through `degraded`.
///
/// # Errors
/// Returns an error for a word that is no hook event.
pub fn missing_policy_notice(root: &Path, word: &str) -> Result<i32> {
    let event = match word {
        "session-start" => "SessionStart",
        "prompt-start" | "subagent-start" | "subagent-stop" | "plan-approved" | "model-request" => {
            return Ok(0)
        }
        "pre-tool" => "PreToolUse",
        "post-edit" => "PostToolUse",
        "stop" => {
            println!(
                "{}",
                json!({"systemMessage":"Harness policy missing; verification is unavailable. Restore the selected configuration before claiming implementation verification."})
            );
            return Ok(0);
        }
        "session-end" => return Ok(0),
        _ => return Err("unknown hook event".into()),
    };
    println!(
        "{}",
        json!({"hookSpecificOutput":{"hookEventName":event,"additionalContext":format!("Harness policy missing at {}. Restore the selected configuration and run self-check; verification is unavailable.",policy_path(root).display())}})
    );
    Ok(0)
}

/// Parse CLI arguments, resolve the checkout and dispatch a command, returning its requested exit code.
pub fn main_inner() -> Result<i32> {
    let _ = ctrlc::set_handler(|| process::CANCELLED.store(true, Ordering::SeqCst));
    let mut args: Vec<String> = env::args().skip(1).collect();
    let mut prefix = 0;
    while prefix < args.len() {
        if args[prefix] == "--config" {
            let path = args
                .get(prefix + 1)
                .ok_or("--config requires a path")?
                .clone();
            if path.starts_with("--") {
                return Err("--config requires a path".into());
            }
            env::set_var("HARNESS_CONFIG", path);
            args.drain(prefix..prefix + 2);
        } else if args[prefix] == "--root" {
            prefix += 2;
        } else {
            break;
        }
    }
    let mut root = if args.first().is_some_and(|s| s == "--root") {
        PathBuf::from(args.get(1).ok_or("--root requires a directory")?)
    } else {
        env::current_dir()?
    };
    if !policy_path(&root).exists() {
        if let Ok(bytes) = git(&root, &["rev-parse", "--show-toplevel"]) {
            root = PathBuf::from(String::from_utf8(bytes)?.trim());
        }
    }
    let root = crate::paths::canonicalize(root)?;
    env::set_current_dir(&root)?;
    let mut pos = 0;
    if args.first().is_some_and(|s| s == "--root") {
        pos = 2;
    }
    // Owned: `--json` is removed from args for commands where it selects no other output.
    let command_name: String = args.get(pos).cloned().unwrap_or_else(|| "help".into());
    let command = command_name.as_str();
    if command == "check" && args.get(pos + 1).is_some_and(|s| s == "config") {
        return policy_validation::command(&root, args.get(pos + 2..).unwrap_or(&[]));
    }
    if command == "task-history" && !args[pos + 1..].iter().any(|arg| arg == "--help") {
        validate_options(command, &args[pos + 1..])?;
        return task::history(&root, &args[pos + 1..]);
    }
    if command == "paths" && !args[pos + 1..].iter().any(|arg| arg == "--help") {
        validate_options(command, &args[pos + 1..])?;
        // The output folder is where an agent sends command output, so it exists once named.
        let output = crate::state::output_directory(&root);
        std::fs::create_dir_all(&output)?;
        println!(
            "{}",
            json!({"runtime":crate::paths::shown(&crate::state::directory(&root)),"output":crate::paths::shown(&output),"drafts":crate::paths::shown(&task::drafts_root(&root)),"shared":crate::paths::shown(&operations::shared_dir(&root))})
        );
        return Ok(0);
    }
    let mut activation_warning: Option<String> = None;
    if let Err(error) = extensions::activate(&root) {
        let discovery = matches!(
            command,
            "help"
                | "--help"
                | "capabilities"
                | "schema"
                | "plan"
                | "inspect"
                | "recommend"
                | "version"
                | "--version"
                | "hook"
        ) || (command == "adapter" && args.get(pos + 1).is_none_or(|s| s != "run"));
        if discovery {
            activation_warning = Some(error.to_string());
            eprintln!("NOTICE: {error}");
        } else {
            return Err(error);
        }
    }

    if args[pos + 1..].iter().any(|a| a == "--help")
        && args[pos + 1..].iter().any(|a| a == "--json")
    {
        let name = if command == "check" {
            args.get(pos + 1)
                .filter(|s| !s.starts_with('-'))
                .map(|s| format!("check {s}"))
                .unwrap_or_else(|| command.into())
        } else if command == "adapter" {
            args.get(pos + 1)
                .filter(|s| !s.starts_with('-'))
                .map(|s| format!("adapter {s}"))
                .unwrap_or_else(|| command.into())
        } else {
            command.into()
        };
        let mut result = machine::command(&name)?;
        result["repository_tool"] =
            json!({"available":extensions::repository().is_some(),"warning":activation_warning});
        println!("{}", serde_json::to_string(&result)?);
        return Ok(0);
    }
    if command == "hook" {
        // The hook already prints the client protocol; --json changes nothing.
        strip_json(&mut args, pos + 1);
    }
    if command == "adapter" {
        return extensions::language_command(&root, &args[pos + 1..]);
    }
    if command == "schema" {
        return extensions::language_command(
            &root,
            &[
                vec!["schema".into()],
                args[pos + 1..]
                    .iter()
                    .filter(|s| s.as_str() != "--json")
                    .cloned()
                    .collect(),
            ]
            .concat(),
        );
    }
    if command == "capabilities" {
        return extensions::language_command(
            &root,
            &[
                vec!["capabilities".into()],
                args[pos + 1..]
                    .iter()
                    .filter(|s| s.as_str() != "--json")
                    .cloned()
                    .collect(),
            ]
            .concat(),
        );
    }

    // A repository-declared operation owns its own arguments and output; forward them verbatim.
    if extensions::passthrough(command) {
        return extensions::run_passthrough(&root, command, args.get(pos + 1..).unwrap_or(&[]));
    }
    validate_options(command, args.get(pos + 1..).unwrap_or(&[]))?;
    // `timings --steps` prints text unless `--json` is present, so that command keeps the flag.
    if JSON_DEFAULT_COMMANDS.contains(&command) && command != "timings" {
        strip_json(&mut args, pos + 1);
    }
    if matches!(command, "version" | "--version") {
        if args[pos + 1..].iter().any(|a| a == "--json") {
            println!("{}", serde_json::to_string(&json_modes::version()?)?);
            return Ok(0);
        }
        println!(
            "{} {}",
            env::current_exe()?
                .file_stem()
                .unwrap_or_default()
                .to_string_lossy(),
            env!("CARGO_PKG_VERSION")
        );
        return Ok(0);
    }
    if (command == "help" || command == "--help") && args.iter().any(|a| a == "--json") {
        let mut result = machine::help(value(&args, "--command").as_deref())?;
        result["repository_tool"] =
            json!({"available":extensions::repository().is_some(),"warning":activation_warning});
        println!("{}", serde_json::to_string(&result)?);
        return Ok(0);
    }
    if command == "help" || command == "--help" {
        print!("{}", discovery::HELP);
        if let Some(repo) = extensions::repository() {
            print!("{}", repo.help());
        }
        return Ok(0);
    }
    if command == "run" {
        let split = args
            .iter()
            .position(|s| s == "--")
            .ok_or("run requires -- followed by executable and arguments")?;
        let json_output = args[pos + 1..split].iter().any(|a| a == "--json");
        let argv = args[split + 1..].to_vec();
        if argv.is_empty() {
            return Err("missing executable".into());
        }
        operations::activity(&root, "run", "invoked")?;
        let dir = crate::state::directory(&root)
            .join("commands")
            .join(format!(
                "run-{}-{}",
                SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos(),
                std::process::id()
            ));
        fs::create_dir_all(&dir)?;
        let stage = Stage {
            description: None,
            argv,
            needs: vec![],
            timeout_seconds: 600,
            require_env: vec![],
            env: BTreeMap::new(),
            coverage: vec![],
            report: None,
            collect: vec![],
        };
        let result = process::run("command", &stage, &root, &dir, 1);
        if json_output {
            println!(
                "{}",
                serde_json::to_string(&json_modes::run(&stage.argv, &result))?
            );
        } else {
            println!("{}", serde_json::to_string(&result)?);
        }
        return Ok(if result.status == "passed" { 0 } else { 1 });
    }
    if command == "check" {
        let source_roots = if policy_path(&root).exists() {
            load(&root)?.source_roots
        } else {
            vec!["src".into(), "include".into()]
        };
        let check_args = args.get(pos + 1..).unwrap_or(&[]);
        if check_args.iter().any(|a| a == "--json") {
            let plain: Vec<String> = check_args
                .iter()
                .filter(|a| a.as_str() != "--json")
                .cloned()
                .collect();
            let (result, code) = json_modes::check(&root, &plain)?;
            println!("{}", serde_json::to_string(&result)?);
            return Ok(code);
        }
        return extensions::check(&root, check_args, &source_roots);
    }
    if command == "hook" && !policy_path(&root).exists() {
        if env::var_os("HARNESS_REQUIRED").is_some() {
            // Routing needs the policy: a missing file gates tool calls as an invalid one does.
            // Under the word `event` the input names the event, and only the client adapter
            // reads the input: it answers a tool call the same way and every other event
            // through `missing_policy_notice`.
            let word = args.get(pos + 1).map(String::as_str).unwrap_or("");
            if matches!(word, "pre-tool" | "event") {
                return degraded(&root, word, "the policy file is missing");
            }
            return missing_policy_notice(&root, word);
        }
        return Ok(0);
    }
    let c = match load(&root) {
        Ok(c) => c,
        // A broken policy must stay repairable: report it through the hook protocol instead of
        // failing every lifecycle event and locking out the edit that would fix it.
        Err(error) if command == "hook" => {
            return degraded(
                &root,
                args.get(pos + 1).map(String::as_str).unwrap_or(""),
                &error.to_string(),
            );
        }
        Err(error) => return Err(error),
    };
    if command == "iterate" && args[pos + 1..].iter().any(|a| a == "--json") {
        // The child records the activity receipt for the iteration itself.
        let plain: Vec<String> = args[pos + 1..]
            .iter()
            .filter(|a| a.as_str() != "--json")
            .cloned()
            .collect();
        let (result, code) = json_modes::iterate(&root, &plain)?;
        println!("{}", serde_json::to_string(&result)?);
        return Ok(code);
    }
    operations::activity(&root, command, "invoked")?;
    if command == "usage-report" {
        let paths = args[pos + 1..]
            .windows(2)
            .filter(|w| w[0] == "--input")
            .map(|w| w[1].clone())
            .collect::<Vec<_>>();
        if paths.is_empty() {
            return Err("usage-report requires --input FILE (repeatable)".into());
        }
        return telemetry::report(&paths);
    }
    if command == "iterate" {
        return extensions::iterate(&root, &c, &args[pos + 1..]);
    }
    if command == "timings" {
        return jobs::timings(&root, &args[pos + 1..]);
    }
    if command == "prune" {
        return retention::prune(&root, &args[pos + 1..]);
    }
    if command == "job" {
        return jobs::inspect(&root, &args[pos + 1..]);
    }
    if command == "task-verify"
        && args.iter().any(|a| a == "--json")
        && !args.iter().any(|a| a == "--detach")
    {
        return Err("task-verify --json requires --detach; foreground task-verify retains stage output plus a summary".into());
    }
    if command == "task-verify" {
        if args[pos + 1..].iter().any(|a| a == "--detach") {
            return jobs::start(&root, &args);
        }
        if env::var_os("HARNESS_TASK_JOB_ID").is_some() {
            return timed(&root, command, &args[pos + 1..], |rest| {
                jobs::worker(&root, &c, rest)
            });
        }
    }

    let rest = args.get(pos + 1..).unwrap_or(&[]);
    if command == "task-open" {
        return timed(&root, command, rest, |rest| task::open(&root, &c, rest));
    }
    if matches!(
        command,
        "self-check" | "complete" | "activity" | "progress" | "compare" | "cost-report"
    ) {
        return timed(&root, command, rest, |rest| {
            operations::dispatch(&root, &c, command, rest)
        });
    }
    if matches!(
        command,
        "task-init"
            | "task-approve"
            | "task-red"
            | "task-deviation"
            | "task-attempt"
            | "task-retro"
            | "task-verify"
            | "task-brief"
            | "task-review"
            | "task-archive"
            | "task-outcome"
            | "task-stats"
    ) {
        return timed(&root, command, rest, |rest| {
            task::operate(&root, &c, command, rest)
        });
    }
    if matches!(command, "restore" | "checkpoint") {
        return safeguard::operate(&root, &c, command, args.get(pos + 1..).unwrap_or(&[]));
    }
    if matches!(command, "task-assess" | "task-plan" | "task-status") {
        return timed(&root, command, rest, |rest| {
            task::dispatch(&root, &c, command, rest)
        });
    }
    let profile = value(&args, "--profile").unwrap_or_else(|| c.completion_profile.clone());
    match command {
        "doctor" => {
            let has = |f: &str| args.iter().any(|s| s == f);
            if has("--tools") || has("--fix") {
                // The shared CLI's own tools are reported for every repository; a missing one
                // makes the verdict 2 unless the run is an install attempt (the repository recipe installs; the
                // shared CLI only reports).
                let shared = tool_checks::statuses(&root);
                let shared_missing = !has("--fix") && shared.iter().any(|t| !t.ok);
                let combine = |code: i32| if code == 0 && shared_missing { 2 } else { code };
                let json = has("--json");
                let hooks = hooks_reports(&root);
                if !json {
                    tool_checks::print_report(&shared);
                    print_hooks(&hooks);
                }
                if let Some(repo) =
                    extensions::repository().filter(|repo| repo.handles("doctor", &args[pos + 1..]))
                {
                    if json {
                        let (code, report) = repo.doctor_report(&root, &args[pos + 1..])?;
                        let Some(mut report) = report else {
                            return hooks_exit(&root, &args, &hooks, json, combine(code));
                        };
                        if let Some(tools) = report["tools"].as_array_mut() {
                            tools.extend(tool_checks::json_entries(&shared));
                        }
                        if shared_missing {
                            report["ready"] = json!(false);
                        }
                        report["hooks"] = json!(hooks.iter().map(hooks_json).collect::<Vec<_>>());
                        println!("{}", serde_json::to_string(&report)?);
                        return hooks_exit(&root, &args, &hooks, json, combine(code));
                    }
                    let code = repo.doctor_tools(&root, &args[pos + 1..])?;
                    return hooks_exit(&root, &args, &hooks, json, combine(code));
                }
                if has("--fix") {
                    return Err("Tool installation requires an explicit repository recipe; doctor --tools reports selected prerequisites.".into());
                }
                let code = doctor(&root, &c, &profile)?;
                let code = if json { code } else { combine(code) };
                return hooks_exit(&root, &args, &hooks, json, code);
            }
            return doctor(&root, &c, &profile);
        }
        "plan" | "inspect" => {
            if command == "inspect" {
                if let Some(section) = value(&args, "--section") {
                    let result = match section.as_str() {
                        "tasks" => {
                            let suppliers = discovery::coverage_suppliers(&c)?;
                            let unsupplied: BTreeSet<String> =
                                discovery::unsupplied_required_labels(&c, &suppliers)
                                    .into_iter()
                                    .map(|(_, label)| label)
                                    .collect();
                            json!({"schema_version":1,"kind":"task_policy","completion_profile":c.completion_profile,"task_types":c.task_types,"coverage_suppliers":suppliers,"unsupplied_labels":unsupplied})
                        }
                        "reviews" => {
                            json!({"schema_version":1,"kind":"review_policy","roles":c.review_roles,"require_provenance":c.require_review_provenance,"note":"Required scopes belong to the selected task kind and contract."})
                        }
                        "tools" => {
                            json!({"schema_version":1,"kind":"tool_policy","aliases":c.adapter_tools,"fingerprint_tools":c.fingerprint_tools,"repository":extensions::repository().map(|r|r.capabilities())})
                        }
                        "roles" => {
                            let h = &c.hooks;
                            json!({"schema_version":1,"kind":"role_policy","control_paths":h.control_paths,"control_editing_roles":h.control_editing_roles,"editing_roles":h.editing_roles,"test_editing_roles":h.test_editing_roles,"read_only_roles":h.read_only_roles,"protected_prefixes":h.protected_prefixes,"protected_suffixes":h.protected_suffixes,"protected_names":h.protected_names,"unprotected_prefixes":h.unprotected_prefixes,"note":"An empty role is the main conversation. A path under control_paths is edited only by control_editing_roles. Other protected SDK paths are edited by editing_roles; test_editing_roles add test files. read_only_roles edit nothing."})
                        }
                        "profiles" => {
                            discovery::plan(&c, &profile, args.iter().any(|s| s == "--all"), false)?
                        }
                        _ => {
                            return Err(
                                "unknown inspect section; choose profiles, tasks, reviews, tools or roles"
                                    .into(),
                            )
                        }
                    };
                    println!("{}", serde_json::to_string(&result)?);
                    return Ok(0);
                }
            }
            let mut result = discovery::plan(
                &c,
                &profile,
                args.iter().any(|s| s == "--all"),
                args.iter().any(|s| s == "--details"),
            )?;
            if args.iter().any(|s| s == "--summary") {
                if let Some(profiles) = result["profiles"].as_object_mut() {
                    for (name, value) in profiles.iter_mut() {
                        *value = json!({"description":value["info"]["description"],"coverage":value["coverage"],"run_mode":value["run_mode"],"stage_count":value["stages"].as_array().map(|a|a.len()),"iterable":value["iterable"],"details_argv":["plan","--profile",name,"--details","--json"]});
                    }
                }
            }
            println!("{}", serde_json::to_string_pretty(&result)?);
        }
        "recommend" => {
            let base = base_commit(&root, value(&args, "--since").as_deref())?;
            let staged = args.iter().any(|s| s == "--staged");
            let files = changed(&root, Some(&base), staged)?;
            let intents: Vec<String> = args
                .windows(2)
                .filter(|w| w[0] == "--intent")
                .map(|w| w[1].clone())
                .collect();
            println!(
                "{}",
                serde_json::to_string_pretty(&discovery::recommend(
                    &c, &files, &intents, &base, staged
                )?)?
            );
        }
        "verify" => {
            let jobs = match value(&args, "--jobs") {
                Some(v) => v.parse::<usize>()?,
                None => default_jobs(),
            };
            if jobs == 0 || jobs > 64 {
                return Err("jobs must be 1..64".into());
            }
            // The run id of a detached child is consumed here and removed, so stages never see it.
            let detached_run = env::var(DETACHED_RUN_ENV).ok().filter(|s| !s.is_empty());
            env::remove_var(DETACHED_RUN_ENV);
            if let Some(id) = &detached_run {
                if !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
                    return Err("invalid detached run id".into());
                }
            }
            if args.iter().skip(pos + 1).any(|s| s == "--detach") && detached_run.is_none() {
                return detach(&root, &c, &profile, &args);
            }
            if detached_run.is_none()
                && c.profile_info
                    .get(&profile)
                    .and_then(|i| i.run_mode.as_deref())
                    == Some("detach")
            {
                // Advisory only: the run still proceeds in the foreground.
                eprintln!(
                    "NOTICE: profile {profile} has run_mode=detach; rerun with --detach (running in the foreground now)"
                );
            }
            let result = verify(
                &root,
                &c,
                &profile,
                VerifyOptions {
                    since: value(&args, "--since").as_deref(),
                    staged: args.iter().any(|s| s == "--staged"),
                    jobs,
                    json_output: args.iter().any(|s| s == "--json"),
                    clean: args.iter().any(|s| s == "--clean"),
                    tests: value(&args, "--tests"),
                    run_id: detached_run.clone(),
                },
            );
            if let (Some(id), Err(error)) = (&detached_run, &result) {
                // A detached run that could not start must not leave a snapshot that reads as
                // running: waiters would block until the owner check, not see the reason.
                write_json(
                    &crate::state::directory(&root)
                        .join("runs")
                        .join(id)
                        .join("progress.json"),
                    &json!({"run_id":id,"profile":profile,"owner_pid":std::process::id(),"status":"failed","error":error.to_string(),"finished_stages":0,"total_stages":0,"stages":[]}),
                )?;
            }
            return result;
        }
        "status" => {
            let matched = fresh_record(
                &root,
                &c,
                &profile,
                value(&args, "--since").as_deref(),
                args.iter().any(|s| s == "--staged"),
            )?;
            let ok = matched.is_some();
            let profile_last_run = profile_last_run(&root, &profile)
                .map(|(run_id, status)| json!({"run_id":run_id,"status":status}));
            println!(
                "{}",
                json!({"profile":profile,"fresh":ok,"matched_run":matched.as_ref().map(|r|&r.run_id),"base_commit":matched.as_ref().map(|r|&r.base_commit),"last_run":latest(&root).ok().map(|r|r.run_id),"profile_last_run":profile_last_run})
            );
            return Ok(if ok { 0 } else { 1 });
        }
        "hook" => {
            return hook(
                &root,
                &c,
                args.get(pos + 1).map(String::as_str).unwrap_or(""),
            )
        }
        "explain" => {
            let id = args.get(pos + 1).ok_or_else(|| {
                blocked::Blocked::new(
                    "missing_run_id",
                    "explain requires a run id; `status --profile P --json` reports profile_last_run",
                )
                .next(["status", "--json"])
            })?;
            if !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
                return Err("invalid run id".into());
            }
            let run = crate::state::directory(&root).join("runs").join(id);
            let record: Record = serde_json::from_slice(&fs::read(run.join("verify.json"))?)?;
            let stage = value(&args, "--stage");
            let offset = value(&args, "--offset")
                .unwrap_or_else(|| "0".into())
                .parse::<usize>()?;
            let limit = value(&args, "--limit")
                .unwrap_or_else(|| "80".into())
                .parse::<usize>()?
                .min(500);
            let tail = match value(&args, "--tail") {
                Some(n) => {
                    if value(&args, "--offset").is_some() {
                        return Err("--tail and --offset are mutually exclusive".into());
                    }
                    Some(n.parse::<usize>()?.min(500))
                }
                None => None,
            };
            if args.iter().any(|s| s == "--json") {
                let mut stages = vec![];
                for s in record
                    .stages
                    .iter()
                    .filter(|s| stage.as_ref().is_none_or(|id| id == &s.id))
                {
                    let logs:Vec<Value>=[("stderr",&s.stderr),("stdout",&s.stdout)].iter().filter(|(_,p)|!p.is_empty()).map(|(stream,path)| {
                        let text=std::fs::read_to_string(path).unwrap_or_default();
                        let (start,count)=log_window(text.lines().count(),offset,limit,tail);
                        json!({"stream":stream,"path":path,"offset":start,"limit":count,"lines":text.lines().skip(start).take(count).collect::<Vec<_>>(),"more":text.lines().count()>start+count,"total_lines":text.lines().count(),"tail":tail.is_some()})
                    }).collect();
                    stages.push(json!({"id":s.id,"status":s.status,"exit_code":s.exit_code,"diagnostics":s.diagnostics,"logs":logs}));
                }
                if stage.is_some() && stages.is_empty() {
                    return Err("unknown stage for run".into());
                }
                println!(
                    "{}",
                    serde_json::to_string(
                        &json!({"schema_version":1,"run_id":id,"status":record.status,"stale_binary":record.stale_binary,"stages":stages})
                    )?
                );
                return Ok(0);
            }
            if record.stale_binary {
                println!("stale_binary: true (run used a harness binary older than the sources; not current evidence)");
            }
            for s in &record.stages {
                if stage.as_ref().is_none_or(|x| x == &s.id) {
                    println!("{} {}", s.id, s.status);
                    // Parsed failures first: the cause is usually there, not in the first log lines.
                    for line in &s.diagnostics {
                        println!("diagnostic: {line}");
                    }
                    for path in [&s.stderr, &s.stdout] {
                        if path.is_empty() {
                            continue;
                        }
                        println!("{path}");
                        let text = fs::read_to_string(path)?;
                        let (start, count) = log_window(text.lines().count(), offset, limit, tail);
                        for line in text.lines().skip(start).take(count) {
                            println!("{line}");
                        }
                    }
                }
            }
        }
        "review-pack" => {
            if !fresh(
                &root,
                &c,
                &profile,
                value(&args, "--since").as_deref(),
                args.iter().any(|s| s == "--staged"),
            )? {
                return Err("review requires fresh passing verification".into());
            }
            let r = fresh_record(
                &root,
                &c,
                &profile,
                value(&args, "--since").as_deref(),
                args.iter().any(|s| s == "--staged"),
            )?
            .ok_or("no current verification")?;
            let manifest = json!({"run_id":r.run_id,"source_fingerprint":r.fingerprint,"base_commit":r.base_commit,"staged":r.staged,"changed":r.changed,"verification":r.stages,"references":["docs/engineering/README.md"],"instruction":"Inspect changed code and required surrounding contracts. This manifest does not limit read access."});
            let path = crate::state::directory(&root)
                .join("runs")
                .join(&r.run_id)
                .join("review-pack.json");
            write_json(&path, &manifest)?;
            println!(
                "{}",
                json!({"schema_version":1,"written":path,"run_id":r.run_id})
            );
        }
        "review-record" => {
            if !fresh(
                &root,
                &c,
                &profile,
                value(&args, "--since").as_deref(),
                args.iter().any(|s| s == "--staged"),
            )? {
                return Err("review requires fresh passing verification".into());
            }
            let path = value(&args, "--input").ok_or("missing --input")?;
            let review_value: Value = serde_json::from_slice(&fs::read(path)?)?;
            let r = fresh_record(
                &root,
                &c,
                &profile,
                value(&args, "--since").as_deref(),
                args.iter().any(|s| s == "--staged"),
            )?
            .ok_or("no current verification")?;
            validate_review(&review_value, &c, &r)?;
            let path = crate::state::directory(&root)
                .join("runs")
                .join(&r.run_id)
                .join("review.json");
            write_json(&path, &review_value)?;
            println!(
                "{}",
                json!({"schema_version":1,"written":path,"run_id":r.run_id})
            );
        }
        "review-status" => {
            let r = fresh_record(
                &root,
                &c,
                &profile,
                value(&args, "--since").as_deref(),
                args.iter().any(|s| s == "--staged"),
            )?
            .ok_or("no current verification")?;
            let path = crate::state::directory(&root)
                .join("runs")
                .join(&r.run_id)
                .join("review.json");
            let review: Value = serde_json::from_slice(&fs::read(path)?)?;
            validate_review(&review, &c, &r)?;
            let ok = fresh(
                &root,
                &c,
                &profile,
                value(&args, "--since").as_deref(),
                args.iter().any(|s| s == "--staged"),
            )? && review["source_fingerprint"] == r.fingerprint
                && review["run_id"] == r.run_id
                && review["status"] == "APPROVED";
            println!("{}", json!({"current_approval":ok,"review":review}));
            return Ok(if ok { 0 } else { 1 });
        }
        _ => return Err(format!("unknown command {command}").into()),
    }
    Ok(0)
}

/// One client's hooks file as `doctor` sees it: client, file, report.
type HookItem = (&'static str, &'static str, extensions::HooksReport);

/// The report of every project hooks file, sorted by client name, whatever the active client is.
fn hooks_reports(root: &Path) -> Vec<HookItem> {
    let mut items: Vec<HookItem> = extensions::hooks_setups()
        .iter()
        .map(|setup| {
            let report = setup.report(root).unwrap_or(extensions::HooksReport {
                state: "unreadable",
                missing: vec![],
            });
            (setup.client(), setup.file(), report)
        })
        .collect();
    items.sort_by_key(|item| item.0);
    items
}

fn hooks_json(item: &HookItem) -> Value {
    json!({"client": item.0, "path": item.1, "state": item.2.state, "missing": item.2.missing})
}

fn print_hooks(hooks: &[HookItem]) {
    for (client, file, report) in hooks {
        if report.missing.is_empty() {
            println!(
                "hooks: {client} {file} {}, all events registered",
                report.state
            );
        } else {
            println!(
                "hooks: {client} {file} {}, missing: {}",
                report.state,
                report.missing.join(", ")
            );
        }
    }
}

/// With `--fix`, add the missing hook events to the project hooks files after the same
/// confirmation as the tool installation; return the exit code that includes the outcome.
fn hooks_exit(
    root: &Path,
    args: &[String],
    hooks: &[HookItem],
    json: bool,
    code: i32,
) -> Result<i32> {
    if !args.iter().any(|a| a == "--fix") {
        return Ok(code);
    }
    let todo: Vec<&HookItem> = hooks
        .iter()
        .filter(|(_, _, report)| report.state != "readable" || !report.missing.is_empty())
        .collect();
    if todo.is_empty() {
        return Ok(code);
    }
    if !args.iter().any(|a| a == "--yes" || a == "-y") {
        use std::io::{BufRead, IsTerminal, Write};
        if !std::io::stdin().is_terminal() {
            println!("doctor --fix: refusing in a non-interactive session without --yes.");
            return Ok(code.max(1));
        }
        print!("Add the missing hook entries to the project hooks files? [y/N] ");
        std::io::stdout().flush()?;
        let mut answer = String::new();
        std::io::stdin().lock().read_line(&mut answer)?;
        if !matches!(answer.trim(), "y" | "Y" | "yes") {
            println!("doctor --fix: cancelled.");
            return Ok(code.max(1));
        }
    }
    let mut result = code;
    for setup in extensions::hooks_setups() {
        if !todo.iter().any(|(client, _, _)| *client == setup.client()) {
            continue;
        }
        let lines: Vec<String> = match setup.repair(root) {
            Ok(added) => added
                .iter()
                .map(|event| format!("doctor --fix: added {event} to {}", setup.file()))
                .collect(),
            Err(error) => {
                result = result.max(1);
                vec![format!(
                    "doctor --fix: {} is not readable; left unchanged ({error})",
                    setup.file()
                )]
            }
        };
        for line in lines {
            if json {
                eprintln!("{line}");
            } else {
                println!("{line}");
            }
        }
    }
    Ok(result)
}

/// Display the repository wrapper when it explicitly identifies itself; otherwise use `harness`.
/// This affects printed guidance only. Workers always re-enter the current executable.
pub fn launcher_label() -> &'static str {
    if std::env::var("HARNESS_LAUNCHER").as_deref() == Ok("tools/harness.sh") {
        "bash tools/harness.sh"
    } else {
        "harness"
    }
}
