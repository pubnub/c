//! Locked verification scheduling and prerequisite diagnostics.
//!
//! Private runner implementation; invoked by CLI dispatch rather than a public library API.

use super::*;

/// Requested verification scope, parallelism, output mode and cleanup policy.
pub struct VerifyOptions<'a> {
    pub since: Option<&'a str>,
    pub staged: bool,
    pub jobs: usize,
    pub json_output: bool,
    pub clean: bool,
    /// ctest name regex for a focused run; such a run is not completion evidence.
    pub tests: Option<String>,
    /// Run id chosen by `verify --detach`, whose run directory already exists.
    pub run_id: Option<String>,
}
/// Environment variable through which `verify --detach` hands its run id to the detached child.
/// Only the `verify` command reads it (and removes it at once); hooks and task helpers never do.
pub const DETACHED_RUN_ENV: &str = "HARNESS_DETACHED_RUN";
/// New run id from the clock and the creating process.
pub fn new_run_id() -> Result<String> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    Ok(format!("run-{now}-{}", std::process::id()))
}
/// Start `verify` as a detached child and return at once with its run id and directory.
///
/// The child is a new session (it survives the caller, a terminal hangup and the end of the tool
/// call that started it), reads no input and writes its console output into the run directory. It
/// uses the run directory created here, so `progress --wait RUN` and orphan detection (a dead
/// `owner_pid` on a `running` snapshot) work as for a foreground run.
///
/// # Parameters
/// - `root`: Repository root used to resolve paths and execute commands.
/// - `c`: Loaded repository policy.
/// - `profile`: Configured profile name.
/// - `args`: The complete command line as typed (global options, `verify`, `--detach`).
#[cfg(unix)]
pub fn detach(root: &Path, c: &Config, profile: &str, args: &[String]) -> Result<i32> {
    use std::os::unix::process::CommandExt;
    use std::process::Stdio;
    select(c, profile)?;
    fs::create_dir_all(crate::state::directory(root).join("runs"))?;
    // Inherit the locked open-file description, closing the check/spawn race.
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(crate::state::directory(root).join("verify.lock"))?;
    lock.try_lock_exclusive()
        .map_err(|_| "another verification owns this repository; wait for its record")?;
    use std::os::fd::AsRawFd;
    let fd = lock.as_raw_fd();
    // SAFETY: fd belongs to lock and remains open until spawn completes.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, 0) } < 0 {
        return Err(io::Error::last_os_error().into());
    }
    let run_id = new_run_id()?;
    let run = crate::state::directory(root).join("runs").join(&run_id);
    fs::create_dir(&run)?;
    let offset = if args.first().is_some_and(|a| a == "--root") {
        2
    } else {
        0
    };
    let child_args: Vec<&String> = args[offset..].iter().filter(|a| *a != "--detach").collect();
    let mut command = std::process::Command::new(env::current_exe()?);
    command
        .arg("--root")
        .arg(root)
        .arg("--config")
        .arg(policy_path(root))
        .args(child_args)
        .current_dir(root)
        .env(DETACHED_RUN_ENV, &run_id)
        .env("HARNESS_VERIFY_LOCK_FD", fd.to_string())
        .env_remove("HARNESS_INHERIT_PROCESS_GROUP")
        .stdin(Stdio::null())
        .stdout(private_log(&run.join("detached.stdout.log"))?)
        .stderr(private_log(&run.join("detached.stderr.log"))?);
    // SAFETY: `setsid` is async-signal-safe and the closure touches no Rust state; it detaches the
    // child from the caller's session and controlling terminal.
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = command.spawn()?;
    // Make the run visible to `progress --wait` before the child's first snapshot. Hard-linking a
    // complete file is atomic and never replaces the child's own progress.json.
    let initial = run.join("progress.init.tmp");
    write_json(
        &initial,
        &json!({"run_id":run_id,"profile":profile,"owner_pid":child.id(),"owner_context":process::owner_context(),"updated_unix_ms":SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis(),"status":"running","finished_stages":0,"total_stages":0,"stages":[],"note":"Detached run starting."}),
    )?;
    let _ = fs::hard_link(&initial, run.join("progress.json"));
    let _ = fs::remove_file(&initial);
    fs::write(crate::state::directory(root).join("current.tmp"), &run_id)?;
    fs::rename(
        crate::state::directory(root).join("current.tmp"),
        crate::state::directory(root).join("current"),
    )?;
    if args.iter().any(|a| a == "--json") {
        println!(
            "{}",
            json!({"schema_version":1,"kind":"run_started","run_id":run_id,"profile":profile,"directory":run,"verification_complete":false,"next_argv":["progress","--wait",run_id,"--json"]})
        );
    } else {
        println!(
            "DETACHED run={run_id} dir={}\nnext: {launcher} progress --wait {run_id}",
            run.display(),
            launcher = crate::cli::launcher_label()
        );
    }
    Ok(0)
}
/// Create a detached-run console log readable only by the owner (mode 0600).
///
/// # Parameters
/// - `path`: Log file inside the run directory.
#[cfg(unix)]
fn private_log(path: &Path) -> Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    Ok(OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?)
}
/// `verify --detach` needs POSIX sessions; other platforms run `verify` in the foreground.
#[cfg(not(unix))]
pub fn detach(_: &Path, _: &Config, _: &str, _: &[String]) -> Result<i32> {
    Err("verify --detach is supported on Unix only; run verify in the foreground".into())
}
/// Lock the checkout, expand dependencies, execute stages and write source-bound verification evidence. Changed inputs during execution mark the run stale.
///
/// # Parameters
/// - `root`: Repository root used to resolve paths and execute commands.
/// - `c`: Loaded repository policy.
/// - `profile`: Configured profile name.
/// - `options`: Execution options including scope, job budget, cleanup and output mode.
pub fn verify(root: &Path, c: &Config, profile: &str, options: VerifyOptions<'_>) -> Result<i32> {
    let wall_start = std::time::Instant::now();
    let VerifyOptions {
        since,
        staged,
        jobs,
        json_output,
        clean,
        tests,
        run_id: detached_run,
    } = options;
    // A focused run must not satisfy a profile: record it under a distinct profile name and
    // withhold stage coverage.
    let focused = tests.is_some();
    let recorded_profile = if focused {
        format!("{profile}+tests-filter")
    } else {
        profile.to_string()
    };
    fs::create_dir_all(crate::state::directory(root).join("runs"))?;
    #[cfg(unix)]
    let inherited = env::var("HARNESS_VERIFY_LOCK_FD").ok();
    env::remove_var("HARNESS_VERIFY_LOCK_FD");
    #[cfg(unix)]
    let lock = if let Some(fd) = inherited.filter(|_| detached_run.is_some()) {
        use std::os::{fd::FromRawFd, unix::fs::MetadataExt};
        let fd: i32 = fd.parse()?;
        if fd < 3 {
            return Err("invalid inherited verification lock".into());
        }
        // SAFETY: only the detached child consumes this inherited descriptor, once.
        let file = unsafe { File::from_raw_fd(fd) };
        let expected = fs::metadata(crate::state::directory(root).join("verify.lock"))?;
        let actual = file.metadata()?;
        if expected.dev() != actual.dev() || expected.ino() != actual.ino() {
            return Err("inherited lock does not belong to this checkout".into());
        }
        file
    } else {
        OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(crate::state::directory(root).join("verify.lock"))?
    };
    #[cfg(not(unix))]
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(crate::state::directory(root).join("verify.lock"))?;
    lock.try_lock_exclusive()
        .map_err(|_| "another verification owns this repository; wait for its record")?;
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        if unsafe { libc::fcntl(lock.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error().into());
        }
    }
    let selected = select(c, profile)?;
    if focused
        && !selected
            .iter()
            .any(|id| extensions::focused(&c.stages[id], tests.as_deref().unwrap()).is_some())
    {
        return Err(format!("profile {profile} has no registered test stage for --tests").into());
    }
    let base = base_commit(root, since)?;
    if clean {
        for dir in &c.owned_build_dirs {
            if !selected.iter().any(|id| {
                c.stages[id].argv.iter().any(|s| s == dir)
                    || extensions::owns_directory(&c.stages[id], dir)
            }) {
                continue;
            }
            let rel = Path::new(dir);
            if rel
                .components()
                .any(|x| !matches!(x, std::path::Component::Normal(_)))
                || rel.components().count() < 2
            {
                return Err("owned build directories must be relative nested paths".into());
            }
            let mut walk = root.to_path_buf();
            for part in rel.components() {
                walk.push(part.as_os_str());
                if fs::symlink_metadata(&walk).is_ok_and(|m| m.file_type().is_symlink()) {
                    return Err("refusing clean through a symlink".into());
                }
            }
            if walk.exists() {
                fs::remove_dir_all(walk)?;
            }
        }
    }
    let run_id = match detached_run {
        Some(id) => id,
        None => new_run_id()?,
    };
    let run = crate::state::directory(root).join("runs").join(&run_id);
    fs::create_dir_all(&run)?;
    let changed = changed(root, Some(&base), staged)?;
    write_json(&run.join("changed.json"), &changed)?;
    let tree_before = crate::evidence::tree_state(root)?;
    let before = fingerprint(root, c)?;
    let mut done: BTreeMap<String, StageResult> = BTreeMap::new();
    fs::write(crate::state::directory(root).join("current.tmp"), &run_id)?;
    fs::rename(
        crate::state::directory(root).join("current.tmp"),
        crate::state::directory(root).join("current"),
    )?;
    operations::progress(
        &run,
        &run_id,
        &recorded_profile,
        &selected,
        &done,
        &[],
        "running",
    )?;
    while done.len() < selected.len() {
        let ready: Vec<_> = selected
            .iter()
            .filter(|id| !done.contains_key(*id))
            .filter(|id| c.stages[*id].needs.iter().all(|dep| done.contains_key(dep)))
            .cloned()
            .collect();
        if ready.is_empty() {
            return Err("cannot schedule stage graph".into());
        }
        // Each batch is bounded; independent checks proceed after another lane fails. The policy
        // sets the bound (1 to 8, checked by the schema); clamp it again for an unchecked policy.
        let max_parallel = c.max_parallel_stages.clamp(1, 8);
        for batch in ready.chunks(jobs.clamp(1, max_parallel)).take(1) {
            operations::progress(
                &run,
                &run_id,
                &recorded_profile,
                &selected,
                &done,
                batch,
                "running",
            )?;
            // Only stages whose command takes `{jobs}` share the budget; the batch is never
            // larger than `jobs`, so the shares handed out stay within it.
            let takers = batch.iter().filter(|id| takes_jobs(&c.stages[*id])).count();
            let stage_jobs = (jobs / takers.max(1)).max(1);
            let results = std::thread::scope(|scope| {
                let mut handles = vec![];
                for id in batch {
                    let stage = &c.stages[id];
                    let blocked = stage.needs.iter().any(|dep| !done[dep].non_failing());
                    let run = &run;
                    let base = &base;
                    let tests = tests.as_deref();
                    handles.push(scope.spawn(move || {
                        if blocked || process::CANCELLED.load(Ordering::SeqCst) {
                            StageResult {
                                id: id.clone(),
                                status: if blocked { "blocked" } else { "cancelled" }.into(),
                                exit_code: None,
                                seconds: 0.0,
                                stdout: String::new(),
                                stderr: String::new(),
                                diagnostics: vec!["dependency failed or run cancelled".into()],
                                diagnostic_summary: Default::default(),
                                coverage: vec![],
                                details: json!({}),
                            }
                        } else {
                            let mut configured = stage.clone();
                            configured.env.insert("HARNESS_BASE".into(), base.clone());
                            if let Some(regex) = tests {
                                configured.env.insert("HARNESS_FOCUSED".into(), "1".into());
                                if let Some(filtered) = extensions::focused(&configured, regex) {
                                    match filtered {
                                        Ok(s) => configured = s,
                                        Err(e) => {
                                            configured.argv = vec![
                                                "__invalid_focused_request__".into(),
                                                e.to_string(),
                                            ];
                                        }
                                    }
                                }
                                configured.coverage.clear();
                            }
                            process::run_stamped(id, &configured, root, run, stage_jobs)
                        }
                    }));
                }
                handles
                    .into_iter()
                    .map(|h| h.join().expect("worker panicked"))
                    .collect::<Vec<_>>()
            });
            for result in results {
                if !json_output {
                    println!(
                        "{} {} {:.2}s",
                        result.status.to_uppercase(),
                        result.id,
                        result.seconds
                    );
                    if !result.non_failing() {
                        for line in &result.diagnostics {
                            println!("  {line}");
                        }
                        if !result.stderr.is_empty() {
                            println!("  logs: {} / {}", result.stdout, result.stderr);
                        }
                    }
                }
                if !json_output {
                    // A skipped stage analysed nothing and carries no coverage; give the reason.
                    if result.status == crate::model::NOT_APPLICABLE {
                        println!(
                            "  NOT_APPLICABLE {}",
                            result.details["reason"].as_str().unwrap_or("stage skipped")
                        );
                    }
                    if let Some(missing) = result.details["not_covered"].as_array() {
                        for path in missing {
                            println!("  NOT_COVERED {}", path.as_str().unwrap_or("unknown input"));
                        }
                    }
                }
                done.insert(result.id.clone(), result);
                operations::progress(
                    &run,
                    &run_id,
                    &recorded_profile,
                    &selected,
                    &done,
                    &[],
                    "running",
                )?;
            }
        }
    }
    let after = fingerprint(root, c)?;
    let tree_after = crate::evidence::tree_state(root)?;
    let status = if before != after {
        "stale"
    } else if done.values().all(|r| r.non_failing()) {
        "passed"
    } else if done.values().any(|r| r.status == "cancelled") {
        "cancelled"
    } else {
        "failed"
    };
    let record = Record {
        version: 1,
        run_id: run_id.clone(),
        profile: recorded_profile.clone(),
        base_commit: base,
        staged,
        fingerprint: before,
        after_fingerprint: after,
        tree_before,
        tree_after,
        status: status.into(),
        changed,
        stages: done.into_values().collect(),
        stale_binary: std::env::var("HARNESS_STALE_BINARY").as_deref() == Ok("1"),
        client: crate::extensions::client().name().to_string(),
    };
    // Everything a reader of a finished run needs is written before the run reads as finished:
    // `progress --wait` returns on the final snapshot, and `task-brief` dates the run's end from
    // `timing.json`.
    write_json(
        &run.join("timing.json"),
        &json!({"wall_seconds":wall_start.elapsed().as_secs_f64(),"run_id":run_id}),
    )?;
    write_json(&run.join("verify.json"), &record)?;
    let done = record
        .stages
        .iter()
        .map(|s| (s.id.clone(), s.clone()))
        .collect();
    operations::progress(
        &run,
        &run_id,
        &recorded_profile,
        &selected,
        &done,
        &[],
        status,
    )?;
    operations::activity(root, "verify", status)?;
    fs::write(crate::state::directory(root).join("latest.tmp"), &run_id)?;
    fs::rename(
        crate::state::directory(root).join("latest.tmp"),
        crate::state::directory(root).join("latest"),
    )?;
    if !focused {
        note_profile_run(root, profile, &run_id);
    }
    if json_output {
        println!("{}", serde_json::to_string(&record)?);
    } else {
        println!(
            "{} profile={profile}; evidence={}",
            summary_status(status, &record.stages),
            crate::paths::shown(&run.join("verify.json")).display()
        );
    }
    Ok(if status == "passed" { 0 } else { 1 })
}
/// True when the stage's command takes a share of the job budget: its argv or one of its
/// environment values holds the `{jobs}` placeholder.
///
/// # Parameters
/// - `stage`: Stage as the policy declares it.
fn takes_jobs(stage: &crate::model::Stage) -> bool {
    stage
        .argv
        .iter()
        .chain(stage.env.values())
        .any(|s| s.contains("{jobs}"))
}
/// Render the profile verdict; a pass that skipped stages names how many were not applicable.
///
/// # Parameters
/// - `status`: Record status (`passed`, `failed`, ...).
/// - `stages`: Stage results of the record.
pub fn summary_status(status: &str, stages: &[crate::model::StageResult]) -> String {
    let skipped = stages
        .iter()
        .filter(|s| s.status == crate::model::NOT_APPLICABLE)
        .count();
    if status == "passed" && skipped > 0 {
        format!("PASSED ({} stages, {skipped} not applicable)", stages.len())
    } else {
        status.to_uppercase()
    }
}
/// Check whether a program path or a file with that name on PATH exists; this does not establish tool correctness.
///
/// # Parameters
/// - `program`: Executable name or explicit path.
pub fn tool_exists(program: &str) -> bool {
    let path = Path::new(program);
    if path.components().count() > 1 {
        return path.is_file();
    }
    env::split_paths(&env::var_os("PATH").unwrap_or_default()).any(|dir| {
        if dir.join(program).is_file() {
            return true;
        }
        cfg!(windows)
            && ["exe", "cmd", "bat"]
                .iter()
                .any(|ext| dir.join(format!("{program}.{ext}")).is_file())
    })
}
/// Print prerequisite readiness for a profile and return 0 when ready, otherwise 2; no verification evidence is created.
///
/// # Parameters
/// - `root`: Repository root used to resolve paths and execute commands.
/// - `c`: Loaded repository policy.
/// - `profile`: Configured profile name.
pub fn doctor(root: &Path, c: &Config, profile: &str) -> Result<i32> {
    let selected = select(c, profile)?;
    let mut checks: BTreeMap<String, bool> = BTreeMap::new();
    let mut details: BTreeMap<String, Value> = BTreeMap::new();
    for id in selected {
        let stage = &c.stages[&id];
        let program = process::expand(&stage.argv[0], root, &crate::state::directory(root), 1);
        checks.insert(format!("program:{program}"), tool_exists(&program));
        for key in &stage.require_env {
            checks.insert(
                format!("environment:{key}"),
                env::var(key).is_ok_and(|s| !s.is_empty()),
            );
        }
        extensions::prerequisites(root, stage, &mut checks, &mut details)?;
    }
    let ready = checks.values().all(|v| *v);
    println!(
        "{}",
        serde_json::to_string_pretty(
            &json!({"profile":profile,"ready":ready,"checks":checks,"resolved":details,"scope":"profile prerequisites; not verification evidence; an unselected check can be inapplicable to a particular diff"})
        )?
    );
    Ok(if ready { 0 } else { 2 })
}
