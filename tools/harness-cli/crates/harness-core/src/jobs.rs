//! Task-level background jobs and measured run timing summaries.
//! Job results reference verification records; they never replace task completion or reviews.
use crate::blocked::Blocked;
use crate::*;
use std::time::{Duration, Instant};

/// Validate an opaque job ID before resolving a private artifact path.
fn directory(root: &Path, id: &str) -> Result<PathBuf> {
    if !id.starts_with("job-") || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        return Err("invalid job ID".into());
    }
    Ok(crate::state::directory(root).join("jobs").join(id))
}
/// Read a job's atomic snapshot. No console output parsing is involved.
fn snapshot(root: &Path, id: &str) -> Result<Value> {
    Ok(serde_json::from_slice(&fs::read(
        directory(root, id)?.join("status.json"),
    )?)?)
}
/// Probe process existence, without claiming authenticated process identity.
#[cfg(unix)]
pub(crate) fn alive(pid: i64) -> bool {
    pid > 0
        && (unsafe { libc::kill(pid as i32, 0) } == 0
            || io::Error::last_os_error().raw_os_error() == Some(libc::EPERM))
}
#[cfg(not(any(unix, windows)))]
pub(crate) fn alive(_: i64) -> bool {
    true
}
/// Probe process existence on Windows through `tasklist`, which every Windows has: the standard
/// library cannot open another process. The full list is read (`tasklist /NH /FO CSV`), because
/// the filtered form answers "no match" with an information line in the system's language. A
/// process is gone only when the program exits 0 within [`TASKLIST_LIMIT`] and its output is a
/// non-empty list of well-formed rows none of which has the PID. Anything else (no
/// `%SystemRoot%\System32\tasklist.exe`, a start failure, a non-zero exit, a time-out, output
/// that is not such a list) counts as alive, the answer that never takes a running owner's
/// records away. The program is named by its full path, never looked up by name.
#[cfg(windows)]
pub(crate) fn alive(pid: i64) -> bool {
    use std::io::Read;
    use std::process::{Command, Stdio};
    if pid <= 0 {
        return false;
    }
    let Some(program) = std::env::var_os("SystemRoot")
        .map(|root| PathBuf::from(root).join("System32").join("tasklist.exe"))
        .filter(|program| program.is_file())
    else {
        return true;
    };
    let Ok(mut child) = Command::new(program)
        .args(["/NH", "/FO", "CSV"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return true;
    };
    let Some(mut stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return true;
    };
    // The list outgrows a pipe buffer, so it is read while the program runs.
    let reader = std::thread::spawn(move || {
        let mut text = Vec::new();
        stdout.read_to_end(&mut text).map(|_| text)
    });
    let deadline = Instant::now() + TASKLIST_LIMIT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return true;
            }
        }
    };
    let Ok(Ok(text)) = reader.join() else {
        return true;
    };
    !status.success() || listed(&String::from_utf8_lossy(&text), pid) != Some(false)
}

/// How long [`alive`] waits for `tasklist` on Windows before it gives up and answers alive. It
/// guards against a hang, not a slow answer: on a loaded machine starting any program can take
/// over ten seconds, and giving up then would leave a dead owner's records running.
#[cfg(windows)]
const TASKLIST_LIMIT: Duration = Duration::from_secs(30);

/// Whether the CSV rows of `tasklist /NH /FO CSV` list `pid`: `Some(true)` when a row has it as
/// its PID (second field), `Some(false)` when the text holds at least one row, every non-empty
/// line is a well-formed row (five quoted fields, a decimal PID) and none has the PID, `None` for
/// anything else: empty text, an information or warning line in any language, a broken row.
#[cfg(any(windows, test))]
fn listed(output: &str, pid: i64) -> Option<bool> {
    let wanted = pid.to_string();
    let mut rows = 0;
    let mut found = false;
    for line in output.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let fields = csv_row(line)?;
        let [_, row_pid, _, _, _] = fields.as_slice() else {
            return None;
        };
        if row_pid.is_empty() || !row_pid.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        rows += 1;
        found |= *row_pid == wanted;
    }
    (rows > 0).then_some(found)
}

/// The fields of one CSV line in which every field is quoted (`"a","b,c","d""e"`), or `None` when
/// the line is not of that form.
#[cfg(any(windows, test))]
fn csv_row(line: &str) -> Option<Vec<String>> {
    let mut fields = Vec::new();
    let mut chars = line.chars().peekable();
    loop {
        if chars.next() != Some('"') {
            return None;
        }
        let mut field = String::new();
        loop {
            match chars.next()? {
                '"' if chars.peek() == Some(&'"') => {
                    chars.next();
                    field.push('"');
                }
                '"' => break,
                c => field.push(c),
            }
        }
        fields.push(field);
        match chars.next() {
            None => return Some(fields),
            Some(',') => continue,
            Some(_) => return None,
        }
    }
}

/// Reserve one task job, detach it, and print its explicit wait command. Unix only.
/// The short launch lock serializes reservation creation; final job state permits subsequent jobs.
#[cfg(unix)]
pub fn start(root: &Path, args: &[String]) -> Result<i32> {
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};
    fs::create_dir_all(crate::state::directory(root).join("jobs"))?;
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(crate::state::directory(root).join("jobs/launch.lock"))?;
    lock.lock_exclusive()?;
    let active = crate::state::directory(root).join("jobs/active.json");
    if let Ok(bytes) = fs::read(&active) {
        let previous: Value = serde_json::from_slice(&bytes)?;
        let running = previous["job_id"].as_str().ok_or("invalid active job")?;
        let state = snapshot(root, running)?;
        if state["status"] == "running" && alive(previous["owner_pid"].as_i64().unwrap_or(0)) {
            return Err(Blocked::new(
                "job_running",
                format!("another task job is running: {running}"),
            )
            .detail("job_id", running)
            .next(["job", "wait", running])
            .into());
        }
    }
    let id = format!(
        "job-{}-{}",
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos(),
        std::process::id()
    );
    let dir = directory(root, &id)?;
    fs::create_dir(&dir)?;
    let active_task = fs::read(crate::state::directory(root).join("active-task.json"))?;
    let task_pointer: Value = serde_json::from_slice(&active_task)?;
    let plan_path = task_pointer["plan"]
        .as_str()
        .ok_or("active task has no plan")?;
    fs::write(dir.join("active-task.json"), &active_task)?;
    fs::write(dir.join("plan.json"), fs::read(plan_path)?)?;
    write_json(
        &dir.join("status.json"),
        &json!({"job_id":id,"status":"running","owner_pid":std::process::id(),"owner_context":process::owner_context(),"profiles":[],"note":"Starting"}),
    )?;
    let offset = if args.first().is_some_and(|a| a == "--root") {
        2
    } else {
        0
    };
    let argv: Vec<_> = args[offset..]
        .iter()
        .filter(|a| !matches!(a.as_str(), "--detach" | "--json"))
        .collect();
    let mut command = Command::new(env::current_exe()?);
    command
        .arg("--root")
        .arg(root)
        .arg("--config")
        .arg(policy_path(root))
        .args(argv)
        .current_dir(root)
        .env("HARNESS_TASK_JOB_ID", &id)
        .env_remove("HARNESS_INHERIT_PROCESS_GROUP")
        .stdin(Stdio::null())
        .stdout(File::create(dir.join("stdout.log"))?)
        .stderr(File::create(dir.join("stderr.log"))?);
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        });
    }
    let child = command.spawn()?;
    write_json(&active, &json!({"job_id":id,"owner_pid":child.id()}))?;
    // The child owns final status. Parent PID remains alive only during this launch; active.json
    // carries the child's PID so duplicate starts cannot sneak between profile verification locks.
    if args.iter().any(|a| a == "--json") {
        println!(
            "{}",
            json!({"schema_version":1,"kind":"job_started","job_id":id,"verification_complete":false,"next_argv":["job","wait",id]})
        );
    } else {
        println!(
            "STARTED job={id}\nnext: {launcher} job wait {id}",
            launcher = crate::cli::launcher_label()
        );
    }
    Ok(0)
}
#[cfg(not(unix))]
pub fn start(_: &Path, _: &[String]) -> Result<i32> {
    Err("task-verify --detach requires Unix; use foreground task-verify".into())
}

/// Execute a task job using the existing task evaluator and profile runner; always record failure.
pub fn worker(root: &Path, c: &Config, args: &[String]) -> Result<i32> {
    let id = env::var("HARNESS_TASK_JOB_ID")?;
    let dir = directory(root, &id)?;
    write_json(
        &dir.join("status.json"),
        &json!({"job_id":id,"status":"running","owner_pid":std::process::id(),"owner_context":process::owner_context(),"profiles":[]}),
    )?;
    let start = Instant::now();
    let result = (|| -> Result<i32> {
        let pinned = fs::read(dir.join("active-task.json"))?;
        let pointer: Value = serde_json::from_slice(&pinned)?;
        let unchanged = || -> Result<bool> {
            Ok(
                fs::read(crate::state::directory(root).join("active-task.json"))? == pinned
                    && fs::read(pointer["plan"].as_str().ok_or("missing plan")?)?
                        == fs::read(dir.join("plan.json"))?,
            )
        };
        if !unchanged()? {
            return Err("active task or plan changed since job launch".into());
        }
        let code = task::operate(root, c, "task-verify", args)?;
        if !unchanged()? {
            return Err("active task or plan changed during job execution".into());
        }
        Ok(code)
    })();
    let (code, error) = match result {
        Ok(code) => (code, None),
        Err(e) => (2, Some(e.to_string())),
    };
    let mut state = snapshot(root, &id)?;
    state["status"] = json!(if process::CANCELLED.load(Ordering::SeqCst) {
        "cancelled"
    } else if code == 0 {
        "passed"
    } else {
        "failed"
    });
    state["exit_code"] = json!(code);
    state["error"] = json!(error);
    state["seconds"] = json!(start.elapsed().as_secs_f64());
    state["stdout"] = json!(dir.join("stdout.log"));
    state["stderr"] = json!(dir.join("stderr.log"));
    write_json(&dir.join("status.json"), &state)?;
    Ok(code)
}
/// Return the live verification job for the currently selected task, if one is observable.
pub fn running_for_active_task(root: &Path) -> Option<String> {
    let runtime = crate::state::directory(root);
    let active: Value =
        serde_json::from_slice(&fs::read(runtime.join("jobs/active.json")).ok()?).ok()?;
    let id = active["job_id"].as_str()?;
    let job = directory(root, id).ok()?;
    let state = snapshot(root, id).ok()?;
    if state["status"] != "running" || !alive(active["owner_pid"].as_i64()?) {
        return None;
    }
    if state["owner_context"]
        .as_str()
        .is_some_and(|context| process::owner_context().as_deref() != Some(context))
    {
        return None;
    }
    let pointer = fs::read(runtime.join("active-task.json")).ok()?;
    let task: Value = serde_json::from_slice(&pointer).ok()?;
    let saved = fs::read(task["plan"].as_str()?).ok()?;
    if fs::read(job.join("active-task.json")).ok()? != pointer
        || fs::read(job.join("plan.json")).ok()? != saved
    {
        return None;
    }
    (snapshot(root, id).ok()?["status"] == "running").then(|| id.to_owned())
}

/// Publish profile results only when running inside a task job.
pub fn update(root: &Path, profiles: &[Value]) -> Result<()> {
    if let Ok(id) = env::var("HARNESS_TASK_JOB_ID") {
        let mut state = snapshot(root, &id)?;
        state["profiles"] = json!(profiles);
        write_json(&directory(root, &id)?.join("status.json"), &state)?;
    }
    Ok(())
}
/// List task jobs of this checkout, newest first, so an ID never has to be found in the runtime directory.
///
/// Read-only; exit 0. A job whose worker died reads `orphaned`, exactly as `job status` reports it.
/// `active_job_id` names the job that `active.json` points at when that job is still running.
fn list(root: &Path, args: &[String]) -> Result<i32> {
    let limit = cli::value(args, "--limit")
        .unwrap_or_else(|| "10".into())
        .parse::<usize>()?
        .clamp(1, 100);
    let mut ids: Vec<String> = fs::read_dir(crate::state::directory(root).join("jobs"))
        .into_iter()
        .flatten()
        .filter_map(|entry| entry.ok())
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| directory(root, name).is_ok_and(|dir| dir.join("status.json").is_file()))
        .collect();
    // The ID embeds the start time in nanoseconds; compare it as a number, not as text.
    let started = |id: &str| id.split('-').nth(1).and_then(|n| n.parse::<u128>().ok());
    ids.sort_by_key(|id| std::cmp::Reverse((started(id), id.clone())));
    let pointer: Value = fs::read(crate::state::directory(root).join("jobs/active.json"))
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or(Value::Null);
    let mut active_job_id = Value::Null;
    let mut rows = vec![];
    for id in ids.into_iter().take(limit) {
        let Ok(mut state) = snapshot(root, &id) else {
            continue;
        };
        if state["status"] == "running" {
            let pid = if pointer["job_id"] == id.as_str() {
                pointer["owner_pid"].as_i64().unwrap_or(0)
            } else {
                state["owner_pid"].as_i64().unwrap_or(0)
            };
            let observable = state["owner_context"]
                .as_str()
                .is_none_or(|context| process::owner_context().as_deref() == Some(context));
            state["owner_observable"] = json!(observable);
            if observable && !alive(pid) {
                // The worker writes its terminal status before it exits; re-read before judging.
                // A job that cannot be re-read is skipped; it must not fail the whole list.
                let Ok(reread) = snapshot(root, &id) else {
                    continue;
                };
                state = reread;
                if state["status"] == "running" {
                    state["status"] = json!("orphaned");
                }
                state["owner_observable"] = json!(observable);
            }
        }
        let running = state["status"] == "running";
        let active = running && pointer["job_id"] == id.as_str();
        if active {
            active_job_id = json!(id);
        }
        let next = if running {
            json!(["job", "wait", id])
        } else {
            json!(["job", "status", id])
        };
        rows.push(json!({
            "job_id": id,
            "status": state["status"],
            "active": active,
            "started_unix_ms": started(&id).map(|nanos| (nanos / 1_000_000) as u64),
            "owner_observable": state["owner_observable"],
            "exit_code": state["exit_code"],
            "error": state["error"],
            "profiles": state["profiles"],
            "next_argv": next,
        }));
    }
    println!(
        "{}",
        serde_json::to_string_pretty(
            &json!({"schema_version":1,"kind":"job_list","active_job_id":active_job_id,"jobs":rows})
        )?
    );
    Ok(0)
}
/// Inspect, await or cancel a named job, or list jobs. A wait timeout does not cancel the worker.
pub fn inspect(root: &Path, args: &[String]) -> Result<i32> {
    let usage = |what: String| {
        Blocked::new(
            "unknown_job_action",
            format!("{what}; job accepts status|wait|cancel JOB_ID or list"),
        )
        .next(["help", "--json", "--command", "job"])
    };
    let action = args
        .first()
        .ok_or_else(|| usage("job requires an action".into()))?;
    if action == "list" {
        return list(root, &args[1..]);
    }
    if !["status", "wait", "cancel"].contains(&action.as_str()) {
        return Err(usage(format!("unknown job action {action}")).into());
    }
    let id = args.get(1).ok_or_else(|| {
        Blocked::new(
            "missing_job_id",
            format!("job {action} requires a job ID; `job list` shows them"),
        )
        .next(["job", "list"])
    })?;
    let limit = cli::value(args, "--timeout")
        .unwrap_or_else(|| "3600".into())
        .parse::<u64>()?;
    let start = Instant::now();
    loop {
        let mut state = snapshot(root, id)?;
        if state["status"] == "running" {
            // active.json closes the launch window before the child's first status update.
            let active: Value = serde_json::from_slice(&fs::read(
                crate::state::directory(root).join("jobs/active.json"),
            )?)?;
            let pid = if active["job_id"] == id.as_str() {
                active["owner_pid"].as_i64().unwrap_or(0)
            } else {
                state["owner_pid"].as_i64().unwrap_or(0)
            };
            let observable = state["owner_context"]
                .as_str()
                .is_none_or(|context| process::owner_context().as_deref() == Some(context));
            state["owner_observable"] = json!(observable);
            if !observable && action == "cancel" {
                return Err("job owner is in a different PID namespace; cancel through its original host job handle".into());
            }
            #[cfg(test)]
            seam::before_liveness_probe();
            if observable && !alive(pid) {
                // The worker writes its terminal status before it exits. Re-read before judging,
                // because the snapshot above may predate that write.
                state = snapshot(root, id)?;
                if state["status"] == "running" {
                    state["status"] = json!("orphaned");
                }
                state["owner_observable"] = json!(observable);
            } else if action == "cancel" {
                #[cfg(unix)]
                {
                    unsafe {
                        libc::kill(pid as i32, libc::SIGINT);
                    }
                    println!("CANCEL_REQUESTED job={id}; await job wait {id}");
                    return Ok(0);
                }
                #[cfg(not(unix))]
                return Err("job cancel requires Unix".into());
            }
        }
        if action != "wait"
            || state["status"] != "running"
            || process::CANCELLED.load(Ordering::SeqCst)
            || start.elapsed() >= Duration::from_secs(limit)
        {
            if action == "wait" && state["status"] == "running" {
                state["wait_timed_out"] = json!(!process::CANCELLED.load(Ordering::SeqCst));
                state["wait_cancelled"] = json!(process::CANCELLED.load(Ordering::SeqCst));
                state["note"] = json!("Worker is still running; timeout did not cancel it");
            }
            println!("{}", serde_json::to_string_pretty(&state)?);
            return Ok(if state["status"] == "passed" { 0 } else { 1 });
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}
/// Report recorded stage seconds, separately from wall time (parallel stage times cannot be added).
pub fn timings(root: &Path, args: &[String]) -> Result<i32> {
    if !args.iter().any(|a| a == "--steps") {
        for name in ["--run", "--stage", "--top"] {
            if args.iter().any(|a| a == name) {
                return Err(format!("{name} requires --steps").into());
            }
        }
        println!("{}", timing_payload(root, args)?);
        return Ok(0);
    }
    let steps = timing_steps(root, args)?;
    if !args.iter().any(|a| a == "--json") {
        print_steps(&steps);
        return Ok(0);
    }
    let mut payload = timing_payload(root, args)?;
    payload["steps"] = steps;
    println!("{payload}");
    Ok(0)
}
/// Parse the `YYYY-MM-DDTHH:MM:SS.mmmZ<TAB>` prefix of a stage log line into epoch milliseconds
/// and the text after the prefix. Returns None for a line without that prefix.
fn parse_stamp(line: &str) -> Option<(i64, &str)> {
    let b = line.as_bytes();
    if b.len() < 25 {
        return None;
    }
    let shape = b"0000-00-00T00:00:00.000Z\t";
    for (i, want) in shape.iter().enumerate() {
        let ok = *want == b[i] || (*want == b'0' && b[i].is_ascii_digit());
        if !ok {
            return None;
        }
    }
    let n = |a: usize, z: usize| line[a..z].parse::<i64>().unwrap_or(0);
    let (month, day) = (n(5, 7), n(8, 10));
    let y = n(0, 4) - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    let secs = days * 86400 + n(11, 13) * 3600 + n(14, 16) * 60 + n(17, 19);
    Some((secs * 1000 + n(20, 23), &line[25..]))
}
/// Round milliseconds to seconds with one decimal.
fn tenths(ms: i64) -> f64 {
    (ms as f64 / 100.0).round() / 10.0
}
/// Largest gaps between timestamped lines of one stage, with the stage's first and last stamps.
fn stage_steps(stage: &StageResult, top: usize) -> Value {
    let mut gaps: Vec<(i64, &str, String)> = vec![];
    let mut first: Option<(i64, String)> = None;
    let mut last: Option<(i64, String)> = None;
    for (stream, path) in [("stdout", &stage.stdout), ("stderr", &stage.stderr)] {
        if path.is_empty() {
            continue;
        }
        let text = fs::read_to_string(path).unwrap_or_default();
        let mut previous: Option<(i64, &str)> = None;
        for line in text.lines() {
            let Some((ms, rest)) = parse_stamp(line) else {
                continue;
            };
            if let Some((before, opened)) = previous {
                gaps.push((ms - before, stream, opened.chars().take(100).collect()));
            }
            if first.as_ref().is_none_or(|f| ms < f.0) {
                first = Some((ms, line[..24].to_string()));
            }
            if last.as_ref().is_none_or(|l| ms >= l.0) {
                last = Some((ms, line[..24].to_string()));
            }
            previous = Some((ms, rest));
        }
    }
    let (Some(first), Some(last)) = (first, last) else {
        return json!({
            "stage":stage.id,
            "timestamps":false,
            "first":null,
            "last":null,
            "span_seconds":null,
            "gaps":[]
        });
    };
    gaps.sort_by_key(|gap| std::cmp::Reverse(gap.0));
    let rows = gaps
        .iter()
        .take(top)
        .map(|(ms, stream, after)| {
            json!({
                "gap_seconds":tenths(*ms),
                "stage":stage.id,
                "stream":stream,
                "after":after
            })
        })
        .collect::<Vec<_>>();
    json!({
        "stage":stage.id,
        "timestamps":true,
        "first":first.1,
        "last":last.1,
        "span_seconds":tenths(last.0 - first.0),
        "gaps":rows
    })
}
/// Per-step view of one run: stage log gaps, from the explicit run or the latest finished one.
fn timing_steps(root: &Path, args: &[String]) -> Result<Value> {
    let top = cli::value(args, "--top")
        .unwrap_or_else(|| "10".into())
        .parse::<usize>()?
        .clamp(1, 200);
    let runs = crate::state::directory(root).join("runs");
    let record = match cli::value(args, "--run") {
        Some(id) => {
            if !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
                return Err("invalid run id".into());
            }
            let bytes = fs::read(runs.join(&id).join("verify.json"))?;
            serde_json::from_slice::<Record>(&bytes)?
        }
        None => {
            let mut paths = fs::read_dir(&runs)?
                .filter_map(|e| e.ok().map(|e| e.path()))
                .collect::<Vec<_>>();
            paths.sort();
            paths.reverse();
            let mut found = None;
            for path in paths {
                let Ok(bytes) = fs::read(path.join("verify.json")) else {
                    continue;
                };
                if let Ok(record) = serde_json::from_slice::<Record>(&bytes) {
                    found = Some(record);
                    break;
                }
            }
            found.ok_or("no finished run recorded")?
        }
    };
    let wanted = cli::value(args, "--stage");
    let stages = record
        .stages
        .iter()
        .filter(|s| wanted.as_ref().is_none_or(|id| id == &s.id))
        .map(|s| stage_steps(s, top))
        .collect::<Vec<_>>();
    if wanted.is_some() && stages.is_empty() {
        return Err("unknown stage for run".into());
    }
    Ok(json!({"run_id":record.run_id,"top":top,"stages":stages}))
}
/// Print the `steps` data as plain text, one block per stage.
fn print_steps(steps: &Value) {
    println!("run {}", steps["run_id"].as_str().unwrap_or(""));
    for stage in steps["stages"].as_array().into_iter().flatten() {
        let id = stage["stage"].as_str().unwrap_or("");
        if stage["timestamps"] != true {
            println!("stage {id}: no timestamps (run predates per-step logs)");
            continue;
        }
        let span = stage["span_seconds"].as_f64().unwrap_or(0.0);
        println!("stage {id}: span {span:.1} s");
        println!(
            "  window {} .. {}",
            stage["first"].as_str().unwrap_or(""),
            stage["last"].as_str().unwrap_or("")
        );
        for gap in stage["gaps"].as_array().into_iter().flatten() {
            println!(
                "  {:.1} s  {}  after: {}",
                gap["gap_seconds"].as_f64().unwrap_or(0.0),
                gap["stream"].as_str().unwrap_or(""),
                gap["after"].as_str().unwrap_or("")
            );
        }
    }
}
/// The recorded run and stage seconds, newest run first.
fn timing_payload(root: &Path, args: &[String]) -> Result<Value> {
    let limit = cli::value(args, "--limit")
        .unwrap_or_else(|| "20".into())
        .parse::<usize>()?
        .clamp(1, 200);
    let mut paths = fs::read_dir(crate::state::directory(root).join("runs"))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .collect::<Vec<_>>();
    paths.sort();
    paths.reverse();
    let mut rows = vec![];
    for path in paths {
        let Ok(bytes) = fs::read(path.join("verify.json")) else {
            continue;
        };
        let Ok(record) = serde_json::from_slice::<Record>(&bytes) else {
            continue;
        };
        rows.push(json!({"run_id":record.run_id,"profile":record.profile,"status":record.status,"wall_seconds":fs::read(path.join("timing.json")).ok().and_then(|b|serde_json::from_slice::<Value>(&b).ok()).and_then(|v|v["wall_seconds"].as_f64()),"stage_seconds_sum":record.stages.iter().map(|s|s.seconds).sum::<f64>(),"stages":record.stages.iter().map(|s|json!({"id":s.id,"seconds":s.seconds,"status":s.status})).collect::<Vec<_>>()}));
        if rows.len() >= limit {
            break;
        }
    }
    Ok(json!({
        "runs": rows,
        "note": "Stage sums are not elapsed wall time. Cold/warm state, CPU/memory and provider cost are not recorded here."
    }))
}

/// Test-only hook between a job snapshot read and the liveness probe, so a test can make the
/// worker finish at exactly that point. Production builds compile this out.
#[cfg(test)]
mod seam {
    use std::cell::RefCell;

    thread_local! {
        pub static HOOK: RefCell<Option<Box<dyn FnOnce()>>> = RefCell::new(None);
    }

    pub fn before_liveness_probe() {
        if let Some(hook) = HOOK.with(|h| h.borrow_mut().take()) {
            hook();
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// A worker that writes its terminal status and exits between the waiter's snapshot read and
    /// its liveness probe must read as passed, never as orphaned.
    #[test]
    #[cfg(unix)]
    fn wait_keeps_terminal_status_written_before_worker_exit() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let id = "job-1-1";
        let job = crate::state::directory(root).join("jobs").join(id);
        fs::create_dir_all(&job).unwrap();
        // A pid that is certainly gone: spawn, reap, then probe the reaped pid.
        let mut child = std::process::Command::new("true").spawn().unwrap();
        let dead_pid = child.id();
        child.wait().unwrap();
        let running = json!({"job_id":id,"status":"running","owner_pid":dead_pid,"owner_context":null,"profiles":[]});
        write_json(&job.join("status.json"), &running).unwrap();
        write_json(
            &crate::state::directory(root).join("jobs/active.json"),
            &json!({"job_id":id,"owner_pid":dead_pid}),
        )
        .unwrap();
        let worker_done = job.join("status.json");
        seam::HOOK.with(|h| {
            *h.borrow_mut() = Some(Box::new(move || {
                let passed = json!({"job_id":id,"status":"passed","owner_pid":dead_pid,"owner_context":null,"profiles":[],"exit_code":0});
                write_json(&worker_done, &passed).unwrap();
            }));
        });
        let args = ["wait", id, "--timeout", "5"].map(String::from);
        assert_eq!(inspect(root, &args).unwrap(), 0);
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;

    /// The running process is alive; a child that has exited is not; a bad PID is not.
    #[test]
    fn alive_tells_a_running_process_from_an_exited_one() {
        assert!(alive(i64::from(std::process::id())));
        let mut child = std::process::Command::new("cmd")
            .args(["/C", "exit 0"])
            .spawn()
            .unwrap();
        let pid = i64::from(child.id());
        child.wait().unwrap();
        assert!(!alive(pid));
        assert!(!alive(0));
        assert!(!alive(2_147_483_646));
    }
}

#[cfg(test)]
mod tasklist_tests {
    use super::*;

    /// Only a well-formed list says that a process is gone: rows without the PID. A row that has
    /// it, empty output, and any line that is not a row (an information line in any language, a
    /// broken row) leave the process alive.
    #[test]
    fn tasklist_output_is_read_strictly() {
        let rows = "\"System Idle Process\",\"0\",\"Services\",\"0\",\"8 K\"\r\n\
                    \"harness.exe\",\"4242\",\"Console\",\"1\",\"10,000 K\"\r\n";
        assert_eq!(listed(rows, 4242), Some(true));
        assert_eq!(listed(rows, 4243), Some(false));
        // A PID that is a prefix or an extension of a listed one is another process.
        assert_eq!(listed(rows, 424), Some(false));
        assert_eq!(listed(rows, 42420), Some(false));
        // A comma inside a quoted image name does not shift the PID field.
        let comma = "\"a,4242.exe\",\"77\",\"Console\",\"1\",\"1,024 K\"\r\n";
        assert_eq!(listed(comma, 77), Some(true));
        assert_eq!(listed(comma, 4242), Some(false));
        assert_eq!(listed("", 4242), None);
        assert_eq!(listed("\r\n\r\n", 4242), None);
        let english = "INFO: No tasks are running which match the specified criteria.\r\n";
        assert_eq!(listed(english, 4242), None);
        let german = "INFORMATION: Es werden keine Aufgaben mit den angegebenen Kriterien ausgef\u{fc}hrt.\r\n";
        assert_eq!(listed(german, 4242), None);
        // A note among rows makes the whole answer unreadable.
        assert_eq!(listed(&format!("{rows}{english}"), 4243), None);
        // Broken rows: unterminated quote, wrong field count, a PID that is not a number.
        assert_eq!(listed("\"harness.exe\",\"4242\r\n", 1), None);
        assert_eq!(listed("\"harness.exe\",\"4242\"\r\n", 1), None);
        assert_eq!(
            listed("\"x.exe\",\"n/a\",\"Console\",\"1\",\"8 K\"\r\n", 1),
            None
        );
        assert_eq!(
            listed("\"x.exe\",\"7\",\"Console\",\"1\",\"8 K\" trailing\r\n", 1),
            None
        );
    }
}
