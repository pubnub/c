//! `--json` result envelopes for commands whose default stdout is text.
//!
//! Each envelope is one JSON value on stdout. Full logs stay on disk under `commands` in the runtime directory.
//! Operations keep their own exit codes; the envelope reports them, it never changes them.
//! Shared and repository checks run in a child of this executable so their text output and exit
//! status are exactly what the plain command produces.

use crate::*;
use std::process::{Command, Stdio};

/// Upper bound of log text read back to build diagnostics; the full logs stay on disk.
const LOG_READ_LIMIT: u64 = 64 * 1024;
/// Upper bound of diagnostics copied into an envelope.
const DIAGNOSTIC_LIMIT: usize = 40;

/// Output of one captured child invocation.
struct Captured {
    exit_code: i32,
    stdout: PathBuf,
    stderr: PathBuf,
}

/// Identify the installed runner. `source_hash` is the content stamp written at bootstrap next to
/// the executable, or null when the executable was not built through the launcher.
pub fn version() -> Result<Value> {
    let exe = env::current_exe()?;
    let mut stamp = exe.clone().into_os_string();
    stamp.push(".srchash");
    let source_hash = fs::read_to_string(PathBuf::from(stamp))
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    Ok(
        json!({"schema_version":1,"kind":"version","runner_version":env!("CARGO_PKG_VERSION"),"source_hash":source_hash}),
    )
}

/// Run this executable with `args` (without `--json`), logging stdout/stderr to files.
fn capture_self(root: &Path, kind: &str, args: &[String]) -> Result<Captured> {
    let dir = crate::state::directory(root).join("commands").join(format!(
        "{kind}-{}-{}",
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos(),
        std::process::id()
    ));
    fs::create_dir_all(&dir)?;
    let stdout = dir.join("stdout.log");
    let stderr = dir.join("stderr.log");
    let status = Command::new(env::current_exe()?)
        .arg("--root")
        .arg(root)
        .args(args)
        .current_dir(root)
        .stdin(Stdio::null())
        .stdout(Stdio::from(File::create(&stdout)?))
        .stderr(Stdio::from(File::create(&stderr)?))
        .status()?;
    Ok(Captured {
        exit_code: status.code().unwrap_or(1),
        stdout,
        stderr,
    })
}

/// Read at most `LOG_READ_LIMIT` bytes of a log as lossy text.
fn read_log(path: &Path) -> String {
    use std::io::Read;
    let mut text = Vec::new();
    if let Ok(file) = File::open(path) {
        let _ = file.take(LOG_READ_LIMIT).read_to_end(&mut text);
    }
    String::from_utf8_lossy(&text).into_owned()
}

fn status_word(exit_code: i32) -> &'static str {
    match exit_code {
        0 => "passed",
        1 => "failed",
        _ => "blocked",
    }
}

/// Split `path:LINE: message` into its parts; any other line is a message without a location.
fn diagnostic(line: &str) -> Value {
    let mut parts = line.splitn(3, ':');
    if let (Some(file), Some(number), Some(rest)) = (parts.next(), parts.next(), parts.next()) {
        if !file.is_empty() && !file.contains(' ') {
            if let Ok(number) = number.trim().parse::<u64>() {
                return json!({"file":file,"line":number,"message":rest.trim()});
            }
        }
    }
    json!({"file":null,"line":null,"message":line.trim()})
}

fn option_values(args: &[String], name: &str) -> Vec<String> {
    args.windows(2)
        .filter(|w| w[0] == name)
        .map(|w| w[1].clone())
        .collect()
}

/// `check ACTION --json`: run the plain check and wrap its result.
///
/// Shared actions report diagnostics from the check's stderr. Repository actions report an empty
/// list: the repository tool's own text stays in the logs.
///
/// # Parameters
/// - `args`: Arguments after `check`, without `--json`.
pub fn check(root: &Path, args: &[String]) -> Result<(Value, i32)> {
    let action = args.first().map(String::as_str).unwrap_or("");
    let captured = capture_self(
        root,
        "check",
        &[vec!["check".to_owned()], args.to_vec()].concat(),
    )?;
    let shared = matches!(action, "index" | "junit" | "rustfmt" | "markdown");
    let diagnostics: Vec<Value> = if shared && captured.exit_code != 0 {
        read_log(&captured.stderr)
            .lines()
            .filter(|l| !l.trim().is_empty())
            .take(DIAGNOSTIC_LIMIT)
            .map(diagnostic)
            .collect()
    } else {
        vec![]
    };
    let mut files = option_values(args, "--file");
    files.extend(option_values(args, "--manifest-path"));
    if action == "junit" {
        files.extend(args.get(1).cloned());
    }
    let applicable = !read_log(&captured.stdout)
        .lines()
        .any(|l| l.starts_with("NOT_APPLICABLE"));
    // A blocked check classifies itself with a leading `[reason-code]` in its BLOCKED message.
    let reason = (captured.exit_code != 0 && captured.exit_code != 1)
        .then(|| read_log(&captured.stderr))
        .and_then(|text| {
            let message = text
                .lines()
                .find_map(|l| l.strip_prefix("BLOCKED: "))?
                .to_owned();
            let code = message.strip_prefix('[')?.split_once(']')?.0.to_owned();
            code.chars()
                .all(|c| c.is_ascii_lowercase() || c == '-')
                .then_some(code)
        });
    let result = json!({"schema_version":1,"kind":"check","action":action,"status":status_word(captured.exit_code),"reason":reason,"exit_code":captured.exit_code,"applicable":applicable,"files":files,"diagnostics":diagnostics,"logs":{"stdout":captured.stdout,"stderr":captured.stderr}});
    Ok((result, captured.exit_code))
}

/// Path named by the last `report=` or `evidence=` token of an iteration's text output.
fn report_path(stdout: &str) -> Option<String> {
    stdout.lines().rev().find_map(|line| {
        ["report=", "evidence="].iter().find_map(|key| {
            line.rfind(key)
                .map(|at| line[at + key.len()..].trim().to_owned())
        })
    })
}

/// Sum test counts of every stage of an iteration/verification report that carries them.
/// None when no stage reports counts; the envelope then keeps null rather than inventing zeros.
fn test_counts(report: &Value) -> Option<[u64; 4]> {
    let mut found = false;
    let mut sum = [0u64; 4];
    let mut add = |v: &Value, total: &str| {
        let numbers = [
            v[total].as_u64(),
            v["passed"].as_u64(),
            v["failed"].as_u64(),
            v["skipped"].as_u64(),
        ];
        if numbers.iter().all(Option::is_some) {
            found = true;
            for (slot, n) in sum.iter_mut().zip(numbers) {
                *slot += n.unwrap_or(0);
            }
        }
    };
    for stage in report["stages"].as_array().into_iter().flatten() {
        let details = &stage["details"];
        add(details, "executables");
        for tests in details["tests"].as_array().into_iter().flatten() {
            add(&tests["counts"], "total");
        }
    }
    found.then_some(sum)
}

/// `iterate --json`: run the plain iteration and wrap its verdict. Never completion evidence.
///
/// # Parameters
/// - `args`: Arguments after `iterate`, without `--json`.
pub fn iterate(root: &Path, args: &[String]) -> Result<(Value, i32)> {
    let captured = capture_self(
        root,
        "iterate",
        &[vec!["iterate".to_owned()], args.to_vec()].concat(),
    )?;
    let report = report_path(&read_log(&captured.stdout));
    let counts = report
        .as_ref()
        .and_then(|p| fs::read(p).ok())
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .and_then(|v| test_counts(&v));
    let tests = match counts {
        Some([selected, passed, failed, skipped]) => {
            json!({"selected":selected,"passed":passed,"failed":failed,"skipped":skipped})
        }
        None => json!({"selected":null,"passed":null,"failed":null,"skipped":null}),
    };
    let result = json!({"schema_version":1,"kind":"iteration","profile":value(args,"--profile"),"target":value(args,"--target"),"status":status_word(captured.exit_code),"exit_code":captured.exit_code,"tests":tests,"report":report,"evidence_role":"never_completion","logs":{"stdout":captured.stdout,"stderr":captured.stderr}});
    Ok((result, captured.exit_code))
}

/// `run --json`: the stable envelope of one compacted child run.
///
/// # Parameters
/// - `argv`: Child executable and arguments as given after `--`.
/// - `result`: Observed child result from the shared process runner.
pub fn run(argv: &[String], result: &StageResult) -> Value {
    let size = |p: &str| fs::metadata(p).map(|m| m.len()).unwrap_or(0);
    json!({"schema_version":1,"kind":"run","argv":argv,"status":result.status,"exit_code":result.exit_code,"seconds":result.seconds,"stdout_log":result.stdout,"stderr_log":result.stderr,"bytes":{"stdout":size(&result.stdout),"stderr":size(&result.stderr)},"diagnostics":result.diagnostics})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diagnostics_keep_locations_and_plain_messages() {
        assert_eq!(
            diagnostic("src/a.rs:12: bad"),
            json!({"file":"src/a.rs","line":12,"message":"bad"})
        );
        assert_eq!(
            diagnostic("BLOCKED: missing prettier"),
            json!({"file":null,"line":null,"message":"BLOCKED: missing prettier"})
        );
    }

    #[test]
    fn report_and_counts_come_from_the_iteration_report() {
        let text = "PASSED test 0.10s\nPASSED iteration=i1; completion_evidence=false; report=/tmp/x/iteration.json\n";
        assert_eq!(report_path(text).as_deref(), Some("/tmp/x/iteration.json"));
        let report = json!({"stages":[{"details":{}},{"details":{"executables":5,"passed":4,"failed":0,"skipped":1}}]});
        assert_eq!(test_counts(&report), Some([5, 4, 0, 1]));
        assert_eq!(test_counts(&json!({"stages":[{"details":{}}]})), None);
    }
}
