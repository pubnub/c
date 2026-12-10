//! Repository-owned checks behind a versioned executable protocol, never a compiled project feature.
//! Commands use direct argv. Only the selected repository executable is invoked; metadata is
//! bounded and timed, and executable/input bytes participate in evidence freshness.
use crate::*;
use serde::{Deserialize, Serialize};
use std::process::Command;
use std::sync::OnceLock;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ToolSpec {
    pub argv: Vec<String>,
    #[serde(default)]
    pub options: BTreeMap<String, Value>,
    #[serde(default)]
    pub fingerprint_files: Vec<String>,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Descriptor {
    protocol_version: u32,
    name: String,
    help: String,
    commands: Vec<Value>,
    #[serde(default = "default_operations")]
    operations: Vec<String>,
    #[serde(default)]
    queries: Vec<String>,
    #[serde(default)]
    environment: BTreeMap<String, String>,
    #[serde(default)]
    configure_environment: BTreeMap<String, String>,
    #[serde(default)]
    configure_directories: Vec<String>,
    #[serde(default)]
    extra_inputs: Vec<String>,
}
fn default_operations() -> Vec<String> {
    vec!["check".into()]
}
struct Context {
    root: PathBuf,
    spec: ToolSpec,
    descriptor: Descriptor,
}
static CONTEXT: OnceLock<Context> = OnceLock::new();
static EXTERNAL: External = External;
struct External;
fn context() -> Result<&'static Context> {
    CONTEXT
        .get()
        .ok_or_else(|| "repository tool was not activated".into())
}
fn argv(root: &Path, spec: &ToolSpec) -> Result<Vec<String>> {
    if spec.argv.is_empty() || spec.argv.iter().any(|s| s.is_empty()) {
        return Err("repository_tool.argv must contain nonempty direct arguments".into());
    }
    Ok(spec
        .argv
        .iter()
        .map(|s| s.replace("{root}", &root.to_string_lossy()))
        .collect())
}
/// Query JSON metadata, limiting wall time, response size and diagnostic output.
fn query(root: &Path, spec: &ToolSpec, operation: &str, payload: Value) -> Result<Value> {
    let id = format!(
        "{}-{}",
        std::process::id(),
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
    );
    let dir = crate::state::directory(root)
        .join("repository-tools")
        .join(id);
    fs::create_dir_all(&dir)?;
    let mut args = argv(root, spec)?;
    args.extend([
        "--root".into(),
        root.to_string_lossy().into(),
        "--query".into(),
        operation.into(),
        "--request-json".into(),
        payload.to_string(),
    ]);
    let result = process::run(
        "protocol",
        &Stage {
            description: None,
            argv: args,
            needs: vec![],
            timeout_seconds: 10,
            require_env: vec![],
            env: BTreeMap::from([(process::HARNESS_CLI_EXE.to_string(), cli_exe())]),
            coverage: vec![],
            report: None,
            collect: vec![],
        },
        root,
        &dir,
        1,
    );
    if result.status != "passed" {
        return Err(format!(
            "repository tool {operation} failed: {}; logs: {} / {}",
            result.diagnostics.join("; "),
            result.stdout,
            result.stderr
        )
        .into());
    }
    let path = Path::new(&result.stdout);
    if fs::metadata(path)?.len() > 262_144 {
        return Err("repository tool JSON response exceeds 256 KiB".into());
    }
    let value = serde_json::from_slice(&fs::read(path)?)
        .map_err(|e| format!("invalid repository tool JSON for {operation}: {e}"))?;
    // Successful protocol exchanges are transient; keep failed logs for diagnosis.
    let _ = fs::remove_dir_all(dir);
    Ok(value)
}
/// Activate a configured executable. An adapter name alone no longer selects compiled code.
pub fn activate(root: &Path) -> Result<()> {
    if !config::policy_path(root).is_file() {
        return Ok(());
    }
    let c = config::load(root)?;
    let Some(spec) = c.repository_tool else {
        if c.repository_adapter.as_deref().is_some_and(|s| s != "none") {
            return Err("repository_adapter needs repository_tool configuration; no repository Cargo features are supported".into());
        }
        return Ok(());
    };
    if c.repository_adapter.as_deref() == Some("none") {
        return Err(
            "repository_tool conflicts with repository_adapter none; remove the tool to disable it"
                .into(),
        );
    }
    let data = query(
        root,
        &spec,
        "describe",
        json!({"protocol_version":1,"options":spec.options}),
    )?;
    let descriptor: Descriptor = serde_json::from_value(data)?;
    // Beyond check, doctor and iterate a repository may declare passthrough operations. A name
    // must be a plain lowercase word and must not shadow a shared command.
    let valid_operation = |s: &String| {
        ["check", "doctor", "iterate"].contains(&s.as_str())
            || (!machine::COMMANDS.contains(&s.as_str())
                && s.starts_with(|c: char| c.is_ascii_lowercase())
                && s.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'))
    };
    if descriptor.operations.iter().any(|s| !valid_operation(s))
        || descriptor
            .queries
            .iter()
            .any(|s| !["prerequisites", "focused"].contains(&s.as_str()))
    {
        return Err("unsupported repository operation/query declaration".into());
    }
    if descriptor.protocol_version != 1 || descriptor.name.is_empty() {
        return Err("unsupported repository tool protocol or empty name".into());
    }
    if c.repository_adapter
        .as_ref()
        .is_some_and(|name| name != &descriptor.name)
    {
        return Err("repository_adapter name does not match the configured executable".into());
    }
    for input in descriptor
        .extra_inputs
        .iter()
        .chain(&spec.fingerprint_files)
    {
        let p = Path::new(input);
        if p.is_absolute()
            || p.components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err("repository tool input paths must remain inside the repository".into());
        }
    }
    CONTEXT
        .set(Context {
            root: root.to_path_buf(),
            spec,
            descriptor,
        })
        .map_err(|_| "repository tool already activated")?;
    Ok(())
}
pub fn active() -> Option<&'static dyn extensions::RepositoryAdapter> {
    CONTEXT
        .get()
        .map(|_| &EXTERNAL as &dyn extensions::RepositoryAdapter)
}
fn invoke(root: &Path, operation: &str, args: &[String]) -> Result<i32> {
    let c = context()?;
    let mut cmd = argv(root, &c.spec)?;
    cmd.extend([
        "--root".into(),
        root.to_string_lossy().into(),
        operation.into(),
    ]);
    cmd.extend_from_slice(args);
    Ok(Command::new(&cmd[0])
        .args(&cmd[1..])
        .env(process::HARNESS_CLI_EXE, cli_exe())
        .current_dir(root)
        .status()?
        .code()
        .unwrap_or(1))
}

/// The running harness CLI binary, handed to repository checks as `HARNESS_CLI_EXE`.
fn cli_exe() -> String {
    std::env::current_exe()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| "harness".into())
}
/// True when the descriptor marks the check as running tests (`"reports_tests": true`). Only those
/// checks must report counts; other checks keep the exit-code contract.
fn reports_tests(name: &str) -> bool {
    CONTEXT.get().is_some_and(|c| {
        c.descriptor
            .commands
            .iter()
            .any(|cmd| cmd["id"] == format!("check {name}") && cmd["reports_tests"] == true)
    })
}

/// Run one test-reporting repository check. Exit zero is not enough: the executable must print a JSON report on
/// stdout whose test counts show at least one passing suite and no failing or skipped-only suite.
/// Anything else is blocked, so an empty or unreported suite cannot pass.
fn invoke_counted(root: &Path, args: &[String]) -> Result<i32> {
    let c = context()?;
    let mut cmd = argv(root, &c.spec)?;
    cmd.extend([
        "--root".into(),
        root.to_string_lossy().into(),
        "check".into(),
    ]);
    cmd.extend_from_slice(args);
    let out = Command::new(&cmd[0])
        .args(&cmd[1..])
        .env(process::HARNESS_CLI_EXE, cli_exe())
        .current_dir(root)
        .output()?;
    std::io::Write::write_all(&mut std::io::stdout(), &out.stdout)?;
    std::io::Write::write_all(&mut std::io::stderr(), &out.stderr)?;
    let code = out.status.code().unwrap_or(1);
    if code != 0 {
        return Ok(code);
    }
    match counted(&out.stdout) {
        Ok(()) => Ok(0),
        Err(reason) => {
            eprintln!("BLOCKED: repository check {}: {reason}", args.join(" "));
            Ok(2)
        }
    }
}

/// Count rule shared in spirit with the native-report path: passed > 0, failed == 0, and the total
/// equals passed + failed + skipped. Not applicable and missing reports are blocked.
fn counted(stdout: &[u8]) -> std::result::Result<(), String> {
    let v: Value = serde_json::from_slice(stdout)
        .map_err(|e| format!("no JSON test report on stdout: {e}"))?;
    if v["applicable"] == false {
        return Err("reported not applicable; a not-applicable check cannot pass".into());
    }
    let tests = v["tests"]
        .as_array()
        .filter(|t| !t.is_empty())
        .ok_or("report carries no test counts")?;
    for t in tests {
        let count = |key: &str| {
            t[key]
                .as_u64()
                .ok_or_else(|| format!("missing or invalid count {key}"))
        };
        let (passed, failed, skipped, total) = (
            count("passed")?,
            count("failed")?,
            count("skipped")?,
            count("total")?,
        );
        if !(passed > 0 && failed == 0 && total == passed + failed + skipped) {
            return Err(format!(
                "suite {} is empty, skipped-only or failing",
                t["framework"].as_str().unwrap_or("unnamed")
            ));
        }
    }
    Ok(())
}

impl extensions::RepositoryAdapter for External {
    fn handles(&self, operation: &str, args: &[String]) -> bool {
        let d = &CONTEXT.get().expect("active context").descriptor;
        d.operations.iter().any(|s| s == operation)
            && (operation != "check"
                || args
                    .first()
                    .is_some_and(|a| d.commands.iter().any(|c| c["id"] == format!("check {a}"))))
    }
    fn name(&self) -> &'static str {
        &CONTEXT.get().expect("active context").descriptor.name
    }
    fn help(&self) -> &str {
        &CONTEXT.get().expect("active context").descriptor.help
    }
    fn capabilities(&self) -> Value {
        json!({"name":self.name(),"transport":"executable-v1","commands":CONTEXT.get().expect("active context").descriptor.commands,"operations":CONTEXT.get().expect("active context").descriptor.operations})
    }
    fn check(&self, root: &Path, args: &[String], _: &[String]) -> Result<i32> {
        if args.first().is_some_and(|name| reports_tests(name)) {
            invoke_counted(root, args)
        } else {
            invoke(root, "check", args)
        }
    }
    fn doctor_tools(&self, root: &Path, args: &[String]) -> Result<i32> {
        invoke(root, "doctor", args)
    }
    fn doctor_report(&self, root: &Path, args: &[String]) -> Result<(i32, Option<Value>)> {
        let c = context()?;
        let mut cmd = argv(root, &c.spec)?;
        cmd.extend([
            "--root".into(),
            root.to_string_lossy().into(),
            "doctor".into(),
        ]);
        cmd.extend_from_slice(args);
        let out = Command::new(&cmd[0])
            .args(&cmd[1..])
            .env(process::HARNESS_CLI_EXE, cli_exe())
            .current_dir(root)
            .output()?;
        std::io::Write::write_all(&mut std::io::stderr(), &out.stderr)?;
        let code = out.status.code().unwrap_or(1);
        match serde_json::from_slice::<Value>(&out.stdout) {
            Ok(report) if report.is_object() => Ok((code, Some(report))),
            _ => {
                std::io::Write::write_all(&mut std::io::stdout(), &out.stdout)?;
                Ok((code, None))
            }
        }
    }
    fn iterate(&self, root: &Path, _: &Config, args: &[String]) -> Result<i32> {
        invoke(root, "iterate", args)
    }
    fn operation(&self, root: &Path, name: &str, args: &[String]) -> Result<i32> {
        invoke(root, name, args)
    }
    fn operation_output(&self, root: &Path, name: &str, args: &[String]) -> Result<(i32, Vec<u8>)> {
        let c = context()?;
        let mut cmd = argv(root, &c.spec)?;
        cmd.extend(["--root".into(), root.to_string_lossy().into(), name.into()]);
        cmd.extend_from_slice(args);
        let out = Command::new(&cmd[0])
            .args(&cmd[1..])
            .env(process::HARNESS_CLI_EXE, cli_exe())
            .current_dir(root)
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output()?;
        Ok((out.status.code().unwrap_or(1), out.stdout))
    }
    fn stage_environment(&self) -> BTreeMap<String, String> {
        CONTEXT
            .get()
            .expect("active context")
            .descriptor
            .environment
            .clone()
    }
    fn configure_environment(&self) -> BTreeMap<String, String> {
        CONTEXT
            .get()
            .expect("active context")
            .descriptor
            .configure_environment
            .clone()
    }
    fn configure_directories(&self) -> Vec<String> {
        CONTEXT
            .get()
            .expect("active context")
            .descriptor
            .configure_directories
            .clone()
    }
    fn extra_inputs(&self, _: &Path) -> Vec<String> {
        CONTEXT
            .get()
            .expect("active context")
            .descriptor
            .extra_inputs
            .clone()
    }
    fn prerequisites(
        &self,
        root: &Path,
        stage: &Stage,
        checks: &mut BTreeMap<String, bool>,
        details: &mut BTreeMap<String, Value>,
    ) -> Result<()> {
        let c = context()?;
        if !c.descriptor.queries.iter().any(|s| s == "prerequisites") {
            return Ok(());
        }
        let v = query(
            root,
            &c.spec,
            "prerequisites",
            json!({"protocol_version":1,"stage":stage}),
        )?;
        if v["protocol_version"] != 1 {
            return Err("invalid repository prerequisites protocol".into());
        }
        checks.extend(serde_json::from_value::<BTreeMap<String, bool>>(
            v["checks"].clone(),
        )?);
        details.extend(serde_json::from_value::<BTreeMap<String, Value>>(
            v["details"].clone(),
        )?);
        Ok(())
    }
    fn focused(&self, stage: &Stage, tests: &str) -> Option<Result<Stage>> {
        let c = match context() {
            Ok(c) => c,
            Err(e) => return Some(Err(e)),
        };
        if !c.descriptor.queries.iter().any(|s| s == "focused") {
            return None;
        }
        let v = match query(
            &c.root,
            &c.spec,
            "focused",
            json!({"protocol_version":1,"stage":stage,"tests":tests}),
        ) {
            Ok(v) => v,
            Err(e) => return Some(Err(e)),
        };
        if v["protocol_version"] != 1 {
            return Some(Err("invalid repository focus protocol".into()));
        }
        if v["stage"].is_null() {
            None
        } else {
            Some(serde_json::from_value(v["stage"].clone()).map_err(Into::into))
        }
    }
}
/// Bind external executable bytes and declared local inputs, including ignored build products.
pub fn fingerprint(hash: &mut Sha256) -> Result<()> {
    let Some(c) = CONTEXT.get() else {
        return Ok(());
    };
    hash.update(serde_json::to_vec(&c.spec)?);
    let args = argv(&c.root, &c.spec)?;
    let first = Path::new(&args[0]);
    let executable = if first.is_absolute() {
        Some(first.to_path_buf())
    } else if first.components().count() > 1 {
        Some(c.root.join(first))
    } else {
        env::split_paths(&env::var_os("PATH").unwrap_or_default())
            .map(|p| p.join(first))
            .find(|p| p.is_file())
    };
    let paths = executable
        .into_iter()
        .chain(c.spec.fingerprint_files.iter().map(|p| c.root.join(p)));
    for path in paths {
        hash.update(path.to_string_lossy().as_bytes());
        match fs::read(&path) {
            Ok(bytes) => hash.update(bytes),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => hash.update(b"missing"),
            Err(e) => return Err(e.into()),
        };
    }
    hash.update(serde_json::to_vec(&c.descriptor.environment)?);
    Ok(())
}
