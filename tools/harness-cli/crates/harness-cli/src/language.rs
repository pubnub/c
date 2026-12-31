//! Native language operations feed the shared Config/Stage/Record workflow.
use harness_adapters::{ReportSpec, Request};
use harness_core::*;
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
pub struct Languages;
pub static LANGUAGES: Languages = Languages;
fn emit(v: &impl serde::Serialize) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(v)?);
    Ok(())
}
fn parse(args: &[String], allowed: &[&str]) -> Result<BTreeMap<String, String>> {
    let mut o = BTreeMap::new();
    let mut i = 1;
    while i < args.len() {
        if !allowed.contains(&args[i].as_str())
            || i + 1 >= args.len()
            || args[i + 1].starts_with("--")
            || o.insert(args[i].clone(), args[i + 1].clone()).is_some()
        {
            return Err(format!("invalid/duplicate option {}", args[i]).into());
        }
        i += 2;
    }
    Ok(o)
}
fn adapter_options(command: &str) -> &'static [&'static str] {
    match command {
        "capabilities" => &["--adapter", "--operation"],
        "help" => &["--command"],
        "schema" => &["--name"],
        "plan" => &["--request", "--request-json"],
        "run" => &[
            "--request",
            "--request-json",
            "--report",
            "--jobs",
            "--timeout",
        ],
        "init" => &[
            "--language",
            "--output",
            "--framework",
            "--source-dir",
            "--test-dir",
        ],
        _ => &[],
    }
}
/// Adapter subcommands in catalog order, each with its one-line purpose.
const ADAPTER_COMMANDS: &[(&str, &str)] = &[
    (
        "help",
        "List adapter subcommands; --json returns the command catalog",
    ),
    (
        "capabilities",
        "Discover typed native operations and shared workflow options",
    ),
    ("schema", "Read the adapter request schema"),
    (
        "plan",
        "Validate a typed request without running native commands",
    ),
    ("run", "Execute one typed native-tool operation"),
    ("init", "Write an initial repository policy for a language"),
];
fn describe_adapter(command: &str) -> Option<Value> {
    if !ADAPTER_COMMANDS.iter().any(|(id, _)| *id == command) {
        return None;
    }
    let (default_format, effect) = if command == "help" {
        ("text", "format")
    } else {
        ("json", "no_op")
    };
    Some(
        json!({"schema_version":1,"kind":"command","id":format!("adapter {command}"),"options":adapter_options(command).iter().map(|name|json!({"name":name,"takes_value":true})).chain(if command=="capabilities"{vec![json!({"name":"--summary","takes_value":false}),json!({"name":"--repository","takes_value":false})]}else{vec![]}).chain([json!({"name":"--json","takes_value":false})]).collect::<Vec<_>>(),"output":{"default_format":default_format,"json_flag":"--json","json_flag_effect":effect,"success_meaning":if command=="run"{"Operation result is not task acceptance. Test reports must contain actual non-skipped tests."}else{"Metadata/plan/policy operation completed; no test pass is implied."}},"side_effects":if command=="run"{vec!["executes_native_tools","writes_logs"]}else if command=="init"{vec!["writes_policy"]}else{vec!["reads_metadata"]},"note":"For plan/run choose exactly one --request FILE or --request-json JSON. Discover atomic request fields with capabilities --adapter LANGUAGE."}),
    )
}
fn request(root: &Path, o: &BTreeMap<String, String>) -> Result<Request> {
    if o.contains_key("--request") == o.contains_key("--request-json") {
        return Err("choose exactly one --request FILE or --request-json JSON".into());
    }
    let bytes = if let Some(v) = o.get("--request") {
        fs::read(identity::local(root, v)?)?
    } else {
        o["--request-json"].as_bytes().to_vec()
    };
    Ok(serde_json::from_slice(&bytes)?)
}
fn policy(root: &Path) -> Result<Option<Config>> {
    if config::policy_path(root).exists() {
        Ok(Some(config::load(root)?))
    } else {
        Ok(None)
    }
}
fn tools(root: &Path) -> Result<BTreeMap<String, String>> {
    Ok(policy(root)?.map(|c| c.adapter_tools).unwrap_or_default())
}
fn resolve_tools(root: &Path, specs: &mut [harness_adapters::CommandSpec]) -> Result<()> {
    let t = tools(root)?;
    for s in specs {
        if let Some(v) = t.get(&s.argv[0]) {
            if v.is_empty() {
                return Err("empty adapter tool override".into());
            }
            s.argv[0] = if Path::new(v).is_relative() && v.contains(std::path::MAIN_SEPARATOR) {
                root.join(v).to_string_lossy().into()
            } else {
                v.clone()
            };
        }
    }
    Ok(())
}
fn native_report(
    root: &Path,
    result: &StageResult,
    dir: &Path,
    spec: &ReportSpec,
) -> std::result::Result<harness_adapters::reports::TestSummary, String> {
    if spec.format == "junit" {
        return harness_adapters::reports::junit(&dir.join(&spec.path));
    }
    if spec.format == "junit-directory" {
        return harness_adapters::reports::junit_directory(&dir.join(&spec.path));
    }
    if spec.format == "repo-junit-directory" {
        // Repository-local results written by the build tool itself (validated path, no run copy).
        return harness_adapters::reports::junit_directory(&root.join(&spec.path));
    }
    let path = match spec.path.as_str() {
        "stdout" => PathBuf::from(&result.stdout),
        "stderr" => PathBuf::from(&result.stderr),
        p => dir.join(p),
    };
    let text = fs::read_to_string(path).map_err(|e| e.to_string())?;
    harness_adapters::reports::parse(&spec.format, &text)
}
/// Execute one typed operation, with native test accounting and an isolated full-log directory.
fn execute(
    root: &Path,
    r: &Request,
    output: Option<&str>,
    jobs: usize,
    timeout: u64,
) -> Result<i32> {
    if jobs == 0 || jobs > 64 || timeout == 0 {
        return Err("jobs must be 1..64 and timeout positive".into());
    }
    let mut specs = harness_adapters::plan(root, r)?;
    resolve_tools(root, &mut specs)?;
    if specs.iter().any(|s| {
        s.platform
            .as_ref()
            .is_some_and(|s| s != std::env::consts::OS)
    }) {
        return Err("operation requires macOS; no verification was executed".into());
    }
    let id = format!(
        "operation-{}-{}",
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos(),
        std::process::id()
    );
    let dir = harness_core::state::directory(root)
        .join("operations")
        .join(&id);
    fs::create_dir_all(&dir)?;
    let mut rows = vec![];
    let mut success = true;
    let mut counts = vec![];
    for s in specs {
        // Package-scoped operations (for example a Dart package) run inside their own directory.
        let step_root = match &s.cwd {
            Some(dir) => root.join(dir),
            None => root.to_path_buf(),
        };
        let stage = Stage {
            description: None,
            argv: s.argv,
            needs: vec![],
            timeout_seconds: timeout,
            require_env: vec![],
            env: BTreeMap::new(),
            coverage: vec![],
            report: None,
            collect: vec![],
        };
        if let Some(overlay) = &s.overlay {
            let replace: serde_json::Map<String, Value> = overlay
                .replace
                .iter()
                .map(|file| (file.clone(), json!("")))
                .collect();
            write_json(&dir.join(&overlay.file), &json!({ "Replace": replace }))?;
        }
        let mut result = process::run(&s.id, &stage, &step_root, &dir, jobs);
        if s.fail_on_stdout && result.status == "passed" {
            let printed = fs::read_to_string(&result.stdout).unwrap_or_default();
            if !printed.trim().is_empty() {
                result.status = "failed".into();
                result
                    .diagnostics
                    .push("command printed output; these need changes".into());
                result
                    .diagnostics
                    .extend(printed.lines().take(50).map(str::to_string));
            }
        }
        if let (Some(gate), "passed") = (&s.warning_gate, result.status.as_str()) {
            let outcome = harness_adapters::warnings::evaluate(&step_root, gate, &dir);
            result.status = if outcome.blocked {
                "blocked"
            } else if outcome.passed {
                "passed"
            } else {
                "failed"
            }
            .into();
            result.diagnostics.extend(outcome.diagnostics);
            fs::write(dir.join("new-warnings.md"), outcome.markdown)?;
        }
        if let Some(report) = s.report {
            match native_report(root, &result, &dir, &report) {
                Ok(c) => {
                    if !c.successful() {
                        result.status = "failed".into();
                        result
                            .diagnostics
                            .push("empty, skipped-only or failing test report".into());
                    }
                    counts.push(json!({"framework":report.format,"counts":c}));
                }
                Err(e) => {
                    if result.status == "passed" {
                        result.status = "blocked".into();
                    }
                    result.diagnostics.push(e);
                }
            }
        }
        success &= result.status == "passed";
        rows.push(json!({"id":result.id,"status":result.status,"seconds":result.seconds,"exit_code":result.exit_code,"diagnostics":result.diagnostics,"stdout":result.stdout,"stderr":result.stderr}));
        if !success {
            break;
        }
    }
    let result = json!({"protocol_version":1,"operation_id":id,"adapter":r.adapter,"operation":r.operation,"passed":success,"applicable":true,"tests":counts,"steps":rows,"focused":std::env::var("HARNESS_FOCUSED").as_deref()==Ok("1"),"task_completion":false,"note":"Operation output is not task completion; verify and complete use the shared policy/evidence engine."});
    write_json(&dir.join("result.json"), &result)?;
    if let Some(out) = output {
        let p = Path::new(out);
        // Reports belong to the runtime directory that `paths --json` names; a relative path is
        // taken from the repository root.
        let runtime = harness_core::state::directory(root);
        let target = if p.is_absolute() {
            p.to_path_buf()
        } else {
            root.join(p)
        };
        if target
            .components()
            .any(|part| matches!(part, std::path::Component::ParentDir))
            || !target.starts_with(&runtime)
        {
            return Err(
                "adapter reports must be under the runtime directory (paths --json)".into(),
            );
        }
        write_json(&target, &result)?;
    }
    emit(&result)?;
    Ok(if success { 0 } else { 1 })
}
fn embedded(stage: &Stage) -> Option<Result<Request>> {
    if stage.argv.get(1).is_none_or(|s| s != "adapter")
        || stage.argv.get(2).is_none_or(|s| s != "run")
    {
        return None;
    }
    let at = stage.argv.iter().position(|s| s == "--request-json")?;
    Some(
        stage
            .argv
            .get(at + 1)
            .ok_or_else(|| "missing embedded request".into())
            .and_then(|s| serde_json::from_str(s).map_err(Into::into)),
    )
}
fn replace_request(mut s: Stage, r: &Request) -> Result<Stage> {
    let at = s
        .argv
        .iter()
        .position(|s| s == "--request-json")
        .ok_or("no request in stage")?;
    s.argv[at + 1] = serde_json::to_string(r)?;
    Ok(s)
}
impl extensions::LanguageAdapter for Languages {
    fn command_drift(&self, root: &Path, c: &Config) -> Value {
        harness_adapters::drift::check(root, &c.command_mapping)
    }
    fn describe(&self, command: &str) -> Option<Value> {
        describe_adapter(command)
    }
    fn command(&self, root: &Path, args: &[String]) -> Result<i32> {
        let command = args.first().map(String::as_str).unwrap_or("help");
        // Every other subcommand already prints JSON, so --json is accepted there as a no-op.
        let plain: Vec<String>;
        let args = if command == "help" {
            args
        } else {
            plain = args.iter().filter(|s| *s != "--json").cloned().collect();
            &plain[..]
        };
        if command == "help" {
            if args.iter().any(|s| s == "--json") {
                let result = if let Some(name) = value(args, "--command") {
                    describe_adapter(&name).ok_or("unknown adapter subcommand")?
                } else {
                    // Same catalog shape as top-level `help --json`, limited to adapter subcommands.
                    let mut catalog = machine::help(None)?;
                    catalog["scope"] = json!("adapter");
                    catalog["commands"] = json!(ADAPTER_COMMANDS
                        .iter()
                        .map(|(id, summary)| {
                            let detail = describe_adapter(id).unwrap_or(Value::Null);
                            json!({"id":format!("adapter {id}"),"summary":summary,"default_format":detail["output"]["default_format"],"json_flag_effect":detail["output"]["json_flag_effect"],"schema":null})
                        })
                        .collect::<Vec<_>>());
                    catalog
                };
                emit(&result)?;
                return Ok(0);
            }
            println!("adapter capabilities [--adapter LANGUAGE]\nadapter schema\nadapter init --language LANGUAGE --output FILE [--framework NAME]\nadapter plan --request FILE|--request-json JSON\nadapter run --request FILE|--request-json JSON [--report FILE_IN_RUNTIME_DIR] [--jobs N] [--timeout SECONDS]\nWorkflow: use shared verify, task-*, complete, progress, job, hooks and status. Configuration: tools/harness/harness.json (or global --config). No portable workflow/state store exists.");
            return Ok(0);
        }
        match command {
            "capabilities" => {
                let filtered: Vec<String> = args
                    .iter()
                    .filter(|s| !["--repository", "--summary"].contains(&s.as_str()))
                    .cloned()
                    .collect();
                let o = parse(&filtered, adapter_options("capabilities"))?;
                let mut caps = harness_adapters::capabilities();
                caps["repository_adapter"] = extensions::repository()
                    .map(|r| r.capabilities())
                    .unwrap_or(Value::Null);
                caps["client_adapter"] = json!(extensions::client().name());
                if args.iter().any(|a| a == "--repository") {
                    if o.contains_key("--adapter") || o.contains_key("--operation") {
                        return Err("choose --repository or --adapter/--operation, not both".into());
                    }
                    if args.iter().any(|a| a == "--summary") {
                        if let Some(commands) =
                            caps["repository_adapter"]["commands"].as_array_mut()
                        {
                            for value in commands {
                                let id = value["id"].clone();
                                *value = json!({"id":id,"details_argv":["help","--json","--command",id]});
                            }
                        }
                        if let Some(repo) = caps["repository_adapter"].as_object_mut() {
                            repo.remove("help");
                        }
                    }
                    emit(
                        &json!({"schema_version":1,"kind":"repository_checks","repository":caps["repository_adapter"],"note":"Configured executable metadata, not proof that checks passed."}),
                    )?;
                    return Ok(0);
                }
                if let Some(a) = o.get("--adapter") {
                    let v = caps["operations"].as_array_mut().unwrap();
                    v.retain(|x| x["adapter"] == a.as_str());
                    if v.is_empty() {
                        return Err("unknown adapter".into());
                    }
                }
                if let Some(operation) = o.get("--operation") {
                    if !o.contains_key("--adapter") {
                        return Err("--operation requires --adapter".into());
                    }
                    caps["operations"]
                        .as_array_mut()
                        .unwrap()
                        .retain(|x| x["operation"] == operation.as_str());
                    if caps["operations"].as_array().unwrap().is_empty() {
                        return Err("unknown operation for adapter".into());
                    }
                }
                if args.iter().any(|a| a == "--summary") {
                    for operation in caps["operations"].as_array_mut().unwrap() {
                        let adapter = operation["adapter"].clone();
                        let name = operation["operation"].clone();
                        *operation = json!({"adapter":adapter,"operation":name,"platform":operation["platform"],"mutates_source":operation["mutates_source"],"details_argv":["capabilities","--adapter",adapter,"--operation",name]});
                    }
                }
                caps["workflow_commands"] = json!(harness_core::machine::COMMANDS);
                let names = caps["workflow_commands"].as_array().unwrap().clone();
                caps["workflow_options"] = Value::Object(
                    names
                        .iter()
                        .map(|v| {
                            let name = v.as_str().unwrap();
                            let (values, flags) = cli::argument_spec(name);
                            (name.into(), json!({"value_options":values,"flags":flags}))
                        })
                        .collect(),
                );
                if o.contains_key("--adapter") {
                    if let Some(object) = caps.as_object_mut() {
                        object.remove("workflow_commands");
                        object.remove("workflow_options");
                    }
                    let repo_name = caps["repository_adapter"]["name"].clone();
                    caps["repository_adapter"] = if repo_name.is_null() {
                        Value::Null
                    } else {
                        json!({"name":repo_name,"discovery_argv":["capabilities","--repository","--summary"]})
                    };
                    caps["workflow_discovery_argv"] = json!(["help", "--json"]);
                }
                emit(&caps)?;
            }
            "schema" => {
                let repository: Value =
                    serde_json::from_str(include_str!("../../../schemas/repository.schema.json"))?;
                let request: Value = serde_json::from_str(include_str!(
                    "../../../schemas/adapter-request.schema.json"
                ))?;
                let assessment: Value =
                    serde_json::from_str(include_str!("../../../schemas/assessment.schema.json"))?;
                let task: Value =
                    serde_json::from_str(include_str!("../../../schemas/task.schema.json"))?;
                let plan: Value =
                    serde_json::from_str(include_str!("../../../schemas/plan.schema.json"))?;
                let review: Value =
                    serde_json::from_str(include_str!("../../../schemas/review.schema.json"))?;
                let evidence: Value = serde_json::from_str(include_str!(
                    "../../../schemas/verification.schema.json"
                ))?;
                let completion: Value =
                    serde_json::from_str(include_str!("../../../schemas/completion.schema.json"))?;
                let mut schemas = json!({"repository":repository,"request":request,"assessment":assessment,"task":task,"plan":plan,"review":review,"evidence":evidence,"completion":completion,"discovery":serde_json::from_str::<Value>(include_str!("../../../schemas/discovery.schema.json"))?,"repository-tool":serde_json::from_str::<Value>(include_str!("../../../schemas/repository-tool.schema.json"))?});
                // Result schemas of commands whose JSON output had no contract; names match
                // `output.schema` in `help --json --command X` (machine::SCHEMA_NAMES).
                for (name, text) in [
                    (
                        "status",
                        include_str!("../../../schemas/status.schema.json"),
                    ),
                    (
                        "progress",
                        include_str!("../../../schemas/progress.schema.json"),
                    ),
                    ("job", include_str!("../../../schemas/job.schema.json")),
                    (
                        "explain",
                        include_str!("../../../schemas/explain.schema.json"),
                    ),
                    (
                        "timings",
                        include_str!("../../../schemas/timings.schema.json"),
                    ),
                    (
                        "activity",
                        include_str!("../../../schemas/activity.schema.json"),
                    ),
                    ("prune", include_str!("../../../schemas/prune.schema.json")),
                    (
                        "task-stats",
                        include_str!("../../../schemas/task-stats.schema.json"),
                    ),
                    (
                        "self-check",
                        include_str!("../../../schemas/self-check.schema.json"),
                    ),
                    (
                        "doctor",
                        include_str!("../../../schemas/doctor.schema.json"),
                    ),
                    (
                        "task-brief",
                        include_str!("../../../schemas/task-brief.schema.json"),
                    ),
                    (
                        "task-approve",
                        include_str!("../../../schemas/task-approve.schema.json"),
                    ),
                    (
                        "task-red",
                        include_str!("../../../schemas/task-red.schema.json"),
                    ),
                    (
                        "task-deviation",
                        include_str!("../../../schemas/task-deviation.schema.json"),
                    ),
                    (
                        "task-attempt",
                        include_str!("../../../schemas/task-attempt.schema.json"),
                    ),
                    (
                        "task-retro",
                        include_str!("../../../schemas/task-retro.schema.json"),
                    ),
                    (
                        "profiles",
                        include_str!("../../../schemas/profiles.schema.json"),
                    ),
                    (
                        "task-policy",
                        include_str!("../../../schemas/task-policy.schema.json"),
                    ),
                    ("error", include_str!("../../../schemas/error.schema.json")),
                    (
                        "job-list",
                        include_str!("../../../schemas/job-list.schema.json"),
                    ),
                    (
                        "bootstrap",
                        include_str!("../../../schemas/bootstrap.schema.json"),
                    ),
                    (
                        "approval-records",
                        include_str!("../../../schemas/approval-records.schema.json"),
                    ),
                ] {
                    schemas[name] = serde_json::from_str(text)?;
                }
                let o = parse(args, adapter_options("schema"))?;
                if let Some(name) = o.get("--name") {
                    let selected = schemas.get(name).ok_or("unknown schema name")?;
                    emit(
                        &json!({"schema_version":1,"kind":"schema","name":name,"schema":selected}),
                    )?;
                } else {
                    emit(&schemas)?;
                }
            }
            "plan" => {
                let o = parse(args, adapter_options("plan"))?;
                let r = request(root, &o)?;
                let mut plan = harness_adapters::plan(root, &r)?;
                resolve_tools(root, &mut plan)?;
                emit(&plan)?;
            }
            "run" => {
                let o = parse(args, adapter_options("run"))?;
                let r = request(root, &o)?;
                return execute(
                    root,
                    &r,
                    o.get("--report").map(String::as_str),
                    o.get("--jobs").map(|s| s.parse()).transpose()?.unwrap_or(2),
                    o.get("--timeout")
                        .map(|s| s.parse())
                        .transpose()?
                        .unwrap_or(600),
                );
            }
            "init" => {
                let o = parse(args, adapter_options("init"))?;
                let language = o.get("--language").ok_or("init requires --language")?;
                let path =
                    identity::local(root, o.get("--output").ok_or("init requires --output")?)?;
                if path.exists() {
                    return Err("init never overwrites a policy".into());
                }
                let dirs = match (o.get("--source-dir"), o.get("--test-dir")) {
                    (Some(source), Some(test)) => Some((source.as_str(), test.as_str())),
                    (None, None) => None,
                    _ => return Err("init needs --source-dir and --test-dir together".into()),
                };
                let policy = template(language, o.get("--framework").map(String::as_str), dirs)?;
                write_json(&path, &policy)?;
                emit(
                    &json!({"policy":path,"ready":false,"notices":harness_adapters::notices(language),"next":"Review paths, targets, required coverage/reviews and prerequisites; initialize Git and use the shared task workflow."}),
                )?;
            }
            _ => return Err("unknown adapter command; use adapter help".into()),
        }
        Ok(0)
    }
    fn focused(&self, s: &Stage, filter: &str) -> Option<Result<Stage>> {
        let parsed = embedded(s)?;
        if let Ok(ref r) = parsed {
            if !["test", "test-pytest", "test-rspec"].contains(&r.operation.as_str()) {
                return None;
            }
        }
        Some(parsed.and_then(|mut r| {
            r.options.insert("filter".into(), json!(filter));
            replace_request(s.clone(), &r)
        }))
    }
    fn prerequisites(
        &self,
        root: &Path,
        s: &Stage,
        checks: &mut BTreeMap<String, bool>,
        details: &mut BTreeMap<String, Value>,
    ) -> Result<()> {
        if let Some(r) = embedded(s) {
            let r = r?;
            let mut plan = harness_adapters::plan(root, &r)?;
            resolve_tools(root, &mut plan)?;
            for step in plan {
                checks.insert(
                    format!("adapter executable:{}", step.argv[0]),
                    tool_exists(&step.argv[0]),
                );
                if let Some(os) = step.platform {
                    checks.insert(format!("platform:{os}"), os == std::env::consts::OS);
                }
            }
            details.insert(format!("adapter:{}:{}",r.adapter,r.operation),json!({"selected":true,"scope":"Executable availability; actual invocation validates dependencies and native reports"}));
        }
        Ok(())
    }
    fn owned_directory(&self, s: &Stage, dir: &str) -> bool {
        s.env.get("CARGO_TARGET_DIR").is_some_and(|v| v == dir)
            || embedded(s).is_some_and(|r| {
                r.is_ok_and(|r| r.options.get("build").and_then(Value::as_str) == Some(dir))
            })
    }
    fn iterate(&self, root: &Path, c: &Config, args: &[String]) -> Result<i32> {
        let profile = value(args, "--profile").ok_or("iterate requires --profile")?;
        let filter = value(args, "--tests").ok_or("iterate requires --tests")?;
        let target = value(args, "--target");
        let jobs = value(args, "--jobs").unwrap_or("2".into()).parse()?;
        let selected = select(c, &profile)?;
        let mut modified = config::load(root)?;
        let mut found = false;
        for id in selected {
            if let Some(r) = embedded(&modified.stages[&id]) {
                let mut r = r?;
                if ["test", "test-pytest", "test-rspec"].contains(&r.operation.as_str()) {
                    r.options.insert("filter".into(), json!(filter));
                    found = true;
                }
                if r.operation == "build" && r.adapter == "c" {
                    if let Some(ref t) = target {
                        r.options.insert("target".into(), json!(t));
                    }
                }
                modified.stages.insert(
                    id.clone(),
                    replace_request(modified.stages[&id].clone(), &r)?,
                );
            }
        }
        if !found {
            return Err("no filter-capable native test stage; select explicit feedback files for this framework".into());
        }
        // The shared verifier marks focused results ineligible; no alternate iteration store/evaluator.
        verification::verify(
            root,
            &modified,
            &profile,
            verification::VerifyOptions {
                since: None,
                staged: false,
                jobs,
                json_output: false,
                clean: false,
                tests: Some(filter),
                run_id: None,
            },
        )
    }
}
/// Generate only the shared Config v1 format. Task/review choices remain explicit repository policy.
pub fn template(
    language: &str,
    framework: Option<&str>,
    dirs: Option<(&str, &str)>,
) -> Result<Value> {
    if language == "python" && dirs.is_none() {
        return Err("python init needs --source-dir and --test-dir".into());
    }
    // Source and test folders come from the caller; the generic fallbacks are never a Python layout.
    let (source, test) = dirs.unwrap_or(("src", "tests"));
    let mut requests: Vec<(&str, &str, Value, Vec<&str>)> = match language {
        "c" => vec![
            (
                "configure",
                "configure",
                json!({"build":"build/portable"}),
                vec![],
            ),
            (
                "build",
                "build",
                json!({"build":"build/portable"}),
                vec!["configure"],
            ),
            (
                "test",
                "test",
                json!({"build":"build/portable"}),
                vec!["build"],
            ),
        ],
        "objective-c" => vec![(
            "test",
            "test",
            json!({"scheme":"REPLACE_SCHEME","destination":"platform=macOS"}),
            vec!["prepare"],
        )],
        "kotlin" => vec![
            ("test", "test", json!({}), vec![]),
            ("lint", "lint", json!({}), vec![]),
        ],
        "csharp" => vec![("test", "test", json!({"project":"REPLACE-PROJECT"}), vec![])],
        "javascript" => vec![
            ("test", "test", json!({}), vec![]),
            ("lint", "lint", json!({}), vec![]),
        ],
        "php" => vec![
            ("test", "test", json!({"paths":["tests"]}), vec![]),
            ("lint", "lint", json!({"paths":["src"]}), vec![]),
        ],
        "dart" => vec![
            ("test", "test", json!({}), vec![]),
            ("lint", "lint", json!({}), vec![]),
        ],
        "go" => vec![
            ("test", "test", json!({}), vec![]),
            ("lint", "lint", json!({}), vec![]),
        ],
        "rust" => vec![
            ("format", "format", json!({}), vec![]),
            ("lint", "lint", json!({}), vec![]),
            ("test", "test", json!({}), vec![]),
        ],
        "ruby" => vec![
            ("format", "format", json!({"paths":["lib"]}), vec![]),
            ("lint", "lint", json!({"paths":["lib"]}), vec![]),
            ("test", "test-rspec", json!({"paths":["spec"]}), vec![]),
        ],
        // CI-shaped Python starter: Ruff lint and the offline pytest run. Typecheck is not added;
        // add the typecheck operation on request.
        "python" => vec![
            ("lint", "lint", json!({"paths":[source,test]}), vec![]),
            (
                "test",
                "test-pytest",
                json!({"paths":[test],"ignore":format!("{test}/manual")}),
                vec![],
            ),
        ],
        _ => return Err("unknown language".into()),
    };
    if let Some(f) = framework {
        match (language, f) {
            ("python", "pytest") | ("ruby", "rspec") => {}
            ("python", "unittest") => {
                requests.retain(|(id, _, _, _)| *id != "test");
                requests.push(("test", "test-unittest", json!({"start":"tests"}), vec![]));
            }
            ("ruby", "minitest") => {
                requests.retain(|(id, _, _, _)| *id != "test");
                requests.push((
                    "test",
                    "test-minitest",
                    json!({"files":["test/example_test.rb"]}),
                    vec![],
                ));
            }
            _ => return Err("framework is not valid for this language".into()),
        }
    }
    let mut stages = serde_json::Map::new();
    let mut all = vec![];
    let mut edit = vec![];
    if language == "objective-c" {
        // Dependency install is a raw stage outside the adapter: adapters never install packages.
        stages.insert(
            "prepare".into(),
            json!({"argv":["pod","install","--project-directory=Tests"],"needs":[],"env":{},"coverage":[]}),
        );
        all.push("prepare");
    }
    for (id, op, options, needs) in requests {
        let req = json!({"adapter":language,"operation":op,"options":options});
        let argv = vec![
            "{harness}".into(),
            "adapter".into(),
            "run".into(),
            "--request-json".into(),
            serde_json::to_string(&req)?,
            "--report".into(),
            format!("{{run}}/{id}.json"),
            "--jobs".into(),
            "{jobs}".into(),
        ];
        stages.insert(id.into(),json!({"argv":argv,"needs":needs,"env":if language=="rust"{json!({"CARGO_TARGET_DIR":"build/harness-rust"})}else{json!({})},"report":format!("{{run}}/{id}.json"),"coverage":if id=="test"{vec!["unit-tests"]}else{vec![]}}));
        all.push(id);
        if ["format", "lint"].contains(&id) {
            edit.push(id);
        }
    }
    let mut profiles = serde_json::Map::new();
    profiles.insert("phase".into(), json!(all));
    if !edit.is_empty() {
        profiles.insert("edit".into(), json!(edit));
        profiles.insert("commit".into(), json!(edit));
    }
    Ok(
        json!({"version":1,"source_roots":match language{"ruby"=>vec!["lib","spec"],"python"=>vec![source,test],_=>vec!["src","include","tests"]},"completion_profile":"phase","profiles":profiles,"stages":stages,"owned_build_dirs":match language{"c"=>vec!["build/portable"],"rust"=>vec!["build/harness-rust"],_=>vec![]},"repository_adapter":null,"client_hooks_required":false,"launcher_required":false,"adapter_tools":{},"fingerprint_env":["CC","CXX","CFLAGS","CXXFLAGS","SDKROOT","RUSTFLAGS","RUSTUP_TOOLCHAIN","PYTHONPATH","RUBYOPT","BUNDLE_GEMFILE"],"fingerprint_files":match language{"c"=>vec!["CMakeUserPresets.json"],"go"=>vec!["go.mod","go.sum"],"dart"=>vec!["pubspec.yaml","pubspec.lock"],"php"=>vec!["composer.json","composer.lock"],"kotlin"=>vec!["settings.gradle.kts"],"javascript"=>vec!["package.json","package-lock.json"],"rust"=>vec!["rust-toolchain.toml","rust-toolchain"],"ruby"=>vec!["Gemfile.lock"],"python"=>vec!["pyproject.toml","setup.py","setup.cfg","requirements.txt","requirements-dev.txt","uv.lock","poetry.lock"],_=>vec![]},"fingerprint_tools":match language{"rust"=>vec!["cargo","rustc"],"go"=>vec!["go"],"dart"=>vec!["dart"],"php"=>vec!["php"],"javascript"=>vec!["node"],"kotlin"=>vec!["java"],"csharp"=>vec!["dotnet"],"python"=>vec!["python3","ruff"],"ruby"=>vec!["bundle","ruby"],"c"=>vec!["cmake","ctest","cc"],_=>vec!["pod","xcodebuild","xcrun"]},"hooks":{"require_task":true,"protected_prefixes":match language{"ruby"=>json!(["lib/","spec/"]),"python"=>json!([format!("{source}/"),format!("{test}/")]),_=>json!(["src/","include/","tests/","Sources/","Tests/"])},"protected_suffixes":match language{"javascript"=>vec![".js",".ts"],"csharp"=>vec![".cs"],"kotlin"=>vec![".kt"],"go"=>vec![".go"],"php"=>vec![".php"],"dart"=>vec![".dart"],"python"=>vec![".py"],"ruby"=>vec![".rb"],"rust"=>vec![".rs"],"objective-c"=>vec![".m",".mm",".h"],_=>vec![".c",".h",".cpp",".hpp"]},"editing_roles":["implementer"],"control_paths":["tools/harness/","AGENTS.md",".claude/"],"control_editing_roles":[""]},"task_types":{"change":{"required_decisions":[],"fixed_decisions":{},"required_coverage":["unit-tests"],"required_reviews":["general","compatibility"]}},"review_roles":{},"require_review_provenance":false}),
    )
}
