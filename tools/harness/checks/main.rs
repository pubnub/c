//! Repository check utility. It has no task, job, review or completion dispatcher.
use harness_core::{extensions::RepositoryAdapter, *};
use pubnub_checks::PUBNUB;
use serde_json::{json, Value};
fn run() -> Result<i32> {
    let _ = ctrlc::set_handler(|| {
        harness_core::process::CANCELLED.store(true, std::sync::atomic::Ordering::SeqCst)
    });
    let args: Vec<String> = std::env::args().skip(1).collect();
    let root = harness_core::paths::canonicalize(
        value(&args, "--root").ok_or("repository check requires --root")?,
    )?;
    std::env::set_current_dir(&root)?;
    let c = load(&root)?;
    if let Some(value) = c
        .repository_tool
        .as_ref()
        .and_then(|s| s.options.get("tidy_major"))
    {
        if !value
            .as_u64()
            .is_some_and(|n| n > 0 && n <= u32::MAX as u64)
        {
            return Err("repository_tool.options.tidy_major must be a positive integer".into());
        }
    }

    let at = args.iter().position(|s| s == "--root").unwrap();
    let rest = &args[at + 2..];
    if let Some(query) = value(rest, "--query") {
        let payload: Value = serde_json::from_str(
            &value(rest, "--request-json").ok_or("query requires --request-json")?,
        )?;
        if payload["protocol_version"] != 1 {
            return Err("unsupported query protocol".into());
        }
        let result = match query.as_str() {
            "describe" => {
                json!({"protocol_version":1,"name":PUBNUB.name(),"help":PUBNUB.help(),"commands":pubnub_checks::checks::capabilities(),"operations":["check","doctor","iterate","commit-selection"],"queries":["prerequisites","focused"],"environment":PUBNUB.stage_environment(),"configure_environment":PUBNUB.configure_environment(),"configure_directories":PUBNUB.configure_directories(),"extra_inputs":PUBNUB.extra_inputs(&root)})
            }
            "prerequisites" => {
                let stage: Stage = serde_json::from_value(payload["stage"].clone())?;
                let mut checks = BTreeMap::new();
                let mut details = BTreeMap::new();
                PUBNUB.prerequisites(&root, &stage, &mut checks, &mut details)?;
                json!({"protocol_version":1,"checks":checks,"details":details})
            }
            "focused" => {
                let stage: Stage = serde_json::from_value(payload["stage"].clone())?;
                let tests = payload["tests"].as_str().ok_or("focus requires tests")?;
                let stage = PUBNUB.focused(&stage, tests).transpose()?;
                json!({"protocol_version":1,"stage":stage})
            }
            _ => return Err("unknown repository protocol query".into()),
        };
        println!("{}", serde_json::to_string(&result)?);
        return Ok(0);
    }
    match rest.first().map(String::as_str) {
        Some("check") => PUBNUB.check(&root, &rest[1..], &c.source_roots),
        Some("doctor") if rest.iter().any(|s| s == "--json") => {
            if rest.iter().any(|s| s == "--fix") {
                return Err("Use doctor --tools --json to inspect; installation is a separate doctor --fix operation".into());
            }
            let result = pubnub_checks::toolchain::inspect_json(&root);
            let ready = result["ready"] == true;
            println!("{}", serde_json::to_string(&result)?);
            Ok(if ready { 0 } else { 2 })
        }
        Some("doctor") => PUBNUB.doctor_tools(&root, &rest[1..]),
        Some("iterate") => PUBNUB.iterate(&root, &c, &rest[1..]),
        Some("commit-selection") => pubnub_checks::commit_selection::dispatch(&root, &rest[1..]),
        _ => Err(
            "repository utility supports check, doctor, iterate and protocol metadata only".into(),
        ),
    }
}
use std::collections::BTreeMap;
fn main() {
    match run() {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            if std::env::args().any(|s| s == "--json") {
                println!(
                    "{}",
                    serde_json::json!({"schema_version":1,"kind":"error","success":false,"error":{"code":"blocked","message":e.to_string()},"exit_code":2})
                );
            }
            eprintln!("BLOCKED: {e}");
            std::process::exit(2)
        }
    }
}
