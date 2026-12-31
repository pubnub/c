//! Task operation dispatch and the active-task pointer for one checkout.
//!
//! Contract input belongs to `contract`, readiness to `assessment`, plan binding to `plan`,
//! and result/review evaluation to `completion`. `open` selects a task; `completion` reads
//! that pointer and calls the same evaluator as explicit `task-status`.
mod amendment;
mod approve;
mod assessment;
mod attempt;
mod completion;
mod contract;
mod cost;
mod deviation;
mod documents;
mod episodes;
mod history;
mod init;
mod outcome;
mod patch;
mod plan;
mod proof;
mod red;
mod retro;
mod review;
mod status;
mod timeline;
mod tokens;
mod transition;
mod waiver;

use self::{contract::read_for, plan::build as plan};
use crate::{
    blocked::Blocked, cli::value, evidence::write_json, model::Config, operations, Result,
};
pub use attempt::repairs_clause;
pub use completion::evaluate;
pub use contract::{plan_receipt_file, text_digest};
pub use documents::declared_draft_kind;
pub(crate) use documents::drafts_root;
pub(crate) use history::list as history;
pub use red::{plan_current, RULES_VERSION};
use serde_json::{json, Value};
pub use status::{drafts, ApprovalState, DraftState};
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    time::Duration,
};
pub(crate) use timeline::record as record_event;
pub use waiver::{approved_edit_paths, red_gate, repair_limit, requirements_covering, RedGate};

/// Shared receipts and final texts older than this are pruned when a task is opened.
const SHARED_RETENTION: Duration = Duration::from_secs(2 * 24 * 60 * 60);

/// Checkouts of this repository that may hold an active task: every existing worktree plus `root`.
///
/// Outside Git, or when `git worktree list` fails, only `root` is returned.
fn checkouts(root: &Path) -> Vec<PathBuf> {
    let mut paths = vec![root.to_path_buf()];
    let listed = std::process::Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["worktree", "list", "--porcelain"])
        .output();
    if let Some(out) = listed.ok().filter(|out| out.status.success()) {
        paths.extend(
            String::from_utf8_lossy(&out.stdout)
                .lines()
                .filter_map(|line| line.strip_prefix("worktree "))
                .map(PathBuf::from)
                .filter(|path| path.is_dir()),
        );
    }
    paths
}

/// Reviewer agent ids of the review files of every checkout's currently active task.
///
/// Their final texts are kept by pruning, so `complete` can still re-check them in any worktree.
/// A pointer counts only when its `checkout` names the directory it sits in, so stale pointers
/// from removed or moved worktrees keep nothing.
fn active_reviewers(root: &Path) -> BTreeSet<String> {
    let mut agents = BTreeSet::new();
    for checkout in checkouts(root) {
        let Ok(bytes) = fs::read(crate::state::directory(&checkout).join("active-task.json"))
        else {
            continue;
        };
        let Ok(active) = serde_json::from_slice::<Value>(&bytes) else {
            continue;
        };
        let here = crate::paths::canonicalize(&checkout).ok();
        if active["checkout"].as_str().map(PathBuf::from) != here {
            continue;
        }
        for path in active["reviews"].as_array().into_iter().flatten() {
            let Some(path) = path.as_str() else { continue };
            let Ok(bytes) = fs::read(path) else { continue };
            if let Ok(review) = serde_json::from_slice::<Value>(&bytes) {
                if let Some(agent) = review["reviewer_agent_id"].as_str() {
                    agents.insert(agent.to_owned());
                }
            }
        }
    }
    agents
}

/// Run assessment, plan creation or completion evaluation. Returns 1 for incomplete evidence.
///
/// `args` supplies --input TASK, --output PLAN or --plan PLAN, and repeated --review JSON paths.
/// Task plans must be regenerated after edits, then verified/reviewed against that final plan.
pub fn dispatch(root: &Path, c: &Config, command: &str, args: &[String]) -> Result<i32> {
    let input = value(args, "--input").ok_or("task command requires --input TASK.json")?;
    let task = read_for(root, &input, c)?;
    if command == "task-assess" {
        let mut assessed = assessment::assess_with_evidence(root, c, &task, &input)?;
        // Derived from run evidence and the records, so never part of the frozen `assess`.
        assessed["transition"] = transition::transition(root, c, &task, &input, &assessed);
        println!("{}", serde_json::to_string_pretty(&assessed)?);
        return Ok(0);
    }
    let current = plan(root, c, &task, &input)?;
    if command == "task-plan" {
        let path = value(args, "--output").ok_or("task-plan requires --output PLAN.json")?;
        write_json(Path::new(&path), &current)?;
        println!("{}", serde_json::to_string_pretty(&current)?);
        return Ok(if current["assessment"]["ready"] == true {
            0
        } else {
            1
        });
    }
    let reviews: Vec<_> = args
        .windows(2)
        .filter(|w| w[0] == "--review")
        .map(|w| w[1].clone())
        .collect();
    let result = evaluate(
        root,
        c,
        &value(args, "--input").unwrap(),
        &value(args, "--plan").ok_or("task-status requires --plan")?,
        &reviews,
    )?;
    println!("{}", serde_json::to_string_pretty(&result)?);
    Ok(if result["complete"] == true { 0 } else { 1 })
}

/// Run workflow helpers: task-init, task-verify, task-brief, task-review and the record commands.
///
/// task-init needs no active task; the others operate on the checkout's active task.
pub fn operate(root: &Path, c: &Config, command: &str, args: &[String]) -> Result<i32> {
    match command {
        "task-init" => init::init(root, c, args),
        "task-approve" => approve::run(root, c, args),
        "task-red" => red::run(root, c, args),
        "task-deviation" => deviation::run(root, c, args),
        "task-attempt" => attempt::run(root, c, args),
        "task-retro" => retro::run(root, c, args),
        "task-archive" => history::archive(root, c, args),
        "task-outcome" => outcome::run(root, c, args),
        "task-stats" => timeline::run(root, args),
        "task-verify" => init::verify_all(root, c, args),
        "task-brief" => review::brief(root, c, args),
        "task-review" => review::write(root, c, args),
        _ => Err("unknown task operation".into()),
    }
}

/// Select one task per checkout. Use separate Git worktrees for independent concurrent tasks.
/// `--input`, `--plan`, and `--reviews-dir` are resolved once to absolute paths.
pub fn open(root: &Path, c: &Config, args: &[String]) -> Result<i32> {
    let input =
        crate::paths::canonicalize(value(args, "--input").ok_or("task-open requires --input")?)?;
    let plan_path =
        crate::paths::canonicalize(value(args, "--plan").ok_or("task-open requires --plan")?)?;
    if !args.iter().any(|a| a == "--replace") {
        if let Some(refusal) = other_active_task(root, &input) {
            return Err(refusal.into());
        }
    }
    let dir =
        PathBuf::from(value(args, "--reviews-dir").ok_or("task-open requires --reviews-dir")?);
    fs::create_dir_all(&dir)?;
    let dir = crate::paths::canonicalize(dir)?;
    let task = read_for(root, input.to_str().ok_or("invalid task path")?, c)?;
    let input_text = input.to_string_lossy().into_owned();
    let expected = plan(root, c, &task, &input_text)?;
    let stored: Value = serde_json::from_slice(&fs::read(&plan_path)?)?;
    let plan_text = plan_path.to_string_lossy().into_owned();
    let replan = [
        "task-plan",
        "--input",
        &*input_text,
        "--output",
        &*plan_text,
    ];
    // Name the first recorded document that changed since task-plan wrote the plan.
    let plan_file = documents::plan_file(root, &task, &input_text)
        .map(|path| documents::relative(root, &path))
        .unwrap_or_else(|| "plan.md".into());
    for (key, file) in [
        ("task_json", input_text.clone()),
        ("plan_md", plan_file),
        ("approvals", "approval records".into()),
        ("red_baseline", "red-baseline.md".into()),
        ("deviations", "deviations.md".into()),
        (
            "amendments",
            contract::record_file(root, &input_text, amendment::KIND)
                .map(|f| f.display().to_string())
                .unwrap_or_else(|| "amendment record".into()),
        ),
    ] {
        let recorded = &stored["documents"][key];
        if !recorded.is_null() && *recorded != expected["documents"][key] {
            return Err(Blocked::new(
                "plan_stale",
                format!("plan stale: {file} changed; rerun task-plan"),
            )
            .next(replan)
            .into());
        }
    }
    if stored != expected || expected["assessment"]["ready"] != true {
        let reason = if expected["assessment"]["ready"] == true {
            "plan stale".to_owned()
        } else {
            format!(
                "plan not ready: {}",
                expected["assessment"]["gaps"]
                    .as_array()
                    .map(|gaps| gaps
                        .iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join("; "))
                    .unwrap_or_default()
            )
        };
        return Err(Blocked::new(
            "plan_stale",
            format!(
                "task-open requires a current ready task plan ({reason}); changed fields: {:?}; resolve the gaps, then rerun task-plan",
                expected
                    .as_object()
                    .unwrap()
                    .iter()
                    .filter(|(key, value)| stored.get(*key) != Some(*value))
                    .map(|(key, _)| key)
                    .collect::<Vec<_>>()
            ),
        )
        .next(replan)
        .into());
    }
    let mut reviews = Vec::new();
    for scope in task.review_scopes {
        if !scope
            .chars()
            .all(|x| x.is_ascii_alphanumeric() || x == '-' || x == '_')
        {
            return Err("unsafe review scope filename".into());
        }
        reviews.push(dir.join(format!("{scope}.json")));
    }
    // Pruning is housekeeping: a failure is reported but never blocks opening the task.
    if let Err(error) = operations::prune_shared(root, &active_reviewers(root), SHARED_RETENTION) {
        eprintln!("warning: shared receipt pruning failed: {error}");
    }
    write_json(
        &crate::state::directory(root).join("active-task.json"),
        &json!({"checkout":root,"input":input,"plan":plan_path,"plan_hash":expected["plan_hash"],"reviews":reviews,"activation":std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_nanos().to_string()}),
    )?;
    println!("{}", json!({"active":true,"task":input,"reviews":reviews}));
    Ok(0)
}

/// Refusal of `task-open` when another task is active in this checkout: a readable pointer of
/// this checkout whose input is not `input`. A pointer whose input is gone names its task unless
/// that id is archived. An unparsable pointer or one of another checkout names none.
fn other_active_task(root: &Path, input: &Path) -> Option<String> {
    let bytes = fs::read(crate::state::directory(root).join("active-task.json")).ok()?;
    let active: Value = serde_json::from_slice(&bytes).ok()?;
    let here = crate::paths::canonicalize(root).ok()?;
    let checkout = crate::paths::canonicalize(active["checkout"].as_str()?).ok()?;
    if checkout != here {
        return None;
    }
    let named = active["input"].as_str()?;
    let Ok(other) = crate::paths::canonicalize(named) else {
        let id = Path::new(named).parent()?.file_name()?.to_str()?.to_owned();
        if status::archived_ids(root).contains(&id) {
            return None;
        }
        return Some(format!(
            "task {id} is active in this checkout but its task.json is gone and it is not archived; pass --replace, or use a separate worktree"
        ));
    };
    if other == input {
        return None;
    }
    let other = documents::task_id(root, other.to_str()?)?;
    Some(format!(
        "task {other} is active in this checkout; archive it, use a separate worktree, or pass --replace"
    ))
}

/// Evaluate the active checkout task. Missing task selection is explicit incomplete evidence.
pub fn completion(root: &Path, c: &Config) -> Result<Value> {
    let path = crate::state::directory(root).join("active-task.json");
    if !path.is_file() {
        return Ok(
            json!({"schema_version":1,"complete":false,"plan_hash":null,"task_hash":null,"requirements":[],"missing":["No active task. Create a task contract and plan, then task-open --input TASK --plan PLAN --reviews-dir DIR."],"note":"Select a task before claiming verified completion."}),
        );
    }
    let active: Value = serde_json::from_slice(&fs::read(path)?)?;
    if active["checkout"] != json!(root) {
        return Err("active task belongs to another checkout".into());
    }
    let reviews: Vec<String> = serde_json::from_value(active["reviews"].clone())?;
    let mut result = evaluate(
        root,
        c,
        active["input"]
            .as_str()
            .ok_or("active task missing input")?,
        active["plan"].as_str().ok_or("active task missing plan")?,
        &reviews,
    )?;
    if !activation_matches(&active, &result["plan_comparison"]["saved_hash"]) {
        result["complete"] = json!(false);
        if let Some(missing) = result["missing"].as_array_mut() {
            missing.push(json!(
                "active task is bound to another plan hash; run task-open"
            ));
        }
    }
    Ok(result)
}

/// Older pointers have no pinned hash and remain readable until the next task-open.
pub(super) fn activation_matches(active: &Value, saved_hash: &Value) -> bool {
    active
        .get("plan_hash")
        .is_none_or(|hash| hash == saved_hash)
}

#[cfg(test)]
mod keep_tests {
    use super::*;
    use std::time::SystemTime;

    fn git(dir: &Path, args: &[&str]) {
        let status = std::process::Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .status()
            .unwrap();
        assert!(status.success(), "git {args:?} failed");
    }

    #[test]
    fn reviewers_of_other_worktrees_are_kept_and_stale_pointers_are_not() {
        let parent = tempfile::tempdir().unwrap();
        let main = parent.path().join("main");
        let wt = parent.path().join("wt");
        fs::create_dir_all(&main).unwrap();
        git(&main, &["init", "-q"]);
        git(
            &main,
            &[
                "-c",
                "user.email=t@example.invalid",
                "-c",
                "user.name=t",
                "commit",
                "-q",
                "--allow-empty",
                "-m",
                "init",
            ],
        );
        git(
            &main,
            &["worktree", "add", "-q", wt.to_str().unwrap(), "-b", "wt"],
        );
        let main = crate::paths::canonicalize(&main).unwrap();
        let wt_canonical = crate::paths::canonicalize(&wt).unwrap();

        // The worktree has an active task whose review names reviewer "open-agent".
        let review = wt.join("reviews-sdk.json");
        fs::write(
            &review,
            json!({"reviewer_agent_id":"open-agent"}).to_string(),
        )
        .unwrap();
        let wt_state = crate::state::directory(&wt);
        fs::create_dir_all(&wt_state).unwrap();
        fs::write(
            wt_state.join("active-task.json"),
            json!({"checkout":wt_canonical,"reviews":[review]}).to_string(),
        )
        .unwrap();
        // A stale pointer in the main checkout names some other directory: it keeps nothing.
        let main_state = crate::state::directory(&main);
        fs::create_dir_all(&main_state).unwrap();
        fs::write(
            main_state.join("active-task.json"),
            json!({"checkout":"/nonexistent/elsewhere","reviews":[review]}).to_string(),
        )
        .unwrap();

        let agents = active_reviewers(&main);
        assert!(agents.contains("open-agent"), "{agents:?}");
        assert_eq!(agents.len(), 1, "{agents:?}");

        // The other worktree's old text survives pruning because its task is still active.
        let store = operations::shared_dir(&main);
        fs::create_dir_all(store.join("reviews")).unwrap();
        let text = store.join("reviews/open-agent.final.txt");
        fs::write(&text, "text").unwrap();
        let old = fs::OpenOptions::new().write(true).open(&text).unwrap();
        old.set_modified(SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1))
            .unwrap();
        operations::prune_shared(&main, &agents, std::time::Duration::from_secs(24 * 60 * 60))
            .unwrap();
        assert!(text.is_file());
    }
}
