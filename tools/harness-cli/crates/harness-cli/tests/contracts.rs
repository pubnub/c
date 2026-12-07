//! The actual standalone binary exercises the same task/review/job/verification engine as the SDK.
use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    path::PathBuf,
    process::{Command, Output, Stdio},
};
const BIN: &str = env!("CARGO_BIN_EXE_harness");
/// plan.md beside a fixture task.json: edit scope plus the waiver of requirement R1.
const PLAN_MD: &str = "# Plan\n\n## Edit paths\n\n- src/\n- lib/\n- tests/\n- docs/\n- pkg/\n- tools/\n\n## Red targets\n\n| Requirement | CTest test | Expected failure |\n|---|---|---|\n\n## Reviewed-only exceptions\n\n| Requirement | Reason |\n|---|---|\n| R1 | fixture exercises the workflow, not test coverage |\n";
/// spec.md body for a fixture whose requirement R1 reads \"Selected behavior passes\".
const SPEC_MD: &str = "# Spec\n\n## Requirements\n\n### R1\n\nSelected behavior passes\n";
struct Repo {
    _dir: tempfile::TempDir,
    root: PathBuf,
    config: Value,
    /// Folder put first on PATH for every CLI call of this fixture; None keeps the host PATH.
    path_prefix: Option<PathBuf>,
}
/// Assert that a job wait passes; on failure print the wait output and the job's own files.
fn job_wait_passes(r: &Repo, id: &str, timeout: &str) {
    let o = r.call(&["job", "wait", id, "--timeout", timeout]);
    let dir = r.root.join(".harness/jobs").join(id);
    let read = |name: &str| fs::read_to_string(dir.join(name)).unwrap_or_else(|e| format!("<{e}>"));
    assert!(
        o.status.success(),
        "job wait {id} did not pass\nwait stdout:\n{}\nwait stderr:\n{}\nstatus.json:\n{}\nstderr.log:\n{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr),
        read("status.json"),
        read("stderr.log")
    );
}
fn json_out(o: &Output) -> Value {
    serde_json::from_slice(&o.stdout).unwrap_or_else(|e| {
        panic!(
            "{e}: {} / {}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        )
    })
}
impl Repo {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let argv = json!([
            std::env::current_exe().unwrap(),
            "--ignored",
            "--exact",
            "process_fixture",
            "--nocapture"
        ]);
        let config = json!({"version":1,"client_hooks_required":false,"launcher_required":false,"source_roots":["lib","src","tests"],"completion_profile":"phase","profiles":{"phase":["test"],"commit":["static"]},"stages":{"test":{"argv":argv,"coverage":["unit-tests"],"env":{"UNIFIED_FIXTURE":"pass"}},"static":{"argv":argv,"env":{"UNIFIED_FIXTURE":"pass"}}},"task_types":{"change":{"required_decisions":[],"fixed_decisions":{},"required_coverage":["unit-tests"],"required_reviews":["general","compatibility"]}},"hooks":{"protected_prefixes":["src/","lib/"],"protected_suffixes":[".py",".rb"],"editing_roles":["writer"],"control_paths":["tools/harness/"],"control_editing_roles":[""]}});
        let r = Self {
            _dir: dir,
            root,
            config,
            path_prefix: None,
        };
        r.save();
        fs::write(r.root.join(".gitignore"), ".harness/\nbuild/\n").unwrap();
        fs::create_dir(r.root.join("src")).unwrap();
        fs::write(r.root.join("src/example.py"), "# baseline\n").unwrap();
        r.git(&["init", "-q"]);
        r.git(&["add", "."]);
        r.git(&[
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "commit",
            "-qm",
            "baseline",
        ]);
        r
    }
    fn save(&self) {
        let p = self.root.join("tools/harness/harness.json");
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, serde_json::to_vec_pretty(&self.config).unwrap()).unwrap();
    }
    fn git(&self, args: &[&str]) -> String {
        let o = Command::new("git")
            .arg("-C")
            .arg(&self.root)
            .args(args)
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        String::from_utf8(o.stdout).unwrap()
    }
    fn command(&self) -> Command {
        self.command_at(&self.root)
    }
    fn command_at(&self, root: &std::path::Path) -> Command {
        let mut command = Command::new(BIN);
        // Keep launcher settings out of fixture children without modifying the test process.
        for key in [
            "HARNESS_CONFIG",
            "HARNESS_LAUNCHER",
            "HARNESS_REQUIRED",
            "HARNESS_INHERIT_PROCESS_GROUP",
            "HARNESS_CHANGED_JSON",
            "HARNESS_STALE_BINARY",
        ] {
            command.env_remove(key);
        }
        command.arg("--root").arg(root);
        if let Some(prefix) = &self.path_prefix {
            let path = std::env::join_paths(
                std::iter::once(prefix.clone())
                    .chain(std::env::split_paths(&std::env::var_os("PATH").unwrap())),
            )
            .unwrap();
            command.env("PATH", path);
        }
        command
    }
    fn call(&self, args: &[&str]) -> Output {
        self.command().args(args).output().unwrap()
    }
    fn task(&self) -> PathBuf {
        self.root.join(".harness/task.json")
    }
    fn plan(&self) -> PathBuf {
        self.root.join(".harness/plan.json")
    }
    fn prepare(&self) {
        self.prepare_with(PLAN_MD, json!([{"id":"R1","outcome":"Selected behavior passes","evidence_required":["unit-tests"]}]));
    }
    /// Write task.json (requirements as given) and `.harness/plan.md`, then plan and open the task.
    fn prepare_with(&self, plan_md: &str, requirements: Value) {
        fs::create_dir_all(self.root.join(".harness")).unwrap();
        let t = json!({"schema_version":1,"kind":"change","baseline":self.git(&["rev-parse","HEAD"]).trim(),"profiles":["phase"],"requirements":requirements,"decisions":{},"unresolved":[],"review_scopes":["general","compatibility"]});
        fs::write(self.task(), serde_json::to_vec(&t).unwrap()).unwrap();
        fs::write(self.root.join(".harness/plan.md"), plan_md).unwrap();
        self.replan();
    }
    fn replan(&self) {
        assert!(self
            .call(&[
                "task-plan",
                "--input",
                self.task().to_str().unwrap(),
                "--output",
                self.plan().to_str().unwrap()
            ])
            .status
            .success());
        assert!(self
            .call(&[
                "task-open",
                "--input",
                self.task().to_str().unwrap(),
                "--plan",
                self.plan().to_str().unwrap(),
                "--reviews-dir",
                self.root.join(".harness/reviews").to_str().unwrap()
            ])
            .status
            .success());
    }
    /// Record an approval over the reviewer patch, which a task with review scopes requires.
    fn approve(&self, scope: &str) {
        let brief = self.call(&["task-brief", "--patch"]);
        assert!(
            brief.status.success(),
            "{}",
            String::from_utf8_lossy(&brief.stderr)
        );
        let o = self.call(&["task-review", "--scope", scope, "--status", "APPROVED"]);
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    }
    fn hook(&self, event: &str, data: Value) -> Output {
        let mut p = self
            .command()
            .args(["hook", event])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        p.stdin
            .take()
            .unwrap()
            .write_all(data.to_string().as_bytes())
            .unwrap();
        p.wait_with_output().unwrap()
    }
}
#[test]
#[ignore]
fn process_fixture() {
    match std::env::var("UNIFIED_FIXTURE")
        .unwrap_or_default()
        .as_str()
    {
        "pass" => {}
        "fail" => std::process::exit(1),
        "slow" => std::thread::sleep(std::time::Duration::from_secs(2)),
        "long" => std::thread::sleep(std::time::Duration::from_secs(30)),
        _ => std::process::exit(2),
    }
}
#[test]
fn standalone_exposes_every_workflow_and_language_schema() {
    let r = Repo::new();
    let o = r.call(&["capabilities"]);
    assert!(o.status.success());
    let v = json_out(&o);
    for command in [
        "task-init",
        "task-plan",
        "task-verify",
        "task-review",
        "complete",
        "job",
        "progress",
        "checkpoint",
        "restore",
        "hook",
        "self-check",
    ] {
        assert!(v["workflow_commands"]
            .as_array()
            .unwrap()
            .contains(&json!(command)));
    }
    assert_eq!(v["operations"].as_array().unwrap().len(), 52);
    assert!(r
        .call(&["capabilities", "--adapter", "python"])
        .status
        .success());
    assert!(!r
        .call(&["capabilities", "--adapter", "missing"])
        .status
        .success());
    assert!(r.call(&["schema"]).status.success());
}
#[test]
fn init_outputs_the_same_config_schema_for_every_language() {
    for lang in ["c", "objective-c", "rust", "ruby", "python"] {
        let r = Repo::new();
        let mut args = vec![
            "adapter",
            "init",
            "--language",
            lang,
            "--output",
            "generated.json",
        ];
        if lang == "python" {
            // Python needs its folders; the other languages keep their generic starter.
            args.extend(["--source-dir", "pkg", "--test-dir", "tests"]);
        }
        let o = r.call(&args);
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        let c: Value =
            serde_json::from_slice(&fs::read(r.root.join("generated.json")).unwrap()).unwrap();
        assert_eq!(c["version"], 1);
        assert!(c["stages"].is_object());
        assert!(!c["profiles"]["phase"].is_object());
        assert!(r
            .call(&["--config", "generated.json", "plan", "--all"])
            .status
            .success());
        assert!(!r
            .call(&[
                "adapter",
                "init",
                "--language",
                lang,
                "--output",
                "generated.json"
            ])
            .status
            .success());
    }
}
#[test]
fn operation_requirements_are_listed_and_init_prints_language_notices() {
    let r = Repo::new();
    let detail = json_out(&r.call(&[
        "capabilities",
        "--adapter",
        "javascript",
        "--operation",
        "test-web",
    ]));
    let requirements = detail["operations"][0]["requirements"].as_array().unwrap();
    assert!(requirements
        .iter()
        .any(|note| note.as_str().unwrap().contains("karma-junit-reporter")));
    let plain = json_out(&r.call(&["capabilities", "--adapter", "c", "--operation", "build"]));
    assert_eq!(plain["operations"][0]["requirements"], json!([]));
    let init = json_out(&r.call(&[
        "adapter",
        "init",
        "--language",
        "javascript",
        "--output",
        "generated.json",
    ]));
    let notices = init["notices"].as_array().unwrap();
    assert!(notices
        .iter()
        .any(|note| note.as_str().unwrap().starts_with("test-web: ")));
    let c = Repo::new();
    let none = json_out(&c.call(&[
        "adapter",
        "init",
        "--language",
        "c",
        "--output",
        "generated.json",
    ]));
    assert_eq!(none["notices"], json!([]));
}
#[test]
fn git_runtime_is_worktree_private_and_drafts_remain_editable() {
    let r = Repo::new();
    fs::write(r.root.join("tools/harness/git-state"), "").unwrap();
    r.git(&["add", "tools/harness/git-state"]);
    r.git(&[
        "-c",
        "user.name=Fixture",
        "-c",
        "user.email=fixture@example.invalid",
        "commit",
        "-qm",
        "enable Git-backed runtime",
    ]);
    let main = json_out(&r.call(&["paths", "--json"]));
    let state = PathBuf::from(main["runtime"].as_str().unwrap());
    assert!(state.ends_with(".git/harness"));
    assert!(r
        .call(&["task-init", "--kind", "change", "--id", "fixture"])
        .status
        .success());
    // Drafts live per worktree beside the runtime state, not in the checkout.
    assert_eq!(main["drafts"], json!(state.join("tasks")));
    assert!(state.join("tasks/fixture/task.json").is_file());
    assert!(!r.root.join(".harness/tasks").exists());
    r.prepare();
    assert!(r.call(&["task-verify"]).status.success());
    assert!(state.join("active-task.json").is_file());
    assert!(state.join("current").is_file());
    assert!(!r.root.join(".harness/current").exists());

    let linked = tempfile::tempdir().unwrap();
    r.git(&[
        "worktree",
        "add",
        "--detach",
        linked.path().to_str().unwrap(),
        "HEAD",
    ]);
    let result = r.command_at(linked.path()).arg("paths").output().unwrap();
    assert!(result.status.success());
    let other = json_out(&result);
    assert_ne!(other["runtime"], main["runtime"]);
    assert_ne!(other["drafts"], main["drafts"]);
    assert_eq!(other["shared"], main["shared"]);
    assert!(!PathBuf::from(other["runtime"].as_str().unwrap())
        .join("active-task.json")
        .exists());
}

#[test]
fn test_author_role_can_edit_test_sources_but_not_shared_or_production_paths() {
    let mut r = Repo::new();
    r.config["hooks"]["test_editing_roles"] = json!(["test-designer"]);
    r.config["hooks"]["protected_prefixes"] = json!(["src/", "tests/"]);
    r.config["hooks"]["protected_suffixes"] = json!([".py", ".c"]);
    r.save();
    let pre = |name| {
        r.hook(
            "pre-tool",
            json!({
                "agent_type": "test-designer",
                "tool_name": "Write",
                "tool_input": {"file_path": r.root.join(name)}
            }),
        )
    };
    let allowed = pre("tests/core/callback_units.c");
    assert!(allowed.status.success());
    assert!(!String::from_utf8_lossy(&allowed.stdout).contains("\"deny\""));
    for name in [
        "src/client.c",
        "tests/CMakeLists.txt",
        "tests/support/shared.h",
        "README.md",
    ] {
        let denied = pre(name);
        assert!(denied.status.success());
        assert_eq!(
            json_out(&denied)["hookSpecificOutput"]["permissionDecision"],
            "deny"
        );
    }
}

#[test]
fn task_init_allocates_distinct_local_ids_without_a_ticket() {
    let r = Repo::new();
    let init = || r.call(&["task-init", "--kind", "change"]);
    let first = json_out(&init());
    let second = json_out(&init());
    assert!(first["id"].as_str().unwrap().starts_with("LOCAL-"));
    assert_ne!(first["id"], second["id"]);
    assert!(std::path::Path::new(first["created"].as_str().unwrap()).is_file());
    assert!(std::path::Path::new(second["created"].as_str().unwrap()).is_file());
}

#[test]
fn full_two_review_task_completion_is_available_without_sdk() {
    let r = Repo::new();
    r.prepare();
    let summary = r.root.join(".harness/outcome.md");
    fs::write(&summary, "# Fixed fixture").unwrap();
    let archive = || {
        r.call(&[
            "task-archive",
            "--id",
            "LOCAL-fixture",
            "--summary",
            summary.to_str().unwrap(),
        ])
    };
    assert_eq!(archive().status.code(), Some(1));
    assert_eq!(json_out(&r.call(&["task-history"]))["entries"], json!([]));
    assert!(!r.call(&["complete"]).status.success());
    assert!(r.call(&["task-verify"]).status.success());
    assert!(!r.call(&["complete"]).status.success());
    // A task with review scopes is reviewed against a patch; completion needs it.
    assert!(r.call(&["task-brief", "--patch"]).status.success());
    r.approve("general");
    assert!(!r.call(&["complete"]).status.success());
    r.approve("compatibility");
    let o = r.call(&["complete"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stdout));
    assert_eq!(json_out(&o)["complete"], true);
    let written = archive();
    assert!(
        written.status.success(),
        "{}",
        String::from_utf8_lossy(&written.stderr)
    );
    let entry = json_out(&written);
    let id = entry["entry"].as_str().unwrap();
    assert_eq!(entry["created"], true);
    // The pointer is gone, so a second archive has no active task to read.
    assert!(!archive().status.success());
    let list = json_out(&r.call(&["task-history", "--task", "LOCAL-fixture"]));
    assert_eq!(list["entries"].as_array().unwrap().len(), 1);
    assert_eq!(list["entries"][0]["task_id"], "LOCAL-fixture");
    assert!(list["entries"][0].get("summary").is_none());
    let worktree = tempfile::tempdir().unwrap();
    r.git(&[
        "worktree",
        "add",
        "--detach",
        worktree.path().to_str().unwrap(),
        "HEAD",
    ]);
    let detail = r
        .command_at(worktree.path())
        .args(["task-history", "--entry", id])
        .output()
        .unwrap();
    assert!(
        detail.status.success(),
        "{}",
        String::from_utf8_lossy(&detail.stderr)
    );
    assert_eq!(
        json_out(&detail)["entries"][0]["summary"],
        "# Fixed fixture"
    );
    assert_eq!(
        r.call(&["task-history", "--entry", "../invalid"])
            .status
            .code(),
        Some(2)
    );
    assert!(r.call(&["self-check"]).status.success());
    // Selecting the task again and then changing its source blocks the archive.
    r.replan();
    fs::write(r.root.join("src/example.py"), "changed source").unwrap();
    assert_eq!(archive().status.code(), Some(1));
}
#[test]
fn task_archive_clears_active_pointer() {
    let r = Repo::new();
    r.prepare();
    let summary = r.root.join(".harness/outcome.md");
    fs::write(&summary, "# Fixed fixture").unwrap();
    assert!(r.call(&["task-verify"]).status.success());
    assert!(r.call(&["task-brief", "--patch"]).status.success());
    r.approve("general");
    r.approve("compatibility");
    assert!(r.call(&["complete"]).status.success());
    let pointer = r.root.join(".harness/active-task.json");
    assert!(pointer.is_file());
    let archived = r.call(&[
        "task-archive",
        "--id",
        "LOCAL-fixture",
        "--summary",
        summary.to_str().unwrap(),
    ]);
    assert!(
        archived.status.success(),
        "{}",
        String::from_utf8_lossy(&archived.stderr)
    );
    assert!(!pointer.exists(), "archive left the active-task pointer");
    // No stale plan is read any more: complete reports no active task instead.
    let after = r.call(&["complete"]);
    assert!(!after.status.success());
    assert_eq!(
        json_out(&r.call(&["task-history", "--task", "LOCAL-fixture"]))["entries"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn task_history_pruning_previews_and_keeps_newest_handoffs() {
    let r = Repo::new();
    let dir = r.root.join(".git/harness-shared/history");
    fs::create_dir_all(&dir).unwrap();
    let older = "1".repeat(64);
    let newer = "2".repeat(64);
    for (id, time) in [(&older, 1), (&newer, 2)] {
        let row = json!({"entry":id, "task_id":"fixture", "completed_at_ms":time});
        fs::write(dir.join(format!("{id}.json")), row.to_string()).unwrap();
    }
    fs::write(dir.join("unrelated.json"), "keep this").unwrap();
    let preview = json_out(&r.call(&["task-history", "--prune-keep", "1"]));
    assert_eq!(preview["preview"], true);
    assert_eq!(preview["candidates"][0]["entry"], older);
    assert!(dir.join(format!("{older}.json")).is_file());
    let done = json_out(&r.call(&["task-history", "--prune-keep", "1", "--apply"]));
    assert_eq!(done["removed"], json!([older]));
    assert!(dir.join(format!("{newer}.json")).is_file());
    assert!(dir.join("unrelated.json").is_file());
    assert!(!r.call(&["task-history", "--apply"]).status.success());
}

#[test]
fn task_approval_digests_and_prerequisites_gate_completion() {
    let r = Repo::new();
    r.prepare();
    let mut task: Value = serde_json::from_slice(&fs::read(r.task()).unwrap()).unwrap();
    let review = |stage: &str, body: &str, prerequisites: Vec<Value>| {
        // Approval paths are relative to the drafts root (`.harness/tasks` in this fixture).
        let path = format!("fixture/{stage}.md");
        let file = r.root.join(".harness/tasks").join(&path);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, body).unwrap();
        let digest = r.git(&["hash-object", "--no-filters", "--", file.to_str().unwrap()]);
        json!({"path": path, "digest": digest.trim(), "approver_ref": "fixture approval",
               "prerequisites": prerequisites})
    };
    let intent = review("intent", "intent", vec![]);
    let spec = review("spec", SPEC_MD, vec![intent["digest"].clone()]);
    let plan = review(
        "plan",
        PLAN_MD,
        vec![intent["digest"].clone(), spec["digest"].clone()],
    );
    task["approvals"] = json!({"intent":intent,"spec":spec,"plan":plan});
    let save = |task: &Value| fs::write(r.task(), serde_json::to_vec(task).unwrap()).unwrap();
    let assess = || json_out(&r.call(&["task-assess", "--input", r.task().to_str().unwrap()]));
    save(&task);
    assert_eq!(assess()["ready"], true);
    r.replan();
    assert!(r.call(&["task-verify"]).status.success());
    r.approve("general");
    r.approve("compatibility");
    assert!(r.call(&["complete"]).status.success());
    let changed = review("intent", "changed intent", vec![]);
    assert_eq!(
        assess()["gaps"][0],
        "stale human approval: intent; review it and its dependents again"
    );
    assert_eq!(json_out(&r.call(&["complete"]))["complete"], false);
    task["approvals"]["intent"] = changed;
    save(&task);
    assert_eq!(
        assess()["gaps"][0],
        "stale human approval prerequisites: spec"
    );
    task["approvals"]["intent"] = Value::Null;
    save(&task);
    assert_eq!(assess()["gaps"][0], "human approval required: intent");
}

#[test]
fn source_contract_and_policy_changes_invalidate_approvals() {
    let r = Repo::new();
    r.prepare();
    assert!(r.call(&["task-verify"]).status.success());
    r.approve("general");
    r.approve("compatibility");
    assert!(r.call(&["complete"]).status.success());
    fs::write(r.root.join("src/example.py"), "# changed\n").unwrap();
    assert!(!r.call(&["complete"]).status.success());
    r.replan();
    assert!(r.call(&["task-verify"]).status.success());
    assert!(!r.call(&["complete"]).status.success());
    r.approve("general");
    r.approve("compatibility");
    assert!(r.call(&["complete"]).status.success());
    let mut task: Value = serde_json::from_slice(&fs::read(r.task()).unwrap()).unwrap();
    task["requirements"][0]["outcome"] = json!("Changed acceptance");
    fs::write(r.task(), serde_json::to_vec(&task).unwrap()).unwrap();
    assert!(!r.call(&["complete"]).status.success());
}
#[test]
fn new_failure_supersedes_pass_and_plan_cannot_cross_checkouts() {
    let mut r = Repo::new();
    r.prepare();
    assert!(r.call(&["task-verify"]).status.success());
    r.approve("general");
    r.approve("compatibility");
    r.config["stages"]["test"]["env"]["UNIFIED_FIXTURE"] = json!("fail");
    r.save();
    r.replan();
    assert!(!r.call(&["task-verify"]).status.success());
    assert!(!r.call(&["complete"]).status.success());
    let other = Repo::new();
    fs::create_dir_all(other.root.join(".harness")).unwrap();
    fs::copy(r.task(), other.task()).unwrap();
    fs::copy(r.plan(), other.plan()).unwrap();
    fs::copy(
        r.root.join(".harness/plan.md"),
        other.root.join(".harness/plan.md"),
    )
    .unwrap();
    assert!(!other
        .call(&[
            "task-open",
            "--input",
            other.task().to_str().unwrap(),
            "--plan",
            other.plan().to_str().unwrap(),
            "--reviews-dir",
            other.root.join(".harness/reviews").to_str().unwrap()
        ])
        .status
        .success());
}
#[test]
fn checkpoint_restore_and_index_guard_are_shared() {
    let r = Repo::new();
    let o = r.call(&["checkpoint", "--id", "before"]);
    assert!(o.status.success());
    fs::write(r.root.join("src/example.py"), "# edited\n").unwrap();
    assert!(!r.call(&["check", "index"]).status.success());
    assert!(r
        .call(&["restore", "src/example.py", "--checkpoint", "before"])
        .status
        .success());
    assert_eq!(
        fs::read_to_string(r.root.join("src/example.py")).unwrap(),
        "# baseline\n"
    );
}
#[test]
fn client_adapter_routes_writes_and_stop_is_passive_on_read_only() {
    let r = Repo::new();
    let o=r.hook("pre-tool",json!({"tool_name":"Edit","tool_input":{"file_path":r.root.join("src/example.py")},"agent_type":"mechanical-editor"}));
    assert!(o.status.success());
    assert_eq!(
        json_out(&o)["hookSpecificOutput"]["permissionDecision"],
        "deny"
    );
    let s = r.hook("stop", json!({"session_id":"test","stop_hook_active":true}));
    assert!(s.status.success());
    assert!(!String::from_utf8_lossy(&s.stdout).contains("additionalContext"));
}
#[test]
fn client_none_preserves_explicit_task_completion() {
    let r = Repo::new();
    let o = r
        .command()
        .arg("self-check")
        .env("HARNESS_CLIENT", "none")
        .output()
        .unwrap();
    assert!(o.status.success());
    assert_eq!(json_out(&o)["client"], "none");
}
#[test]
fn focused_details_never_supply_coverage() {
    let r = Repo::new();
    let details = json!({"focused":true});
    let s = harness_core::model::StageResult {
        id: "test".into(),
        status: "passed".into(),
        exit_code: Some(0),
        seconds: 0.,
        stdout: String::new(),
        stderr: String::new(),
        diagnostics: vec![],
        diagnostic_summary: Default::default(),
        coverage: vec!["unit-tests".into()],
        details,
    };
    assert!(!s.counts_as_evidence());
    assert!(r.call(&["plan", "--all"]).status.success());
}
#[test]
#[cfg(unix)]
fn detached_profile_and_task_jobs_have_same_lifecycle() {
    let mut r = Repo::new();
    r.config["stages"]["test"]["env"]["UNIFIED_FIXTURE"] = json!("slow");
    r.save();
    r.prepare();
    let o = r.call(&["task-verify", "--detach"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let text = String::from_utf8(o.stdout).unwrap();
    let id = text
        .lines()
        .next()
        .unwrap()
        .strip_prefix("STARTED job=")
        .unwrap();
    assert!(!r
        .call(&["job", "wait", id, "--timeout", "1"])
        .status
        .success());
    job_wait_passes(&r, id, "20");
    assert!(!r.call(&["complete"]).status.success());
    r.approve("general");
    r.approve("compatibility");
    let done = r.call(&["complete"]);
    assert!(
        done.status.success(),
        "{}",
        String::from_utf8_lossy(&done.stdout)
    );
    let o = r.call(&["verify", "--detach"]);
    assert!(o.status.success());
    let first = String::from_utf8(o.stdout).unwrap();
    let id = first
        .lines()
        .find_map(|l| l.strip_prefix("DETACHED run="))
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap();
    assert!(r
        .call(&["progress", "--wait", id, "--timeout", "20"])
        .status
        .success());
}
#[test]
#[cfg(unix)]
fn cancellation_cannot_create_success() {
    let mut r = Repo::new();
    r.config["stages"]["test"]["env"]["UNIFIED_FIXTURE"] = json!("long");
    r.save();
    r.prepare();
    let o = r.call(&["task-verify", "--detach"]);
    assert!(o.status.success());
    let text = String::from_utf8(o.stdout).unwrap();
    let id = text
        .lines()
        .next()
        .unwrap()
        .strip_prefix("STARTED job=")
        .unwrap();
    assert!(r.call(&["job", "cancel", id]).status.success());
    assert!(!r
        .call(&["job", "wait", id, "--timeout", "20"])
        .status
        .success());
    assert!(!r.call(&["complete"]).status.success());
}

#[cfg(unix)]
fn native(r: &mut Repo, xml: Option<&str>, exit: i32, filtered: bool) {
    use std::os::unix::fs::PermissionsExt;
    let code=format!("#!/bin/sh\nset -eu\nfor a in \"$@\"; do case \"$a\" in --junitxml=*) report=${{a#--junitxml=}};; esac; done\n{}\nexit {exit}\n",xml.map(|x|format!("printf '%s' \"{x}\" > \"$report\"")).unwrap_or_default());
    let tool = r.root.join("python3");
    fs::write(&tool, code).unwrap();
    fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).unwrap();
    fs::create_dir_all(r.root.join("tests")).unwrap();
    let mut options = json!({"paths":["tests"]});
    if filtered {
        options["filter"] = json!("one");
    }
    let req = serde_json::to_string(
        &json!({"adapter":"python","operation":"test-pytest","options":options}),
    )
    .unwrap();
    // adapter_tools holds names only: the fake python3 is found through a PATH prefix on the root.
    r.config["adapter_tools"] = json!({"python3":"python3"});
    r.path_prefix = Some(r.root.clone());
    r.config["stages"]["test"] = json!({"argv":["{harness}","adapter","run","--request-json",req,"--report","{run}/native.json"],"report":"{run}/native.json","coverage":["unit-tests"]});
    r.save();
}
#[test]
fn adapter_tools_reject_paths_with_path_instructions() {
    let mut r = Repo::new();
    r.config["adapter_tools"] = json!({"python3":"/usr/bin/python3"});
    r.save();
    let o = r.call(&["plan", "--all", "--summary", "--json"]);
    assert!(!o.status.success());
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert!(
        stderr.contains("adapter_tools.python3 must be a tool name"),
        "{stderr}"
    );
    assert!(stderr.contains("PATH"), "{stderr}");
}
#[test]
#[cfg(unix)]
fn native_reports_cannot_pass_on_exit_zero_alone() {
    for (xml, exit, ok) in [
        (
            Some("<testsuite><testcase name='one'/></testsuite>"),
            0,
            true,
        ),
        (Some("<testsuite/>"), 0, false),
        (
            Some("<testsuite><testcase><skipped/></testcase></testsuite>"),
            0,
            false,
        ),
        (
            Some("<testsuite><testcase><failure/></testcase></testsuite>"),
            0,
            false,
        ),
        (Some("bad xml"), 0, false),
        (None, 0, false),
        (Some("<testsuite><testcase/></testsuite>"), 1, false),
    ] {
        let mut r = Repo::new();
        native(&mut r, xml, exit, false);
        let o = r.call(&["verify", "--json"]);
        assert_eq!(
            o.status.success(),
            ok,
            "{}",
            String::from_utf8_lossy(&o.stderr)
        );
        let v = json_out(&o);
        assert_eq!(v["status"] == "passed", ok);
    }
}
#[test]
#[cfg(unix)]
fn filtered_native_pass_cannot_satisfy_complete() {
    let mut r = Repo::new();
    native(
        &mut r,
        Some("<testsuite><testcase name='one'/></testsuite>"),
        0,
        false,
    );
    r.prepare();
    assert!(r.call(&["verify", "--tests", "one"]).status.success());
    assert!(!r.call(&["complete"]).status.success());
    assert!(!r
        .call(&["task-review", "--scope", "general", "--status", "APPROVED"])
        .status
        .success());
}
#[test]
fn atomic_options_and_schemas_match_the_runtime() {
    let r = Repo::new();
    let schema = json_out(&r.call(&["schema"]));
    assert!(schema["repository"]["properties"]["stages"].is_object());
    let cap = json_out(&r.call(&["capabilities"]));
    assert_eq!(
        cap["workflow_options"]["verify"]["flags"],
        json!(harness_core::cli::argument_spec("verify").1)
    );
    for op in cap["operations"].as_array().unwrap() {
        let s = schema["request"]["oneOf"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| {
                s["properties"]["adapter"]["const"] == op["adapter"]
                    && s["properties"]["operation"]["const"] == op["operation"]
            })
            .unwrap();
        assert_eq!(s["properties"]["options"], op["options_schema"]);
    }
}
#[test]
fn removed_portable_frontend_cannot_create_a_second_store() {
    let r = Repo::new();
    assert!(!r
        .call(&["portable", "verify", "--policy", "portable.json"])
        .status
        .success());
    assert!(!r.root.join(".harness/portable").exists());
}
#[test]
fn commit_profile_is_not_a_final_matrix_and_baseline_stays_pinned() {
    let r = Repo::new();
    let o = r.call(&["task-init", "--kind", "change", "--id", "checkpoint-task"]);
    assert!(o.status.success());
    let path = r.root.join(".harness/tasks/checkpoint-task/task.json");
    let before: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    fs::write(r.root.join("src/example.py"), "# checkpoint commit\n").unwrap();
    r.git(&["add", "src/example.py"]);
    r.git(&[
        "-c",
        "user.name=Fixture",
        "-c",
        "user.email=fixture@example.invalid",
        "commit",
        "-qm",
        "checkpoint",
    ]);
    let after: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    assert_eq!(before["baseline"], after["baseline"]);
    assert_ne!(
        before["baseline"].as_str().unwrap(),
        r.git(&["rev-parse", "HEAD"]).trim()
    );
    let o = r.call(&["verify", "--profile", "commit", "--json"]);
    assert!(o.status.success());
    let v = json_out(&o);
    assert_eq!(v["stages"].as_array().unwrap().len(), 1);
    assert_eq!(v["stages"][0]["id"], "static");
}

#[test]
fn repository_selection_and_client_identity_are_bound() {
    let mut r = Repo::new();
    r.config["repository_adapter"] = Value::Null;
    r.save();
    let cap = json_out(&r.call(&["capabilities"]));
    assert!(cap["repository_adapter"].is_null());
    let o = r
        .command()
        .args(["verify", "--json"])
        .env("HARNESS_CLIENT", "none")
        .output()
        .unwrap();
    assert!(o.status.success());
    assert_eq!(json_out(&r.call(&["status"]))["fresh"], false);
    r.config["repository_adapter"] = json!("missing");
    r.save();
    assert!(!r.call(&["verify"]).status.success());
    assert!(r.call(&["capabilities"]).status.success());
}
#[test]
fn client_installed_binary_hooks_are_observed_separately() {
    let mut r = Repo::new();
    r.config["client_hooks_required"] = json!(true);
    r.save();
    let mut hooks = serde_json::Map::new();
    for (event, op) in [
        ("SessionStart", "session-start"),
        ("UserPromptSubmit", "prompt-start"),
        ("PreToolUse", "pre-tool"),
        ("PostToolUse", "post-edit"),
        ("Stop", "stop"),
        ("SessionEnd", "session-end"),
        ("SubagentStart", "subagent-start"),
        ("SubagentStop", "subagent-stop"),
    ] {
        let matcher = match event {
            "PreToolUse" => "Edit|MultiEdit|Write|NotebookEdit|Read|Bash|Agent",
            "PostToolUse" => "Edit|Write",
            _ => "",
        };
        hooks.insert(
            event.into(),
            json!([{"matcher":matcher,"hooks":[{"type":"command","command":format!("harness hook {op}")}]}]),
        );
    }
    fs::create_dir_all(r.root.join(".claude")).unwrap();
    fs::write(
        r.root.join(".claude/settings.json"),
        serde_json::to_vec(&json!({"hooks":hooks})).unwrap(),
    )
    .unwrap();
    let o = r.call(&["self-check"]);
    assert!(o.status.success());
    let v = json_out(&o);
    assert_eq!(v["hooks"]["PreToolUse"]["configured"], true);
    assert_eq!(v["hooks"]["PreToolUse"]["observed"], false);
    r.hook(
        "pre-tool",
        json!({"tool_name":"Read","tool_input":{"file_path":"src/example.py"}}),
    );
    assert_eq!(
        json_out(&r.call(&["self-check"]))["hooks"]["PreToolUse"]["observed"],
        true
    );
}

#[test]
fn sole_executable_reports_its_shared_name() {
    let r = Repo::new();
    let out = r.call(&["version"]);
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8(out.stdout).unwrap().trim(),
        format!("harness {}", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn named_repository_extension_requires_executable_configuration() {
    let mut r = Repo::new();
    let out = r.call(&["check", "repository-rule"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("check is not registered"));
    r.config["repository_adapter"] = json!("unregistered");
    r.save();
    let out = r.call(&["task-init", "--kind", "change", "--id", "extension"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("repository_tool"));
}

#[test]
fn machine_help_is_a_compact_index_with_focused_details_and_no_verification() {
    let r = Repo::new();
    let index = json_out(&r.call(&["help", "--json"]));
    assert_eq!(index["kind"], "command_catalog");
    assert!(index["commands"].as_array().unwrap().len() > 30);
    for row in index["commands"].as_array().unwrap() {
        let id = row["id"].as_str().unwrap();
        let detail = json_out(&r.call(&["help", "--json", "--command", id]));
        assert_eq!(detail["id"], id);
        assert!(detail["output"]["success_meaning"].is_string());
        assert!(detail["side_effects"].is_array());
        let (values, flags) = harness_core::cli::argument_spec(id);
        let options = detail["options"].as_array().unwrap();
        assert_eq!(options.len(), values.len() + flags.len());
        for name in values.iter().chain(flags) {
            assert!(options.iter().any(|o| o["name"] == *name));
        }
    }
    let detail = json_out(&r.call(&["verify", "--help", "--json"]));
    assert_eq!(detail["id"], "verify");
    assert!(!r.root.join(".harness/runs").exists());
    let error = r.call(&["help", "--json", "--command", "imaginary"]);
    assert_eq!(error.status.code(), Some(2));
    assert_eq!(json_out(&error)["kind"], "error");
}

#[test]
fn machine_repository_discovery_and_scoped_schemas_do_not_require_source_reads() {
    let r = Repo::new();
    let profiles = json_out(&r.call(&["plan", "--all", "--summary", "--json"]));
    assert!(profiles["profiles"]["phase"].get("stages").is_none());
    assert_eq!(profiles["task_kinds"], json!(["change"]));
    let tasks = json_out(&r.call(&["inspect", "--section", "tasks", "--json"]));
    assert_eq!(
        tasks["task_types"]["change"]["required_coverage"],
        json!(["unit-tests"])
    );
    for section in ["reviews", "tools", "profiles"] {
        assert!(r
            .call(&["inspect", "--section", section, "--json"])
            .status
            .success());
    }
    let schema = json_out(&r.call(&["schema", "--name", "task", "--json"]));
    assert_eq!(schema["name"], "task");
    assert_eq!(schema["schema"]["type"], "object");
    assert_eq!(
        r.call(&["schema", "--name", "imaginary", "--json"])
            .status
            .code(),
        Some(2)
    );
    assert!(r
        .call(&["capabilities", "--adapter", "python", "--json"])
        .status
        .success());
    assert!(r.call(&["capabilities", "--repository"]).status.success());
}

#[test]
fn explain_json_is_bounded_and_does_not_change_verification() {
    let r = Repo::new();
    assert!(r.call(&["verify"]).status.success());
    let current = fs::read_to_string(r.root.join(".harness/current")).unwrap();
    let id = current.trim();
    let out = r.call(&["explain", id, "--json", "--limit", "1"]);
    assert!(out.status.success());
    let result = json_out(&out);
    assert_eq!(result["status"], "passed");
    for stage in result["stages"].as_array().unwrap() {
        for log in stage["logs"].as_array().unwrap() {
            assert!(log["lines"].as_array().unwrap().len() <= 1);
        }
    }
    assert_eq!(
        r.call(&["explain", id, "--json", "--stage", "imaginary"])
            .status
            .code(),
        Some(2)
    );
}

#[cfg(unix)]
fn repository_script(r: &mut Repo, body: &str) -> PathBuf {
    let file = r.root.join(".harness/custom/tool.sh");
    fs::create_dir_all(file.parent().unwrap()).unwrap();
    fs::write(&file, body).unwrap();
    r.config["repository_adapter"] = json!("example");
    r.config["repository_tool"] =
        json!({"argv":["bash",file],"fingerprint_files":[".harness/custom/tool.sh"]});
    r.save();
    file
}
#[cfg(unix)]
const REPOSITORY_SCRIPT: &str = r###"#!/usr/bin/env bash
set -eu
query=""
while [ "$#" -gt 0 ]; do
  if [ "$1" = --query ]; then query="$2"; break; fi
  shift
done
case "$query" in
 describe) printf '%s\n' '{"protocol_version":1,"name":"example","help":"example repository checks","commands":[],"environment":{},"extra_inputs":[]}' ;;
 prerequisites) printf '%s\n' '{"protocol_version":1,"checks":{},"details":{}}' ;;
 focused) printf '%s\n' '{"protocol_version":1,"stage":null}' ;;
 *) exit 2 ;;
esac
"###;

#[cfg(unix)]
#[test]
fn external_repository_tool_works_without_features_and_ignored_inputs_bind_freshness() {
    let mut r = Repo::new();
    let file = repository_script(&mut r, REPOSITORY_SCRIPT);
    let caps = json_out(&r.call(&["capabilities", "--repository"]));
    assert_eq!(caps["repository"]["name"], "example");
    assert_eq!(caps["repository"]["transport"], "executable-v1");
    assert!(r.call(&["verify"]).status.success());
    assert!(r.call(&["status"]).status.success());
    fs::write(
        &file,
        format!("{REPOSITORY_SCRIPT}\n# changed ignored helper input\n"),
    )
    .unwrap();
    assert_eq!(r.call(&["status"]).status.code(), Some(1));
    assert_eq!(json_out(&r.call(&["status"]))["fresh"], false);
}

#[cfg(unix)]
#[test]
fn malformed_missing_wrong_version_or_failing_repository_tools_cannot_pass() {
    for body in ["exit 1\n","printf bad\n", "printf '%s' '{\"protocol_version\":2,\"name\":\"example\",\"help\":\"x\",\"commands\":[]}'\n"] {
        let mut r=Repo::new();repository_script(&mut r,body);
        assert_eq!(r.call(&["verify"]).status.code(),Some(2));
        let help=r.call(&["help","--json"]);assert!(help.status.success());
        assert_eq!(json_out(&help)["repository_tool"]["available"],false);
        assert!(!r.root.join(".harness/runs").exists());
    }
    let mut r = Repo::new();
    let file = repository_script(&mut r, REPOSITORY_SCRIPT);
    fs::remove_file(file).unwrap();
    assert_eq!(r.call(&["verify"]).status.code(), Some(2));
}

#[cfg(unix)]
#[test]
fn rustfmt_requires_an_explicit_manifest_and_uses_the_given_one() {
    let r = Repo::new();
    fs::write(r.root.join("Cargo.toml"), "[workspace]\n").unwrap();
    fs::write(r.root.join("tools/harness/Cargo.toml"), "[workspace]\n").unwrap();
    let dir = r.root.join("fake-tools");
    fs::create_dir_all(&dir).unwrap();
    let fake = dir.join("cargo");
    fs::write(
        &fake,
        r#"#!/bin/sh
printf '%s\n' "$@" > .harness/formatter-args
"#,
    )
    .unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).unwrap();
    let path = std::env::join_paths(
        std::iter::once(dir).chain(std::env::split_paths(&std::env::var_os("PATH").unwrap())),
    )
    .unwrap();
    let bare = r
        .command()
        .args(["check", "rustfmt"])
        .env("PATH", &path)
        .output()
        .unwrap();
    assert!(!bare.status.success());
    let bare_text = format!(
        "{}{}",
        String::from_utf8_lossy(&bare.stdout),
        String::from_utf8_lossy(&bare.stderr)
    );
    assert!(bare_text.contains("--manifest-path"), "{bare_text}");
    assert!(!r.root.join(".harness/formatter-args").exists());
    let out = r
        .command()
        .args([
            "check",
            "rustfmt",
            "--manifest-path",
            "tools/harness/Cargo.toml",
        ])
        .env("PATH", &path)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(fs::read_to_string(r.root.join(".harness/formatter-args"))
        .unwrap()
        .contains(r.root.join("tools/harness/Cargo.toml").to_str().unwrap()));
}

#[test]
fn self_check_is_not_ready_when_a_policy_required_matcher_lacks_a_tool() {
    let mut r = Repo::new();
    r.config["client_hooks_required"] = json!(true);
    r.config["hooks"]["required_matchers"] = json!([
        {"event": "PreToolUse", "marker": "hook pre-tool", "tools": ["Edit", "NotebookEdit"]}
    ]);
    r.save();
    fs::create_dir_all(r.root.join(".claude")).unwrap();
    fs::write(
        r.root.join(".claude/settings.json"),
        serde_json::to_vec(&json!({"hooks": {"PreToolUse": [
            {"matcher": "Edit", "hooks": [{"type": "command", "command": "harness hook pre-tool"}]}
        ]}}))
        .unwrap(),
    )
    .unwrap();
    let o = r.call(&["self-check"]);
    let v = json_out(&o);
    assert_eq!(v["ready"], false);
    assert_eq!(v["matcher_gaps"][0]["missing"], json!(["NotebookEdit"]));
}

#[cfg(unix)]
#[test]
fn detached_json_acknowledges_launch_and_returns_structured_wait_arguments() {
    let r = Repo::new();
    let start = r.call(&["verify", "--detach", "--json"]);
    assert!(start.status.success());
    let ack = json_out(&start);
    assert_eq!(ack["kind"], "run_started");
    assert_eq!(ack["verification_complete"], false);
    let run = ack["run_id"].as_str().unwrap();
    assert!(r
        .call(&["progress", "--wait", run, "--json", "--timeout", "20"])
        .status
        .success());
    r.prepare();
    let start = r.call(&["task-verify", "--detach", "--json"]);
    assert!(start.status.success());
    let ack = json_out(&start);
    assert_eq!(ack["kind"], "job_started");
    assert_eq!(ack["verification_complete"], false);
    job_wait_passes(&r, ack["job_id"].as_str().unwrap(), "20");
    assert!(!r.call(&["complete"]).status.success());
    let bad = r.call(&["task-verify", "--json"]);
    assert_eq!(bad.status.code(), Some(2));
    assert_eq!(json_out(&bad)["kind"], "error");
}

#[cfg(unix)]
#[test]
fn a_custom_checker_does_not_override_generic_iteration_or_doctor_implicitly() {
    let mut r = Repo::new();
    repository_script(&mut r, REPOSITORY_SCRIPT);
    let doctor = r.call(&["doctor", "--tools", "--json"]);
    assert!(json_out(&doctor)["ready"].is_boolean());
    let iterate = r.call(&[
        "iterate",
        "--profile",
        "phase",
        "--target",
        "unit",
        "--tests",
        "x",
    ]);
    assert_eq!(iterate.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&iterate.stderr).contains("no filter-capable native test stage")
    );
}

#[cfg(unix)]
#[test]
fn declared_metadata_queries_are_strict_and_oversized_discovery_is_bounded() {
    let mut r = Repo::new();
    let malformed = REPOSITORY_SCRIPT
        .replace(
            "\"commands\":[]",
            "\"commands\":[],\"queries\":[\"prerequisites\"]",
        )
        .replace("\"checks\":{}", "\"checks\":[]");
    repository_script(&mut r, &malformed);
    let doctor = r.call(&["doctor", "--profile", "phase", "--json"]);
    assert_eq!(doctor.status.code(), Some(2));
    assert_eq!(json_out(&doctor)["kind"], "error");
    let mut r = Repo::new();
    repository_script(&mut r, "printf '%270000s' 'x'\n");
    let out = r.call(&["verify", "--json"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("256 KiB"));
    assert!(out.stdout.len() < 4096);
}

#[test]
fn native_capabilities_support_a_small_index_and_one_exact_operation() {
    let r = Repo::new();
    let index = json_out(&r.call(&["capabilities", "--adapter", "python", "--summary"]));
    for item in index["operations"].as_array().unwrap() {
        assert!(item.get("options_schema").is_none());
        assert!(item["details_argv"].is_array());
    }
    let detail = json_out(&r.call(&[
        "capabilities",
        "--adapter",
        "python",
        "--operation",
        "test-pytest",
    ]));
    let ops = detail["operations"].as_array().unwrap();
    assert_eq!(ops.len(), 1);
    assert_eq!(ops[0]["options_schema"]["type"], "object");
    assert_eq!(
        r.call(&["capabilities", "--operation", "test-pytest"])
            .status
            .code(),
        Some(2)
    );
    assert_eq!(
        r.call(&[
            "capabilities",
            "--adapter",
            "python",
            "--operation",
            "missing"
        ])
        .status
        .code(),
        Some(2)
    );
}

#[test]
fn every_advertised_schema_node_explains_its_purpose() {
    fn check(value: &Value, path: &str) {
        let Some(node) = value.as_object() else {
            return; // Boolean schemas have no annotation fields.
        };
        assert!(
            node.get("description")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.trim().is_empty()),
            "schema description missing at {path}"
        );
        for key in [
            "properties",
            "$defs",
            "patternProperties",
            "dependentSchemas",
        ] {
            if let Some(children) = node.get(key).and_then(Value::as_object) {
                for (name, child) in children {
                    check(child, &format!("{path}/{key}/{name}"));
                }
            }
        }
        for key in [
            "items",
            "additionalProperties",
            "contains",
            "not",
            "if",
            "then",
            "else",
        ] {
            if let Some(child) = node.get(key) {
                check(child, &format!("{path}/{key}"));
            }
        }
        for key in ["oneOf", "anyOf", "allOf", "prefixItems"] {
            if let Some(children) = node.get(key).and_then(Value::as_array) {
                for (index, child) in children.iter().enumerate() {
                    check(child, &format!("{path}/{key}/{index}"));
                }
            }
        }
    }
    let r = Repo::new();
    let schemas = json_out(&r.call(&["schema"]));
    // Ten document schemas plus one result schema per JSON command without a contract.
    assert_eq!(
        schemas.as_object().unwrap().len(),
        harness_core::machine::SCHEMA_NAMES.len()
    );
    for (name, schema) in schemas.as_object().unwrap() {
        check(schema, name);
    }
    let capabilities = json_out(&r.call(&["capabilities"]));
    for operation in capabilities["operations"].as_array().unwrap() {
        check(&operation["options_schema"], "capabilities/options_schema");
    }
}

#[test]
fn inline_profile_and_stage_guidance_preserve_legacy_selection() {
    let mut r = Repo::new();
    let before = json_out(&r.call(&["plan", "--profile", "phase", "--details", "--json"]));
    let stages = r.config["profiles"]["phase"].clone();
    r.config["profiles"]["phase"] = json!({"stages":stages,"description":"Default behavior tests","when":"After a coherent component change","limitations":["No device coverage"]});
    r.config["stages"]["test"]["description"] = json!("Execute the fixture only when selected.");
    r.config["profile_info"] =
        json!({"phase":{"description":"old text","when":"legacy timing","limitations":[]}});
    r.save();
    let after = json_out(&r.call(&["plan", "--profile", "phase", "--details", "--json"]));
    assert_eq!(
        before["profiles"]["phase"]["stages"],
        after["profiles"]["phase"]["stages"]
    );
    assert_eq!(
        after["profiles"]["phase"]["info"]["description"],
        "Default behavior tests"
    );
    assert_eq!(
        after["profiles"]["phase"]["stage_details"][0]["description"],
        "Execute the fixture only when selected."
    );
    assert!(json_out(&r.call(&["check", "config", "--json"]))["valid"] == true);
    r.config["profiles"]["phase"] = json!({"stages":stages});
    r.save();
    assert!(r.call(&["check", "config", "--json"]).status.success());
    r.config["profiles"]["phase"] = stages;
    r.save();
    assert!(r.call(&["check", "config", "--json"]).status.success());
}

#[test]
fn config_check_rejects_schema_errors_and_semantic_graph_errors() {
    let mut r = Repo::new();
    let original = r.config.clone();
    for (pointer, value) in [
        ("/stages/test/timeout_seconds", json!(0)),
        ("/stages/test/description", json!(42)),
        (
            "/profiles/phase",
            json!({"stages":["test"],"descripton":"typo"}),
        ),
        ("/profiles/phase", json!({"stages":["missing"]})),
        ("/completion_profile", json!("missing")),
    ] {
        r.config = original.clone();
        // Create optional fields before replacing them through a JSON pointer.
        if pointer.ends_with("description") {
            r.config["stages"]["test"]["description"] = json!("");
        }
        if pointer.ends_with("timeout_seconds") {
            r.config["stages"]["test"]["timeout_seconds"] = json!(600);
        }
        *r.config.pointer_mut(pointer).unwrap() = value;
        r.save();
        let result = r.call(&["check", "config", "--json"]);
        assert_eq!(
            result.status.code(),
            Some(1),
            "{pointer}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        let value: Value = serde_json::from_slice(&result.stdout).unwrap();
        assert_eq!(value["valid"], false);
        assert!(!value["errors"].as_array().unwrap().is_empty());
    }
    r.config = original;
    r.config["stages"]["test"]["needs"] = json!(["test"]);
    r.save();
    assert_eq!(
        r.call(&["check", "config", "--json"]).status.code(),
        Some(1)
    );
    assert_eq!(
        r.call(&["check", "config", "--unknown"]).status.code(),
        Some(2)
    );
}

#[test]
fn config_check_validates_fragments_and_expanded_templates_without_executing_them() {
    let mut r = Repo::new();
    r.config["includes"] = json!(["fragment.json"]);
    let path = r.root.join("tools/harness/fragment.json");
    fs::write(&path, json!({"stages":{"extra":{"argv":["missing-program"],"description":"Not executed by validation"}}}).to_string()).unwrap();
    r.save();
    assert!(r.call(&["check", "config", "--json"]).status.success());
    fs::write(
        &path,
        json!({"stages":{"extra":{"argv":["unused"],"description":false}}}).to_string(),
    )
    .unwrap();
    assert_eq!(
        r.call(&["check", "config", "--json"]).status.code(),
        Some(1)
    );
    fs::write(&path, json!({"profiles":{"extra":["test"]}}).to_string()).unwrap();
    assert_eq!(
        r.call(&["check", "config", "--json"]).status.code(),
        Some(1)
    );
    fs::write(&path, json!({"stage_templates":{"sample":{"argv":"{{command}}","description":"Template guidance"}},"stage_instances":{"extra":{"template":"sample","bindings":{"command":["missing-program"]},"description":"Instance guidance"}}}).to_string()).unwrap();
    assert!(r.call(&["check", "config", "--json"]).status.success());
    r.config["profiles"]["phase"] = json!({"stages":["extra"]});
    r.save();
    let plan = json_out(&r.call(&["plan", "--details", "--json"]));
    assert_eq!(
        plan["profiles"]["phase"]["stage_details"][0]["description"],
        "Instance guidance"
    );
    fs::write(&path, json!({"stage_templates":{"sample":{"argv":"{{command}}"}},"stage_instances":{"extra":{"template":"sample","bindings":{"command":[]}}}}).to_string()).unwrap();
    assert_eq!(
        r.call(&["check", "config", "--json"]).status.code(),
        Some(1)
    );
}

/// Parse stdout as exactly one JSON value, whatever the exit status.
fn single_json(o: &Output) -> Value {
    let text = String::from_utf8_lossy(&o.stdout);
    let mut values = serde_json::Deserializer::from_str(&text).into_iter::<Value>();
    let first = values
        .next()
        .unwrap_or_else(|| {
            panic!(
                "empty stdout; stderr: {}",
                String::from_utf8_lossy(&o.stderr)
            )
        })
        .unwrap_or_else(|e| panic!("{e}: {text}"));
    assert!(values.next().is_none(), "more than one JSON value: {text}");
    first
}

fn strings(args: &[&str]) -> Vec<String> {
    args.iter().map(|s| (*s).to_owned()).collect()
}

#[cfg(unix)]
#[test]
fn every_command_accepts_json_and_prints_one_json_value() {
    let r = Repo::new();
    assert!(r.call(&["verify"]).status.success());
    let run = fs::read_to_string(r.root.join(".harness/current"))
        .unwrap()
        .trim()
        .to_owned();
    r.prepare();
    let aux = r.root.join(".harness/aux");
    fs::create_dir_all(&aux).unwrap();
    let (pairs, usage, review, plan2) = (
        aux.join("pairs.json"),
        aux.join("usage.jsonl"),
        aux.join("review.json"),
        aux.join("plan2.json"),
    );
    fs::write(&pairs, "[]").unwrap();
    fs::write(&usage, "").unwrap();
    fs::write(&review, "{}").unwrap();
    let ack = json_out(&r.call(&["task-verify", "--detach", "--json"]));
    let first_job = ack["job_id"].as_str().unwrap().to_owned();
    job_wait_passes(&r, &first_job, "30");
    let (task, plan) = (r.task(), r.plan());
    let (task, plan, reviews) = (
        task.to_str().unwrap().to_owned(),
        plan.to_str().unwrap().to_owned(),
        r.root.join(".harness/reviews").to_str().unwrap().to_owned(),
    );
    let (pairs, usage, review, plan2) = (
        pairs.to_str().unwrap(),
        usage.to_str().unwrap(),
        review.to_str().unwrap(),
        plan2.to_str().unwrap(),
    );
    // Minimal valid arguments per command id; the test appends --json (run and adapter place it
    // where their grammar requires). A new command id fails here until it gets a row.
    let probes: Vec<(&str, Vec<String>)> = vec![
        ("help", strings(&["help"])),
        ("version", strings(&["version"])),
        ("capabilities", strings(&["capabilities", "--adapter", "c"])),
        ("adapter", strings(&["adapter", "help"])),
        ("schema", strings(&["schema", "--name", "task"])),
        ("plan", strings(&["plan", "--all", "--summary"])),
        ("inspect", strings(&["inspect", "--section", "tools"])),
        ("recommend", strings(&["recommend"])),
        ("doctor", strings(&["doctor"])),
        ("verify", strings(&["verify"])),
        ("status", strings(&["status"])),
        ("explain", strings(&["explain", &run])),
        ("run", strings(&["run", "--json", "--", "git", "--version"])),
        ("check", strings(&["check", "index"])),
        (
            "iterate",
            strings(&[
                "iterate",
                "--profile",
                "phase",
                "--target",
                "t",
                "--tests",
                "x",
            ]),
        ),
        (
            "task-init",
            strings(&["task-init", "--kind", "change", "--id", "probe"]),
        ),
        (
            "task-approve",
            strings(&[
                "task-approve",
                "--input",
                &task,
                "--stage",
                "intent",
                "--approver-ref",
                "probe",
                "--decision",
                "probe",
            ]),
        ),
        ("task-migrate-drafts", strings(&["task-migrate-drafts"])),
        ("task-assess", strings(&["task-assess", "--input", &task])),
        (
            "task-plan",
            strings(&["task-plan", "--input", &task, "--output", plan2]),
        ),
        (
            "task-open",
            strings(&[
                "task-open",
                "--input",
                &task,
                "--plan",
                &plan,
                "--reviews-dir",
                &reviews,
            ]),
        ),
        (
            "task-status",
            strings(&["task-status", "--input", &task, "--plan", &plan]),
        ),
        ("task-verify", strings(&["task-verify", "--detach"])),
        ("task-brief", strings(&["task-brief"])),
        (
            "task-review",
            strings(&["task-review", "--scope", "general", "--status", "APPROVED"]),
        ),
        ("paths", strings(&["paths"])),
        ("task-history", strings(&["task-history"])),
        (
            "task-archive",
            strings(&["task-archive", "--id", "probe", "--summary", pairs]),
        ),
        ("complete", strings(&["complete"])),
        ("review-pack", strings(&["review-pack"])),
        (
            "review-record",
            strings(&["review-record", "--input", review]),
        ),
        ("review-status", strings(&["review-status"])),
        ("progress", strings(&["progress"])),
        ("job", strings(&["job", "status", &first_job])),
        ("timings", strings(&["timings"])),
        ("usage-report", strings(&["usage-report", "--input", usage])),
        ("activity", strings(&["activity"])),
        ("checkpoint", strings(&["checkpoint", "--id", "probe"])),
        ("restore", strings(&["restore", "src/example.py", "--list"])),
        ("hook", strings(&["hook", "pre-tool"])),
        ("self-check", strings(&["self-check"])),
        ("compare", strings(&["compare", "--input", pairs])),
        ("cost-report", strings(&["cost-report", "--input", pairs])),
    ];
    let catalog = json_out(&r.call(&["help", "--json"]));
    let mut second_job = None;
    for row in catalog["commands"].as_array().unwrap() {
        let id = row["id"].as_str().unwrap();
        let (_, base) = probes
            .iter()
            .find(|(name, _)| *name == id)
            .unwrap_or_else(|| panic!("no --json probe for command {id}"));
        let mut argv = base.clone();
        if id != "run" {
            argv.push("--json".into());
        }
        let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
        let out = if id == "hook" {
            // The hook reads its event from stdin like a real host would.
            let mut child = r
                .command()
                .args(&refs)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            child
                .stdin
                .take()
                .unwrap()
                .write_all(
                    json!({"tool_name":"Edit","tool_input":{"file_path":r.root.join("src/example.py")},"agent_type":"mechanical-editor"})
                        .to_string()
                        .as_bytes(),
                )
                .unwrap();
            child.wait_with_output().unwrap()
        } else {
            r.call(&refs)
        };
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stderr.contains("unsupported argument"),
            "{id} rejected --json: {stderr}"
        );
        let value = single_json(&out);
        if id == "task-verify" {
            second_job = value["job_id"].as_str().map(str::to_owned);
        }
    }
    if let Some(job) = second_job {
        job_wait_passes(&r, &job, "30");
    }
}

#[test]
fn help_text_lists_each_command_once_and_names_hook_prompt_start() {
    let r = Repo::new();
    let help = r.call(&["help"]);
    assert!(help.status.success());
    let text = String::from_utf8(help.stdout).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    let leading = |token: &str| {
        lines
            .iter()
            .filter(|l| {
                l.strip_prefix("  ").is_some_and(|rest| {
                    !rest.starts_with(' ')
                        && rest.split_whitespace().next().is_some_and(|w| w == token)
                })
            })
            .count()
    };
    let catalog = json_out(&r.call(&["help", "--json"]));
    for row in catalog["commands"].as_array().unwrap() {
        let id = row["id"].as_str().unwrap();
        let expected = if id == "check" { 5 } else { 1 };
        assert_eq!(
            leading(id),
            expected,
            "command {id} must lead exactly {expected} help line(s)"
        );
    }
    for action in ["config", "rustfmt", "markdown", "index", "junit"] {
        let count = lines
            .iter()
            .filter(|l| {
                l.trim_start().starts_with(&format!("check {action}"))
                    && l.starts_with("  ")
                    && !l.starts_with("   ")
            })
            .count();
        assert_eq!(count, 1, "check {action} must be listed once");
    }
    assert!(text.contains("hook session-start|prompt-start|pre-tool|post-edit|stop|session-end"));
    assert!(text.contains("check rustfmt --manifest-path FILE"));
    assert!(text.contains("help --json is the machine catalog"));
    assert!(text.contains("legacy; task work uses task-brief and task-review"));
}

#[test]
fn help_json_flag_effect_is_explicit_for_every_command() {
    let r = Repo::new();
    let catalog = json_out(&r.call(&["help", "--json"]));
    for row in catalog["commands"].as_array().unwrap() {
        let id = row["id"].as_str().unwrap();
        let detail = json_out(&r.call(&["help", "--json", "--command", id]));
        let effect = detail["output"]["json_flag_effect"].as_str().unwrap();
        assert!(
            ["format", "no_op", "requires"].contains(&effect),
            "{id}: {effect}"
        );
        assert!(
            detail["options"]
                .as_array()
                .unwrap()
                .iter()
                .any(|o| o["name"] == "--json"),
            "{id} must list --json"
        );
        let expected = match id {
            "task-verify" => "requires",
            "help" | "verify" | "explain" | "progress" | "version" | "check" | "iterate"
            | "run" | "adapter" => "format",
            _ => "no_op",
        };
        assert_eq!(effect, expected, "{id}");
    }
    let task_verify = json_out(&r.call(&["help", "--json", "--command", "task-verify"]));
    assert_eq!(task_verify["output"]["json_requires"], json!(["--detach"]));
    let hook = json_out(&r.call(&["help", "--json", "--command", "hook"]));
    assert_eq!(hook["output"]["default_format"], "client_protocol");
    let pack = json_out(&r.call(&["help", "--json", "--command", "review-pack"]));
    assert!(pack["side_effects"]
        .as_array()
        .unwrap()
        .contains(&json!("writes_local_state")));
    let shared = json_out(&r.call(&["help", "--json", "--command", "check rustfmt"]));
    assert_eq!(shared["output"]["json_flag_effect"], "format");
}

#[test]
fn version_json_names_the_runner_and_its_build_stamp() {
    let r = Repo::new();
    let out = r.call(&["version", "--json"]);
    assert!(out.status.success());
    let v = single_json(&out);
    assert_eq!(v["kind"], "version");
    assert_eq!(v["schema_version"], 1);
    assert_eq!(v["runner_version"], env!("CARGO_PKG_VERSION"));
    assert!(v["source_hash"].is_null() || v["source_hash"].is_string());
}

#[cfg(unix)]
#[test]
fn run_json_reports_argv_exit_code_logs_and_byte_counts() {
    let r = Repo::new();
    let out = r.call(&[
        "run",
        "--json",
        "--",
        "sh",
        "-c",
        "printf out; printf err >&2; exit 3",
    ]);
    assert_eq!(out.status.code(), Some(1));
    let v = single_json(&out);
    assert_eq!(v["kind"], "run");
    assert_eq!(v["exit_code"], 3);
    assert_eq!(v["argv"][0], "sh");
    assert_eq!(v["bytes"], json!({"stdout":3,"stderr":3}));
    assert_eq!(
        fs::read_to_string(v["stdout_log"].as_str().unwrap()).unwrap(),
        "out"
    );
    assert!(fs::metadata(v["stderr_log"].as_str().unwrap()).is_ok());
    let plain = single_json(&r.call(&["run", "--", "sh", "-c", "exit 0"]));
    assert!(
        plain.get("kind").is_none(),
        "plain run keeps its legacy shape"
    );
}

#[test]
fn check_json_wraps_shared_actions_with_unchanged_exit_codes() {
    let r = Repo::new();
    let pass = r.call(&["check", "index", "--json"]);
    assert_eq!(pass.status.code(), Some(0));
    let v = single_json(&pass);
    assert_eq!(v["kind"], "check");
    assert_eq!(v["action"], "index");
    assert_eq!(v["status"], "passed");
    assert_eq!(v["exit_code"], 0);
    assert_eq!(v["diagnostics"], json!([]));
    assert!(fs::read_to_string(v["logs"]["stdout"].as_str().unwrap())
        .unwrap()
        .contains("PASS index"));
    let blocked = r.call(&["check", "markdown", "--json"]);
    assert_eq!(blocked.status.code(), Some(2));
    let v = single_json(&blocked);
    assert_eq!(v["status"], "blocked");
    assert_eq!(v["exit_code"], 2);
    assert!(v["diagnostics"][0]["message"]
        .as_str()
        .unwrap()
        .contains("markdown requires explicit --file"));
    let missing = single_json(&r.call(&["check", "junit", "absent.xml", "--json"]));
    assert_eq!(missing["files"], json!(["absent.xml"]));
    assert_eq!(missing["status"], "blocked");
}

#[cfg(unix)]
#[test]
fn repository_check_and_iterate_json_use_the_same_envelopes() {
    let mut r = Repo::new();
    let body = r###"#!/usr/bin/env bash
set -eu
query=""
for arg in "$@"; do if [ "${prev:-}" = --query ]; then query="$arg"; fi; prev="$arg"; done
case "$query" in
 describe) printf '%s\n' '{"protocol_version":1,"name":"example","help":"example","commands":[{"id":"check demo-pass","reports_tests":true},{"id":"check demo-fail","reports_tests":true},{"id":"check demo-empty","reports_tests":true},{"id":"check demo-skipped","reports_tests":true},{"id":"check demo-plain"}],"operations":["check","iterate"],"environment":{},"extra_inputs":[]}'; exit 0 ;;
 "") ;;
 *) exit 2 ;;
esac
root="$2"; operation="$3"
case "$operation" in
 check) case "$4" in
   demo-pass) printf '%s\n' '{"applicable":true,"note":"repository demo-pass ran","tests":[{"framework":"demo","passed":3,"failed":0,"skipped":0,"total":3}]}' ;;
   demo-fail) printf '%s\n' '{"applicable":true,"note":"repository demo-fail ran","tests":[{"framework":"demo","passed":2,"failed":1,"skipped":0,"total":3}]}'; exit 1 ;;
   demo-skipped) printf '%s\n' '{"applicable":true,"note":"repository demo-skipped ran","tests":[{"framework":"demo","passed":0,"failed":0,"skipped":2,"total":2}]}' ;;
   *) ;;
 esac; exit 0 ;;
 iterate) printf 'PASSED iteration=i1; completion_evidence=false; report=%s/.harness/fake-iteration.json\n' "$root"; exit 0 ;;
esac
exit 2
"###;
    repository_script(&mut r, body);
    fs::write(
        r.root.join(".harness/fake-iteration.json"),
        json!({"stages":[{"id":"test","details":{"executables":3,"passed":2,"failed":0,"skipped":1}}]})
            .to_string(),
    )
    .unwrap();
    let pass = r.call(&["check", "demo-pass", "--json"]);
    assert_eq!(pass.status.code(), Some(0));
    let v = single_json(&pass);
    assert_eq!(v["kind"], "check");
    assert_eq!(v["action"], "demo-pass");
    assert_eq!(v["status"], "passed");
    assert_eq!(v["diagnostics"], json!([]));
    assert!(fs::read_to_string(v["logs"]["stdout"].as_str().unwrap())
        .unwrap()
        .contains("repository demo-pass ran"));
    assert_eq!(r.call(&["check", "demo-plain"]).status.code(), Some(0));
    assert_eq!(r.call(&["check", "demo-empty"]).status.code(), Some(2));
    assert_eq!(r.call(&["check", "demo-skipped"]).status.code(), Some(2));
    let fail = r.call(&["check", "demo-fail", "--json"]);
    assert_eq!(fail.status.code(), Some(1));
    assert_eq!(single_json(&fail)["status"], "failed");
    let iteration = r.call(&[
        "iterate",
        "--profile",
        "phase",
        "--target",
        "app",
        "--tests",
        "x",
        "--json",
    ]);
    assert_eq!(iteration.status.code(), Some(0));
    let v = single_json(&iteration);
    assert_eq!(v["kind"], "iteration");
    assert_eq!(v["profile"], "phase");
    assert_eq!(v["target"], "app");
    assert_eq!(v["status"], "passed");
    assert_eq!(v["evidence_role"], "never_completion");
    assert_eq!(
        v["tests"],
        json!({"selected":3,"passed":2,"failed":0,"skipped":1})
    );
    assert!(v["report"]
        .as_str()
        .unwrap()
        .ends_with("fake-iteration.json"));
}

#[test]
fn iterate_json_reports_a_blocked_iteration_without_counts() {
    let r = Repo::new();
    let out = r.call(&[
        "iterate",
        "--profile",
        "phase",
        "--target",
        "app",
        "--tests",
        "x",
        "--json",
    ]);
    assert_eq!(out.status.code(), Some(2));
    let v = single_json(&out);
    assert_eq!(v["kind"], "iteration");
    assert_eq!(v["status"], "blocked");
    assert_eq!(v["tests"]["selected"], Value::Null);
    assert_eq!(v["evidence_role"], "never_completion");
}

#[test]
fn plan_summary_marks_the_profiles_that_iterate_accepts() {
    let mut r = Repo::new();
    let exe = std::env::current_exe().unwrap();
    let lane = |name: &str| {
        (
            name.to_owned(),
            [
                (
                    format!("{name}-configure"),
                    json!({"argv":[exe, "--configure"]}),
                ),
                (
                    format!("{name}-build"),
                    json!({"argv":[exe, "--build", "b"],"needs":[format!("{name}-configure")]}),
                ),
                (
                    format!("{name}-test"),
                    json!({"argv":[exe, "--run", "test"],"needs":[format!("{name}-build")]}),
                ),
            ],
        )
    };
    for (profile, stages) in [lane("socket"), lane("curl")] {
        let names: Vec<String> = stages.iter().map(|(n, _)| n.clone()).collect();
        for (id, stage) in stages {
            r.config["stages"][id] = stage;
        }
        r.config["profiles"][profile] = json!(names);
    }
    r.config["profiles"]["phase"] = json!(["socket-test", "curl-test"]);
    r.save();
    let plan = json_out(&r.call(&["plan", "--all", "--summary", "--json"]));
    assert_eq!(plan["profiles"]["socket"]["iterable"], true, "{plan}");
    assert_eq!(plan["profiles"]["curl"]["iterable"], true);
    assert_eq!(plan["profiles"]["phase"]["iterable"], false);
}

#[cfg(unix)]
#[test]
fn hook_json_is_a_no_op_on_the_client_protocol() {
    let r = Repo::new();
    let data = json!({"tool_name":"Edit","tool_input":{"file_path":r.root.join("src/example.py")},"agent_type":"mechanical-editor"});
    let plain = r.hook("pre-tool", data.clone());
    let mut child = r
        .command()
        .args(["hook", "pre-tool", "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(data.to_string().as_bytes())
        .unwrap();
    let flagged = child.wait_with_output().unwrap();
    assert_eq!(single_json(&plain), single_json(&flagged));
}

#[test]
fn adapter_help_json_has_the_command_catalog_shape() {
    let r = Repo::new();
    let top = json_out(&r.call(&["help", "--json"]));
    let adapter = json_out(&r.call(&["adapter", "help", "--json"]));
    assert_eq!(adapter["kind"], "command_catalog");
    assert_eq!(adapter["detail_argv_template"], top["detail_argv_template"]);
    let ids: Vec<&str> = adapter["commands"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["id"].as_str().unwrap())
        .collect();
    assert!(ids.contains(&"adapter run") && ids.contains(&"adapter help"));
    for id in ids {
        let detail = json_out(&r.call(&["help", "--json", "--command", id]));
        assert_eq!(detail["id"], id);
    }
    // Subcommands that already print JSON accept the flag as a no-op.
    assert!(r.call(&["adapter", "schema", "--json"]).status.success());
}

#[test]
fn review_pack_prints_written_path_and_run_id_as_json() {
    let r = Repo::new();
    assert!(r.call(&["verify"]).status.success());
    let current = fs::read_to_string(r.root.join(".harness/current")).unwrap();
    let out = r.call(&["review-pack"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v = single_json(&out);
    assert_eq!(v["run_id"], current.trim());
    assert!(fs::metadata(v["written"].as_str().unwrap()).is_ok());
    assert_eq!(
        single_json(&r.call(&["review-pack", "--json"]))["run_id"],
        v["run_id"]
    );
}

#[test]
fn plan_summary_carries_coverage_and_run_mode_equal_to_the_detail_view() {
    let mut r = Repo::new();
    r.config["profiles"]["phase"] =
        json!({"stages":["test"],"description":"p","when":"w","run_mode":"detach"});
    r.save();
    let summary = json_out(&r.call(&["plan", "--all", "--summary", "--json"]));
    let detail = json_out(&r.call(&["plan", "--all", "--json"]));
    for name in ["phase", "commit"] {
        assert_eq!(
            summary["profiles"][name]["coverage"], detail["profiles"][name]["coverage"],
            "{name}"
        );
        assert!(summary["profiles"][name].get("stages").is_none());
    }
    assert_eq!(
        summary["profiles"]["phase"]["coverage"],
        json!(["unit-tests"])
    );
    assert_eq!(summary["profiles"]["phase"]["run_mode"], "detach");
    assert_eq!(detail["profiles"]["phase"]["run_mode"], "detach");
    assert_eq!(detail["profiles"]["phase"]["info"]["run_mode"], "detach");
    assert!(summary["profiles"]["commit"]["run_mode"].is_null());
    assert!(r.call(&["check", "config", "--json"]).status.success());
}

#[test]
fn foreground_verify_of_a_detach_profile_prints_one_notice_and_still_runs() {
    let mut r = Repo::new();
    r.config["profiles"]["phase"] =
        json!({"stages":["test"],"description":"p","when":"w","run_mode":"detach"});
    r.config["profiles"]["commit"] =
        json!({"stages":["static"],"description":"c","when":"w","run_mode":"foreground"});
    r.save();
    let out = r.call(&["verify", "--profile", "phase"]);
    assert!(out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(stderr.matches("run_mode=detach").count(), 1, "{stderr}");
    assert!(stderr.contains("rerun with --detach"));
    let quiet = r.call(&["verify", "--profile", "commit"]);
    assert!(quiet.status.success());
    assert!(!String::from_utf8_lossy(&quiet.stderr).contains("run_mode"));
    r.config["profiles"]["commit"] =
        json!({"stages":["static"],"description":"c","when":"w","run_mode":"sometimes"});
    r.save();
    assert_eq!(
        r.call(&["check", "config", "--json"]).status.code(),
        Some(1)
    );
}

#[test]
fn coverage_suppliers_name_profiles_in_gaps_and_unsupplied_labels_fail_config() {
    let mut r = Repo::new();
    // unit-tests is supplied by phase and commit; "style" only by commit; "ghost" by nobody.
    r.config["stages"]["static"]["coverage"] = json!(["unit-tests", "style"]);
    r.save();
    let tasks = json_out(&r.call(&["inspect", "--section", "tasks", "--json"]));
    assert_eq!(
        tasks["coverage_suppliers"]["unit-tests"],
        json!(["commit", "phase"])
    );
    assert_eq!(tasks["coverage_suppliers"]["style"], json!(["commit"]));
    assert_eq!(tasks["unsupplied_labels"], json!([]));
    assert!(r.call(&["check", "config", "--json"]).status.success());
    let contract = r.root.join(".harness/supplier-task.json");
    fs::create_dir_all(r.root.join(".harness")).unwrap();
    let baseline = r.git(&["rev-parse", "HEAD"]);
    fs::write(
        &contract,
        json!({"schema_version":1,"kind":"change","baseline":baseline.trim(),"profiles":["phase"],"requirements":[{"id":"R1","outcome":"o","evidence_required":["style","ghost"]}],"decisions":{},"unresolved":[],"review_scopes":["general","compatibility"]})
            .to_string(),
    )
    .unwrap();
    fs::write(r.root.join(".harness/plan.md"), PLAN_MD).unwrap();
    r.config["task_types"]["change"]["required_coverage"] = json!(["unit-tests", "ghost"]);
    r.save();
    let assess = json_out(&r.call(&["task-assess", "--input", contract.to_str().unwrap()]));
    let gaps: Vec<&str> = assess["gaps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| g.as_str().unwrap())
        .collect();
    assert!(
        gaps.contains(&"R1: no selected stage supplies style (supplied by: commit)"),
        "{gaps:?}"
    );
    assert!(gaps.contains(
        &"missing configured task coverage: ghost (no configured profile supplies it: policy error)"
    ));
    assert!(gaps.contains(
        &"R1: no selected stage supplies ghost (no configured profile supplies it: policy error)"
    ));
    let tasks = json_out(&r.call(&["inspect", "--section", "tasks", "--json"]));
    assert_eq!(tasks["unsupplied_labels"], json!(["ghost"]));
    let check = r.call(&["check", "config", "--json"]);
    assert_eq!(check.status.code(), Some(1));
    assert!(json_out(&check)["errors"][0]["message"]
        .as_str()
        .unwrap()
        .contains("task type change requires coverage label ghost that no profile supplies"));
}

const RED_HEAD: &str =
    "## Red targets\n\n| Requirement | CTest test | Expected failure |\n|---|---|---|\n";
const WAIVE_HEAD: &str = "## Reviewed-only exceptions\n\n| Requirement | Reason |\n|---|---|\n";

/// Write `.harness/NAME/{task.json,plan.md}` for one requirement list and return the assessment.
fn assess_case(r: &Repo, name: &str, requirements: Value, plan_tables: &str) -> Value {
    let dir = r.root.join(".harness").join(name);
    fs::create_dir_all(&dir).unwrap();
    let doc = json!({"schema_version":1,"kind":"change","baseline":r.git(&["rev-parse","HEAD"]).trim(),
        "profiles":["phase"],"requirements":requirements,"decisions":{},"unresolved":[],
        "review_scopes":["general","compatibility"]});
    fs::write(dir.join("task.json"), doc.to_string()).unwrap();
    fs::write(
        dir.join("plan.md"),
        format!("# Plan\n\n## Edit paths\n\n- src/\n\n{plan_tables}"),
    )
    .unwrap();
    json_out(&r.call(&[
        "task-assess",
        "--input",
        dir.join("task.json").to_str().unwrap(),
    ]))
}

fn gaps_of(assessment: &Value) -> Vec<String> {
    assessment["gaps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| g.as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn removed_requirement_keys_refused_with_the_moves() {
    let r = Repo::new();
    fs::create_dir_all(r.root.join(".harness")).unwrap();
    let base = r.git(&["rev-parse", "HEAD"]);
    let cases = [
        json!({"schema_version":1,"requirements":[{"id":"R1","outcome":"o","evidence_required":["unit-tests"],"tests":["t"]}]}),
        json!({"schema_version":1,"requirements":[{"id":"R1","outcome":"o","evidence_required":["unit-tests"],"verification":"reviewed_only","exception_reason":"x"}]}),
    ];
    for (i, case) in cases.into_iter().enumerate() {
        let mut doc = json!({"kind":"change","baseline":base.trim(),"profiles":["phase"],
            "decisions":{},"unresolved":[],"review_scopes":["general","compatibility"]});
        for (k, v) in case.as_object().unwrap() {
            doc[k] = v.clone();
        }
        let path = r.root.join(format!(".harness/v1-{i}.json"));
        fs::write(&path, doc.to_string()).unwrap();
        for command in ["task-assess", "task-plan"] {
            let mut args = vec![command, "--input", path.to_str().unwrap()];
            let out = r.root.join(".harness/v1-plan.json");
            if command == "task-plan" {
                args.extend(["--output", out.to_str().unwrap()]);
            }
            let o = r.call(&args);
            assert_eq!(o.status.code(), Some(2), "{command} {i}");
            let err = String::from_utf8_lossy(&o.stderr);
            assert!(
                err.contains("requirement R1: remove verification and exception_reason; put the proof in plan.md ## Red targets or ## Reviewed-only exceptions"),
                "{err}"
            );
        }
    }
}

#[test]
fn plan_md_is_required_when_a_task_is_evaluated_and_never_otherwise() {
    let r = Repo::new();
    let dir = r.root.join(".harness/needs-plan");
    fs::create_dir_all(&dir).unwrap();
    let doc = json!({"schema_version":1,"kind":"change","baseline":r.git(&["rev-parse","HEAD"]).trim(),
        "profiles":["phase"],"requirements":[{"id":"R1","outcome":"o","evidence_required":["unit-tests"]}],
        "decisions":{},"unresolved":[],"review_scopes":["general","compatibility"]});
    fs::write(dir.join("task.json"), doc.to_string()).unwrap();
    let assessed = json_out(&r.call(&[
        "task-assess",
        "--input",
        dir.join("task.json").to_str().unwrap(),
    ]));
    assert!(gaps_of(&assessed)
        .iter()
        .any(|g| g.starts_with("plan.md missing")));
    // Non-task operations never look for plan.md.
    for args in [
        vec!["help", "--json"],
        vec!["plan", "--all", "--summary", "--json"],
        vec!["schema", "--name", "task"],
        vec!["inspect", "--section", "tasks", "--json"],
    ] {
        let o = r.call(&args);
        assert!(
            o.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
    }
}

#[test]
fn proof_gaps_end_to_end_use_the_spec_texts() {
    let r = Repo::new();
    let two = json!([{"id":"R1","outcome":"o","evidence_required":["unit-tests"]},
        {"id":"R2","outcome":"o","evidence_required":["unit-tests"]}]);
    let gaps = gaps_of(&assess_case(
        &r,
        "e2e-a",
        two.clone(),
        &format!("{RED_HEAD}| R1 | t_one | fails |\n| R9 | t_x | fails |\n"),
    ));
    assert!(
        gaps.contains(
            &"R2: plan.md has neither a Red targets row nor a Reviewed-only exceptions row"
                .to_owned()
        ),
        "{gaps:?}"
    );
    assert!(
        gaps.contains(&"plan.md Red targets names unknown requirement R9".to_owned()),
        "{gaps:?}"
    );
    assert!(gaps.contains(&"no red baseline: R1".to_owned()), "{gaps:?}");
}

#[test]
fn all_reviewed_only_is_ready() {
    let r = Repo::new();
    let one = json!([{"id":"R1","outcome":"o","evidence_required":["unit-tests"]}]);
    let report = assess_case(
        &r,
        "e2e-waived",
        one,
        &format!("{WAIVE_HEAD}| R1 | no harness can drive this |\n"),
    );
    assert_eq!(report["ready"], true, "{report}");
}

#[test]
fn gate_without_planned_test_is_a_gap() {
    let r = Repo::new();
    let gate = json!([{"id":"R1","outcome":"o","evidence_required":["unit-tests"],
        "coverage_paths":["src/"],"coverage_mode":"gate"}]);
    let gaps = gaps_of(&assess_case(
        &r,
        "e2e-gate",
        gate,
        &format!("{WAIVE_HEAD}| R1 | waived |\n"),
    ));
    assert!(
        gaps.contains(&"R1: coverage_mode gate needs a plan.md Red targets test".to_owned()),
        "{gaps:?}"
    );
}

#[test]
fn tested_without_labels_is_a_gap() {
    let r = Repo::new();
    let none = json!([{"id":"R1","outcome":"o"}]);
    let gaps = gaps_of(&assess_case(
        &r,
        "e2e-labels",
        none,
        &format!("{RED_HEAD}| R1 | t_one | fails |\n"),
    ));
    assert!(
        gaps.contains(&"R1: tested in plan.md but task.json evidence_required is empty".to_owned()),
        "{gaps:?}"
    );
}

/// Write `.harness/iterations/ID/t-test.xml` reporting `test` as failed or passed, plus a log.
fn red_iteration(r: &Repo, id: &str, test: &str, failed: bool) {
    let dir = r.root.join(".harness/iterations").join(id);
    fs::create_dir_all(&dir).unwrap();
    let body = if failed {
        "<failure message=\"x\"/>"
    } else {
        ""
    };
    fs::write(
        dir.join("t-test.xml"),
        format!("<testsuite tests=\"1\" errors=\"0\"><testcase name=\"{test}\">{body}</testcase></testsuite>"),
    )
    .unwrap();
    fs::write(
        dir.join("test.stdout.log"),
        "[  FAILED  ] test_case_rejects_moved_member\n",
    )
    .unwrap();
}

/// Run a red-baseline row against iteration `id` whose only log is `log` and no JUnit result.
fn red_build_gaps(name: &str, log: &str) -> Vec<String> {
    let r = Repo::new();
    let dir = r.root.join(".harness/iterations/iteration-1");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("build.stdout.log"), log).unwrap();
    let reqs = json!([{"id":"R1","outcome":"o","evidence_required":["unit-tests"]}]);
    let head = "| Requirement | CTest test | Observed | Run | Case |\n|---|---|---|---|---|\n";
    let case_dir = r.root.join(".harness").join(name);
    fs::create_dir_all(&case_dir).unwrap();
    fs::write(
        case_dir.join("red-baseline.md"),
        format!("{head}| R1 | t_one | build failed | iteration-1 | link_error_case |\n"),
    )
    .unwrap();
    gaps_of(&assess_case(
        &r,
        name,
        reqs,
        &format!("{RED_HEAD}| R1 | t_one | fails |\n"),
    ))
    .into_iter()
    .filter(|g| g.contains("red-baseline"))
    .collect()
}

#[test]
fn red_baseline_accepts_failed_target_build() {
    let gaps = red_build_gaps(
        "red-build",
        "link_error_case undefined\nmake[2]: *** [tests/features/x/t_one] Error 1\n",
    );
    assert!(gaps.is_empty(), "{gaps:?}");
}

#[test]
fn red_baseline_still_rejects_when_target_build_did_not_fail() {
    let gaps = red_build_gaps("red-no-build-error", "link_error_case undefined\n");
    assert_eq!(
        gaps,
        ["R1: red-baseline run iteration-1 does not report t_one failed"]
    );
    let other = red_build_gaps(
        "red-other-target",
        "link_error_case\nmake[2]: *** [tests/x/not_t_one] Error 1\n",
    );
    assert_eq!(
        other,
        ["R1: red-baseline run iteration-1 does not report t_one failed"]
    );
}

#[test]
fn red_baseline_row_must_name_a_run_that_shows_the_planned_test_failing() {
    let r = Repo::new();
    red_iteration(&r, "iteration-1", "t_one", true);
    red_iteration(&r, "iteration-2", "t_one", false);
    let reqs = json!([{"id":"R1","outcome":"o","evidence_required":["unit-tests"]}]);
    let head = "| Requirement | CTest test | Observed | Run | Case |\n|---|---|---|---|---|\n";
    let gaps_for = |name: &str, row: &str| {
        let dir = r.root.join(".harness").join(name);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("red-baseline.md"), format!("{head}{row}\n")).unwrap();
        gaps_of(&assess_case(
            &r,
            name,
            reqs.clone(),
            &format!("{RED_HEAD}| R1 | t_one | fails |\n"),
        ))
    };
    let red = |gaps: &[String]| -> Vec<String> {
        gaps.iter()
            .filter(|g| g.contains("red-baseline"))
            .cloned()
            .collect()
    };
    let no_run = red(&gaps_for("red-no-run", "| R1 | t_one | failed |  |  |"));
    assert_eq!(
        no_run,
        ["R1: red-baseline row names no run ID or iteration report"]
    );
    let missing = red(&gaps_for(
        "red-missing",
        "| R1 | t_one | failed | iteration-9 | c |",
    ));
    assert_eq!(missing, ["R1: red-baseline run iteration-9 not found"]);
    let passing = red(&gaps_for(
        "red-passing",
        "| R1 | t_one | failed | iteration-2 | test_case_rejects_moved_member |",
    ));
    assert_eq!(
        passing,
        ["R1: red-baseline run iteration-2 does not report t_one failed"]
    );
    let no_case = red(&gaps_for(
        "red-no-case",
        "| R1 | t_one | failed | iteration-1 |  |",
    ));
    assert_eq!(no_case, ["R1: red-baseline row names no failing case"]);
    let wrong_case = red(&gaps_for(
        "red-wrong-case",
        "| R1 | t_one | failed | iteration-1 | other_case |",
    ));
    assert_eq!(
        wrong_case,
        ["R1: red-baseline case other_case is not in the logs of run iteration-1"]
    );
    let good = red(&gaps_for(
        "red-good",
        "| R1 | t_one | failed | .git/harness/iterations/iteration-1/iteration.json | test_case_rejects_moved_member |",
    ));
    assert!(good.is_empty(), "{good:?}");
}

/// Gaps of a red-baseline row whose run cell is `cell`, with `docker-red/` in the task folder
/// holding `manifest` as external-run.json (when Some) and `log` as ext.log.
fn external_red_gaps(name: &str, cell: &str, manifest: Option<Value>, log: &str) -> Vec<String> {
    let r = Repo::new();
    let case_dir = r.root.join(".harness").join(name);
    let run = case_dir.join("docker-red");
    fs::create_dir_all(&run).unwrap();
    if let Some(m) = manifest {
        fs::write(run.join("external-run.json"), m.to_string()).unwrap();
    }
    fs::write(run.join("ext.log"), log).unwrap();
    let head = "| Requirement | CTest test | Observed | Run | Case |\n|---|---|---|---|---|\n";
    fs::write(
        case_dir.join("red-baseline.md"),
        format!("{head}| R1 | t_one | failed | {cell} | ext_case |\n"),
    )
    .unwrap();
    let reqs = json!([{"id":"R1","outcome":"o","evidence_required":["unit-tests"]}]);
    gaps_of(&assess_case(
        &r,
        name,
        reqs,
        &format!("{RED_HEAD}| R1 | t_one | fails |\n"),
    ))
    .into_iter()
    .filter(|g| g.contains("red-baseline") || g.contains("external red run"))
    .collect()
}

fn external_manifest(target: &str) -> Value {
    json!({"image":"ubuntu:24.04","commands":["ctest -R t_one"],"target":target,
        "exit_codes":{"build":0,"ctest":8},"logs":["ext.log"]})
}

const EXTERNAL_LOG: &str = "ext_case assertion\n223/300 Test #223: t_one ...***Failed\n";

#[test]
fn red_baseline_accepts_attested_external_run() {
    let gaps = external_red_gaps(
        "ext-ok",
        "docker-red",
        Some(external_manifest("t_one")),
        EXTERNAL_LOG,
    );
    assert!(gaps.is_empty(), "{gaps:?}");
}

#[test]
fn red_baseline_rejects_external_run_with_wrong_target() {
    let gaps = external_red_gaps(
        "ext-target",
        "docker-red",
        Some(external_manifest("t_other")),
        EXTERNAL_LOG,
    );
    assert_eq!(
        gaps,
        ["R1: external red run docker-red: manifest missing or invalid: target is not the planned test of this row"]
    );
}

#[test]
fn red_baseline_rejects_external_run_without_case_in_logs() {
    let gaps = external_red_gaps(
        "ext-case",
        "docker-red",
        Some(external_manifest("t_one")),
        "Test #223: t_one ...***Failed\n",
    );
    assert_eq!(gaps, ["R1: external red run docker-red: case not in logs"]);
}

#[test]
fn red_baseline_rejects_external_run_without_target_failure() {
    let gaps = external_red_gaps(
        "ext-fail",
        "docker-red",
        Some(external_manifest("t_one")),
        "ext_case assertion\nTest #223: not_t_one ...***Failed\n",
    );
    assert_eq!(
        gaps,
        ["R1: external red run docker-red: target failure not in logs"]
    );
}

#[test]
fn red_baseline_rejects_external_run_path_outside_task() {
    for cell in ["../docker-red", "/tmp/docker-red"] {
        let gaps = external_red_gaps(
            "ext-path",
            cell,
            Some(external_manifest("t_one")),
            EXTERNAL_LOG,
        );
        assert_eq!(gaps.len(), 1, "{gaps:?}");
        assert!(
            gaps[0].contains("manifest missing or invalid: path is outside the task folder"),
            "{gaps:?}"
        );
    }
}

/// Red-target plan for requirement R1 with test `name`, as the approved plan text.
fn tested_plan(name: &str) -> String {
    format!("# Plan\n\n## Edit paths\n\n- src/\n- lib/\n- tests/\n- docs/\n- pkg/\n- tools/\n\n{RED_HEAD}| R1 | {name} | fails before the change |\n")
}

/// A fixture task with R1 tested by CTest target `name`, its red baseline and approvals of
/// intent, spec and plan recorded over the current files.
fn approved_tested_task(r: &Repo, name: &str) {
    // Approved documents live in the drafts folder `.harness/tasks/fixture`, as `task-approve`
    // records them; the unapproved plan the task is first planned from sits in `.harness`.
    let folder = r.root.join(".harness/tasks/fixture");
    fs::create_dir_all(&folder).unwrap();
    red_iteration(r, "iteration-fixture", name, true);
    let baseline = format!("| Requirement | CTest test | Observed | Run | Case |\n|---|---|---|---|---|\n| R1 | {name} | failed as expected | iteration-fixture | test_case_rejects_moved_member |\n");
    fs::write(r.root.join(".harness/red-baseline.md"), &baseline).unwrap();
    fs::write(folder.join("red-baseline.md"), &baseline).unwrap();
    r.prepare_with(
        &tested_plan(name),
        json!([{"id":"R1","outcome":"Selected behavior passes","evidence_required":["unit-tests"]}]),
    );
    fs::write(folder.join("intent.md"), "intent").unwrap();
    fs::write(folder.join("spec.md"), SPEC_MD).unwrap();
    fs::write(folder.join("plan.md"), tested_plan(name)).unwrap();
    let digest = |file: &str| {
        r.git(&[
            "hash-object",
            "--no-filters",
            "--",
            folder.join(file).to_str().unwrap(),
        ])
        .trim()
        .to_owned()
    };
    let (intent, spec, plan) = (digest("intent.md"), digest("spec.md"), digest("plan.md"));
    let record = |file: &str, digest: &str, prerequisites: Vec<&str>| {
        json!({"path": format!("fixture/{file}"), "digest": digest, "approver_ref": "fixture approval",
               "prerequisites": prerequisites})
    };
    let mut task: Value = serde_json::from_slice(&fs::read(r.task()).unwrap()).unwrap();
    task["approvals"] = json!({
        "intent": record("intent.md", &intent, vec![]),
        "spec": record("spec.md", &spec, vec![&intent]),
        "plan": record("plan.md", &plan, vec![&intent, &spec]),
    });
    fs::write(r.task(), serde_json::to_vec(&task).unwrap()).unwrap();
    r.replan();
}

fn missing_of(r: &Repo) -> String {
    json_out(&r.call(&["complete", "--json"]))["missing"].to_string()
}

#[test]
fn plan_json_binds_derived_requirements() {
    let r = Repo::new();
    let dir = r.root.join(".harness/derived");
    fs::create_dir_all(&dir).unwrap();
    let doc = json!({"schema_version":1,"kind":"change","baseline":r.git(&["rev-parse","HEAD"]).trim(),
        "profiles":["phase"],"requirements":[{"id":"R1","outcome":"o","evidence_required":["unit-tests"]}],
        "decisions":{},"unresolved":[],"review_scopes":["general","compatibility"]});
    fs::write(dir.join("task.json"), doc.to_string()).unwrap();
    let plan_path = dir.join("plan.json");
    let plan_of = |tables: &str| -> Value {
        fs::write(
            dir.join("plan.md"),
            format!("# Plan\n\n## Edit paths\n\n- src/\n\n{tables}"),
        )
        .unwrap();
        let _ = fs::remove_file(&plan_path);
        // A tested row without a red baseline is an assessment gap that makes task-plan exit
        // non-zero; the plan is still written and carries the derived requirements.
        r.call(&[
            "task-plan",
            "--input",
            dir.join("task.json").to_str().unwrap(),
            "--output",
            plan_path.to_str().unwrap(),
        ]);
        serde_json::from_slice(&fs::read(&plan_path).unwrap()).unwrap()
    };
    let waived = plan_of(&format!(
        "{RED_HEAD}\n{WAIVE_HEAD}| R1 | no executable proof |\n"
    ));
    let first = &waived["requirements"][0];
    assert_eq!(first["id"], "R1");
    assert_eq!(first["verification"], "reviewed_only");
    assert_eq!(first["tests"], json!([]));
    assert_eq!(first["exception_reason"], "no executable proof");

    let tested = plan_of(&format!("{RED_HEAD}| R1 | t_one | fails |\n"));
    let first = &tested["requirements"][0];
    assert_eq!(first["id"], "R1");
    assert_eq!(first["verification"], "tested");
    assert_eq!(first["tests"], json!(["t_one"]));
    assert!(first.get("exception_reason").is_none());
    assert_ne!(waived["plan_hash"], tested["plan_hash"]);

    // An added Red targets row changes the derived tests and therefore the hash again.
    let more = plan_of(&format!(
        "{RED_HEAD}| R1 | t_one | fails |\n| R1 | t_two | fails |\n"
    ));
    assert_eq!(more["requirements"][0]["tests"], json!(["t_one", "t_two"]));
    assert_ne!(tested["plan_hash"], more["plan_hash"]);
}

#[test]
fn planned_name_binds_completion() {
    let r = Repo::new();
    approved_tested_task(&r, "t_old");
    assert!(r.call(&["task-verify"]).status.success());
    // The fixture reports no junit testcase, so the planned name has no passing result.
    let missing = missing_of(&r);
    assert!(
        missing.contains(
            "R1: planned test t_old has no passing junit result in a fresh run (not run or failed)"
        ),
        "{missing}"
    );
    // A renamed CTest target is a plan.md edit: the approved plan goes stale first.
    fs::write(
        r.root.join(".harness/tasks/fixture/plan.md"),
        tested_plan("t_new"),
    )
    .unwrap();
    let stale = missing_of(&r);
    assert!(stale.contains("plan is stale or modified"), "{stale}");
    // Replanning cannot hide that the approval predates the edit.
    assert!(r
        .call(&[
            "task-plan",
            "--input",
            r.task().to_str().unwrap(),
            "--output",
            r.plan().to_str().unwrap()
        ])
        .status
        .code()
        .is_some_and(|c| c != 0));
}

#[test]
fn complete_reports_unverifiable_red_baseline() {
    let r = Repo::new();
    approved_tested_task(&r, "t_old");
    assert!(r.call(&["task-verify"]).status.success());
    let before = missing_of(&r);
    assert!(!before.contains("red baseline not verifiable"), "{before}");
    // The red row now cites a run that does not exist; the plan itself is unchanged.
    fs::write(
        r.root.join(".harness/tasks/fixture/red-baseline.md"),
        "| Requirement | CTest test | Observed | Run | Case |\n|---|---|---|---|---|\n| R1 | t_old | failed as expected | iteration-missing | some_case |\n",
    )
    .unwrap();
    let after = missing_of(&r);
    assert!(
        after.contains(
            "red baseline not verifiable: R1: red-baseline run iteration-missing not found"
        ),
        "{after}"
    );
    assert!(!r.call(&["complete"]).status.success());
}

#[test]
fn rename_after_approval_stales_plan_and_reviews() {
    let r = Repo::new();
    approved_tested_task(&r, "t_old");
    assert!(r.call(&["task-verify"]).status.success());
    r.approve("general");
    r.approve("compatibility");
    let assess =
        |r: &Repo| json_out(&r.call(&["task-assess", "--input", r.task().to_str().unwrap()]));
    assert_eq!(assess(&r)["ready"], true);
    fs::write(
        r.root.join(".harness/tasks/fixture/plan.md"),
        tested_plan("t_new"),
    )
    .unwrap();
    let after = assess(&r);
    assert_eq!(
        after["gaps"][0],
        "stale human approval: plan; review it and its dependents again"
    );
    let brief = json_out(&r.call(&["task-brief"]));
    assert!(
        brief["gaps"]
            .to_string()
            .contains("approved artifact changed since approval: plan"),
        "{brief}"
    );
    let missing = missing_of(&r);
    assert!(missing.contains("plan is stale or modified"), "{missing}");
    // After replanning, the earlier reviews are bound to the old plan hash.
    let _ = r.call(&[
        "task-plan",
        "--input",
        r.task().to_str().unwrap(),
        "--output",
        r.plan().to_str().unwrap(),
    ]);
    let missing = missing_of(&r);
    assert!(
        missing.contains("review not approved for current task/plan: general"),
        "{missing}"
    );
    assert!(
        missing.contains("stale human approval: plan; review it and its dependents again"),
        "{missing}"
    );
    let reopened = r.call(&[
        "task-open",
        "--input",
        r.task().to_str().unwrap(),
        "--plan",
        r.plan().to_str().unwrap(),
        "--reviews-dir",
        r.root.join(".harness/reviews").to_str().unwrap(),
    ]);
    assert!(
        !reopened.status.success(),
        "a stale approval blocks task-open"
    );
}

#[test]
fn task_brief_patch_writes_a_private_index_diff_with_untracked_files_and_binds_reviews() {
    let r = Repo::new();
    fs::write(r.root.join("src/example.py"), "# modified\n").unwrap();
    fs::write(r.root.join("src/untracked.py"), "x = 1\n").unwrap();
    fs::create_dir(r.root.join("docs")).unwrap();
    fs::write(r.root.join("docs/note.txt"), "note\n").unwrap();
    r.prepare();
    assert!(r.call(&["task-verify"]).status.success());
    let status_before = r.git(&["status", "--short"]);
    let plain = json_out(&r.call(&["task-brief"]));
    assert!(plain.get("patch").is_none());
    assert!(
        !r.root.join(".harness/tasks").exists(),
        "plain brief writes nothing"
    );
    assert_eq!(
        r.call(&["task-brief", "--split", "top-level"])
            .status
            .code(),
        Some(2)
    );
    let out = r.call(&["task-brief", "--patch", "--split", "top-level", "--json"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        r.git(&["status", "--short"]),
        status_before,
        "real index and tree untouched"
    );
    assert_eq!(r.git(&["diff", "--cached", "--name-only"]), "");
    let patch = json_out(&out)["patch"].clone();
    let diff_path = PathBuf::from(patch["written"][0].as_str().unwrap());
    let diff = fs::read_to_string(&diff_path).unwrap();
    assert!(diff.contains("+x = 1"), "untracked file is in the patch");
    assert!(diff.contains("+# modified"));
    assert!(diff.contains("docs/note.txt"));
    assert!(!diff.contains(".harness"));
    let side: Value =
        serde_json::from_slice(&fs::read(diff_path.with_file_name("changes.json")).unwrap())
            .unwrap();
    assert_eq!(side["sha256"], patch["sha256"]);
    assert_eq!(side["sha256"].as_str().unwrap().len(), 64);
    assert_eq!(side["bytes"], diff.len());
    assert!(side["source_fingerprint"].is_string());
    let sizes: u64 = side["paths"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["bytes"].as_u64().unwrap())
        .sum();
    assert_eq!(sizes as usize, diff.len());
    let groups: Vec<&str> = side["split"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| g["group"].as_str().unwrap())
        .collect();
    assert_eq!(groups, ["docs", "src"]);
    assert!(diff_path.with_file_name("changes-src.diff").is_file());
    // Reviews record the patch they saw; complete holds them to it.
    r.approve("general");
    r.approve("compatibility");
    let review: Value =
        serde_json::from_slice(&fs::read(r.root.join(".harness/reviews/general.json")).unwrap())
            .unwrap();
    assert_eq!(review["patch_sha256"], side["sha256"]);
    assert!(r.call(&["complete"]).status.success());
    let mut tampered = review.clone();
    tampered["patch_sha256"] = json!("0".repeat(64));
    fs::write(
        r.root.join(".harness/reviews/general.json"),
        tampered.to_string(),
    )
    .unwrap();
    let done = r.call(&["complete"]);
    assert_eq!(done.status.code(), Some(1));
    assert!(json_out(&done)["missing"]
        .to_string()
        .contains("review patch mismatch: general"));
}

#[test]
fn help_index_and_details_name_format_schema_and_fields() {
    let r = Repo::new();
    let index = json_out(&r.call(&["help", "--json"]));
    let bundle = json_out(&r.call(&["schema"]));
    let mut names: Vec<&str> = bundle
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    names.sort_unstable();
    let mut expected = harness_core::machine::SCHEMA_NAMES.to_vec();
    expected.sort_unstable();
    assert_eq!(
        names, expected,
        "schema --name covers exactly the advertised names"
    );
    for row in index["commands"].as_array().unwrap() {
        let id = row["id"].as_str().unwrap();
        let detail = json_out(&r.call(&["help", "--json", "--command", id]));
        assert_eq!(
            row["default_format"], detail["output"]["default_format"],
            "{id}"
        );
        assert_eq!(
            row["json_flag_effect"], detail["output"]["json_flag_effect"],
            "{id}"
        );
        assert_eq!(row["schema"], detail["output"]["schema"], "{id}");
        if let Some(name) = detail["output"]["schema"].as_str() {
            assert!(
                bundle.get(name).is_some(),
                "{id} names unknown schema {name}"
            );
            assert!(r.call(&["schema", "--name", name]).status.success());
        }
    }
    for id in [
        "plan",
        "status",
        "progress",
        "explain",
        "doctor",
        "self-check",
        "inspect",
        "timings",
        "activity",
        "task-assess",
        "task-status",
        "complete",
        "task-brief",
    ] {
        let detail = json_out(&r.call(&["help", "--json", "--command", id]));
        assert!(detail["output"]["schema"].is_string(), "{id} has a schema");
        let fields = detail["output"]["fields"].as_array().unwrap();
        assert!(!fields.is_empty(), "{id} has fields");
        for field in fields {
            for key in ["key", "type", "meaning"] {
                assert!(
                    field[key].as_str().is_some_and(|s| !s.is_empty()),
                    "{id}: {field}"
                );
            }
        }
    }
    // The hook speaks the client protocol, not a result schema, so it declares neither.
    let plain = json_out(&r.call(&["help", "--json", "--command", "hook"]));
    assert!(plain["output"]["schema"].is_null());
    assert!(plain["output"].get("fields").is_none());
}

/// Validate real output against the embedded schema the catalog names for it.
fn assert_matches_schema(r: &Repo, schema: &str, instance: &Value) {
    let document = json_out(&r.call(&["schema", "--name", schema, "--json"]));
    let errors =
        harness_core::policy_validation::validate_instance(&document["schema"], instance).unwrap();
    assert!(errors.is_empty(), "{schema}: {errors:?} for {instance}");
}

#[cfg(unix)]
#[test]
fn result_schemas_validate_real_command_output_and_receipts_carry_decisions() {
    let r = Repo::new();
    // Denials first, so the activity log holds decision receipts to validate.
    let denied = r.hook(
        "pre-tool",
        json!({"tool_name":"Edit","tool_input":{"file_path":r.root.join("src/example.py")},"agent_type":"mechanical-editor"}),
    );
    assert_eq!(
        json_out(&denied)["hookSpecificOutput"]["permissionDecision"],
        "deny"
    );
    let filtered = r.hook(
        "pre-tool",
        json!({"tool_name":"Bash","tool_input":{"command":"bash tools/harness.sh plan --all | head -5"}}),
    );
    let reason = json_out(&filtered)["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(reason.starts_with("Run instead: `"), "{reason}");
    assert!(reason.contains(" plan --all --summary --json | jq -r '.profiles|keys[]'`"));
    assert!(r.call(&["verify"]).status.success());
    let run = fs::read_to_string(r.root.join(".harness/current")).unwrap();
    let run = run.trim();
    let check = |schema: &str, args: &[&str]| {
        let out = r.call(args);
        let value = json_out(&out);
        assert_matches_schema(&r, schema, &value);
        value
    };
    check("status", &["status"]);
    check("progress", &["progress", "--json"]);
    check("explain", &["explain", run, "--json"]);
    check("timings", &["timings"]);
    check("doctor", &["doctor"]);
    check("self-check", &["self-check"]);
    check("profiles", &["plan", "--all", "--json"]);
    check("profiles", &["plan", "--all", "--summary", "--json"]);
    check("task-policy", &["inspect", "--section", "tasks", "--json"]);
    let activity = check("activity", &["activity", "--limit", "200"]);
    let rows = activity["events"].as_array().unwrap();
    let rules: Vec<&str> = rows
        .iter()
        .filter(|e| e["operation"] == "hook-decision")
        .inspect(|e| assert_eq!(e["decision"], "deny"))
        .map(|e| e["rule"].as_str().unwrap())
        .collect();
    assert_eq!(rules, ["protected-route", "output-filter"]);
    r.prepare();
    check(
        "assessment",
        &["task-assess", "--input", r.task().to_str().unwrap()],
    );
    let started = json_out(&r.call(&["task-verify", "--detach", "--json"]));
    let job = started["job_id"].as_str().unwrap().to_owned();
    job_wait_passes(&r, &job, "30");
    check("job", &["job", "status", &job]);
    check("task-brief", &["task-brief"]);
    r.approve("general");
    r.approve("compatibility");
    check("completion", &["complete"]);
}

#[cfg(unix)]
#[test]
fn explain_prints_diagnostics_first_and_reads_the_end_of_a_log_with_tail() {
    let mut r = Repo::new();
    r.config["stages"]["test"]["argv"] = json!([
        "sh",
        "-c",
        "i=1; while [ $i -le 30 ]; do echo line$i; i=$((i+1)); done; exit 1"
    ]);
    r.config["stages"]["test"]["env"] = json!({});
    r.save();
    assert!(!r.call(&["verify"]).status.success());
    let run = fs::read_to_string(r.root.join(".harness/current")).unwrap();
    let run = run.trim();
    // Default JSON reads from the start and says how long the log is.
    let head = json_out(&r.call(&["explain", run, "--stage", "test", "--json", "--limit", "5"]));
    assert_matches_schema(&r, "explain", &head);
    let stage = &head["stages"][0];
    assert!(
        !stage["diagnostics"].as_array().unwrap().is_empty(),
        "a failed stage has parsed diagnostics: {stage}"
    );
    let stdout = stage["logs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|l| l["stream"] == "stdout")
        .unwrap();
    // Raw stage lines keep the timestamp prefix; the text after the tab is the log line.
    let body: Vec<&str> = stdout["lines"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| l.as_str().unwrap().split_once('\t').unwrap().1)
        .collect();
    assert_eq!(body, ["line1", "line2", "line3", "line4", "line5"]);
    assert_eq!(stdout["total_lines"], 30);
    assert_eq!(stdout["tail"], false);
    assert_eq!(stdout["more"], true);
    // --tail returns the last lines and locates them.
    let end = json_out(&r.call(&["explain", run, "--stage", "test", "--json", "--tail", "5"]));
    assert_matches_schema(&r, "explain", &end);
    let log = end["stages"][0]["logs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|l| l["stream"] == "stdout")
        .unwrap()
        .clone();
    // Raw stage lines keep the timestamp prefix; compare the text after the tab.
    let tail_body: Vec<&str> = log["lines"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| l.as_str().unwrap().split_once('\t').unwrap().1)
        .collect();
    assert_eq!(
        tail_body,
        ["line26", "line27", "line28", "line29", "line30"]
    );
    assert_eq!(
        (log["offset"].clone(), log["limit"].clone()),
        (json!(25), json!(5))
    );
    assert_eq!(
        (log["tail"].clone(), log["more"].clone()),
        (json!(true), json!(false))
    );
    // A tail longer than the log returns all of it.
    let all = json_out(&r.call(&["explain", run, "--stage", "test", "--json", "--tail", "500"]));
    let all_log = all["stages"][0]["logs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|l| l["stream"] == "stdout")
        .unwrap()
        .clone();
    assert_eq!(all_log["lines"].as_array().unwrap().len(), 30);
    assert_eq!(all_log["offset"], 0);
    // Text mode: diagnostics before any log line; --tail applies there too.
    let text = r.call(&["explain", run, "--stage", "test"]);
    let text = String::from_utf8(text.stdout).unwrap();
    let diagnostic = text.find("diagnostic: ").expect("diagnostics are printed");
    let first_log_line = text.find("\tline1\n").expect("log excerpt is printed");
    assert!(diagnostic < first_log_line, "{text}");
    assert!(
        text.starts_with("test failed\n"),
        "header stays first: {text}"
    );
    let tailed = r.call(&["explain", run, "--stage", "test", "--tail", "3"]);
    let tailed = String::from_utf8(tailed.stdout).unwrap();
    assert!(tailed.contains("diagnostic: "));
    // Each raw line carries its timestamp prefix, so match the tab-separated text.
    assert!(tailed.contains("\tline28\n"), "{tailed}");
    assert!(tailed.contains("\tline29\n"), "{tailed}");
    assert!(tailed.ends_with("\tline30\n"), "{tailed}");
    assert!(!tailed.contains("\tline1\n"));
    // --tail and --offset cannot be combined.
    let both = r.call(&["explain", run, "--tail", "3", "--offset", "1"]);
    assert_eq!(both.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&both.stderr).contains("mutually exclusive"));
}

#[cfg(unix)]
#[test]
fn markdown_check_looks_for_prettier_in_order_and_blocks_with_a_reason() {
    use std::os::unix::fs::PermissionsExt;
    let r = Repo::new();
    fs::write(r.root.join("note.md"), "# Note\n").unwrap();
    let empty = r.root.join("empty-bin");
    fs::create_dir_all(&empty).unwrap();
    let fake = |path: &std::path::Path, version: &str| {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(
            path,
            format!("#!/bin/sh\n[ \"$1\" = --version ] && echo {version}\nexit 0\n"),
        )
        .unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    };
    let call = |extra: &[(&str, &std::path::Path)], args: &[&str]| {
        let mut command = r.command();
        command
            .args(args)
            .env("PATH", &empty)
            .env_remove("HARNESS_PRETTIER");
        for (key, value) in extra {
            command.env(key, value);
        }
        command.output().unwrap()
    };
    // Nothing found: classified, names the lookup order, and the envelope carries the reason.
    let text = call(&[], &["check", "markdown", "--file", "note.md"]);
    assert_eq!(text.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&text.stderr);
    assert!(stderr.contains("[prettier-missing]"), "{stderr}");
    assert!(stderr.contains(&format!(
        "HARNESS_PRETTIER, then PATH, then {}",
        r.root
            .join(".harness/tools/node_modules/.bin/prettier")
            .display()
    )));
    let missing = single_json(&call(
        &[],
        &["check", "markdown", "--file", "note.md", "--json"],
    ));
    assert_eq!(missing["status"], "blocked");
    assert_eq!(missing["reason"], "prettier-missing");
    // The repository-local install is the last resort and works.
    let local = r.root.join(".harness/tools/node_modules/.bin/prettier");
    fake(&local, "3.6.2");
    let ok = call(&[], &["check", "markdown", "--file", "note.md", "--json"]);
    assert_eq!(ok.status.code(), Some(0));
    let ok = single_json(&ok);
    assert_eq!(ok["status"], "passed");
    assert!(ok["reason"].is_null());
    // PATH outranks the local install; a wrong version on PATH blocks with its own reason.
    fake(&empty.join("prettier"), "3.0.0");
    let wrong = single_json(&call(
        &[],
        &["check", "markdown", "--file", "note.md", "--json"],
    ));
    assert_eq!(wrong["status"], "blocked");
    assert_eq!(wrong["reason"], "prettier-version");
    // HARNESS_PRETTIER outranks both.
    let chosen = r.root.join("chosen/prettier");
    fake(&chosen, "3.6.2");
    let explicit = call(
        &[("HARNESS_PRETTIER", chosen.as_path())],
        &["check", "markdown", "--file", "note.md", "--json"],
    );
    assert_eq!(explicit.status.code(), Some(0));
    // An explicit but unusable choice is a missing prettier, not a silent fallback.
    let broken = single_json(&call(
        &[(
            "HARNESS_PRETTIER",
            r.root.join("no-such-prettier").as_path(),
        )],
        &["check", "markdown", "--file", "note.md", "--json"],
    ));
    assert_eq!(broken["reason"], "prettier-missing");
    fs::write(r.root.join("tools/harness/git-state"), "").unwrap();
    let git_local = r.root.join(".git/harness/tools/node_modules/.bin/prettier");
    let mut command = r.command();
    let missing = command
        .args(["check", "markdown", "--file", "note.md"])
        .env("HARNESS_PRETTIER", r.root.join("no-such-prettier"))
        .output()
        .unwrap();
    assert_eq!(missing.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&missing.stderr).contains(git_local.to_str().unwrap()));
}

#[test]
fn every_json_capable_command_declares_its_shape_in_help() {
    let r = Repo::new();
    let catalog = json_out(&r.call(&["help", "--json"]));
    let mut undeclared = vec![];
    for row in catalog["commands"].as_array().unwrap() {
        let id = row["id"].as_str().unwrap();
        let output = json_out(&r.call(&["help", "--json", "--command", id]))["output"].clone();
        let prints_json = matches!(
            output["default_format"].as_str().unwrap(),
            "json" | "mixed" | "subcommand_specific"
        ) || output["json_flag"].is_string();
        // Every command can fail with the error envelope, and help says where its shape is.
        assert_eq!(output["error_shape"]["kind"], "error", "{id}");
        assert_eq!(
            output["error_shape"]["schema_argv"],
            json!(["schema", "--name", "error"]),
            "{id}"
        );
        if let Some(name) = output["schema"].as_str() {
            assert_eq!(
                output["schema_argv"],
                json!(["schema", "--name", name]),
                "{id}"
            );
        } else {
            assert!(output["schema_argv"].is_null(), "{id}");
        }
        let has_fields = output["fields"].as_array().is_some_and(|f| !f.is_empty());
        if prints_json && output["schema"].is_null() && !has_fields {
            undeclared.push(id.to_owned());
        }
    }
    assert!(
        undeclared.is_empty(),
        "JSON-capable commands without output.schema or output.fields: {undeclared:?}"
    );
}

#[test]
fn task_plan_open_verify_and_job_name_the_keys_agents_read() {
    let r = Repo::new();
    let keys = |id: &str| -> Vec<String> {
        json_out(&r.call(&["help", "--json", "--command", id]))["output"]["fields"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["key"].as_str().unwrap().to_owned())
            .collect()
    };
    assert!(keys("task-plan").contains(&"assessment.ready".into()));
    assert!(keys("task-open").contains(&"reviews".into()));
    assert!(keys("task-verify").contains(&"profiles[].run_id".into()));
    assert!(keys("job").contains(&"jobs".into()));
    assert!(keys("status").contains(&"profile_last_run".into()));
    let job = json_out(&r.call(&["help", "--json", "--command", "job"]));
    assert_eq!(job["output"]["variants"][0]["schema"], "job-list");
    assert_eq!(
        job["positionals"][0]["enum"],
        json!(["status", "wait", "cancel", "list"])
    );
}

#[cfg(unix)]
#[test]
fn blocked_task_verify_names_the_running_job_and_job_list_finds_it() {
    let mut r = Repo::new();
    r.config["stages"]["test"]["env"]["UNIFIED_FIXTURE"] = json!("long");
    r.save();
    r.prepare();
    let first = json_out(&r.call(&["task-verify", "--detach", "--json"]));
    let id = first["job_id"].as_str().unwrap().to_owned();
    let blocked = r.call(&["task-verify", "--detach", "--json"]);
    assert_eq!(blocked.status.code(), Some(2));
    let body = json_out(&blocked);
    assert_eq!(body["kind"], "error");
    assert_eq!(body["error"]["code"], "blocked");
    assert_eq!(body["error"]["reason"], "job_running");
    assert_eq!(body["error"]["job_id"], id.as_str());
    assert_eq!(body["error"]["next_argv"], json!(["job", "wait", id]));
    assert!(body["error"]["message"].as_str().unwrap().contains(&id));
    let text = r.call(&["task-verify", "--detach"]);
    let stderr = String::from_utf8_lossy(&text.stderr);
    assert!(
        stderr.contains(&id) && stderr.contains("job wait"),
        "{stderr}"
    );
    let list = json_out(&r.call(&["job", "list"]));
    assert_eq!(list["kind"], "job_list");
    assert_eq!(list["active_job_id"], id.as_str());
    assert_eq!(list["jobs"][0]["job_id"], id.as_str());
    assert_eq!(list["jobs"][0]["active"], true);
    assert_eq!(list["jobs"][0]["next_argv"], json!(["job", "wait", id]));
    assert_matches_schema(&r, "job-list", &list);
    assert_matches_schema(&r, "error", &body);
    // A missing ID or action says where IDs come from instead of a bare refusal.
    let missing = json_out(&r.call(&["job", "wait", "--json"]));
    assert_eq!(missing["error"]["code"], "blocked");
    assert_eq!(missing["error"]["reason"], "missing_job_id");
    assert_eq!(missing["error"]["next_argv"], json!(["job", "list"]));
    let unknown = json_out(&r.call(&["job", "frobnicate", "--json"]));
    assert_eq!(unknown["error"]["reason"], "unknown_job_action");
    assert!(unknown["error"]["message"]
        .as_str()
        .unwrap()
        .contains("list"));
    assert!(r.call(&["job", "cancel", &id]).status.success());
    assert!(!r
        .call(&["job", "wait", &id, "--timeout", "20"])
        .status
        .success());
    let after = json_out(&r.call(&["job", "list", "--limit", "1"]));
    assert!(after["active_job_id"].is_null());
    assert_eq!(after["jobs"][0]["active"], false);
    assert_eq!(after["jobs"].as_array().unwrap().len(), 1);
}

#[cfg(unix)]
#[test]
fn every_task_job_profile_row_carries_its_run_and_failed_runs_are_explainable() {
    let mut r = Repo::new();
    r.config["stages"]["test"]["env"]["UNIFIED_FIXTURE"] = json!("fail");
    r.save();
    r.prepare();
    let started = json_out(&r.call(&["task-verify", "--detach", "--json"]));
    let id = started["job_id"].as_str().unwrap();
    let done = json_out(&r.call(&["job", "wait", id, "--timeout", "30"]));
    assert_eq!(done["status"], "failed");
    let row = &done["profiles"][0];
    let run = row["run_id"].as_str().expect("failed profile has a run id");
    assert!(row["fresh_run_id"].is_null());
    assert_eq!(row["next_argv"], json!(["explain", run, "--json"]));
    assert_matches_schema(&r, "job", &done);
    let explained = json_out(&r.call(&["explain", run, "--json"]));
    assert_eq!(explained["status"], "failed");
    // status reports the same run as the newest of the profile, whatever its verdict.
    let status = json_out(&r.call(&["status", "--profile", "phase"]));
    assert_eq!(status["fresh"], false);
    assert_eq!(status["profile_last_run"]["run_id"], run);
    assert_eq!(status["profile_last_run"]["status"], "failed");
    assert_matches_schema(&r, "status", &status);
    assert!(json_out(&r.call(&["status", "--profile", "commit"]))["profile_last_run"].is_null());
}

#[test]
fn complete_reports_every_failing_condition_and_catches_an_edited_patch_file() {
    let r = Repo::new();
    fs::write(r.root.join("src/example.py"), "# modified\n").unwrap();
    r.prepare();
    assert!(r.call(&["task-verify"]).status.success());
    let brief = json_out(&r.call(&["task-brief", "--patch"]));
    let diff = PathBuf::from(brief["patch"]["written"][0].as_str().unwrap());
    r.approve("general");
    r.approve("compatibility");
    assert!(r.call(&["complete"]).status.success());
    // An edit of the patch file after the reviews is a mismatch even though changes.json agrees.
    fs::write(&diff, "tampered\n").unwrap();
    let done = r.call(&["complete"]);
    assert_eq!(done.status.code(), Some(1));
    let missing = json_out(&done)["missing"].to_string();
    assert!(missing.contains("review patch mismatch: general changes.diff on disk"));
    assert!(missing.contains("review patch mismatch: compatibility changes.diff on disk"));
    // Recording a review over an edited patch file is refused with the same message.
    let refused = r.call(&["task-review", "--scope", "general", "--status", "APPROVED"]);
    assert_eq!(refused.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&refused.stderr)
        .contains("review patch mismatch: general changes.diff on disk"));
    // A stale verification run no longer hides the patch mismatch.
    fs::write(r.root.join("src/example.py"), "# modified again\n").unwrap();
    let done = r.call(&["complete"]);
    assert_eq!(done.status.code(), Some(1));
    let missing = json_out(&done)["missing"].to_string();
    assert!(missing.contains("missing fresh verification"), "{missing}");
    assert!(missing.contains("review has no current required verification run: general"));
    assert!(missing.contains("review patch mismatch: general changes.diff on disk"));
}

/// Backticked segments of a message.
fn backticked(text: &str) -> Vec<&str> {
    text.split('`').skip(1).step_by(2).collect()
}

/// Identifier-like words of a jq filter or a dotted key; numbers are not keys.
fn identifier_words(text: &str) -> Vec<String> {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|w| !w.is_empty() && !w.chars().all(|c| c.is_ascii_digit()))
        .map(str::to_owned)
        .collect()
}

/// Every property name anywhere in a JSON Schema document.
fn schema_property_names(schema: &Value, out: &mut std::collections::BTreeSet<String>) {
    if let Some(properties) = schema["properties"].as_object() {
        for (name, child) in properties {
            out.insert(name.clone());
            schema_property_names(child, out);
        }
    }
    if schema.get("items").is_some() {
        schema_property_names(&schema["items"], out);
    }
}

#[test]
fn every_command_and_jq_key_a_denial_suggests_exists_in_help() {
    let r = Repo::new();
    let catalog = json_out(&r.call(&["help", "--json"]));
    let ids: Vec<String> = catalog["commands"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["id"].as_str().unwrap().to_owned())
        .collect();
    let named_schema = |name: &str| -> std::collections::BTreeSet<String> {
        let mut names = std::collections::BTreeSet::new();
        let doc = json_out(&r.call(&["schema", "--name", name]));
        schema_property_names(&doc["schema"], &mut names);
        names
    };
    let error_keys = named_schema("error");
    let mut checked = 0;
    for (table_key, text) in harness_core::command_policy::ALTERNATIVES {
        for segment in backticked(text) {
            if let Some(path) = segment.strip_prefix(".error.") {
                for word in identifier_words(path) {
                    assert!(error_keys.contains(&word), "{table_key}: error key {word}");
                }
                continue;
            }
            let Some(command) = segment.strip_prefix("{L} ") else {
                continue;
            };
            checked += 1;
            let (invocation, filter) = match command.split_once(" | jq ") {
                Some((invocation, filter)) => (invocation, Some(filter)),
                None => (command, None),
            };
            let words: Vec<&str> = invocation.split_whitespace().collect();
            let first = words[0];
            let mut known: std::collections::BTreeSet<String> =
                ["keys", "required", "properties"].map(String::from).into();
            if harness_core::command_policy::LAUNCHER_COMMANDS.contains(&first) {
                known.extend(named_schema(first));
            } else {
                assert!(
                    ids.iter().any(|id| id == first),
                    "{table_key}: {first} is no help id"
                );
                let detail = json_out(&r.call(&["help", "--json", "--command", first]));
                if detail["delegated_options"] != true {
                    for flag in words.iter().filter(|w| w.starts_with("--")) {
                        assert!(
                            detail["options"]
                                .as_array()
                                .unwrap()
                                .iter()
                                .any(|o| o["name"] == *flag),
                            "{table_key}: {first} has no option {flag}"
                        );
                    }
                }
                for field in detail["output"]["fields"].as_array().into_iter().flatten() {
                    known.extend(identifier_words(field["key"].as_str().unwrap()));
                }
                let mut schemas: Vec<&str> =
                    detail["output"]["schema"].as_str().into_iter().collect();
                schemas.extend(
                    detail["output"]["variants"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|v| v["schema"].as_str()),
                );
                for name in schemas {
                    known.extend(named_schema(name));
                }
            }
            if let Some(filter) = filter {
                let mut filter = filter.trim_start();
                while filter.starts_with('-') {
                    filter = filter
                        .split_once(' ')
                        .map_or("", |(_, rest)| rest.trim_start());
                }
                for word in identifier_words(filter) {
                    assert!(
                        known.contains(&word),
                        "{table_key}: `{command}` reads unknown key {word}"
                    );
                }
            }
        }
    }
    assert!(
        checked > 25,
        "the table was not read: {checked} commands checked"
    );
}

#[test]
fn help_catalog_lists_the_shared_check_names_and_each_resolves() {
    let r = Repo::new();
    let catalog = json_out(&r.call(&["help", "--json"]));
    assert_eq!(
        catalog["shared_checks"],
        json!(["rustfmt", "markdown", "index", "junit", "config"])
    );
    assert_eq!(
        catalog["shared_checks"],
        json!(harness_core::checks::SHARED_CHECKS)
    );
    for name in catalog["shared_checks"].as_array().unwrap() {
        let id = format!("check {}", name.as_str().unwrap());
        let detail = r.call(&["help", "--json", "--command", &id]);
        assert!(detail.status.success(), "{id}");
        assert_eq!(json_out(&detail)["id"], id.as_str());
    }
    let fields =
        json_out(&r.call(&["help", "--json", "--command", "help"]))["output"]["fields"].to_string();
    assert!(fields.contains("shared_checks"));
}

#[test]
fn state_directory_listing_is_denied_but_a_named_job_log_is_readable() {
    let r = Repo::new();
    let decision = |command: &str| {
        let out = r.hook(
            "pre-tool",
            json!({"tool_name":"Bash","tool_input":{"command":command}}),
        );
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        (text.contains("\"permissionDecision\":\"deny\""), text)
    };
    let (denied, text) = decision("ls .harness/jobs");
    assert!(denied, "{text}");
    assert!(text.contains("job list"), "{text}");
    assert!(decision("cat .harness/jobs/*/status.json").0);
    // The CLI names a job's stdout.log in `job wait` output; reading that one file is allowed,
    // and a sibling directory that merely shares the prefix is not a state directory.
    let (denied, text) = decision("cat .harness/jobs/job-1-2/stdout.log");
    assert!(!denied, "{text}");
    assert!(!decision("ls .harness/runs-old").0);
}

#[test]
fn a_deleted_or_missing_patch_binding_cannot_hide_the_patch_from_complete() {
    let r = Repo::new();
    fs::write(r.root.join("src/example.py"), "# modified\n").unwrap();
    fs::create_dir(r.root.join("docs")).unwrap();
    fs::write(r.root.join("docs/note.txt"), "note\n").unwrap();
    r.prepare();
    assert!(r.call(&["task-verify"]).status.success());
    let brief = json_out(&r.call(&["task-brief", "--patch", "--split", "top-level"]));
    let written = brief["patch"]["written"].as_array().unwrap().clone();
    let diff = PathBuf::from(written[0].as_str().unwrap());
    let sidecar = diff.with_file_name("changes.json");
    // Deleting changes.json before the review cannot leave a review without a patch binding.
    let backup = fs::read(&sidecar).unwrap();
    fs::remove_file(&sidecar).unwrap();
    let refused = r.call(&["task-review", "--scope", "general", "--status", "APPROVED"]);
    assert_eq!(refused.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&refused.stderr).contains("review patch mismatch: general"));
    fs::write(&sidecar, &backup).unwrap();
    r.approve("general");
    r.approve("compatibility");
    assert!(r.call(&["complete"]).status.success());
    // Deleting it afterwards is a mismatch too, and so is an unreadable one.
    fs::remove_file(&sidecar).unwrap();
    let missing = json_out(&r.call(&["complete"]))["missing"].to_string();
    assert!(
        missing.contains("review patch mismatch: general"),
        "{missing}"
    );
    fs::write(&sidecar, "{not json").unwrap();
    let missing = json_out(&r.call(&["complete"]))["missing"].to_string();
    assert!(missing.contains("changes.json is unreadable"), "{missing}");
    // A split patch edited on disk is caught even though changes.diff is intact.
    fs::write(&sidecar, &backup).unwrap();
    assert!(r.call(&["complete"]).status.success());
    let group = written[1..]
        .iter()
        .map(|p| PathBuf::from(p.as_str().unwrap()))
        .next()
        .expect("a split group file");
    fs::write(&group, "tampered\n").unwrap();
    let missing = json_out(&r.call(&["complete"]))["missing"].to_string();
    assert!(missing.contains("split patch"), "{missing}");
}

#[test]
fn a_task_with_review_scopes_needs_its_patch_and_one_without_does_not() {
    let r = Repo::new();
    fs::write(r.root.join("src/example.py"), "# modified\n").unwrap();
    r.prepare();
    assert!(r.call(&["task-verify"]).status.success());
    // No patch yet: a review cannot be recorded and complete names the patch.
    let refused = r.call(&["task-review", "--scope", "general", "--status", "APPROVED"]);
    assert_eq!(refused.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("patch missing: run task-brief --patch")
    );
    let before = json_out(&r.call(&["complete"]))["missing"].clone();
    assert!(
        before
            .to_string()
            .contains("patch missing: run task-brief --patch"),
        "{before}"
    );
    // With the patch both reviews bind and complete passes.
    let brief = json_out(&r.call(&["task-brief", "--patch"]));
    let diff = PathBuf::from(brief["patch"]["written"][0].as_str().unwrap());
    r.approve("general");
    r.approve("compatibility");
    assert!(r.call(&["complete"]).status.success());
    // Deleting the patch files after the reviews makes complete report the missing patch.
    fs::remove_file(diff.with_file_name("changes.json")).unwrap();
    fs::remove_file(&diff).unwrap();
    let after = r.call(&["complete", "--json"]);
    assert_eq!(after.status.code(), Some(1));
    let after = json_out(&after)["missing"].clone();
    assert!(
        after
            .to_string()
            .contains("patch missing: run task-brief --patch"),
        "{after}"
    );
}

#[test]
fn a_task_contract_without_review_scopes_is_rejected_before_any_patch_rule_applies() {
    let r = Repo::new();
    fs::create_dir_all(r.root.join(".harness")).unwrap();
    let t = json!({"schema_version":1,"kind":"change","baseline":r.git(&["rev-parse","HEAD"]).trim(),"profiles":["phase"],"requirements":[{"id":"R1","outcome":"Selected behavior passes","evidence_required":["unit-tests"]}],"decisions":{},"unresolved":[],"review_scopes":[]});
    fs::write(r.task(), serde_json::to_vec(&t).unwrap()).unwrap();
    let out = r.call(&[
        "task-plan",
        "--input",
        r.task().to_str().unwrap(),
        "--output",
        r.plan().to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("review_scopes"));
}

#[test]
fn command_mapping_in_an_included_fragment_reaches_self_check() {
    let mut r = Repo::new();
    r.config["includes"] = json!(["command-mapping.json"]);
    fs::write(
        r.root.join("tools/harness/command-mapping.json"),
        json!({"command_mapping": [{
            "id": "rust-test",
            "adapter": "rust",
            "operation": "test",
            "options": {},
            "source": ".github/workflows/missing.yml",
            "expect": "cargo test"
        }]})
        .to_string(),
    )
    .unwrap();
    r.save();
    assert!(r.call(&["check", "config", "--json"]).status.success());
    let report = json_out(&r.call(&["self-check", "--json"]));
    assert_eq!(report["command_drift"]["checked"], 1, "{report}");
    assert_eq!(
        report["command_drift"]["results"][0]["status"], "blocked",
        "{report}"
    );
}

#[test]
fn check_config_requires_review_roles_for_provenance_scopes() {
    let mut r = Repo::new();
    r.config["require_review_provenance"] = json!(true);
    r.config["task_types"]["change"]["required_reviews"] = json!(["general"]);
    r.save();
    let o = r.call(&["check", "config", "--json"]);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(!o.status.success(), "{text}");
    assert!(
        text.contains("review_roles entry for scope general"),
        "{text}"
    );
    r.config["review_roles"] = json!({"general": "reviewer"});
    r.save();
    let ok = r.call(&["check", "config", "--json"]);
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );
}

#[test]
fn adapter_init_python_uses_given_folders_and_one_editing_role() {
    let r = Repo::new();
    let bad = r.call(&[
        "adapter",
        "init",
        "--language",
        "python",
        "--output",
        "policy.json",
    ]);
    assert!(!bad.status.success());
    let ok = r.call(&[
        "adapter",
        "init",
        "--language",
        "python",
        "--output",
        "policy.json",
        "--source-dir",
        "mypkg",
        "--test-dir",
        "spec",
    ]);
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let policy: Value =
        serde_json::from_slice(&fs::read(r.root.join("policy.json")).unwrap()).unwrap();
    assert_eq!(policy["source_roots"], json!(["mypkg", "spec"]));
    assert_eq!(
        policy["hooks"]["protected_prefixes"],
        json!(["mypkg/", "spec/"])
    );
    assert_eq!(policy["hooks"]["editing_roles"], json!(["implementer"]));
    assert_eq!(policy["stages"]["test"]["report"], json!("{run}/test.json"));
    assert!(policy["stages"].get("types").is_none());
}

#[test]
fn self_check_reports_a_role_on_both_lists_as_a_warning() {
    let mut r = Repo::new();
    r.config["hooks"]["editing_roles"] = json!(["auditor"]);
    r.config["hooks"]["control_editing_roles"] = json!(["auditor"]);
    r.save();
    let report = json_out(&r.call(&["self-check"]));
    assert_eq!(report["role_warnings"], json!(["auditor"]), "{report}");
}

#[test]
fn self_check_reports_roles_without_matching_agent_files() {
    let mut r = Repo::new();
    r.config["hooks"]["known_roles"] = json!(["ghost", "auditor"]);
    r.save();
    fs::create_dir_all(r.root.join(".claude/agents")).unwrap();
    fs::write(
        r.root.join(".claude/agents/auditor.md"),
        "---\nname: someone-else\n---\nBody\n",
    )
    .unwrap();
    let report = json_out(&r.call(&["self-check"]));
    let gaps = report["role_gaps"].as_array().unwrap();
    assert!(
        gaps.iter()
            .any(|g| g["role"] == "ghost" && g["problem"] == "missing agent file"),
        "{report}"
    );
    assert!(
        gaps.iter()
            .any(|g| g["role"] == "auditor"
                && g["problem"] == "frontmatter name differs from file name"),
        "{report}"
    );
}

#[test]
fn activity_attribution_uses_configured_role_names_only() {
    let mut r = Repo::new();
    r.config["hooks"]["known_roles"] = json!(["auditor"]);
    r.save();
    for role in ["auditor", "mechanical-editor"] {
        let o = r.hook(
            "pre-tool",
            json!({"tool_name":"Read","tool_input":{"file_path":r.root.join("src/example.py")},"agent_type":role}),
        );
        assert!(o.status.success());
    }
    let activity = json_out(&r.call(&["activity", "--limit", "200"]));
    let ops: Vec<&str> = activity["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["operation"].as_str())
        .filter(|op| op.starts_with("hook-role:"))
        .collect();
    assert!(ops.contains(&"hook-role:auditor"), "{ops:?}");
    assert!(ops.contains(&"hook-role:other"), "{ops:?}");
    assert!(!ops.contains(&"hook-role:mechanical-editor"), "{ops:?}");
}

#[test]
fn policy_repair_path_honours_configured_repair_roles() {
    let mut r = Repo::new();
    r.config["hooks"]["repair_roles"] = json!(["auditor"]);
    // An unknown root key makes the policy unloadable, which enters the degraded repair path.
    r.config["unexpected_root_key"] = json!(true);
    r.save();
    let edit = |role: &str| {
        r.hook(
            "pre-tool",
            json!({"tool_name":"Edit","tool_input":{"file_path":r.root.join("tools/harness/harness.json")},"agent_type":role}),
        )
    };
    let allowed = String::from_utf8_lossy(&edit("auditor").stdout).to_string();
    assert!(!allowed.contains("\"deny\""), "{allowed}");
    let denied = String::from_utf8_lossy(&edit("mechanical-editor").stdout).to_string();
    assert!(denied.contains("\"deny\""), "{denied}");
}

#[test]
fn bad_policy_still_allows_bootstrap_and_self_check_but_nothing_else_in_bash() {
    let mut r = Repo::new();
    r.config["unexpected_root_key"] = json!(true);
    r.save();
    let bash = |role: &str, command: &str| {
        let out = r.hook(
            "pre-tool",
            json!({"tool_name":"Bash","tool_input":{"command":command},"agent_type":role}),
        );
        String::from_utf8_lossy(&out.stdout).to_string()
    };
    for role in ["", "mechanical-editor", "c-sdk-test-designer"] {
        for ok in [
            "bash tools/harness.sh bootstrap",
            "bash tools/harness.sh bootstrap --json",
            "bash tools/harness.sh self-check --json",
        ] {
            let text = bash(role, ok);
            assert!(!text.contains("\"deny\""), "{role}: {ok}: {text}");
        }
        for bad in [
            "bash tools/harness.sh plan --all",
            "bash tools/harness.sh bootstrap; rm -rf x",
            "bash tools/harness.sh self-check | cat",
            "bash tools/harness.sh bootstrap $(id)",
            "ls",
        ] {
            let text = bash(role, bad);
            assert!(text.contains("\"deny\""), "{role}: {bad}: {text}");
        }
    }
}
