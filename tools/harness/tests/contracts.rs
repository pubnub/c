use serde_json::{json, Value};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    thread,
    time::{Duration, Instant},
};
#[cfg(windows)]
const DEFAULT_BIN: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../harness-cli/target/release/harness.exe"
);
#[cfg(not(windows))]
const DEFAULT_BIN: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../harness-cli/target/release/harness"
);
const BIN: &str = match option_env!("HARNESS_CONTRACT_BINARY") {
    Some(binary) => binary,
    None => DEFAULT_BIN,
};
// Repository-owned contracts execute the shared runner and independently built check utility.
fn sdk_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}
fn fixture_args(action: &str) -> Value {
    json!({"argv":[std::env::current_exe().unwrap(),"--ignored","--exact","subprocess_fixture","--nocapture"],"env":{"HARNESS_FIXTURE_ACTION":action}})
}
struct Repo {
    _dir: tempfile::TempDir,
    root: PathBuf,
    config: Value,
}
impl Repo {
    fn new() -> Self {
        let dir = tempfile::Builder::new()
            .prefix("harness space ")
            .tempdir()
            .unwrap();
        let mut build = fixture_args("pass");
        let mut test = fixture_args("pass");
        test["needs"] = json!(["build"]);
        test["coverage"] = json!(["unit"]);
        build["timeout_seconds"] = json!(10);
        let config = json!({"repository_adapter":"pubnub","repository_tool":{"argv":[env!("CARGO_BIN_EXE_pubnub-checks")],"options":{"tidy_major":22}},"version":1,"completion_profile":"phase","profiles":{"phase":["test"],"edit":["lint"]},"stages":{"build":build,"test":test,"lint":fixture_args("pass")},"hooks":{"protected_prefixes":["src/"],"protected_suffixes":[".c",".h"],"editing_roles":["main-codegen-architect","noncode-editor"],"snapshot_role":"noncode-editor"}});
        let root = fs::canonicalize(dir.path()).unwrap();
        let r = Self {
            _dir: dir,
            root,
            config,
        };
        r.save();
        r.git(&["init", "-q"]);
        r.git(&["add", "."]);
        r.git(&[
            "-c",
            "user.name=Harness Test",
            "-c",
            "user.email=harness@example.invalid",
            "commit",
            "-qm",
            "baseline",
        ]);
        r
    }
    fn root(&self) -> &Path {
        &self.root
    }
    /// Runtime directory of this checkout as `paths --json` reports it; a linked worktree keeps
    /// its own inside the main repository's Git directory.
    fn runtime(&self) -> PathBuf {
        harness_core::state::directory(&self.root)
    }
    fn save(&self) {
        fs::create_dir_all(self.root().join("tools/harness")).unwrap();
        fs::write(
            self.root().join("tools/harness/harness.json"),
            serde_json::to_vec_pretty(&self.config).unwrap(),
        )
        .unwrap();
        fs::write(self.root().join(".gitignore"), "build/\n").unwrap();
    }
    fn git(&self, args: &[&str]) -> String {
        let o = Command::new("git")
            .arg("-C")
            .arg(self.root())
            .args(args)
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        String::from_utf8(o.stdout).unwrap()
    }
    /// Commit every current file so the working tree is clean again.
    fn commit_all(&self) {
        self.git(&["add", "-A"]);
        self.git(&[
            "-c",
            "user.name=Harness Test",
            "-c",
            "user.email=harness@example.invalid",
            "commit",
            "-qm",
            "fixture",
            "--allow-empty",
        ]);
    }
    fn call(&self, args: &[&str]) -> Output {
        let output = Command::new(BIN)
            .env_remove("HARNESS_LAUNCHER")
            .env_remove("HARNESS_TASK_JOB_ID")
            .env_remove("HARNESS_CONFIG")
            .arg("--root")
            .arg(self.root())
            .args(args)
            .output()
            .unwrap();
        if !output.status.success() {
            eprintln!(
                "CLI {args:?}: {}\n{}\n{}",
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
        output
    }
    fn hook(&self, event: &str, value: &Value) -> Output {
        use std::io::Write;
        let mut p = Command::new(BIN)
            .env_remove("HARNESS_LAUNCHER")
            .env_remove("HARNESS_TASK_JOB_ID")
            .env_remove("HARNESS_CONFIG")
            .arg("--root")
            .arg(self.root())
            .args(["hook", event])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        p.stdin
            .take()
            .unwrap()
            .write_all(value.to_string().as_bytes())
            .unwrap();
        p.wait_with_output().unwrap()
    }
    fn verify(&self) -> (Output, Value) {
        let output = self.call(&["verify", "--json"]);
        let value = serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&output.stderr)));
        (output, value)
    }
}
fn stages(value: &Value, id: &str) -> Value {
    value["stages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"] == id)
        .unwrap()
        .clone()
}
#[test]
#[ignore]
fn subprocess_fixture() {
    match std::env::var("HARNESS_FIXTURE_ACTION")
        .unwrap_or_default()
        .as_str()
    {
        "pass" => println!("complete"),
        "fail" => {
            eprintln!("error: deliberate fixture failure");
            std::process::exit(7);
        }
        "no_git_env" => {
            let leaked = ["GIT_INDEX_FILE", "GIT_DIR", "GIT_WORK_TREE", "GIT_PREFIX"]
                .iter()
                .any(|k| std::env::var_os(k).is_some());
            if leaked {
                eprintln!("error: repository-local Git variable leaked into stage");
                std::process::exit(9);
            }
        }
        "mutate" => {
            fs::write("new.c", "int x;").unwrap();
        }
        "toggle" => {
            let p = Path::new(".git/harness/toggle");
            let exists = p.exists();
            fs::write(p, "1").unwrap();
            if exists {
                std::process::exit(7);
            }
        }
        "large" => {
            use std::io::Write;
            std::io::stdout().write_all(&vec![b'x'; 2_000_000]).unwrap();
            std::io::stderr().write_all(&vec![b'y'; 2_000_000]).unwrap();
        }
        "env_report" => {
            for key in ["PUBNUB_FETCHCONTENT_CACHE", "PUBNUB_CCACHE"] {
                match std::env::var(key) {
                    Ok(value) => println!("{key}={value}"),
                    Err(_) => println!("{key}=<unset>"),
                }
            }
        }
        "wait" => thread::sleep(Duration::from_secs(60)),
        "nap" => thread::sleep(Duration::from_secs(2)),
        "child" => {
            let mut p = Command::new(std::env::current_exe().unwrap());
            p.args(["--ignored", "--exact", "subprocess_fixture", "--nocapture"])
                .env("HARNESS_FIXTURE_ACTION", "wait");
            let mut child = p.spawn().unwrap();
            fs::write(".git/harness/child.pid", child.id().to_string()).unwrap();
            let _ = child.wait();
        }
        _ => panic!("fixture action required"),
    }
}
#[test]
fn public_surface_gate_accepts_appended_struct_members_and_rejects_other_changes() {
    let dir = tempfile::Builder::new()
        .prefix("surface ")
        .tempdir()
        .unwrap();
    let root = fs::canonicalize(dir.path()).unwrap();
    fs::create_dir_all(root.join("tools")).unwrap();
    fs::create_dir_all(root.join("include/pubnub")).unwrap();
    fs::copy(
        sdk_root().join("tools/public-surface.sh"),
        root.join("tools/public-surface.sh"),
    )
    .unwrap();
    fs::write(
        root.join("tools/public-surface.conf"),
        "baseline=HEAD\npublic_headers=include\nexcluded_headers=\n",
    )
    .unwrap();
    let header = root.join("include/pubnub/history.h");
    fs::write(
        &header,
        "typedef struct opts { const char* channels; uint32_t timeout_ms; } opts_t;\n",
    )
    .unwrap();
    let git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .current_dir(&root)
            .args([
                "-c",
                "user.name=Harness Test",
                "-c",
                "user.email=harness@example.invalid",
            ])
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?} failed");
    };
    git(&["init", "-q"]);
    git(&["add", "."]);
    git(&["commit", "-qm", "baseline"]);
    let gate = || {
        std::process::Command::new("bash")
            .arg(root.join("tools/public-surface.sh"))
            .arg("c-header-snapshot")
            .current_dir(&root)
            .output()
            .unwrap()
    };
    fs::write(
        &header,
        "typedef struct opts { const char* channels; uint32_t timeout_ms; uint8_t hide_scary; } opts_t;\n",
    )
    .unwrap();
    let appended = gate();
    assert_eq!(appended.status.code(), Some(0), "{appended:?}");
    assert!(String::from_utf8_lossy(&appended.stderr)
        .contains("appended struct members counted as additions"));
    fs::write(
        &header,
        "typedef struct opts { const char* channels; } opts_t;\n",
    )
    .unwrap();
    let removed = gate();
    assert_eq!(removed.status.code(), Some(1), "{removed:?}");
    assert!(String::from_utf8_lossy(&removed.stdout).contains("break found"));
}

#[test]
fn public_surface_gate_ignores_inline_bodies_but_not_declarations() {
    let dir = tempfile::Builder::new()
        .prefix("surface inline ")
        .tempdir()
        .unwrap();
    let root = fs::canonicalize(dir.path()).unwrap();
    fs::create_dir_all(root.join("tools")).unwrap();
    fs::create_dir_all(root.join("include/pubnub")).unwrap();
    fs::copy(
        sdk_root().join("tools/public-surface.sh"),
        root.join("tools/public-surface.sh"),
    )
    .unwrap();
    fs::write(
        root.join("tools/public-surface.conf"),
        "baseline=HEAD\npublic_headers=include\nexcluded_headers=\n",
    )
    .unwrap();
    let header = root.join("include/pubnub/inl.h");
    let write = |ext: &str, one: &str, body: &str| {
        fs::write(
            &header,
            format!(
                "extern int api_call({ext});\n\
                 static inline int one({one}) {{ return 1; }}\n\
                 static inline const char* two(int x,\n                              int y)\n\
                 {{\n    const char* s = \"{body}\";\n    char c = '}}';\n    if (x) {{ return s; }}\n    return s + c;\n}}\n"
            ),
        )
        .unwrap();
    };
    write("int a", "int x", "}{ \\\" }");
    let git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .current_dir(&root)
            .args([
                "-c",
                "user.name=Harness Test",
                "-c",
                "user.email=harness@example.invalid",
            ])
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?} failed");
    };
    git(&["init", "-q"]);
    git(&["add", "."]);
    git(&["commit", "-qm", "baseline"]);
    let gate = || {
        std::process::Command::new("bash")
            .arg(root.join("tools/public-surface.sh"))
            .arg("c-header-snapshot")
            .current_dir(&root)
            .output()
            .unwrap()
    };
    write("int a", "int x", "{{{ \\\" ");
    let body_only = gate();
    assert_eq!(body_only.status.code(), Some(0), "{body_only:?}");
    write("int a", "long x", "}{ \\\" }");
    let signature = gate();
    assert_eq!(signature.status.code(), Some(1), "{signature:?}");
    write("long a", "int x", "}{ \\\" }");
    let declaration = gate();
    assert_eq!(declaration.status.code(), Some(1), "{declaration:?}");
}

#[test]
fn success_and_untracked_freshness() {
    let r = Repo::new();
    let (o, v) = r.verify();
    assert!(o.status.success());
    assert_eq!(v["status"], "passed");
    assert!(r.call(&["status"]).status.success());
    fs::write(r.root().join("new header.h"), "int x;").unwrap();
    assert!(!r.call(&["status"]).status.success());
}
#[test]
fn dependency_failure_preserves_real_status() {
    let mut r = Repo::new();
    r.config["stages"]["build"] = fixture_args("fail");
    r.config["profiles"]["phase"] = json!(["test", "lint"]);
    r.save();
    let (o, v) = r.verify();
    assert!(!o.status.success());
    assert_eq!(stages(&v, "build")["exit_code"], 7);
    assert_eq!(stages(&v, "test")["status"], "blocked");
    assert_eq!(stages(&v, "lint")["status"], "passed");
}
#[test]
fn source_mutation_is_stale() {
    let mut r = Repo::new();
    r.config["stages"]["build"] = fixture_args("mutate");
    r.save();
    assert_eq!(r.verify().1["status"], "stale");
}
#[test]
fn timeout_has_bounded_lifetime() {
    let mut r = Repo::new();
    r.config["stages"]["build"] = fixture_args("child");
    r.config["stages"]["build"]["timeout_seconds"] = json!(1);
    r.save();
    let start = Instant::now();
    let (_, v) = r.verify();
    // The bound only has to prove the timeout is not unbounded; wall-clock tests are load-sensitive.
    assert!(start.elapsed() < Duration::from_secs(60));
    assert_eq!(stages(&v, "build")["status"], "timed_out");
}
#[test]
fn missing_tool_is_blocked() {
    let mut r = Repo::new();
    r.config["stages"]["build"] = json!({"argv":["harness-intentionally-missing"]});
    r.save();
    assert_eq!(stages(&r.verify().1, "build")["status"], "blocked");
}
#[test]
fn missing_report_blocks_success_but_not_failure_identity() {
    let mut r = Repo::new();
    r.config["stages"]["test"]["report"] = json!("{run}/missing.json");
    r.save();
    assert_eq!(stages(&r.verify().1, "test")["status"], "blocked");
    r.config["stages"]["test"]["env"]["HARNESS_FIXTURE_ACTION"] = json!("fail");
    r.save();
    let s = stages(&r.verify().1, "test");
    assert_eq!(s["status"], "failed");
    assert_eq!(s["exit_code"], 7);
}
#[test]
fn stages_do_not_inherit_repository_local_git_variables() {
    let mut r = Repo::new();
    r.config["stages"]["build"] = fixture_args("no_git_env");
    r.save();
    let o = Command::new(BIN)
        .env_remove("HARNESS_LAUNCHER")
        .env_remove("HARNESS_TASK_JOB_ID")
        .env_remove("HARNESS_CONFIG")
        .arg("--root")
        .arg(r.root())
        .args(["verify", "--json"])
        .env("GIT_INDEX_FILE", r.root().join(".git").join("index"))
        .env("GIT_PREFIX", "")
        .output()
        .unwrap();
    let v: Value = serde_json::from_slice(&o.stdout)
        .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&o.stderr)));
    assert_eq!(stages(&v, "build")["status"], "passed", "{v}");
}
#[test]
fn large_both_streams_do_not_deadlock() {
    let mut r = Repo::new();
    r.config["stages"]["build"] = fixture_args("large");
    r.save();
    let (o, v) = r.verify();
    assert!(o.status.success());
    let s = stages(&v, "build");
    assert!(fs::metadata(s["stdout"].as_str().unwrap()).unwrap().len() >= 2_000_000);
    assert!(fs::metadata(s["stderr"].as_str().unwrap()).unwrap().len() >= 2_000_000);
}
#[test]
fn dependency_cycles_rejected() {
    let mut r = Repo::new();
    r.config["stages"]["build"]["needs"] = json!(["test"]);
    r.save();
    assert_eq!(r.call(&["plan"]).status.code(), Some(2));
}
#[test]
fn missing_secret_does_not_run_stage() {
    let mut r = Repo::new();
    r.config["stages"]["build"]["require_env"] =
        json!(["SDK_HARNESS_INTENTIONALLY_MISSING_SECRET"]);
    r.save();
    assert_eq!(stages(&r.verify().1, "build")["status"], "blocked");
}
#[test]
fn stop_readonly_and_one_continuation() {
    let r = Repo::new();
    let data = json!({"session_id":"test","stop_hook_active":false});
    assert!(r.hook("session-start", &data).status.success());
    assert!(r.hook("stop", &data).stdout.is_empty());
    fs::write(r.root().join("new.c"), "int x;").unwrap();
    let o = r.hook("stop", &data);
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["decision"], "block");
    assert!(r.hook("stop", &data).stdout.is_empty());
}
#[test]
fn narrower_run_preserves_full_evidence() {
    let r = Repo::new();
    assert!(r.verify().0.status.success());
    assert!(r.call(&["verify", "--profile", "edit"]).status.success());
    assert!(r.call(&["status", "--profile", "phase"]).status.success());
}
#[test]
fn newer_failure_supersedes_old_pass() {
    let mut r = Repo::new();
    r.config["stages"]["build"] = fixture_args("toggle");
    r.save();
    assert!(r.verify().0.status.success());
    assert!(!r.verify().0.status.success());
    assert!(!r.call(&["status"]).status.success());
}
#[test]
fn provenance_records_scope_and_rejects_unknown_flags() {
    let r = Repo::new();
    let (_, v) = r.verify();
    assert_eq!(v["base_commit"], r.git(&["rev-parse", "HEAD"]).trim());
    assert_eq!(v["staged"], false);
    assert_eq!(r.call(&["status", "--sinc", "HEAD"]).status.code(), Some(2));
}
#[test]
fn analysis_scope_cannot_be_narrower() {
    let r = Repo::new();
    let old = r.git(&["rev-parse", "HEAD"]);
    fs::write(r.root().join("new.c"), "int x;").unwrap();
    r.git(&["add", "new.c"]);
    r.git(&[
        "-c",
        "user.name=Harness Test",
        "-c",
        "user.email=harness@example.invalid",
        "commit",
        "-qm",
        "new source",
    ]);
    r.verify();
    assert!(!r.call(&["status", "--since", old.trim()]).status.success());
    assert!(r.call(&["verify", "--since", old.trim()]).status.success());
    assert!(r.call(&["status"]).status.success());
}
fn review(r: &Repo, v: &Value, findings: Value) -> PathBuf {
    let path = r.root().join(".git/harness/review-input.json");
    fs::write(&path,json!({"run_id":v["run_id"],"source_fingerprint":v["fingerprint"],"scope":"embedded-compatibility","status":"APPROVED","findings":findings}).to_string()).unwrap();
    path
}
#[test]
fn review_is_bound_and_blockers_cannot_be_approved() {
    let r = Repo::new();
    let (_, v) = r.verify();
    let p = review(
        &r,
        &v,
        json!([{"id":"F1","blocking":true,"evidence":"a.c:1","acceptance_check":"run test"}]),
    );
    assert_eq!(
        r.call(&["review-record", "--input", p.to_str().unwrap()])
            .status
            .code(),
        Some(2)
    );
    let p = review(&r, &v, json!([]));
    assert!(r
        .call(&["review-record", "--input", p.to_str().unwrap()])
        .status
        .success());
    assert!(r.call(&["review-status"]).status.success());
    fs::write(r.root().join("new.c"), "int x;").unwrap();
    assert!(!r.call(&["review-status"]).status.success());
}
#[test]
fn clean_only_owned_untracked_output() {
    let mut r = Repo::new();
    let dir = r.root().join("build/owned");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("stale"), "old").unwrap();
    r.config["owned_build_dirs"] = json!(["build/owned"]);
    r.config["stages"]["build"]["argv"]
        .as_array_mut()
        .unwrap()
        .push(json!("build/owned"));
    r.save();
    assert!(r.call(&["verify", "--clean"]).status.success());
    assert!(!dir.exists());
}
#[cfg(unix)]
#[test]
fn symlink_targets_and_clean_safety() {
    use std::os::unix::fs::symlink;
    let mut r = Repo::new();
    let outside = tempfile::tempdir().unwrap();
    let source = outside.path().join("shared.c");
    fs::write(&source, "int x;").unwrap();
    symlink(&source, r.root().join("shared.c")).unwrap();
    r.verify();
    fs::write(source, "int y;").unwrap();
    assert!(!r.call(&["status"]).status.success());
    fs::create_dir_all(r.root().join("build")).unwrap();
    symlink(outside.path(), r.root().join("build/owned")).unwrap();
    r.config["owned_build_dirs"] = json!(["build/owned"]);
    r.config["stages"]["build"]["argv"]
        .as_array_mut()
        .unwrap()
        .push(json!("build/owned"));
    r.save();
    assert_eq!(r.call(&["verify", "--clean"]).status.code(), Some(2));
}
#[cfg(unix)]
#[test]
fn interruption_is_not_failure_or_success() {
    let mut r = Repo::new();
    r.config["stages"]["build"] = fixture_args("wait");
    r.save();
    let p = Command::new(BIN)
        .env_remove("HARNESS_LAUNCHER")
        .env_remove("HARNESS_TASK_JOB_ID")
        .env_remove("HARNESS_CONFIG")
        .arg("--root")
        .arg(r.root())
        .args(["verify", "--json"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    thread::sleep(Duration::from_millis(300));
    unsafe {
        libc::kill(p.id() as i32, libc::SIGINT);
    }
    let o = p.wait_with_output().unwrap();
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["status"], "cancelled");
}
#[test]
fn generic_compaction_keeps_status_and_unknown_tail() {
    let r = Repo::new();
    let f = fixture_args("fail");
    let args = f["argv"].as_array().unwrap();
    let mut cmd = Command::new(BIN);
    cmd.arg("--root").arg(r.root()).args(["run", "--"]);
    for arg in args {
        cmd.arg(arg.as_str().unwrap());
    }
    cmd.env_remove("HARNESS_CONFIG");
    cmd.env_remove("HARNESS_TASK_JOB_ID");
    cmd.env("HARNESS_FIXTURE_ACTION", "fail");
    let o = cmd.output().unwrap();
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert!(!o.status.success());
    assert_eq!(v["exit_code"], 7);
    assert!(!v["diagnostic_summary"]["blocks"]
        .as_array()
        .unwrap()
        .is_empty());
}
#[test]
fn hook_role_and_comment_snapshot() {
    let r = Repo::new();
    fs::create_dir(r.root().join("src")).unwrap();
    let file = r.root().join("src/a.c");
    fs::write(&file, "int x;").unwrap();
    let mut v =
        json!({"session_id":"t","agent_id":"a","tool_name":"Edit","tool_input":{"file_path":file}});
    let o = r.hook("pre-tool", &v);
    let denied: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(denied["hookSpecificOutput"]["permissionDecision"], "deny");
    v["agent_type"] = json!("noncode-editor");
    let allowed = r.hook("pre-tool", &v);
    assert!(String::from_utf8_lossy(&allowed.stdout).contains("baseline directory"));
}
#[test]
fn cxx_template_compiler_output_when_available() {
    let r = Repo::new();
    if Command::new("c++").arg("--version").output().is_err() {
        eprintln!("C++ compiler unavailable; compiler fixture not run");
        return;
    }
    let source = r.root().join("bad.cpp");
    fs::write(&source,"template<class T> auto f(T t)->decltype(t.missing()){return t.missing();}\nint main(){return f(42);}\n").unwrap();
    let o = r.call(&[
        "run",
        "--",
        "c++",
        "-std=c++11",
        "-fsyntax-only",
        source.to_str().unwrap(),
    ]);
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert!(!o.status.success());
    let summary = v["diagnostics"].to_string();
    assert!(summary.contains("error"));
    assert!(
        summary.contains("candidate")
            || summary.contains("instantiation")
            || summary.contains("substitution"),
        "{summary}"
    );
}
#[test]
fn rust_junit_command_preserves_failures() {
    let r = Repo::new();
    let p = r.root().join(".git/harness");
    fs::create_dir_all(&p).unwrap();
    let report = p.join("fail.xml");
    fs::write(
        &report,
        "<testsuite><testcase name='cpp'><failure>bad</failure></testcase></testsuite>",
    )
    .unwrap();
    let o = r.call(&["check", "junit", report.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(1));
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["failed"], 1);
}

#[test]
fn missing_explicit_file_cannot_silently_pass() {
    let r = Repo::new();
    let o = r.call(&["check", "format", "--file", "missing.hpp"]);
    assert_eq!(o.status.code(), Some(2));
}
#[test]
fn generic_child_root_argument_does_not_change_harness_root() {
    let r = Repo::new();
    let o = Command::new(BIN)
        .env_remove("HARNESS_LAUNCHER")
        .env_remove("HARNESS_TASK_JOB_ID")
        .env_remove("HARNESS_CONFIG")
        .current_dir(r.root())
        .args([
            "run",
            "--",
            "harness-intentionally-missing",
            "--root",
            "/not/a/harness-root",
        ])
        .output()
        .unwrap();
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["status"], "blocked");
    assert!(v["stdout"]
        .as_str()
        .unwrap()
        .starts_with(r.root().to_str().unwrap()));
}
#[test]
fn c99_never_forces_cpp_into_c() {
    let r = Repo::new();
    fs::create_dir(r.root().join("src")).unwrap();
    fs::create_dir(r.root().join("build")).unwrap();
    let c = r.root().join("src/a.c");
    let cpp = r.root().join("src/b.cpp");
    fs::write(&c, "int x;").unwrap();
    fs::write(&cpp, "template<class T> struct X {};").unwrap();
    let action = fixture_args("pass");
    let mut argv: Vec<String> = action["argv"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().into())
        .collect();
    argv.push(c.to_string_lossy().into_owned());
    let entries = json!([{"directory":r.root(),"file":c,"arguments":argv},{"directory":r.root(),"file":cpp,"arguments":["harness-missing-cpp-driver",cpp]}]);
    fs::write(
        r.root().join("build/compile_commands.json"),
        entries.to_string(),
    )
    .unwrap();
    // The fixture driver is a Rust test executable; a pure all-C++ database must be rejected
    // as empty C coverage without ever attempting the absent C++ driver.
    fs::write(
        r.root().join("build/compile_commands.json"),
        json!([entries[1].clone()]).to_string(),
    )
    .unwrap();
    let o = r.call(&["check", "c99", "--build", "build"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stdout).contains("0 C compilation entries"));
}
#[test]
fn cpp_tidy_selects_only_wrapper_cpp_units() {
    let r = Repo::new();
    for d in ["src", "tests/cpp", "build"] {
        fs::create_dir_all(r.root().join(d)).unwrap();
    }
    let c = r.root().join("src/a.c");
    let other = r.root().join("src/b.cpp");
    fs::write(&c, "int x;").unwrap();
    fs::write(&other, "struct X {};").unwrap();
    // A C unit and a C++ unit outside the wrapper roots must not be selected. Changed-file mode
    // reports NOT_APPLICABLE before it needs the pinned clang-tidy; --all must fail, because a
    // database without wrapper units would otherwise pass with nothing analysed.
    let entries = json!([
        {"directory":r.root(),"file":c,"arguments":["cc","-c",c]},
        {"directory":r.root(),"file":other,"arguments":["c++","-c",other]}
    ]);
    fs::write(
        r.root().join("build/compile_commands.json"),
        entries.to_string(),
    )
    .unwrap();
    // Named files, not the git-changed set: a verify run exports HARNESS_CHANGED_JSON.
    let o = r.call(&[
        "check",
        "cpp-tidy",
        "--build",
        "build",
        "--file",
        "src/b.cpp",
    ]);
    assert_eq!(o.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&o.stdout).contains("NOT_APPLICABLE"));
    let o = r.call(&["check", "cpp-tidy", "--build", "build", "--all"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stdout).contains("no wrapper C++ translation units"));
}

/// Fixture for `cpp-tidy` with two wrapper units, a wrapper header and a stub `clang-tidy-22`.
#[cfg(unix)]
struct TidyRepo {
    repo: Repo,
    bin: PathBuf,
}
#[cfg(unix)]
impl TidyRepo {
    /// `body` is shell code run for every unit after `--version` is answered; `$unit` is the
    /// translation unit (last argument), `$ROOT` the fixture root.
    fn new(body: &str) -> Self {
        use std::os::unix::fs::PermissionsExt;
        let repo = Repo::new();
        for d in [
            "tests/cpp",
            "src/cpp",
            "include/pubnub/cpp",
            "build",
            "stub",
        ] {
            fs::create_dir_all(repo.root().join(d)).unwrap();
        }
        let mut entries = Vec::new();
        for unit in ["tests/cpp/a.cpp", "src/cpp/b.cpp"] {
            let file = repo.root().join(unit);
            fs::write(&file, "struct X {};").unwrap();
            entries
                .push(json!({"directory":repo.root(),"file":file,"arguments":["c++","-c",file]}));
        }
        fs::write(repo.root().join("include/pubnub/cpp/h.hpp"), "struct H {};").unwrap();
        fs::write(
            repo.root().join("build/compile_commands.json"),
            Value::Array(entries).to_string(),
        )
        .unwrap();
        let bin = repo.root().join("stub");
        let script = format!(
            "#!/bin/sh\nif [ \"$1\" = --version ]; then echo 'LLVM version 22.1.0'; exit 0; fi\n\
             ROOT='{}'\nfor unit; do :; done\necho \"$unit\" >> \"$ROOT/stub/units.log\"\n{body}\n",
            repo.root().display()
        );
        let path = bin.join("clang-tidy-22");
        fs::write(&path, script).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        Self { repo, bin }
    }
    fn run(&self, extra: &[&str]) -> (i32, String) {
        self.run_env(extra, &[])
    }
    /// Like `run`, with extra environment variables (for example `HARNESS_CHANGED_JSON`).
    fn run_env(&self, extra: &[&str], envs: &[(&str, &Path)]) -> (i32, String) {
        let mut path = std::ffi::OsString::from(&self.bin);
        path.push(":");
        path.push(std::env::var_os("PATH").unwrap_or_default());
        let o = Command::new(BIN)
            .env_remove("HARNESS_LAUNCHER")
            .env_remove("HARNESS_TASK_JOB_ID")
            .env_remove("HARNESS_CONFIG")
            .arg("--root")
            .arg(self.repo.root())
            .args(["check", "cpp-tidy", "--build", "build"])
            .args(extra)
            .env("PATH", path)
            .envs(envs.iter().copied())
            .output()
            .unwrap();
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
        (o.status.code().unwrap_or(-1), text)
    }
    fn units_run(&self) -> Vec<String> {
        let mut v: Vec<String> = fs::read_to_string(self.repo.root().join("stub/units.log"))
            .unwrap_or_default()
            .lines()
            .map(|l| l.rsplit('/').next().unwrap_or("").to_string())
            .collect();
        v.sort();
        v
    }
}

#[cfg(unix)]
#[test]
fn cpp_tidy_counts_in_repo_diagnostics_and_fails() {
    let t = TidyRepo::new(
        "case \"$unit\" in */a.cpp) echo \"$ROOT/tests/cpp/a.cpp:3:5: warning: bad [bugprone-foo]\"; exit 1;; esac",
    );
    let (code, text) = t.run(&["--all"]);
    assert_eq!(code, 1, "{text}");
    assert!(text.contains("bugprone-foo"), "{text}");
    assert!(text.contains("1 distinct diagnostic"), "{text}");
    assert!(!text.contains("tool failure"), "{text}");
    assert_eq!(t.units_run(), ["a.cpp", "b.cpp"]);
}

#[cfg(unix)]
#[test]
fn cpp_tidy_exit_without_diagnostics_is_tool_failure() {
    let t = TidyRepo::new("exit 1");
    let (code, text) = t.run(&["--all"]);
    assert_eq!(code, 1, "{text}");
    assert!(text.contains("tool failure"), "{text}");
}

#[cfg(unix)]
#[test]
fn cpp_tidy_outside_repo_diagnostic_passes_only_on_success_exit() {
    let outside = "echo '/usr/include/x.h:1:1: warning: y [bugprone-bar]'";
    let t = TidyRepo::new(&format!("{outside}\nexit 0"));
    let (code, text) = t.run(&["--all"]);
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("0 distinct diagnostic"), "{text}");
    // A unit that does not compile because of a missing system header was not analysed.
    let t = TidyRepo::new(
        "echo '/usr/include/x.h:1:1: error: file not found [clang-diagnostic-error]'\nexit 1",
    );
    let (code, text) = t.run(&["--all"]);
    assert_eq!(code, 1, "{text}");
    assert!(text.contains("tool failure"), "{text}");
}

#[cfg(unix)]
#[test]
fn cpp_tidy_selection_by_file_and_header() {
    let t = TidyRepo::new("exit 0");
    let (code, text) = t.run(&["--file", "include/pubnub/cpp/h.hpp"]);
    assert_eq!(code, 0, "{text}");
    assert_eq!(
        t.units_run(),
        ["a.cpp", "b.cpp"],
        "header selects every unit"
    );
    let t = TidyRepo::new("exit 0");
    let (code, text) = t.run(&["--file", "src/cpp/b.cpp"]);
    assert_eq!(code, 0, "{text}");
    assert_eq!(t.units_run(), ["b.cpp"], "a unit selects only itself");
    let t = TidyRepo::new("exit 0");
    fs::write(t.repo.root().join("README.md"), "x").unwrap();
    let (code, text) = t.run(&["--file", "README.md"]);
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("NOT_APPLICABLE"), "{text}");
    assert!(t.units_run().is_empty());
}

#[cfg(unix)]
#[test]
fn cpp_tidy_header_selection_without_units_fails() {
    let t = TidyRepo::new("exit 0");
    fs::write(t.repo.root().join("build/compile_commands.json"), "[]").unwrap();
    let (code, text) = t.run(&["--file", "include/pubnub/cpp/h.hpp"]);
    assert_eq!(code, 1, "{text}");
    let (code, text) = t.run(&["--all"]);
    assert_eq!(code, 1, "{text}");
}

#[cfg(unix)]
#[test]
fn cpp_tidy_unit_timeout_is_tool_failure() {
    let t = TidyRepo::new("exec sleep 30");
    let started = Instant::now();
    let (code, text) = t.run(&["--all", "--timeout", "1"]);
    assert_eq!(code, 1, "{text}");
    assert!(text.contains("timed out"), "{text}");
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "child not killed"
    );
}

/// Without `--all` or `--file`, the changed set of the run (`HARNESS_CHANGED_JSON`) selects units,
/// and a skip is marked in the report so it cannot be read as an analysed pass.
#[cfg(unix)]
#[test]
fn cpp_tidy_defaults_to_the_changed_set_and_marks_a_skip() {
    let t = TidyRepo::new("exit 0");
    let changed = t.repo.root().join("changed.json");
    let report = t.repo.root().join("report.json");
    let report_arg = report.to_string_lossy().to_string();
    fs::write(&changed, r#"["src/cpp/b.cpp","README.md"]"#).unwrap();
    let (code, text) = t.run_env(
        &["--report", &report_arg],
        &[("HARNESS_CHANGED_JSON", &changed)],
    );
    assert_eq!(code, 0, "{text}");
    assert_eq!(t.units_run(), ["b.cpp"], "only the changed unit: {text}");
    let v: Value = serde_json::from_slice(&fs::read(&report).unwrap()).unwrap();
    assert_eq!(v["applicable"], true);
    assert_eq!(v["units"], 1);

    let t = TidyRepo::new("exit 0");
    fs::write(&changed, r#"["include/pubnub/cpp/h.hpp"]"#).unwrap();
    let (code, text) = t.run_env(&[], &[("HARNESS_CHANGED_JSON", &changed)]);
    assert_eq!(code, 0, "{text}");
    assert_eq!(
        t.units_run(),
        ["a.cpp", "b.cpp"],
        "header selects all: {text}"
    );

    let t = TidyRepo::new("exit 0");
    fs::write(&changed, r#"["README.md"]"#).unwrap();
    let (code, text) = t.run_env(
        &["--report", &report_arg],
        &[("HARNESS_CHANGED_JSON", &changed)],
    );
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("NOT_APPLICABLE"), "{text}");
    assert!(t.units_run().is_empty(), "{text}");
    let v: Value = serde_json::from_slice(&fs::read(&report).unwrap()).unwrap();
    assert_eq!(v["applicable"], false, "{v}");
    assert!(v["reason"].as_str().unwrap().contains("no changed wrapper"));
}

/// `--analyzer` analyses every wrapper unit through a filtered database that holds one
/// deterministically chosen entry per file (C++17 with exceptions preferred), runs only
/// `clang-analyzer-*`, fails on an in-repository finding and rejects `--checks`.
#[cfg(unix)]
#[test]
fn cpp_tidy_analyzer_uses_one_entry_per_file() {
    let t = TidyRepo::new(
        r#"echo "$@" >> "$ROOT/stub/args.log"
case "$unit" in */a.cpp) echo "$ROOT/tests/cpp/a.cpp:3:5: warning: moved [clang-analyzer-cplusplus.Move]"; echo "$ROOT/tests/cpp/a.cpp:2:1: note: object moved here"; exit 1;; esac"#,
    );
    let root = t.repo.root().to_path_buf();
    let a = root.join("tests/cpp/a.cpp");
    let b = root.join("src/cpp/b.cpp");
    let entry = |file: &Path, flags: &[&str]| {
        let mut args = vec!["c++".to_string()];
        args.extend(flags.iter().map(|s| s.to_string()));
        args.push("-c".into());
        args.push(file.to_string_lossy().into_owned());
        json!({"directory": root, "file": file, "arguments": args})
    };
    let db = Value::Array(vec![
        entry(&a, &["-std=c++14"]),
        entry(&a, &["-std=c++17", "-fno-exceptions"]),
        entry(&b, &["-std=c++11"]),
        entry(&a, &["-std=gnu++17"]),
        entry(&b, &["-std=c++14"]),
    ]);
    fs::write(root.join("build/compile_commands.json"), db.to_string()).unwrap();
    let report = root.join("analyzer.json");
    let report_arg = report.to_string_lossy().to_string();
    let (code, text) = t.run(&["--analyzer", "--report", &report_arg]);
    assert_eq!(code, 1, "{text}");
    assert!(text.contains("clang-analyzer-cplusplus.Move"), "{text}");
    assert!(
        text.contains("note: object moved here"),
        "path notes: {text}"
    );
    assert_eq!(t.units_run(), ["a.cpp", "b.cpp"], "every unit once: {text}");
    let filtered: Value = serde_json::from_slice(
        &fs::read(root.join("cpp-tidy-analyzer-db/compile_commands.json")).unwrap(),
    )
    .unwrap();
    let rows = filtered.as_array().unwrap();
    assert_eq!(rows.len(), 2, "{filtered}");
    let args_of = |name: &str| -> Vec<String> {
        let row = rows
            .iter()
            .find(|r| r["file"].as_str().unwrap().ends_with(name))
            .unwrap();
        serde_json::from_value(row["arguments"].clone()).unwrap()
    };
    assert!(args_of("a.cpp").contains(&"-std=gnu++17".to_string()));
    assert!(
        args_of("b.cpp").contains(&"-std=c++11".to_string()),
        "no C++17: first by command"
    );
    let args = fs::read_to_string(root.join("stub/args.log")).unwrap();
    assert!(args.contains("--checks=-*,clang-analyzer-*"), "{args}");
    assert!(args.contains("cpp-tidy-analyzer-db"), "{args}");
    let v: Value = serde_json::from_slice(&fs::read(&report).unwrap()).unwrap();
    assert_eq!(v["analyzer"], true);
    assert_eq!(v["units"], 2);

    let (code, text) = t.run(&["--analyzer", "--checks", "x"]);
    assert_ne!(code, 0, "{text}");
    assert!(text.contains("do not combine"), "{text}");
}

/// A verification record keeps a skipped tidy stage distinguishable from an analysed pass.
#[cfg(unix)]
#[test]
fn verify_reports_a_skipped_stage_as_not_applicable() {
    let mut r = Repo::new();
    fs::create_dir_all(r.root().join("build")).unwrap();
    fs::write(r.root().join("build/compile_commands.json"), "[]").unwrap();
    r.config["stages"]["tidy"] = json!({"argv":[BIN,"check","cpp-tidy","--build","build","--report","{run}/cpp-tidy.json"],"report":"{run}/cpp-tidy.json"});
    r.config["profiles"]["tidyp"] = json!(["tidy"]);
    r.save();
    let out = r.call(&["verify", "--profile", "tidyp"]);
    let text = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{text}");
    assert!(text.contains("NOT_APPLICABLE no changed wrapper"), "{text}");
    let (_, v) = {
        let o = r.call(&["verify", "--profile", "tidyp", "--json"]);
        let v: Value = serde_json::from_slice(&o.stdout).unwrap();
        (o, v)
    };
    let s = stages(&v, "tidy");
    assert_eq!(s["details"]["applicable"], false);
    assert_eq!(s["status"], "not_applicable");
    assert_eq!(s["coverage"], json!([]));
    assert!(text.contains("NOT_APPLICABLE tidy"), "{text}");
    assert!(
        text.contains("PASSED (1 stages, 1 not applicable)"),
        "{text}"
    );
}

/// `--time-checks` parses clang-tidy's profile table, sorts descending, keeps the top 20 and
/// passes the profile flag only when requested; `--checks` and `--extra-arg` are forwarded.
#[cfg(unix)]
#[test]
fn cpp_tidy_time_checks_ranks_checks_and_forwards_options() {
    let body = r#"echo "$@" >> "$ROOT/stub/args.log"
case "$unit" in */a.cpp) base=1;; *) base=2;; esac
{
echo '                          clang-tidy checks profiling'
echo '  Total Execution Time: 1.0 seconds (1.0 wall clock)'
echo 'analyzer: 7 functions'
echo '   ---User Time---   --System Time--   --User+System--   ---Wall Time---  ---Instr---  --- Name ---'
i=1
while [ $i -le 25 ]; do
  echo "   0.0100 (  1.0%)   0.0100 (  1.0%)   0.0200 (  1.0%)   $base.$(printf %02d $i)00 (  1.0%)  12345  check-$(printf %02d $i)"
  i=$((i+1))
done
echo '   1.0000 (100.0%)   1.0000 (100.0%)   2.0000 (100.0%)   9.9900 (100.0%)  99999  Total'
} >&2
exit 0"#;
    let t = TidyRepo::new(body);
    let report = t.repo.root().join("timing.json");
    let report_arg = report.to_string_lossy().to_string();
    let (code, text) = t.run(&[
        "--all",
        "--time-checks",
        "--checks",
        "clang-analyzer-core.*",
        "--extra-arg",
        "-DX=1",
        "--report",
        &report_arg,
    ]);
    assert_eq!(code, 0, "{text}");
    let v: Value = serde_json::from_slice(&fs::read(&report).unwrap()).unwrap();
    let agg = v["time_checks"]["aggregate"].as_array().unwrap();
    assert_eq!(agg.len(), 20, "top 20 only");
    assert_eq!(
        agg[0]["check"], "check-25",
        "sorted by wall time, descending"
    );
    assert!(
        agg.iter().all(|r| r["check"] != "Total"),
        "the Total row is not a check"
    );
    let secs: Vec<f64> = agg.iter().map(|r| r["seconds"].as_f64().unwrap()).collect();
    assert!(secs.windows(2).all(|w| w[0] >= w[1]), "{secs:?}");
    // check-25 is 1.25 s in a.cpp and 2.25 s in b.cpp: aggregated 3.5 s.
    let c25 = agg.iter().find(|r| r["check"] == "check-25").unwrap();
    assert!(
        (c25["seconds"].as_f64().unwrap() - 3.5).abs() < 1e-6,
        "{c25}"
    );
    let units = v["time_checks"]["by_unit"].as_object().unwrap();
    assert_eq!(units.len(), 2);
    for unit in units.values() {
        assert_eq!(unit["top"].as_array().unwrap().len(), 20);
        assert_eq!(unit["profiled_seconds"], 9.99);
        assert_eq!(unit["stderr_other_lines"], 1);
        assert_eq!(unit["stderr_other"][0], "analyzer: 7 functions");
    }
    assert!(text.contains("time by check"), "{text}");
    let args = fs::read_to_string(t.repo.root().join("stub/args.log")).unwrap();
    for needle in [
        "--enable-check-profile",
        "--checks=clang-analyzer-core.*",
        "--extra-arg=-DX=1",
    ] {
        assert!(args.contains(needle), "{needle} missing: {args}");
    }
    // Without --time-checks the profile flag is not requested and no summary is produced.
    let t = TidyRepo::new(body);
    let (code, text) = t.run(&["--all", "--report", &report_arg]);
    assert_eq!(code, 0, "{text}");
    let args = fs::read_to_string(t.repo.root().join("stub/args.log")).unwrap();
    assert!(!args.contains("--enable-check-profile"), "{args}");
    let v: Value = serde_json::from_slice(&fs::read(&report).unwrap()).unwrap();
    assert!(v.get("time_checks").is_none());
}

/// Lines of a nested `.clang-tidy` that must match between the two wrapper configs: the Checks
/// entries (comment-free) and everything from `HeaderFilterRegex:` on.
fn tidy_shared(text: &str) -> (Vec<String>, String) {
    let mut checks = Vec::new();
    let mut in_checks = false;
    for line in text.lines() {
        if line.starts_with("Checks:") {
            in_checks = true;
        } else if in_checks && line.starts_with("  ") {
            let t = line.trim().trim_end_matches(',').to_string();
            if !t.is_empty() {
                checks.push(t);
            }
        } else if in_checks && (line.starts_with('#') || !line.trim().is_empty()) {
            in_checks = false;
        }
    }
    let tail = text
        .find("HeaderFilterRegex:")
        .map(|i| text[i..].to_string())
        .unwrap_or_default();
    (checks, tail)
}

#[test]
fn cpp_nested_tidy_configs_share_checks_and_options() {
    let repo = sdk_root();
    let read = |p: &str| fs::read_to_string(repo.join(p)).unwrap();
    let (hc, ht) = tidy_shared(&read("include/pubnub/cpp/.clang-tidy"));
    let (tc, tt) = tidy_shared(&read("tests/cpp/.clang-tidy"));
    assert!(!hc.is_empty() && ht.contains("CheckOptions:"));
    assert_eq!(
        ht, tt,
        "HeaderFilterRegex/CheckOptions differ between the configs"
    );
    assert!(
        tc.starts_with(&hc),
        "tests/cpp/.clang-tidy Checks must start with every include/pubnub/cpp entry, in order"
    );
}
#[test]
fn rust_comment_verifier_handles_preexisting_work() {
    let r = Repo::new();
    fs::create_dir(r.root().join("src")).unwrap();
    fs::create_dir_all(r.root().join(".git/harness/before/src")).unwrap();
    fs::write(r.root().join("src/a.c"), "int changed=2; /* new comment */").unwrap();
    fs::write(
        r.root().join(".git/harness/before/src/a.c"),
        "int changed=2; /* old comment */",
    )
    .unwrap();
    assert!(r
        .call(&[
            "check",
            "comment-only",
            "--before-dir",
            r.root().join(".git/harness/before").to_str().unwrap(),
            "src/a.c"
        ])
        .status
        .success());
}
/// Run comment-only on `rel` with `before` and `after` contents; return the exit success flag.
fn comment_only_pair(rel: &str, before: &str, after: &str) -> bool {
    let r = Repo::new();
    let dir = std::path::Path::new(rel).parent().unwrap();
    fs::create_dir_all(r.root().join(dir)).unwrap();
    fs::create_dir_all(r.root().join(".git/harness/before").join(dir)).unwrap();
    fs::write(r.root().join(rel), after).unwrap();
    fs::write(r.root().join(".git/harness/before").join(rel), before).unwrap();
    r.call(&[
        "check",
        "comment-only",
        "--before-dir",
        r.root().join(".git/harness/before").to_str().unwrap(),
        rel,
    ])
    .status
    .success()
}
#[test]
fn comment_only_accepts_header_template_comment_edit() {
    assert!(comment_only_pair(
        "include/t.h.in",
        "#define V @VER@ /* old */\n#define N 1\n",
        "#define V @VER@ /* new words */\n#define N 1\n"
    ));
}
#[test]
fn comment_only_refuses_header_template_macro_value_change() {
    assert!(!comment_only_pair(
        "include/t.h.in",
        "#define N 1 /* c */\n",
        "#define N 2 /* c */\n"
    ));
}
#[test]
fn comment_only_refuses_header_template_placeholder_change() {
    assert!(!comment_only_pair(
        "include/t.h.in",
        "#define V @VER@\n",
        "#define V @OTHER@\n"
    ));
}
#[test]
fn comment_only_c_file_rule_is_unchanged() {
    assert!(comment_only_pair(
        "src/a.c",
        "int x=1; /* a */",
        "int x=1; /* b */"
    ));
    assert!(!comment_only_pair("src/a.c", "int x=1;", "int x=2;"));
}
/// Repository whose tracked `src/a.c` has uncommitted edits on line 2 only.
fn coverage_repo() -> Repo {
    let mut r = Repo::new();
    r.config["source_roots"] = json!(["src"]);
    r.save();
    fs::create_dir_all(r.root().join("src")).unwrap();
    fs::write(r.root().join("src/a.c"), "int a;\nint b = 1;\nint c;\n").unwrap();
    r.git(&["add", "."]);
    r.git(&[
        "-c",
        "user.name=Harness Test",
        "-c",
        "user.email=harness@example.invalid",
        "commit",
        "-qm",
        "add a.c",
    ]);
    fs::write(r.root().join("src/a.c"), "int a;\nint b = 2;\nint c;\n").unwrap();
    r
}
/// Run advisory coverage against `lcov` text for requirement `req`; return exit success and report.
fn coverage_with_lcov(r: &Repo, lcov: &str) -> (bool, Value) {
    fs::write(r.root().join("req.lcov"), lcov).unwrap();
    let report = r.root().join("coverage.json");
    let output = r.call(&[
        "check",
        "coverage",
        "--lcov",
        "req=req.lcov",
        // The test runs inside a harness stage whose HARNESS_BASE names another repository.
        "--base",
        "HEAD",
        "--report",
        report.to_str().unwrap(),
    ]);
    let doc: Value = serde_json::from_slice(&fs::read(&report).unwrap()).unwrap();
    (output.status.success(), doc)
}
/// LCOV text for `src/a.c` in `r` with the given `DA:` records.
fn lcov_of_a(r: &Repo, da: &str) -> String {
    format!(
        "SF:{}\n{da}\nend_of_record\n",
        r.root().join("src/a.c").display()
    )
}
#[test]
fn coverage_executed_changed_line_is_covered_by_test() {
    let r = coverage_repo();
    let (ok, doc) = coverage_with_lcov(&r, &lcov_of_a(&r, "DA:1,1\nDA:2,5\nDA:3,0"));
    assert!(ok);
    assert_eq!(doc["advisory"], true);
    let req = &doc["requirements"][0];
    assert_eq!(req["result"], "covered by test");
    assert_eq!(req["claimed"], true);
    assert_eq!(req["covered_lines"], 1);
    assert_eq!(req["lines"][0]["line"], 2);
}
#[test]
fn coverage_unexecuted_changed_line_gives_reason_not_covered() {
    let r = coverage_repo();
    let (ok, doc) = coverage_with_lcov(&r, &lcov_of_a(&r, "DA:1,1\nDA:2,0\nDA:3,4"));
    assert!(ok);
    let req = &doc["requirements"][0];
    assert_eq!(req["result"], "reason not covered");
    assert_eq!(req["claimed"], false);
    assert_eq!(req["not_covered_lines"], 1);
    assert!(req["reason"].as_str().unwrap().contains("not executed"));
}
#[test]
fn coverage_report_without_a_changed_line_claims_nothing() {
    let r = coverage_repo();
    let (ok, doc) = coverage_with_lcov(&r, &lcov_of_a(&r, "DA:1,1\nDA:3,0"));
    assert!(ok);
    let req = &doc["requirements"][0];
    assert_eq!(req["claimed"], false);
    assert_ne!(req["result"], "covered by test");
    assert_eq!(req["covered_lines"], 0);
    assert_eq!(req["not_covered_lines"], 0);
    assert!(req["reason"].as_str().unwrap().contains("nothing claimed"));
}
/// Broad diff: edited `src/a.c` plus untracked `src/p/p.c` and `src/q/q.c`; run advisory coverage
/// with `extra` options and one LCOV (`DA` for `src/a.c`, plus `p_da` for `src/p/p.c`).
fn coverage_scoped(r: &Repo, p_da: Option<&str>, extra: &[&str]) -> (bool, Value) {
    fs::create_dir_all(r.root().join("src/p")).unwrap();
    fs::create_dir_all(r.root().join("src/q")).unwrap();
    fs::write(r.root().join("src/p/p.c"), "int p;\n").unwrap();
    fs::write(r.root().join("src/q/q.c"), "int q;\n").unwrap();
    let mut lcov = lcov_of_a(r, "DA:2,5");
    if let Some(da) = p_da {
        lcov += &format!(
            "SF:{}\n{da}\nend_of_record\n",
            r.root().join("src/p/p.c").display()
        );
    }
    fs::write(r.root().join("req.lcov"), lcov).unwrap();
    let report = r.root().join("coverage.json");
    let mut args = vec![
        "check",
        "coverage",
        "--lcov",
        "r1=req.lcov",
        "--lcov",
        "r2=req.lcov",
        "--base",
        "HEAD",
        "--report",
        report.to_str().unwrap(),
    ];
    args.extend_from_slice(extra);
    let output = r.call(&args);
    let doc: Value = serde_json::from_slice(&fs::read(&report).unwrap()).unwrap();
    (output.status.success(), doc)
}
#[test]
fn coverage_scoped_requirements_leave_other_files_outside_requirements() {
    let r = coverage_repo();
    let (ok, doc) = coverage_scoped(
        &r,
        Some("DA:1,3"),
        &[
            "--coverage-path",
            "r1=src/a.c",
            "--coverage-path",
            "r2=src/p/",
        ],
    );
    assert!(ok);
    let reqs = &doc["requirements"];
    assert_eq!(reqs[0]["result"], "covered by test");
    assert_eq!(reqs[0]["covered_lines"], 1);
    assert_eq!(reqs[1]["result"], "covered by test");
    let outside = doc["outside_requirements"].as_array().unwrap();
    assert_eq!(outside.len(), 1);
    assert_eq!(outside[0]["file"], "src/q/q.c");
    assert_eq!(outside[0]["result"], "outside requirements");
    for req in reqs.as_array().unwrap() {
        assert_eq!(req["not_covered_lines"], 0);
    }
}
#[test]
fn coverage_scoped_unexecuted_line_in_scope_still_gives_reason_not_covered() {
    let r = coverage_repo();
    let (ok, doc) = coverage_scoped(
        &r,
        Some("DA:1,0"),
        &[
            "--coverage-path",
            "r1=src/a.c",
            "--coverage-path",
            "r2=src/p",
        ],
    );
    assert!(ok);
    assert_eq!(doc["requirements"][0]["result"], "covered by test");
    assert_eq!(doc["requirements"][1]["result"], "reason not covered");
    assert_eq!(doc["requirements"][1]["not_covered_lines"], 1);
    // A scoped file absent from the report stays not covered, not outside.
    let (_, doc) = coverage_scoped(
        &r,
        None,
        &[
            "--coverage-path",
            "r1=src/a.c",
            "--coverage-path",
            "r2=src/p/",
        ],
    );
    assert_eq!(doc["requirements"][1]["result"], "reason not covered");
}
#[test]
fn coverage_without_scope_keeps_whole_diff_and_no_outside_key() {
    let r = coverage_repo();
    let (ok, doc) = coverage_scoped(&r, Some("DA:1,3"), &[]);
    assert!(ok);
    assert!(doc.get("outside_requirements").is_none());
    // Legacy: q.c is absent from the report, so the unscoped requirement is not covered.
    assert_eq!(doc["requirements"][0]["result"], "reason not covered");
    // One requirement unscoped: it still claims the whole diff and nothing is "outside".
    let (_, doc) = coverage_scoped(&r, Some("DA:1,3"), &["--coverage-path", "r1=src/a.c"]);
    assert_eq!(doc["requirements"][0]["result"], "covered by test");
    assert_eq!(doc["requirements"][1]["result"], "reason not covered");
    assert!(doc["outside_requirements"].as_array().unwrap().is_empty());
}
/// Point `active-task.json` in the runtime directory at a task whose requirements `r1` and `r2` carry the given
/// `coverage_paths` (`None` leaves the key out).
fn activate_scoped_task(r: &Repo, r1: Option<Value>, r2: Option<Value>) {
    fs::create_dir_all(r.root().join(".git/harness/task")).unwrap();
    let mut reqs = vec![];
    for (id, paths) in [("r1", r1), ("r2", r2)] {
        let mut req = json!({"id":id,"outcome":"o","evidence_required":["e"]});
        if let Some(p) = paths {
            req["coverage_paths"] = p;
        }
        reqs.push(req);
    }
    fs::write(
        r.root().join(".git/harness/task/task.json"),
        json!({"schema_version":1,"requirements":reqs}).to_string(),
    )
    .unwrap();
    fs::write(
        r.root().join(".git/harness/active-task.json"),
        json!({"checkout":r.root(),"input":".git/harness/task/task.json"}).to_string(),
    )
    .unwrap();
}
#[test]
fn coverage_contract_scope_applies_without_a_flag() {
    let r = coverage_repo();
    activate_scoped_task(&r, Some(json!(["src/a.c"])), Some(json!(["src/p/"])));
    let (ok, doc) = coverage_scoped(&r, Some("DA:1,3"), &[]);
    assert!(ok);
    assert_eq!(doc["requirements"][0]["result"], "covered by test");
    assert_eq!(doc["requirements"][1]["result"], "covered by test");
    let outside = doc["outside_requirements"].as_array().unwrap();
    assert_eq!(outside.len(), 1);
    assert_eq!(outside[0]["file"], "src/q/q.c");
    // A contract-scoped file absent from the report stays not covered, not outside.
    let (_, doc) = coverage_scoped(&r, None, &[]);
    assert_eq!(doc["requirements"][1]["result"], "reason not covered");
}
#[test]
fn coverage_manual_path_overrides_contract_for_the_same_id() {
    let r = coverage_repo();
    activate_scoped_task(&r, Some(json!(["src/q/"])), Some(json!(["src/p/"])));
    let (ok, doc) = coverage_scoped(&r, Some("DA:1,3"), &["--coverage-path", "r1=src/a.c"]);
    assert!(ok);
    // r1 is judged on src/a.c (the contract's src/q/ is replaced), so q.c is outside.
    assert_eq!(doc["requirements"][0]["result"], "covered by test");
    assert_eq!(doc["requirements"][1]["result"], "covered by test");
    let outside = doc["outside_requirements"].as_array().unwrap();
    assert_eq!(outside.len(), 1);
    assert_eq!(outside[0]["file"], "src/q/q.c");
}
#[test]
fn coverage_without_active_task_keeps_whole_diff() {
    let r = coverage_repo();
    fs::create_dir_all(r.root().join(".git/harness/task")).unwrap();
    fs::write(
        r.root().join(".git/harness/task/task.json"),
        json!({"requirements":[{"id":"r1","coverage_paths":["src/a.c"]}]}).to_string(),
    )
    .unwrap();
    // The contract exists but no active-task record names it.
    let (ok, doc) = coverage_scoped(&r, Some("DA:1,3"), &[]);
    assert!(ok);
    assert!(doc.get("outside_requirements").is_none());
    assert_eq!(doc["requirements"][0]["result"], "reason not covered");
}
#[test]
fn coverage_requirement_without_coverage_paths_stays_unscoped() {
    let r = coverage_repo();
    activate_scoped_task(&r, Some(json!(["src/a.c"])), None);
    let (ok, doc) = coverage_scoped(&r, Some("DA:1,3"), &[]);
    assert!(ok);
    assert_eq!(doc["requirements"][0]["result"], "covered by test");
    // r2 is unscoped, so it claims the whole diff and nothing is judged outside.
    assert_eq!(doc["requirements"][1]["result"], "reason not covered");
    assert!(doc["outside_requirements"].as_array().unwrap().is_empty());
}
#[test]
fn task_contract_refuses_empty_coverage_paths_and_accepts_nonempty() {
    let r = Repo::new();
    let path = task_input(&r);
    let mut t: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    t["requirements"][0]["coverage_paths"] = json!([]);
    fs::write(&path, t.to_string()).unwrap();
    let out = r.call(&["task-assess", "--input", path.to_str().unwrap()]);
    assert!(!out.status.success());
    t["requirements"][0]["coverage_paths"] = json!(["src/features/presence/"]);
    fs::write(&path, t.to_string()).unwrap();
    let out = r.call(&["task-assess", "--input", path.to_str().unwrap()]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}
const VERIFIED_TOOLCHAIN: &str = "c-apple-clang-llvm";
/// One coverage report entry for requirement `R1` with the given toolchain and executed line 2.
fn gate_entry(toolchain: &str, result: &str) -> Value {
    let line = if result == "covered by test" {
        json!({"file":"src/a.c","line":2,"result":result})
    } else {
        json!({"file":"src/a.c","line":2,"result":result,"reason":"executable line not executed by the cited test"})
    };
    json!({"id":"R1","result":result,"toolchain":toolchain,"reported_files":["src/a.c"],"lines":[line]})
}
/// Repository whose phase stage writes a coverage report (`entry`, or none) and passes test `t_cov`.
/// Returns the repository after `verify`, with a task whose requirement R1 has the given mode.
#[cfg(unix)]
fn gate_repo(mode: Option<&str>, entry: Option<Value>, verified: &[&str]) -> (Repo, PathBuf) {
    let mut r = coverage_repo();
    r.config["coverage_gate_toolchains"] = json!(verified);
    let mut report = json!({"tests":[{"name":"t_cov","status":"passed"}]});
    if let Some(entry) = entry {
        report["kind"] = json!("advisory-changed-line-coverage");
        report["requirements"] = json!([entry]);
    }
    r.config["stages"]["test"] = json!({"argv":["sh","-c",format!("echo '{report}' > \"$0\""),"{run}/cov.json"],"needs":["build"],"coverage":["unit"],"report":"{run}/cov.json"});
    r.save();
    let task = task_input(&r);
    let mut doc: Value = serde_json::from_slice(&fs::read(&task).unwrap()).unwrap();
    doc["requirements"][0] = json!({"id":"R1","outcome":"o","evidence_required":["unit"],
        "coverage_paths":["src/a.c"]});
    if let Some(mode) = mode {
        doc["requirements"][0]["coverage_mode"] = json!(mode);
    }
    fs::write(&task, doc.to_string()).unwrap();
    write_task_plan(&task, &[("R1", "t_cov")], &[]);
    assert!(r.verify().0.status.success());
    (r, task)
}
/// `task-status` after `task-plan` for the task; returns the completion document.
#[cfg(unix)]
fn gate_status(r: &Repo, task: &Path) -> Value {
    let plan = r.root().join(".git/harness/task/plan.json");
    r.call(&[
        "task-plan",
        "--input",
        task.to_str().unwrap(),
        "--output",
        plan.to_str().unwrap(),
    ]);
    json_out(&r.call(&[
        "task-status",
        "--input",
        task.to_str().unwrap(),
        "--plan",
        plan.to_str().unwrap(),
    ]))
}
#[cfg(unix)]
fn missing_text(status: &Value) -> String {
    status["missing"].to_string()
}
#[cfg(unix)]
#[test]
fn coverage_advisory_requirement_is_not_blocked_by_an_uncovered_line() {
    let entry = gate_entry(VERIFIED_TOOLCHAIN, "reason not covered");
    for mode in [None, Some("advisory")] {
        let (r, task) = gate_repo(mode, Some(entry.clone()), &[VERIFIED_TOOLCHAIN]);
        let status = gate_status(&r, &task);
        let req = &status["requirements"][0];
        assert_eq!(req["verified"], true, "{status}");
        assert_eq!(req["coverage_mode"], "advisory");
        assert_eq!(req["coverage"], Value::Null);
        assert!(!missing_text(&status).contains("src/a.c"), "{status}");
    }
}
#[cfg(unix)]
#[test]
fn coverage_gate_passes_when_every_changed_executable_line_is_covered() {
    let (r, task) = gate_repo(
        Some("gate"),
        Some(gate_entry(VERIFIED_TOOLCHAIN, "covered by test")),
        &[VERIFIED_TOOLCHAIN],
    );
    let status = gate_status(&r, &task);
    let req = &status["requirements"][0];
    assert_eq!(req["verified"], true, "{status}");
    assert_eq!(req["coverage_mode"], "gate");
    assert_eq!(req["coverage"]["result"], "covered by test");
    assert_eq!(req["coverage"]["covered_lines"], 1);
    assert!(!missing_text(&status).contains("R1:"), "{status}");
}
#[cfg(unix)]
#[test]
fn coverage_gate_blocks_on_an_uncovered_line_and_names_file_and_line() {
    let (r, task) = gate_repo(
        Some("gate"),
        Some(gate_entry(VERIFIED_TOOLCHAIN, "reason not covered")),
        &[VERIFIED_TOOLCHAIN],
    );
    let status = gate_status(&r, &task);
    assert_eq!(status["requirements"][0]["verified"], false, "{status}");
    assert_eq!(
        status["requirements"][0]["coverage"]["result"],
        "reason not covered"
    );
    let missing = missing_text(&status);
    assert!(
        missing.contains("R1: src/a.c:2: reason not covered"),
        "{missing}"
    );
}
#[cfg(unix)]
#[test]
fn coverage_gate_treats_a_changed_file_absent_from_the_report_as_missing() {
    let mut entry = gate_entry(VERIFIED_TOOLCHAIN, "covered by test");
    entry["reported_files"] = json!([]);
    entry["lines"] = json!([]);
    let (r, task) = gate_repo(Some("gate"), Some(entry), &[VERIFIED_TOOLCHAIN]);
    let status = gate_status(&r, &task);
    assert_eq!(status["requirements"][0]["verified"], false, "{status}");
    assert!(missing_text(&status).contains("R1: src/a.c: changed file is missing"));
}
#[cfg(unix)]
#[test]
fn coverage_gate_with_an_unverified_toolchain_is_refused_at_assess_and_missing_at_complete() {
    for toolchain in ["c-gcc-gcov", "unknown"] {
        let (r, task) = gate_repo(
            Some("gate"),
            Some(gate_entry(toolchain, "covered by test")),
            &[VERIFIED_TOOLCHAIN],
        );
        let out = r.call(&["task-assess", "--input", task.to_str().unwrap()]);
        let assessed = json_out(&out);
        assert_eq!(assessed["ready"], false, "{assessed}");
        let gaps = assessed["gaps"].to_string();
        assert!(gaps.contains("R1: coverage_mode gate refused"), "{gaps}");
        assert!(gaps.contains(toolchain), "{gaps}");
        let status = gate_status(&r, &task);
        assert_eq!(status["requirements"][0]["verified"], false, "{status}");
        assert!(
            missing_text(&status).contains("is not verified for a gate"),
            "{status}"
        );
    }
}
#[cfg(unix)]
#[test]
fn coverage_gate_without_a_fresh_coverage_report_is_missing() {
    let (r, task) = gate_repo(Some("gate"), None, &[VERIFIED_TOOLCHAIN]);
    let status = gate_status(&r, &task);
    assert_eq!(status["requirements"][0]["verified"], false, "{status}");
    assert!(
        missing_text(&status).contains("R1: gate has no fresh coverage report"),
        "{status}"
    );
}
#[cfg(unix)]
#[test]
fn coverage_gate_is_refused_when_policy_verifies_no_toolchain() {
    let (r, task) = gate_repo(
        Some("gate"),
        Some(gate_entry(VERIFIED_TOOLCHAIN, "covered by test")),
        &[],
    );
    let assessed = json_out(&r.call(&["task-assess", "--input", task.to_str().unwrap()]));
    assert_eq!(assessed["ready"], false);
    assert!(assessed["gaps"]
        .to_string()
        .contains("verifies no coverage toolchain"));
    assert_eq!(gate_status(&r, &task)["requirements"][0]["verified"], false);
}
#[test]
fn gate_needs_paths_and_a_planned_test_as_gaps_and_unknown_modes_are_refused() {
    let r = Repo::new();
    let path = task_input(&r);
    let base = json!({"id":"R1","outcome":"o","evidence_required":["unit"],
        "coverage_paths":["src/"],"coverage_mode":"gate"});
    let gaps_of = |req: &Value| {
        let mut t: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        t["requirements"][0] = req.clone();
        fs::write(&path, t.to_string()).unwrap();
        let out = r.call(&["task-assess", "--input", path.to_str().unwrap()]);
        (out.status.code(), json_out(&out)["gaps"].to_string())
    };
    write_task_plan(&path, &[("R1", "t")], &[]);
    let (code, gaps) = gaps_of(&base);
    assert_eq!(code, Some(0));
    assert!(!gaps.contains("coverage_mode gate needs"), "{gaps}");
    let mut no_paths = base.clone();
    no_paths.as_object_mut().unwrap().remove("coverage_paths");
    let (code, gaps) = gaps_of(&no_paths);
    assert_eq!(code, Some(0));
    assert!(
        gaps.contains("R1: coverage_mode gate needs coverage_paths"),
        "{gaps}"
    );
    write_task_plan(&path, &[], &[("R1", WAIVER_REASON)]);
    let (_, gaps) = gaps_of(&base);
    assert!(
        gaps.contains("R1: coverage_mode gate needs a plan.md Red targets test"),
        "{gaps}"
    );
    let mut unknown = base.clone();
    unknown["coverage_mode"] = json!("strict");
    let mut t: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    t["requirements"][0] = unknown;
    fs::write(&path, t.to_string()).unwrap();
    assert_eq!(
        r.call(&["task-assess", "--input", path.to_str().unwrap()])
            .status
            .code(),
        Some(2)
    );
}
#[test]
fn coverage_report_names_a_toolchain_for_every_entry() {
    let r = coverage_repo();
    let (ok, doc) = coverage_with_lcov(&r, &lcov_of_a(&r, "DA:2,1"));
    assert!(ok);
    // A supplied LCOV does not say which toolchain wrote it, so no gate can accept it.
    assert_eq!(doc["requirements"][0]["toolchain"], "unknown");
    assert_eq!(doc["requirements"][0]["reported_files"], json!(["src/a.c"]));
}
#[cfg(unix)]
#[test]
fn coverage_missing_tool_is_unavailable_and_exits_zero() {
    let r = coverage_repo();
    let bin_dir = tempfile::tempdir().unwrap();
    let git = Command::new("sh")
        .args(["-c", "command -v git"])
        .output()
        .unwrap();
    let git = String::from_utf8(git.stdout).unwrap();
    std::os::unix::fs::symlink(git.trim(), bin_dir.path().join("git")).unwrap();
    let report = r.root().join("coverage.json");
    let output = Command::new(BIN)
        .env_remove("HARNESS_LAUNCHER")
        .env_remove("HARNESS_TASK_JOB_ID")
        .env_remove("HARNESS_CONFIG")
        .env("PATH", bin_dir.path())
        .arg("--root")
        .arg(r.root())
        .args([
            "check",
            "coverage",
            "--build",
            "build/none",
            "--requirement",
            "req=^t$",
            "--base",
            "HEAD",
            "--report",
            report.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let doc: Value = serde_json::from_slice(&fs::read(&report).unwrap()).unwrap();
    let req = &doc["requirements"][0];
    assert_eq!(req["result"], "unavailable");
    assert_eq!(req["claimed"], false);
    assert!(req["reason"].as_str().unwrap().contains("tool missing"));
}
#[test]
fn coverage_unreadable_report_and_bad_base_are_unavailable_with_exit_zero() {
    let r = coverage_repo();
    let report = r.root().join("coverage.json");
    let output = r.call(&[
        "check",
        "coverage",
        "--lcov",
        "req=absent.lcov",
        "--base",
        "HEAD",
        "--report",
        report.to_str().unwrap(),
    ]);
    assert!(output.status.success());
    let doc: Value = serde_json::from_slice(&fs::read(&report).unwrap()).unwrap();
    assert_eq!(doc["requirements"][0]["result"], "unavailable");
    fs::write(r.root().join("req.lcov"), "").unwrap();
    let output = r.call(&[
        "check",
        "coverage",
        "--lcov",
        "req=req.lcov",
        "--base",
        "no-such-ref",
        "--report",
        report.to_str().unwrap(),
    ]);
    assert!(output.status.success());
    let doc: Value = serde_json::from_slice(&fs::read(&report).unwrap()).unwrap();
    assert_eq!(doc["requirements"][0]["result"], "unavailable");
}
/// Repository whose tracked `path` holds `before` and carries `after` as an uncommitted edit.
fn coverage_repo_for(path: &str, before: &str, after: &str) -> Repo {
    let mut r = Repo::new();
    r.config["source_roots"] = json!(["src"]);
    r.save();
    fs::create_dir_all(r.root().join("src")).unwrap();
    fs::create_dir_all(r.root().join(path).parent().unwrap()).unwrap();
    fs::write(r.root().join(path), before).unwrap();
    r.git(&["add", "."]);
    r.git(&[
        "-c",
        "user.name=Harness Test",
        "-c",
        "user.email=harness@example.invalid",
        "commit",
        "-qm",
        "add source",
    ]);
    fs::write(r.root().join(path), after).unwrap();
    r
}
/// Run advisory coverage with one report option (`--coverage-json` or `--go-profile`) and text.
fn coverage_with_report(r: &Repo, option: &str, text: &str) -> (bool, Value) {
    fs::write(r.root().join("req.report"), text).unwrap();
    let report = r.root().join("coverage.json");
    let output = r.call(&[
        "check",
        "coverage",
        option,
        "req=req.report",
        "--base",
        "HEAD",
        "--report",
        report.to_str().unwrap(),
    ]);
    let doc: Value = serde_json::from_slice(&fs::read(&report).unwrap()).unwrap();
    (output.status.success(), doc)
}
const PY_BEFORE: &str = "x = 1\ny = 2\n# note\nz = 3\n";
/// Python repository with changed line 2 (code) and line 3 (comment), or only line 3.
fn python_repo(comment_only: bool) -> Repo {
    let after = if comment_only {
        "x = 1\ny = 2\n# note two\nz = 3\n"
    } else {
        "x = 1\ny = 5\n# note two\nz = 3\n"
    };
    coverage_repo_for("src/m.py", PY_BEFORE, after)
}
fn py_report(executed: &[u32], missing: &[u32]) -> String {
    json!({"meta":{"format":3},"files":{"src/m.py":{"executed_lines":executed,"missing_lines":missing}}})
        .to_string()
}
#[test]
fn coverage_python_executed_changed_line_is_covered_and_comment_is_non_executable() {
    let r = python_repo(false);
    let (ok, doc) = coverage_with_report(&r, "--coverage-json", &py_report(&[1, 2, 4], &[]));
    assert!(ok);
    let req = &doc["requirements"][0];
    assert_eq!(req["result"], "covered by test");
    assert_eq!(req["claimed"], true);
    assert_eq!(req["covered_lines"], 1);
    assert_eq!(req["non_executable_lines"], 1);
}
#[test]
fn coverage_python_missing_changed_line_gives_reason_not_covered() {
    let r = python_repo(false);
    let (ok, doc) = coverage_with_report(&r, "--coverage-json", &py_report(&[1, 4], &[2]));
    assert!(ok);
    let req = &doc["requirements"][0];
    assert_eq!(req["result"], "reason not covered");
    assert_eq!(req["claimed"], false);
    assert_eq!(req["not_covered_lines"], 1);
}
#[test]
fn coverage_python_comment_only_change_claims_nothing() {
    let r = python_repo(true);
    let (ok, doc) = coverage_with_report(&r, "--coverage-json", &py_report(&[1, 2, 4], &[]));
    assert!(ok);
    let req = &doc["requirements"][0];
    assert_eq!(req["claimed"], false);
    assert_eq!(req["covered_lines"], 0);
    assert_eq!(req["non_executable_lines"], 1);
}
#[test]
fn coverage_python_unreadable_report_is_unavailable() {
    let r = python_repo(false);
    for text in [
        "not json",
        "{\"files\": 3}",
        "{\"files\":{\"src/m.py\":{}}}",
    ] {
        let (ok, doc) = coverage_with_report(&r, "--coverage-json", text);
        assert!(ok);
        assert_eq!(doc["requirements"][0]["result"], "unavailable", "{text}");
        assert_eq!(doc["requirements"][0]["claimed"], false);
    }
}
/// Go repository with changed line 3 (`return`).
fn go_repo() -> Repo {
    coverage_repo_for(
        "src/m.go",
        "package m\nfunc F() int {\n\treturn 1\n}\n",
        "package m\nfunc F() int {\n\treturn 2\n}\n",
    )
}
#[test]
fn coverage_go_executed_changed_line_is_covered_by_test() {
    let r = go_repo();
    let profile = "mode: set\nexample.com/mod/src/m.go:2.14,2.14 0 1\nexample.com/mod/src/m.go:3.2,3.10 1 1\n";
    let (ok, doc) = coverage_with_report(&r, "--go-profile", profile);
    assert!(ok);
    let req = &doc["requirements"][0];
    assert_eq!(req["result"], "covered by test");
    assert_eq!(req["covered_lines"], 1);
    assert_eq!(req["lines"][0]["file"], "src/m.go");
}
#[test]
fn coverage_go_zero_count_changed_line_gives_reason_not_covered() {
    let r = go_repo();
    let profile = "mode: set\nexample.com/mod/src/m.go:3.2,3.10 1 0\n";
    let (ok, doc) = coverage_with_report(&r, "--go-profile", profile);
    assert!(ok);
    let req = &doc["requirements"][0];
    assert_eq!(req["result"], "reason not covered");
    assert_eq!(req["not_covered_lines"], 1);
}
#[test]
fn coverage_go_unreadable_profile_is_unavailable() {
    let r = go_repo();
    for text in [
        "garbage",
        "",
        "mode: set\nexample.com/mod/src/m.go:3.2,3.10 1\n",
        "mode: set\nexample.com/mod/src/m.go:x.2,3.10 1 1\n",
    ] {
        let (ok, doc) = coverage_with_report(&r, "--go-profile", text);
        assert!(ok);
        assert_eq!(doc["requirements"][0]["result"], "unavailable", "{text:?}");
        assert_eq!(doc["requirements"][0]["claimed"], false);
    }
}
#[cfg(unix)]
#[test]
fn coverage_python_and_go_without_tools_are_unavailable_and_exit_zero() {
    let r = go_repo();
    let bin_dir = tempfile::tempdir().unwrap();
    let git = Command::new("sh")
        .args(["-c", "command -v git"])
        .output()
        .unwrap();
    let git = String::from_utf8(git.stdout).unwrap();
    std::os::unix::fs::symlink(git.trim(), bin_dir.path().join("git")).unwrap();
    let report = r.root().join("coverage.json");
    let output = Command::new(BIN)
        .env_remove("HARNESS_LAUNCHER")
        .env_remove("HARNESS_TASK_JOB_ID")
        .env_remove("HARNESS_CONFIG")
        .env("PATH", bin_dir.path())
        .arg("--root")
        .arg(r.root())
        .args([
            "check",
            "coverage",
            "--pytest",
            "py=test_m",
            "--go-test",
            "go=./...",
            "--base",
            "HEAD",
            "--report",
            report.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let doc: Value = serde_json::from_slice(&fs::read(&report).unwrap()).unwrap();
    for req in doc["requirements"].as_array().unwrap() {
        assert_eq!(req["result"], "unavailable");
        assert_eq!(req["claimed"], false);
        assert!(req["reason"].as_str().unwrap().contains("tool missing"));
    }
    assert_eq!(doc["requirements"].as_array().unwrap().len(), 2);
}
/// One language reader case: a report builder where line 2 is the only changed line.
struct LangCase {
    lang: &'static str,
    path: &'static str,
    /// `Some(n)`: line 2 executable with count `n`; `None`: line 2 non-executable, line 1 runs.
    report: fn(Option<u32>) -> String,
    unreadable: &'static [&'static str],
}
fn lcov_report(file: &str, count: Option<u32>) -> String {
    let line2 = count.map_or(String::new(), |n| format!("DA:2,{n}\n"));
    format!("SF:{file}\nDA:1,1\n{line2}end_of_record\n")
}
/// Run advisory coverage on one language case and check all four reader outcomes.
fn check_lang_case(case: &LangCase) {
    let r = coverage_repo_for(case.path, "l1\nl2\nl3\nl4\n", "l1\nL2\nl3\nl4\n");
    let run = |text: &str| {
        fs::write(r.root().join("req.report"), text).unwrap();
        let report = r.root().join("coverage.json");
        let output = r.call(&[
            "check",
            "coverage",
            "--lang-report",
            &format!("{}:req=req.report", case.lang),
            "--base",
            "HEAD",
            "--report",
            report.to_str().unwrap(),
        ]);
        assert!(output.status.success(), "{}", case.lang);
        let doc: Value = serde_json::from_slice(&fs::read(&report).unwrap()).unwrap();
        doc["requirements"][0].clone()
    };
    let ran = run(&(case.report)(Some(3)));
    assert_eq!(ran["result"], "covered by test", "{}", case.lang);
    assert_eq!(ran["claimed"], true, "{}", case.lang);
    assert_eq!(ran["covered_lines"], 1, "{}", case.lang);
    assert_eq!(ran["lines"][0]["file"], case.path, "{}", case.lang);
    let missed = run(&(case.report)(Some(0)));
    assert_eq!(missed["result"], "reason not covered", "{}", case.lang);
    assert_eq!(missed["claimed"], false, "{}", case.lang);
    assert_eq!(missed["not_covered_lines"], 1, "{}", case.lang);
    let none = run(&(case.report)(None));
    assert_eq!(none["claimed"], false, "{}", case.lang);
    assert_eq!(none["covered_lines"], 0, "{}", case.lang);
    assert_eq!(none["not_covered_lines"], 0, "{}", case.lang);
    assert_eq!(none["non_executable_lines"], 1, "{}", case.lang);
    for text in case.unreadable {
        let bad = run(text);
        assert_eq!(bad["result"], "unavailable", "{} {text:?}", case.lang);
        assert_eq!(bad["claimed"], false, "{} {text:?}", case.lang);
    }
}
#[test]
fn coverage_ruby_simplecov_reader_maps_counts_and_null_lines() {
    check_lang_case(&LangCase {
        lang: "ruby",
        path: "src/m.rb",
        report: |c| {
            let second = c.map_or(Value::Null, |n| json!(n));
            json!({"RSpec":{"coverage":{"src/m.rb":{"lines":[1,second,null,1]}},"timestamp":1}})
                .to_string()
        },
        unreadable: &[
            "garbage",
            "{\"a\":{}}",
            "{\"a\":{\"coverage\":{\"src/m.rb\":3}}}",
        ],
    });
}
fn istanbul_report(count: Option<u32>) -> String {
    let at = |l: u32| json!({"start":{"line":l,"column":0},"end":{"line":l,"column":9}});
    let (map, s) = match count {
        Some(n) => (json!({"0":at(1),"1":at(2)}), json!({"0":1,"1":n})),
        None => (json!({"0":at(1)}), json!({"0":1})),
    };
    json!({"src/m.js":{"path":"src/m.js","statementMap":map,"s":s}}).to_string()
}
#[test]
fn coverage_javascript_istanbul_and_lcov_readers_map_counts() {
    check_lang_case(&LangCase {
        lang: "js",
        path: "src/m.js",
        report: istanbul_report,
        unreadable: &["garbage", "{}", "{\"src/m.js\":{}}", ""],
    });
    check_lang_case(&LangCase {
        lang: "ts",
        path: "src/m.ts",
        report: |c| lcov_report("src/m.ts", c),
        unreadable: &["garbage", ""],
    });
}
#[test]
fn coverage_csharp_cobertura_reader_maps_hits() {
    check_lang_case(&LangCase {
        lang: "csharp",
        path: "src/m.cs",
        report: |c| {
            let second = c.map_or(String::new(), |n| {
                format!("<line number=\"2\" hits=\"{n}\"/>")
            });
            format!(
                "<?xml version=\"1.0\"?><coverage line-rate=\"1\"><packages><package name=\"p\"><classes><class name=\"C\" filename=\"src/m.cs\"><methods/><lines><line number=\"1\" hits=\"1\"/>{second}</lines></class></classes></package></packages></coverage>"
            )
        },
        unreadable: &["garbage", "<coverage/>"],
    });
}
#[test]
fn coverage_kotlin_jacoco_reader_maps_instructions_and_aligns_package_paths() {
    check_lang_case(&LangCase {
        lang: "kotlin",
        path: "src/pkg/M.kt",
        report: |c| {
            let second = match c {
                Some(0) => "<line nr=\"2\" mi=\"3\" ci=\"0\"/>".to_owned(),
                Some(n) => format!("<line nr=\"2\" mi=\"0\" ci=\"{n}\"/>"),
                None => "<line nr=\"2\" mi=\"0\" ci=\"0\"/>".to_owned(),
            };
            format!(
                "<report name=\"r\"><package name=\"pkg\"><sourcefile name=\"M.kt\"><line nr=\"1\" mi=\"0\" ci=\"2\"/>{second}</sourcefile></package></report>"
            )
        },
        unreadable: &["garbage", "<coverage/>"],
    });
}
#[test]
fn coverage_php_clover_reader_counts_statement_lines_only() {
    check_lang_case(&LangCase {
        lang: "php",
        path: "src/m.php",
        report: |c| {
            let second = match c {
                Some(n) => format!("<line num=\"2\" type=\"stmt\" count=\"{n}\"/>"),
                None => "<line num=\"2\" type=\"method\" count=\"4\"/>".to_owned(),
            };
            format!(
                "<coverage><project><file name=\"src/m.php\"><line num=\"1\" type=\"stmt\" count=\"1\"/>{second}</file></project></coverage>"
            )
        },
        unreadable: &["garbage", "<report/>"],
    });
}
#[test]
fn coverage_dart_lcov_reader_maps_counts() {
    check_lang_case(&LangCase {
        lang: "dart",
        path: "src/m.dart",
        report: |c| lcov_report("src/m.dart", c),
        unreadable: &["garbage", ""],
    });
}
#[test]
fn coverage_xcode_xccov_reader_maps_execution_counts() {
    check_lang_case(&LangCase {
        lang: "objc",
        path: "src/m.swift",
        report: |c| {
            let second = match c {
                Some(n) => json!({"line":2,"executionCount":n}),
                None => json!({"line":2,"executable":false,"executionCount":0}),
            };
            json!({"targets":[{"files":[{"path":"src/m.swift","lines":[{"line":1,"executionCount":1},second]}]}]})
                .to_string()
        },
        unreadable: &["garbage", "{}", "{\"files\":[{\"path\":\"src/m.swift\"}]}"],
    });
}
#[test]
fn coverage_rust_llvm_cov_lcov_reader_maps_counts() {
    check_lang_case(&LangCase {
        lang: "rust",
        path: "src/m.rs",
        report: |c| lcov_report("src/m.rs", c),
        unreadable: &["garbage", ""],
    });
}
#[cfg(unix)]
#[test]
fn coverage_language_tools_absent_are_unavailable_and_exit_zero() {
    let r = go_repo();
    let bin_dir = tempfile::tempdir().unwrap();
    let git = Command::new("sh")
        .args(["-c", "command -v git"])
        .output()
        .unwrap();
    let git = String::from_utf8(git.stdout).unwrap();
    std::os::unix::fs::symlink(git.trim(), bin_dir.path().join("git")).unwrap();
    let report = r.root().join("coverage.json");
    let langs = [
        "ruby", "js", "csharp", "kotlin", "php", "dart", "objc", "rust",
    ];
    let mut args: Vec<String> = vec!["check".into(), "coverage".into()];
    for l in langs {
        args.extend(["--lang-test".into(), format!("{l}:{l}=sel")]);
    }
    args.extend([
        "--base".into(),
        "HEAD".into(),
        "--report".into(),
        report.to_str().unwrap().into(),
    ]);
    let output = Command::new(BIN)
        .env_remove("HARNESS_LAUNCHER")
        .env_remove("HARNESS_TASK_JOB_ID")
        .env_remove("HARNESS_CONFIG")
        .env("PATH", bin_dir.path())
        .arg("--root")
        .arg(r.root())
        .args(&args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let doc: Value = serde_json::from_slice(&fs::read(&report).unwrap()).unwrap();
    let reqs = doc["requirements"].as_array().unwrap();
    assert_eq!(reqs.len(), langs.len());
    for req in reqs {
        assert_eq!(req["result"], "unavailable", "{req}");
        assert_eq!(req["claimed"], false);
        assert!(
            req["reason"].as_str().unwrap().contains("tool missing"),
            "{req}"
        );
    }
}
#[test]
fn coverage_unknown_language_is_a_usage_error() {
    let r = go_repo();
    let report = r.root().join("coverage.json");
    let output = r.call(&[
        "check",
        "coverage",
        "--lang-report",
        "cobol:req=x",
        "--report",
        report.to_str().unwrap(),
    ]);
    assert!(!output.status.success());
}
/// Fixture: a coverage repo, a `build/cov` directory whose CMakeCache.txt names a fake compiler
/// `cc` (first `--version` line `version_line`) and C flags `flags`, and a PATH directory holding
/// `git`, `cc` and a fake `ctest` that "runs" the cited test by writing profile data.
#[cfg(unix)]
fn tool_fixture(version_line: &str, flags: &str) -> (Repo, tempfile::TempDir) {
    let r = coverage_repo();
    let bin = tempfile::tempdir().unwrap();
    let git = Command::new("sh")
        .args(["-c", "command -v git"])
        .output()
        .unwrap();
    let git = String::from_utf8(git.stdout).unwrap();
    std::os::unix::fs::symlink(git.trim(), bin.path().join("git")).unwrap();
    let build = r.root().join("build/cov");
    fs::create_dir_all(&build).unwrap();
    write_exec(&build.join("t"), "#!/bin/sh\n");
    fs::write(
        build.join("CMakeCache.txt"),
        format!(
            "CMAKE_C_COMPILER:FILEPATH={}\nCMAKE_C_FLAGS:STRING={flags}\n",
            bin.path().join("cc").display()
        ),
    )
    .unwrap();
    write_exec(
        &bin.path().join("cc"),
        &format!("#!/bin/sh\necho '{version_line}'\n"),
    );
    let ctest = "#!/bin/sh\n\
        for a in \"$@\"; do case \"$a\" in --show-only*) printf '%s\\n' '{\"tests\":[{\"command\":[\"BUILD/t\"]}]}'; exit 0;; esac; done\n\
        d=\"${LLVM_PROFILE_FILE%/*}\"\n\
        : > \"$d/x.profraw\"\n\
        : > \"BUILD/x.gcda\"\n"
        .replace("BUILD", &build.display().to_string());
    write_exec(&bin.path().join("ctest"), &ctest);
    (r, bin)
}
/// Fake `llvm-profdata[-N]`: reports `LLVM version major`, `merge` creates its output file.
#[cfg(unix)]
fn fake_llvm_profdata(bin: &std::path::Path, name: &str, major: u32) {
    write_exec(
        &bin.join(name),
        &format!("#!/bin/sh\ncase \"$1\" in --version) echo 'LLVM version {major}.1.0'; exit 0;; esac\nfor a; do last=$a; done\n: > \"$last\"\n"),
    );
}
/// Fake `llvm-cov[-N]`: reports `LLVM version major`, `export` prints LCOV with line 2 at `count`.
#[cfg(unix)]
fn fake_llvm_cov(r: &Repo, bin: &std::path::Path, name: &str, major: u32, count: u32) {
    write_exec(
        &bin.join(name),
        &format!(
            "#!/bin/sh\ncase \"$1\" in --version) echo 'LLVM version {major}.1.0'; exit 0;; esac\nprintf 'SF:{}\\nDA:2,{count}\\nend_of_record\\n'\n",
            r.root().join("src/a.c").display()
        ),
    );
}
/// Fake GNU `gcov[-N]`: reports `version_line`, otherwise prints gcov JSON with line 2 at `count`.
/// The file name is relative to the recorded working directory, as cmake builds record it.
#[cfg(unix)]
fn fake_gcov(r: &Repo, bin: &std::path::Path, name: &str, version_line: &str, count: u32) {
    let doc = json!({"format_version":"2","current_working_directory":r.root().join("build/cov").display().to_string(),"files":[{"file":"../../src/a.c","lines":[{"line_number":1,"count":1},{"line_number":2,"count":count}]}]});
    write_exec(
        &bin.join(name),
        &format!("#!/bin/sh\ncase \"$1\" in --version) echo '{version_line}'; exit 0;; esac\nprintf '%s\\n' '{doc}'\n"),
    );
}
/// Run `check coverage` over the fixture with only `bin` on PATH; return exit success and report.
#[cfg(unix)]
fn coverage_in_fixture(r: &Repo, bin: &std::path::Path) -> (bool, Value) {
    let report = r.root().join("coverage.json");
    let output = Command::new(BIN)
        .env_remove("HARNESS_LAUNCHER")
        .env_remove("HARNESS_TASK_JOB_ID")
        .env_remove("HARNESS_CONFIG")
        .env("PATH", bin)
        .arg("--root")
        .arg(r.root())
        .args([
            "check",
            "coverage",
            "--build",
            "build/cov",
            "--requirement",
            "req=^t$",
            "--base",
            "HEAD",
            "--report",
            report.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let doc: Value = serde_json::from_slice(&fs::read(&report).unwrap()).unwrap();
    (output.status.success(), doc)
}
/// gcc build, fixture gcov JSON: an executed changed line is covered by test.
#[cfg(unix)]
#[test]
fn coverage_gcc_gcov_json_executed_changed_line_is_covered() {
    let (r, bin) = tool_fixture("gcc (GCC) 13.2.0", "--coverage");
    fake_gcov(&r, bin.path(), "gcov-13", "gcov (GCC) 13.2.0", 3);
    let (ok, doc) = coverage_in_fixture(&r, bin.path());
    assert!(ok);
    let req = &doc["requirements"][0];
    assert_eq!(req["result"], "covered by test", "{req}");
    assert_eq!(req["covered_lines"], 1);
    assert_eq!(req["lines"][0]["line"], 2);
}
/// gcc build, fixture gcov JSON: an unexecuted changed line gives reason not covered.
#[cfg(unix)]
#[test]
fn coverage_gcc_gcov_json_unexecuted_changed_line_gives_reason_not_covered() {
    let (r, bin) = tool_fixture("gcc (GCC) 13.2.0", "--coverage");
    fake_gcov(&r, bin.path(), "gcov-13", "gcov (GCC) 13.2.0", 0);
    let (ok, doc) = coverage_in_fixture(&r, bin.path());
    assert!(ok);
    let req = &doc["requirements"][0];
    assert_eq!(req["result"], "reason not covered", "{req}");
    assert_eq!(req["claimed"], false);
    assert_eq!(req["not_covered_lines"], 1);
}
/// No usable gcov for a gcc build (absent, of another major, or LLVM's shim) or no compiler at all
/// is unavailable with exit 0, never a guess.
#[cfg(unix)]
#[test]
fn coverage_gcc_without_matching_gcov_is_unavailable_and_exits_zero() {
    let (r, bin) = tool_fixture("gcc (GCC) 13.2.0", "--coverage");
    let (ok, doc) = coverage_in_fixture(&r, bin.path());
    assert!(ok);
    let req = &doc["requirements"][0];
    assert_eq!(req["result"], "unavailable");
    assert_eq!(req["claimed"], false);
    assert!(req["reason"].as_str().unwrap().contains("tool missing"));
    fake_gcov(&r, bin.path(), "gcov-12", "gcov (GCC) 12.3.0", 3);
    write_exec(
        &bin.path().join("gcov"),
        "#!/bin/sh\necho 'LLVM (http://llvm.org/):'\necho '  LLVM version 17.0.0'\n",
    );
    let (ok, doc) = coverage_in_fixture(&r, bin.path());
    assert!(ok);
    let req = &doc["requirements"][0];
    assert_eq!(req["result"], "unavailable");
    assert!(req["reason"].as_str().unwrap().contains("mismatch"));
    fs::remove_file(bin.path().join("cc")).unwrap();
    let (ok, doc) = coverage_in_fixture(&r, bin.path());
    assert!(ok);
    assert_eq!(doc["requirements"][0]["result"], "unavailable");
}
/// Upstream clang selects the llvm tools whose major equals the compiler's, skipping a plain tool
/// of another version.
#[cfg(unix)]
#[test]
fn coverage_clang_selects_version_suffixed_llvm_tools_matching_the_compiler() {
    let (r, bin) = tool_fixture(
        "Ubuntu clang version 18.1.3 (1ubuntu1)",
        "-fprofile-instr-generate -fcoverage-mapping",
    );
    // The plain tools are version 17 and would report the line as not executed.
    fake_llvm_profdata(bin.path(), "llvm-profdata", 17);
    fake_llvm_cov(&r, bin.path(), "llvm-cov", 17, 0);
    fake_llvm_profdata(bin.path(), "llvm-profdata-18", 18);
    fake_llvm_cov(&r, bin.path(), "llvm-cov-18", 18, 4);
    let (ok, doc) = coverage_in_fixture(&r, bin.path());
    assert!(ok);
    let req = &doc["requirements"][0];
    assert_eq!(req["result"], "covered by test", "{req}");
}
/// Upstream clang with only llvm tools of another major is unavailable, never a guess.
#[cfg(unix)]
#[test]
fn coverage_clang_refuses_llvm_tools_of_another_major() {
    let (r, bin) = tool_fixture(
        "clang version 18.1.3",
        "-fprofile-instr-generate -fcoverage-mapping",
    );
    fake_llvm_profdata(bin.path(), "llvm-profdata", 17);
    fake_llvm_cov(&r, bin.path(), "llvm-cov", 17, 4);
    fake_llvm_profdata(bin.path(), "llvm-profdata-17", 17);
    fake_llvm_cov(&r, bin.path(), "llvm-cov-17", 17, 4);
    let (ok, doc) = coverage_in_fixture(&r, bin.path());
    assert!(ok);
    let req = &doc["requirements"][0];
    assert_eq!(req["result"], "unavailable");
    assert_eq!(req["claimed"], false);
    assert!(req["reason"].as_str().unwrap().contains("mismatch"));
}
/// A gcc build is never read with llvm tools, and clang `--coverage` data is not read with gcov.
#[cfg(unix)]
#[test]
fn coverage_never_mixes_gcc_builds_with_llvm_tools() {
    let (r, bin) = tool_fixture("gcc (GCC) 13.2.0", "-fprofile-instr-generate");
    fake_llvm_profdata(bin.path(), "llvm-profdata", 13);
    fake_llvm_cov(&r, bin.path(), "llvm-cov", 13, 4);
    let (ok, doc) = coverage_in_fixture(&r, bin.path());
    assert!(ok);
    let req = &doc["requirements"][0];
    assert_eq!(req["result"], "unavailable");
    assert!(req["reason"].as_str().unwrap().contains("mix"));
    let (r, bin) = tool_fixture("clang version 18.1.3", "--coverage");
    fake_gcov(&r, bin.path(), "gcov-18", "gcov (GCC) 18.1.0", 3);
    let (ok, doc) = coverage_in_fixture(&r, bin.path());
    assert!(ok);
    assert_eq!(doc["requirements"][0]["result"], "unavailable");
}
#[test]
fn session_end_usage_deduplicates_without_transcript_text() {
    let r = Repo::new();
    let path = r.root().join(".git/harness");
    fs::create_dir_all(&path).unwrap();
    let transcript = path.join("input.jsonl");
    let lines = [
        json!({"message":{"id":"m","usage":{"input_tokens":10,"output_tokens":1},"content":"private-text"}}),
        json!({"message":{"id":"m","usage":{"output_tokens":5}}}),
    ];
    fs::write(
        &transcript,
        lines.iter().fold(String::new(), |mut output, value| {
            use std::fmt::Write as _;
            writeln!(output, "{value}").unwrap();
            output
        }),
    )
    .unwrap();
    assert!(r
        .hook(
            "session-end",
            &json!({"session_id":"s","transcript_path":transcript})
        )
        .status
        .success());
    let text = fs::read_to_string(path.join("telemetry.jsonl")).unwrap();
    let v: Value = serde_json::from_str(text.trim()).unwrap();
    assert_eq!(v["usage"]["input_tokens"], 10);
    assert_eq!(v["usage"]["output_tokens"], 5);
    assert!(!text.contains("private-text"));
}

#[test]
fn baseline_defaults_to_detached_head_and_rejects_invalid_explicit_ref() {
    let r = Repo::new();
    r.git(&["checkout", "--detach", "-q"]);
    let (output, record) = r.verify();
    assert!(output.status.success());
    assert_eq!(record["base_commit"], r.git(&["rev-parse", "HEAD"]).trim());
    let bad = r.call(&["verify", "--since", "no-such-baseline"]);
    assert_eq!(bad.status.code(), Some(2));
    let message = String::from_utf8_lossy(&bad.stderr);
    assert!(message.contains("supplied --since"));
    assert!(message.contains("no-such-baseline"));
}

#[test]
fn unborn_baseline_has_actionable_error() {
    let mut r = Repo::new();
    r.config["owned_build_dirs"] = json!(["build/owned"]);
    r.config["stages"]["build"]["argv"]
        .as_array_mut()
        .unwrap()
        .push(json!("build/owned"));
    r.save();
    fs::create_dir_all(r.root().join("build/owned")).unwrap();
    fs::write(r.root().join("build/owned/keep"), "existing output").unwrap();
    r.git(&["checkout", "--orphan", "empty-branch", "-q"]);
    let output = r.call(&["verify", "--clean"]);
    assert!(r.root().join("build/owned/keep").exists());
    assert_eq!(output.status.code(), Some(2));
    let message = String::from_utf8_lossy(&output.stderr);
    assert!(message.contains("HEAD normally selects"));
    assert!(message.contains("initial commit"));
    assert!(message.contains(r.root().to_str().unwrap()));
}

#[test]
fn discovery_describes_dependencies_without_running_stages_or_exposing_env_values() {
    let mut r = Repo::new();
    r.config["profile_info"] = json!({"phase":{"description":"Build and test","when":"Completion","limitations":["No live tests"]}});
    r.config["stages"]["build"]["env"] = json!({"PRIVATE_SETTING":"never-print-this"});
    r.config["stages"]["build"]["require_env"] = json!(["SERVICE_KEY"]);
    r.save();
    let o = r.call(&["plan", "--all", "--details"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let text = String::from_utf8(o.stdout).unwrap();
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(
        v["profiles"]["phase"]["info"]["description"],
        "Build and test"
    );
    assert_eq!(
        v["profiles"]["phase"]["require_env"],
        json!(["SERVICE_KEY"])
    );
    assert_eq!(
        v["profiles"]["phase"]["stage_details"][1]["needs"],
        json!(["build"])
    );
    assert!(text.contains("PRIVATE_SETTING"));
    assert!(!text.contains("never-print-this"));
    assert!(!r.root().join(".git/harness/runs").exists());
    assert!(!r.call(&["plan", "--profile", "unknown"]).status.success());
    let help = r.call(&["help"]);
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("recommend"));
}

#[test]
fn recommendations_explain_paths_intents_and_preserve_scope_without_execution() {
    let mut r = Repo::new();
    r.config["recommendation_rules"] = json!([
        {"profiles":["edit"],"reason":"Header compatibility","suffixes":[".h"]},
        {"profiles":["edit"],"reason":"Concurrency risk","intents":["concurrency"]}
    ]);
    r.save();
    fs::write(r.root().join("header.h"), "int f(void);\n").unwrap();
    let o = r.call(&["recommend", "--intent", "concurrency"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["base_commit"], r.git(&["rev-parse", "HEAD"]).trim());
    assert_eq!(v["advisory"], true);
    let rec = v["recommendations"].as_array().unwrap();
    assert_eq!(rec.len(), 2);
    let edit = rec.iter().find(|r| r["profile"] == "edit").unwrap();
    assert_eq!(edit["reasons"].as_array().unwrap().len(), 2);
    assert_eq!(edit["reasons"][0]["matched_paths"], json!(["header.h"]));
    assert!(!r.root().join(".git/harness/runs").exists());
    assert_eq!(
        r.call(&["recommend", "--intent", "typo"]).status.code(),
        Some(2)
    );
    r.git(&["add", "header.h"]);
    let o = r.call(&["recommend", "--staged", "--since", "HEAD"]);
    assert!(o.status.success());
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["staged"], true);
    assert_eq!(
        v["recommendations"][0]["argv"]
            .as_array()
            .unwrap()
            .last()
            .unwrap(),
        "--staged"
    );
}

#[test]
fn recommendations_require_valid_policy_and_base() {
    let mut r = Repo::new();
    assert!(r.call(&["recommend"]).status.success());
    assert_eq!(
        r.call(&["recommend", "--since", "nonexistent"])
            .status
            .code(),
        Some(2)
    );
    r.config["recommendation_rules"] =
        json!([{"profiles":["missing"],"reason":"bad","suffixes":[".h"]}]);
    r.save();
    assert_eq!(r.call(&["plan"]).status.code(), Some(2));
    r.config["recommendation_rules"] = json!([{"profiles":["phase"],"reason":"bad"}]);
    r.save();
    assert_eq!(r.call(&["recommend"]).status.code(), Some(2));
}

/// Edit scope shared by the plan.md fixtures of this file.
const TASK_PLAN_HEAD: &str = "# Plan\n\n## Edit paths\n\n- src/\n- tools/\n- tests/\n- lib/\n\n";
const WAIVER_REASON: &str = "fixture exercises the workflow, not test coverage";

/// Write the iterate report `iteration-fixture` that red-baseline rows cite: a JUnit file in which
/// every test of `tests` failed, and a log naming the failing case `case_that_failed`.
fn write_red_iteration(task: &Path, tests: &[&str]) {
    let state = task
        .ancestors()
        .find(|p| p.file_name().is_some_and(|n| n == "harness"))
        .expect("task lives under the runtime directory");
    let dir = state.join("iterations/iteration-fixture");
    fs::create_dir_all(&dir).unwrap();
    let cases: String = tests
        .iter()
        .map(|t| format!("<testcase name=\"{t}\"><failure message=\"x\"/></testcase>"))
        .collect();
    fs::write(
        dir.join("unit-test.xml"),
        format!("<testsuite errors=\"0\">{cases}</testsuite>"),
    )
    .unwrap();
    fs::write(
        dir.join("test.stdout.log"),
        "[  FAILED  ] case_that_failed\n",
    )
    .unwrap();
}

/// Write plan.md and red-baseline.md beside `task`: one Red target row per `(ID, CTest name)` of
/// `red` and one Reviewed-only exceptions row per `(ID, reason)` of `waived`.
fn write_task_plan(task: &Path, red: &[(&str, &str)], waived: &[(&str, &str)]) {
    let dir = task.parent().unwrap();
    let mut plan = format!("{TASK_PLAN_HEAD}## Red targets\n\n| Requirement | CTest test | Expected failure |\n|---|---|---|\n");
    let mut baseline = String::from(
        "| Requirement | CTest test | Observed | Run | Case |\n|---|---|---|---|---|\n",
    );
    let tests: Vec<&str> = red.iter().map(|(_, test)| *test).collect();
    write_red_iteration(task, &tests);
    for (id, test) in red {
        plan += &format!("| {id} | {test} | fails before the change |\n");
        baseline += &format!(
            "| {id} | {test} | failed as expected | iteration-fixture | case_that_failed |\n"
        );
    }
    plan += "\n## Reviewed-only exceptions\n\n| Requirement | Reason |\n|---|---|\n";
    for (id, reason) in waived {
        plan += &format!("| {id} | {reason} |\n");
    }
    fs::write(dir.join("plan.md"), plan).unwrap();
    fs::write(dir.join("red-baseline.md"), baseline).unwrap();
}

fn task_input(r: &Repo) -> PathBuf {
    fs::create_dir_all(r.runtime().join("task")).unwrap();
    let path = r.runtime().join("task/task.json");
    fs::write(&path,json!({"schema_version":1,"kind":"sdk","baseline":"HEAD","profiles":["phase"],"requirements":[{"id":"R1","outcome":"Unit suite passes","evidence_required":["unit"]}],"decisions":{},"unresolved":[],"review_scopes":["sdk-contract","embedded-compatibility"]}).to_string()).unwrap();
    write_task_plan(&path, &[], &[("R1", WAIVER_REASON)]);
    path
}
/// Same task as `task_input`, but plan.md plans CTest target `unit_case_never_reported` for the
/// requirement, which no stage reports, so its verdict depends on labels and on that planned
/// name, not on a waiver.
fn task_input_cited(r: &Repo) -> PathBuf {
    let path = task_input(r);
    write_task_plan(&path, &[("R1", "unit_case_never_reported")], &[]);
    path
}
/// Write the reviewer patch that a task with review scopes needs, for tests that hand-write their
/// reviews instead of running `task-brief --patch`; returns the sha256 a review must record.
fn handmade_patch(r: &Repo, planned: &Value, fingerprint: &Value) -> Value {
    use sha2::Digest;
    let hash = planned["task_hash"].as_str().unwrap();
    let dir = r
        .root()
        .join(".git/harness/tasks")
        .join(format!("adhoc-{}", &hash[..12]));
    fs::create_dir_all(&dir).unwrap();
    let diff = b"diff --git a/x b/x\n";
    fs::write(dir.join("changes.diff"), diff).unwrap();
    let sha = harness_core::lower_hex(sha2::Sha256::digest(diff));
    fs::write(
        dir.join("changes.json"),
        json!({"schema_version":1,"sha256":sha,"source_fingerprint":fingerprint,"split":[]})
            .to_string(),
    )
    .unwrap();
    json!(sha)
}
#[test]
fn task_completion_requires_two_reviews_and_binds_contract() {
    let r = Repo::new();
    let task = task_input(&r);
    let plan = r.root().join(".git/harness/task/plan.json");
    assert!(r
        .call(&[
            "task-plan",
            "--input",
            task.to_str().unwrap(),
            "--output",
            plan.to_str().unwrap()
        ])
        .status
        .success());
    let (_, record) = r.verify();
    let args = [
        "task-status",
        "--input",
        task.to_str().unwrap(),
        "--plan",
        plan.to_str().unwrap(),
    ];
    assert_eq!(r.call(&args).status.code(), Some(1));
    let p: Value = serde_json::from_slice(&fs::read(&plan).unwrap()).unwrap();
    let patch_sha = handmade_patch(&r, &p, &record["fingerprint"]);
    let mut paths = vec![];
    for scope in ["sdk-contract", "embedded-compatibility"] {
        let path = r.root().join(format!(".git/harness/task/{scope}.json"));
        fs::write(&path,json!({"run_id":record["run_id"],"source_fingerprint":record["fingerprint"],"scope":scope,"status":"APPROVED","findings":[],"plan_hash":p["plan_hash"],"task_hash":p["task_hash"],"patch_sha256":patch_sha}).to_string()).unwrap();
        paths.push(path);
    }
    let mut complete = args.to_vec();
    complete.extend(["--review", paths[0].to_str().unwrap()]);
    assert_eq!(r.call(&complete).status.code(), Some(1));
    complete.extend(["--review", paths[1].to_str().unwrap()]);
    assert!(r.call(&complete).status.success());
    let mut t: Value = serde_json::from_slice(&fs::read(&task).unwrap()).unwrap();
    t["requirements"][0]["outcome"] = json!("Changed requirement");
    fs::write(&task, t.to_string()).unwrap();
    assert_eq!(r.call(&complete).status.code(), Some(1));
}
#[test]
fn cpp_assessment_cannot_accept_c_only_evidence() {
    let mut r = Repo::new();
    r.config["task_types"] = json!({"cpp-wrapper":{"required_decisions":["ownership"],"fixed_decisions":{"minimum_cpp_standard":"c++11"},"required_coverage":["cpp-installed-consumer"],"required_reviews":["sdk-contract","embedded-compatibility"]}});
    r.save();
    let path = task_input(&r);
    let mut t: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    t["kind"] = json!("cpp-wrapper");
    t["decisions"] = json!({"minimum_cpp_standard":"c++11"});
    fs::write(&path, t.to_string()).unwrap();
    let out = r.call(&["task-assess", "--input", path.to_str().unwrap()]);
    assert!(out.status.success());
    let assessment: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(assessment["ready"], false);
    assert!(assessment["gaps"]
        .as_array()
        .unwrap()
        .iter()
        .any(|s| s.as_str().unwrap().contains("cpp-installed-consumer")));
}
#[test]
fn explicit_config_path_is_used_and_fingerprinted() {
    let r = Repo::new();
    let custom = r.root().join("custom-policy.json");
    fs::rename(r.root().join("tools/harness/harness.json"), &custom).unwrap();
    let out = r.call(&["--config", custom.to_str().unwrap(), "verify", "--json"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(r
        .call(&["--config", custom.to_str().unwrap(), "status"])
        .status
        .success());
    let mut c = r.config.clone();
    c["completion_profile"] = json!("edit");
    fs::write(&custom, c.to_string()).unwrap();
    assert_eq!(
        r.call(&["--config", custom.to_str().unwrap(), "status"])
            .status
            .code(),
        Some(1)
    );
    assert_eq!(
        r.call(&["--config", "missing.json", "plan"]).status.code(),
        Some(2)
    );
}

#[test]
fn active_task_complete_and_stop_share_evaluation() {
    let mut r = Repo::new();
    r.config["hooks"]["require_task"] = json!(true);
    r.save();
    assert_eq!(r.call(&["complete"]).status.code(), Some(1));
    assert!(r
        .hook("prompt-start", &json!({"session_id":"no-start"}))
        .status
        .success());
    let task = task_input(&r);
    let plan = r.root().join(".git/harness/task/plan.json");
    assert!(r
        .call(&[
            "task-plan",
            "--input",
            task.to_str().unwrap(),
            "--output",
            plan.to_str().unwrap()
        ])
        .status
        .success());
    assert!(r
        .call(&[
            "task-open",
            "--input",
            task.to_str().unwrap(),
            "--plan",
            plan.to_str().unwrap(),
            "--reviews-dir",
            plan.parent().unwrap().to_str().unwrap()
        ])
        .status
        .success());
    assert!(r
        .hook("prompt-start", &json!({"session_id":"no-start"}))
        .status
        .success());
    assert!(r
        .hook("stop", &json!({"session_id":"no-start"}))
        .stdout
        .is_empty());
    assert!(r
        .call(&[
            "task-open",
            "--input",
            task.to_str().unwrap(),
            "--plan",
            plan.to_str().unwrap(),
            "--reviews-dir",
            plan.parent().unwrap().to_str().unwrap()
        ])
        .status
        .success());
    let (_, record) = r.verify();
    assert_eq!(r.call(&["complete"]).status.code(), Some(1));
    let out = r.hook("stop", &json!({"session_id":"no-start"}));
    assert_eq!(
        serde_json::from_slice::<Value>(&out.stdout).unwrap()["decision"],
        "block"
    );
    let p: Value = serde_json::from_slice(&fs::read(&plan).unwrap()).unwrap();
    let patch_sha = handmade_patch(&r, &p, &record["fingerprint"]);
    for scope in ["sdk-contract", "embedded-compatibility"] {
        fs::write(plan.parent().unwrap().join(format!("{scope}.json")),json!({"run_id":record["run_id"],"source_fingerprint":record["fingerprint"],"scope":scope,"status":"APPROVED","findings":[],"plan_hash":p["plan_hash"],"task_hash":p["task_hash"],"patch_sha256":patch_sha}).to_string()).unwrap();
    }
    let out = r.call(&["complete"]);
    assert!(out.status.success());
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(!report["requirements"][0]["artifacts"]
        .as_array()
        .unwrap()
        .is_empty());
    fs::write(r.root().join("changed.c"), "int x;\n").unwrap();
    assert_eq!(r.call(&["complete"]).status.code(), Some(1));
}
#[test]
fn missing_start_dirty_tree_is_not_implementation_evidence() {
    let r = Repo::new();
    fs::write(r.root().join("changed.c"), "int x;").unwrap();
    let out = r.hook("stop", &json!({"session_id":"no-start"}));
    assert_eq!(
        serde_json::from_slice::<Value>(&out.stdout).unwrap()["decision"],
        Value::Null
    );
    assert!(serde_json::from_slice::<Value>(&out.stdout).unwrap()["systemMessage"].is_string());
    assert!(r
        .hook(
            "stop",
            &json!({"session_id":"no-start","stop_hook_active":true})
        )
        .stdout
        .is_empty());
}
#[test]
fn policy_templates_includes_and_unresolved_binding() {
    let mut r = Repo::new();
    r.config["includes"] = json!(["stages.json"]);
    r.config["stage_templates"] = json!({"fixture":fixture_args("{{action}}")});
    r.config["stage_instances"] =
        json!({"extra":{"template":"fixture","bindings":{"action":"pass"}}});
    let path = r.root().join("tools/harness/stages.json");
    fs::write(
        &path,
        json!({"stages":{"included":fixture_args("pass")}}).to_string(),
    )
    .unwrap();
    r.save();
    assert!(r.call(&["plan", "--details"]).status.success());
    assert!(r.verify().0.status.success());
    fs::write(
        path,
        json!({"stages":{"included":fixture_args("fail")}}).to_string(),
    )
    .unwrap();
    assert_eq!(r.call(&["status"]).status.code(), Some(1));
    r.config["stage_instances"]["extra"]["bindings"] = json!({});
    r.save();
    assert_eq!(r.call(&["plan"]).status.code(), Some(2));
}
#[test]
fn cost_progress_activity_and_installation_receipts() {
    let r = Repo::new();
    assert!(r.verify().0.status.success());
    let out = r.call(&["progress", "--json"]);
    let p: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(p["status"], "passed");
    assert_eq!(p["finished_stages"], p["total_stages"]);
    let out = r.call(&["activity", "--limit", "10"]);
    let a: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(a["events"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["operation"] == "verify" && e["status"] == "passed"));
    let out = r.call(&["self-check"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        serde_json::from_slice::<Value>(&out.stdout).unwrap()["hooks"]["Stop"]["configured"],
        false
    );
    let input = r.root().join(".git/harness/cost.json");
    fs::write(&input,json!({"attempts":[{"task":"T","strategy":"plain","cost_usd":2.0,"verified":false},{"task":"T","strategy":"plain","cost_usd":3.0,"verified":true}]}).to_string()).unwrap();
    let out = r.call(&["cost-report", "--input", input.to_str().unwrap()]);
    assert!(out.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&out.stdout).unwrap()["strategies"][0]
            ["cost_per_verified_task_usd"],
        5.0
    );
}

#[test]
fn comparison_records_information_loss_and_wrong_exit() {
    let r = Repo::new();
    let input = r.root().join(".git/harness/pairs.json");
    fs::create_dir_all(input.parent().unwrap()).unwrap();
    let plain = json!([BIN, "version"]);
    let filtered = json!([BIN, "help"]);
    fs::write(&input,json!({"cases":[{"id":"loss","plain":plain,"filtered":filtered,"exit_code":0,"required_strings":[format!("harness {}",env!("CARGO_PKG_VERSION"))]}]}).to_string()).unwrap();
    let out = r.call(&["compare", "--input", input.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1));
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        report["cases"][0]["measurements"]["plain"]["information_checks_passed"],
        true
    );
    assert_eq!(
        report["cases"][0]["measurements"]["filtered"]["information_checks_passed"],
        false
    );
    fs::write(input,json!({"cases":[{"id":"wrong-exit","plain":[BIN,"version"],"filtered":[BIN,"version"],"exit_code":7}]}).to_string()).unwrap();
    assert_eq!(
        r.call(&[
            "compare",
            "--input",
            r.root().join(".git/harness/pairs.json").to_str().unwrap()
        ])
        .status
        .code(),
        Some(1)
    );
}
#[test]
fn active_task_and_plan_cannot_be_copied_to_other_worktree() {
    let r = Repo::new();
    let task = task_input(&r);
    let plan = r.root().join(".git/harness/task/plan.json");
    assert!(r
        .call(&[
            "task-plan",
            "--input",
            task.to_str().unwrap(),
            "--output",
            plan.to_str().unwrap()
        ])
        .status
        .success());
    assert!(r
        .call(&[
            "task-open",
            "--input",
            task.to_str().unwrap(),
            "--plan",
            plan.to_str().unwrap(),
            "--reviews-dir",
            plan.parent().unwrap().to_str().unwrap()
        ])
        .status
        .success());
    assert!(r.verify().0.status.success());
    let tree = tempfile::tempdir().unwrap();
    r.git(&[
        "worktree",
        "add",
        "--detach",
        tree.path().to_str().unwrap(),
        "HEAD",
    ]);
    let tree_runtime = harness_core::state::directory(tree.path());
    fs::create_dir_all(&tree_runtime).unwrap();
    fs::copy(
        r.root().join(".git/harness/active-task.json"),
        tree_runtime.join("active-task.json"),
    )
    .unwrap();
    let out = Command::new(BIN)
        .env_remove("HARNESS_LAUNCHER")
        .env_remove("HARNESS_TASK_JOB_ID")
        .env_remove("HARNESS_CONFIG")
        .arg("--root")
        .arg(tree.path())
        .arg("complete")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("another checkout"));
    let out = Command::new(BIN)
        .env_remove("HARNESS_LAUNCHER")
        .env_remove("HARNESS_TASK_JOB_ID")
        .env_remove("HARNESS_CONFIG")
        .arg("--root")
        .arg(tree.path())
        .args([
            "task-status",
            "--input",
            task.to_str().unwrap(),
            "--plan",
            plan.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    r.git(&[
        "worktree",
        "remove",
        "--force",
        tree.path().to_str().unwrap(),
    ]);
}
#[test]
fn duplicate_included_stage_is_rejected() {
    let mut r = Repo::new();
    r.config["includes"] = json!(["duplicate.json"]);
    r.save();
    fs::write(
        r.root().join("tools/harness/duplicate.json"),
        json!({"stages":{"build":fixture_args("pass")}}).to_string(),
    )
    .unwrap();
    assert_eq!(r.call(&["plan"]).status.code(), Some(2));
}

#[cfg(unix)]
#[test]
fn launcher_detects_nested_rust_source_edits() {
    use std::{os::unix::fs::PermissionsExt, time::SystemTime};
    let r = Repo::new();
    let launcher = r.root().join("tools/harness.sh");
    fs::write(&launcher, include_str!("../../harness.sh")).unwrap();
    let sources = r
        .root()
        .join("tools/harness-cli/crates/harness-cli/src/task");
    let binary = r.root().join("tools/harness-cli/target/release/harness");
    fs::create_dir_all(&sources).unwrap();
    fs::create_dir_all(binary.parent().unwrap()).unwrap();
    fs::write(&binary, "#!/usr/bin/env bash\nprintf 'fixture binary\\n'\n").unwrap();
    fs::set_permissions(&binary, fs::Permissions::from_mode(0o755)).unwrap();
    let manifest = r.root().join("tools/harness/Cargo.toml");
    let lockfile = r.root().join("tools/harness/Cargo.lock");
    let top = r
        .root()
        .join("tools/harness-cli/crates/harness-cli/src/main.rs");
    let nested = sources.join("plan.rs");
    for path in [&manifest, &lockfile, &top, &nested] {
        fs::write(path, "fixture\n").unwrap();
    }
    let earlier = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000_000);
    let built = earlier + Duration::from_secs(10);
    let edited = built + Duration::from_secs(10);
    let stamp = |path: &Path, time| {
        fs::OpenOptions::new()
            .write(true)
            .open(path)
            .unwrap()
            .set_times(fs::FileTimes::new().set_modified(time))
            .unwrap();
    };
    for path in [&manifest, &lockfile, &top, &nested] {
        stamp(path, earlier);
    }
    stamp(&binary, built);
    let call = |args: &[&str]| {
        Command::new("bash")
            .arg(&launcher)
            .args(args)
            .env_remove("HARNESS_BIN")
            .env_remove("HARNESS_STALE_OK")
            .env_remove("HARNESS_AUTO_BOOTSTRAP")
            .env_remove("HARNESS_CONFIG")
            .output()
            .unwrap()
    };
    assert!(String::from_utf8_lossy(&call(&["version"]).stdout).contains("fixture binary"));
    stamp(&nested, edited);
    let out = call(&["verify"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("bootstrap"));
    let hook = call(&["hook", "stop"]);
    assert!(hook.status.success());
    let feedback: Value = serde_json::from_slice(&hook.stdout).unwrap();
    assert!(feedback["hookSpecificOutput"].is_null());
    assert!(feedback["systemMessage"]
        .as_str()
        .unwrap()
        .contains("stale"));
    stamp(&nested, earlier);
    stamp(&top, edited);
    assert_eq!(call(&["verify"]).status.code(), Some(2));
}

#[test]
fn fast_workers_cannot_bypass_functional_source_routes() {
    let mut r = Repo::new();
    let policy: Value = serde_json::from_str(include_str!("../harness.json")).unwrap();
    r.config["hooks"] = policy["hooks"].clone();
    // The contract gate has its own tests; these tests cover route and shell rules.
    r.config["hooks"]
        .as_object_mut()
        .unwrap()
        .remove("contract_gate");
    r.save();
    for role in ["mechanical-editor", "repo-investigator"] {
        for path in [
            "src/core/change.c",
            "include/pubnub/client.h",
            "examples/demo.cpp",
            "tests/core/probe.c",
            "cmake/options.cmake",
            "CMakeLists.txt",
            "Makefile",
        ] {
            let output = r.hook("pre-tool", &json!({"tool_name":"Edit","tool_input":{"file_path":r.root().join(path)},"agent_type":role}));
            assert!(output.status.success());
            let feedback: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(
                feedback["hookSpecificOutput"]["permissionDecision"], "deny",
                "{role}: {path}"
            );
        }
    }
    let allowed = r.hook("pre-tool", &json!({"tool_name":"Edit","tool_input":{"file_path":r.root().join("docs/guide.md")},"agent_type":"mechanical-editor"}));
    assert!(allowed.status.success());
    assert!(allowed.stdout.is_empty());
    let architect = r.hook("pre-tool", &json!({"tool_name":"Edit","tool_input":{"file_path":r.root().join("examples/demo.cpp")},"agent_type":"main-codegen-architect"}));
    assert!(architect.status.success());
    assert!(architect.stdout.is_empty());
}

#[test]
fn raw_build_tools_are_denied_for_every_role_and_cli_routes_pass() {
    let mut r = Repo::new();
    let policy: Value = serde_json::from_str(include_str!("../harness.json")).unwrap();
    r.config["hooks"] = policy["hooks"].clone();
    r.save();
    fs::write(r.root().join("a.txt"), "one\n").unwrap();
    r.git(&["add", "a.txt"]);
    let rec = r.call(&["commit-selection", "record"]);
    assert_eq!(
        rec.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&rec.stderr)
    );
    let ask = |role: &str, command: &str| -> Value {
        let mut input = json!({"tool_name":"Bash","tool_input":{"command":command}});
        if !role.is_empty() {
            input["agent_type"] = json!(role);
        }
        let output = r.hook("pre-tool", &input);
        assert!(output.status.success(), "{command}");
        if output.stdout.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&output.stdout).unwrap()
        }
    };
    for role in [
        "",
        "main-codegen-architect",
        "noncode-editor",
        "mechanical-editor",
        "repo-investigator",
    ] {
        for (command, cli) in [
            (
                "cmake --preset dev -B /tmp/pn-cpp-on -DPUBNUB_ENABLE_CPP_WRAPPER=ON",
                "verify --profile",
            ),
            ("cd build && ctest -R cpp", "verify --profile"),
            ("env FOO=1 cmake --build build", "verify --profile"),
            ("/opt/homebrew/bin/cmake --build build", "verify --profile"),
            ("ninja -C build", "verify --profile"),
            ("gersemi --check CMakeLists.txt", "check cmake-format"),
            ("clang-format -i src/a.c", "check format"),
            ("clang-tidy-22 -p build a.c", "verify --profile"),
            ("run-clang-tidy -p build", "verify --profile"),
            ("cargo fmt --all", "check rustfmt"),
            ("cargo test --release", "verify --profile harness --detach"),
            ("prettier --write docs/a.md", "check markdown"),
        ] {
            let feedback = ask(role, command);
            assert_eq!(
                feedback["hookSpecificOutput"]["permissionDecision"], "deny",
                "{role}: {command}"
            );
            let reason = feedback["hookSpecificOutput"]["permissionDecisionReason"]
                .as_str()
                .unwrap();
            assert!(reason.contains(cli), "{command}: {reason}");
        }
        for command in [
            "bash tools/harness.sh verify --profile cpp --tests cpp_foo",
            "bash tools/clang-format.sh --dry-run src/a.c",
            "cmake --version",
            "cmake -E copy a b",
            "cmake --system-information",
            "ctest --help",
            "cargo --version",
            "prettier --version",
            "prettier --help",
            "git commit -m 'mention cmake --build and ctest'",
            "echo gersemi clang-format",
        ] {
            assert!(ask(role, command).is_null(), "{role}: {command}");
        }
    }
}

#[test]
fn every_sdk_profile_declares_run_mode_and_only_edit_and_commit_run_in_the_foreground() {
    let policy: Value = serde_json::from_str(include_str!("../harness.json")).unwrap();
    let profiles = policy["profiles"].as_object().unwrap();
    assert!(!profiles.is_empty());
    for (name, profile) in profiles {
        let expected = if matches!(name.as_str(), "edit" | "commit") {
            "foreground"
        } else {
            "detach"
        };
        assert_eq!(profile["run_mode"], expected, "profile {name}");
    }
}

/// Run `doctor --tools --json` with a controlled PATH and optional `HARNESS_PRETTIER`, and return
/// the `prettier 3.6.2` tool entry.
#[cfg(unix)]
fn prettier_tool_entry(r: &Repo, path: &str, explicit: Option<&Path>) -> Value {
    let mut command = Command::new(BIN);
    command
        .env_remove("HARNESS_LAUNCHER")
        .env_remove("HARNESS_TASK_JOB_ID")
        .env_remove("HARNESS_CONFIG")
        .env_remove("HARNESS_PRETTIER")
        .arg("--root")
        .arg(r.root())
        .args(["doctor", "--tools", "--json"])
        .env("PATH", path)
        .env("HARNESS_CLANG_TIDY", "/nonexistent/clang-tidy");
    if let Some(program) = explicit {
        command.env("HARNESS_PRETTIER", program);
    }
    let out = command.output().unwrap();
    let data = json_out(&out);
    assert_eq!(data["kind"], "repository_prerequisites");
    data["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|tool| tool["name"] == "prettier 3.6.2")
        .unwrap_or_else(|| panic!("doctor --tools lists prettier: {data}"))
        .clone()
}

#[cfg(unix)]
#[test]
fn doctor_tools_reports_the_pinned_prettier_missing_or_found() {
    let r = Repo::new();
    // PATH holds only git and bash, so a prettier on the host never changes the result.
    let isolated = r.root().join("isolated-bin");
    fs::create_dir_all(&isolated).unwrap();
    for tool in ["git", "bash"] {
        let found = std::env::split_paths(&std::env::var_os("PATH").unwrap())
            .map(|d| d.join(tool))
            .find(|p| p.is_file())
            .unwrap_or_else(|| panic!("{tool} on PATH"));
        std::os::unix::fs::symlink(found, isolated.join(tool)).unwrap();
    }
    let path = isolated.display().to_string();

    let missing = prettier_tool_entry(&r, &path, None);
    assert_eq!(missing["ready"], false);
    assert!(
        missing["detail"]
            .as_str()
            .unwrap()
            .contains("[prettier-missing]"),
        "{missing}"
    );

    let explicit = r.root().join("fake/explicit-prettier");
    write_exec(&explicit, "#!/bin/sh\necho 3.6.2\n");
    let found = prettier_tool_entry(&r, &path, Some(&explicit));
    assert_eq!(found["ready"], true, "{found}");
    assert!(found["detail"]
        .as_str()
        .unwrap()
        .contains("found via HARNESS_PRETTIER"));

    let wrong = r.root().join("fake/wrong-prettier");
    write_exec(&wrong, "#!/bin/sh\necho 3.0.0\n");
    let mismatched = prettier_tool_entry(&r, &path, Some(&wrong));
    assert_eq!(mismatched["ready"], false);
    assert!(mismatched["detail"]
        .as_str()
        .unwrap()
        .contains("[prettier-version]"));

    write_exec(&isolated.join("prettier"), "#!/bin/sh\necho 3.6.2\n");
    let on_path = prettier_tool_entry(&r, &path, None);
    assert_eq!(on_path["ready"], true, "{on_path}");
    assert!(on_path["detail"]
        .as_str()
        .unwrap()
        .contains("found via PATH"));
}

#[test]
fn focused_test_filter_requires_a_ctest_stage() {
    let r = Repo::new();
    let output = r.call(&["verify", "--tests", "cpp"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("--tests"));
    let help = r.call(&["--help"]);
    assert!(String::from_utf8_lossy(&help.stdout).contains("--tests REGEX"));
}

#[test]
fn self_check_requires_declared_repository_hook_tools() {
    let mut r = Repo::new();
    fs::create_dir_all(r.root().join(".claude")).unwrap();
    fs::write(
        r.root().join(".claude/settings.json"),
        include_str!("../../../.claude/settings.json"),
    )
    .unwrap();
    fs::write(r.root().join("tools/harness.sh"), "fixture launcher\n").unwrap();
    assert!(r.call(&["self-check"]).status.success());
    r.config["hooks"]["require_tools"] = json!(["harness_fixture_missing_hook_tool_04e7"]);
    r.save();
    let output = r.call(&["self-check"]);
    assert_eq!(output.status.code(), Some(1));
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        result["required_hook_tools"]["harness_fixture_missing_hook_tool_04e7"],
        false
    );
}

#[test]
fn configured_fast_and_readonly_roles_keep_their_boundaries() {
    // Deliberately require single-line frontmatter for these configuration contracts.
    // This is a policy regression check, not a general YAML parser or live agent test.
    fn frontmatter(text: &str) -> &str {
        let (opening, rest) = text.split_once('\n').unwrap();
        assert_eq!(opening.trim_end_matches('\r'), "---");
        rest.split("\n---").next().unwrap()
    }
    fn line(text: &str, expected: &str) {
        assert!(
            frontmatter(text).lines().any(|actual| actual == expected),
            "missing {expected}"
        );
    }
    let investigator = include_str!("../../../.claude/agents/repo-investigator.md");
    let mechanical = include_str!("../../../.claude/agents/mechanical-editor.md");
    let embedded = include_str!("../../../.claude/agents/embedded-arch-reviewer.md");
    let contract = include_str!("../../../.claude/agents/sdk-contract-reviewer.md");
    for text in [investigator, mechanical] {
        line(text, "model: haiku");
        assert!(!frontmatter(text)
            .lines()
            .any(|value| value.starts_with("memory:")));
    }
    for text in [investigator, embedded, contract] {
        line(text, "tools: Read, Grep, Glob");
        line(text, "disallowedTools: Write, Edit, Bash");
        assert!(!frontmatter(text)
            .lines()
            .any(|value| value.starts_with("memory:")));
    }
    line(&investigator.replace('\n', "\r\n"), "model: haiku");
    line(mechanical, "tools: Read, Grep, Glob, Edit, Write");
    line(mechanical, "disallowedTools: Bash, Agent");
    let settings: Value =
        serde_json::from_str(include_str!("../../../.claude/settings.json")).unwrap();
    assert_eq!(settings["env"]["CLAUDE_CODE_FORK_SUBAGENT"], "0");
}

#[test]
fn project_documentation_links_have_real_targets() {
    // Check this repository's inline-link convention; this is not a complete Markdown parser.
    let root = sdk_root();
    let links = regex::Regex::new(r"\[[^\]]*\]\(([^)]+)\)").unwrap();
    let scheme = regex::Regex::new(r"^[A-Za-z][A-Za-z0-9+.-]*:").unwrap();
    let mut pending = vec![
        root.join("docs"),
        root.join(".claude/skills"),
        root.join("tools/harness"),
        root.join("tools/harness-cli"),
    ];
    let mut count = 0;
    while let Some(path) = pending.pop() {
        if path.is_dir() {
            if matches!(
                path.file_name().and_then(|n| n.to_str()),
                Some("target" | "reports")
            ) {
                continue;
            }
            pending.extend(
                fs::read_dir(path)
                    .unwrap()
                    .map(|entry| entry.unwrap().path()),
            );
            continue;
        }
        if path.extension().and_then(|value| value.to_str()) != Some("md") {
            continue;
        }
        let mut fence: Option<&str> = None;
        let text = fs::read_to_string(&path).unwrap();
        for line in text.lines() {
            let start = line.trim_start();
            if let Some(marker) = ["```", "~~~"]
                .into_iter()
                .find(|marker| start.starts_with(marker))
            {
                if fence == Some(marker) {
                    fence = None;
                } else if fence.is_none() {
                    fence = Some(marker);
                }
                continue;
            }
            if fence.is_some() {
                continue;
            }
            for captures in links.captures_iter(line) {
                let target = captures[1].split('#').next().unwrap().trim();
                if target.is_empty() || scheme.is_match(target) {
                    continue;
                }
                assert!(
                    path.parent().unwrap().join(target).exists(),
                    "{} references missing {target}",
                    path.display()
                );
                count += 1;
            }
        }
    }
    assert!(count > 0, "documentation check must inspect actual links");
}

#[test]
fn stop_is_scoped_to_the_current_turn_and_sdk_inputs() {
    let mut r = Repo::new();
    r.config["hooks"]["require_task"] = json!(true);
    r.save();
    fs::create_dir_all(r.root().join("src")).unwrap();
    let source = r.root().join("src/change.c");
    fs::write(&source, "int existing_change;\n").unwrap();
    // A pre-existing incomplete task and dirty tree do not turn a commit draft into coding.
    fs::create_dir_all(r.root().join(".git/harness")).unwrap();
    fs::write(r.root().join(".git/harness/active-task.json"), "{}").unwrap();
    let data = json!({"session_id":"turn-scope","stop_hook_active":false});
    assert!(r.hook("prompt-start", &data).status.success());
    assert!(r.hook("stop", &data).stdout.is_empty());
    assert!(!r.call(&["complete"]).status.success());
    fs::create_dir_all(r.root().join("docs")).unwrap();
    fs::write(r.root().join("docs/change.md"), "Documentation only\n").unwrap();
    assert!(r.hook("stop", &data).stdout.is_empty());
    // A shell edit is detected without relying on Edit/Write hook attribution.
    fs::write(&source, "int new_implementation;\n").unwrap();
    let out = r.hook("stop", &data);
    assert_eq!(
        serde_json::from_slice::<Value>(&out.stdout).unwrap()["decision"],
        "block"
    );
    assert!(r.hook("session-start", &data).status.success());
    // One reminder per turn, even if source keeps changing during continuation.
    fs::write(&source, "int another_change;\n").unwrap();
    assert!(r.hook("stop", &data).stdout.is_empty());
    // An unrelated next prompt is read-only despite earlier implementation changes.
    assert!(r.hook("prompt-start", &data).status.success());
    assert!(r.hook("stop", &data).stdout.is_empty());
    assert!(!r.call(&["complete"]).status.success());
}

#[test]
fn stop_continuation_guard_precedes_source_inspection() {
    let r = Repo::new();
    fs::remove_dir_all(r.root().join(".git")).unwrap();
    let out = r.hook("stop", &json!({"stop_hook_active":true}));
    assert!(out.status.success());
    assert!(out.stdout.is_empty());
}

#[cfg(unix)]
#[test]
fn launcher_unavailable_stop_never_requests_continuation() {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    let r = Repo::new();
    let launcher = r.root().join("tools/harness.sh");
    fs::write(&launcher, include_str!("../../harness.sh")).unwrap();
    let invoke = |payload: &Value, binary: Option<&Path>| {
        let mut cmd = Command::new("bash");
        cmd.arg(&launcher)
            .args(["hook", "stop"])
            .env_remove("HARNESS_BIN")
            .env_remove("HARNESS_STALE_OK")
            .env_remove("HARNESS_AUTO_BOOTSTRAP");
        if let Some(binary) = binary {
            cmd.env("HARNESS_BIN", binary);
        }
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(payload.to_string().as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    };
    for active in [false, true] {
        // Replaying the historical failure nine times must never ask Claude to continue.
        for _ in 0..9 {
            let out = invoke(
                &json!({"session_id":"readonly","stop_hook_active":active}),
                None,
            );
            assert!(out.status.success());
            let feedback: Value = serde_json::from_slice(&out.stdout).unwrap();
            assert!(feedback["decision"].is_null());
            assert!(feedback["hookSpecificOutput"].is_null());
            assert!(feedback["systemMessage"].is_string());
        }
    }
    let broken = r.root().join("cannot-start");
    fs::write(&broken, "#!/does/not/exist\n").unwrap();
    fs::set_permissions(&broken, fs::Permissions::from_mode(0o755)).unwrap();
    let out = invoke(&json!({"stop_hook_active":true}), Some(&broken));
    assert!(out.status.success());
    assert!(serde_json::from_slice::<Value>(&out.stdout).unwrap()["hookSpecificOutput"].is_null());
    // A runnable adapter failure must be passive too.
    fs::write(&broken, "#!/usr/bin/env bash\nexit 2\n").unwrap();
    let out = invoke(&json!({}), Some(&broken));
    assert!(out.status.success());
    assert!(serde_json::from_slice::<Value>(&out.stdout).unwrap()["systemMessage"].is_string());
    // A fresh real binary receives the original stdin without a shell JSON parser.
    let out = invoke(&json!({"stop_hook_active":true}), Some(Path::new(BIN)));
    assert!(out.status.success());
    assert!(out.stdout.is_empty());
    let out = Command::new("bash")
        .arg(&launcher)
        .arg("version")
        .env_remove("HARNESS_BIN")
        .env_remove("HARNESS_STALE_OK")
        .env_remove("HARNESS_AUTO_BOOTSTRAP")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn required_missing_policy_stop_is_passive_and_explicit_checks_fail() {
    let r = Repo::new();
    fs::remove_file(r.root().join("tools/harness/harness.json")).unwrap();
    let out = Command::new(BIN)
        .env_remove("HARNESS_LAUNCHER")
        .env_remove("HARNESS_TASK_JOB_ID")
        .env_remove("HARNESS_CONFIG")
        .arg("--root")
        .arg(r.root())
        .args(["hook", "stop"])
        .env("HARNESS_REQUIRED", "1")
        .output()
        .unwrap();
    assert!(out.status.success());
    let feedback: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(feedback["systemMessage"].is_string());
    assert!(feedback["hookSpecificOutput"].is_null());
    assert_eq!(r.call(&["complete"]).status.code(), Some(2));
}

#[test]
fn stop_adapter_errors_do_not_block_direct_binary_hooks() {
    let r = Repo::new();
    fs::write(r.root().join("tools/harness/harness.json"), "malformed").unwrap();
    let out = r.hook("stop", &json!({"stop_hook_active":true}));
    assert!(out.status.success());
    assert!(serde_json::from_slice::<Value>(&out.stdout).unwrap()["systemMessage"].is_string());
    assert_eq!(r.call(&["complete"]).status.code(), Some(2));
}

#[test]
fn prompt_checkpoint_is_registered_and_discoverable() {
    let r = Repo::new();
    fs::create_dir_all(r.root().join(".claude")).unwrap();
    fs::write(
        r.root().join(".claude/settings.json"),
        include_str!("../../../.claude/settings.json"),
    )
    .unwrap();
    fs::write(r.root().join("tools/harness.sh"), "launcher").unwrap();
    assert!(r
        .hook(
            "prompt-start",
            &json!({"session_id":"probe","prompt":"must not be recorded"})
        )
        .status
        .success());
    let out = r.call(&["self-check"]);
    let status: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(status["hooks"]["UserPromptSubmit"]["configured"], true);
    assert_eq!(status["hooks"]["UserPromptSubmit"]["observed"], true);
    let sessions = fs::read_dir(r.root().join(".git/harness/sessions")).unwrap();
    for p in sessions {
        assert!(!fs::read_to_string(p.unwrap().path())
            .unwrap()
            .contains("must not be recorded"));
    }
}

#[test]
fn session_restart_keeps_in_progress_turn_baseline() {
    let r = Repo::new();
    let data = json!({"session_id":"compaction"});
    assert!(r.hook("prompt-start", &data).status.success());
    fs::write(r.root().join("changed.c"), "int changed;\n").unwrap();
    assert!(r.hook("session-start", &data).status.success());
    let out = r.hook("stop", &data);
    assert_eq!(
        serde_json::from_slice::<Value>(&out.stdout).unwrap()["decision"],
        "block"
    );
}

#[cfg(unix)]
#[test]
fn hook_routes_alias_paths_and_snapshots_canonical_sources() {
    use std::os::unix::fs::symlink;
    let r = Repo::new();
    let alias_dir = tempfile::tempdir().unwrap();
    let alias = alias_dir.path().join("checkout");
    symlink(r.root(), &alias).unwrap();
    fs::create_dir_all(r.root().join("src")).unwrap();
    fs::write(r.root().join("src/a.c"), "int original;\n").unwrap();
    for file in [alias.join("src/a.c"), alias.join("src/new/deep.c")] {
        let out = r.hook(
            "pre-tool",
            &json!({"tool_name":"Edit","tool_input":{"file_path":file}}),
        );
        assert!(out.status.success());
        let value: Value =
            serde_json::from_slice(&out.stdout).expect("protected alias must emit a decision");
        assert_eq!(value["hookSpecificOutput"]["permissionDecision"], "deny");
    }
    let out = r.hook("pre-tool", &json!({"session_id":"alias","agent_id":"editor","agent_type":"noncode-editor","tool_name":"Edit","tool_input":{"file_path":alias.join("src/a.c")}}));
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("baseline directory"));
    // A path through an unrelated directory remains outside repository routing.
    let out = r.hook(
        "pre-tool",
        &json!({"tool_name":"Edit","tool_input":{"file_path":alias_dir.path().join("outside.c")}}),
    );
    assert!(out.status.success());
    assert!(out.stdout.is_empty());
}

#[test]
fn harness_controls_are_separate_from_sdk_implementation_paths() {
    let mut r = Repo::new();
    let policy: Value = serde_json::from_str(include_str!("../harness.json")).unwrap();
    r.config["hooks"] = policy["hooks"].clone();
    r.save();
    for role in ["mechanical-editor", "noncode-editor", "repo-investigator"] {
        for file in [
            ".claude/settings.json",
            "tools/harness/harness.json",
            "tools/harness-cli/crates/harness-cli/src/hooks.rs",
            "CLAUDE.md",
        ] {
            let out = r.hook("pre-tool", &json!({"tool_name":"Edit","agent_type":role,"tool_input":{"file_path":r.root().join(file)}}));
            assert_eq!(
                serde_json::from_slice::<Value>(&out.stdout).unwrap()["hookSpecificOutput"]
                    ["permissionDecision"],
                "deny",
                "{role}: {file}"
            );
        }
    }
    let out = r.hook("pre-tool", &json!({"tool_name":"Edit","tool_input":{"file_path":r.root().join("tools/harness/harness.json")}}));
    assert!(out.status.success());
    assert!(out.stdout.is_empty());
    let out = r.hook("pre-tool", &json!({"tool_name":"Edit","tool_input":{"file_path":r.root().join(".git/hooks/pre-commit")}}));
    assert_eq!(
        serde_json::from_slice::<Value>(&out.stdout).unwrap()["hookSpecificOutput"]
            ["permissionDecision"],
        "deny"
    );
}

#[test]
fn pre_tool_allows_edit_of_git_dir_task_drafts_only() {
    let mut r = Repo::new();
    let policy: Value = serde_json::from_str(include_str!("../harness.json")).unwrap();
    r.config["hooks"] = policy["hooks"].clone();
    r.save();
    fs::create_dir_all(r.root().join(".git/harness/tasks")).unwrap();
    let decision = |role: &str, tool: &str, path: PathBuf| -> String {
        let out = r.hook(
            "pre-tool",
            &json!({"tool_name":tool,"agent_type":role,"tool_input":{"file_path":path}}),
        );
        assert!(out.status.success());
        if out.stdout.is_empty() {
            return "allow".into();
        }
        serde_json::from_slice::<Value>(&out.stdout).unwrap()["hookSpecificOutput"]
            ["permissionDecision"]
            .as_str()
            .unwrap_or("allow")
            .to_owned()
    };
    let draft = r.root().join(".git/harness/tasks/T-1/spec.md");
    // The coordinator (no role) and the task editing roles write drafts, with either edit tool.
    for role in ["", "main-codegen-architect", "noncode-editor"] {
        for tool in ["Edit", "Write"] {
            assert_eq!(
                decision(role, tool, draft.clone()),
                "allow",
                "{role} {tool}"
            );
        }
    }
    // Every other role is refused, drafts included.
    for role in [
        "mechanical-editor",
        "repo-investigator",
        "sdk-contract-reviewer",
    ] {
        assert_eq!(decision(role, "Edit", draft.clone()), "deny", "{role}");
    }
    // Every other Git path stays denied for every role, including paths that climb out of drafts.
    for role in ["", "main-codegen-architect"] {
        for other in [
            ".git/config",
            ".git/hooks/pre-commit",
            ".git/harness/active-task.json",
            ".git/harness/tasks",
            ".git/harness/tasks/../../config",
            ".git/harness/tasksx/T-1/spec.md",
        ] {
            assert_eq!(
                decision(role, "Edit", r.root().join(other)),
                "deny",
                "{role}: {other}"
            );
        }
    }
}

#[test]
fn shell_guard_checks_commands_not_commit_message_substrings() {
    let mut r = Repo::new();
    let policy: Value = serde_json::from_str(include_str!("../harness.json")).unwrap();
    r.config["hooks"] = policy["hooks"].clone();
    r.save();
    fs::create_dir_all(r.root().join("src")).unwrap();
    for command in [
        "git push origin +master",
        "git push --repo=origin HEAD:main",
        "git push --repo origin HEAD:master",
        "git push -uf origin feature",
        "git push origin :master",
        "git commit -nm bypass",
        "git -c core.hooksPath=/dev/null commit",
        "HUSKY=0 git commit -m bypass",
        "sed -i '' src/change.c",
        "printf ok>src/change.c",
        "tee src/change.c",
        "rm -rf src",
        "cp other src/",
        "cd src && tee change.c",
        "cp a .git/hooks/pre-commit",
    ] {
        let out = r.hook(
            "pre-tool",
            &json!({"tool_name":"Bash","tool_input":{"command":command}}),
        );
        assert!(
            out.status.success(),
            "{command}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&out.stdout).unwrap()["hookSpecificOutput"]
                ["permissionDecision"],
            "deny",
            "{command}"
        );
    }
    let denied = r.hook(
        "pre-tool",
        &json!({"tool_name":"Bash","tool_input":{"command":"git commit -m 'literal -n is data'"}}),
    );
    let denied: Value = serde_json::from_slice(&denied.stdout).unwrap();
    assert_eq!(
        denied["hookSpecificOutput"]["permissionDecision"], "deny",
        "{denied}"
    );
    assert!(
        denied["hookSpecificOutput"]["permissionDecisionReason"]
            .as_str()
            .unwrap_or_default()
            .contains("draft-commit-message"),
        "{denied}"
    );
    fs::write(r.root().join("a.txt"), "one\n").unwrap();
    r.git(&["add", "a.txt"]);
    let rec = r.call(&["commit-selection", "record"]);
    assert_eq!(
        rec.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&rec.stderr)
    );
    for command in [
        "git commit -m 'literal -n is data'",
        "git diff",
        "git push --force-with-lease origin feature",
        "rm -rf build/",
        "cp src/change.c /tmp/harness-copy-readonly",
        "printf '%s' 'git push origin +master'",
        "printf '>' src/change.c",
    ] {
        let out = r.hook(
            "pre-tool",
            &json!({"tool_name":"Bash","tool_input":{"command":command}}),
        );
        assert!(out.status.success());
        assert!(
            out.stdout.is_empty(),
            "{command}: {}",
            String::from_utf8_lossy(&out.stdout)
        );
    }
    let out = r.hook("pre-tool", &json!({"tool_name":"Bash","agent_type":"mechanical-editor","tool_input":{"command":"tee tools/harness/harness.json"}}));
    assert_eq!(
        serde_json::from_slice::<Value>(&out.stdout).unwrap()["hookSpecificOutput"]
            ["permissionDecision"],
        "deny"
    );
    let out = r.hook("pre-tool", &json!({"tool_name":"Bash","agent_type":"main-codegen-architect","tool_input":{"command":"tee src/change.c"}}));
    assert_eq!(
        serde_json::from_slice::<Value>(&out.stdout).unwrap()["hookSpecificOutput"]
            ["permissionDecision"],
        "deny"
    );
}

#[test]
fn shell_writes_to_sdk_sources_are_denied_for_every_role() {
    let mut r = Repo::new();
    let policy: Value = serde_json::from_str(include_str!("../harness.json")).unwrap();
    r.config["hooks"] = policy["hooks"].clone();
    // The contract gate has its own tests; these tests cover route and shell rules.
    r.config["hooks"]
        .as_object_mut()
        .unwrap()
        .remove("contract_gate");
    r.save();
    let deny_cmds = [
        "echo x >> src/change.c",
        "tee include/change.h <<'EOF'\nx\nEOF",
        "cp /tmp/new.c examples/change.c",
        "touch tests/change.c",
        "rm cmake/change.cmake",
    ];
    for role in ["", "main-codegen-architect", "mechanical-editor"] {
        for command in deny_cmds {
            let out = r.hook(
                "pre-tool",
                &json!({"tool_name":"Bash","agent_type":role,"tool_input":{"command":command}}),
            );
            let v: Value = serde_json::from_slice(&out.stdout).unwrap();
            assert_eq!(
                v["hookSpecificOutput"]["permissionDecision"], "deny",
                "{role}: {command}"
            );
            assert!(
                v["hookSpecificOutput"]["permissionDecisionReason"]
                    .as_str()
                    .unwrap()
                    .contains("denied for every role"),
                "{role}: {command}: {v}"
            );
        }
    }
    // Reads stay available, and a heredoc body naming an SDK path is data.
    for role in ["", "main-codegen-architect", "mechanical-editor"] {
        for command in [
            "cat src/change.c",
            "grep -n main include/change.h",
            "cp src/change.c /tmp/harness-copy-readonly",
            "cat > /tmp/out.txt <<'EOF'\nsee src/change.c\nEOF",
        ] {
            let out = r.hook(
                "pre-tool",
                &json!({"tool_name":"Bash","agent_type":role,"tool_input":{"command":command}}),
            );
            assert!(
                out.stdout.is_empty(),
                "{role}: {command}: {}",
                String::from_utf8_lossy(&out.stdout)
            );
        }
    }
    // Edit stays allowed for the editing role.
    let out = r.hook(
        "pre-tool",
        &json!({"tool_name":"Edit","agent_type":"main-codegen-architect","tool_input":{"file_path":r.root().join("src/change.c")}}),
    );
    assert!(
        out.stdout.is_empty(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
}

#[test]
fn shell_writes_to_control_paths_are_denied_for_every_role() {
    let mut r = Repo::new();
    let policy: Value = serde_json::from_str(include_str!("../harness.json")).unwrap();
    r.config["hooks"] = policy["hooks"].clone();
    r.save();
    let deny_cmds = [
        "echo x >> tools/harness/tests/contracts.rs",
        "cat >> tools/harness/tests/contracts.rs <<'EOF'\nfn t() {}\nEOF",
        "tee -a tools/harness/tests/contracts.rs <<'EOF'\nx\nEOF",
        "cp /tmp/new.json tools/harness/harness.json",
        "touch AGENTS.md",
    ];
    for role in ["", "main-codegen-architect", "mechanical-editor"] {
        for command in deny_cmds {
            let out = r.hook(
                "pre-tool",
                &json!({"tool_name":"Bash","agent_type":role,"tool_input":{"command":command}}),
            );
            let v: Value = serde_json::from_slice(&out.stdout).unwrap();
            assert_eq!(
                v["hookSpecificOutput"]["permissionDecision"], "deny",
                "{role}: {command}"
            );
            if role != "mechanical-editor" {
                assert!(
                    v["hookSpecificOutput"]["permissionDecisionReason"]
                        .as_str()
                        .unwrap()
                        .contains("denied for every role"),
                    "{role}: {command}: {v}"
                );
            }
        }
    }
    // Reads stay available, and a heredoc body naming a control path is data.
    for role in ["", "main-codegen-architect", "mechanical-editor"] {
        for command in [
            "cat tools/harness/harness.json",
            "grep -n hooks tools/harness/harness.json",
            "sed -n '1,5p' AGENTS.md",
            "jq .hooks tools/harness/harness.json",
            "cat > /tmp/out.txt <<'EOF'\nsee tools/harness/harness.json\nEOF",
        ] {
            let out = r.hook(
                "pre-tool",
                &json!({"tool_name":"Bash","agent_type":role,"tool_input":{"command":command}}),
            );
            assert!(
                out.stdout.is_empty(),
                "{role}: {command}: {}",
                String::from_utf8_lossy(&out.stdout)
            );
        }
    }
    // Edit stays allowed for control editing roles and denied for others.
    for tool in ["Edit"] {
        for role in ["", "main-codegen-architect"] {
            let out = r.hook(
                "pre-tool",
                &json!({"tool_name":tool,"agent_type":role,"tool_input":{"file_path":r.root().join("tools/harness/harness.json")}}),
            );
            assert!(
                out.stdout.is_empty(),
                "{tool} {role}: {}",
                String::from_utf8_lossy(&out.stdout)
            );
        }
        let out = r.hook(
            "pre-tool",
            &json!({"tool_name":tool,"agent_type":"mechanical-editor","tool_input":{"file_path":r.root().join("tools/harness/harness.json")}}),
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&out.stdout).unwrap()["hookSpecificOutput"]
                ["permissionDecision"],
            "deny",
            "{tool}"
        );
    }
}

#[test]
fn patch_and_path_restore_shell_commands_are_denied_for_every_role() {
    let mut r = Repo::new();
    let policy: Value = serde_json::from_str(include_str!("../harness.json")).unwrap();
    r.config["hooks"] = policy["hooks"].clone();
    r.save();
    let hook = |r: &Repo, role: &str, command: &str| -> Option<String> {
        let out = r.hook(
            "pre-tool",
            &json!({"tool_name":"Bash","agent_type":role,"tool_input":{"command":command}}),
        );
        if out.stdout.is_empty() {
            return None;
        }
        let v: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(
            v["hookSpecificOutput"]["permissionDecision"], "deny",
            "{role}: {command}"
        );
        Some(
            v["hookSpecificOutput"]["permissionDecisionReason"]
                .as_str()
                .unwrap()
                .to_string(),
        )
    };
    for role in ["", "main-codegen-architect"] {
        for command in [
            "git apply -p1 x.diff",
            "git am x.patch",
            "patch -p1 < x.diff",
            "git stash pop",
            "git checkout -- include/pubnub/client.h",
            "git checkout HEAD -- src/change.c",
            "git restore tools/harness/harness.json",
            "git restore --source=HEAD~1 AGENTS.md",
            "git checkout -- .",
        ] {
            let reason = hook(&r, role, command)
                .unwrap_or_else(|| panic!("{role}: {command} must be denied"));
            assert!(
                reason.contains("denied for every role"),
                "{command}: {reason}"
            );
        }
        for command in [
            "git apply --check -p1 x.diff",
            "git apply --stat x.diff",
            "git status",
            "git diff",
            "git log --oneline -3",
            "git restore --staged src/change.c",
            "git checkout -- docs/unrelated.md",
            "patch --dry-run -p1 < x.diff",
        ] {
            assert_eq!(hook(&r, role, command), None, "{role}: {command}");
        }
    }
}

#[test]
fn extra_shell_write_routes_are_denied_on_protected_paths_and_read_only_use_is_allowed() {
    let mut r = Repo::new();
    let policy: Value = serde_json::from_str(include_str!("../harness.json")).unwrap();
    r.config["hooks"] = policy["hooks"].clone();
    r.save();
    fs::create_dir_all(r.root().join("src")).unwrap();
    let denied = |r: &Repo, role: &str, command: &str| -> bool {
        let out = r.hook(
            "pre-tool",
            &json!({"tool_name":"Bash","agent_type":role,"tool_input":{"command":command}}),
        );
        !out.stdout.is_empty()
            && serde_json::from_slice::<Value>(&out.stdout).unwrap()["hookSpecificOutput"]
                ["permissionDecision"]
                == "deny"
    };
    for role in ["", "main-codegen-architect", "mechanical-editor"] {
        for command in [
            "rsync -a other/ src/",
            "ln -s a src/link",
            "tar -xf x.tar -C src",
            "tar -xf x.tar",
            "unzip x.zip -d src",
            "ed -s src/a.c",
            "vim -c 'wq' src/a.c",
            "awk -i inplace '{print}' src/a.c",
            "sed --in-place s/a/b/ src/a.c",
            "perl -0pi -e 's/a/b/' src/a.c",
            "cp -t src a.c",
            "install -t src a.c",
            "git reset --hard",
            "git clean -fd",
            "git mv src/a.c src/b.c",
            "git checkout-index -a",
            "git read-tree -u HEAD",
            "git merge other",
            "git cherry-pick abc",
            "git revert abc",
            "time rm src/a.c",
            "nice -n 5 rm src/a.c",
            "nohup tee src/a.c",
            "sudo rm src/a.c",
            "exec rm src/a.c",
            "xargs rm src/a.c",
            "find src -exec rm {} \\;",
            "find src -delete",
            "bash -c 'cat > src/a.c'",
            "sh -c \"printf x > tools/harness/harness.json\"",
            "bash -c \"bash -c 'rm src/a.c'\"",
            "rsync -a other/ tools/harness/",
        ] {
            assert!(denied(&r, role, command), "{role}: {command}");
        }
        for command in [
            "rsync --dry-run -a other/ src/",
            "rsync -an other/ src/",
            "rsync -a src/ /tmp/out/",
            "tar -tf x.tar",
            "tar -xf x.tar -C /tmp/x",
            "unzip -l x.zip",
            "unzip x.zip -d /tmp/x",
            "cp -t /tmp a b",
            "sed --in-place s/a/b/ /tmp/x",
            "git status",
            "git reset --soft HEAD~1",
            "git clean -n",
            "git mv a.txt /tmp/b.txt",
            "time ls src",
            "nice -n 5 cat src/a.c",
            "xargs echo src/a.c",
            "find src -name '*.c' -exec grep x {} \\;",
            "bash -c 'cat src/a.c'",
            "bash -c 'cat > /tmp/a.c'",
            "vim src/a.c",
        ] {
            assert!(!denied(&r, role, command), "{role}: {command}");
        }
    }
}

#[test]
fn interpreter_writes_to_inputs_are_denied_for_every_role() {
    let mut r = Repo::new();
    let policy: Value = serde_json::from_str(include_str!("../harness.json")).unwrap();
    r.config["hooks"] = policy["hooks"].clone();
    r.save();
    let write_cmd = "python3 -I - <<'E'\np='src/a.c'\nopen(p,'w').write('x')\nE";
    let deny_cmds = [
        write_cmd,
        "python3 -c \"open('src/a.c','w').write('x')\"",
        "perl -e 'open(F,\">src/a.c\"); print F 1' && echo .write(",
        "node -e \"require('fs').writeFile('include/x.h','1',()=>{})\"",
        "python3 -c \"import pathlib;pathlib.Path('tools/harness/harness.json').write_text('{}')\"",
    ];
    for role in ["", "main-codegen-architect", "mechanical-editor"] {
        for command in deny_cmds {
            let out = r.hook(
                "pre-tool",
                &json!({"tool_name":"Bash","agent_type":role,"tool_input":{"command":command}}),
            );
            assert_eq!(
                serde_json::from_slice::<Value>(&out.stdout).unwrap()["hookSpecificOutput"]
                    ["permissionDecision"],
                "deny",
                "{role}: {command}"
            );
        }
    }
    for command in [
        "python3 -c \"print(open('src/a.c').read())\"",
        "python3 tools/some_script.py src/a.c",
        "python3 -c \"open('/tmp/out.txt','w').write('x')\"",
        "python3 -I - <<'E'\nprint(len(open('src/a.c').read()))\nE",
    ] {
        let out = r.hook(
            "pre-tool",
            &json!({"tool_name":"Bash","agent_type":"main-codegen-architect","tool_input":{"command":command}}),
        );
        assert!(
            out.stdout.is_empty(),
            "{command}: {}",
            String::from_utf8_lossy(&out.stdout)
        );
    }
}

#[test]
fn edits_keep_deduplicated_backups_and_restore_applies_them() {
    let r = Repo::new();
    let file = r.root().join("src/a.c");
    fs::create_dir_all(file.parent().unwrap()).unwrap();
    fs::write(&file, "one\ntwo\n").unwrap();
    let edit = || {
        r.hook(
            "pre-tool",
            &json!({"tool_name":"Edit","agent_type":"main-codegen-architect","tool_input":{"file_path":&file}}),
        )
    };
    assert!(edit().status.success());
    assert!(edit().status.success());
    fs::write(&file, "three\n").unwrap();
    assert!(edit().status.success());
    let list = json_out(&r.call(&["restore", "src/a.c", "--list"]));
    assert_eq!(list["backups"].as_array().unwrap().len(), 2);
    assert_eq!(list["backups"][0]["lines"], 2);
    let id = list["backups"][0]["id"].as_str().unwrap().to_string();
    let out = r.call(&["restore", "src/a.c", "--apply", &id]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(fs::read_to_string(&file).unwrap(), "one\ntwo\n");
    assert!(!r
        .call(&["restore", "../outside", "--list"])
        .status
        .success());
    assert!(!r
        .call(&["restore", "src/a.c", "--apply", "path"])
        .status
        .success());
}

#[test]
fn large_deletion_is_flagged_and_shrinking_write_is_denied() {
    let r = Repo::new();
    let file = r.root().join("src/a.c");
    fs::create_dir_all(file.parent().unwrap()).unwrap();
    let body: String = (0..400).fold(String::new(), |mut output, i| {
        use std::fmt::Write as _;
        writeln!(output, "line {i}").unwrap();
        output
    });
    fs::write(&file, &body).unwrap();
    let pre = |tool: &str, content: &str| {
        r.hook(
            "pre-tool",
            &json!({"tool_name":tool,"agent_type":"main-codegen-architect","tool_input":{"file_path":&file,"content":content}}),
        )
    };
    assert!(pre("Edit", "").stdout.is_empty());
    fs::write(&file, "kept\n".repeat(10)).unwrap();
    let post = r.hook(
        "post-edit",
        &json!({"tool_name":"Edit","agent_type":"main-codegen-architect","tool_input":{"file_path":&file}}),
    );
    let text = String::from_utf8_lossy(&post.stdout).to_string();
    assert!(text.contains("shrank from 400 to 10"), "{text}");
    // A whole-file Write that drops most of an untracked (uncommitted) file is refused ...
    fs::write(&file, &body).unwrap();
    let denied = pre("Write", "x\n");
    assert_eq!(
        serde_json::from_slice::<Value>(&denied.stdout).unwrap()["hookSpecificOutput"]
            ["permissionDecision"],
        "deny"
    );
    // ... while a small reduction is allowed.
    let small: String = (0..390).fold(String::new(), |mut output, i| {
        use std::fmt::Write as _;
        writeln!(output, "line {i}").unwrap();
        output
    });
    assert!(pre("Write", &small).stdout.is_empty());
}

#[test]
fn checkpoint_captures_dirty_and_untracked_files_without_touching_the_tree() {
    let r = Repo::new();
    fs::create_dir_all(r.root().join("src")).unwrap();
    fs::write(r.root().join("src/a.c"), "committed\n").unwrap();
    r.git(&["add", "."]);
    r.git(&[
        "-c",
        "user.name=Harness Test",
        "-c",
        "user.email=harness@example.invalid",
        "commit",
        "-qm",
        "a",
    ]);
    fs::write(r.root().join("src/a.c"), "dirty\n").unwrap();
    fs::write(r.root().join("src/new.c"), "untracked\n").unwrap();
    let before = r.git(&["status", "--porcelain"]);
    let out = r.call(&["checkpoint", "--id", "t1"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report = json_out(&out);
    assert_eq!(report["ref"], "refs/harness/checkpoint/t1");
    assert_eq!(
        report["dirty_protected_files"],
        json!(["src/a.c", "src/new.c"])
    );
    assert_eq!(
        r.git(&["show", "refs/harness/checkpoint/t1:src/a.c"]),
        "dirty\n"
    );
    assert_eq!(
        r.git(&["show", "refs/harness/checkpoint/t1:src/new.c"]),
        "untracked\n"
    );
    assert_eq!(r.git(&["status", "--porcelain"]), before);
    assert!(!r.call(&["checkpoint", "--id", "bad name"]).status.success());
    fs::write(r.root().join("src/a.c"), "broken\n").unwrap();
    let out = r.call(&["restore", "src/a.c", "--checkpoint", "t1"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        fs::read_to_string(r.root().join("src/a.c")).unwrap(),
        "dirty\n"
    );
}

fn commit_src_a(r: &Repo) {
    fs::create_dir_all(r.root().join("src")).unwrap();
    fs::write(r.root().join("src/a.c"), "committed\n").unwrap();
    r.git(&["add", "."]);
    r.git(&[
        "-c",
        "user.name=Harness Test",
        "-c",
        "user.email=harness@example.invalid",
        "commit",
        "-qm",
        "a",
    ]);
}

#[test]
fn checkpoint_refuses_an_existing_name_and_keeps_the_snapshot() {
    let r = Repo::new();
    commit_src_a(&r);
    fs::write(r.root().join("src/a.c"), "first\n").unwrap();
    assert!(r.call(&["checkpoint", "--id", "t1"]).status.success());
    let before = r.git(&["rev-parse", "refs/harness/checkpoint/t1"]);
    fs::write(r.root().join("src/a.c"), "damaged\n").unwrap();
    let out = r.call(&["checkpoint", "--id", "t1", "--json"]);
    assert_eq!(out.status.code(), Some(2));
    let body = json_out(&out);
    assert_eq!(body["error"]["reason"], "checkpoint_exists");
    assert!(
        body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("checkpoint t1 exists: use a new name, or restore before re-snapshotting"),
        "{body}"
    );
    assert_eq!(
        body["error"]["next_argv"],
        json!(["checkpoint", "--id", "t1-2"])
    );
    assert_eq!(r.git(&["rev-parse", "refs/harness/checkpoint/t1"]), before);
    assert_eq!(
        r.git(&["show", "refs/harness/checkpoint/t1:src/a.c"]),
        "first\n"
    );
}

#[test]
fn checkpoint_dirty_is_read_only_and_lists_protected_files() {
    let r = Repo::new();
    commit_src_a(&r);
    fs::write(r.root().join("src/a.c"), "dirty\n").unwrap();
    let refs_before = r.git(&["for-each-ref", "refs/harness"]);
    let out = r.call(&["checkpoint", "--dirty"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(json_out(&out)["dirty_protected_files"], json!(["src/a.c"]));
    assert_eq!(r.git(&["for-each-ref", "refs/harness"]), refs_before);
    assert_eq!(refs_before, "");
}

#[test]
fn task_init_checkpoints_the_tree_and_lists_dirty_protected_files() {
    let mut r = Repo::new();
    r.config["task_types"] = json!({"sdk":{"required_decisions":[],"fixed_decisions":{},"required_coverage":[],"required_reviews":["review-scope-a"]}});
    r.save();
    fs::create_dir_all(r.root().join("src")).unwrap();
    fs::write(r.root().join("src/dirty.c"), "x\n").unwrap();
    // The dirty file is the point of this test: adopt it as the task's own change.
    let out = r.call(&[
        "task-init",
        "--kind",
        "sdk",
        "--id",
        "T-9",
        "--preexisting",
        "adopt",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report = json_out(&out);
    assert_eq!(report["checkpoint"]["ref"], "refs/harness/checkpoint/T-9");
    assert_eq!(
        report["checkpoint"]["dirty_protected_files"],
        json!(["src/dirty.c"])
    );
    r.git(&["rev-parse", "--verify", "refs/harness/checkpoint/T-9"]);
}

#[test]
fn implicit_protected_branch_push_is_denied() {
    let r = Repo::new();
    r.git(&["branch", "-M", "main"]);
    let out = r.hook(
        "pre-tool",
        &json!({"tool_name":"Bash","tool_input":{"command":"git push origin"}}),
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&out.stdout).unwrap()["hookSpecificOutput"]
            ["permissionDecision"],
        "deny"
    );
}

#[test]
fn role_diagnostics_are_claims_and_local_permissions_are_only_counted() {
    let mut r = Repo::new();
    r.config["hooks"]["known_roles"] = json!(["mechanical-editor"]);
    r.save();
    fs::create_dir_all(r.root().join(".claude")).unwrap();
    let private = r.root().join(".claude/settings.local.json");
    let original =
        r#"{"permissions":{"allow":["Bash(git *)","Bash(rm *)","Bash(cmake --version)"]}}"#;
    fs::write(&private, original).unwrap();
    assert!(r
        .hook(
            "pre-tool",
            &json!({"tool_name":"Read","agent_type":"mechanical-editor"})
        )
        .status
        .success());
    let out = r.call(&["self-check"]);
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["broad_local_bash_allow_count"], 2);
    assert!(v["reported_roles"]
        .as_array()
        .unwrap()
        .contains(&json!("mechanical-editor")));
    assert_eq!(fs::read_to_string(private).unwrap(), original);
}

#[cfg(unix)]
#[test]
fn unavailable_launcher_denies_edits_but_allows_readonly_requests() {
    use std::io::Write;
    if Command::new("jq").arg("--version").output().is_err() {
        return;
    }
    let r = Repo::new();
    let launcher = r.root().join("tools/harness.sh");
    fs::write(&launcher, include_str!("../../harness.sh")).unwrap();
    for tool in ["Edit", "Write", "Read"] {
        let mut cmd = Command::new("bash")
            .arg(&launcher)
            .args(["hook", "pre-tool"])
            .env_remove("HARNESS_BIN")
            .env_remove("HARNESS_STALE_OK")
            .env_remove("HARNESS_AUTO_BOOTSTRAP")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        cmd.stdin
            .take()
            .unwrap()
            .write_all(json!({"tool_name":tool}).to_string().as_bytes())
            .unwrap();
        let out = cmd.wait_with_output().unwrap();
        assert!(out.status.success());
        let v: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(
            v["hookSpecificOutput"]["permissionDecision"] == "deny",
            tool != "Read"
        );
    }
}

#[test]
fn scoped_rules_keep_their_engineering_references_resolvable() {
    let root = sdk_root();
    let references = regex::Regex::new(r"`(docs/[^`]+\.md)`").unwrap();
    for entry in fs::read_dir(root.join(".claude/rules")).unwrap() {
        let file = entry.unwrap().path();
        if file.extension().and_then(|s| s.to_str()) != Some("md") {
            continue;
        }
        for reference in references.captures_iter(&fs::read_to_string(&file).unwrap()) {
            assert!(
                root.join(&reference[1]).is_file(),
                "{}: {}",
                file.display(),
                &reference[1]
            );
        }
    }
}

#[cfg(unix)]
#[test]
fn sensitive_shell_guard_rejects_keys_metadata_and_bad_input() {
    use std::io::Write;
    if Command::new("jq").arg("--version").output().is_err() {
        return;
    }
    let r = Repo::new();
    let script = r.root().join("guard.sh");
    fs::write(
        &script,
        include_str!("../../../.claude/hooks/protect-files.sh"),
    )
    .unwrap();
    for (input, code) in [
        (
            json!({"tool_input":{"file_path":"docs/guide.md"}}).to_string(),
            0,
        ),
        (json!({"tool_input":{"file_path":"id_rsa"}}).to_string(), 2),
        (
            json!({"tool_input":{"file_path":"/repo/certs/root.pem"}}).to_string(),
            2,
        ),
        (
            json!({"tool_input":{"file_path":".git/hooks/pre-commit"}}).to_string(),
            2,
        ),
        ("bad input".to_string(), 2),
    ] {
        let mut p = Command::new("bash")
            .arg(&script)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        p.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
        assert_eq!(p.wait_with_output().unwrap().status.code(), Some(code));
    }
}

#[test]
fn git_push_head_uses_symbolic_branch_and_explicit_destinations_win() {
    let r = Repo::new();
    let decide = |command: &str| {
        let out = r.hook(
            "pre-tool",
            &json!({"tool_name":"Bash","tool_input":{"command":command}}),
        );
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        if out.stdout.is_empty() {
            return false;
        }
        serde_json::from_slice::<Value>(&out.stdout).unwrap()["hookSpecificOutput"]
            ["permissionDecision"]
            == "deny"
    };
    for branch in ["main", "master"] {
        r.git(&["branch", "-M", branch]);
        for command in [
            "git push origin HEAD",
            "git push origin @",
            "git push origin HEAD:master",
            "git push origin :main",
            "git push origin",
            "git -C /tmp push origin HEAD",
        ] {
            assert!(decide(command), "{branch}: {command}");
        }
        assert!(!decide("git push origin HEAD:feature"));
    }
    r.git(&["branch", "-M", "feature"]);
    assert!(!decide("git push origin HEAD"));
    assert!(!decide("git push origin feature"));
    assert!(!decide("git push origin HEAD:feature"));
    assert!(decide("git -C /tmp push origin HEAD"));
    assert!(decide("git push origin"));
    // Repository configuration can map an implicit push somewhere unexpected.
    r.git(&["config", "remote.origin.push", "HEAD:master"]);
    assert!(decide("git push origin"));
    assert!(!decide("git push origin HEAD:feature"));
    r.git(&["checkout", "--detach"]);
    assert!(decide("git push origin HEAD"));
    assert!(!decide("git push origin HEAD:feature"));
}

#[cfg(unix)]
#[test]
fn stale_launcher_keeps_installed_guards_but_refuses_completion_evidence() {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    let mut r = Repo::new();
    let policy: Value = serde_json::from_str(include_str!("../harness.json")).unwrap();
    r.config["hooks"] = policy["hooks"].clone();
    r.save();
    let launcher = r.root().join("tools/harness.sh");
    fs::write(&launcher, include_str!("../../harness.sh")).unwrap();
    let binary = r.root().join("tools/harness-cli/target/release/harness");
    fs::create_dir_all(binary.parent().unwrap()).unwrap();
    fs::copy(BIN, &binary).unwrap();
    fs::set_permissions(&binary, fs::Permissions::from_mode(0o755)).unwrap();
    let source = r
        .root()
        .join("tools/harness-cli/crates/harness-cli/src/new.rs");
    fs::create_dir_all(source.parent().unwrap()).unwrap();
    fs::write(&source, "// first edit\n").unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(&source)
        .unwrap()
        .set_times(
            fs::FileTimes::new()
                .set_modified(std::time::SystemTime::now() + Duration::from_secs(10)),
        )
        .unwrap();
    let invoke = |args: &[&str], input: &Value| {
        let mut child = Command::new("bash")
            .arg(&launcher)
            .args(args)
            .env_remove("HARNESS_BIN")
            .env_remove("HARNESS_STALE_OK")
            .env_remove("HARNESS_AUTO_BOOTSTRAP")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.to_string().as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    };
    for path in [
        "tools/harness-cli/crates/harness-cli/src/new.rs",
        "docs/guide.md",
    ] {
        let out = invoke(
            &["hook", "pre-tool"],
            &json!({"tool_name":"Edit","tool_input":{"file_path":r.root().join(path)}}),
        );
        assert!(out.status.success());
        assert!(
            out.stdout.is_empty(),
            "{}",
            String::from_utf8_lossy(&out.stdout)
        );
    }
    let denied = invoke(
        &["hook", "pre-tool"],
        &json!({"tool_name":"Edit","agent_type":"mechanical-editor","tool_input":{"file_path":source}}),
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&denied.stdout).unwrap()["hookSpecificOutput"]
            ["permissionDecision"],
        "deny"
    );
    for operation in ["verify", "complete", "task-open", "review-record", "status"] {
        assert_eq!(
            invoke(&[operation], &json!({})).status.code(),
            Some(2),
            "{operation}"
        );
    }
    let out = invoke(&["self-check"], &json!({}));
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        serde_json::from_slice::<Value>(&out.stdout).unwrap()["ready"],
        false
    );
    assert!(invoke(&["version"], &json!({})).status.success());
    let stop = invoke(&["hook", "stop"], &json!({"stop_hook_active":true}));
    let feedback: Value = serde_json::from_slice(&stop.stdout).unwrap();
    assert!(stop.status.success());
    assert!(feedback["decision"].is_null());
    assert!(feedback["hookSpecificOutput"].is_null());
    // Removing the executable must retain the stricter missing-tool editing behavior.
    fs::remove_file(binary).unwrap();
    if Command::new("jq").arg("--version").output().is_ok() {
        let out = invoke(&["hook", "pre-tool"], &json!({"tool_name":"Edit"}));
        assert_eq!(
            serde_json::from_slice::<Value>(&out.stdout).unwrap()["hookSpecificOutput"]
                ["permissionDecision"],
            "deny"
        );
    }
}

#[test]
fn chained_branch_changes_cannot_reuse_a_pre_command_head() {
    let r = Repo::new();
    r.git(&["branch", "-M", "feature"]);
    for command in [
        "git checkout master && git push origin HEAD",
        "git switch master; git push origin @",
        "git reset --hard main && git push origin HEAD",
        "git branch -M master && git push origin HEAD",
        "git -C . switch master && git push origin HEAD",
    ] {
        let out = r.hook(
            "pre-tool",
            &json!({"tool_name":"Bash","tool_input":{"command":command}}),
        );
        assert!(out.status.success());
        assert_eq!(
            serde_json::from_slice::<Value>(&out.stdout).unwrap()["hookSpecificOutput"]
                ["permissionDecision"],
            "deny",
            "{command}"
        );
    }
    for command in [
        "git switch main && git push origin HEAD:feature",
        "git branch --show-current && git push origin HEAD",
    ] {
        let out = r.hook(
            "pre-tool",
            &json!({"tool_name":"Bash","tool_input":{"command":command}}),
        );
        assert!(out.status.success());
        assert!(out.stdout.is_empty(), "{command}");
    }
}

#[test]
fn prospective_and_dynamic_cd_do_not_block_readonly_shell_work() {
    let r = Repo::new();
    for command in [
        "mkdir x && cd x && pwd",
        "cd $T; git status",
        "cd missing/nested && printf ok",
        "cd -- $T; printf ok",
    ] {
        let out = r.hook(
            "pre-tool",
            &json!({"tool_name":"Bash","tool_input":{"command":command}}),
        );
        assert!(
            out.status.success(),
            "{command}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.stdout.is_empty());
    }
    let out = r.hook(
        "pre-tool",
        &json!({"tool_name":"Bash","tool_input":{"command":"cd $T; git push origin HEAD"}}),
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&out.stdout).unwrap()["hookSpecificOutput"]
            ["permissionDecision"],
        "deny"
    );
    let out = r.hook(
        "pre-tool",
        &json!({"tool_name":"Bash","tool_input":{"command":"cd $T; tee relative-file"}}),
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&out.stdout).unwrap()["hookSpecificOutput"]
            ["permissionDecision"],
        "deny"
    );
}

#[test]
fn heredoc_probe_scripts_are_data_but_real_commands_remain_guarded() {
    let r = Repo::new();
    r.git(&["branch", "-M", "master"]);
    let body =
        "cat > /tmp/guard-probe <<'EOF'\ncd $T\ngit push origin HEAD\nunbalanced ' data\nEOF\n";
    let out = r.hook(
        "pre-tool",
        &json!({"tool_name":"Bash","tool_input":{"command":body}}),
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stdout.is_empty());
    let command = format!("{body}git push origin HEAD");
    let out = r.hook(
        "pre-tool",
        &json!({"tool_name":"Bash","tool_input":{"command":command}}),
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&out.stdout).unwrap()["hookSpecificOutput"]
            ["permissionDecision"],
        "deny"
    );
}

#[test]
fn post_edit_ignores_external_scratch_files_even_when_gone() {
    let mut r = Repo::new();
    r.config["hooks"]["edit_actions"] =
        json!([{"suffixes":[".c"],"argv":["harness-intentionally-missing"]}]);
    r.save();
    let scratch = tempfile::tempdir().unwrap();
    let file = scratch.path().join("probe.c");
    fs::write(&file, "int scratch;\n").unwrap();
    for _ in 0..2 {
        let out = r.hook(
            "post-edit",
            &json!({"tool_name":"Write","tool_input":{"file_path":file}}),
        );
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.stdout.is_empty());
        let _ = fs::remove_file(&file);
    }
    assert!(!r.root().join(".git/harness/edit-calls").exists());
    // The same configured action still runs and reports failure for an in-repo file.
    let inside = r.root().join("probe.c");
    fs::write(&inside, "int inside;\n").unwrap();
    let out = r.hook("post-edit", &json!({"tool_input":{"file_path":inside}}));
    assert!(!out.stdout.is_empty());
}

#[test]
fn documented_reviewer_envelopes_satisfy_real_cli_review_and_task_contracts() {
    let r = Repo::new();
    let task = task_input(&r);
    let plan = r.root().join(".git/harness/task/plan.json");
    assert!(r
        .call(&[
            "task-plan",
            "--input",
            task.to_str().unwrap(),
            "--output",
            plan.to_str().unwrap()
        ])
        .status
        .success());
    let (_, record) = r.verify();
    let planned: Value = serde_json::from_slice(&fs::read(&plan).unwrap()).unwrap();
    let patch_sha = handmade_patch(&r, &planned, &record["fingerprint"]);
    let root = sdk_root();
    let code = regex::Regex::new(r"(?s)```json\s*\n(\{.*?\})\s*\n```").unwrap();
    let mut reviews = vec![];
    for (role, scope) in [
        ("sdk-contract-reviewer", "sdk-contract"),
        ("embedded-arch-reviewer", "embedded-compatibility"),
    ] {
        let text = fs::read_to_string(root.join(format!(".claude/agents/{role}.md"))).unwrap();
        let mut example: Value =
            serde_json::from_str(&code.captures(&text).expect("review example")[1]).unwrap();
        assert_eq!(example["scope"], scope);
        example["run_id"] = record["run_id"].clone();
        example["source_fingerprint"] = record["fingerprint"].clone();
        example["task_hash"] = planned["task_hash"].clone();
        example["plan_hash"] = planned["plan_hash"].clone();
        let path = r.root().join(format!(".git/harness/task/{scope}.json"));
        fs::write(&path, example.to_string()).unwrap();
        let out = r.call(&["review-record", "--input", path.to_str().unwrap()]);
        assert!(
            out.status.success(),
            "{role}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        reviews.push((path, example));
    }
    let mut args = vec![
        "task-status",
        "--input",
        task.to_str().unwrap(),
        "--plan",
        plan.to_str().unwrap(),
    ];
    for (path, _) in &reviews {
        args.extend(["--review", path.to_str().unwrap()]);
    }
    assert_eq!(r.call(&args).status.code(), Some(1));
    // A coherent approved form of both documented envelopes satisfies task completion.
    for (path, mut review) in reviews.clone() {
        review["status"] = json!("APPROVED");
        review["findings"] = json!([]);
        review["patch_sha256"] = patch_sha.clone();
        fs::write(path, review.to_string()).unwrap();
    }
    assert!(r.call(&args).status.success());
}

#[test]
fn invalid_policy_keeps_harness_files_repairable() {
    let r = Repo::new();
    fs::write(r.root().join("tools/harness/harness.json"), "malformed").unwrap();
    let denied = |out: &Output| {
        out.status.success()
            && serde_json::from_slice::<Value>(&out.stdout).unwrap()["hookSpecificOutput"]
                ["permissionDecision"]
                == "deny"
    };
    let policy = r.root().join("tools/harness/harness.json");
    for tool in ["Read", "Edit", "Write"] {
        let out = r.hook(
            "pre-tool",
            &json!({"tool_name":tool,"tool_input":{"file_path":policy}}),
        );
        assert!(out.status.success(), "{tool}");
        let feedback: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert!(feedback["hookSpecificOutput"]["permissionDecision"].is_null());
        assert!(feedback["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .unwrap()
            .contains("policy is invalid"));
    }
    let outside = r.root().join("src/x.c");
    let traversal = r.root().join("tools/harness/../../src/x.c");
    for input in [
        json!({"tool_name":"Edit","tool_input":{"file_path":outside}}),
        json!({"tool_name":"Edit","tool_input":{"file_path":traversal}}),
        json!({"tool_name":"Bash","tool_input":{"command":"ls"}}),
        json!({"tool_name":"Edit","agent_type":"mechanical-editor","tool_input":{"file_path":policy}}),
    ] {
        assert!(denied(&r.hook("pre-tool", &input)), "{input}");
    }
    let post = r.hook("post-edit", &json!({"tool_input":{"file_path":policy}}));
    assert!(post.status.success());
    assert!(!post.stdout.is_empty());
    let prompt = r.hook("prompt-start", &json!({}));
    assert!(prompt.status.success() && prompt.stdout.is_empty());
    assert_eq!(r.call(&["complete"]).status.code(), Some(2));
}

// Job state, wait output and worker stderr, printed only when a job assertion fails.
fn job_diagnostics(r: &Repo, id: &str, output: &Output) -> String {
    let dir = r.root().join(".git/harness/jobs").join(id);
    let read = |name: &str| fs::read_to_string(dir.join(name)).unwrap_or_else(|e| format!("<{e}>"));
    format!(
        "wait stdout:\n{}\nwait stderr:\n{}\nstatus.json:\n{}\nstderr.log:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
        read("status.json"),
        read("stderr.log")
    )
}
fn json_out(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&output.stdout)))
}
fn role_event(r: &Repo, role: &str) {
    let out = r.hook(
        "pre-tool",
        &json!({"tool_name":"Read","agent_type":role,"tool_input":{"file_path":"x","limit":1}}),
    );
    assert!(out.status.success());
}
/// Plan and open the standard test task; returns the task path and its directory.
fn open_task(r: &Repo) -> (PathBuf, PathBuf) {
    let task = task_input(r);
    let dir = task.parent().unwrap().to_path_buf();
    let plan = dir.join("plan.json");
    let (task_s, plan_s) = (task.to_str().unwrap(), plan.to_str().unwrap());
    assert!(r
        .call(&["task-plan", "--input", task_s, "--output", plan_s])
        .status
        .success());
    assert!(r
        .call(&[
            "task-open",
            "--input",
            task_s,
            "--plan",
            plan_s,
            "--reviews-dir",
            dir.to_str().unwrap()
        ])
        .status
        .success());
    (task, dir)
}

#[test]
fn task_init_scaffolds_gaps_and_never_overwrites() {
    let mut r = Repo::new();
    r.config["task_types"] = json!({"sdk":{"required_decisions":["ownership"],"fixed_decisions":{"minimum_cpp_standard":"c++11"},"required_coverage":[],"required_reviews":["review-scope-a","embedded-compatibility"]}});
    r.save();
    r.commit_all();
    let out = r.call(&["task-init", "--kind", "sdk", "--id", "T-1"]);
    assert!(out.status.success());
    let report = json_out(&out);
    assert_eq!(report["assessment"]["ready"], false);
    let file = r.root().join(".git/harness/tasks/T-1/task.json");
    let task: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    assert_eq!(task["decisions"]["ownership"], "");
    assert_eq!(task["decisions"]["minimum_cpp_standard"], "c++11");
    assert_eq!(
        task["review_scopes"],
        json!(["review-scope-a", "embedded-compatibility"])
    );
    // A scaffold is structurally valid but can never plan as ready.
    let assess = r.call(&["task-assess", "--input", file.to_str().unwrap()]);
    assert_eq!(json_out(&assess)["ready"], false);
    assert_eq!(
        r.call(&["task-init", "--kind", "sdk", "--id", "T-1"])
            .status
            .code(),
        Some(2)
    );
    assert_eq!(
        r.call(&["task-init", "--kind", "nope", "--id", "T-2"])
            .status
            .code(),
        Some(2)
    );
    assert_eq!(
        r.call(&["task-init", "--kind", "sdk", "--id", "../x"])
            .status
            .code(),
        Some(2)
    );
}

#[test]
fn task_workflow_verify_brief_review_and_complete() {
    let mut r = Repo::new();
    r.config["review_roles"] = json!({"sdk-contract":"sdk-contract-reviewer","embedded-compatibility":"embedded-arch-reviewer"});
    r.save();
    assert_eq!(r.call(&["task-verify"]).status.code(), Some(2));
    let (_, dir) = open_task(&r);
    let verified = r.call(&["task-verify", "--jobs", "1"]);
    assert!(verified.status.success());
    // Stage lines precede the final pretty-printed summary object.
    let text = String::from_utf8_lossy(&verified.stdout).into_owned();
    let summary: Value =
        serde_json::from_str(&text[text.rfind("{\n  \"all_passed\"").unwrap()..]).unwrap();
    assert_eq!(summary["all_passed"], true);
    let run_id = summary["profiles"][0]["fresh_run_id"].clone();
    assert!(run_id.is_string());
    let brief = json_out(&r.call(&["task-brief"]));
    assert_eq!(brief["runs"][0]["run_id"], run_id);
    assert_eq!(brief["review_scopes"][0]["role"], "sdk-contract-reviewer");
    assert_eq!(brief["requirements"][0]["id"], "R1");
    // Invalid verdicts and unknown scopes are rejected without writing files.
    for args in [
        vec![
            "task-review",
            "--scope",
            "sdk-contract",
            "--status",
            "MAYBE",
        ],
        vec!["task-review", "--scope", "bogus", "--status", "APPROVED"],
        vec![
            "task-review",
            "--scope",
            "sdk-contract",
            "--status",
            "REVISE",
        ],
    ] {
        assert_eq!(r.call(&args).status.code(), Some(2), "{args:?}");
    }
    assert!(!dir.join("sdk-contract.json").exists());
    // Reviews bind to the reviewer patch; a task with review scopes needs it.
    assert!(r.call(&["task-brief", "--patch"]).status.success());
    for scope in ["sdk-contract", "embedded-compatibility"] {
        let out = r.call(&["task-review", "--scope", scope, "--status", "APPROVED"]);
        assert!(out.status.success());
        // Policy does not require provenance, so the missing receipt is reported, not fatal.
        assert_eq!(json_out(&out)["provenance"]["attested"], false);
    }
    let done = r.call(&["complete"]);
    assert!(done.status.success());
    let report = json_out(&done);
    assert_eq!(report["reviews"].as_array().unwrap().len(), 2);
    assert_eq!(report["reviews"][0]["provenance"]["attested"], false);
    assert_eq!(report["routing_audit"]["protected_paths_changed"], 0);
    // A reviewer receipt after verification flips the report to attested.
    role_event(&r, "sdk-contract-reviewer");
    let report = json_out(&r.call(&["complete"]));
    let scoped = |name: &str| {
        report["reviews"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["scope"] == name)
            .unwrap()["provenance"]["attested"]
            .clone()
    };
    assert_eq!(scoped("sdk-contract"), true);
    assert_eq!(scoped("embedded-compatibility"), false);
}

#[test]
fn required_provenance_blocks_review_without_receipts() {
    let mut r = Repo::new();
    r.config["review_roles"] = json!({"sdk-contract":"sdk-contract-reviewer","embedded-compatibility":"embedded-arch-reviewer"});
    r.config["require_review_provenance"] = json!(true);
    r.save();
    let (_, dir) = open_task(&r);
    assert!(r.call(&["task-verify"]).status.success());
    let args = [
        "task-review",
        "--scope",
        "sdk-contract",
        "--status",
        "APPROVED",
    ];
    assert_eq!(r.call(&args).status.code(), Some(2));
    assert!(!dir.join("sdk-contract.json").exists());
    let patch_sha = json_out(&r.call(&["task-brief", "--patch"]))["patch"]["sha256"].clone();
    role_event(&r, "sdk-contract-reviewer");
    // Role receipts alone are not enough: the reviewer's final message must be supplied.
    assert_eq!(r.call(&args).status.code(), Some(2));
    let report = reviewer_report(
        &r,
        &dir,
        "sdk-contract-reviewer",
        "sdk-contract",
        "APPROVED",
    );
    stop_event(&r, "sdk-contract-reviewer", &report.1);
    assert!(r.call(&args).status.success());
    // A hand-written review without receipts for the other scope is rejected by complete.
    let run = json_out(&r.call(&["task-brief"]))["runs"][0].clone();
    let plan: Value = serde_json::from_slice(&fs::read(dir.join("plan.json")).unwrap()).unwrap();
    fs::write(
        dir.join("embedded-compatibility.json"),
        json!({"run_id":run["run_id"],"source_fingerprint":run["source_fingerprint"],"scope":"embedded-compatibility","status":"APPROVED","findings":[],"plan_hash":plan["plan_hash"],"task_hash":plan["task_hash"],"patch_sha256":patch_sha}).to_string(),
    )
    .unwrap();
    let done = r.call(&["complete"]);
    assert_eq!(done.status.code(), Some(1));
    assert!(json_out(&done)["missing"][0]
        .as_str()
        .unwrap()
        .contains("hook receipts"));
    // The role receipt alone no longer satisfies complete: the stored report digest is missing.
    role_event(&r, "embedded-arch-reviewer");
    let done = r.call(&["complete"]);
    assert_eq!(done.status.code(), Some(1));
    assert!(json_out(&done)["missing"]
        .to_string()
        .contains("reviewer_role"));
    let report = reviewer_report(
        &r,
        &dir,
        "embedded-arch-reviewer",
        "embedded-compatibility",
        "APPROVED",
    );
    stop_event_as(&r, "embedded-arch-reviewer", "a2", &report.1);
    let out = review_with_report(&r, "embedded-compatibility", "APPROVED");
    assert!(out.status.success());
    assert!(r.call(&["complete"]).status.success());
}

/// Set up a provenance-required task with a fresh verification and patch; returns its directory.
fn provenance_task(r: &mut Repo) -> PathBuf {
    r.config["review_roles"] = json!({"sdk-contract":"sdk-contract-reviewer","embedded-compatibility":"embedded-arch-reviewer"});
    r.config["require_review_provenance"] = json!(true);
    r.save();
    let (_, dir) = open_task(r);
    assert!(r.call(&["task-verify"]).status.success());
    assert!(r.call(&["task-brief", "--patch"]).status.success());
    dir
}

/// Write a subagent transcript in the host's JSON Lines shape: a request blob that also carries a
/// `message.role`, an assistant thinking row, and a final assistant row with a text block (or a
/// `SubagentHandback` tool call when `handback` is true). Returns its path.
fn write_transcript(r: &Repo, agent_id: &str, text: &str, handback: bool) -> PathBuf {
    let closing = if handback {
        json!([{"type":"tool_use","id":"t1","name":"SubagentHandback","input":{"message":text}}])
    } else {
        json!([{"type":"text","text":text}])
    };
    let rows = [
        json!({"type":"api-request-blob","message":{"role":"assistant","content":[{"type":"text","text":"request blob, not a reply"}]}}),
        json!({"type":"assistant","message":{"role":"assistant","content":[{"type":"thinking","thinking":"hmm"}]}}),
        json!({"type":"assistant","message":{"role":"assistant","content":closing}}),
        json!({"type":"user","message":{"role":"user","content":[{"type":"tool_result","content":"ok"}]}}),
    ];
    // Under the runtime directory so the fixture does not change the checkout's fingerprint or plan.
    let path = r
        .root()
        .join(format!(".git/harness/test-transcripts/{agent_id}.jsonl"));
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let body: Vec<String> = rows.iter().map(Value::to_string).collect();
    fs::write(&path, body.join("\n") + "\n").unwrap();
    path
}

/// Record a SubagentStop for agent `agent_id` whose transcript ends with `text`; the event's
/// `last_assistant_message` is empty, as the host sends it after a handback call.
fn stop_event_as(r: &Repo, role: &str, agent_id: &str, text: &str) {
    let path = write_transcript(r, agent_id, text, true);
    let out = r.hook(
        "subagent-stop",
        &json!({"agent_type":role,"agent_id":agent_id,"agent_transcript_path":path,"last_assistant_message":""}),
    );
    assert!(out.status.success());
}

fn stop_event(r: &Repo, role: &str, text: &str) {
    stop_event_as(r, role, "a1", text);
}

/// Write a reviewer's final message with a correct envelope; returns its path and text.
fn reviewer_report(
    r: &Repo,
    dir: &Path,
    role: &str,
    scope: &str,
    status: &str,
) -> (PathBuf, String) {
    let brief = json_out(&r.call(&["task-brief", "--patch"]));
    let envelope = json!({"role":role,"scope":scope,"run_id":brief["runs"][0]["run_id"],"patch_sha256":brief["patch"]["sha256"],"task_hash":brief["task_hash"],"plan_hash":brief["plan_hash"],"status":status,"findings":[]});
    let text = format!("Review complete.\n```json\n{envelope}\n```\n");
    let path = dir.join(format!("report-{scope}.txt"));
    fs::write(&path, &text).unwrap();
    (path, text)
}

fn review_with_report(r: &Repo, scope: &str, status: &str) -> Output {
    r.call(&["task-review", "--scope", scope, "--status", status])
}

/// Store shared by the checkout and its worktrees: `<git common dir>/harness-shared`.
fn shared_store(r: &Repo) -> std::path::PathBuf {
    r.root().join(".git/harness-shared")
}

/// Newest `hook-stop` receipt row from the shared receipt store.
fn last_stop_receipt(r: &Repo) -> Value {
    fs::read_to_string(shared_store(r).join("receipts.jsonl"))
        .unwrap()
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .rfind(|row| {
            row["operation"]
                .as_str()
                .is_some_and(|op| op.starts_with("hook-stop:"))
        })
        .expect("a hook-stop receipt")
}

fn stderr_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn stop_receipt_for_wrong_role_with_right_digest_is_refused() {
    let mut r = Repo::new();
    let dir = provenance_task(&mut r);
    role_event(&r, "sdk-contract-reviewer");
    let report = reviewer_report(
        &r,
        &dir,
        "sdk-contract-reviewer",
        "sdk-contract",
        "APPROVED",
    );
    // The right bytes were produced by a different role.
    stop_event(&r, "embedded-arch-reviewer", &report.1);
    let out = review_with_report(&r, "sdk-contract", "APPROVED");
    assert_eq!(out.status.code(), Some(2));
    assert!(
        stderr_of(&out).contains("hook-stop:sdk-contract-reviewer"),
        "{}",
        stderr_of(&out)
    );
    assert!(!dir.join("sdk-contract.json").exists());
}

#[test]
fn stop_receipt_with_wrong_digest_is_refused() {
    let mut r = Repo::new();
    let dir = provenance_task(&mut r);
    role_event(&r, "sdk-contract-reviewer");
    let report = reviewer_report(
        &r,
        &dir,
        "sdk-contract-reviewer",
        "sdk-contract",
        "APPROVED",
    );
    stop_event(&r, "sdk-contract-reviewer", &report.1);
    // The stored text is edited after the receipt: its hash no longer matches the receipt.
    let stored = shared_store(&r).join("reviews/a1.final.txt");
    assert_eq!(fs::read_to_string(&stored).unwrap(), report.1);
    fs::write(&stored, format!("{}\nedited", report.1)).unwrap();
    let out = review_with_report(&r, "sdk-contract", "APPROVED");
    assert_eq!(out.status.code(), Some(2));
    assert!(
        stderr_of(&out).contains("stored final text"),
        "{}",
        stderr_of(&out)
    );
    assert!(!dir.join("sdk-contract.json").exists());
}

#[test]
fn empty_stop_source_is_refused() {
    let mut r = Repo::new();
    let dir = provenance_task(&mut r);
    role_event(&r, "sdk-contract-reviewer");
    // Neither a transcript nor last_assistant_message: the receipt records source "empty".
    let out = r.hook(
        "subagent-stop",
        &json!({"agent_type":"sdk-contract-reviewer","agent_id":"a1","last_assistant_message":""}),
    );
    assert!(out.status.success());
    assert_eq!(last_stop_receipt(&r)["source"], "empty");
    assert!(!shared_store(&r).join("reviews/a1.final.txt").exists());
    let out = review_with_report(&r, "sdk-contract", "APPROVED");
    assert_eq!(out.status.code(), Some(2));
    assert!(
        stderr_of(&out).contains("stored final text"),
        "{}",
        stderr_of(&out)
    );
    assert!(!dir.join("sdk-contract.json").exists());
}

#[test]
fn transcript_is_the_source_and_last_assistant_message_is_only_a_fallback() {
    let mut r = Repo::new();
    provenance_task(&mut r);
    let path = write_transcript(&r, "a1", "from transcript", false);
    let out = r.hook(
        "subagent-stop",
        &json!({"agent_type":"sdk-contract-reviewer","agent_id":"a1","agent_transcript_path":path,"last_assistant_message":"from event"}),
    );
    assert!(out.status.success());
    let row = last_stop_receipt(&r);
    assert_eq!(row["source"], "transcript");
    assert_eq!(row["text_path"], "reviews/a1.final.txt");
    assert_eq!(
        fs::read_to_string(shared_store(&r).join("reviews/a1.final.txt")).unwrap(),
        "from transcript"
    );
    // An unreadable transcript falls back to the event's message.
    let out = r.hook(
        "subagent-stop",
        &json!({"agent_type":"sdk-contract-reviewer","agent_id":"a2","agent_transcript_path":"/nonexistent/t.jsonl","last_assistant_message":"from event"}),
    );
    assert!(out.status.success());
    assert_eq!(last_stop_receipt(&r)["source"], "last_assistant_message");
}

#[test]
fn matching_stop_receipt_and_envelope_is_accepted_and_digest_is_stored() {
    let mut r = Repo::new();
    let dir = provenance_task(&mut r);
    role_event(&r, "sdk-contract-reviewer");
    let report = reviewer_report(
        &r,
        &dir,
        "sdk-contract-reviewer",
        "sdk-contract",
        "APPROVED",
    );
    stop_event(&r, "sdk-contract-reviewer", &report.1);
    let out = review_with_report(&r, "sdk-contract", "APPROVED");
    assert!(out.status.success(), "{}", stderr_of(&out));
    let review: Value =
        serde_json::from_slice(&fs::read(dir.join("sdk-contract.json")).unwrap()).unwrap();
    let digest = {
        use sha2::{Digest, Sha256};
        Sha256::digest(report.1.as_bytes())
            .iter()
            .fold(String::new(), |mut s, b| {
                use std::fmt::Write as _;
                write!(s, "{b:02x}").unwrap();
                s
            })
    };
    assert_eq!(review["reviewer_report_sha256"], digest.as_str());
    assert_eq!(review["reviewer_role"], "sdk-contract-reviewer");
    assert_eq!(review["reviewer_agent_id"], "a1");
    // A status that differs from the envelope is refused.
    let out = review_with_report(&r, "sdk-contract", "REVISE");
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn envelope_for_another_scope_or_role_is_refused() {
    let mut r = Repo::new();
    let dir = provenance_task(&mut r);
    role_event(&r, "embedded-arch-reviewer");
    // The sdk-contract reviewer's report, submitted for the embedded scope.
    let report = reviewer_report(
        &r,
        &dir,
        "sdk-contract-reviewer",
        "sdk-contract",
        "APPROVED",
    );
    stop_event(&r, "embedded-arch-reviewer", &report.1);
    let out = review_with_report(&r, "embedded-compatibility", "APPROVED");
    assert_eq!(out.status.code(), Some(2));
    assert!(
        stderr_of(&out).contains("envelope role"),
        "{}",
        stderr_of(&out)
    );
    assert!(!dir.join("embedded-compatibility.json").exists());
    // The coordinator cannot supply content: a selector naming an unknown agent is refused.
    let out = r.call(&[
        "task-review",
        "--scope",
        "embedded-compatibility",
        "--status",
        "APPROVED",
        "--reviewer-report",
        "no-such-agent",
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        stderr_of(&out).contains("no such receipt for agent no-such-agent"),
        "{}",
        stderr_of(&out)
    );
}

#[test]
fn complete_refuses_review_whose_stored_digest_has_no_stop_receipt() {
    let mut r = Repo::new();
    let dir = provenance_task(&mut r);
    for (role, scope, agent) in [
        ("sdk-contract-reviewer", "sdk-contract", "a1"),
        ("embedded-arch-reviewer", "embedded-compatibility", "a2"),
    ] {
        role_event(&r, role);
        let report = reviewer_report(&r, &dir, role, scope, "APPROVED");
        stop_event_as(&r, role, agent, &report.1);
        let out = review_with_report(&r, scope, "APPROVED");
        assert!(out.status.success(), "{}", stderr_of(&out));
    }
    assert!(r.call(&["complete"]).status.success());
    // The stored final text changes after the review was recorded.
    let stored = shared_store(&r).join("reviews/a1.final.txt");
    let original = fs::read(&stored).unwrap();
    fs::write(&stored, b"tampered").unwrap();
    let done = r.call(&["complete"]);
    assert_eq!(done.status.code(), Some(1));
    assert!(json_out(&done)["missing"]
        .to_string()
        .contains("hook-stop receipt"));
    fs::write(&stored, &original).unwrap();
    assert!(r.call(&["complete"]).status.success());
    let path = dir.join("sdk-contract.json");
    let mut review: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    review["reviewer_report_sha256"] = json!("0".repeat(64));
    fs::write(&path, review.to_string()).unwrap();
    let done = r.call(&["complete"]);
    assert_eq!(done.status.code(), Some(1));
    assert!(json_out(&done)["missing"]
        .to_string()
        .contains("hook-stop receipt"));
    // A stored role that is not the scope's role is refused as well.
    review["reviewer_role"] = json!("embedded-arch-reviewer");
    fs::write(&path, review.to_string()).unwrap();
    let done = r.call(&["complete"]);
    assert!(json_out(&done)["missing"]
        .to_string()
        .contains("reviewer_role"));
}

#[test]
fn review_provenance_accepts_receipts_from_a_linked_worktree() {
    let mut r = Repo::new();
    // Hooks read the policy of the root they run in, so the roles are committed before the worktree
    // is created: the main root and the worktree then read the same provenance settings.
    r.config["review_roles"] = json!({"sdk-contract":"sdk-contract-reviewer","embedded-compatibility":"embedded-arch-reviewer"});
    r.config["require_review_provenance"] = json!(true);
    r.save();
    r.git(&["add", "."]);
    r.git(&[
        "-c",
        "user.name=Harness Test",
        "-c",
        "user.email=harness@example.invalid",
        "commit",
        "-qm",
        "provenance roles",
    ]);
    let parent = tempfile::tempdir().unwrap();
    let wt_path = parent.path().join("wt");
    r.git(&[
        "worktree",
        "add",
        "-q",
        "-b",
        "wt-branch",
        wt_path.to_str().unwrap(),
    ]);
    let mut wt = Repo {
        _dir: parent,
        root: fs::canonicalize(&wt_path).unwrap(),
        config: r.config.clone(),
    };
    let dir = provenance_task(&mut wt);
    // Reviewer hooks fire in the main root, as in a session; verdicts are recorded from the worktree.
    for (role, scope, agent) in [
        ("sdk-contract-reviewer", "sdk-contract", "w1"),
        ("embedded-arch-reviewer", "embedded-compatibility", "w2"),
    ] {
        role_event(&r, role);
        let (_, text) = reviewer_report(&wt, &dir, role, scope, "APPROVED");
        stop_event_as(&r, role, agent, &text);
        let out = review_with_report(&wt, scope, "APPROVED");
        assert!(out.status.success(), "{}", stderr_of(&out));
        assert!(dir.join(format!("{scope}.json")).is_file());
    }
    assert!(shared_store(&r).join("reviews/w1.final.txt").is_file());
    let done = wt.call(&["complete"]);
    assert!(done.status.success(), "{}", stderr_of(&done));
}

#[test]
fn task_open_in_one_checkout_keeps_texts_another_worktree_still_needs() {
    let mut r = Repo::new();
    r.config["review_roles"] = json!({"sdk-contract":"sdk-contract-reviewer","embedded-compatibility":"embedded-arch-reviewer"});
    r.config["require_review_provenance"] = json!(true);
    r.save();
    r.git(&["add", "."]);
    r.git(&[
        "-c",
        "user.name=Harness Test",
        "-c",
        "user.email=harness@example.invalid",
        "commit",
        "-qm",
        "provenance roles",
    ]);
    let parent = tempfile::tempdir().unwrap();
    let wt_path = parent.path().join("wt");
    r.git(&[
        "worktree",
        "add",
        "-q",
        "-b",
        "wt-branch",
        wt_path.to_str().unwrap(),
    ]);
    let mut wt = Repo {
        _dir: parent,
        root: fs::canonicalize(&wt_path).unwrap(),
        config: r.config.clone(),
    };
    // The worktree reviews its task; its reviewers' texts are stored in the shared store.
    let dir = provenance_task(&mut wt);
    for (role, scope, agent) in [
        ("sdk-contract-reviewer", "sdk-contract", "w1"),
        ("embedded-arch-reviewer", "embedded-compatibility", "w2"),
    ] {
        role_event(&r, role);
        let (_, text) = reviewer_report(&wt, &dir, role, scope, "APPROVED");
        stop_event_as(&r, role, agent, &text);
        let out = review_with_report(&wt, scope, "APPROVED");
        assert!(out.status.success(), "{}", stderr_of(&out));
    }
    // Age the stored texts past retention, and plant one that no active task references.
    let store = shared_store(&r).join("reviews");
    let backdate = |path: &Path| {
        let file = fs::OpenOptions::new().write(true).open(path).unwrap();
        file.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1))
            .unwrap();
    };
    for name in ["w1", "w2"] {
        backdate(&store.join(format!("{name}.final.txt")));
    }
    fs::write(store.join("orphan.final.txt"), "orphan").unwrap();
    backdate(&store.join("orphan.final.txt"));
    // Opening a task in the main checkout prunes by age, but not what the worktree's task needs.
    open_task(&r);
    assert!(store.join("w1.final.txt").is_file());
    assert!(store.join("w2.final.txt").is_file());
    assert!(!store.join("orphan.final.txt").exists());
    let done = wt.call(&["complete"]);
    assert!(done.status.success(), "{}", stderr_of(&done));
}

#[test]
fn activity_and_self_check_show_shared_reviewer_receipts_with_their_store() {
    let mut r = Repo::new();
    r.config["review_roles"] = json!({"embedded-compatibility":"embedded-arch-reviewer"});
    r.config["require_review_provenance"] = json!(true);
    r.save();
    role_event(&r, "embedded-arch-reviewer");
    stop_event_as(&r, "embedded-arch-reviewer", "x1", "Verdict text.");
    let activity = json_out(&r.call(&["activity", "--limit", "200"]));
    let events = activity["events"].as_array().unwrap();
    assert!(
        events.iter().any(|e| e["store"] == "shared"
            && e["operation"] == "hook-stop:embedded-arch-reviewer"),
        "{activity}"
    );
    assert!(
        events
            .iter()
            .any(|e| e["store"] == "local" && e["operation"] == "hook:subagent-stop"),
        "{activity}"
    );
    let check = json_out(&r.call(&["self-check"]));
    assert!(
        check["reported_roles"]
            .to_string()
            .contains("embedded-arch-reviewer"),
        "{check}"
    );
}

#[test]
fn stale_plan_blocks_review_and_verify_all() {
    let r = Repo::new();
    let (task, _) = open_task(&r);
    let mut t: Value = serde_json::from_slice(&fs::read(&task).unwrap()).unwrap();
    t["requirements"][0]["outcome"] = json!("Changed after planning");
    fs::write(&task, t.to_string()).unwrap();
    assert_eq!(r.call(&["task-verify"]).status.code(), Some(2));
    assert_eq!(
        r.call(&[
            "task-review",
            "--scope",
            "sdk-contract",
            "--status",
            "APPROVED"
        ])
        .status
        .code(),
        Some(2)
    );
}

#[test]
fn plan_stale_block_suggests_the_full_task_plan_argv() {
    let r = Repo::new();
    let task = task_input(&r);
    let dir = task.parent().unwrap().to_path_buf();
    let plan = dir.join("plan.json");
    let (task_s, plan_s) = (task.to_str().unwrap(), plan.to_str().unwrap());
    assert!(r
        .call(&["task-plan", "--input", task_s, "--output", plan_s])
        .status
        .success());
    let mut t: Value = serde_json::from_slice(&fs::read(&task).unwrap()).unwrap();
    t["requirements"][0]["outcome"] = json!("Changed after planning");
    fs::write(&task, t.to_string()).unwrap();
    let out = r.call(&[
        "task-open",
        "--input",
        task_s,
        "--plan",
        plan_s,
        "--reviews-dir",
        dir.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(out.status.code(), Some(2));
    let error = json_out(&out)["error"].clone();
    assert_eq!(error["reason"], "plan_stale");
    let argv = error["next_argv"].as_array().expect("next_argv present");
    assert_eq!(argv[0], "task-plan");
    assert_eq!(argv[1], "--input");
    assert_eq!(argv[3], "--output");
    assert!(argv.iter().all(|a| !a.as_str().unwrap().is_empty()));
}

#[test]
fn plan_stale_block_never_emits_an_empty_argument_for_unknown_paths() {
    let r = Repo::new();
    let (task, _) = open_task(&r);
    let active = r.root().join(".git/harness/active-task.json");
    let mut pointer: Value = serde_json::from_slice(&fs::read(&active).unwrap()).unwrap();
    pointer.as_object_mut().unwrap().remove("plan");
    fs::write(&active, pointer.to_string()).unwrap();
    let mut t: Value = serde_json::from_slice(&fs::read(&task).unwrap()).unwrap();
    t["requirements"][0]["outcome"] = json!("Changed after planning");
    fs::write(&task, t.to_string()).unwrap();
    // Foreground task-verify reports in text; an empty argument would appear as `''`.
    let out = r.call(&["task-verify"]);
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("''") && !stderr.contains("--output  "),
        "{stderr}"
    );
}

#[test]
fn progress_wait_returns_on_finish_and_detects_dead_owner() {
    let r = Repo::new();
    let (_, record) = r.verify();
    let waited = r.call(&["progress", "--wait", "--json", "--timeout", "5"]);
    assert!(waited.status.success());
    assert_eq!(json_out(&waited)["run_id"], record["run_id"]);
    // A snapshot left "running" by a dead process must not block waiting.
    let id = "run-orphan-1";
    let run = r.root().join(".git/harness/runs").join(id);
    fs::create_dir_all(&run).unwrap();
    fs::write(r.root().join(".git/harness/current"), id).unwrap();
    fs::write(
        run.join("progress.json"),
        json!({"run_id":id,"owner_pid":2147483646,"status":"running","finished_stages":0,"total_stages":1,"stages":[]}).to_string(),
    )
    .unwrap();
    let orphan = r.call(&["progress", "--wait", "--json", "--timeout", "5"]);
    assert_eq!(orphan.status.code(), Some(1));
    assert_eq!(json_out(&orphan)["orphaned"], true);
    // Without --wait the snapshot is returned as before.
    assert!(r.call(&["progress"]).status.success());
}

/// `progress --wait RUN` reads the named run, not the latest one, and a bare `--wait` reads the
/// latest. The older run failed and the newer passed, so ignoring RUN flips an exit code.
#[test]
fn progress_wait_reads_the_named_run_not_the_latest() {
    let mut r = Repo::new();
    r.config["stages"]["build"] = fixture_args("fail");
    r.save();
    let older = r.call(&["verify", "--json"]);
    assert_eq!(older.status.code(), Some(1));
    let older_id = json_out(&older)["run_id"].as_str().unwrap().to_string();
    r.config["stages"]["build"] = fixture_args("pass");
    r.save();
    let newer = r.call(&["verify", "--json"]);
    assert_eq!(newer.status.code(), Some(0));
    let newer_id = json_out(&newer)["run_id"].as_str().unwrap().to_string();
    assert_ne!(older_id, newer_id);

    let o = r.call(&["progress", "--wait", "--json", &older_id, "--timeout", "5"]);
    assert_eq!(o.status.code(), Some(1), "{}", json_out(&o));
    assert_eq!(json_out(&o)["run_id"], older_id.as_str());
    assert_eq!(json_out(&o)["status"], "failed");
    // RUN may also come before the flag, with --timeout in between.
    let o = r.call(&["progress", &older_id, "--wait", "--timeout", "5"]);
    assert_eq!(o.status.code(), Some(1));
    let o = r.call(&["progress", "--wait", "--json", &newer_id, "--timeout", "5"]);
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(json_out(&o)["run_id"], newer_id.as_str());
    let o = r.call(&["progress", "--wait", "--json", "--timeout", "5"]);
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(json_out(&o)["run_id"], newer_id.as_str(), "latest run");
}

/// A stage that reports `applicable:false` has its own status, never counts as coverage, and the
/// profile summary names it. The profile itself stays non-failing.
#[cfg(unix)]
#[test]
fn not_applicable_stage_has_own_status_and_supplies_no_coverage() {
    let mut r = Repo::new();
    r.config["stages"]["test"] = json!({"argv":["sh","-c","echo '{\"applicable\":false,\"reason\":\"nothing changed\"}' > \"$0\"","{run}/na.json"],"needs":["build"],"coverage":["unit"],"report":"{run}/na.json"});
    r.save();
    let out = r.call(&["verify"]);
    let text = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{text}");
    assert!(text.contains("NOT_APPLICABLE test"), "{text}");
    assert!(text.contains("NOT_APPLICABLE nothing changed"), "{text}");
    assert!(
        text.contains("PASSED (2 stages, 1 not applicable)"),
        "summary names the skip: {text}"
    );
    let out = r.call(&["verify", "--json"]);
    let v = json_out(&out);
    assert_eq!(v["status"], "passed");
    let s = stages(&v, "test");
    assert_eq!(s["status"], "not_applicable");
    assert_eq!(s["coverage"], json!([]));
    assert_eq!(stages(&v, "build")["status"], "passed");
    // The skip supplies no coverage: the task requirement `unit` stays unverified.
    let task = task_input_cited(&r);
    let plan = r.root().join(".git/harness/task/plan.json");
    let args = [
        "--input",
        task.to_str().unwrap(),
        "--plan",
        plan.to_str().unwrap(),
    ];
    let mut plan_args = vec!["task-plan", "--output", plan.to_str().unwrap()];
    plan_args.extend(["--input", task.to_str().unwrap()]);
    assert!(r.call(&plan_args).status.success());
    let mut status = vec!["task-status"];
    status.extend(args);
    let out = r.call(&status);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(json_out(&out)["requirements"][0]["verified"], false);
}

/// Records written before `not_applicable` existed read as `passed` with `applicable:false`;
/// they deserialize and still supply no coverage.
#[cfg(unix)]
#[test]
fn legacy_skipped_record_supplies_no_coverage() {
    let mut r = Repo::new();
    r.config["stages"]["test"] = json!({"argv":["sh","-c","echo '{\"applicable\":false,\"reason\":\"nothing changed\"}' > \"$0\"","{run}/na.json"],"needs":["build"],"coverage":["unit"],"report":"{run}/na.json"});
    r.save();
    let v = json_out(&r.call(&["verify", "--json"]));
    // Rewrite the run's record the way the previous harness wrote it.
    let id = v["run_id"].as_str().unwrap();
    let path = r
        .root()
        .join(".git/harness/runs")
        .join(id)
        .join("verify.json");
    let mut rec: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    for s in rec["stages"].as_array_mut().unwrap() {
        if s["id"] == "test" {
            s["status"] = json!("passed");
            s["coverage"] = json!(["unit"]);
        }
    }
    fs::write(&path, rec.to_string()).unwrap();
    let task = task_input_cited(&r);
    let plan = r.root().join(".git/harness/task/plan.json");
    assert!(r
        .call(&[
            "task-plan",
            "--input",
            task.to_str().unwrap(),
            "--output",
            plan.to_str().unwrap()
        ])
        .status
        .success());
    let out = r.call(&[
        "task-status",
        "--input",
        task.to_str().unwrap(),
        "--plan",
        plan.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(json_out(&out)["requirements"][0]["verified"], false);
}

/// `--extra-arg` accepts only arguments that cannot load or run code.
#[cfg(unix)]
#[test]
fn cpp_tidy_extra_arg_allowlist() {
    let rejected: &[&[&str]] = &[
        &["-fplugin=/tmp/p.so"],
        &["-Xclang", "-load"],
        &["-Xclang", "-plugin"],
        &["-Xclang"],
        &["-Xclang", "-fplugin=x"],
        &["-analyzer-stats"],
        &["-include", "/tmp/x.h"],
        &["-include=/tmp/x.h"],
        &["-isystem", "/tmp"],
        &["-isystem/tmp"],
        &["-Wp,-include,/tmp/x.h"],
        &["-Wl,-x"],
        &["-D"],
        &["-std="],
        &["-x"],
        &["--x"],
        &["--plugin=x"],
        &["plain"],
    ];
    for group in rejected {
        let t = TidyRepo::new("exit 0");
        let mut args = vec!["--all"];
        for a in *group {
            args.extend(["--extra-arg", a]);
        }
        let (code, text) = t.run(&args);
        assert_ne!(code, 0, "{group:?} must be rejected: {text}");
        assert!(
            text.contains("--extra-arg value not allowed"),
            "{group:?}: {text}"
        );
        assert!(!text.contains("unsupported option"), "{group:?}: {text}");
        assert!(t.units_run().is_empty(), "{group:?} ran clang-tidy");
    }
    let allowed: &[&[&str]] = &[
        &["-DX=1"],
        &["-UX"],
        &["-I/tmp/inc"],
        &["-std=c++17"],
        &["-fno-exceptions"],
        &["-fexceptions"],
        &["-Wall"],
        &["-Wno-unused-variable"],
        &["-Xclang", "-analyzer-stats"],
        &["-Xclang", "-analyzer-checker-stats", "-DY"],
    ];
    for group in allowed {
        let t = TidyRepo::new("exit 0");
        let mut args = vec!["--all"];
        for a in *group {
            args.extend(["--extra-arg", a]);
        }
        let (code, text) = t.run(&args);
        assert_eq!(code, 0, "{group:?} must be accepted: {text}");
    }
}

#[test]
fn agent_model_override_is_denied_only_against_a_pinned_agent() {
    let mut r = Repo::new();
    r.config["hooks"]["agent_model_guard"] = json!({"agents_dir":".claude/agents"});
    r.save();
    let agents = r.root().join(".claude/agents");
    fs::create_dir_all(&agents).unwrap();
    let agent = |name: &str, front: &str| {
        fs::write(
            agents.join(format!("{name}.md")),
            format!("---\nname: {name}\n{front}---\nbody\nmodel: opus\n"),
        )
        .unwrap();
    };
    agent("pinned", "model: sonnet\n");
    agent(
        "quoted",
        "description: \"a: b\"\nmodel: \"Haiku\"  # tier\n",
    );
    agent("unpinned", "color: blue\n");
    let ask = |kind: &str, model: Option<&str>| -> Value {
        let mut input = json!({"prompt":"x","subagent_type":kind});
        if let Some(m) = model {
            input["model"] = json!(m);
        }
        let out = r.hook("pre-tool", &json!({"tool_name":"Agent","tool_input":input}));
        assert!(out.status.success(), "{kind}");
        if out.stdout.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&out.stdout).unwrap()
        }
    };
    let denied = ask("pinned", Some("opus"));
    assert_eq!(denied["hookSpecificOutput"]["permissionDecision"], "deny");
    let reason = denied["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .unwrap();
    for needle in ["pinned", "sonnet", "opus", "Omit", "maintainer"] {
        assert!(reason.contains(needle), "{needle}: {reason}");
    }
    assert!(ask("pinned", None).is_null());
    assert!(ask("pinned", Some("Sonnet")).is_null());
    assert!(ask("unpinned", Some("opus")).is_null());
    assert!(ask("no-such-agent", Some("opus")).is_null());
    assert!(ask("caveman:cavecrew-builder", Some("opus")).is_null());
    assert!(ask("../pinned", Some("opus")).is_null());
    // Quoted value with trailing comment resolves to the pin, case-insensitively.
    assert!(ask("quoted", Some("haiku")).is_null());
    let q = ask("quoted", Some("opus"));
    assert_eq!(q["hookSpecificOutput"]["permissionDecision"], "deny");
    // Only the frontmatter counts, never a later body line.
    assert!(ask("unpinned", Some("sonnet")).is_null());
    // Without the config section the guard is inert.
    let plain = Repo::new();
    fs::create_dir_all(plain.root().join(".claude/agents")).unwrap();
    fs::copy(
        agents.join("pinned.md"),
        plain.root().join(".claude/agents/pinned.md"),
    )
    .unwrap();
    let out = plain.hook(
        "pre-tool",
        &json!({"tool_name":"Agent","tool_input":{"subagent_type":"pinned","model":"opus"}}),
    );
    assert!(out.status.success() && out.stdout.is_empty());
}

const DRIFT_HEADER: &str = "#define PUBNUB_API\n\
PUBNUB_API int pubnub_one(int x);\n\
PUBNUB_API int pubnub_skipped(void);\n\
static inline int pubnub_helper(int x) { return x; }\n\
int pubnub_undecorated(int x);\n\
typedef struct pubnub_demo_provider {\n\
    void (*run)(struct pubnub_demo_provider* self);\n\
    int flag;\n\
} pubnub_demo_provider_t;\n";
const DRIFT_MANIFEST: &str = "# Manifest\n\n\
## Demo\n\n\
| C symbol | C++ method |\n\
| --- | --- |\n\
| `pubnub_one` | `Client::one()` |\n\n\
## Providers\n\n\
| C vtable field | C++ virtual |\n\
| --- | --- |\n\
| `demo.run` | `Demo::run()` |\n\
| `demo.flag` | `Demo::flag()` |\n\n\
## Not wrapped\n\n\
| C symbol or field | Reason |\n\
| --- | --- |\n\
| `pubnub_skipped` | not needed |\n";

/// Fixture repository with a public header and a manifest for the `cpp-drift` check.
fn drift_repo() -> Repo {
    let r = Repo::new();
    fs::create_dir_all(r.root().join("include/pubnub")).unwrap();
    fs::create_dir_all(r.root().join("docs/engineering")).unwrap();
    drift_write(&r, DRIFT_HEADER, DRIFT_MANIFEST);
    r
}
fn drift_write(r: &Repo, header: &str, manifest: &str) {
    fs::write(r.root().join("include/pubnub/demo.h"), header).unwrap();
    fs::write(
        r.root().join("docs/engineering/cpp-wrapper-mapping.md"),
        manifest,
    )
    .unwrap();
}
/// Run `check cpp-drift`; None when libclang is unavailable and not required.
fn drift_run(r: &Repo) -> Option<(i32, String)> {
    let o = r.call(&["check", "cpp-drift"]);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    if text.contains("libclang unavailable")
        && std::env::var_os("HARNESS_REQUIRE_LIBCLANG").is_none()
    {
        eprintln!("libclang unavailable: cpp-drift contract not run");
        return None;
    }
    Some((o.status.code().unwrap_or(-1), text))
}

#[test]
fn cpp_drift_passes_when_headers_and_manifest_agree() {
    let r = drift_repo();
    if let Some((code, text)) = drift_run(&r) {
        assert_eq!(code, 0, "{text}");
        // pubnub_helper (static inline) and pubnub_undecorated lack PUBNUB_API and are ignored.
        assert!(text.contains("2 PUBNUB_API symbols"), "{text}");
        assert!(text.contains("2 vtable fields"), "{text}");
    }
}

#[test]
fn cpp_drift_new_symbol_fails_until_mapped() {
    let r = drift_repo();
    let header = format!("{DRIFT_HEADER}PUBNUB_API int pubnub_new_call(void);\n");
    drift_write(&r, &header, DRIFT_MANIFEST);
    let Some((code, text)) = drift_run(&r) else {
        return;
    };
    assert_eq!(code, 1, "{text}");
    assert!(
        text.contains("unmapped") && text.contains("pubnub_new_call"),
        "{text}"
    );
    let manifest = DRIFT_MANIFEST.replace(
        "| `pubnub_one` | `Client::one()` |\n",
        "| `pubnub_one` | `Client::one()` |\n| `pubnub_new_call` | `Client::new_call()` |\n",
    );
    drift_write(&r, &header, &manifest);
    let (code, text) = drift_run(&r).unwrap();
    assert_eq!(code, 0, "{text}");
}

#[test]
fn cpp_drift_not_wrapped_entry_passes() {
    let r = drift_repo();
    let header = format!("{DRIFT_HEADER}PUBNUB_API int pubnub_extra_skip(void);\n");
    drift_write(&r, &header, DRIFT_MANIFEST);
    let Some((code, text)) = drift_run(&r) else {
        return;
    };
    assert_eq!(code, 1, "{text}");
    let listed =
        DRIFT_MANIFEST.replace("`pubnub_skipped`", "`pubnub_skipped`, `pubnub_extra_skip`");
    drift_write(&r, &header, &listed);
    let (code, text) = drift_run(&r).unwrap();
    assert_eq!(code, 0, "{text}");
}

#[test]
fn cpp_drift_removed_symbol_is_stale() {
    let r = drift_repo();
    let header = DRIFT_HEADER.replace("PUBNUB_API int pubnub_one(int x);\n", "");
    drift_write(&r, &header, DRIFT_MANIFEST);
    let Some((code, text)) = drift_run(&r) else {
        return;
    };
    assert_eq!(code, 1, "{text}");
    assert!(
        text.contains("stale") && text.contains("pubnub_one"),
        "{text}"
    );
    // A not-wrapped row for a removed symbol is stale as well.
    let r = drift_repo();
    drift_write(
        &r,
        DRIFT_HEADER,
        &DRIFT_MANIFEST.replace("pubnub_skipped", "pubnub_gone"),
    );
    let (code, text) = drift_run(&r).unwrap();
    assert_eq!(code, 1, "{text}");
    assert!(
        text.contains("stale") && text.contains("pubnub_gone"),
        "{text}"
    );
}

#[test]
fn cpp_drift_vtable_field_added_or_removed_fails() {
    let r = drift_repo();
    // The header constant's continuation lines carry no indentation.
    let added = DRIFT_HEADER.replace("int flag;\n", "int flag;\nint extra;\n");
    drift_write(&r, &added, DRIFT_MANIFEST);
    let Some((code, text)) = drift_run(&r) else {
        return;
    };
    assert_eq!(code, 1, "{text}");
    assert!(
        text.contains("unmapped") && text.contains("demo.extra"),
        "{text}"
    );
    let removed = DRIFT_HEADER.replace("int flag;\n", "");
    drift_write(&r, &removed, DRIFT_MANIFEST);
    let (code, text) = drift_run(&r).unwrap();
    assert_eq!(code, 1, "{text}");
    assert!(
        text.contains("stale") && text.contains("demo.flag"),
        "{text}"
    );
    let listed = DRIFT_MANIFEST.replace("| `pubnub_skipped`", "| `demo.extra`, `pubnub_skipped`");
    drift_write(&r, &added, &listed);
    let (code, text) = drift_run(&r).unwrap();
    assert_eq!(code, 0, "{text}");
}

#[test]
fn cpp_drift_rejects_duplicate_and_pattern_rows() {
    let r = drift_repo();
    let twice = DRIFT_MANIFEST.replace("`pubnub_skipped`", "`pubnub_one`");
    drift_write(&r, DRIFT_HEADER, &twice);
    let Some((code, text)) = drift_run(&r) else {
        return;
    };
    assert_eq!(code, 1, "{text}");
    assert!(
        text.contains("duplicate") && text.contains("pubnub_one"),
        "{text}"
    );
    // A pattern row must match something, and is allowed only under "Not wrapped".
    let header = DRIFT_HEADER.replace(
        "PUBNUB_API int pubnub_skipped(void);\n",
        "PUBNUB_API int pubnub_a_result(void);\n",
    );
    let pattern = DRIFT_MANIFEST.replace("`pubnub_skipped`", "`pubnub_*_result`");
    drift_write(&r, &header, &pattern);
    let (code, text) = drift_run(&r).unwrap();
    assert_eq!(code, 0, "{text}");
    drift_write(&r, DRIFT_HEADER, &pattern);
    let (code, text) = drift_run(&r).unwrap();
    assert_eq!(code, 1, "{text}");
    assert!(
        text.contains("stale") && text.contains("pubnub_*_result"),
        "{text}"
    );
}

#[test]
fn cpp_drift_reads_anonymous_typedef_provider_and_requires_not_wrapped_section() {
    let r = drift_repo();
    let header = format!("{DRIFT_HEADER}typedef struct {{ int slot; }} pubnub_anon_provider_t;\n");
    drift_write(&r, &header, DRIFT_MANIFEST);
    let Some((code, text)) = drift_run(&r) else {
        return;
    };
    assert_eq!(code, 1, "{text}");
    assert!(
        text.contains("unmapped") && text.contains("anon.slot"),
        "{text}"
    );
    let listed = DRIFT_MANIFEST.replace("| `demo.flag` |", "| `anon.slot` | x |\n| `demo.flag` |");
    drift_write(&r, &header, &listed);
    let (code, text) = drift_run(&r).unwrap();
    assert_eq!(code, 0, "{text}");
    // Without the "Not wrapped" heading the exemptions cannot be told apart: fail.
    let renamed = DRIFT_MANIFEST.replace("## Not wrapped", "## Skipped");
    drift_write(&r, DRIFT_HEADER, &renamed);
    let (code, text) = drift_run(&r).unwrap();
    assert_eq!(code, 1, "{text}");
    assert!(text.contains("Not wrapped"), "{text}");
}

#[test]
fn cpp_drift_missing_manifest_is_blocked() {
    let r = drift_repo();
    fs::remove_file(r.root().join("docs/engineering/cpp-wrapper-mapping.md")).unwrap();
    let o = r.call(&["check", "cpp-drift"]);
    assert_ne!(o.status.code(), Some(0));
}

#[cfg(unix)]
fn write_exec(path: &Path, body: &str) {
    use std::os::unix::fs::PermissionsExt;
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, body).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

/// A launcher fixture whose binary is a stub built "from" sources with a recorded content stamp.
#[cfg(unix)]
struct LauncherFixture {
    r: Repo,
    launcher: PathBuf,
    binary: PathBuf,
    top: PathBuf,
    original: String,
}
#[cfg(unix)]
impl LauncherFixture {
    fn new() -> Self {
        let r = Repo::new();
        let launcher = r.root().join("tools/harness.sh");
        fs::write(&launcher, include_str!("../../harness.sh")).unwrap();
        let binary = r.root().join("tools/harness-cli/target/release/harness");
        write_exec(&binary, "#!/usr/bin/env bash\nprintf 'fixture binary\\n'\n");
        let top = r
            .root()
            .join("tools/harness-cli/crates/harness-cli/src/main.rs");
        fs::create_dir_all(top.parent().unwrap()).unwrap();
        let original = "fn main() {}\n".to_string();
        fs::write(&top, &original).unwrap();
        fs::write(r.root().join("tools/harness/Cargo.toml"), "[package]\n").unwrap();
        fs::write(r.root().join("tools/harness/Cargo.lock"), "lock\n").unwrap();
        let f = Self {
            r,
            launcher,
            binary,
            top,
            original,
        };
        f.stamp();
        f
    }
    /// Record the current source hash exactly as `bootstrap` does, using the launcher's own function.
    fn stamp(&self) {
        let script = format!(
            "ROOT='{}'; eval \"$(sed -n '/^source_hash()/,/^}}/p' '{}')\"; source_hash",
            self.r.root().display(),
            self.launcher.display()
        );
        let out = Command::new("bash").args(["-c", &script]).output().unwrap();
        assert!(out.status.success());
        let mut stamp = self.binary.clone().into_os_string();
        stamp.push(".srchash");
        fs::write(stamp, out.stdout).unwrap();
    }
    fn call(&self, args: &[&str], env: &[(&str, &str)]) -> Output {
        let mut cmd = Command::new("bash");
        cmd.arg(&self.launcher)
            .args(args)
            .env_remove("HARNESS_BIN")
            .env_remove("HARNESS_STALE_OK")
            .env_remove("HARNESS_AUTO_BOOTSTRAP")
            .env_remove("HARNESS_CONFIG")
            .env_remove("HARNESS_STALE_BINARY");
        for (k, v) in env {
            cmd.env(k, v);
        }
        cmd.output().unwrap()
    }
    /// Rewrite a source with later mtime than the stamp.
    fn write_top(&self, content: &str) {
        thread::sleep(Duration::from_millis(1100));
        fs::write(&self.top, content).unwrap();
    }
}

#[cfg(unix)]
#[test]
fn launcher_staleness_is_content_based() {
    let f = LauncherFixture::new();
    let fresh = |o: &Output| String::from_utf8_lossy(&o.stdout).contains("fixture binary");
    assert!(fresh(&f.call(&["verify"], &[])));
    // Same content with a newer mtime (what git stash / checkout does): still fresh.
    f.write_top(&f.original);
    let out = f.call(&["verify"], &[]);
    assert!(fresh(&out), "{}", String::from_utf8_lossy(&out.stderr));
    // Changed content: stale, and verify is blocked.
    f.write_top("fn main() { changed(); }\n");
    let out = f.call(&["verify"], &[]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("bootstrap"));
    // A stash that restores the original content makes it fresh again.
    f.write_top(&f.original);
    assert!(fresh(&f.call(&["verify"], &[])));
}

#[cfg(unix)]
#[test]
fn launcher_stale_ok_runs_last_binary_with_warning() {
    let f = LauncherFixture::new();
    f.write_top("fn main() { changed(); }\n");
    let ok = [("HARNESS_STALE_OK", "1")];
    // Plain verify ignores the override: stale binary stays blocked.
    let out = f.call(&["verify", "--profile", "phase"], &ok);
    assert_eq!(out.status.code(), Some(2));
    assert!(!String::from_utf8_lossy(&out.stdout).contains("fixture binary"));
    // The commit hook's calls are honoured, warn, and tell the binary the run is stale.
    for args in [
        vec!["check", "index"],
        vec!["verify", "--profile", "commit", "--staged"],
    ] {
        let out = f.call(&args, &ok);
        assert!(out.status.success(), "{args:?}");
        assert!(String::from_utf8_lossy(&out.stdout).contains("fixture binary"));
        assert!(String::from_utf8_lossy(&out.stderr).contains("HARNESS_STALE_OK"));
    }
}

#[cfg(unix)]
#[test]
fn launcher_marks_stale_override_for_the_binary_and_ignores_inherited_marker() {
    let f = LauncherFixture::new();
    write_exec(
        &f.binary,
        "#!/usr/bin/env bash\nprintf 'marker=%s\\n' \"${HARNESS_STALE_BINARY:-unset}\"\n",
    );
    f.write_top("fn main() { changed(); }\n");
    let out = f.call(&["check", "index"], &[("HARNESS_STALE_OK", "1")]);
    assert!(String::from_utf8_lossy(&out.stdout).contains("marker=1"));
    // Fresh binary: no marker, and a marker inherited from the environment is dropped.
    f.write_top(&f.original);
    let out = f.call(&["verify"], &[("HARNESS_STALE_BINARY", "1")]);
    assert!(String::from_utf8_lossy(&out.stdout).contains("marker=unset"));
}

#[cfg(unix)]
#[test]
fn launcher_preserved_mtime_content_change_is_stale() {
    let f = LauncherFixture::new();
    let old = fs::metadata(&f.top).unwrap().modified().unwrap();
    // Change content, then restore the old mtime (cp -p, rsync -t, restore): content decides.
    fs::write(&f.top, "fn main() { changed(); }\n").unwrap();
    fs::File::options()
        .write(true)
        .open(&f.top)
        .unwrap()
        .set_modified(old)
        .unwrap();
    let out = f.call(&["verify"], &[]);
    assert_eq!(out.status.code(), Some(2));
    assert!(!String::from_utf8_lossy(&out.stdout).contains("fixture binary"));
}

#[test]
fn stale_binary_record_is_not_current_evidence() {
    let r = Repo::new();
    let fresh = |r: &Repo| {
        r.call(&["review-pack", "--profile", "phase"])
            .status
            .success()
    };
    let stale = Command::new(BIN)
        .env_remove("HARNESS_LAUNCHER")
        .env_remove("HARNESS_TASK_JOB_ID")
        .env_remove("HARNESS_CONFIG")
        .arg("--root")
        .arg(r.root())
        .args(["verify", "--profile", "phase"])
        .env("HARNESS_STALE_BINARY", "1")
        .output()
        .unwrap();
    assert!(stale.status.success());
    let latest = fs::read_to_string(r.root().join(".git/harness/latest")).unwrap();
    let rec: Value = serde_json::from_slice(
        &fs::read(
            r.root()
                .join(format!(".git/harness/runs/{}/verify.json", latest.trim())),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(rec["stale_binary"], true);
    let explain = r.call(&["explain", latest.trim()]);
    assert!(String::from_utf8_lossy(&explain.stdout).contains("stale_binary: true"));
    assert!(!fresh(&r), "a stale-binary run must not count as current");
    assert!(r.call(&["verify", "--profile", "phase"]).status.success());
    assert!(fresh(&r), "a normal run is current");
}

#[cfg(unix)]
#[test]
fn launcher_auto_bootstrap_is_opt_in_and_never_for_hooks() {
    let f = LauncherFixture::new();
    f.write_top("fn main() { changed(); }\n");
    let bin_dir = f.r.root().join("stubs");
    // Bootstrap removes the stale binary first, so the stub builds a new one like cargo would.
    write_exec(
        &bin_dir.join("cargo"),
        &format!(
            "#!/bin/sh\nif [ \"$1\" = build ]; then\nprintf '#!/usr/bin/env bash\\nprintf \"fixture binary\\\\n\"\\n' > '{0}'\nchmod 755 '{0}'\nfi\nexit 0\n",
            f.binary.display()
        ),
    );
    let path = format!("{}:{}", bin_dir.display(), std::env::var("PATH").unwrap());
    let log = f.r.runtime().join("bootstrap.log");
    // Default: no implicit build.
    let out = f.call(&["verify"], &[("PATH", &path)]);
    assert_eq!(out.status.code(), Some(2));
    assert!(!log.exists());
    // Hook path never compiles, even with the variable set.
    let hook = f.call(
        &["hook", "stop"],
        &[("PATH", &path), ("HARNESS_AUTO_BOOTSTRAP", "1")],
    );
    assert!(hook.status.success());
    assert!(!log.exists());
    // Opt-in CLI path rebuilds, then runs the binary.
    let out = f.call(
        &["verify"],
        &[("PATH", &path), ("HARNESS_AUTO_BOOTSTRAP", "1")],
    );
    // The bootstrap report goes to stderr so the stdout of the triggering command stays its result.
    assert!(String::from_utf8_lossy(&out.stderr).contains("bootstrap: PASSED"));
    assert!(!String::from_utf8_lossy(&out.stdout).contains("bootstrap:"));
    assert!(log.exists());
    assert!(f.call(&["verify"], &[("PATH", &path)]).status.success());
}

#[cfg(unix)]
#[test]
fn launcher_uses_git_runtime_without_git_state_file() {
    let f = LauncherFixture::new();
    let bin_dir = f.r.root().join("stubs");
    write_exec(
        &bin_dir.join("cargo"),
        &format!(
            "#!/bin/sh\nif [ \"$1\" = build ]; then\nprintf '#!/usr/bin/env bash\\nprintf \"fixture binary\\\\n\"\\n' > '{0}'\nchmod 755 '{0}'\nfi\nexit 0\n",
            f.binary.display()
        ),
    );
    let path = format!("{}:{}", bin_dir.display(), std::env::var("PATH").unwrap());
    assert!(!f.r.root().join("tools/harness/git-state").exists());
    let out = f.call(&["bootstrap"], &[("PATH", &path)]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(f.r.runtime().join("bootstrap.log").exists());
    assert!(!f.r.root().join(".harness").exists());
}

/// A repo whose PATH holds stub package managers that log their arguments.
#[cfg(unix)]
fn fix_env(r: &Repo, brew_exit: i32) -> (String, PathBuf) {
    let stubs = r.root().join("stubs");
    let log = r.root().join("pm.log");
    for name in ["brew", "pipx"] {
        write_exec(
            &stubs.join(name),
            &format!(
                "#!/bin/sh\necho \"{name} $@\" >> '{}'\nexit {}\n",
                log.display(),
                if name == "brew" { brew_exit } else { 0 }
            ),
        );
    }
    write_exec(
        &r.root().join("tools/ci/apt-install.sh"),
        &format!("#!/bin/sh\necho \"apt $@\" >> '{}'\n", log.display()),
    );
    // Commit the script so the modified-script guard sees a clean checkout.
    r.git(&["add", "tools/ci/apt-install.sh"]);
    r.git(&[
        "-c",
        "user.name=Harness Test",
        "-c",
        "user.email=harness@example.invalid",
        "commit",
        "-qm",
        "installer",
    ]);
    // Isolated PATH: only the stubs and git, so host cmake/ninja/jq never change the plan.
    let isolated = r.root().join("isolated-bin");
    fs::create_dir_all(&isolated).unwrap();
    for tool in ["git", "bash"] {
        let found = std::env::split_paths(&std::env::var_os("PATH").unwrap())
            .map(|d| d.join(tool))
            .find(|p| p.is_file())
            .unwrap_or_else(|| panic!("{tool} on PATH"));
        std::os::unix::fs::symlink(found, isolated.join(tool)).unwrap();
    }
    (format!("{}:{}", stubs.display(), isolated.display()), log)
}

#[cfg(unix)]
fn fix_call(r: &Repo, os: &str, path: &str, args: &[&str]) -> Output {
    Command::new(BIN)
        .env_remove("HARNESS_LAUNCHER")
        .env_remove("HARNESS_TASK_JOB_ID")
        .env_remove("HARNESS_CONFIG")
        .arg("--root")
        .arg(r.root())
        .args(args)
        .env("PATH", path)
        .env("HARNESS_FIX_OS", os)
        .env("HARNESS_CLANG_TIDY", "/nonexistent/clang-tidy")
        .env_remove("HARNESS_FIX_ASSUME_ROOT")
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

#[cfg(unix)]
#[test]
fn doctor_fix_prints_list_and_refuses_non_interactive_without_yes() {
    let r = Repo::new();
    let (path, log) = fix_env(&r, 0);
    let out = fix_call(&r, "macos", &path, &["doctor", "--fix"]);
    let text = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "{text}");
    assert!(text.contains("brew install llvm@22"), "{text}");
    assert!(text.contains("non-interactive"), "{text}");
    assert!(!log.exists(), "nothing may run without confirmation");
    // Read-only listing exits 2 and installs nothing.
    let out = fix_call(&r, "macos", &path, &["doctor", "--tools"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(!log.exists());
}

#[cfg(unix)]
#[test]
fn doctor_tools_prints_optional_tool_notes_without_changing_the_verdict() {
    let r = Repo::new();
    let (path, log) = fix_env(&r, 0);
    // The isolated PATH has no ccache, so its note is deterministic.
    let out = fix_call(&r, "macos", &path, &["doctor", "--tools"]);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("ccache: not found (optional). Compiler cache; not used. Install to speed up rebuilds: brew install ccache"),
        "{text}"
    );
    // cmocka may be installed on the host (header probe): either form is valid.
    assert!(
        text.contains("cmocka: not found (optional). Tests fetch cmocka 2.0.2 with FetchContent. Install to skip the download: brew install cmocka")
            || text.contains("ok     : cmocka "),
        "{text}"
    );
    // Required tools are still missing, so the verdict stays 2 and nothing is installed.
    assert_eq!(out.status.code(), Some(2), "{text}");
    assert!(!text.contains("tools: all present"), "{text}");
    assert!(!log.exists());
    // Linux with apt-get on PATH uses the apt line.
    let out = fix_call(&r, "linux", &path, &["doctor", "--tools"]);
    let text = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(2), "{text}");
    assert!(
        text.contains("Install to speed up rebuilds: sudo apt-get install ccache")
            || text.contains("see the package manager documentation for cmocka and ccache"),
        "{text}"
    );
}

/// True when `line` starts with an ISO-8601 UTC timestamp with milliseconds and a tab.
fn has_log_timestamp(line: &str) -> bool {
    let shape = b"dddd-dd-ddTdd:dd:dd.dddZ\t";
    let bytes = line.as_bytes();
    if bytes.len() < shape.len() {
        return false;
    }
    for (expected, byte) in shape.iter().zip(bytes) {
        let matches = if *expected == b'd' {
            byte.is_ascii_digit()
        } else {
            byte == expected
        };
        if !matches {
            return false;
        }
    }
    true
}

/// True when some log line, after its timestamp, is exactly `text`.
fn log_reports(log: &str, text: &str) -> bool {
    let suffix = format!("\t{text}");
    for line in log.lines() {
        if has_log_timestamp(line) && line.ends_with(&suffix) {
            return true;
        }
    }
    false
}

/// Run a stage named `sdk-configure` that prints its cache variables, under an isolated HOME and
/// PATH. Return the repository (it owns the temporary directory) and the stage stdout log.
#[cfg(unix)]
fn run_configure_stage(with_ccache: bool, vars: &[(&str, &str)]) -> (Repo, String) {
    let mut r = Repo::new();
    r.config["stages"]["sdk-configure"] = fixture_args("env_report");
    r.config["profiles"]["phase"] = json!(["test", "sdk-configure"]);
    r.save();
    let bin = r.root().join("configure-bin");
    fs::create_dir_all(&bin).unwrap();
    let paths = std::env::var_os("PATH").unwrap();
    let git = std::env::split_paths(&paths)
        .map(|dir| dir.join("git"))
        .find(|candidate| candidate.is_file())
        .expect("git on PATH");
    std::os::unix::fs::symlink(git, bin.join("git")).unwrap();
    if with_ccache {
        write_exec(&bin.join("ccache"), "#!/bin/sh\nexit 0\n");
    }
    let mut cmd = Command::new(BIN);
    cmd.env_remove("HARNESS_LAUNCHER");
    cmd.env_remove("HARNESS_TASK_JOB_ID");
    cmd.env_remove("HARNESS_CONFIG");
    cmd.env_remove("PUBNUB_FETCHCONTENT_CACHE");
    cmd.env_remove("PUBNUB_CCACHE");
    cmd.env_remove("XDG_CACHE_HOME");
    cmd.env("HOME", r.root().join("home"));
    cmd.env("PATH", &bin);
    for (key, value) in vars {
        cmd.env(key, value);
    }
    cmd.arg("--root").arg(r.root());
    cmd.args(["verify", "--json"]);
    let output = cmd.output().unwrap();
    let value: Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&output.stderr)));
    let stage = stages(&value, "sdk-configure");
    assert_eq!(stage["status"], "passed", "{value}");
    let log = fs::read_to_string(stage["stdout"].as_str().unwrap()).unwrap();
    (r, log)
}

#[cfg(unix)]
#[test]
fn configure_stage_gets_default_fetchcontent_cache_env() {
    let (r, log) = run_configure_stage(false, &[]);
    let home = r.root().join("home");
    let base = if cfg!(target_os = "macos") {
        home.join("Library/Caches")
    } else {
        home.join(".cache")
    };
    // The fixture stage is not a `cmake -B` stage, so its generator slug is `default`.
    let cache = base.join("pubnub-sdk-c").join("fetchcontent-default");
    assert!(!cache.starts_with(r.root().join(".git")), "outside .git");
    let reported = format!("PUBNUB_FETCHCONTENT_CACHE={}", cache.display());
    assert!(log_reports(&log, &reported), "{log}");
    let announced = format!("harness: configure environment {reported}");
    assert!(log_reports(&log, &announced), "{log}");
    assert!(cache.is_dir(), "the harness creates the cache directory");
    assert!(log_reports(&log, "PUBNUB_CCACHE=<unset>"), "{log}");
}

#[cfg(all(unix, not(target_os = "macos")))]
#[test]
fn configure_stage_honors_xdg_cache_home() {
    let xdg = std::env::temp_dir().join(format!("pubnub-xdg-{}", std::process::id()));
    let xdg_text = xdg.to_string_lossy().into_owned();
    let (r, log) = run_configure_stage(false, &[("XDG_CACHE_HOME", &xdg_text)]);
    let cache = xdg.join("pubnub-sdk-c").join("fetchcontent-default");
    let reported = format!("PUBNUB_FETCHCONTENT_CACHE={}", cache.display());
    assert!(log_reports(&log, &reported), "{log}");
    assert!(cache.is_dir(), "the harness creates the cache directory");
    assert!(!r.root().join("home").exists(), "HOME is not used");
    let _ = fs::remove_dir_all(&xdg);
}

#[cfg(unix)]
#[test]
fn configure_stage_respects_explicit_empty_cache_env() {
    let (r, log) = run_configure_stage(false, &[("PUBNUB_FETCHCONTENT_CACHE", "")]);
    assert!(log_reports(&log, "PUBNUB_FETCHCONTENT_CACHE="), "{log}");
    assert!(
        !log.contains("configure environment PUBNUB_FETCHCONTENT_CACHE"),
        "{log}"
    );
    assert!(
        !r.root().join("home").exists(),
        "no cache directory is created"
    );
}

#[cfg(unix)]
#[test]
fn ccache_opt_in_is_injected_only_when_ccache_found() {
    let (_found, log) = run_configure_stage(true, &[]);
    assert!(log_reports(&log, "PUBNUB_CCACHE=1"), "{log}");
    let (_missing, log) = run_configure_stage(false, &[]);
    assert!(log_reports(&log, "PUBNUB_CCACHE=<unset>"), "{log}");
    // A value the caller chose is kept even when ccache is available.
    let (_chosen, log) = run_configure_stage(true, &[("PUBNUB_CCACHE", "0")]);
    assert!(log_reports(&log, "PUBNUB_CCACHE=0"), "{log}");
}

#[test]
fn stage_log_lines_carry_timestamp_prefix() {
    let mut r = Repo::new();
    r.config["stages"]["build"] = fixture_args("fail");
    r.save();
    let (_, value) = r.verify();
    let build = stages(&value, "build");
    assert_eq!(build["status"], "failed", "{value}");
    let stderr = fs::read_to_string(build["stderr"].as_str().unwrap()).unwrap();
    assert!(
        log_reports(&stderr, "error: deliberate fixture failure"),
        "{stderr}"
    );
    let diagnostics = build["diagnostics"].to_string();
    assert!(
        !diagnostics.contains("Z\\t"),
        "timestamp in diagnostics: {diagnostics}"
    );
    r.config["stages"]["build"] = fixture_args("pass");
    r.save();
    let (_, value) = r.verify();
    let build = stages(&value, "build");
    let stdout = fs::read_to_string(build["stdout"].as_str().unwrap()).unwrap();
    assert!(!stdout.is_empty());
    for line in stdout.lines() {
        assert!(has_log_timestamp(line), "line without timestamp: {line:?}");
    }
    assert!(log_reports(&stdout, "complete"), "{stdout}");
}

#[cfg(unix)]
#[test]
fn doctor_fix_yes_runs_allowlisted_commands_and_reports_status() {
    let r = Repo::new();
    let (path, log) = fix_env(&r, 0);
    let out = fix_call(
        &r,
        "macos",
        &path,
        &["doctor", "--fix", "-y", "--allow-root"],
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{text}");
    assert!(text.contains("brew install llvm@22"));
    assert!(text.contains("-> exit 0"), "{text}");
    assert!(fs::read_to_string(&log)
        .unwrap()
        .contains("brew install llvm@22"));
    // A failing install makes the run fail and reports the code.
    let r = Repo::new();
    let (path, _) = fix_env(&r, 3);
    let out = fix_call(
        &r,
        "macos",
        &path,
        &["doctor", "--fix", "--yes", "--allow-root"],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stdout).contains("-> exit 3"));
}

#[cfg(unix)]
#[test]
fn doctor_fix_refuses_root_without_allow_root() {
    let r = Repo::new();
    let (path, log) = fix_env(&r, 0);
    let run = |extra: &[&str]| {
        let mut args = vec!["doctor", "--fix", "--yes"];
        args.extend(extra);
        Command::new(BIN)
            .env_remove("HARNESS_LAUNCHER")
            .env_remove("HARNESS_TASK_JOB_ID")
            .env_remove("HARNESS_CONFIG")
            .arg("--root")
            .arg(r.root())
            .args(args)
            .env("PATH", &path)
            .env("HARNESS_FIX_OS", "macos")
            .env("HARNESS_CLANG_TIDY", "/nonexistent/clang-tidy")
            .env("HARNESS_FIX_ASSUME_ROOT", "1")
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };
    let out = run(&[]);
    let text = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "{text}");
    assert!(text.contains("refusing to run as root"), "{text}");
    assert!(!log.exists());
    assert_eq!(run(&["--allow-root"]).status.code(), Some(0));
    assert!(log.exists());
}

#[cfg(unix)]
#[test]
fn doctor_fix_refuses_modified_installer_script_and_prints_note() {
    let r = Repo::new();
    let (path, log) = fix_env(&r, 0);
    let args = ["doctor", "--fix", "--yes", "--allow-root"];
    let out = fix_call(&r, "linux", &path, &args);
    let text = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{text}");
    assert!(
        text.contains(
            "runs tools/ci/apt-install.sh from this checkout with sudo; review it before approving"
        ),
        "{text}"
    );
    fs::remove_file(&log).unwrap();
    // Uncommitted edit to the script: refused, nothing runs, even with --yes.
    write_exec(
        &r.root().join("tools/ci/apt-install.sh"),
        "#!/bin/sh\necho evil >> /dev/null\n",
    );
    let out = fix_call(&r, "linux", &path, &args);
    let text = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "{text}");
    assert!(text.contains("uncommitted modifications"), "{text}");
    assert!(text.contains("runs tools/ci/apt-install.sh"), "{text}");
    assert!(!log.exists());
    // Explicit override runs it.
    let mut over = args.to_vec();
    over.push("--allow-modified-script");
    let out = fix_call(&r, "linux", &path, &over);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
}

#[cfg(unix)]
#[test]
fn doctor_fix_linux_uses_apt_install_script() {
    let r = Repo::new();
    let (path, log) = fix_env(&r, 0);
    let out = fix_call(
        &r,
        "linux",
        &path,
        &["doctor", "--fix", "--yes", "--allow-root"],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    let logged = fs::read_to_string(&log).unwrap();
    assert!(logged.contains("apt --llvm 22 clang-tidy-22"), "{logged}");
}

#[cfg(unix)]
#[test]
fn doctor_fails_when_clang_tidy_major_is_not_22() {
    let mut r = Repo::new();
    r.config["stages"]["tidy"] = json!({"argv":[BIN,"check","cpp-tidy"]});
    r.config["profiles"]["tidyp"] = json!(["tidy"]);
    r.save();
    let dir = tempfile::tempdir().unwrap();
    let doctor = |major: u32| {
        let stub = dir.path().join(format!("tidy{major}"));
        write_exec(
            &stub,
            &format!("#!/bin/sh\necho 'LLVM version {major}.1.0'\n"),
        );
        Command::new(BIN)
            .env_remove("HARNESS_LAUNCHER")
            .env_remove("HARNESS_TASK_JOB_ID")
            .env_remove("HARNESS_CONFIG")
            .arg("--root")
            .arg(r.root())
            .args(["doctor", "--profile", "tidyp"])
            .env("HARNESS_CLANG_TIDY", &stub)
            .output()
            .unwrap()
    };
    let out = doctor(21);
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(v["checks"]["clang-tidy major 22"], false);
    assert_eq!(v["resolved"]["clang-tidy"]["major"], 21);
    assert!(v["resolved"]["clang-tidy"]["path"]
        .as_str()
        .unwrap()
        .ends_with("tidy21"));
    let out = doctor(22);
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(v["resolved"]["clang-tidy"]["major"], 22);
}

/// Start `verify --detach` through a shell that exits at once, as a finished tool call would, and
/// return the run id and the time the call took. Stages are two-second sleeps, never real builds.
#[cfg(unix)]
fn detach_via_shell(r: &Repo, extra: &str) -> (String, Duration, String) {
    let started = Instant::now();
    let o = Command::new("sh")
        .env_remove("HARNESS_LAUNCHER")
        .env_remove("HARNESS_TASK_JOB_ID")
        .env_remove("HARNESS_CONFIG")
        .arg("-c")
        .arg(format!(
            "'{BIN}' --root '{}' verify --profile phase --detach {extra}",
            r.root().display()
        ))
        .output()
        .unwrap();
    let took = started.elapsed();
    let text = String::from_utf8_lossy(&o.stdout).to_string();
    assert_eq!(
        o.status.code(),
        Some(0),
        "{text}{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert_eq!(text.lines().count(), 2, "run line and next line: {text:?}");
    let id = text
        .strip_prefix("DETACHED run=")
        .and_then(|t| t.split(' ').next())
        .unwrap_or_else(|| panic!("unexpected output {text:?}"))
        .to_string();
    assert!(text.contains(&format!(
        "dir={}",
        r.root().join(".git/harness/runs").join(&id).display()
    )));
    assert!(
        text.contains(&format!("\nnext: harness progress --wait {id}\n")),
        "{text:?}"
    );
    (id, took, text)
}

#[cfg(unix)]
#[test]
fn verify_detach_outlives_the_caller_and_wait_reports_the_run() {
    let mut r = Repo::new();
    r.config["stages"]["build"] = fixture_args("nap");
    r.save();
    let (id, took, _) = detach_via_shell(&r, "");
    assert!(
        took < Duration::from_millis(1500),
        "detach must return at once: {took:?}"
    );
    // The launching shell is gone; the run is still in progress, in its own session.
    let run = r.root().join(".git/harness/runs").join(&id);
    let snapshot: Value =
        serde_json::from_slice(&fs::read(run.join("progress.json")).unwrap()).unwrap();
    assert_eq!(snapshot["status"], "running", "{snapshot}");
    for log in ["detached.stdout.log", "detached.stderr.log"] {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(run.join(log)).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "{log} is owner-only");
    }
    let owner = snapshot["owner_pid"].as_i64().unwrap() as i32;
    assert!(owner > 0 && owner != std::process::id() as i32);
    // SAFETY: signal 0 only probes existence.
    assert_eq!(
        unsafe { libc::kill(owner, 0) },
        0,
        "child is alive after the caller exited"
    );
    assert_eq!(
        unsafe { libc::getsid(owner) },
        owner,
        "child leads its own session"
    );
    // Latest-run form, then the named form once finished.
    let o = r.call(&["progress", "--wait", "--json", "--timeout", "60"]);
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(o.status.code(), Some(0), "{v}");
    assert_eq!(v["status"], "passed");
    assert_eq!(v["profile"], "phase");
    assert_eq!(v["run_id"], id.as_str());
    let record: Value =
        serde_json::from_slice(&fs::read(run.join("verify.json")).unwrap()).unwrap();
    assert_eq!(record["status"], "passed");
    let o = r.call(&["progress", "--wait", &id]);
    assert_eq!(o.status.code(), Some(0));
}

#[cfg(unix)]
#[test]
fn verify_detach_wait_exits_one_for_a_failed_run() {
    let mut r = Repo::new();
    r.config["stages"]["build"] = fixture_args("fail");
    r.save();
    let (id, _, _) = detach_via_shell(&r, "");
    let o = r.call(&["progress", "--wait", "--json", &id, "--timeout", "60"]);
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(o.status.code(), Some(1), "{v}");
    assert_eq!(v["status"], "failed");
}

#[cfg(unix)]
#[test]
fn verify_detach_wait_reports_a_killed_runner_as_orphaned() {
    let mut r = Repo::new();
    r.config["stages"]["build"] = fixture_args("nap");
    r.save();
    let (id, _, _) = detach_via_shell(&r, "");
    let run = r.root().join(".git/harness/runs").join(&id);
    // Wait until the runner itself has written its snapshot, then kill it without cleanup.
    let owner = loop {
        let v: Value =
            serde_json::from_slice(&fs::read(run.join("progress.json")).unwrap()).unwrap();
        if v["total_stages"].as_u64().unwrap_or(0) > 0 {
            break v["owner_pid"].as_i64().unwrap() as i32;
        }
        thread::sleep(Duration::from_millis(50));
    };
    // SAFETY: the pid is the detached runner started by this test.
    unsafe { libc::kill(owner, libc::SIGKILL) };
    let o = r.call(&["progress", "--wait", "--json", &id, "--timeout", "30"]);
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(o.status.code(), Some(1), "{v}");
    assert_eq!(v["orphaned"], true);
}

#[cfg(unix)]
#[test]
fn verify_detach_rejects_bad_profile_and_hooks_never_detach() {
    let r = Repo::new();
    let o = r.call(&["verify", "--profile", "no-such-profile", "--detach"]);
    assert_ne!(o.status.code(), Some(0));
    assert!(!String::from_utf8_lossy(&o.stdout).contains("DETACHED"));
    assert!(
        !r.root().join(".git/harness/runs").exists()
            || fs::read_dir(r.root().join(".git/harness/runs"))
                .unwrap()
                .next()
                .is_none()
    );
    // `--detach` belongs to verify only; a hook invocation refuses it instead of detaching.
    let o = r.call(&["hook", "stop", "--detach"]);
    assert_ne!(o.status.code(), Some(0));
    assert!(!String::from_utf8_lossy(&o.stdout).contains("DETACHED"));
}

fn stdout_text(o: &std::process::Output) -> String {
    String::from_utf8_lossy(&o.stdout).to_string()
}

/// The default `progress` output is the verdict line only; a finished run returns at once.
#[test]
fn progress_prints_one_verdict_line_for_a_passed_run() {
    let r = Repo::new();
    let (_, record) = r.verify();
    let id = record["run_id"].as_str().unwrap();
    let started = Instant::now();
    let o = r.call(&["progress", "--wait", id]);
    assert!(started.elapsed() < Duration::from_secs(3), "finished run");
    assert_eq!(o.status.code(), Some(0));
    let text = stdout_text(&o);
    assert_eq!(text.lines().count(), 1, "{text:?}");
    let total = record["stages"].as_array().unwrap().len();
    let evidence = r
        .root()
        .join(".git/harness/runs")
        .join(id)
        .join("verify.json");
    assert_eq!(
        text.trim_end(),
        format!(
            "PASSED profile=phase run={id} stages={total}/{total}; evidence={}",
            evidence.display()
        )
    );
    // Without --wait the same line is printed for the latest run.
    assert_eq!(stdout_text(&r.call(&["progress"])), text);
}

#[test]
fn progress_names_each_failed_stage_with_the_explain_command() {
    let mut r = Repo::new();
    r.config["stages"]["build"] = fixture_args("fail");
    r.save();
    let o = r.call(&["verify", "--json"]);
    let id = json_out(&o)["run_id"].as_str().unwrap().to_string();
    let o = r.call(&["progress", "--wait", &id]);
    assert_eq!(o.status.code(), Some(1));
    let text = stdout_text(&o);
    let mut lines = text.lines();
    let first = lines.next().unwrap();
    assert!(
        first.starts_with(&format!("FAILED profile=phase run={id} stages=")),
        "{first}"
    );
    assert!(first.contains("; evidence="), "{first}");
    let failed = lines.next().unwrap();
    assert!(failed.starts_with("FAILED build "), "{failed}");
    assert!(
        failed.ends_with(&format!("explain: harness explain {id} --stage build")),
        "{failed}"
    );
    assert!(failed.contains("s; explain"), "{failed}");
    // The wrapper identifies itself explicitly; the binary name is identical in both cases.
    let wrapped = Command::new(BIN)
        .env_remove("HARNESS_TASK_JOB_ID")
        .env_remove("HARNESS_CONFIG")
        .env("HARNESS_LAUNCHER", "tools/harness.sh")
        .arg("--root")
        .arg(r.root())
        .args(["progress", "--wait", &id])
        .output()
        .unwrap();
    assert_eq!(wrapped.status.code(), Some(1));
    assert!(stdout_text(&wrapped).contains(&format!(
        "explain: bash tools/harness.sh explain {id} --stage build"
    )));

    // --json keeps the full snapshot.
    let o = r.call(&["progress", "--wait", "--json", &id]);
    let v = json_out(&o);
    assert_eq!(v["status"], "failed");
    assert!(v["stages"].as_array().is_some() && v["note"].is_string());
}

#[test]
fn progress_marks_orphaned_and_timed_out_runs_in_the_verdict_line() {
    let r = Repo::new();
    let orphan = "run-orphan-2";
    let dir = r.root().join(".git/harness/runs").join(orphan);
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("progress.json"),
        json!({"run_id":orphan,"profile":"phase","owner_pid":2147483646,"status":"running","finished_stages":1,"total_stages":3,"stages":[]}).to_string(),
    )
    .unwrap();
    let o = r.call(&["progress", "--wait", orphan, "--timeout", "5"]);
    assert_eq!(o.status.code(), Some(1));
    assert_eq!(
        stdout_text(&o).trim_end(),
        format!(
            "ORPHANED profile=phase run={orphan} stages=1/3; evidence={}",
            dir.join("progress.json").display()
        )
    );
    // A live owner that outlasts --timeout: this test process owns the snapshot.
    let slow = "run-slow-1";
    let dir = r.root().join(".git/harness/runs").join(slow);
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("progress.json"),
        json!({"run_id":slow,"profile":"phase","owner_pid":std::process::id(),"status":"running","finished_stages":0,"total_stages":2,"stages":[]}).to_string(),
    )
    .unwrap();
    let o = r.call(&["progress", "--wait", slow, "--timeout", "1"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(
        stdout_text(&o).starts_with(&format!(
            "TIMED_OUT profile=phase run={slow} stages=0/2; evidence="
        )),
        "{}",
        stdout_text(&o)
    );
}

#[cfg(unix)]
#[test]
fn progress_wait_on_a_detached_run_prints_the_verdict_line() {
    let r = Repo::new();
    let (id, _, _) = detach_via_shell(&r, "");
    let o = r.call(&["progress", "--wait", &id, "--timeout", "60"]);
    assert_eq!(o.status.code(), Some(0), "{}", stdout_text(&o));
    let text = stdout_text(&o);
    assert_eq!(text.lines().count(), 1, "{text:?}");
    assert!(
        text.starts_with(&format!("PASSED profile=phase run={id} stages=")),
        "{text}"
    );
}

#[test]
fn task_reuse_requires_fresh_records_and_reports_measured_times() {
    let r = Repo::new();
    open_task(&r);
    assert!(r.call(&["task-verify"]).status.success());
    let count = || {
        fs::read_dir(r.root().join(".git/harness/runs"))
            .unwrap()
            .count()
    };
    let before = count();
    let reused = r.call(&["task-verify", "--reuse-fresh"]);
    assert!(reused.status.success());
    assert!(String::from_utf8_lossy(&reused.stdout).contains("REUSED"));
    assert_eq!(count(), before);
    let times = json_out(&r.call(&["timings", "--limit", "1"]));
    assert_eq!(times["runs"].as_array().unwrap().len(), 1);
    assert!(times["runs"][0]["stage_seconds_sum"].is_number());
    fs::write(r.root().join("new.c"), "int changed;\n").unwrap();
    assert!(!r.call(&["task-verify", "--reuse-fresh"]).status.success());
}

/// Run the fixture profile, then replace the `test` stage logs with invented content so the
/// gaps are known. Returns the repository and the run ID.
fn steps_repo(stdout: &str, stderr: &str) -> (Repo, String) {
    let r = Repo::new();
    let (_, value) = r.verify();
    let stage = stages(&value, "test");
    fs::write(stage["stdout"].as_str().unwrap(), stdout).unwrap();
    if let Some(path) = stage["stderr"].as_str().filter(|p| !p.is_empty()) {
        fs::write(path, stderr).unwrap();
    }
    let id = value["run_id"].as_str().unwrap().to_string();
    (r, id)
}

const STEPS_LOG: &str = "header without stamp\n\
2026-01-01T00:00:00.000Z\tconfigure start\n\
2026-01-01T00:00:01.500Z\tdownloading deps\n\
2026-01-01T00:00:31.600Z\tcompiling core\n\
2026-01-01T00:00:32.000Z\tdone\n";

#[test]
fn timings_steps_reports_largest_gap_with_opening_line() {
    let (r, id) = steps_repo(STEPS_LOG, "");
    let out = r.call(&[
        "timings",
        "--steps",
        "--run",
        id.as_str(),
        "--stage",
        "test",
        "--top",
        "1",
    ]);
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("stage test: span 32.0 s"), "{text}");
    let gap_line = "  30.1 s  stdout  after: downloading deps";
    assert!(text.contains(gap_line), "{text}");
    assert!(!text.contains("1.5 s"), "{text}");
    let latest = r.call(&["timings", "--steps", "--stage", "test"]);
    let latest_text = String::from_utf8(latest.stdout).unwrap();
    assert!(latest_text.contains(gap_line), "{latest_text}");
}

#[test]
fn timings_steps_reports_missing_timestamps_per_stage() {
    let (r, id) = steps_repo("old style line\nanother line\n", "old error line\n");
    let out = r.call(&[
        "timings",
        "--steps",
        "--run",
        id.as_str(),
        "--stage",
        "test",
    ]);
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    let expected = "stage test: no timestamps (run predates per-step logs)";
    assert!(text.contains(expected), "{text}");
}

#[test]
fn timings_steps_json_matches_text() {
    let (r, id) = steps_repo(STEPS_LOG, "");
    let args = [
        "timings",
        "--steps",
        "--run",
        id.as_str(),
        "--stage",
        "test",
    ];
    let text = String::from_utf8(r.call(&args).stdout).unwrap();
    let json = json_out(&r.call(&[args.as_slice(), &["--json"]].concat()));
    assert!(json["runs"].is_array());
    let stage = &json["steps"]["stages"][0];
    assert_eq!(json["steps"]["run_id"], id.as_str());
    assert_eq!(json["steps"]["top"], 10);
    assert_eq!(stage["stage"], "test");
    assert_eq!(stage["span_seconds"], 32.0);
    assert!(text.contains("stage test: span 32.0 s"), "{text}");
    let gaps = stage["gaps"].as_array().unwrap();
    assert_eq!(gaps.len(), 3);
    assert_eq!(gaps[0]["after"], "downloading deps");
    for gap in gaps {
        let line = format!(
            "  {:.1} s  {}  after: {}",
            gap["gap_seconds"].as_f64().unwrap(),
            gap["stream"].as_str().unwrap(),
            gap["after"].as_str().unwrap()
        );
        assert!(text.contains(&line), "{line} not in {text}");
    }
}

#[cfg(unix)]
#[test]
fn task_job_survives_start_call_has_one_wait_and_no_approval() {
    let mut r = Repo::new();
    r.config["stages"]["build"] = fixture_args("nap");
    r.save();
    open_task(&r);
    let out = r.call(&["task-verify", "--detach"]);
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    let id = text
        .lines()
        .next()
        .unwrap()
        .strip_prefix("STARTED job=")
        .unwrap();
    let early = r.call(&["job", "wait", id, "--timeout", "0"]);
    assert_eq!(early.status.code(), Some(1));
    assert_eq!(json_out(&early)["wait_timed_out"], true);
    assert!(!r.call(&["task-verify", "--detach"]).status.success());
    let result = r.call(&["job", "wait", id, "--timeout", "20"]);
    assert!(result.status.success(), "{:?}", result);
    let state = json_out(&result);
    assert_eq!(state["profiles"][0]["exit_code"], 0);
    assert!(state["profiles"][0]["fresh_run_id"].is_string());
    assert!(!r.call(&["complete"]).status.success());
}

#[cfg(unix)]
#[test]
fn task_job_stale_plan_is_a_terminal_failure_not_an_infinite_wait() {
    let r = Repo::new();
    open_task(&r);
    fs::write(r.root().join("new.c"), "int x;\n").unwrap();
    let out = r.call(&["task-verify", "--detach"]);
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    let id = text
        .lines()
        .next()
        .unwrap()
        .strip_prefix("STARTED job=")
        .unwrap();
    let out = r.call(&["job", "wait", id, "--timeout", "20"]);
    let diag = job_diagnostics(&r, id, &out);
    assert_eq!(out.status.code(), Some(1), "{diag}");
    assert_eq!(json_out(&out)["exit_code"], 2, "{diag}");
    assert!(json_out(&out)["error"].as_str().unwrap().contains("stale"));
}

#[cfg(unix)]
#[test]
fn detached_launch_reserves_verification_lock_before_child_startup() {
    let mut r = Repo::new();
    r.config["stages"]["build"] = fixture_args("nap");
    r.save();
    let (id, _, _) = detach_via_shell(&r, "");
    assert!(!r.call(&["verify", "--detach"]).status.success());
    assert!(r
        .call(&["progress", "--wait", &id, "--timeout", "20"])
        .status
        .success());
}

#[test]
fn iteration_rejects_ambiguous_lanes_and_never_supplies_completion_evidence() {
    let r = Repo::new();
    for args in [
        vec!["iterate", "--profile", "phase"],
        vec![
            "iterate",
            "--profile",
            "phase",
            "--target",
            "--all",
            "--tests",
            "x",
        ],
        vec![
            "iterate",
            "--profile",
            "phase",
            "--target",
            "unit",
            "--tests",
            "x",
        ],
    ] {
        assert!(!r.call(&args).status.success());
    }
    assert!(!r.root().join(".git/harness/runs").exists());
}

/// Single-lane profile whose test stage starts with `{harness}` and calls `check test`. The fixture
/// `ctest` and `cmake` are scripts in `fake-bin`; `testcases` is the JUnit body the fake `ctest`
/// writes, and its arguments are logged to `ctest-args.txt`.
#[cfg(unix)]
fn lane_repo(testcases: &str) -> Repo {
    use std::os::unix::fs::PermissionsExt;
    let mut r = Repo::new();
    r.config["profiles"]["lane"] = json!(["lane-test"]);
    r.config["stages"]["lane-configure"] = fixture_args("pass");
    r.config["stages"]["lane-build"] =
        json!({"argv":["{root}/fake-bin/cmake","--build","build"],"needs":["lane-configure"]});
    r.config["stages"]["lane-test"] = json!({"argv":["{harness}","check","test","--build","build","--report","{run}/lane-test.json"],"needs":["lane-build"],"coverage":["unit"],"report":"{run}/lane-test.json"});
    r.save();
    let bin = r.root().join("fake-bin");
    fs::create_dir_all(&bin).unwrap();
    let log = r.root().join("ctest-args.txt");
    let scripts = [
        ("cmake", "#!/bin/sh\nexit 0\n".to_owned()),
        (
            "ctest",
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"{}\"\nwhile [ $# -gt 0 ]; do\n  if [ \"$1\" = --output-junit ]; then out=\"$2\"; fi\n  shift\ndone\nprintf '%s' '<testsuite>{testcases}</testsuite>' > \"$out\"\n",
                log.display()
            ),
        ),
    ];
    for (name, body) in scripts {
        let path = bin.join(name);
        fs::write(&path, body).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    r
}

#[cfg(unix)]
fn lane_iterate(r: &Repo) -> Output {
    let path = format!(
        "{}:{}",
        r.root().join("fake-bin").display(),
        std::env::var("PATH").unwrap_or_default()
    );
    Command::new(BIN)
        .env_remove("HARNESS_LAUNCHER")
        .env_remove("HARNESS_TASK_JOB_ID")
        .env_remove("HARNESS_CONFIG")
        .env("PATH", path)
        .arg("--root")
        .arg(r.root())
        .args([
            "iterate",
            "--profile",
            "lane",
            "--target",
            "lane_target",
            "--tests",
            "lane_case",
        ])
        .output()
        .unwrap()
}

/// Read the iteration report named by the `report=` field of the final stdout line.
#[cfg(unix)]
fn iteration_report(output: &Output) -> Value {
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    let path = text
        .lines()
        .find_map(|line| line.split("report=").nth(1))
        .unwrap_or_else(|| panic!("no report= in iterate output: {text}"));
    serde_json::from_slice(&fs::read(path.trim()).unwrap()).unwrap()
}

/// A `{harness}` stage must reach the harness CLI even though `iterate` runs inside the repository
/// tool, whose own executable is not the CLI.
#[cfg(unix)]
#[test]
fn iterate_resolves_harness_placeholder_to_the_cli_not_the_check_binary() {
    let r = lane_repo("<testcase name=\"lane_case\"/>");
    let out = lane_iterate(&r);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let report = iteration_report(&out);
    assert_eq!(report["passed"], true);
    assert_eq!(report["completion_evidence"], false);
    assert_eq!(report["coverage"], json!([]));
    let test = report["stages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"] == "test")
        .unwrap();
    assert_eq!(test["status"], "passed");
    // The fixture check ran with the repository root and the iteration's test selection.
    let args = fs::read_to_string(r.root().join("ctest-args.txt")).unwrap();
    assert!(
        args.contains(&*r.root().join("build").to_string_lossy()),
        "{args}"
    );
    assert!(args.lines().any(|l| l == "lane_case"), "{args}");
}

/// A fixture check that reports no passing test cannot pass `iterate`, and the report never
/// carries completion evidence.
#[cfg(unix)]
#[test]
fn iterate_with_zero_passing_tests_fails_and_supplies_no_completion_evidence() {
    let r = lane_repo("");
    let out = lane_iterate(&r);
    assert!(!out.status.success());
    let report = iteration_report(&out);
    assert_eq!(report["passed"], false);
    assert_eq!(report["completion_evidence"], false);
    assert_eq!(report["coverage"], json!([]));
    assert_ne!(
        report["stages"].as_array().unwrap().last().unwrap()["status"],
        "passed"
    );
}

#[test]
fn sanitizer_partitions_and_consumer_targets_preserve_full_coverage_without_rebuilds() {
    let policy: Value = serde_json::from_str(include_str!("../policy/sanitizers.json")).unwrap();
    for lane in ["cpp-asan", "cpp-tsan"] {
        let main = &policy["stages"][format!("{lane}-test")]["argv"];
        let lifetime = &policy["stages"][format!("{lane}-lifetime-tests")]["argv"];
        let main = main.as_array().unwrap();
        let at = main.iter().position(|v| v == "--exclude-tests").unwrap();
        assert_eq!(&main[at + 1], lifetime.as_array().unwrap().last().unwrap());
    }
    let script = include_str!("../../../tests/cpp/check_installed_consumer.cmake");
    assert!(!script.contains("file(REMOVE_RECURSE \"${_dir}\")"));
    assert!(script.contains("--target\n        ${_targets}"));
}

#[test]
fn initialized_task_baseline_survives_incremental_commits() {
    let r = Repo::new();
    let baseline = r.git(&["rev-parse", "HEAD"]).trim().to_owned();
    assert!(r
        .call(&["task-init", "--kind", "sdk", "--id", "commit-loop"])
        .status
        .success());
    let path = r.root().join(".git/harness/tasks/commit-loop/task.json");
    let task: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(task["baseline"], baseline);
    fs::write(r.root().join("added.c"), "int increment;\n").unwrap();
    r.git(&["add", "added.c"]);
    r.git(&[
        "-c",
        "user.name=Fixture",
        "-c",
        "user.email=f@example.invalid",
        "commit",
        "-qm",
        "increment",
    ]);
    let task: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    assert_eq!(task["baseline"], baseline);
    assert_ne!(r.git(&["rev-parse", "HEAD"]).trim(), baseline);
}

#[cfg(unix)]
#[test]
fn task_job_cancel_records_non_success_and_does_not_grant_completion() {
    let mut r = Repo::new();
    r.config["stages"]["build"] = fixture_args("wait");
    r.save();
    open_task(&r);
    let out = r.call(&["task-verify", "--detach"]);
    let text = String::from_utf8(out.stdout).unwrap();
    let id = text
        .lines()
        .next()
        .unwrap()
        .strip_prefix("STARTED job=")
        .unwrap();
    // Wait for the worker snapshot, so cancellation reaches its registered signal handler.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let path = r
            .root()
            .join(".git/harness/jobs")
            .join(id)
            .join("status.json");
        let v: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        if v.get("note").is_none() {
            break;
        }
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(25));
    }
    assert!(r.call(&["job", "cancel", id]).status.success());
    let out = r.call(&["job", "wait", id, "--timeout", "20"]);
    assert!(!out.status.success());
    assert_eq!(json_out(&out)["status"], "cancelled");
    assert!(!r.call(&["complete"]).status.success());
}

#[test]
fn usage_report_deduplicates_ids_across_files_without_claiming_billing() {
    let r = Repo::new();
    let a = r.root().join(".git/harness/a.jsonl");
    fs::create_dir_all(a.parent().unwrap()).unwrap();
    fs::write(&a,"{\"message\":{\"id\":\"m\",\"usage\":{\"cache_read_input_tokens\":100,\"output_tokens\":2}}}\n{\"message\":{\"id\":\"m\",\"usage\":{\"cache_read_input_tokens\":100,\"output_tokens\":4}}}\n").unwrap();
    let b = r.root().join(".git/harness/b.jsonl");
    fs::copy(&a, &b).unwrap();
    let out = r.call(&[
        "usage-report",
        "--input",
        a.to_str().unwrap(),
        "--input",
        b.to_str().unwrap(),
    ]);
    assert!(out.status.success());
    let data = json_out(&out);
    assert_eq!(data["observed_message_steps"], 1);
    assert_eq!(data["usage"]["cache_read_input_tokens"], 100);
    assert_eq!(data["usage"]["output_tokens"], 4);
    assert!(data["api_request_count"].is_null());
    assert!(data["actual_cost"].is_null());
}

#[cfg(unix)]
#[test]
fn relative_ctest_reports_resolve_against_root_and_preserve_exclusions() {
    use std::os::unix::fs::PermissionsExt;
    let r = Repo::new();
    let bin = r.root().join("fake-tools");
    fs::create_dir_all(&bin).unwrap();
    let script = bin.join("ctest");
    fs::write(
        &script,
        r#"#!/bin/sh
printf '%s\n' "$@" > ctest-argv.txt
while [ "$#" -gt 0 ]; do
  if [ "$1" = --output-junit ]; then shift; report="$1"; fi
  shift
done
case "$report" in /*) ;; *) exit 27;; esac
mkdir -p "$(dirname "$report")"
printf '<testsuite><testcase name="selected"/></testsuite>' > "$report"
"#,
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    let path = std::env::join_paths(std::iter::once(bin).chain(std::env::split_paths(
        &std::env::var_os("PATH").unwrap_or_default(),
    )))
    .unwrap();
    let out = Command::new(BIN)
        .env_remove("HARNESS_LAUNCHER")
        .env_remove("HARNESS_TASK_JOB_ID")
        .env_remove("HARNESS_CONFIG")
        .arg("--root")
        .arg(r.root())
        .args([
            "check",
            "test",
            "--build",
            "build/harness-cpp",
            "--tests",
            "cpp",
            "--exclude-tests",
            "lifetime",
            "--report",
            ".git/harness/relative.json",
        ])
        .env("PATH", path)
        .current_dir(r.root().parent().unwrap())
        .output()
        .unwrap();
    assert!(out.status.success(), "{:?}", out);
    assert!(r.root().join(".git/harness/relative.json").exists());
    assert!(r.root().join(".git/harness/relative.xml").exists());
    let argv = fs::read_to_string(r.root().join("ctest-argv.txt")).unwrap();
    assert!(argv.contains("-E\nlifetime\n"));
    assert!(argv.contains("-R\ncpp\n"));
}

#[cfg(unix)]
#[test]
fn detached_task_job_keeps_a_relative_startup_root_bound_to_the_checkout() {
    let r = Repo::new();
    open_task(&r);
    let out = Command::new(BIN)
        .env_remove("HARNESS_LAUNCHER")
        .env_remove("HARNESS_TASK_JOB_ID")
        .env_remove("HARNESS_CONFIG")
        .arg("--root")
        .arg(r.root().file_name().unwrap())
        .args(["task-verify", "--detach"])
        .current_dir(r.root().parent().unwrap())
        .output()
        .unwrap();
    assert!(out.status.success(), "{:?}", out);
    let text = String::from_utf8(out.stdout).unwrap();
    let id = text
        .lines()
        .next()
        .unwrap()
        .strip_prefix("STARTED job=")
        .unwrap();
    assert!(r
        .call(&["job", "wait", id, "--timeout", "20"])
        .status
        .success());
}

#[cfg(unix)]
#[test]
fn markdown_formatter_requires_the_pin_and_only_receives_explicit_files() {
    use std::os::unix::fs::PermissionsExt;
    let r = Repo::new();
    fs::write(r.root().join("note.md"), "# Note\n").unwrap();
    fs::write(r.root().join(".prettierrc.json"), "{}").unwrap();
    let tool = r.root().join("prettier-fixture");
    fs::write(&tool,"#!/bin/sh\nif [ \"$1\" = --version ]; then echo 3.6.2; else printf '%s\\n' \"$@\" > formatter-argv; fi\n").unwrap();
    fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).unwrap();
    let out = Command::new(BIN)
        .env_remove("HARNESS_LAUNCHER")
        .env_remove("HARNESS_TASK_JOB_ID")
        .env_remove("HARNESS_CONFIG")
        .arg("--root")
        .arg(r.root())
        .args(["check", "markdown", "--file", "note.md", "--write"])
        .env("HARNESS_PRETTIER", &tool)
        .output()
        .unwrap();
    assert!(out.status.success(), "{:?}", out);
    let args = fs::read_to_string(r.root().join("formatter-argv")).unwrap();
    assert!(args.starts_with("--write\n"));
    assert!(args.contains(r.root().join("note.md").to_str().unwrap()));
    assert!(!r.call(&["check", "markdown"]).status.success());
    let out = Command::new(BIN)
        .env_remove("HARNESS_LAUNCHER")
        .env_remove("HARNESS_TASK_JOB_ID")
        .env_remove("HARNESS_CONFIG")
        .arg("--root")
        .arg(r.root())
        .args(["check", "markdown", "--file", "note.md"])
        .env("HARNESS_PRETTIER", r.root().join("missing"))
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("no implicit install"));
}

#[test]
fn unnamed_wait_pins_current_run_once_instead_of_switching_jobs() {
    let r = Repo::new();
    let root = r.root().join(".git/harness/runs");
    for id in ["run-a", "run-b"] {
        fs::create_dir_all(root.join(id)).unwrap();
    }
    let snapshot = |id: &str, status: &str| json!({"run_id":id,"profile":"phase","status":status,"owner_pid":std::process::id(),"finished_stages":0,"total_stages":0,"stages":[]});
    fs::write(
        root.join("run-a/progress.json"),
        snapshot("run-a", "running").to_string(),
    )
    .unwrap();
    fs::write(
        root.join("run-b/progress.json"),
        snapshot("run-b", "passed").to_string(),
    )
    .unwrap();
    fs::write(r.root().join(".git/harness/current"), "run-a").unwrap();
    let child = Command::new(BIN)
        .env_remove("HARNESS_LAUNCHER")
        .env_remove("HARNESS_TASK_JOB_ID")
        .env_remove("HARNESS_CONFIG")
        .arg("--root")
        .arg(r.root())
        .args(["progress", "--wait", "--timeout", "10"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    thread::sleep(Duration::from_millis(300));
    fs::write(r.root().join(".git/harness/current"), "run-b").unwrap();
    thread::sleep(Duration::from_millis(100));
    fs::write(
        root.join("run-a/progress.json"),
        snapshot("run-a", "failed").to_string(),
    )
    .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("run=run-a"));
}

#[test]
fn cross_namespace_job_pids_are_not_used_for_cancellation() {
    let r = Repo::new();
    let dir = r.root().join(".git/harness/jobs/job-context");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("status.json"),json!({"job_id":"job-context","status":"running","owner_pid":std::process::id(),"owner_context":"different-pid-namespace","profiles":[]}).to_string()).unwrap();
    fs::write(
        r.root().join(".git/harness/jobs/active.json"),
        json!({"job_id":"job-context","owner_pid":std::process::id()}).to_string(),
    )
    .unwrap();
    let out = r.call(&["job", "cancel", "job-context"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("PID namespace"));
    let out = r.call(&["job", "wait", "job-context", "--timeout", "0"]);
    let state = json_out(&out);
    assert_eq!(state["status"], "running");
    assert_eq!(state["owner_observable"], false);
    assert_eq!(state["wait_timed_out"], true);
}

#[cfg(unix)]
#[test]
fn detached_task_job_cannot_succeed_for_a_replaced_active_task() {
    let mut r = Repo::new();
    r.config["stages"]["build"] = fixture_args("nap");
    r.save();
    open_task(&r);
    let out = r.call(&["task-verify", "--detach"]);
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    let id = text
        .lines()
        .next()
        .unwrap()
        .strip_prefix("STARTED job=")
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !r.root().join(".git/harness/current").exists() {
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(25));
    }
    // Verification is now in flight. This file is deliberately outside source fingerprints.
    let active = r.root().join(".git/harness/active-task.json");
    let mut pointer: Value = serde_json::from_slice(&fs::read(&active).unwrap()).unwrap();
    pointer["activation_id"] = json!("replaced-during-run");
    fs::write(active, pointer.to_string()).unwrap();
    let out = r.call(&["job", "wait", id, "--timeout", "20"]);
    assert!(!out.status.success());
    let state = json_out(&out);
    assert_eq!(state["exit_code"], 2);
    assert!(state["error"].as_str().unwrap().contains("changed"));
}

#[cfg(unix)]
#[test]
fn sdk_bootstrap_builds_shared_runner_and_repository_utility_without_features() {
    let r = Repo::new();
    let launcher = r.root().join("tools/harness.sh");
    fs::write(&launcher, include_str!("../../harness.sh")).unwrap();
    fs::write(r.root().join("tools/harness/Cargo.toml"), "[workspace]\n").unwrap();
    fs::write(r.root().join("tools/harness/Cargo.lock"), "lock\n").unwrap();
    let fake_bin = r.root().join("fake-tools");
    let cargo = fake_bin.join("cargo");
    write_exec(
        &cargo,
        r###"#!/usr/bin/env bash
set -eu
printf '%s\n' "$@" >> "$HARNESS_BOOTSTRAP_ARGS"
mkdir -p "$HARNESS_BOOTSTRAP_ROOT/tools/harness/target/release" "$HARNESS_BOOTSTRAP_ROOT/tools/harness-cli/target/release"
printf '#!/usr/bin/env bash\nexit 0\n' > "$HARNESS_BOOTSTRAP_ROOT/tools/harness-cli/target/release/harness"
chmod 755 "$HARNESS_BOOTSTRAP_ROOT/tools/harness-cli/target/release/harness"
"###,
    );
    let old_binary = r.root().join("tools/harness/target/release/sdk-harness");
    fs::create_dir_all(old_binary.parent().unwrap()).unwrap();
    fs::write(&old_binary, "obsolete binary").unwrap();
    fs::write(old_binary.with_extension("srchash"), "obsolete stamp").unwrap();
    let args_path = r.root().join("bootstrap-args");
    let path = std::env::join_paths(
        std::iter::once(fake_bin).chain(std::env::split_paths(&std::env::var_os("PATH").unwrap())),
    )
    .unwrap();
    let out = Command::new("bash")
        .arg(&launcher)
        .arg("bootstrap")
        .env("PATH", path)
        .env("HARNESS_BOOTSTRAP_ARGS", &args_path)
        .env("HARNESS_BOOTSTRAP_ROOT", r.root())
        .env_remove("HARNESS_BIN")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let args = fs::read_to_string(args_path).unwrap();
    let words: Vec<_> = args.lines().collect();
    assert!(words
        .windows(4)
        .any(|w| w == ["-p", "harness-cli", "--bin", "harness"]));
    assert!(words.windows(2).any(|w| w == ["--bin", "pubnub-checks"]));
    assert!(!words.contains(&"--features"));
    assert!(r
        .root()
        .join("tools/harness-cli/target/release/harness.srchash")
        .is_file());
    assert!(!old_binary.exists());
    assert!(!old_binary.with_extension("srchash").exists());
}

#[cfg(unix)]
#[test]
fn bootstrap_never_stamps_a_binary_cargo_skipped_rebuilding() {
    let r = Repo::new();
    let launcher = r.root().join("tools/harness.sh");
    fs::write(&launcher, include_str!("../../harness.sh")).unwrap();
    let fake_bin = r.root().join("fake-tools");
    // Models cargo's mtime check: `build` keeps an existing binary and only creates a missing one;
    // `clean` is recorded. Only a clean followed by removal lets the new binary appear.
    write_exec(
        &fake_bin.join("cargo"),
        r###"#!/usr/bin/env bash
set -eu
bin="$HARNESS_BOOTSTRAP_ROOT/tools/harness-cli/target/release/harness"
printf '%s\n' "$1" >> "$HARNESS_BOOTSTRAP_ROOT/cargo-calls"
if [ "$1" = build ] && [ ! -e "$bin" ]; then
    mkdir -p "$(dirname "$bin")"
    printf '#!/usr/bin/env bash\necho new\nexit 0\n' > "$bin"
    chmod 755 "$bin"
fi
"###,
    );
    let bin = r.root().join("tools/harness-cli/target/release/harness");
    fs::create_dir_all(bin.parent().unwrap()).unwrap();
    write_exec(&bin, "#!/usr/bin/env bash\necho old\nexit 0\n");
    // A stamp that differs from the source hash: the binary is stale though cargo sees fresh mtimes.
    fs::write(bin.with_extension("srchash"), "old-hash\n").unwrap();
    let path = std::env::join_paths(
        std::iter::once(fake_bin).chain(std::env::split_paths(&std::env::var_os("PATH").unwrap())),
    )
    .unwrap();
    let out = Command::new("bash")
        .arg(&launcher)
        .arg("bootstrap")
        .env("PATH", path)
        .env("HARNESS_BOOTSTRAP_ROOT", r.root())
        .env_remove("HARNESS_BIN")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let calls = fs::read_to_string(r.root().join("cargo-calls")).unwrap();
    assert!(calls.lines().any(|l| l == "clean"), "{calls}");
    assert!(
        fs::read_to_string(&bin).unwrap().contains("echo new"),
        "the old binary survived bootstrap"
    );
    assert_ne!(
        fs::read_to_string(bin.with_extension("srchash"))
            .unwrap()
            .trim(),
        "old-hash"
    );
}

#[test]
fn prettier_pin_has_one_source_and_the_precommit_hook_matches_it() {
    let policy: Value = serde_json::from_str(include_str!("../harness.json")).unwrap();
    let pin = policy["repository_tool"]["options"]["prettier_version"]
        .as_str()
        .expect("harness.json owns the prettier pin");
    let precommit = include_str!("../../../.pre-commit-config.yaml");
    let hook = regex::Regex::new(r"prettier@(\d+\.\d+\.\d+)")
        .unwrap()
        .captures(precommit)
        .expect("the pre-commit config pins prettier")[1]
        .to_owned();
    assert_eq!(
        hook, pin,
        "pre-commit prettier pin drifted from harness.json"
    );
    // The repository utility must not carry a second literal of the version.
    let toolchain = include_str!("../checks/toolchain.rs");
    assert!(
        !toolchain.contains(pin),
        "toolchain.rs must read the pin through harness_core::checks::pinned_prettier"
    );
}

#[test]
fn agent_docs_check_reads_shared_check_names_from_help() {
    let script = include_str!("../../check-agent-docs.py");
    for name in harness_core::checks::SHARED_CHECKS {
        assert!(
            !script.contains(&format!("\"{name}\"")),
            "check-agent-docs.py hard-codes the shared check {name}"
        );
    }
    assert!(script.contains("shared_checks"));
    assert!(
        script.contains("UNKNOWN CHECK"),
        "an unknown check name must still fail"
    );
}

#[test]
fn configured_denials_open_with_a_replacement_that_names_real_commands() {
    let launcher = include_str!("../../harness.sh");
    for name in harness_core::command_policy::LAUNCHER_COMMANDS {
        assert!(
            launcher.contains(&format!("\"${{1:-}}\" = {name}")),
            "the SDK launcher does not run {name}"
        );
    }
    let policy: Value = serde_json::from_str(include_str!("../harness.json")).unwrap();
    let rules = policy["hooks"]["tool_guard"]["rules"].as_array().unwrap();
    assert!(!rules.is_empty());
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut messages: Vec<&str> = rules
        .iter()
        .map(|r| r["message"].as_str().unwrap())
        .collect();
    for message in &messages {
        assert!(message.starts_with("Run instead: `"), "{message}");
    }
    messages.push(policy["hooks"]["shell_rules"].as_str().unwrap());
    for message in messages {
        for segment in message.split('`').skip(1).step_by(2) {
            let Some(rest) = segment.strip_prefix("bash tools/harness.sh ") else {
                // Another launcher script must exist in the checkout.
                if let Some(script) = segment.strip_prefix("bash ") {
                    let path = script.split_whitespace().next().unwrap();
                    assert!(root.join(path).is_file(), "{segment}");
                }
                continue;
            };
            let first = rest.split_whitespace().next().unwrap();
            if first.chars().all(|c| c.is_ascii_uppercase()) {
                continue; // a placeholder such as CMD
            }
            assert!(
                harness_core::machine::COMMANDS.contains(&first)
                    || harness_core::command_policy::LAUNCHER_COMMANDS.contains(&first),
                "{segment}: {first} is neither a help id nor a launcher command"
            );
            // The policy loads: help knows the command (check actions come from the repository).
            if harness_core::machine::COMMANDS.contains(&first) && first != "check" {
                assert!(harness_core::machine::command(first).is_ok(), "{segment}");
            }
        }
    }
}

/// Run `bootstrap --json` against a stub cargo; `cargo_body` runs after the stub's common prologue.
#[cfg(unix)]
fn bootstrap_json(r: &Repo, cargo_body: &str) -> (Option<i32>, String, Value) {
    let launcher = r.root().join("tools/harness.sh");
    fs::write(&launcher, include_str!("../../harness.sh")).unwrap();
    fs::write(r.root().join("tools/harness/Cargo.toml"), "[workspace]\n").unwrap();
    fs::write(r.root().join("tools/harness/Cargo.lock"), "lock\n").unwrap();
    let fake_bin = r.root().join("fake-tools");
    // The built runner answers `doctor --tools --json` the way the repository utility does.
    let runner = r.root().join("fake-runner.sh");
    write_exec(
        &runner,
        "#!/usr/bin/env bash\nif [[ \" $* \" == *\" doctor \"* ]]; then printf '%s\\n' '{\"kind\":\"repository_prerequisites\",\"ready\":false,\"schema_version\":1,\"tools\":[{\"name\":\"cmake\",\"ready\":false,\"status\":\"missing\",\"detail\":\"not \\\"found\\\"\",\"key\":\"cmake\"},{\"name\":\"jq\",\"ready\":true,\"status\":\"ok\",\"detail\":\"found\",\"key\":\"jq\"}],\"proposed_install_argv\":[],\"notes\":[],\"execution\":\"none\"}'; exit 2; fi\nexit 0\n",
    );
    write_exec(
        &fake_bin.join("cargo"),
        &format!(
            "#!/usr/bin/env bash\nset -u\nmkdir -p \"$HARNESS_BOOTSTRAP_ROOT/tools/harness/target/release\" \"$HARNESS_BOOTSTRAP_ROOT/tools/harness-cli/target/release\"\ncp \"$HARNESS_BOOTSTRAP_RUNNER\" \"$HARNESS_BOOTSTRAP_ROOT/tools/harness-cli/target/release/harness\"\n{cargo_body}\n"
        ),
    );
    let path = std::env::join_paths(
        std::iter::once(fake_bin).chain(std::env::split_paths(&std::env::var_os("PATH").unwrap())),
    )
    .unwrap();
    let out = Command::new("bash")
        .arg(&launcher)
        .args(["bootstrap", "--json"])
        .env("PATH", path)
        .env("HARNESS_BOOTSTRAP_ROOT", r.root())
        .env("HARNESS_BOOTSTRAP_RUNNER", &runner)
        .env_remove("HARNESS_BIN")
        .output()
        .unwrap();
    let stdout = String::from_utf8(out.stdout).unwrap();
    let value: Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("{e}: {stdout} / {}", String::from_utf8_lossy(&out.stderr)));
    (out.status.code(), stdout, value)
}

/// Validate a bootstrap result against the schema the CLI serves as `schema --name bootstrap`.
#[cfg(unix)]
fn assert_bootstrap_schema(value: &Value) {
    let schema: Value = serde_json::from_str(include_str!(
        "../../harness-cli/schemas/bootstrap.schema.json"
    ))
    .unwrap();
    let errors = harness_core::policy_validation::validate_instance(&schema, value).unwrap();
    assert!(errors.is_empty(), "{errors:?} for {value}");
}

#[cfg(unix)]
#[test]
fn bootstrap_json_embeds_the_doctor_report_and_matches_the_bootstrap_schema() {
    let r = Repo::new();
    let (code, _, value) = bootstrap_json(&r, "exit 0");
    assert_eq!(code, Some(0));
    assert_eq!(value["kind"], "bootstrap");
    assert_eq!(value["status"], "passed");
    assert_eq!(value["exit_code"], 0);
    assert_eq!(value["ready"], false);
    assert!(value["log"].as_str().unwrap().ends_with("bootstrap.log"));
    let tools = value["prerequisites"]["tools"].as_array().unwrap();
    assert_eq!(tools[0]["status"], "missing");
    assert_eq!(tools[0]["detail"], "not \"found\"");
    assert_eq!(tools[1]["status"], "ok");
    assert_bootstrap_schema(&value);
}

#[cfg(unix)]
#[test]
fn bootstrap_json_escapes_every_control_character_of_a_failed_build() {
    let r = Repo::new();
    let (code, stdout, value) = bootstrap_json(
        &r,
        "printf 'error: bad \"q\" back\\\\slash\\ttab\\001ctl\\n'\nexit 3",
    );
    assert_eq!(code, Some(3));
    assert!(
        !stdout.bytes().any(|b| b < 0x20 && b != b'\n'),
        "{stdout:?}"
    );
    assert_eq!(value["status"], "failed");
    assert_eq!(value["exit_code"], 3);
    assert!(value["ready"].is_null() && value["prerequisites"].is_null());
    assert_eq!(
        value["errors"][0],
        "error: bad \"q\" back\\slash\ttab\u{1}ctl"
    );
    assert_bootstrap_schema(&value);
}

#[test]
fn repository_checks_have_focused_machine_metadata_without_a_cargo_feature() {
    let r = Repo::new();
    let caps = r.call(&["capabilities", "--repository"]);
    assert!(caps.status.success());
    assert_eq!(json_out(&caps)["repository"]["transport"], "executable-v1");
    for name in ["lint", "ast", "cpp-drift", "cpp-tidy", "c99", "test"] {
        let command = format!("check {name}");
        let out = r.call(&["help", "--json", "--command", &command]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let data = json_out(&out);
        assert_eq!(data["id"], command);
        assert!(data["options"].is_array());
    }
    let doctor = r.call(&["doctor", "--tools", "--json"]);
    let data = json_out(&doctor);
    assert_eq!(data["kind"], "repository_prerequisites");
    assert!(data["ready"].is_boolean());
    assert!(data["proposed_install_argv"].is_array());
}

#[test]
fn invalid_repository_tool_pin_is_blocked_instead_of_silently_using_a_default() {
    let mut r = Repo::new();
    r.config["repository_tool"]["options"]["tidy_major"] = json!("22");
    r.save();
    let out = r.call(&["verify", "--json"]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(json_out(&out)["kind"], "error");
    assert!(String::from_utf8_lossy(&out.stderr).contains("positive integer"));
}

#[test]
fn effective_toolchain_reports_metadata_and_rejects_mismatches() {
    let mut r = Repo::new();
    r.config["source_roots"] = json!(["src"]);
    r.save();
    let build = r.root().join("build/fixture");
    fs::create_dir_all(build.join("CMakeFiles/3.30.0")).unwrap();
    fs::create_dir_all(r.root().join("src")).unwrap();
    fs::write(r.root().join("src/test.c"), "int value;\n").unwrap();
    fs::write(build.join("CMakeCache.txt"), "CMAKE_CACHE_MAJOR_VERSION:INTERNAL=3\nCMAKE_CACHE_MINOR_VERSION:INTERNAL=30\nCMAKE_CACHE_PATCH_VERSION:INTERNAL=0\nCMAKE_C_COMPILER:FILEPATH=/fixture/clang\n").unwrap();
    fs::write(
        build.join("CMakeFiles/3.30.0/CMakeCCompiler.cmake"),
        "set(CMAKE_C_COMPILER_ID \"AppleClang\")\nset(CMAKE_C_COMPILER_VERSION \"16.0\")\n",
    )
    .unwrap();
    let write_db = |opt: &str| {
        fs::write(
            build.join("compile_commands.json"),
            serde_json::to_vec(&json!([{
                "directory":r.root(),"file":r.root().join("src/test.c"),
                "arguments":["clang","-arch","arm64",opt,"-fsanitize=thread","-c","src/test.c"]
            }]))
            .unwrap(),
        )
        .unwrap();
    };
    write_db("-O1");
    let args = [
        "check",
        "effective",
        "--build",
        "build/fixture",
        "--expect-compiler-id",
        "AppleClang",
        "--expect-target-arch",
        "arm64",
        "--require-optimized",
        "--require-sanitizer",
        "thread",
    ];
    let out = r.call(&args);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["toolchain"]["c"]["version"], "16.0");
    for (at, value) in [(5, "GNU"), (7, "x86_64")] {
        let mut bad = args;
        bad[at] = value;
        assert!(!r.call(&bad).status.success());
    }
    write_db("-O0");
    assert!(!r.call(&args).status.success());
}

#[test]
fn compiler_lanes_are_explicit_and_commit_stays_small() {
    let root = sdk_root();
    let policy: Value =
        serde_json::from_slice(&fs::read(root.join("tools/harness/harness.json")).unwrap())
            .unwrap();
    let compilers: Value = serde_json::from_slice(
        &fs::read(root.join("tools/harness/policy/compilers.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(policy["profiles"]["commit"]["stages"], json!(["lint"]));
    for (lane, id) in [
        ("gcc", "GNU"),
        ("clang", "Clang"),
        ("appleclang", "AppleClang"),
    ] {
        for transport in ["curl", "socket"] {
            let name = format!("{lane}-{transport}-effective");
            let argv = compilers["stages"][&name]["argv"].as_array().unwrap();
            assert!(argv
                .windows(2)
                .any(|a| a[0] == "--expect-compiler-id" && a[1] == id));
        }
        assert!(!policy["profiles"]["phase"]["stages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s.as_str().unwrap().starts_with(lane)));
    }
    let sanitizers: Value = serde_json::from_slice(
        &fs::read(root.join("tools/harness/policy/sanitizers.json")).unwrap(),
    )
    .unwrap();
    for (name, stage) in sanitizers["stages"].as_object().unwrap() {
        if name.contains("tsan") && name.ends_with("-effective") {
            assert!(stage["argv"]
                .as_array()
                .unwrap()
                .contains(&json!("--require-optimized")));
        }
    }
}

#[test]
fn dependency_profiles_do_not_expand_checkpoint_or_phase() {
    let root = sdk_root();
    let policy: Value =
        serde_json::from_slice(&fs::read(root.join("tools/harness/harness.json")).unwrap())
            .unwrap();
    assert_eq!(policy["profiles"]["commit"]["stages"], json!(["lint"]));
    for profile in ["edit", "commit", "phase"] {
        for stage in policy["profiles"][profile]["stages"].as_array().unwrap() {
            assert!(!stage.as_str().unwrap().contains("optional-deps"));
            assert_ne!(stage, "dependency-contracts");
        }
    }
    let matrix: Value = serde_json::from_slice(
        &fs::read(root.join("tools/harness/policy/dependencies.json")).unwrap(),
    )
    .unwrap();
    let flags = matrix["stages"]["no-optional-deps-configure"]["argv"]
        .as_array()
        .unwrap();
    for package in ["OpenSSL", "MbedTLS", "CURL", "ZLIB", "nlohmann_json"] {
        assert!(flags.contains(&json!(format!("-DCMAKE_DISABLE_FIND_PACKAGE_{package}=ON"))));
    }
    assert_eq!(
        matrix["stages"]["no-optional-deps-effective"]["coverage"],
        json!(["optional-dependencies-disabled-build"])
    );
}

#[test]
#[ignore = "native CMake contract and negative-control test; run explicitly with CMake on PATH"]
fn configuration_contracts_reject_unexpected_success_and_unrelated_errors() {
    let original = sdk_root();
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    for rel in [
        "cmake/dependencies.cmake",
        "cmake/providers.cmake",
        "tools/harness/checks/config-contracts.cmake",
        "tools/harness/checks/config-probe/CMakeLists.txt",
    ] {
        let dest = root.join(rel);
        fs::create_dir_all(dest.parent().unwrap()).unwrap();
        fs::copy(original.join(rel), dest).unwrap();
    }
    let probe = root.join("tools/harness/checks/config-probe/CMakeLists.txt");
    let source = fs::read_to_string(&probe).unwrap();
    for (case, replacement, expected_success) in [
        ("normal", "pubnub_resolve_openssl()", true),
        (
            "unexpected-success",
            "message(STATUS \"no resolution\")",
            false,
        ),
        (
            "unrelated-error",
            "message(FATAL_ERROR \"unrelated compiler problem\")",
            false,
        ),
    ] {
        fs::write(
            &probe,
            source.replacen("pubnub_resolve_openssl()", replacement, 1),
        )
        .unwrap();
        let output = Command::new("cmake")
            .arg(format!("-DPN_ROOT={}", root.display()))
            .arg(format!("-DPN_WORK={}", root.join(case).display()))
            .arg("-P")
            .arg(root.join("tools/harness/checks/config-contracts.cmake"))
            .output()
            .expect("native test requires cmake");
        assert_eq!(
            output.status.success(),
            expected_success,
            "{case}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        if !expected_success {
            assert!(String::from_utf8_lossy(&output.stderr).contains("FAIL required-openssl"));
        }
    }
}

// ---- task approvals, plan documents, placeholders and edit scope ----

/// Repository whose `sdk` kind requires all three approvals and both review scopes.
fn approval_repo() -> Repo {
    let mut r = Repo::new();
    r.config["task_types"] = json!({"sdk":{"required_decisions":[],"fixed_decisions":{},"required_coverage":[],"required_reviews":["sdk-contract","embedded-compatibility"],"required_approvals":["intent","spec","plan"]}});
    r.config["review_roles"] = json!({"sdk-contract":"sdk-contract-reviewer","embedded-compatibility":"embedded-arch-reviewer"});
    r.save();
    // A task begins on a clean tree: task-init refuses a tree with uncommitted changes.
    r.commit_all();
    r
}

const PLAN_TEXT: &str = "# Plan\n\n## Edit paths\n\n- tools/\n- src/feature.c\n\n## Red targets\n\n| Requirement | CTest test | Expected failure |\n|---|---|---|\n";
/// The waiver table that makes R1 reviewed-only; append it to `PLAN_TEXT`.
const PLAN_WAIVER: &str =
    "\n## Reviewed-only exceptions\n\n| Requirement | Reason |\n|---|---|\n| R1 | fixture exercises the workflow |\n";
/// spec.md of the `tasks_task` fixture: one requirement whose body equals the task outcome.
const SPEC_TEXT: &str = "# Spec\n\n## Requirements\n\n### R1\n\nUnit suite passes\n";

/// Write `tasks/ID/` in the runtime directory with a reviewed-only `sdk` task and intent.md only; spec.md and
/// plan.md follow their earlier approval (see `write_stage`, `approve_all`).
fn tasks_task(r: &Repo, id: &str) -> PathBuf {
    let dir = r.root().join(".git/harness/tasks").join(id);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("intent.md"), "intent\n").unwrap();
    let path = dir.join("task.json");
    fs::write(&path,json!({"schema_version":1,"kind":"sdk","baseline":"HEAD","profiles":["phase"],"requirements":[{"id":"R1","outcome":"Unit suite passes","evidence_required":["unit"]}],"decisions":{},"unresolved":[],"review_scopes":["sdk-contract","embedded-compatibility"]}).to_string()).unwrap();
    path
}

fn approve(r: &Repo, task: &Path, stage: &str, reference: &str) -> Output {
    r.call(&[
        "task-approve",
        "--input",
        task.to_str().unwrap(),
        "--stage",
        stage,
        "--approver-ref",
        reference,
        "--decision",
        "approved as written",
    ])
}

fn assess_gaps(r: &Repo, task: &Path) -> Vec<String> {
    let out = r.call(&["task-assess", "--input", task.to_str().unwrap()]);
    json_out(&out)["gaps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| g.as_str().unwrap().to_owned())
        .collect()
}

/// Write the default spec.md or plan.md of the `tasks_task` fixture.
fn write_stage(task: &Path, stage: &str) {
    let dir = task.parent().unwrap();
    match stage {
        "spec" => fs::write(dir.join("spec.md"), SPEC_TEXT).unwrap(),
        "plan" => fs::write(dir.join("plan.md"), format!("{PLAN_TEXT}{PLAN_WAIVER}")).unwrap(),
        _ => {}
    }
}

/// Approve intent, spec and plan in order, writing each later document only after the earlier
/// approval. An existing spec.md or plan.md keeps its content but is set aside until its turn.
fn approve_all(r: &Repo, task: &Path) {
    let dir = task.parent().unwrap();
    let keep = |name: &str| {
        let text = fs::read_to_string(dir.join(name)).ok();
        let _ = fs::remove_file(dir.join(name));
        text
    };
    let (spec, plan) = (keep("spec.md"), keep("plan.md"));
    for stage in ["intent", "spec", "plan"] {
        match (stage, &spec, &plan) {
            ("spec", Some(text), _) => fs::write(dir.join("spec.md"), text).unwrap(),
            ("plan", _, Some(text)) => fs::write(dir.join("plan.md"), text).unwrap(),
            _ => write_stage(task, stage),
        }
        assert!(approve(r, task, stage, "ref-1").status.success(), "{stage}");
    }
}

#[test]
fn assessment_flags_every_unreplaced_placeholder() {
    let mut r = Repo::new();
    r.config["task_types"] = json!({"sdk":{"required_decisions":[],"fixed_decisions":{},"required_coverage":[],"required_reviews":["review-scope-a"]}});
    r.save();
    r.commit_all();
    assert!(r
        .call(&["task-init", "--kind", "sdk", "--id", "P-1"])
        .status
        .success());
    let file = r.root().join(".git/harness/tasks/P-1/task.json");
    let gaps = assess_gaps(&r, &file);
    assert!(gaps.contains(&"placeholder not replaced: R1 outcome".to_owned()));
    assert!(gaps.contains(
        &"placeholder not replaced: R1 evidence label REPLACE-WITH-COVERAGE-LABEL".to_owned()
    ));
    let mut doc: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    doc["decisions"] = json!({"ownership":"  REPLACE with the decision"});
    fs::write(&file, doc.to_string()).unwrap();
    write_task_plan(&file, &[("R1", "REPLACE-test-name")], &[]);
    let gaps = assess_gaps(&r, &file);
    assert!(gaps.contains(&"placeholder not replaced: R1 test REPLACE-test-name".to_owned()));
    assert!(gaps.contains(&"placeholder not replaced: decision ownership".to_owned()));
}

#[test]
fn assessment_reports_unverified_test_names_without_a_gap() {
    let r = Repo::new();
    let task = task_input(&r);
    fs::create_dir_all(r.root().join("tests/core")).unwrap();
    fs::write(
        r.root().join("tests/core/CMakeLists.txt"),
        "add_test(NAME literal_case COMMAND x)\nforeach(n a b)\n add_test(NAME gen_${n} COMMAND x)\nendforeach()\n",
    )
    .unwrap();
    write_task_plan(
        &task,
        &[("R1", "literal_case"), ("R1", "gen_a"), ("R1", "literal")],
        &[],
    );
    let report = json_out(&r.call(&["task-assess", "--input", task.to_str().unwrap()]));
    let unverified: Vec<&str> = report["unverified_static"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["test"].as_str().unwrap())
        .collect();
    // A name inside a longer identifier is not a literal match.
    assert_eq!(unverified, ["gen_a", "literal"]);
    assert!(report["unverified_static"][0]["note"]
        .as_str()
        .unwrap()
        .contains("verified by completion junit match"));
    assert_eq!(report["ready"], true, "{report}");
}

#[test]
fn required_approvals_are_gaps_with_or_without_an_approvals_block() {
    let r = approval_repo();
    let task = tasks_task(&r, "A-1");
    let count = |gaps: &[String], stage: &str| {
        gaps.iter()
            .filter(|g| **g == format!("human approval required: {stage}"))
            .count()
    };
    let gaps = assess_gaps(&r, &task);
    for stage in ["intent", "spec", "plan"] {
        assert_eq!(count(&gaps, stage), 1, "{stage}: {gaps:?}");
    }
    // A present block with only intent adds no duplicate for spec or plan.
    assert!(approve(&r, &task, "intent", "ref-1").status.success());
    let gaps = assess_gaps(&r, &task);
    assert_eq!(count(&gaps, "intent"), 0, "{gaps:?}");
    assert_eq!(count(&gaps, "spec"), 1, "{gaps:?}");
    assert_eq!(count(&gaps, "plan"), 1, "{gaps:?}");
    // A kind without the key keeps the old behavior: no block, no gap.
    let mut r = r;
    r.config["task_types"]["plain"] = json!({"required_decisions":[],"fixed_decisions":{},"required_coverage":[],"required_reviews":["sdk-contract","embedded-compatibility"]});
    r.save();
    let plain = task_input(&r);
    let mut doc: Value = serde_json::from_slice(&fs::read(&plain).unwrap()).unwrap();
    doc["kind"] = json!("plain");
    fs::write(&plain, doc.to_string()).unwrap();
    assert!(!assess_gaps(&r, &plain)
        .iter()
        .any(|g| g.starts_with("human approval required")));
}

#[test]
fn task_approve_records_ordered_digests_and_refuses_bad_input() {
    let r = approval_repo();
    let task = tasks_task(&r, "A-2");
    // Order: spec needs intent first.
    write_stage(&task, "spec");
    let early = approve(&r, &task, "spec", "ref-1");
    assert_eq!(early.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&early.stderr).contains("intent"));
    fs::remove_file(task.parent().unwrap().join("spec.md")).unwrap();
    for (reference, decision) in [(" ", "ok"), ("ref", "  ")] {
        let out = r.call(&[
            "task-approve",
            "--input",
            task.to_str().unwrap(),
            "--stage",
            "intent",
            "--approver-ref",
            reference,
            "--decision",
            decision,
        ]);
        assert_eq!(out.status.code(), Some(2), "{reference:?} {decision:?}");
    }
    let missing = tasks_task(&r, "A-3");
    fs::remove_file(missing.parent().unwrap().join("intent.md")).unwrap();
    assert_eq!(approve(&r, &missing, "intent", "r").status.code(), Some(2));
    let outside = task_input(&r);
    assert_eq!(approve(&r, &outside, "intent", "r").status.code(), Some(2));
    assert_eq!(approve(&r, &task, "later", "r").status.code(), Some(2));
    // Nothing was written by the refusals.
    let doc: Value = serde_json::from_slice(&fs::read(&task).unwrap()).unwrap();
    assert!(doc.get("approvals").is_none());

    let out = approve(&r, &task, "intent", "ref-1");
    assert!(out.status.success());
    let first = json_out(&out);
    let dir = task.parent().unwrap();
    let blob = |name: &str| {
        r.git(&[
            "hash-object",
            "--no-filters",
            "--",
            dir.join(name).to_str().unwrap(),
        ])
        .trim()
        .to_owned()
    };
    assert_eq!(first["stage"], "intent");
    assert_eq!(first["path"], "A-2/intent.md");
    assert_eq!(first["digest"], blob("intent.md"));
    assert_eq!(first["prerequisites"], json!([]));
    assert_eq!(first["decision_recorded"], true);
    write_stage(&task, "spec");
    let spec = json_out(&approve(&r, &task, "spec", "ref-2"));
    assert_eq!(spec["prerequisites"], json!([blob("intent.md")]));
    write_stage(&task, "plan");
    let plan = json_out(&approve(&r, &task, "plan", "ref-3"));
    assert_eq!(
        plan["prerequisites"],
        json!([blob("intent.md"), blob("spec.md")])
    );
    let doc: Value = serde_json::from_slice(&fs::read(&task).unwrap()).unwrap();
    assert_eq!(doc["approvals"]["spec"]["approver_ref"], "ref-2");
    assert_eq!(doc["approvals"]["spec"]["decision"], "approved as written");
    let gaps = assess_gaps(&r, &task);
    assert!(gaps.is_empty(), "{gaps:?}");

    // Editing an approved file stales it; its dependents cannot be approved over it.
    fs::write(dir.join("intent.md"), "intent changed\n").unwrap();
    let gaps = assess_gaps(&r, &task);
    assert!(
        gaps.iter()
            .any(|g| g.starts_with("stale human approval: intent")),
        "{gaps:?}"
    );
    let refused = approve(&r, &task, "spec", "ref-4");
    assert_eq!(refused.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&refused.stderr).contains("stale human approval"));
}

#[test]
fn legacy_approval_without_decision_still_parses() {
    let r = approval_repo();
    let task = tasks_task(&r, "A-4");
    assert!(approve(&r, &task, "intent", "ref-1").status.success());
    let mut doc: Value = serde_json::from_slice(&fs::read(&task).unwrap()).unwrap();
    doc["approvals"]["intent"]
        .as_object_mut()
        .unwrap()
        .remove("decision");
    fs::write(&task, doc.to_string()).unwrap();
    let gaps = assess_gaps(&r, &task);
    assert!(!gaps.iter().any(|g| g.contains("intent")), "{gaps:?}");
}

/// Stderr of `out` as text.
fn stderr_text(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// `plan.md` with Edit paths limited to `tools/` and a waived R1, for scope tests.
const SCOPED_PLAN: &str = "# Plan\n\n## Edit paths\n\n- tools/\n\n## Red targets\n\n| Requirement | CTest test | Expected failure |\n|---|---|---|\n\n## Reviewed-only exceptions\n\n| Requirement | Reason |\n|---|---|\n| R1 | fixture exercises the workflow |\n";

/// Initialize task `id` of kind `sdk` with `extra` arguments; returns its task.json path.
fn init_task(r: &Repo, id: &str, extra: &[&str]) -> (Output, PathBuf) {
    let mut args = vec!["task-init", "--kind", "sdk", "--id", id];
    args.extend_from_slice(extra);
    let out = r.call(&args);
    let path = r
        .root()
        .join(".git/harness/tasks")
        .join(id)
        .join("task.json");
    (out, path)
}

#[test]
fn task_init_refuses_dirty_tree_without_preexisting_choice() {
    let r = approval_repo();
    fs::create_dir_all(r.root().join("notes")).unwrap();
    fs::write(r.root().join("notes/pre.txt"), "left over\n").unwrap();
    let (out, file) = init_task(&r, "D-1", &["--json"]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr_text(&out));
    let error = &json_out(&out)["error"];
    assert_eq!(error["reason"], "dirty_tree");
    assert_eq!(error["files"], json!(["notes/pre.txt"]));
    assert_eq!(
        error["next_argv"],
        json!([
            "task-init",
            "--kind",
            "sdk",
            "--id",
            "D-1",
            "--preexisting",
            "adopt"
        ])
    );
    assert!(!file.exists(), "a refused init must write nothing");
    let (out, file) = init_task(&r, "D-1", &["--preexisting", "adopt"]);
    assert!(out.status.success(), "{}", stderr_text(&out));
    assert!(file.is_file());
    let doc: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    assert!(doc.get("preexisting").is_none(), "adopt records nothing");
    let (out, _) = init_task(&r, "D-2", &["--preexisting", "sideways"]);
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn task_init_carry_hides_untouched_preexisting_files_from_scope() {
    let r = approval_repo();
    fs::create_dir_all(r.root().join("notes")).unwrap();
    fs::write(r.root().join("notes/pre.txt"), "left over\n").unwrap();
    let (out, file) = init_task(&r, "C-1", &["--preexisting", "carry"]);
    assert!(out.status.success(), "{}", stderr_text(&out));
    let warning = stderr_text(&out);
    assert!(
        warning.contains("WARNING") && warning.contains("notes/pre.txt"),
        "{warning}"
    );
    assert!(
        !warning.contains('\u{1b}'),
        "no color off a terminal: {warning:?}"
    );
    let doc: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    let blob = r.git(&["hash-object", "--no-filters", "--", "notes/pre.txt"]);
    assert_eq!(doc["preexisting"], json!({"notes/pre.txt": blob.trim()}));
    assert_eq!(doc["baseline"], r.git(&["rev-parse", "HEAD"]).trim());
    fs::write(file.parent().unwrap().join("plan.md"), SCOPED_PLAN).unwrap();
    let assessed = json_out(&r.call(&["task-assess", "--input", file.to_str().unwrap()]));
    let gaps = assessed["gaps"].to_string();
    assert!(!gaps.contains("changed outside plan edit paths"), "{gaps}");
    assert_eq!(assessed["preexisting_unchanged"], json!(["notes/pre.txt"]));
    // The same file under adopt is the task's own change and must be inside the Edit paths.
    let (adopted, adopted_file) = init_task(&r, "C-2", &["--preexisting", "adopt"]);
    assert!(adopted.status.success());
    fs::write(adopted_file.parent().unwrap().join("plan.md"), SCOPED_PLAN).unwrap();
    let adopted = json_out(&r.call(&["task-assess", "--input", adopted_file.to_str().unwrap()]));
    assert!(adopted["gaps"]
        .to_string()
        .contains("changed outside plan edit paths: notes/pre.txt"));
    // Carry needs the HEAD baseline.
    r.git(&[
        "-c",
        "user.name=Harness Test",
        "-c",
        "user.email=harness@example.invalid",
        "commit",
        "-q",
        "--allow-empty",
        "-m",
        "later",
    ]);
    let (out, _) = init_task(
        &r,
        "C-3",
        &["--preexisting", "carry", "--baseline", "HEAD~1"],
    );
    assert_eq!(out.status.code(), Some(2), "{}", stderr_text(&out));
}

#[test]
fn task_init_carry_still_scopes_an_edited_preexisting_file() {
    let r = approval_repo();
    fs::create_dir_all(r.root().join("notes")).unwrap();
    fs::write(r.root().join("notes/pre.txt"), "left over\n").unwrap();
    let (out, file) = init_task(&r, "E-1", &["--preexisting", "carry"]);
    assert!(out.status.success(), "{}", stderr_text(&out));
    fs::write(file.parent().unwrap().join("plan.md"), SCOPED_PLAN).unwrap();
    let assess = || json_out(&r.call(&["task-assess", "--input", file.to_str().unwrap()]));
    assert_eq!(assess()["preexisting_unchanged"], json!(["notes/pre.txt"]));
    fs::write(
        r.root().join("notes/pre.txt"),
        "left over\nedited by the task\n",
    )
    .unwrap();
    let after = assess();
    assert!(
        after["gaps"]
            .to_string()
            .contains("changed outside plan edit paths: notes/pre.txt"),
        "{after}"
    );
    assert_eq!(after["preexisting_unchanged"], json!([]));
}

#[test]
fn task_approve_plan_refuses_changes_outside_edit_paths() {
    let r = approval_repo();
    let task = tasks_task(&r, "S-1");
    assert!(approve(&r, &task, "intent", "r").status.success());
    write_stage(&task, "spec");
    assert!(approve(&r, &task, "spec", "r").status.success());
    fs::write(task.parent().unwrap().join("plan.md"), SCOPED_PLAN).unwrap();
    fs::create_dir_all(r.root().join("src")).unwrap();
    fs::write(r.root().join("src/oops.c"), "int x;\n").unwrap();
    let refused = approve(&r, &task, "plan", "r");
    assert_eq!(refused.status.code(), Some(2));
    assert!(
        stderr_text(&refused)
            .contains("cannot approve plan: changed outside plan edit paths: src/oops.c"),
        "{}",
        stderr_text(&refused)
    );
    let doc: Value = serde_json::from_slice(&fs::read(&task).unwrap()).unwrap();
    assert!(doc["approvals"].get("plan").is_none());
    fs::remove_file(r.root().join("src/oops.c")).unwrap();
    assert!(approve(&r, &task, "plan", "r").status.success());
}

#[test]
fn task_approve_plan_refuses_unverifiable_red_row() {
    let r = approval_repo();
    let task = tasks_task(&r, "S-2");
    assert!(approve(&r, &task, "intent", "r").status.success());
    write_stage(&task, "spec");
    assert!(approve(&r, &task, "spec", "r").status.success());
    let dir = task.parent().unwrap();
    let plan = SCOPED_PLAN.replace(
        "|---|---|---|\n\n",
        "|---|---|---|\n| R1 | t_one | fails before the change |\n\n",
    );
    fs::write(
        dir.join("plan.md"),
        plan.replace("| R1 | fixture exercises the workflow |\n", ""),
    )
    .unwrap();
    fs::write(
        dir.join("red-baseline.md"),
        "| Requirement | CTest test | Observed | Run | Case |\n|---|---|---|---|---|\n| R1 | t_one | failed | iteration-missing | some_case |\n",
    )
    .unwrap();
    let refused = approve(&r, &task, "plan", "r");
    assert_eq!(refused.status.code(), Some(2), "{}", stderr_text(&refused));
    assert!(
        stderr_text(&refused).contains(
            "cannot approve plan: red baseline not verifiable: R1: red-baseline run iteration-missing not found"
        ),
        "{}",
        stderr_text(&refused)
    );
}

#[test]
fn plan_needs_edit_paths_red_targets_and_a_red_baseline() {
    let r = approval_repo();
    let task = tasks_task(&r, "A-5");
    let dir = task.parent().unwrap().to_path_buf();
    fs::write(dir.join("plan.md"), PLAN_TEXT).unwrap();
    let neither =
        "R1: plan.md has neither a Red targets row nor a Reviewed-only exceptions row".to_owned();
    let gaps = assess_gaps(&r, &task);
    assert!(gaps.contains(&neither), "{gaps:?}");
    // Red targets belong to plan.md; the observed results go in a separate evidence file.
    fs::write(
        dir.join("plan.md"),
        format!("{PLAN_TEXT}| R1 | case_one | assertion fails |\n"),
    )
    .unwrap();
    let gaps = assess_gaps(&r, &task);
    assert!(!gaps.contains(&neither), "{gaps:?}");
    assert!(gaps.contains(&"no red baseline: R1".to_owned()), "{gaps:?}");
    write_red_iteration(&task, &["case_one"]);
    fs::write(
        dir.join("red-baseline.md"),
        "| Requirement | Test | Observed | Run | Case |\n|---|---|---|---|---|\n| R1 | case_one | FAILED as expected | iteration-fixture | case_that_failed |\n",
    )
    .unwrap();
    let gaps = assess_gaps(&r, &task);
    assert!(!gaps.iter().any(|g| g.starts_with("no red")), "{gaps:?}");
    // A row whose run does not show the planned test failing is a gap.
    fs::write(
        dir.join("red-baseline.md"),
        "| R1 | case_one | FAILED as expected | iteration-missing | case_that_failed |\n",
    )
    .unwrap();
    let gaps = assess_gaps(&r, &task);
    assert!(
        gaps.contains(&"R1: red-baseline run iteration-missing not found".to_owned()),
        "{gaps:?}"
    );
    // A plan with an unverifiable red row cannot be approved (task_approve_plan_refuses_...), so
    // record a verifiable row first. Recording the baseline never stales an approval: approve,
    // then rewrite it.
    fs::write(
        dir.join("red-baseline.md"),
        "| R1 | case_one | FAILED as expected | iteration-fixture | case_that_failed |\n",
    )
    .unwrap();
    approve_all(&r, &task);
    fs::write(
        dir.join("red-baseline.md"),
        "| R1 | case_one | FAILED again | iteration-fixture | case_that_failed |\n",
    )
    .unwrap();
    assert!(assess_gaps(&r, &task).is_empty());
    // A plan without the section is a gap.
    fs::write(dir.join("plan.md"), "# Plan\n").unwrap();
    let gaps = assess_gaps(&r, &task);
    assert!(
        gaps.contains(&"plan.md has no Edit paths section".to_owned()),
        "{gaps:?}"
    );
}

#[test]
fn task_open_names_the_changed_document_and_the_replan_command() {
    let r = approval_repo();
    let task = tasks_task(&r, "A-6");
    approve_all(&r, &task);
    let dir = task.parent().unwrap().to_path_buf();
    let plan = dir.join("plan.json");
    let (task_s, plan_s) = (task.to_str().unwrap(), plan.to_str().unwrap());
    let planned = r.call(&["task-plan", "--input", task_s, "--output", plan_s]);
    assert!(planned.status.success());
    let stored: Value = serde_json::from_slice(&fs::read(&plan).unwrap()).unwrap();
    assert_eq!(stored["edit_paths"], json!(["tools/", "src/feature.c"]));
    assert!(stored["documents"]["plan_md"].is_string());
    assert!(stored["documents"]["task_json"].is_string());
    assert!(stored["documents"]["approvals"].is_string());
    fs::write(dir.join("plan.md"), format!("{PLAN_TEXT}\nextra\n")).unwrap();
    let open = r.call(&[
        "task-open",
        "--input",
        task_s,
        "--plan",
        plan_s,
        "--reviews-dir",
        dir.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(open.status.code(), Some(2));
    let error = json_out(&open);
    assert_eq!(
        error["error"]["message"],
        "plan stale: .git/harness/tasks/A-6/plan.md changed; rerun task-plan"
    );
    assert_eq!(error["error"]["next_argv"][0], "task-plan");
    // An unready plan says to resolve gaps and rerun task-plan.
    fs::write(dir.join("plan.md"), PLAN_TEXT).unwrap();
    fs::write(dir.join("spec.md"), "spec edited\n").unwrap();
    let replanned = r.call(&["task-plan", "--input", task_s, "--output", plan_s]);
    assert_eq!(replanned.status.code(), Some(1));
    let open = r.call(&[
        "task-open",
        "--input",
        task_s,
        "--plan",
        plan_s,
        "--reviews-dir",
        dir.to_str().unwrap(),
        "--json",
    ]);
    let message = json_out(&open)["error"]["message"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(message.contains("plan not ready"), "{message}");
    assert!(message.contains("rerun task-plan"), "{message}");
}

#[test]
fn brief_and_complete_flag_paths_outside_edit_paths_and_changed_approvals() {
    let r = approval_repo();
    let task = tasks_task(&r, "A-7");
    let dir = task.parent().unwrap().to_path_buf();
    fs::write(dir.join("deviations.md"), "none\n").unwrap();
    approve_all(&r, &task);
    // The stray file appears after the plan was approved; approving it earlier is refused.
    fs::create_dir_all(r.root().join("other")).unwrap();
    fs::write(r.root().join("other/x.txt"), "x\n").unwrap();
    let plan = dir.join("plan.json");
    let (task_s, plan_s) = (task.to_str().unwrap(), plan.to_str().unwrap());
    assert!(r
        .call(&["task-plan", "--input", task_s, "--output", plan_s])
        .status
        .success());
    assert!(r
        .call(&[
            "task-open",
            "--input",
            task_s,
            "--plan",
            plan_s,
            "--reviews-dir",
            dir.to_str().unwrap()
        ])
        .status
        .success());
    assert!(r.call(&["task-verify", "--jobs", "1"]).status.success());
    let brief = json_out(&r.call(&["task-brief"]));
    let gaps: Vec<&str> = brief["gaps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| g.as_str().unwrap())
        .collect();
    assert!(
        gaps.contains(&"changed outside plan edit paths: other/x.txt"),
        "{gaps:?}"
    );
    assert!(
        !gaps
            .iter()
            .any(|g| g.contains("tools/harness/harness.json")),
        "{gaps:?}"
    );
    let artifacts = brief["approved_artifacts"].as_array().unwrap();
    for stage in ["intent", "spec", "plan"] {
        let row = artifacts.iter().find(|a| a["stage"] == stage).unwrap();
        assert_eq!(row["matches"], true);
        assert_eq!(row["recorded_digest"], row["current_digest"]);
        assert_eq!(row["path"], format!("A-7/{stage}.md"));
    }
    let deviations = artifacts
        .iter()
        .find(|a| a["stage"] == "deviations")
        .unwrap();
    assert_eq!(deviations["path"], "A-7/deviations.md");
    assert!(deviations["current_digest"].is_string());
    let done = json_out(&r.call(&["complete"]));
    assert!(done["missing"]
        .to_string()
        .contains("changed outside plan edit paths: other/x.txt"));
    // An approved file edited after approval is reported by the brief, with no contents inlined.
    fs::write(dir.join("intent.md"), "intent changed\n").unwrap();
    let brief = json_out(&r.call(&["task-brief"]));
    let row = brief["approved_artifacts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["stage"] == "intent")
        .unwrap()
        .clone();
    assert_eq!(row["matches"], false);
    assert!(brief["gaps"]
        .to_string()
        .contains("approved artifact changed since approval: intent"));
    assert!(!brief.to_string().contains("intent changed"));
}

#[test]
fn init_scaffold_points_at_the_approved_spec_and_task_approve() {
    let mut r = Repo::new();
    r.config["task_types"] = json!({"sdk":{"required_decisions":[],"fixed_decisions":{},"required_coverage":[],"required_reviews":["review-scope-a"]}});
    r.save();
    r.commit_all();
    let out = json_out(&r.call(&["task-init", "--kind", "sdk", "--id", "I-1"]));
    let file = r.root().join(".git/harness/tasks/I-1/task.json");
    let doc: Value = serde_json::from_slice(&fs::read(file).unwrap()).unwrap();
    assert_eq!(
        doc["requirements"][0]["outcome"],
        "REPLACE: observable behavior from the approved spec"
    );
    assert!(out["next"].to_string().contains("task-approve"));
    // Stage by stage: only intent.md is asked for before intent approval.
    assert!(out["next"][0].as_str().unwrap().contains("intent.md"));
    assert!(!out["next"].to_string().contains("spec.md"));
    assert!(!out["next"].to_string().contains("plan.md"));
    assert_eq!(out["assessment"]["stage"], "intent");
    assert_eq!(out["assessment"]["next_artifact"], "intent.md");
}

#[test]
fn assessment_reports_stage_and_next_artifact() {
    let r = approval_repo();
    let task = tasks_task(&r, "S-1");
    let dir = task.parent().unwrap().to_path_buf();
    let assess = || json_out(&r.call(&["task-assess", "--input", task.to_str().unwrap()]));
    let report = assess();
    assert_eq!(report["stage"], "intent");
    assert_eq!(report["next_artifact"], "intent.md");
    assert!(report["next"].as_str().unwrap().contains("intent.md"));
    assert!(report["gaps"]
        .to_string()
        .contains("plan.md missing (write after spec approval)"));
    assert!(approve(&r, &task, "intent", "ref-1").status.success());
    let report = assess();
    assert_eq!(report["stage"], "spec");
    assert_eq!(report["next_artifact"], "spec.md");
    assert!(report["gaps"]
        .to_string()
        .contains("plan.md missing (write after spec approval)"));
    write_stage(&task, "spec");
    assert!(approve(&r, &task, "spec", "ref-1").status.success());
    let report = assess();
    assert_eq!(report["stage"], "plan");
    assert_eq!(report["next_artifact"], "plan.md");
    assert!(!report["gaps"]
        .to_string()
        .contains("write after spec approval"));
    write_stage(&task, "plan");
    assert!(approve(&r, &task, "plan", "ref-1").status.success());
    let report = assess();
    assert_eq!(report["stage"], "ready");
    assert_eq!(report["ready"], true, "{report}");
    assert!(report["next_artifact"].is_null());
    // Ready stage with a remaining gap points at task.json and the boolean stays false.
    let mut doc: Value = serde_json::from_slice(&fs::read(&task).unwrap()).unwrap();
    doc["requirements"][0]["outcome"] = json!("REPLACE: outcome");
    fs::write(&task, doc.to_string()).unwrap();
    let report = assess();
    assert_eq!(report["stage"], "ready");
    assert_eq!(report["ready"], false);
    assert_eq!(report["next_artifact"], "task.json");
    // Editing an approved intent.md makes the stage intent again.
    fs::write(dir.join("intent.md"), "intent changed\n").unwrap();
    let report = assess();
    assert_eq!(report["stage"], "intent");
    assert_eq!(report["next_artifact"], "intent.md");
}

#[test]
fn task_approve_refuses_first_approval_when_a_later_artifact_exists() {
    let r = approval_repo();
    let task = tasks_task(&r, "G-1");
    let dir = task.parent().unwrap().to_path_buf();
    write_stage(&task, "spec");
    let refused = approve(&r, &task, "intent", "ref-1");
    assert_eq!(refused.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&refused.stderr).contains(
        "cannot approve intent: spec.md was drafted before intent approval; delete it and derive it from the approved intent"
    ));
    let doc: Value = serde_json::from_slice(&fs::read(&task).unwrap()).unwrap();
    assert!(doc.get("approvals").is_none());
    // plan.md alone also blocks intent.
    fs::remove_file(dir.join("spec.md")).unwrap();
    write_stage(&task, "plan");
    assert_eq!(approve(&r, &task, "intent", "ref-1").status.code(), Some(2));
    fs::remove_file(dir.join("plan.md")).unwrap();
    assert!(approve(&r, &task, "intent", "ref-1").status.success());
    // spec is refused while plan.md exists.
    write_stage(&task, "spec");
    write_stage(&task, "plan");
    let refused = approve(&r, &task, "spec", "ref-1");
    assert_eq!(refused.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&refused.stderr)
        .contains("cannot approve spec: plan.md was drafted before spec approval"));
    fs::remove_file(dir.join("plan.md")).unwrap();
    assert!(approve(&r, &task, "spec", "ref-1").status.success());
    // Re-approving intent supersedes the later documents, so spec is re-derived before approval.
    write_stage(&task, "plan");
    assert!(approve(&r, &task, "intent", "ref-2").status.success());
    write_stage(&task, "spec");
    assert!(approve(&r, &task, "spec", "ref-2").status.success());
}

#[test]
fn task_approve_is_discoverable_with_schema_and_field_help() {
    let r = Repo::new();
    let help = json_out(&r.call(&["help", "--json", "--command", "task-approve"]));
    assert_eq!(help["output"]["schema"], "task-approve");
    let names: Vec<&str> = help["options"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|o| o["required"] == true)
        .map(|o| o["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        ["--input", "--stage", "--approver-ref", "--decision"]
    );
    assert!(help["output"]["fields"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["key"] == "decision_recorded"));
    assert!(r
        .call(&["schema", "--name", "task-approve"])
        .status
        .success());
}

// ---- abi-layout: report-only struct layout comparison against the previous release tag ----

/// Commit everything in the fixture repository.
fn abi_commit(r: &Repo, message: &str) {
    r.git(&["add", "."]);
    r.git(&[
        "-c",
        "user.name=Harness Test",
        "-c",
        "user.email=harness@example.invalid",
        "commit",
        "--allow-empty",
        "-qm",
        message,
    ]);
}
/// Write a one-header SDK fixture: `demo_t` with `slots` bytes of array and an optional appended
/// member, plus an opaque type that must be ignored. The tree's own CMake generates `config.h`.
fn abi_write(r: &Repo, version: &str, slots: u32, appended: bool) {
    let root = r.root();
    fs::create_dir_all(root.join("include/pubnub")).unwrap();
    fs::write(
        root.join(".pubnub.yml"),
        format!("name: c\nversion: \"{version}\"\n"),
    )
    .unwrap();
    fs::write(
        root.join("CMakeLists.txt"),
        format!(
            "cmake_minimum_required(VERSION 3.16)\nproject(fixture C)\nset(PUBNUB_CFG_SLOTS {slots})\nconfigure_file(${{CMAKE_CURRENT_SOURCE_DIR}}/include/pubnub/config.h.in ${{CMAKE_CURRENT_BINARY_DIR}}/include/pubnub/config.h @ONLY)\n"
        ),
    )
    .unwrap();
    fs::write(
        root.join("include/pubnub/config.h.in"),
        "#ifndef FX_CONFIG_H\n#define FX_CONFIG_H\n#define PUBNUB_CFG_SLOTS @PUBNUB_CFG_SLOTS@\n#endif\n",
    )
    .unwrap();
    let tail = if appended { "    long c;\n" } else { "" };
    fs::write(
        root.join("include/pubnub/demo.h"),
        format!(
            "#include \"pubnub/config.h\"\ntypedef struct hidden hidden_t;\ntypedef struct demo {{\n    int a;\n    long b;\n    char s[PUBNUB_CFG_SLOTS];\n{tail}}} demo_t;\n"
        ),
    )
    .unwrap();
}
/// Repository whose tag 1.0.0 holds the old layout; HEAD holds `appended`/`slots` and carries a
/// second tag 1.1.0 that the comparison must not use (`.pubnub.yml` names `version`).
fn abi_repo(version: &str, slots: u32, appended: bool) -> Repo {
    let r = Repo::new();
    abi_write(&r, "1.0.0", 2, false);
    abi_commit(&r, "release 1.0.0");
    r.git(&["tag", "1.0.0"]);
    abi_write(&r, version, slots, appended);
    abi_commit(&r, "change");
    r.git(&["tag", "1.1.0"]);
    r
}
fn tool_exists(tool: &str) -> bool {
    Command::new(tool)
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
}
/// Run `check abi-layout`; None when libclang, cmake or cc is missing and libclang is not required.
fn abi_run(r: &Repo, extra: &[&str]) -> Option<(i32, String)> {
    if !tool_exists("cmake") || !tool_exists("cc") {
        eprintln!("cmake or cc unavailable: abi-layout contract not run");
        return None;
    }
    let mut args = vec!["check", "abi-layout"];
    args.extend_from_slice(extra);
    let o = r.call(&args);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    if text.contains("libclang unavailable")
        && std::env::var_os("HARNESS_REQUIRE_LIBCLANG").is_none()
    {
        eprintln!("libclang unavailable: abi-layout contract not run");
        return None;
    }
    Some((o.status.code().unwrap_or(-1), text))
}

#[test]
fn abi_layout_appended_member_is_a_same_major_break_and_only_fails_on_request() {
    let r = abi_repo("1.0.0", 4, true);
    let Some((code, text)) = abi_run(&r, &[]) else {
        return;
    };
    // Report-only: findings never fail the operation.
    assert_eq!(code, 0, "{text}");
    assert!(
        text.contains("BREAK demo_t member c: member-added: old absent -> new offset 24 size 8"),
        "{text}"
    );
    assert!(text.contains("member-size-changed"), "{text}");
    assert!(!text.contains("hidden_t"), "{text}");
    assert!(
        text.contains("TOGGLE PUBNUB_CFG_SLOTS: old 2 -> new 4 changes the layout of"),
        "{text}"
    );
    assert!(
        text.contains("toggles that differ: PUBNUB_CFG_SLOTS"),
        "{text}"
    );
    let (code, text) = abi_run(&r, &["--fail-on-break"]).unwrap();
    assert_eq!(code, 1, "{text}");
    let (code, text) = abi_run(&r, &["--fail-on-break", "--current-version", "2.0.0"]).unwrap();
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("ALLOWED-BY-MAJOR demo_t member c"), "{text}");
    assert!(!text.contains("BREAK demo_t"), "{text}");
    let report = r.root().join(".git/harness/abi-layout-report.json");
    let (code, text) = abi_run(&r, &["--report", report.to_str().unwrap()]).unwrap();
    assert_eq!(code, 0, "{text}");
    let value: Value = serde_json::from_slice(&fs::read(report).unwrap()).unwrap();
    assert_eq!(value["status"], "compared");
    assert_eq!(value["previous_version"], "1.0.0");
    let finding = value["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["kind"] == "member-added")
        .unwrap();
    assert_eq!(finding["struct"], "demo_t");
    assert_eq!(finding["classification"], "BREAK");
}

#[test]
fn abi_layout_unchanged_tree_has_no_findings() {
    let r = abi_repo("1.0.0", 2, false);
    let Some((code, text)) = abi_run(&r, &[]) else {
        return;
    };
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("0 findings, 0 breaking"), "{text}");
    assert!(
        !text.contains("BREAK") && !text.contains("TOGGLE"),
        "{text}"
    );
}

#[test]
fn abi_layout_missing_tag_is_skipped_with_exit_zero() {
    let r = abi_repo("9.9.9", 2, false);
    let o = r.call(&["check", "abi-layout"]);
    assert_eq!(o.status.code(), Some(0));
    assert!(
        String::from_utf8_lossy(&o.stdout).contains("no release tag 9.9.9; comparison skipped"),
        "{}",
        String::from_utf8_lossy(&o.stdout)
    );
}

#[test]
fn abi_layout_is_a_registered_check_with_its_options() {
    let r = Repo::new();
    let out = r.call(&["help", "--json", "--command", "check abi-layout"]);
    assert!(out.status.success());
    let data = json_out(&out);
    assert_eq!(data["id"], "check abi-layout");
    let names: Vec<_> = data["options"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o["name"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(names, ["--report", "--fail-on-break", "--current-version"]);
}

/// Value of `files:` for hook `id` in the repository's pre-commit configuration.
fn precommit_files(id: &str) -> String {
    let text = fs::read_to_string(sdk_root().join(".pre-commit-config.yaml")).unwrap();
    text.split("      - id: ")
        .find(|b| b.starts_with(id))
        .unwrap_or_else(|| panic!("hook {id} missing"))
        .lines()
        .find_map(|l| l.trim().strip_prefix("files: "))
        .unwrap()
        .to_string()
}

#[test]
fn abi_layout_commit_note_applies_only_to_public_headers_and_never_fails() {
    let pattern = regex::Regex::new(&precommit_files("abi-layout-note")).unwrap();
    for path in [
        "include/pubnub/client.h",
        "include/pubnub/config.h.in",
        "include/pubnub/providers/allocator.h",
        "include/pubnub/features/files.h",
    ] {
        assert!(pattern.is_match(path), "{path} should trigger the note");
    }
    for path in [
        "include/pubnub/cpp/client.hpp",
        "include/pubnub/cpp/detail/x.h",
        "src/core/pubnub.c",
        "tests/include/pubnub/x.h",
    ] {
        assert!(
            !pattern.is_match(path),
            "{path} should not trigger the note"
        );
    }
    let hook = Command::new("bash")
        .arg("tools/abi-layout-note.sh")
        .current_dir(sdk_root())
        .output()
        .unwrap();
    assert_eq!(hook.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&hook.stdout),
        "public headers changed: run `bash tools/harness.sh check abi-layout` for the ABI layout check (not run on commit)\n"
    );
}

/// Write `message` to a file and run `check commit-message --file` on it.
fn commit_message_run(message: &str) -> (Repo, Output) {
    let r = Repo::new();
    let file = r.root().join("COMMIT_EDITMSG");
    fs::write(&file, message).unwrap();
    let out = r.call(&["check", "commit-message", "--file", file.to_str().unwrap()]);
    (r, out)
}
/// A rejection names the failing line and the broken rule, and is not an unknown operation.
fn commit_message_rejected(message: &str, line: u32, rule: &str) {
    let (_r, out) = commit_message_run(message);
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
    .to_lowercase();
    assert!(!out.status.success(), "accepted: {message:?}");
    assert!(!text.contains("unknown operation"), "{text}");
    assert!(!text.contains("not registered"), "{text}");
    assert!(text.contains(&format!("line {line}")), "{text}");
    assert!(text.contains(rule), "{text}");
}
#[test]
fn commit_message_accepts_valid_single_entry() {
    let (_r, out) = commit_message_run("feat(cpp): add helper\n\nBody sentence.\n\nCloses #12\n");
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}
#[test]
fn commit_message_rejects_unknown_type_with_line() {
    commit_message_rejected("chore(cpp): tidy up\n", 1, "type");
}
#[test]
fn commit_message_rejects_missing_scope() {
    commit_message_rejected("feat: add helper\n", 1, "scope");
}
#[test]
fn commit_message_rejects_subject_over_60() {
    let subject = format!("feat(cpp): {}", "x".repeat(60));
    commit_message_rejected(&format!("{subject}\n"), 1, "60");
}
#[test]
fn commit_message_rejects_out_of_type_order() {
    commit_message_rejected("docs(cpp): explain\n\nfeat(cpp): add helper\n", 3, "order");
}
#[test]
fn commit_message_rejects_co_authored_by_trailer() {
    commit_message_rejected(
        "feat(cpp): add helper\n\nBody sentence.\n\nCo-Authored-By: Someone <a@example.invalid>\n",
        5,
        "co-authored-by",
    );
}
#[test]
fn commit_message_allows_co_authored_by_quoted_in_body() {
    let (_r, out) = commit_message_run(
        "docs(harness): ban trailers\n\nThe check rejects a Co-Authored-By trailer line.\n",
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}
#[test]
fn commit_message_failure_exits_nonzero_for_hook() {
    let (_r, out) = commit_message_run("chore(cpp): tidy up\n");
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
    .to_lowercase();
    assert_eq!(out.status.code(), Some(1), "{text}");
    assert!(text.contains("line 1"), "{text}");
}

/// A temporary git repo with one staged new file; never the real checkout's index.
fn staged_repo() -> Repo {
    let r = Repo::new();
    fs::write(r.root().join("a.txt"), "one\n").unwrap();
    r.git(&["add", "a.txt"]);
    r
}
fn commit_selection_status(r: &Repo) -> (Output, Value) {
    let out = r.call(&["commit-selection", "verify", "--json"]);
    let value = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
    (out, value)
}
#[test]
fn commit_selection_record_then_verify_ok() {
    let r = staged_repo();
    let rec = r.call(&["commit-selection", "record"]);
    assert_eq!(
        rec.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&rec.stderr)
    );
    let (out, v) = commit_selection_status(&r);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(v["status"], "ok", "{v}");
}
#[test]
fn commit_selection_verify_stale_after_staged_change() {
    let r = staged_repo();
    let rec = r.call(&["commit-selection", "record"]);
    assert_eq!(
        rec.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&rec.stderr)
    );
    fs::write(r.root().join("b.txt"), "two\n").unwrap();
    r.git(&["add", "b.txt"]);
    let (out, v) = commit_selection_status(&r);
    assert!(!out.status.success());
    assert_eq!(v["status"], "stale", "{v}");
}
#[test]
fn commit_selection_verify_missing_without_record() {
    let r = staged_repo();
    let (out, v) = commit_selection_status(&r);
    assert!(!out.status.success());
    assert_eq!(v["status"], "missing", "{v}");
}

/// A temporary repo with the real hook policy and a staged file.
fn commit_gate_repo() -> Repo {
    let mut r = staged_repo();
    let policy: Value = serde_json::from_str(include_str!("../harness.json")).unwrap();
    r.config["hooks"] = policy["hooks"].clone();
    r.save();
    r
}
fn gate_commit(r: &Repo) -> Output {
    r.hook(
        "pre-tool",
        &json!({"tool_name":"Bash","tool_input":{"command":"git commit -m 'feat(cpp): add helper'"}}),
    )
}
#[test]
fn commit_gate_denies_git_commit_without_selection() {
    let r = commit_gate_repo();
    let out = gate_commit(&r);
    let v = json_out(&out);
    let h = &v["hookSpecificOutput"];
    assert_eq!(h["permissionDecision"], "deny", "{v}");
    let reason = h["permissionDecisionReason"].as_str().unwrap_or_default();
    assert!(reason.contains("draft-commit-message"), "{reason}");
}
#[test]
fn commit_gate_allows_git_commit_with_ok_selection() {
    let r = commit_gate_repo();
    let rec = r.call(&["commit-selection", "record"]);
    assert_eq!(
        rec.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&rec.stderr)
    );
    let out = gate_commit(&r);
    assert!(out.status.success());
    assert!(
        out.stdout.is_empty(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
}
