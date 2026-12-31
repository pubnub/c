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
/// `bash` as the product starts it: the bare name elsewhere, Git Bash on Windows (never the
/// `System32` launcher of the Windows Subsystem for Linux).
fn bash_command() -> Command {
    harness_core::process::command("bash", [] as [&str; 0]).expect("bash")
}
// Repository-owned contracts execute the shared runner and independently built check utility.
fn sdk_root() -> PathBuf {
    harness_core::paths::canonicalize(Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")).unwrap()
}
fn sdk_harness_policy() -> Value {
    serde_json::from_slice(&fs::read(sdk_root().join("tools/harness/harness.json")).unwrap())
        .unwrap()
}

#[test]
fn harness_task_kind_requires_document_approvals_without_sdk_reviews() {
    let policy = sdk_harness_policy();
    let task = &policy["task_types"]["harness"];
    assert_eq!(task["completion_profile"], "harness");
    assert_eq!(
        task["required_approvals"],
        json!(["intent", "spec", "plan"])
    );
    assert_eq!(task["required_reviews"], json!([]));
}

#[test]
fn policy_denies_adapter_execution_to_agents() {
    let policy = sdk_harness_policy();
    let denied = policy["hooks"]["denied_cli_commands"]
        .as_array()
        .expect("hooks.denied_cli_commands is a list");
    for entry in ["adapter run", "adapter init"] {
        assert!(denied.contains(&json!(entry)), "{entry}: {denied:?}");
    }
}

#[test]
fn policy_protects_build_templates_kconfig_presets_module_yml() {
    let policy = sdk_harness_policy();
    let mut r = Repo::new();
    r.config["hooks"]["protected_prefixes"] = json!(["src/"]);
    r.config["hooks"]["protected_suffixes"] = policy["hooks"]["protected_suffixes"].clone();
    r.config["hooks"]["protected_names"] = policy["hooks"]["protected_names"].clone();
    r.save();
    for rel in [
        "src/pubnub_config.h.in",
        "boards/Kconfig",
        "boards/Kconfig.projbuild",
        "CMakePresets.json",
        "zephyr/module.yml",
    ] {
        for (role, blocked) in [
            ("mechanical-editor", true),
            ("main-codegen-architect", false),
        ] {
            let output = r.hook(
                "pre-tool",
                &json!({
                    "tool_name": "Edit",
                    "tool_input": {"file_path": r.root().join(rel)},
                    "agent_type": role
                }),
            );
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            if blocked {
                let decision: Value = serde_json::from_slice(&output.stdout).unwrap();
                assert_eq!(
                    decision["hookSpecificOutput"]["permissionDecision"], "deny",
                    "{rel}, {role}: {decision}"
                );
            } else {
                assert!(output.stdout.is_empty(), "{rel}, {role}: {output:?}");
            }
        }
    }
}

#[test]
fn repository_harness_test_stages_collect_nextest_junit() {
    let root = sdk_root();
    let policy: Value =
        serde_json::from_slice(&fs::read(root.join("tools/harness/policy/harness.json")).unwrap())
            .unwrap();
    let nextest = fs::read_to_string(root.join("tools/harness/nextest.toml")).unwrap();
    assert!(nextest.contains("[profile.ci.junit]\npath = \"junit.xml\""));
    for id in ["harness-repo-tests", "harness-repo-focused-tests"] {
        let stage = &policy["stages"][id];
        let argv = stage["argv"].as_array().unwrap();
        assert_eq!(&argv[..3], ["cargo", "nextest", "run"], "{id}");
        assert!(
            argv.windows(2).any(|pair| pair == ["--profile", "ci"]),
            "{id}"
        );
        assert!(
            argv.windows(2)
                .any(|pair| pair == ["--manifest-path", "tools/harness/Cargo.toml"]),
            "{id}"
        );
        assert_eq!(
            stage["collect"],
            json!(["{root}/tools/harness/target/nextest/ci/junit.xml"]),
            "{id}"
        );
    }
}

/// `plan --profile NAME --details --json` from the installed binary against this repository.
fn installed_plan(profile: &str) -> Value {
    let output = Command::new(BIN)
        .env_remove("HARNESS_LAUNCHER")
        .env_remove("HARNESS_TASK_JOB_ID")
        .env_remove("HARNESS_CONFIG")
        .arg("--root")
        .arg(sdk_root())
        .args(["plan", "--profile", profile, "--details", "--json"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "plan --profile {profile}: {}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

fn harness_stage_policy() -> Value {
    serde_json::from_slice(&fs::read(sdk_root().join("tools/harness/policy/harness.json")).unwrap())
        .unwrap()
}

#[test]
fn harness_shared_profile_runs_the_shared_suite_and_collects_its_junit() {
    let plan = installed_plan("harness-shared");
    let profile = &plan["profiles"]["harness-shared"];
    let stages = profile["stages"].as_array().unwrap();
    for id in [
        "harness-shared-format",
        "harness-shared-clippy",
        "harness-shared-tests",
    ] {
        assert!(stages.contains(&json!(id)), "{id} missing: {profile}");
    }
    assert!(
        profile["coverage"]
            .as_array()
            .unwrap()
            .contains(&json!("rust-shared-contracts")),
        "{profile}"
    );
    assert_eq!(
        harness_stage_policy()["stages"]["harness-shared-tests"]["collect"],
        json!(["{root}/tools/harness-cli/target/nextest/ci/junit.xml"])
    );
}

#[test]
fn harness_profile_does_not_run_the_shared_suite() {
    let plan = installed_plan("harness");
    let stages = plan["profiles"]["harness"]["stages"].as_array().unwrap();
    assert!(!stages.is_empty());
    for stage in stages {
        assert!(
            !stage.as_str().unwrap().starts_with("harness-shared-"),
            "{stage}"
        );
    }
}

#[test]
fn shared_focused_stage_ends_with_an_empty_filterset() {
    let policy = harness_stage_policy();
    let argv = policy["stages"]["harness-shared-focused-tests"]["argv"]
        .as_array()
        .unwrap_or_else(|| panic!("no harness-shared-focused-tests stage"));
    assert!(
        argv.ends_with(&[json!("--filterset"), json!("none()")]),
        "{argv:?}"
    );
}

#[test]
fn shared_stages_build_outside_the_installed_binary_directory() {
    let policy = harness_stage_policy();
    // The format stage compiles nothing and is exempt.
    for id in [
        "harness-shared-clippy",
        "harness-shared-tests",
        "harness-shared-focused-tests",
    ] {
        let dir = policy["stages"][id]["env"]["CARGO_TARGET_DIR"]
            .as_str()
            .unwrap_or_else(|| panic!("{id} sets no CARGO_TARGET_DIR"));
        assert!(dir.ends_with("/target/contracts"), "{id}: {dir}");
    }
}

#[test]
fn recommend_requires_harness_shared_for_a_shared_cli_path() {
    let config = harness_core::config::load(&sdk_root()).unwrap();
    let profiles = |path: &str| {
        let value =
            harness_core::discovery::recommend(&config, &[path.to_owned()], &[], "HEAD", false)
                .unwrap();
        // `phase` is the completion profile and is always present; it is not under test.
        value["recommendations"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r["profile"] != "phase")
            .cloned()
            .collect::<Vec<Value>>()
    };
    let required = |r: &Value| {
        r["reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|reason| reason["required"] == true)
    };
    for path in [
        "tools/harness-cli/crates/harness-core/src/cli.rs",
        "tools/harness-cli/templates/command-mapping/python.json",
        // The shared suite reads its fixtures from here.
        "tools/harness-cli/fixtures/portable/README.md",
    ] {
        let found = profiles(path);
        let names: Vec<_> = found.iter().map(|r| r["profile"].clone()).collect();
        assert_eq!(
            names,
            vec![json!("harness"), json!("harness-shared")],
            "{path}"
        );
        for r in &found {
            assert_eq!(required(r), r["profile"] == "harness-shared", "{path}: {r}");
        }
    }
    for path in [
        "tools/harness/checks/lib.rs",
        "tools/harness-cli/docs/maintenance.md",
    ] {
        let found = profiles(path);
        let names: Vec<_> = found.iter().map(|r| r["profile"].clone()).collect();
        assert_eq!(names, vec![json!("harness")], "{path}");
        assert!(!found.iter().any(required), "{path}");
    }
}

/// Marker, relative to the repository root, that releases a stage running the `gate` fixture.
const GATE: &str = ".git/harness/gate";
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
        let root = harness_core::paths::canonicalize(dir.path()).unwrap();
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
        "toggle" => {
            let p = Path::new(".git/harness/toggle");
            let exists = p.exists();
            fs::write(p, "1").unwrap();
            if exists {
                std::process::exit(7);
            }
        }
        "env_report" => {
            for key in ["PUBNUB_FETCHCONTENT_CACHE", "PUBNUB_CCACHE"] {
                match std::env::var(key) {
                    Ok(value) => println!("{key}={value}"),
                    Err(_) => println!("{key}=<unset>"),
                }
            }
        }
        "nap" => thread::sleep(Duration::from_secs(2)),
        // Hold the stage until the test opens the gate. The bound only ends a stray process.
        "gate" => {
            let deadline = Instant::now() + Duration::from_secs(120);
            while !Path::new(GATE).exists() {
                if Instant::now() >= deadline {
                    eprintln!("error: the gate was never opened");
                    std::process::exit(8);
                }
                thread::sleep(Duration::from_millis(20));
            }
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
    let root = harness_core::paths::canonicalize(dir.path()).unwrap();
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
        bash_command()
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
    let root = harness_core::paths::canonicalize(dir.path()).unwrap();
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
        bash_command()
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
fn dependency_cycles_rejected() {
    let mut r = Repo::new();
    r.config["stages"]["build"]["needs"] = json!(["test"]);
    r.save();
    assert_eq!(r.call(&["plan"]).status.code(), Some(2));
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
/// Poll `ready` until it holds. A fixed delay before acting on a child process loses on a loaded
/// machine, where the child may need longer than the delay to reach the expected point.
#[cfg(unix)]
fn wait_until(what: &str, mut ready: impl FnMut() -> bool) {
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while !ready() {
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        thread::sleep(Duration::from_millis(20));
    }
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
/// Write `text` (ending with a newline) to `rel`, run `check lint --file rel` and return the exit
/// code and stdout. With `--file` every line of the file counts, so no commit is needed.
fn lint_run(r: &Repo, rel: &str, text: &str) -> (Option<i32>, String) {
    let path = r.root().join(rel);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let text = if text.ends_with('\n') {
        text.to_string()
    } else {
        format!("{text}\n")
    };
    fs::write(&path, text).unwrap();
    let o = r.call(&["check", "lint", "--file", rel]);
    (
        o.status.code(),
        String::from_utf8_lossy(&o.stdout).into_owned(),
    )
}
/// A violating file exits 1 and names `rule` at `rel:line`; a compliant file exits 0 without it.
fn lint_case(
    rule: &str,
    (bad_rel, bad, line): (&str, &str, usize),
    (good_rel, good): (&str, &str),
) {
    let r = Repo::new();
    let (code, out) = lint_run(&r, bad_rel, bad);
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains(&format!("{bad_rel}:{line}: {rule}")), "{out}");
    let (code, out) = lint_run(&r, good_rel, good);
    assert_eq!(code, Some(0), "{out}");
    assert!(!out.contains(rule), "{out}");
}
#[test]
fn lint_reports_pn_path_001() {
    lint_case(
        "PN-PATH-001",
        ("src/core/foo_stub.c", "int foo(void) { return 0; }", 1),
        ("src/core/foo.c", "int foo(void) { return 0; }"),
    );
}
#[test]
fn lint_reports_pn_toggle_001() {
    lint_case(
        "PN-TOGGLE-001",
        ("src/core/a.c", "#ifdef PUBNUB_ENABLE_PROXY\n#endif\n", 1),
        ("src/core/a.c", "#if PUBNUB_ENABLE_PROXY\n#endif\n"),
    );
}
#[test]
fn lint_reports_pn_fmt_001() {
    lint_case(
        "PN-FMT-001",
        (
            "src/core/a.c",
            "void f(char *buf, int n, int x)\n{\n    snprintf(buf, n, \"%d\", x);\n}\n",
            3,
        ),
        (
            "src/core/a.c",
            "void f(char *buf, int n, int x)\n{\n    pn_snprintf(buf, n, \"%d\", x);\n}\n",
        ),
    );
}
#[test]
fn lint_reports_pn_compat_001() {
    lint_case(
        "PN-COMPAT-001",
        (
            "src/core/a.c",
            "_Static_assert(sizeof(int) == 4, \"int\");\n",
            1,
        ),
        (
            "src/core/a.c",
            "PUBNUB_STATIC_ASSERT(sizeof(int) == 4, \"int\");\n",
        ),
    );
}
#[test]
fn lint_reports_pn_doc_001() {
    lint_case(
        "PN-DOC-001",
        (
            "src/core/a.c",
            "/* see CLEN-123 for details */\nint a;\n",
            1,
        ),
        (
            "src/core/a.c",
            "/* TODO(CLEN-123): remove after migration */\nint a;\n",
        ),
    );
}
#[test]
fn lint_reports_pn_doc_002() {
    lint_case(
        "PN-DOC-002",
        ("src/core/a.c", "/* ============ */\nint a;\n", 1),
        ("src/core/a.c", "/* Section */\nint a;\n"),
    );
}
#[test]
fn lint_reports_pn_doc_003() {
    lint_case(
        "PN-DOC-003",
        ("include/a.h", "int count; /**< number of items */\n", 1),
        ("include/a.h", "/** number of items */\nint count;\n"),
    );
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
    /// Fixture for the C `tidy` action: the C `units` under `src/` with plain `cc -c` entries and
    /// the same stub `clang-tidy-22`, which runs `body` for every unit.
    fn new_c(body: &str, units: &[&str]) -> Self {
        use std::os::unix::fs::PermissionsExt;
        let repo = Repo::new();
        for d in ["src", "build", "stub"] {
            fs::create_dir_all(repo.root().join(d)).unwrap();
        }
        let mut entries = Vec::new();
        for unit in units {
            let file = repo.root().join(unit);
            fs::write(&file, "int x;").unwrap();
            entries.push(json!({"directory":repo.root(),"file":file,"arguments":["cc","-c",file]}));
        }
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
    /// The command `check tidy --build build --all` with `extra`, with the stub first on PATH.
    fn command_c(&self, extra: &[&str]) -> Command {
        let mut path = std::ffi::OsString::from(&self.bin);
        path.push(":");
        path.push(std::env::var_os("PATH").unwrap_or_default());
        let mut command = Command::new(BIN);
        command
            .env_remove("HARNESS_LAUNCHER")
            .env_remove("HARNESS_TASK_JOB_ID")
            .env_remove("HARNESS_CONFIG")
            .arg("--root")
            .arg(self.repo.root())
            .args(["check", "tidy", "--build", "build", "--all"])
            .args(extra)
            .env("PATH", path);
        command
    }
    /// Run `check tidy --build build --all` with `extra`; return exit code, stdout, stderr and the
    /// wall time in seconds.
    fn run_c(&self, extra: &[&str]) -> (i32, String, String, f64) {
        let started = std::time::Instant::now();
        let o = self.command_c(extra).output().unwrap();
        let seconds = started.elapsed().as_secs_f64();
        (
            o.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&o.stdout).into_owned(),
            String::from_utf8_lossy(&o.stderr).into_owned(),
            seconds,
        )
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

/// The four C units of the `tidy` tests, and the stub body that sleeps one second per unit (only
/// the one-worker test uses it, for a lower bound on the time).
#[cfg(unix)]
const C_TIDY_UNITS: [&str; 4] = ["src/u1.c", "src/u2.c", "src/u3.c", "src/u4.c"];
#[cfg(unix)]
const C_TIDY_SLEEP: &str = "sleep 1; echo \"$unit\"";

/// The units' own output lines, in the order the stage log shows them.
#[cfg(unix)]
fn c_tidy_lines(t: &TidyRepo, stdout: &str) -> Vec<String> {
    let root = t.repo.root().to_string_lossy().into_owned();
    stdout
        .lines()
        .map(|l| l.strip_prefix(&root).unwrap_or(l).to_string())
        .collect()
}

/// Stub body for the parallel `tidy` test: units that wait for each other, in waves of `jobs`.
///
/// A unit counts the units that are done, writes its start marker, and stays in flight until
/// `jobs` more units have started than were done when it started. It then records both counts in
/// `stub/seen-<unit>`, writes its done marker, waits until its whole wave is done, and leaves
/// after the unit that follows it in the wave (the last unit of a wave leaves first), adding its
/// name to `stub/finish.log`. So fewer than `jobs` units at once never get past the first wait,
/// and more than `jobs` at once change a recorded count. The limit of 600 rounds only bounds a
/// hang: the first unit to reach it writes `stub/gave-up`, and every unit that sees it fails.
#[cfg(unix)]
fn c_tidy_wave_body(jobs: usize) -> String {
    format!(
        r#"name=${{unit##*/}}
count() {{ ls "$ROOT/stub/$1" | wc -l | tr -d ' '; }}
hold() {{
  n=0
  until "$@"; do
    [ -e "$ROOT/stub/gave-up" ] && exit 9
    n=$((n+1))
    if [ $n -gt 600 ]; then
      : > "$ROOT/stub/gave-up"; echo "$name: gave up waiting for $*" >&2; exit 9
    fi
    sleep 0.1
  done
}}
finished=$(count done)
: > "$ROOT/stub/started/$name"
target=$((finished + {jobs}))
wave_started() {{ started=$(count started); [ "$started" -ge "$target" ]; }}
hold wave_started
echo "$finished $started" > "$ROOT/stub/seen-$name"
: > "$ROOT/stub/done/$name"
wave_done() {{ [ "$(count done)" -ge "$target" ]; }}
hold wave_done
k=${{name#u}}; k=${{k%.c}}
left() {{ grep -qx "u$((k+1)).c" "$ROOT/stub/finish.log" 2>/dev/null; }}
[ $((k % {jobs})) -eq 0 ] || hold left
echo "$unit"
echo "$name" >> "$ROOT/stub/finish.log""#
    )
}

#[cfg(unix)]
#[test]
fn c_tidy_runs_units_in_parallel_and_prints_them_in_order() {
    // Eight units, four workers: two waves of four. No clock: the units wait for each other.
    let units = [
        "src/u1.c", "src/u2.c", "src/u3.c", "src/u4.c", "src/u5.c", "src/u6.c", "src/u7.c",
        "src/u8.c",
    ];
    let t = TidyRepo::new_c(&c_tidy_wave_body(4), &units);
    for d in ["stub/started", "stub/done"] {
        fs::create_dir_all(t.repo.root().join(d)).unwrap();
    }
    let (code, stdout, stderr, _) = t.run_c(&["--jobs", "4"]);
    assert_eq!(code, 0, "{stdout}{stderr}");
    // Exactly four at once: a unit of the first wave started when none was done and saw four
    // started before it went on; a unit of the second wave started when four were done (a worker
    // was free only then) and saw eight started.
    let seen: Vec<String> = (1..=8)
        .map(|k| {
            fs::read_to_string(t.repo.root().join(format!("stub/seen-u{k}.c")))
                .unwrap_or_default()
                .trim()
                .to_string()
        })
        .collect();
    assert_eq!(
        seen,
        ["0 4", "0 4", "0 4", "0 4", "4 8", "4 8", "4 8", "4 8"],
        "units done when each unit started, and units started when it went on\n{stdout}{stderr}"
    );
    // The units left in an order that is not the sorted one.
    let left = fs::read_to_string(t.repo.root().join("stub/finish.log")).unwrap();
    assert_eq!(
        left.lines().collect::<Vec<_>>(),
        ["u4.c", "u3.c", "u2.c", "u1.c", "u8.c", "u7.c", "u6.c", "u5.c"]
    );
    // The output is still one unit after another in sorted order.
    assert_eq!(
        c_tidy_lines(&t, &stdout),
        [
            "/src/u1.c",
            "/src/u2.c",
            "/src/u3.c",
            "/src/u4.c",
            "/src/u5.c",
            "/src/u6.c",
            "/src/u7.c",
            "/src/u8.c"
        ],
        "{stdout}"
    );
    // One failing unit fails the stage; every unit is still analysed and printed.
    let t = TidyRepo::new_c(
        "echo \"$unit\"\ncase \"$unit\" in *u3.c) exit 1;; esac",
        &C_TIDY_UNITS,
    );
    let (code, stdout, stderr, _) = t.run_c(&["--jobs", "4"]);
    assert_eq!(code, 1, "{stdout}{stderr}");
    assert_eq!(c_tidy_lines(&t, &stdout).len(), 4, "{stdout}");
    assert_eq!(t.units_run(), ["u1.c", "u2.c", "u3.c", "u4.c"]);
}

#[cfg(unix)]
#[test]
fn c_tidy_with_one_job_behaves_as_before() {
    let t = TidyRepo::new_c(C_TIDY_SLEEP, &C_TIDY_UNITS);
    let (code, stdout, stderr, seconds) = t.run_c(&["--jobs", "1"]);
    assert_eq!(code, 0, "{stdout}{stderr}");
    assert!(
        seconds >= 4.0,
        "one worker runs the four one-second units one after another: {seconds:.2} s"
    );
    assert_eq!(
        c_tidy_lines(&t, &stdout),
        ["/src/u1.c", "/src/u2.c", "/src/u3.c", "/src/u4.c"],
        "{stdout}"
    );
    // The stub logs each unit as it starts: one worker takes them in sorted order.
    let log = fs::read_to_string(t.repo.root().join("stub/units.log")).unwrap();
    let started: Vec<_> = log
        .lines()
        .map(|l| l.rsplit('/').next().unwrap_or(""))
        .collect();
    assert_eq!(started, ["u1.c", "u2.c", "u3.c", "u4.c"]);
}

#[cfg(unix)]
#[test]
fn c_tidy_prints_finished_units_when_cancelled() {
    // u1 fails at once with a diagnostic. Every other unit stays in flight until the test
    // releases it by name (the 60-second limit only bounds a hang). The stub records its parent,
    // the check process, which is the one that must be interrupted.
    let body = "echo $PPID > \"$ROOT/stub/check.pid\"\n\
        case \"$unit\" in *u1.c) echo \"$unit: warning: finding\"; exit 1;; esac\n\
        n=0\n\
        while [ ! -e \"$ROOT/stub/release-${unit##*/}\" ]; do\n\
        n=$((n+1)); [ $n -gt 600 ] && exit 9; sleep 0.1\n\
        done\n\
        echo \"$unit\"";
    let units = [
        "src/u1.c", "src/u2.c", "src/u3.c", "src/u4.c", "src/u5.c", "src/u6.c",
    ];
    let t = TidyRepo::new_c(body, &units);
    let mut p = t
        .command_c(&["--jobs", "1"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // With one worker, u2 starts only after u1 finished: interrupt then.
    wait_until("the second unit to start", || {
        t.units_run().contains(&"u2.c".to_string())
    });
    // Every unit rewrites the pid file, and a rewrite truncates it first: read until it parses.
    let mut pid: i32 = 0;
    wait_until("the stub to record the check process", || {
        let recorded = fs::read_to_string(t.repo.root().join("stub/check.pid"))
            .ok()
            .and_then(|text| text.trim().parse().ok());
        pid = recorded.unwrap_or(0);
        recorded.is_some()
    });
    unsafe {
        libc::kill(pid, libc::SIGINT);
    }
    // Release every unit that started, until the check exits. A unit that started before the
    // check saw the interrupt still finishes; no unit starts after it.
    let mut released = std::collections::BTreeSet::new();
    wait_until("the cancelled check to exit", || {
        for unit in t.units_run() {
            if unit != "u1.c" && released.insert(unit.clone()) {
                fs::write(t.repo.root().join(format!("stub/release-{unit}")), "").unwrap();
            }
        }
        p.try_wait().unwrap().is_some()
    });
    let o = p.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&o.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(130), "{stdout}{stderr}");
    let finished = t.units_run();
    assert!(finished.len() < units.len(), "no unit was left: {stdout}");
    let mut expected = vec!["/src/u1.c: warning: finding".to_string()];
    expected.extend(finished[1..].iter().map(|u| format!("/src/{u}")));
    expected.push(format!(
        "tidy: cancelled after {} of {} units",
        finished.len(),
        units.len()
    ));
    assert_eq!(c_tidy_lines(&t, &stdout), expected, "{stdout}{stderr}");
}

#[cfg(unix)]
#[test]
fn c_tidy_fails_when_a_unit_cannot_start() {
    // The stub answers the version probe and analyses u1, removing its own file while it does:
    // the configured clang-tidy path no longer exists for the units after it.
    let t = TidyRepo::new_c("echo \"$unit\"\nrm -f \"$0\"", &C_TIDY_UNITS);
    let o = t
        .command_c(&["--jobs", "1"])
        .env("HARNESS_CLANG_TIDY", t.bin.join("clang-tidy-22"))
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&o.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(1), "{stdout}{stderr}");
    assert_eq!(
        c_tidy_lines(&t, &stdout),
        [
            "/src/u1.c",
            "/src/u2.c: clang-tidy could not start",
            "/src/u3.c: clang-tidy could not start",
            "/src/u4.c: clang-tidy could not start"
        ],
        "{stdout}{stderr}"
    );
}

#[test]
fn phase_tidy_stages_pass_the_job_count() {
    let native: Value = serde_json::from_slice(
        &fs::read(sdk_root().join("tools/harness/policy/native.json")).unwrap(),
    )
    .unwrap();
    for (id, build) in [
        ("curl-tidy", "build/harness-curl"),
        ("socket-tidy", "build/harness-socket"),
    ] {
        let argv: Vec<&str> = native["stages"][id]["argv"]
            .as_array()
            .unwrap_or_else(|| panic!("{id} has an argv"))
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        let at = argv
            .windows(2)
            .position(|w| w == ["--build", build])
            .unwrap_or_else(|| panic!("{id}: {argv:?}"));
        assert_eq!(
            argv.get(at + 2..at + 5),
            Some(&["--jobs", "{jobs}", "--report"][..]),
            "{id}: --jobs {{jobs}} sits between the build directory and --report: {argv:?}"
        );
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
/// Point the active task of `r` at a saved plan JSON whose `requirements` are `reqs`.
fn activate_task_plan(r: &Repo, reqs: Value) -> PathBuf {
    let pointer = r.root().join(".git/harness/active-task.json");
    let mut active: Value = serde_json::from_slice(&fs::read(&pointer).unwrap()).unwrap();
    let plan = r.root().join(".git/harness/task/plan.json");
    fs::write(&plan, json!({"requirements":reqs}).to_string()).unwrap();
    active["plan"] = json!(plan);
    fs::write(&pointer, active.to_string()).unwrap();
    plan
}
/// Run `check coverage --from-task` in `r`; return the output and the report, if written.
fn coverage_from_task(r: &Repo) -> (std::process::Output, Option<Value>) {
    let report = r.root().join("coverage.json");
    let _ = fs::remove_file(&report);
    let output = r.call(&[
        "check",
        "coverage",
        "--from-task",
        "--base",
        "HEAD",
        "--report",
        report.to_str().unwrap(),
    ]);
    let doc = fs::read(&report)
        .ok()
        .map(|b| serde_json::from_slice(&b).unwrap());
    (output, doc)
}
#[test]
fn coverage_from_task_uses_each_requirements_planned_tests_and_paths() {
    let r = coverage_repo();
    activate_scoped_task(&r, Some(json!(["src/a.c"])), Some(json!(["src/p/"])));
    activate_task_plan(
        &r,
        json!([
            {"id":"r1","verification":"tested","tests":["test_a","test.b"]},
            {"id":"r2","verification":"tested","tests":["test_c"]},
            {"id":"r3","verification":"reviewed_only","tests":[]},
            {"id":"r4","verification":"tested","tests":[]}
        ]),
    );
    let (out, doc) = coverage_from_task(&r);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let doc = doc.expect("report written");
    let entries = doc["requirements"].as_array().unwrap();
    let ids: Vec<&str> = entries.iter().filter_map(|e| e["id"].as_str()).collect();
    assert_eq!(ids, ["r1", "r2"], "{doc}");
    assert_eq!(entries[0]["tests"], r"^(test_a|test\.b)$");
    assert_eq!(entries[1]["tests"], "^(test_c)$");
    // Both requirements are scoped by their coverage_paths, so the scope report is present.
    assert!(doc["outside_requirements"].is_array(), "{doc}");
    // An unreadable plan file is an error, not an empty claim.
    fs::write(r.root().join(".git/harness/task/plan.json"), "{").unwrap();
    let (out, _) = coverage_from_task(&r);
    assert_eq!(out.status.code(), Some(2));
}
/// `--from-task` claims nothing when the pointer belongs to another checkout, though its plan
/// names a tested requirement, and when the pointer has no `plan` key.
#[test]
fn coverage_from_task_claims_nothing_for_another_checkout_or_without_a_plan_key() {
    let r = coverage_repo();
    activate_scoped_task(&r, Some(json!(["src/a.c"])), None);
    activate_task_plan(
        &r,
        json!([{"id":"r1","verification":"tested","tests":["test_a"]}]),
    );
    let pointer = r.root().join(".git/harness/active-task.json");
    let mut active: Value = serde_json::from_slice(&fs::read(&pointer).unwrap()).unwrap();
    active["checkout"] = json!("/elsewhere");
    fs::write(&pointer, active.to_string()).unwrap();
    let (out, doc) = coverage_from_task(&r);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{stdout}");
    assert!(stdout.contains("no task: nothing claimed"), "{stdout}");
    assert_eq!(doc.expect("report written")["requirements"], json!([]));
    // Same checkout, but the pointer names no plan.
    active["checkout"] = json!(r.root());
    active.as_object_mut().unwrap().remove("plan");
    fs::write(&pointer, active.to_string()).unwrap();
    let (out, doc) = coverage_from_task(&r);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{stdout}");
    assert!(stdout.contains("no task: nothing claimed"), "{stdout}");
    assert_eq!(doc.expect("report written")["requirements"], json!([]));
}
#[test]
fn coverage_without_a_task_claims_nothing() {
    let r = coverage_repo();
    let (out, doc) = coverage_from_task(&r);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("no task: nothing claimed"));
    let doc = doc.expect("report written");
    assert_eq!(doc["requirements"], json!([]));
    assert_eq!(doc["kind"], "advisory-changed-line-coverage");
    assert_eq!(doc["advisory"], true);
    assert_eq!(doc["base"], "HEAD");
    // An active task whose plan has no tested requirement claims nothing either.
    activate_scoped_task(&r, Some(json!(["src/a.c"])), None);
    activate_task_plan(
        &r,
        json!([{"id":"r1","verification":"reviewed_only","tests":[]}]),
    );
    let (out, doc) = coverage_from_task(&r);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("no tested requirement: nothing claimed"));
    assert_eq!(doc.expect("report written")["requirements"], json!([]));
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
/// Edit scope shared by the plan.md fixtures of this file.
const TASK_PLAN_PATHS: &[&str] = &["src/", "tools/", "tests/", "lib/"];
const WAIVER_REASON: &str = "fixture exercises the workflow, not test coverage";

/// plan.md in the authoring template shape: `paths` in the P2 Edit paths fenced block; one P5 red
/// test `T-n` per `(ID, test name, expected failure)` of `red`, mapped to its requirement in P4;
/// and per `(ID, reason)` of `waived` a reviewed-only P4 row verified by a P6 review step whose
/// done condition is the reason.
fn plan_md(paths: &[&str], red: &[(&str, &str, &str)], waived: &[(&str, &str)]) -> String {
    let mut traced: Vec<(&str, Vec<String>)> = vec![];
    let mut red_rows = String::new();
    for (n, (id, test, expected)) in red.iter().enumerate() {
        let tid = format!("T-{}", n + 1);
        red_rows += &format!("| {tid} | {id} | {test} | {expected} |\n");
        match traced.iter_mut().find(|(known, _)| known == id) {
            Some((_, tids)) => tids.push(tid),
            None => traced.push((id, vec![tid])),
        }
    }
    let mut trace_rows: String = traced
        .iter()
        .map(|(id, tids)| format!("| {id} | {} | — | — |\n", tids.join(", ")))
        .collect();
    let mut steps = String::new();
    for (n, (id, reason)) in waived.iter().enumerate() {
        let step = format!("ST-{}", n + 1);
        trace_rows += &format!("| {id} | — | — | {step} |\n");
        steps +=
            &format!("### {step} — Review\n\n- **Type:** review\n- **Done when:** {reason}\n\n");
    }
    format!(
        "# Plan\n\n## P2. Execution rules\n\n**Edit paths:**\n\n```\n{}```\n\n\
         ## P4. Traceability\n\n| SR | T ids | Implemented in | Verified in |\n|---|---|---|---|\n{trace_rows}\n\
         ## P5. Red tests\n\n| T | SR | Test target / command | Expected failure |\n|---|---|---|---|\n{red_rows}\n\
         ## P6. Steps\n\n{steps}",
        paths.iter().map(|p| format!("{p}\n")).collect::<String>()
    )
}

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

/// Write plan.md and red-baseline.md beside `task`: one red test per `(ID, CTest name)` of
/// `red` and one reviewed-only requirement per `(ID, reason)` of `waived` (see `plan_md`).
fn write_task_plan(task: &Path, red: &[(&str, &str)], waived: &[(&str, &str)]) {
    let dir = task.parent().unwrap();
    let mut baseline = String::from(
        "| Requirement | CTest test | Observed | Run | Case |\n|---|---|---|---|---|\n",
    );
    let tests: Vec<&str> = red.iter().map(|(_, test)| *test).collect();
    write_red_iteration(task, &tests);
    let mut planned = vec![];
    for (id, test) in red {
        planned.push((*id, *test, "fails before the change"));
        baseline += &format!(
            "| {id} | {test} | failed as expected | iteration-fixture | case_that_failed |\n"
        );
    }
    let plan = plan_md(TASK_PLAN_PATHS, &planned, waived);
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
        bash_command()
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

/// With the real policy a C source in a folder outside the protected prefixes is protected too,
/// for a fast worker and for the main session without a ready task. A source file in a folder the
/// policy lists as not holding SDK sources, and a Markdown file in a new folder, stay open.
#[test]
fn c_sources_outside_the_protected_folders_are_protected() {
    let mut r = Repo::new();
    let policy: Value = serde_json::from_str(include_str!("../harness.json")).unwrap();
    r.config["hooks"] = policy["hooks"].clone();
    assert!(r.config["hooks"]["contract_gate"].is_object());
    r.save();
    let decision = |path: &str, role: &str| {
        let output = r.hook("pre-tool", &json!({"tool_name":"Edit","tool_input":{"file_path":r.root().join(path),"old_string":"a","new_string":"b"},"agent_type":role}));
        assert!(output.status.success(), "{output:?}");
        if output.stdout.is_empty() {
            return "allow".to_string();
        }
        let feedback: Value = serde_json::from_slice(&output.stdout).unwrap();
        feedback["hookSpecificOutput"]["permissionDecision"]
            .as_str()
            .unwrap_or("allow")
            .to_string()
    };
    for role in ["mechanical-editor", ""] {
        for path in ["newdir/x.c", "zephyr/port.h", "newdir/deep/rules.cmake"] {
            assert_eq!(decision(path, role), "deny", "{role:?}: {path}");
        }
        for path in ["tools/context_size/main.c", "newdir/notes.md"] {
            assert_eq!(decision(path, role), "allow", "{role:?}: {path}");
        }
    }
}

/// Scratch and generated copies are not SDK sources: with the real policy a file with a protected
/// suffix may be sent to the output folder and copied or removed in a build folder, while the
/// Git directories keep their own rules and a source in another new folder stays protected.
#[test]
fn protected_suffix_copies_in_the_output_and_build_folders_are_not_sources() {
    let mut r = Repo::new();
    let policy: Value = serde_json::from_str(include_str!("../harness.json")).unwrap();
    r.config["hooks"] = policy["hooks"].clone();
    r.save();
    let reason = |tool: &str, role: &str, input: Value| -> String {
        let output = r.hook(
            "pre-tool",
            &json!({"tool_name":tool,"tool_input":input,"agent_type":role}),
        );
        assert!(output.status.success(), "{output:?}");
        if output.stdout.is_empty() {
            return String::new();
        }
        let feedback: Value = serde_json::from_slice(&output.stdout).unwrap();
        let out = &feedback["hookSpecificOutput"];
        if out["permissionDecision"] != "deny" {
            return String::new();
        }
        out["permissionDecisionReason"].as_str().unwrap().to_owned()
    };
    let bash = |role: &str, command: &str| reason("Bash", role, json!({"command": command}));
    let edit = |role: &str, path: &str| {
        reason(
            "Edit",
            role,
            json!({"file_path": r.root().join(path), "old_string": "a", "new_string": "b"}),
        )
    };
    for role in ["", "main-codegen-architect"] {
        for command in [
            "git show HEAD:src/core/clear_value.c > .git/harness/out/old.c",
            "cp include/pubnub/client.h build/harness-x/client.h",
            "rm build/harness-x/gen.h",
        ] {
            assert_eq!(bash(role, command), "", "{role:?}: {command}");
        }
        assert_eq!(
            bash(role, "echo x > .git/config"),
            "Direct Git metadata writes are not allowed",
            "{role:?}"
        );
        assert!(
            bash(role, "echo x > .git/harness/runs/run-1/x.c")
                .starts_with("Harness records are written by the harness."),
            "{role:?}"
        );
        assert!(
            bash(role, "echo x > newdir/x.c").contains("denied for every role"),
            "{role:?}"
        );
        assert!(edit(role, ".git/x.c").contains("Git metadata"), "{role:?}");
    }
    for role in ["", "mechanical-editor"] {
        assert!(!edit(role, "newdir/x.c").is_empty(), "{role:?}");
        assert_eq!(edit(role, "tools/context_size/main.c"), "", "{role:?}");
    }
}

/// The same route rules with the real contract gate on and a task approved through plan and
/// active: an approved task does not open a functional source path to a fast worker.
#[test]
fn fast_workers_cannot_bypass_functional_source_routes_with_a_ready_task() {
    let mut r = Repo::new();
    let policy: Value = serde_json::from_str(include_str!("../harness.json")).unwrap();
    r.config["hooks"] = policy["hooks"].clone();
    assert!(r.config["hooks"]["contract_gate"].is_object());
    let _task = abi_approved_task(&mut r, None);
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
}

#[test]
fn subagent_start_injects_all_seven_shell_rules() {
    let mut r = Repo::new();
    let policy: Value = serde_json::from_str(include_str!("../harness.json")).unwrap();
    r.config["hooks"] = policy["hooks"].clone();
    r.save();
    let output = r.hook(
        "subagent-start",
        &json!({"agent_type":"main-codegen-architect"}),
    );
    assert!(output.status.success(), "{output:?}");
    let feedback: Value = serde_json::from_slice(&output.stdout).unwrap();
    let context = feedback["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap_or_default();
    for rule in [
        "Run harness commands plain",
        "Never pipe harness output into",
        "Discover run and job IDs",
        "Raw cargo, cmake, prettier and clang-format are denied",
        "Never poll",
        "explain RUN",
        "A hook denial is a stop",
        // Bullet 2: where harness output may be redirected.
        "Redirect it only into the output folder that `paths --json` prints (field `output`)",
        // Bullet 7: denials hold inside substitutions and against Git aliases.
        "inside `$( )`, and defining a Git alias is denied",
    ] {
        assert!(context.contains(rule), "missing {rule:?} in {context}");
    }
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
    r.config["hooks"]["required_permissions"] =
        sdk_harness_policy()["hooks"]["required_permissions"].clone();
    r.save();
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
fn plan_approved_is_a_required_matcher() {
    let mut r = Repo::new();
    fs::create_dir_all(r.root().join(".claude")).unwrap();
    fs::write(r.root().join("tools/harness.sh"), "fixture launcher\n").unwrap();
    r.config["client_hooks_required"] = json!(true);
    r.config["hooks"]["required_matchers"] =
        sdk_harness_policy()["hooks"]["required_matchers"].clone();
    r.save();
    let gaps = |settings: &str| {
        fs::write(r.root().join(".claude/settings.json"), settings).unwrap();
        let output = r.call(&["self-check"]);
        let result: Value = serde_json::from_slice(&output.stdout).unwrap();
        result["matcher_gaps"].clone()
    };
    let real = include_str!("../../../.claude/settings.json");
    let mut edit_only: Value = serde_json::from_str(real).unwrap();
    for entry in edit_only["hooks"]["PostToolUse"].as_array_mut().unwrap() {
        if entry.to_string().contains("hook plan-approved") {
            entry["matcher"] = json!("Edit");
        }
    }
    let refused = gaps(&edit_only.to_string());
    let plan_gap = refused
        .as_array()
        .unwrap()
        .iter()
        .find(|gap| gap["hook"] == "hook plan-approved")
        .unwrap_or_else(|| panic!("{refused}"));
    assert_eq!(plan_gap["missing"], json!(["ExitPlanMode"]), "{refused}");
    assert_eq!(gaps(real), json!([]));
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
        let mut cmd = bash_command();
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
    let out = bash_command()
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
    fs::create_dir_all(r.root().join(".git/harness/tasks/T-1")).unwrap();
    fs::write(r.root().join(".git/harness/tasks/T-1/task.json"), "{}").unwrap();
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
    // The coordinator (no role) and the task editing roles write drafts, with either edit tool,
    // in the order of the approvals: spec.md waits for the intent approval.
    for role in ["", "main-codegen-architect", "noncode-editor"] {
        for tool in ["Edit", "Write"] {
            assert_eq!(
                decision(role, tool, draft.clone()),
                "deny",
                "{role} {tool} spec.md before the intent approval"
            );
            for name in ["intent.md", "task.json"] {
                assert_eq!(
                    decision(
                        role,
                        tool,
                        r.root().join(".git/harness/tasks/T-1").join(name)
                    ),
                    "allow",
                    "{role} {tool} {name}"
                );
            }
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
fn hook_forgery_is_denied_under_the_real_policy() {
    let mut r = Repo::new();
    r.config["hooks"] = sdk_harness_policy()["hooks"].clone();
    r.save();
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
        String::from_utf8_lossy(&out.stdout).to_string()
    };
    let denied = decide("echo '{}' | bash tools/harness.sh hook subagent-stop");
    let decision: Value = serde_json::from_str(&denied).unwrap();
    assert_eq!(
        decision["hookSpecificOutput"]["permissionDecision"], "deny",
        "{decision}"
    );
    assert!(
        decision["hookSpecificOutput"]["permissionDecisionReason"]
            .as_str()
            .unwrap()
            .starts_with("Hook events are sent by the host, not by a command."),
        "{decision}"
    );
    // The activity record of that denial carries the reason id, not only the message.
    let activity = json_out(&r.call(&["activity", "--limit", "200"]));
    let last = activity["events"]
        .as_array()
        .unwrap()
        .iter()
        .rev()
        .find(|e| e["operation"] == "hook-decision")
        .cloned()
        .unwrap_or_default();
    assert_eq!(last["rule"], "shell", "{last}");
    assert_eq!(last["reason_id"], "hook-forgery", "{last}");
    assert!(
        !decide("bash tools/harness.sh status").contains("\"deny\""),
        "status is allowed"
    );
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
            "git rm src/a.c",
            "git rm -r src",
            "git rm -- src/a.c",
            "git -C . rm src/a.c",
            "git rm tools/harness/harness.json",
            "git rm --cached src/a.c",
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
            "git rm -n src/a.c",
            "git rm /tmp/x",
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
        let mut cmd = bash_command()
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

/// Pipe one hook input into the launcher of a fixture checkout, with no `HARNESS_BIN`.
#[cfg(unix)]
fn launcher_hook(launcher: &Path, event: &str, input: &str, env: &[(&str, &Path)]) -> Output {
    use std::io::Write;
    let mut command = bash_command();
    command
        .arg(launcher)
        .args(["hook", event])
        .env_remove("HARNESS_BIN")
        .env_remove("HARNESS_STALE_OK")
        .env_remove("HARNESS_AUTO_BOOTSTRAP")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (key, value) in env {
        command.env(key, value);
    }
    let mut child = command.spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

/// First `name` found on the search path of this test process.
#[cfg(unix)]
fn find_host_tool(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|dir| dir.join(name))
        .find(|candidate| candidate.is_file())
}

/// Make `name` reachable from the scratch `bin` folder; false when the host has no such tool.
#[cfg(unix)]
fn link_host_tool(bin: &Path, name: &str) -> bool {
    match find_host_tool(name) {
        Some(found) => {
            let _ = fs::remove_file(bin.join(name));
            std::os::unix::fs::symlink(found, bin.join(name)).unwrap();
            true
        }
        None => false,
    }
}

/// Copy the launcher into a fixture checkout and create a scratch `bin` folder that holds only the
/// plain tools the launcher needs (no `jq`, `cargo`, `rustup`, `curl`).
/// Returns the launcher path and the `bin` path.
#[cfg(unix)]
fn setup_fixture(root: &Path) -> (PathBuf, PathBuf) {
    let launcher = root.join("tools/harness.sh");
    fs::create_dir_all(launcher.parent().unwrap()).unwrap();
    fs::write(&launcher, include_str!("../../harness.sh")).unwrap();
    let bin = root.join("bin");
    fs::create_dir_all(&bin).unwrap();
    for name in [
        "bash",
        "git",
        "uname",
        "cat",
        "mkdir",
        "rmdir",
        "rm",
        "dirname",
        "find",
        "sort",
        "xargs",
        "cut",
        "sha256sum",
        "shasum",
        "cksum",
        "grep",
        "mv",
        "cp",
        "chmod",
        "ls",
        "tr",
        "sed",
        "head",
        "tail",
        "mktemp",
        "date",
        "env",
        "sleep",
        "touch",
        "wc",
        "basename",
        "readlink",
        "perl",
        "tee",
        "awk",
        "sh",
        "id",
        "stat",
    ] {
        link_host_tool(&bin, name);
    }
    (launcher, bin)
}

/// Write an executable shell script `bin/NAME`.
#[cfg(unix)]
fn fake_tool(bin: &Path, name: &str, script: &str) {
    use std::os::unix::fs::PermissionsExt;
    let path = bin.join(name);
    let _ = fs::remove_file(&path);
    fs::write(&path, format!("#!/bin/sh\n{script}\n")).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
}

/// Run `bash LAUNCHER --client CLIENT ARGS` with the search path `path` only (so a tool that the
/// scratch folder does not hold is really missing), `HOME` set to `home`, no `HARNESS_BIN`, and
/// `input` as standard input.
#[cfg(unix)]
fn launcher_run_input(
    launcher: &Path,
    args: &[&str],
    path: &Path,
    home: &Path,
    client: &str,
    input: &str,
) -> Output {
    launcher_run_env(launcher, args, path, home, client, input, &[])
}

/// `launcher_run_input` with more environment variables set for the call.
#[cfg(unix)]
fn launcher_run_env(
    launcher: &Path,
    args: &[&str],
    path: &Path,
    home: &Path,
    client: &str,
    input: &str,
    extra: &[(&str, &Path)],
) -> Output {
    use std::io::Write;
    let mut child = Command::new(find_host_tool("bash").expect("bash"))
        .arg(launcher)
        .args(["--client", client])
        .args(args)
        .env_clear()
        .env("PATH", path)
        .env("HOME", home)
        .envs(extra.iter().copied())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let _ = stdin.write_all(input.as_bytes());
    drop(stdin);
    child.wait_with_output().unwrap()
}

#[cfg(unix)]
fn launcher_run(launcher: &Path, args: &[&str], path: &Path, home: &Path, client: &str) -> Output {
    launcher_run_input(launcher, args, path, home, client, "")
}

#[cfg(unix)]
fn output_text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// The text a session-start answer carries: `systemMessage` for Claude Code and Codex,
/// `additional_context` for Cursor.
#[cfg(unix)]
fn session_start_text(out: &Output, client: &str) -> String {
    let v: Value =
        serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("{e}: {}", output_text(out)));
    let key = if client == "cursor" {
        "additional_context"
    } else {
        "systemMessage"
    };
    v[key].as_str().unwrap_or_default().to_string()
}

#[cfg(unix)]
#[derive(Clone, Copy)]
enum Pin {
    Good,
    Wrong,
    Absent,
}

#[cfg(unix)]
const FAKE_INSTALLER: &str = r#"#!/bin/sh
echo ran > "$HOME/installer.marker"
mkdir -p "$HOME/.cargo/bin"
printf '#!/bin/sh\necho cargo 1.0\n' > "$HOME/.cargo/bin/cargo"
printf '#!/bin/sh\necho rustup 1.0\n' > "$HOME/.cargo/bin/rustup"
chmod +x "$HOME/.cargo/bin/cargo" "$HOME/.cargo/bin/rustup"
"#;

/// The target triple the launcher derives from `uname`; None on a host the policy has no pin for.
#[cfg(unix)]
fn host_target() -> Option<&'static str> {
    let run = |flag: &str| {
        let out = Command::new("uname").arg(flag).output().ok()?;
        Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
    };
    match (run("-s")?.as_str(), run("-m")?.as_str()) {
        ("Darwin", "arm64") => Some("aarch64-apple-darwin"),
        ("Darwin", "x86_64") => Some("x86_64-apple-darwin"),
        ("Linux", "x86_64") => Some("x86_64-unknown-linux-gnu"),
        ("Linux", "aarch64") | ("Linux", "arm64") => Some("aarch64-unknown-linux-gnu"),
        _ => None,
    }
}

#[cfg(unix)]
fn fake_installer_digest() -> String {
    use sha2::Digest;
    harness_core::lower_hex(sha2::Sha256::digest(FAKE_INSTALLER.as_bytes()))
}

/// A fixture checkout with the launcher, no harness binary, no `cargo`, a policy with the install
/// pins and fake `curl` and package managers. No test of it uses the network.
#[cfg(unix)]
struct Install {
    _repo: Repo,
    home: tempfile::TempDir,
    launcher: PathBuf,
    bin: PathBuf,
}

/// None when the host lacks `jq` or has no pin target; the test then returns early.
#[cfg(unix)]
fn install_fixture(approved: bool, pin: Pin) -> Option<Install> {
    let target = host_target()?;
    find_host_tool("jq")?;
    let repo = Repo::new();
    let (launcher, bin) = setup_fixture(repo.root());
    link_host_tool(&bin, "jq");
    let mut options = json!({"approvals_folder":"test-harness","rustup_version":"1.0.0"});
    match pin {
        Pin::Good => options[format!("rustup_sha256_{target}")] = json!(fake_installer_digest()),
        Pin::Wrong => options[format!("rustup_sha256_{target}")] = json!("0".repeat(64)),
        Pin::Absent => {}
    }
    fs::write(
        repo.root().join("tools/harness/harness.json"),
        json!({"repository_tool":{"options":options}}).to_string(),
    )
    .unwrap();
    fs::write(bin.join("installer.body"), FAKE_INSTALLER).unwrap();
    let dir = bin.display();
    fake_tool(
        &bin,
        "curl",
        &format!(
            "echo x >> \"{dir}/curl.count\"\n[ -e \"{dir}/curl.fail\" ] && exit 1\nout=\"\"\nwhile [ $# -gt 0 ]; do\n  [ \"$1\" = -o ] && out=\"$2\"\n  shift\ndone\ncat \"{dir}/installer.body\" > \"$out\""
        ),
    );
    for manager in ["brew", "apt", "apt-get", "sudo", "dnf", "pacman", "winget"] {
        fake_tool(
            &bin,
            manager,
            &format!("echo called >> \"{dir}/pkg.called\""),
        );
    }
    let home = tempfile::Builder::new().prefix("home ").tempdir().unwrap();
    if approved {
        let folder = home.path().join(".config/test-harness");
        fs::create_dir_all(&folder).unwrap();
        fs::write(folder.join("approvals"), "install-rust\n").unwrap();
    }
    Some(Install {
        _repo: repo,
        home,
        launcher,
        bin,
    })
}

#[cfg(unix)]
impl Install {
    fn run(&self, args: &[&str], client: &str) -> Output {
        launcher_run(&self.launcher, args, &self.bin, self.home.path(), client)
    }
    fn run_input(&self, args: &[&str], client: &str, input: &str) -> Output {
        launcher_run_input(
            &self.launcher,
            args,
            &self.bin,
            self.home.path(),
            client,
            input,
        )
    }
    fn curl_calls(&self) -> usize {
        fs::read_to_string(self.bin.join("curl.count"))
            .map(|text| text.lines().count())
            .unwrap_or(0)
    }
    fn marker(&self) -> PathBuf {
        self.home.path().join("installer.marker")
    }
    fn package_manager_called(&self) -> bool {
        self.bin.join("pkg.called").exists()
    }
    fn present_cargo_and_rustup(&self) {
        fake_tool(&self.bin, "cargo", "echo cargo 1.0");
        fake_tool(&self.bin, "rustup", "echo rustup 1.0");
    }
}

#[cfg(unix)]
fn claude_bash(command: &str) -> String {
    json!({"tool_name":"Bash","tool_input":{"command":command}}).to_string()
}

#[cfg(unix)]
fn is_claude_deny(out: &Output) -> bool {
    serde_json::from_slice::<Value>(&out.stdout)
        .map(|v| v["hookSpecificOutput"]["permissionDecision"] == "deny")
        .unwrap_or(false)
}

#[cfg(unix)]
const INSTALL_COMMAND: &str = "bash tools/harness.sh bootstrap --install-rust";

#[cfg(unix)]
#[test]
fn agentic_setup_names_rust_install_when_cargo_is_missing() {
    let Some(f) = install_fixture(false, Pin::Good) else {
        return;
    };
    let start = f.run(&["hook", "session-start"], "claude");
    let text = session_start_text(&start, "claude");
    assert!(
        text.contains("bootstrap --install-rust"),
        "bootstrap --install-rust absent from the session-start answer: {text}"
    );
    let deny = f.run_input(&["hook", "pre-tool"], "claude", &claude_bash("ls"));
    let v: Value = serde_json::from_slice(&deny.stdout)
        .unwrap_or_else(|e| panic!("{e}: {}", output_text(&deny)));
    let reason = v["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .unwrap_or_default();
    assert!(
        reason.contains("bootstrap --install-rust"),
        "bootstrap --install-rust absent from the deny reason: {reason}"
    );
}

#[cfg(unix)]
#[test]
fn agentic_setup_names_bootstrap_when_cargo_exists() {
    let Some(f) = install_fixture(false, Pin::Good) else {
        return;
    };
    f.present_cargo_and_rustup();
    let start = f.run(&["hook", "session-start"], "claude");
    let text = session_start_text(&start, "claude");
    assert!(
        text.contains("bash tools/harness.sh bootstrap")
            && !text.contains("--install-rust")
            && !text.contains("install Rust"),
        "next command is bootstrap, not a Rust install; got: {text}"
    );
    let deny = f.run_input(&["hook", "pre-tool"], "claude", &claude_bash("ls"));
    let v: Value = serde_json::from_slice(&deny.stdout)
        .unwrap_or_else(|e| panic!("{e}: {}", output_text(&deny)));
    let reason = v["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .unwrap_or_default();
    assert!(
        reason.contains("bash tools/harness.sh bootstrap") && !reason.contains("--install-rust"),
        "next command is bootstrap in the deny reason; got: {reason}"
    );
}

#[cfg(unix)]
#[test]
fn agentic_setup_commands_end_with_a_next_line() {
    let Some(f) = install_fixture(true, Pin::Good) else {
        return;
    };
    let out = f.run(&["bootstrap", "--install-rust"], "cursor");
    let text = output_text(&out);
    let last = String::from_utf8_lossy(&out.stdout)
        .lines()
        .rev()
        .find(|line| !line.trim().is_empty())
        .unwrap_or_default()
        .to_string();
    assert!(
        last.starts_with("next: bash tools/harness.sh bootstrap"),
        "next: line missing; last line {last:?}; output: {text}"
    );
    assert!(out.status.success(), "{text}");
    assert!(
        String::from_utf8_lossy(&out.stdout).lines().count() >= 2,
        "a verdict line before the next: line: {text}"
    );
}

#[test]
fn settings_ask_rule_covers_the_rust_install_command() {
    let settings: Value =
        serde_json::from_str(include_str!("../../../.claude/settings.json")).unwrap();
    let ask = settings["permissions"]["ask"].as_array().unwrap();
    assert!(
        ask.contains(&json!(
            "Bash(bash tools/harness.sh bootstrap *--install-rust*)"
        )),
        "ask rule missing: {ask:?}"
    );
}

#[cfg(unix)]
#[test]
fn cursor_install_command_answers_ask_without_standing_approval() {
    let Some(f) = install_fixture(false, Pin::Good) else {
        return;
    };
    let input = json!({"tool_name":"Shell","tool_input":{"command":INSTALL_COMMAND}}).to_string();
    let out = f.run_input(&["hook", "pre-tool"], "cursor", &input);
    let v: Value = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
    assert_eq!(
        v["permission"],
        "ask",
        "permission ask expected: {}",
        output_text(&out)
    );
}

#[cfg(unix)]
#[test]
fn codex_rules_file_prompts_for_the_install_command() {
    let rules = sdk_root().join(".codex/rules/harness.rules");
    assert!(rules.exists(), "rules file missing: {}", rules.display());
    let Ok(out) = Command::new("codex")
        .args(["execpolicy", "check", "--rules"])
        .arg(&rules)
        .args(["bash", "tools/harness.sh", "bootstrap", "--install-rust"])
        .output()
    else {
        return;
    };
    let text = output_text(&out);
    assert!(text.contains("prompt"), "prompt decision expected: {text}");
}

#[cfg(unix)]
#[test]
fn standing_approval_file_lets_cursor_run_the_install() {
    let Some(f) = install_fixture(true, Pin::Good) else {
        return;
    };
    let input = json!({"tool_name":"Shell","tool_input":{"command":INSTALL_COMMAND}}).to_string();
    let out = f.run_input(&["hook", "pre-tool"], "cursor", &input);
    let v: Value = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
    assert_eq!(
        v,
        json!({}),
        "standing approval ignored: {}",
        output_text(&out)
    );
}

#[cfg(unix)]
#[test]
fn hook_denies_agent_writes_to_the_approvals_file() {
    let r = Repo::new();
    let home = tempfile::Builder::new().prefix("home ").tempdir().unwrap();
    let file = home.path().join(".config/pubnub-c-sdk-harness/approvals");
    let write = r.hook(
        "pre-tool",
        &json!({"tool_name":"Write","tool_input":{"file_path":file,"content":"install-rust\n"}}),
    );
    assert!(
        is_claude_deny(&write),
        "write to approvals file allowed (Write): {}",
        output_text(&write)
    );
    let shell = r.hook(
        "pre-tool",
        &json!({"tool_name":"Bash","tool_input":{"command":"echo install-rust > ~/.config/pubnub-c-sdk-harness/approvals"}}),
    );
    assert!(
        is_claude_deny(&shell),
        "write to approvals file allowed (Bash): {}",
        output_text(&shell)
    );
}

#[cfg(unix)]
#[test]
fn install_request_states_url_folders_profile_and_checksum_source() {
    let Some(f) = install_fixture(false, Pin::Good) else {
        return;
    };
    let out = f.run(&["bootstrap", "--install-rust"], "cursor");
    let text = output_text(&out);
    for fact in [
        "static.rust-lang.org",
        ".cargo",
        ".rustup",
        "shell profile",
        "pinned in harness.json",
    ] {
        assert!(text.contains(fact), "request fact missing: {fact}: {text}");
    }
    assert_eq!(out.status.code(), Some(2), "{text}");
    assert!(text.contains("BLOCKED: approval needed"), "{text}");
    assert_eq!(f.curl_calls(), 0, "nothing is downloaded before approval");
}

#[cfg(unix)]
#[test]
fn install_refuses_a_wrong_checksum_and_never_runs_the_installer() {
    let Some(f) = install_fixture(true, Pin::Wrong) else {
        return;
    };
    let out = f.run(&["bootstrap", "--install-rust"], "cursor");
    let text = output_text(&out);
    assert!(
        text.contains("BLOCKED: checksum mismatch"),
        "checksum mismatch expected: {text}"
    );
    assert!(
        text.contains(&fake_installer_digest()),
        "downloaded digest: {text}"
    );
    assert!(text.contains(&"0".repeat(64)), "pinned digest: {text}");
    assert_eq!(out.status.code(), Some(2), "{text}");
    assert!(!f.marker().exists(), "the installer ran");
}

#[cfg(unix)]
#[test]
fn install_refuses_a_platform_without_a_pin() {
    let Some(f) = install_fixture(true, Pin::Absent) else {
        return;
    };
    let out = f.run(&["bootstrap", "--install-rust"], "cursor");
    let text = output_text(&out);
    assert!(
        text.contains("BLOCKED: no installer pin"),
        "no installer pin expected: {text}"
    );
    assert_eq!(out.status.code(), Some(2), "{text}");
    assert_eq!(f.curl_calls(), 0, "nothing is downloaded without a pin");
}

#[cfg(unix)]
#[test]
fn every_install_stop_prints_platform_instructions_and_resume() {
    let word = if find_host_tool("uname")
        .map(|u| Command::new(u).arg("-s").output().unwrap().stdout)
        .is_some_and(|s| String::from_utf8_lossy(&s).trim() == "Darwin")
    {
        "brew"
    } else {
        "apt"
    };
    for scenario in [
        "approval refused",
        "no pin",
        "bad checksum",
        "download failure",
        "jq missing",
    ] {
        let Some(f) = (match scenario {
            "approval refused" => install_fixture(false, Pin::Good),
            "no pin" => install_fixture(true, Pin::Absent),
            "bad checksum" => install_fixture(true, Pin::Wrong),
            _ => install_fixture(true, Pin::Good),
        }) else {
            return;
        };
        match scenario {
            "download failure" => fs::write(f.bin.join("curl.fail"), "1").unwrap(),
            "jq missing" => fs::remove_file(f.bin.join("jq")).unwrap(),
            _ => {}
        }
        let out = f.run(&["bootstrap", "--install-rust"], "cursor");
        let text = output_text(&out);
        assert!(
            text.contains("then run: bash tools/harness.sh bootstrap") && text.contains(word),
            "resume command missing or no {word} instruction in the {scenario} stop: {text}"
        );
        assert!(
            !f.package_manager_called(),
            "a package manager was called in the {scenario} stop"
        );
    }
}

#[cfg(unix)]
#[test]
fn install_is_a_no_op_when_cargo_and_rustup_exist() {
    let Some(f) = install_fixture(true, Pin::Good) else {
        return;
    };
    f.present_cargo_and_rustup();
    let out = f.run(&["bootstrap", "--install-rust"], "cursor");
    let text = output_text(&out);
    assert!(
        text.contains("already in place"),
        "already in place expected: {text}"
    );
    assert!(out.status.success(), "{text}");
    assert_eq!(f.curl_calls(), 0, "nothing is downloaded");
    assert!(!f.marker().exists(), "the installer ran");
}

#[cfg(unix)]
#[test]
fn unavailable_pre_tool_allows_only_the_exact_setup_commands() {
    let Some(f) = install_fixture(false, Pin::Good) else {
        return;
    };
    for command in [
        "bash tools/harness.sh bootstrap",
        "bash tools/harness.sh bootstrap --json",
        "bash tools/harness.sh bootstrap --install-rust",
        "bash tools/harness.sh bootstrap --install-rust --json",
    ] {
        let out = f.run_input(&["hook", "pre-tool"], "claude", &claude_bash(command));
        assert!(
            !is_claude_deny(&out),
            "install command must be allowed: {command}: {}",
            output_text(&out)
        );
    }
    for command in [
        "bash tools/harness.sh bootstrap --install-rust; ls",
        "bash tools/harness.sh bootstrap --install-rust --x",
        "bash tools/harness.sh doctor",
    ] {
        let out = f.run_input(&["hook", "pre-tool"], "claude", &claude_bash(command));
        assert!(
            is_claude_deny(&out),
            "variant must be denied: {command}: {}",
            output_text(&out)
        );
    }
}

#[cfg(unix)]
#[test]
fn unavailable_answers_carry_the_same_next_command_for_each_client() {
    let Some(f) = install_fixture(false, Pin::Good) else {
        return;
    };
    for client in ["claude", "codex", "cursor"] {
        let out = f.run(&["hook", "session-start"], client);
        let text = session_start_text(&out, client);
        assert!(
            text.contains("bootstrap --install-rust"),
            "next command differs for {client}: {text}"
        );
    }
}

#[cfg(unix)]
#[test]
fn install_report_names_folders_profile_and_removal() {
    let Some(f) = install_fixture(true, Pin::Good) else {
        return;
    };
    let out = f.run(&["bootstrap", "--install-rust"], "cursor");
    let text = output_text(&out);
    for fact in [
        ".cargo",
        ".rustup",
        "shell profile unchanged",
        "rustup self uninstall",
    ] {
        assert!(text.contains(fact), "report fact missing: {fact}: {text}");
    }
}

/// Executable fake `cargo` and `rustup` in `dir`, as a Rust install in the default folder leaves them.
#[cfg(unix)]
fn fake_cargo_folder(dir: &Path) {
    fs::create_dir_all(dir).unwrap();
    fake_tool(dir, "cargo", "echo cargo 1.0");
    fake_tool(dir, "rustup", "echo rustup 1.0");
}

#[cfg(unix)]
#[test]
fn default_cargo_folder_is_found_when_cargo_is_not_on_the_path() {
    let Some(f) = install_fixture(false, Pin::Good) else {
        return;
    };
    fake_cargo_folder(&f.home.path().join(".cargo/bin"));
    let out = f.run(&["hook", "session-start"], "claude");
    let text = session_start_text(&out, "claude");
    assert!(
        !text.contains("--install-rust") && text.contains("bash tools/harness.sh bootstrap"),
        "rust-missing reported although HOME holds cargo: {text}"
    );
}

#[cfg(unix)]
#[test]
fn bootstrap_in_a_new_shell_after_the_install_is_not_rust_missing() {
    let Some(f) = install_fixture(false, Pin::Good) else {
        return;
    };
    fake_cargo_folder(&f.home.path().join(".cargo/bin"));
    let out = f.run(&["bootstrap", "--json"], "claude");
    let v: Value = serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("{e}: {}", output_text(&out)));
    assert_ne!(
        v["cause"],
        "rust-missing",
        "rust-missing after the install in a new shell: {}",
        output_text(&out)
    );
}

#[cfg(unix)]
#[test]
fn lookup_uses_the_default_folder_and_ignores_cargo_home() {
    let Some(f) = install_fixture(false, Pin::Good) else {
        return;
    };
    let elsewhere = tempfile::Builder::new()
        .prefix("cargo home ")
        .tempdir()
        .unwrap();
    let run = |extra: &Path| {
        launcher_run_env(
            &f.launcher,
            &["bootstrap", "--json"],
            &f.bin,
            f.home.path(),
            "claude",
            "",
            &[("CARGO_HOME", extra)],
        )
    };
    // (a) HOME holds Rust; CARGO_HOME names an empty folder.
    fake_cargo_folder(&f.home.path().join(".cargo/bin"));
    let out = run(elsewhere.path());
    let v: Value = serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("{e}: {}", output_text(&out)));
    assert_ne!(
        v["cause"],
        "rust-missing",
        "default folder not used when CARGO_HOME is set: {}",
        output_text(&out)
    );
    // (b) HOME holds nothing; CARGO_HOME names a folder with Rust.
    fs::remove_dir_all(f.home.path().join(".cargo")).unwrap();
    fake_cargo_folder(&elsewhere.path().join("bin"));
    let out = run(elsewhere.path());
    let v: Value = serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("{e}: {}", output_text(&out)));
    assert_eq!(
        v["cause"],
        "rust-missing",
        "CARGO_HOME was honored: {}",
        output_text(&out)
    );
}

#[cfg(unix)]
#[test]
fn install_in_the_default_folder_reports_already_in_place() {
    let Some(f) = install_fixture(true, Pin::Good) else {
        return;
    };
    fake_cargo_folder(&f.home.path().join(".cargo/bin"));
    let out = f.run(&["bootstrap", "--install-rust"], "cursor");
    let text = output_text(&out);
    assert!(
        out.status.success() && text.contains("already in place") && f.curl_calls() == 0,
        "already in place expected: {text}"
    );
}

/// A test that calls a function gated `#[cfg(unix)]` must carry the gate itself, or the file
/// does not compile on Windows. Scans this file as text.
#[test]
fn unix_helpers_are_used_only_by_unix_gated_tests() {
    struct Item {
        name: String,
        gated: bool,
        test: bool,
        body: String,
    }
    let source = include_str!("contracts.rs");
    let lines: Vec<&str> = source.lines().collect();
    let mut items: Vec<Item> = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        let Some(rest) = line.strip_prefix("fn ") else {
            continue;
        };
        let name: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        let (mut gated, mut test) = (false, false);
        let mut before = index;
        while before > 0 {
            let attribute = lines[before - 1].trim();
            if !(attribute.starts_with("#[") || attribute.starts_with("///")) {
                break;
            }
            gated |= attribute == "#[cfg(unix)]" || attribute.starts_with("#[cfg(all(unix,");
            test |= attribute == "#[test]";
            before -= 1;
        }
        // The body without the blocks and statements that carry their own `#[cfg(unix)]`.
        let mut body = String::new();
        let mut skip_to: Option<String> = None;
        let mut skip_next = false;
        for text in &lines[index..] {
            if let Some(close) = &skip_to {
                if text.starts_with(close.as_str()) {
                    skip_to = None;
                }
                continue;
            }
            if skip_next {
                skip_next = false;
                if text.trim_end().ends_with('{') {
                    let indent = text.len() - text.trim_start().len();
                    skip_to = Some(format!("{}}}", " ".repeat(indent)));
                }
                continue;
            }
            if text.starts_with(' ') && text.trim() == "#[cfg(unix)]" {
                skip_next = true;
                continue;
            }
            body.push_str(text);
            body.push('\n');
            if *text == "}" {
                break;
            }
        }
        items.push(Item {
            name,
            gated,
            test,
            body,
        });
    }
    let calls = |body: &str, name: &str| {
        let pattern = format!("{name}(");
        body.match_indices(&pattern).any(|(at, _)| {
            let previous = body[..at].chars().next_back();
            !matches!(previous, Some(c) if c.is_ascii_alphanumeric() || c == '_' || c == '.')
        })
    };
    for test in items.iter().filter(|item| item.test && !item.gated) {
        for helper in items.iter().filter(|item| item.gated && !item.test) {
            assert!(
                helper.name == test.name || !calls(&test.body, &helper.name),
                "unix helper used by a test without cfg(unix): {} uses {}",
                test.name,
                helper.name
            );
        }
    }
}

#[cfg(unix)]
#[test]
fn unavailable_launcher_denies_multiedit_notebookedit_and_other_bash() {
    if Command::new("jq").arg("--version").output().is_err() {
        return;
    }
    let r = Repo::new();
    let launcher = r.root().join("tools/harness.sh");
    fs::write(&launcher, include_str!("../../harness.sh")).unwrap();
    let decision = |input: Value| {
        let out = launcher_hook(&launcher, "pre-tool", &input.to_string(), &[]);
        assert!(
            out.status.success(),
            "{input}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let v: Value = serde_json::from_slice(&out.stdout).unwrap();
        v["hookSpecificOutput"]["permissionDecision"] == "deny"
    };
    let bash = |command: &str| json!({"tool_name":"Bash","tool_input":{"command":command}});
    // Refused first: every tool the hook covers except Read and the exact bootstrap command.
    for input in [
        json!({"tool_name":"MultiEdit","tool_input":{"file_path":"src/core/pubnub_ccore.c"}}),
        json!({"tool_name":"NotebookEdit","tool_input":{"notebook_path":"docs/n.ipynb"}}),
        json!({"tool_name":"Agent","tool_input":{"prompt":"edit src"}}),
        json!({"tool_name":"Edit"}),
        json!({}),
        bash("ls"),
        bash("bash tools/harness.sh self-check"),
        bash("bash tools/harness.sh bootstrap; rm -rf src"),
        bash("bash tools/harness.sh bootstrap && touch src/x.c"),
        bash("bash tools/harness.sh bootstrap --json --other"),
        bash(" bash tools/harness.sh bootstrap"),
        bash("bash tools/harness.sh bootstrap\nrm -rf src"),
    ] {
        assert!(decision(input.clone()), "allowed: {input}");
    }
    for input in [
        json!({"tool_name":"Read","tool_input":{"file_path":"src/core/pubnub_ccore.c"}}),
        bash("bash tools/harness.sh bootstrap"),
        bash("bash tools/harness.sh bootstrap --json"),
    ] {
        assert!(!decision(input.clone()), "denied: {input}");
    }
    let out = launcher_hook(&launcher, "pre-tool", &bash("ls").to_string(), &[]);
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(v["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .unwrap()
        .contains("bash tools/harness.sh bootstrap"));
}

#[cfg(unix)]
#[test]
fn unavailable_launcher_fails_closed_without_jq() {
    use std::os::unix::fs::symlink;
    let r = Repo::new();
    let launcher = r.root().join("tools/harness.sh");
    fs::write(&launcher, include_str!("../../harness.sh")).unwrap();
    let bin = tempfile::tempdir().unwrap();
    for tool in ["bash", "git", "dirname", "uname", "cat"] {
        let out = bash_command()
            .args(["-c", &format!("command -v {tool}")])
            .output()
            .unwrap();
        let found = String::from_utf8(out.stdout).unwrap();
        assert!(out.status.success(), "{tool} is not installed");
        symlink(found.trim(), bin.path().join(tool)).unwrap();
    }
    assert!(!bin.path().join("jq").exists());
    let out = launcher_hook(
        &launcher,
        "pre-tool",
        &json!({"tool_name":"Edit"}).to_string(),
        &[("PATH", bin.path())],
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("jq is missing"), "{stderr}");
    assert!(out.stdout.is_empty());
}

#[cfg(unix)]
#[test]
fn unavailable_launcher_fails_closed_on_invalid_hook_input() {
    if Command::new("jq").arg("--version").output().is_err() {
        return;
    }
    let r = Repo::new();
    let launcher = r.root().join("tools/harness.sh");
    fs::write(&launcher, include_str!("../../harness.sh")).unwrap();
    let out = launcher_hook(&launcher, "pre-tool", "not json", &[]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("the hook input is invalid"), "{stderr}");
}

#[cfg(unix)]
#[test]
fn stale_binary_adds_a_notice_to_session_start_context() {
    use std::os::unix::fs::PermissionsExt;
    const NOTICE: &str = "The installed harness binary is older than its sources. Hooks use the installed guards. Run `bash tools/harness.sh bootstrap` before any verification.";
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
    let context = |env: &[(&str, &Path)]| {
        let out = launcher_hook(&launcher, "session-start", "{}", env);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let v: Value = serde_json::from_slice(&out.stdout).unwrap();
        v["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let stale = context(&[]);
    let shell_rules = policy["hooks"]["shell_rules"].as_str().unwrap();
    assert!(!shell_rules.is_empty());
    assert!(
        stale.ends_with(&format!("{shell_rules}\n\n{NOTICE}")),
        "{stale}"
    );
    fs::remove_file(&source).unwrap();
    let fresh = context(&[]);
    assert!(!fresh.contains(NOTICE), "{fresh}");
    assert!(fresh.ends_with(shell_rules), "{fresh}");
    // Only the launcher sets the marker: a value inherited from the environment is dropped.
    let inherited = context(&[("HARNESS_STALE_NOTICE", Path::new("1"))]);
    assert!(!inherited.contains(NOTICE), "{inherited}");
}

#[cfg(unix)]
#[test]
fn install_hooks_installs_every_listed_hook_type_and_removes_stale_symlinks() {
    use std::os::unix::fs::symlink;
    let r = Repo::new();
    let root = r.root();
    fs::create_dir_all(root.join("tools")).unwrap();
    let script = root.join("tools/install-hooks.sh");
    fs::write(&script, include_str!("../../install-hooks.sh")).unwrap();
    fs::write(
        root.join(".pre-commit-config.yaml"),
        "default_install_hook_types: [ pre-commit, commit-msg ]\nrepos: []\n",
    )
    .unwrap();
    let hooks = root.join(".git/hooks");
    fs::create_dir_all(&hooks).unwrap();
    for name in ["pre-commit", "commit-msg"] {
        symlink(root.join("stale-target"), hooks.join(name)).unwrap();
    }
    let log = root.join("pre-commit.log");
    let bin = root.join("stub-bin");
    write_exec(
        &bin.join("pre-commit"),
        &format!("#!/bin/sh\necho \"$@\" >> '{}'\n", log.display()),
    );
    let path = std::env::join_paths(
        std::iter::once(bin).chain(std::env::split_paths(&std::env::var_os("PATH").unwrap())),
    )
    .unwrap();
    let out = bash_command()
        .arg(&script)
        .current_dir(root)
        .env("PATH", path)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let calls = fs::read_to_string(&log).unwrap_or_default();
    for kind in ["pre-commit", "commit-msg"] {
        assert!(
            calls.contains(&format!("--hook-type {kind}")),
            "pre-commit got no --hook-type {kind}: {calls}"
        );
    }
    for name in ["pre-commit", "commit-msg"] {
        assert!(
            fs::symlink_metadata(hooks.join(name)).is_err(),
            "the stale symlink {name} stays"
        );
    }
}

#[test]
fn doctor_tools_reports_missing_git_hook_types_without_changing_ready() {
    let r = Repo::new();
    fs::write(
        r.root().join(".pre-commit-config.yaml"),
        "default_install_hook_types: [ pre-commit, commit-msg ]\nrepos: []\n",
    )
    .unwrap();
    let hooks = r.root().join(".git/hooks");
    fs::create_dir_all(&hooks).unwrap();
    fs::write(hooks.join("pre-commit"), "#!/bin/sh\n").unwrap();
    let missing = json_out(&r.call(&["doctor", "--tools", "--json"]));
    assert_eq!(
        missing["git_hooks"],
        json!({"configured":["pre-commit","commit-msg"],"missing":["commit-msg"]}),
        "{missing}"
    );
    let note = "Git hook not installed: commit-msg. Run bash tools/install-hooks.sh.";
    assert!(missing["notes"].to_string().contains(note), "{missing}");
    fs::write(hooks.join("commit-msg"), "#!/bin/sh\n").unwrap();
    let installed = json_out(&r.call(&["doctor", "--tools", "--json"]));
    assert_eq!(installed["git_hooks"]["missing"], json!([]), "{installed}");
    assert!(
        !installed["notes"].to_string().contains(note),
        "{installed}"
    );
    assert_eq!(missing["ready"], installed["ready"]);
}

#[cfg(unix)]
#[test]
fn unavailable_launcher_prints_setup_steps_in_the_shape_of_each_client() {
    // With `cargo` and `rustup` present the cause is the missing binary.
    const TEXT: &str = "Harness not ready: the harness binary is not built. Run bash tools/harness.sh bootstrap. Then run bash tools/harness.sh doctor --tools, bash tools/harness.sh doctor --fix --yes, bash tools/install-hooks.sh; for Codex also trust the project and run /hooks. Details: tools/harness-cli/docs/install.md. Verification is unavailable until bootstrap succeeds.";
    let Some(f) = install_fixture(false, Pin::Good) else {
        return;
    };
    f.present_cargo_and_rustup();
    let session_start = |client: &str| {
        let out = f.run_input(&["hook", "session-start"], client, "{}");
        assert!(
            out.status.success(),
            "{client}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        json_out(&out)
    };
    for client in ["claude", "codex"] {
        let v = session_start(client);
        assert_eq!(v["systemMessage"], TEXT, "{client}: {v}");
        assert_eq!(
            v["hookSpecificOutput"]["hookEventName"], "SessionStart",
            "{client}: {v}"
        );
        assert_eq!(
            v["hookSpecificOutput"]["additionalContext"], TEXT,
            "{client}: {v}"
        );
    }
    assert_eq!(session_start("cursor"), json!({"additional_context": TEXT}));
}

#[test]
fn recount_rewrites_only_the_open_questions_line() {
    let Some(mut docs) = AuthoredDocuments::new() else {
        return;
    };
    swap(&mut docs.spec, "open_questions: 0", "open_questions: 3");
    docs.write();
    let (accepted, _) = docs.script("spec", &["validate", "--kind", "spec", "spec.md"]);
    assert!(
        !accepted,
        "the fixture's wrong counter must fail validation"
    );
    let file = docs.dir.path().join("spec.md");
    let before = fs::read_to_string(&file).unwrap();
    let (code, out, err) = docs.output("spec", &["recount", "--kind", "spec", "spec.md"]);
    assert_eq!(code, Some(0), "recount: {out}{err}");
    assert_eq!(out.trim(), "open_questions: 0");
    let after = fs::read_to_string(&file).unwrap();
    let changed: Vec<(&str, &str)> = before
        .lines()
        .zip(after.lines())
        .filter(|(a, b)| a != b)
        .collect();
    assert_eq!(before.lines().count(), after.lines().count());
    assert_eq!(changed, [("open_questions: 3", "open_questions: 0")]);
    let (accepted, out) = docs.script("spec", &["validate", "--kind", "spec", "spec.md"]);
    assert!(accepted, "{out}");
}

#[test]
fn restore_copies_back_the_newest_superseded_document_as_a_draft() {
    let Some(docs) = AuthoredDocuments::new() else {
        return;
    };
    let dir = docs.dir.path();
    fs::write(dir.join("intent.md"), &docs.intent).unwrap();
    // No superseded document: exit 2 with the reason.
    let (code, out, err) = docs.output("spec", &["restore", "--kind", "spec", "spec.md"]);
    assert_eq!(code, Some(2), "{out}{err}");
    assert!(
        format!("{out}{err}").contains("no superseded spec document"),
        "{out}{err}"
    );
    fs::create_dir_all(dir.join("superseded")).unwrap();
    fs::write(
        dir.join("superseded/spec-20261230T100000Z.md"),
        format!("{}\nOLDER-MARKER\n", docs.spec),
    )
    .unwrap();
    fs::write(
        dir.join("superseded/spec-20261230T110000Z.md"),
        format!("{}\nNEWER-MARKER\n", docs.spec),
    )
    .unwrap();
    let (code, out, err) = docs.output("spec", &["restore", "--kind", "spec", "spec.md"]);
    assert_eq!(code, Some(0), "{out}{err}");
    assert!(out.contains("restored"), "{out}");
    let restored = fs::read_to_string(dir.join("spec.md")).unwrap();
    assert!(restored.contains("NEWER-MARKER"), "{restored}");
    assert!(!restored.contains("OLDER-MARKER"), "{restored}");
    assert!(restored.contains("stage: draft"), "{restored}");
    let (_, hash) = docs.script("spec", &["hash", "intent.md"]);
    assert!(
        restored.contains(&format!("intent_checksum: \"{}\"", hash.trim())),
        "{restored}"
    );
    // A second run finds the document in place and refuses.
    let (code, out, err) = docs.output("spec", &["restore", "--kind", "spec", "spec.md"]);
    assert_ne!(code, Some(0), "{out}{err}");
    assert_eq!(fs::read_to_string(dir.join("spec.md")).unwrap(), restored);
}

#[test]
fn repository_settings_cover_every_required_matcher() {
    let root = sdk_root();
    let settings: Value =
        serde_json::from_str(&fs::read_to_string(root.join(".claude/settings.json")).unwrap())
            .unwrap();
    let policy = sdk_harness_policy();
    let required = policy["hooks"]["required_matchers"].as_array().unwrap();
    let post = required
        .iter()
        .find(|rule| rule["marker"] == "hook post-edit")
        .unwrap();
    for tool in ["Edit", "MultiEdit", "Write", "NotebookEdit"] {
        assert!(post["tools"].as_array().unwrap().contains(&json!(tool)));
    }
    for rule in required {
        let event = rule["event"].as_str().unwrap();
        let marker = rule["marker"].as_str().unwrap();
        let mut names = vec![];
        for entry in settings["hooks"][event].as_array().unwrap() {
            if entry["hooks"]
                .as_array()
                .unwrap()
                .iter()
                .any(|h| h["command"].as_str().unwrap_or("").contains(marker))
            {
                names.extend(entry["matcher"].as_str().unwrap().split('|'));
            }
        }
        for tool in rule["tools"].as_array().unwrap() {
            assert!(
                names.contains(&tool.as_str().unwrap()),
                "{event} {marker}: {tool}"
            );
        }
    }
}

#[test]
fn self_check_finds_no_missing_rule_in_the_real_settings() {
    let mut r = Repo::new();
    let required = sdk_harness_policy()["hooks"]["required_permissions"].clone();
    for kind in ["allow", "ask", "deny"] {
        assert!(
            required[kind]
                .as_array()
                .is_some_and(|rules| !rules.is_empty()),
            "the policy requires no {kind} rule"
        );
    }
    fs::create_dir_all(r.root().join(".claude")).unwrap();
    fs::copy(
        sdk_root().join(".claude/settings.json"),
        r.root().join(".claude/settings.json"),
    )
    .unwrap();
    r.config["hooks"]["required_permissions"] = required;
    r.save();
    let report: Value = serde_json::from_slice(&r.call(&["self-check"]).stdout).unwrap();
    assert_eq!(report["missing_permission_rules"], json!([]));
}

#[test]
fn pre_tool_hooks_block_when_they_fail_or_time_out() {
    let settings: Value = serde_json::from_str(
        &fs::read_to_string(sdk_root().join(".claude/settings.json")).unwrap(),
    )
    .unwrap();
    let entries = settings["hooks"]["PreToolUse"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    for entry in entries {
        for hook in entry["hooks"].as_array().unwrap() {
            assert_eq!(hook["onFailure"], "block", "{hook}");
        }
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
        let mut p = bash_command()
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

/// Two `#[test]` functions for the ratchet's `test` rule; the fixture is written as one line so
/// the ratchet does not read these names from this file.
const RATCHET_TESTS: &str = "#[test]\nfn first() {}\n\n#[test]\nfn second() {}\n";

/// A temporary repository holding the ratchet script and its module, or `None` without `python3`.
fn ratchet_repo() -> Option<Repo> {
    let python = Command::new("python3").arg("--version").output();
    if !python.is_ok_and(|o| o.status.success()) {
        return None;
    }
    let r = Repo::new();
    put(
        &r,
        "tools/check-harness-ratchet.py",
        include_str!("../../check-harness-ratchet.py"),
    );
    put(
        &r,
        "tools/harness_policy.py",
        include_str!("../../harness_policy.py"),
    );
    Some(r)
}

fn put(r: &Repo, rel: &str, text: &str) {
    let path = r.root().join(rel);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
}

struct RatchetRun {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

/// Run the ratchet in `r` without an inherited acknowledgement; `ack` sets one.
fn ratchet(r: &Repo, args: &[&str], ack: Option<&str>) -> RatchetRun {
    let mut command = Command::new("python3");
    command
        .arg("-I")
        .arg("tools/check-harness-ratchet.py")
        .args(args)
        .current_dir(r.root())
        .env_remove("HARNESS_ALLOW_WEAKENING");
    if let Some(value) = ack {
        command.env("HARNESS_ALLOW_WEAKENING", value);
    }
    let o = command.output().unwrap();
    RatchetRun {
        code: o.status.code(),
        stdout: String::from_utf8(o.stdout).unwrap(),
        stderr: String::from_utf8(o.stderr).unwrap(),
    }
}

/// Commit the base side as it stands, apply `change`, commit it and compare with `--base HEAD~1`.
fn ratchet_after(r: &mut Repo, change: impl FnOnce(&mut Repo)) -> RatchetRun {
    r.save();
    r.commit_all();
    change(r);
    r.commit_all();
    ratchet(r, &["--base", "HEAD~1"], None)
}

fn assert_flags(run: &RatchetRun, rule: &str) {
    assert_eq!(run.code, Some(1), "{}\n{}", run.stdout, run.stderr);
    let prefix = format!("WEAKENING {rule}: ");
    assert!(
        run.stdout.lines().any(|line| line.starts_with(&prefix)),
        "{prefix}\n{}\n{}",
        run.stdout,
        run.stderr
    );
}

fn assert_passes(run: &RatchetRun) {
    assert_eq!(run.code, Some(0), "{}\n{}", run.stdout, run.stderr);
    assert!(!run.stdout.contains("WEAKENING"), "{}", run.stdout);
}

fn guard_rule(name: &str) -> Value {
    json!({"names":[name],"allow_args":["--version"],"message":format!("{name} is denied")})
}

#[test]
fn ratchet_passes_added_profile_stage_and_test() {
    let Some(mut r) = ratchet_repo() else { return };
    put(&r, "tools/harness/tests/contracts.rs", RATCHET_TESTS);
    let run = ratchet_after(&mut r, |r| {
        r.config["profiles"]["extra"] = json!(["test", "extra-stage"]);
        r.config["stages"]["extra-stage"] = fixture_args("pass");
        r.save();
        put(
            r,
            "tools/harness/tests/contracts.rs",
            &format!("{RATCHET_TESTS}\n#[test]\nfn third() {{}}\n"),
        );
    });
    assert_passes(&run);
}

#[test]
fn ratchet_flags_removed_deny_rule() {
    let Some(mut r) = ratchet_repo() else { return };
    r.config["hooks"]["tool_guard"] = json!({"rules":[guard_rule("cmake"), guard_rule("gersemi")]});
    let run = ratchet_after(&mut r, |r| {
        r.config["hooks"]["tool_guard"]["rules"] = json!([guard_rule("cmake")]);
        r.save();
    });
    assert_flags(&run, "tool-guard");
    assert!(run.stdout.contains("gersemi"), "{}", run.stdout);
}

#[test]
fn ratchet_flags_added_editing_role() {
    let Some(mut r) = ratchet_repo() else { return };
    let run = ratchet_after(&mut r, |r| {
        r.config["hooks"]["editing_roles"] = json!([
            "main-codegen-architect",
            "noncode-editor",
            "mechanical-editor"
        ]);
        r.save();
    });
    assert_flags(&run, "role");
}

#[test]
fn ratchet_flags_removed_required_approval() {
    let Some(mut r) = ratchet_repo() else { return };
    r.config["task_types"] = json!({"harness":{"completion_profile":"phase","required_approvals":["intent","spec","plan"]}});
    let run = ratchet_after(&mut r, |r| {
        r.config["task_types"]["harness"]["required_approvals"] = json!(["intent", "spec"]);
        r.save();
    });
    assert_flags(&run, "task-type");
}

#[test]
fn ratchet_flags_removed_required_rule() {
    let Some(mut r) = ratchet_repo() else { return };
    r.config["recommendation_rules"] = json!([{"profiles":["phase"],"reason":"Sources changed.","prefixes":["src/"],"required":true}]);
    let run = ratchet_after(&mut r, |r| {
        r.config["recommendation_rules"][0]["required"] = json!(false);
        r.save();
    });
    assert_flags(&run, "profile");
}

#[test]
fn ratchet_flags_removed_contract_test() {
    let Some(mut r) = ratchet_repo() else { return };
    put(&r, "tools/harness/tests/contracts.rs", RATCHET_TESTS);
    let run = ratchet_after(&mut r, |r| {
        put(
            r,
            "tools/harness/tests/contracts.rs",
            "#[test]\nfn first() {}\n",
        );
    });
    assert_flags(&run, "test");
    assert!(run.stdout.contains("second"), "{}", run.stdout);
}

#[test]
fn ratchet_exit_zero_only_with_acknowledgement() {
    let Some(mut r) = ratchet_repo() else { return };
    put(&r, "tools/harness/tests/contracts.rs", RATCHET_TESTS);
    let refused = ratchet_after(&mut r, |r| {
        put(
            r,
            "tools/harness/tests/contracts.rs",
            "#[test]\nfn first() {}\n",
        );
    });
    assert_flags(&refused, "test");
    assert!(
        !refused.stdout.contains("ACKNOWLEDGED"),
        "{}",
        refused.stdout
    );
    assert!(
        refused.stderr.contains("HARNESS_ALLOW_WEAKENING=1"),
        "{}",
        refused.stderr
    );
    // Only the value 1 acknowledges.
    assert_flags(&ratchet(&r, &["--base", "HEAD~1"], Some("true")), "test");
    let acknowledged = ratchet(&r, &["--base", "HEAD~1"], Some("1"));
    assert_eq!(acknowledged.code, Some(0), "{}", acknowledged.stderr);
    assert!(
        acknowledged.stdout.contains("WEAKENING test: "),
        "{}",
        acknowledged.stdout
    );
    assert!(
        acknowledged
            .stdout
            .lines()
            .any(|line| line == "ACKNOWLEDGED"),
        "{}",
        acknowledged.stdout
    );
}

#[test]
fn ratchet_flags_removed_protected_path() {
    let Some(mut r) = ratchet_repo() else { return };
    r.config["hooks"]["control_paths"] = json!(["tools/harness/", ".claude/"]);
    let run = ratchet_after(&mut r, |r| {
        r.config["hooks"]["control_paths"] = json!(["tools/harness/"]);
        r.save();
    });
    assert_flags(&run, "protected-path");
}

#[test]
fn ratchet_flags_removed_gate() {
    let Some(mut r) = ratchet_repo() else { return };
    r.config["hooks"]["require_task"] = json!(true);
    let run = ratchet_after(&mut r, |r| {
        r.config["hooks"]["require_task"] = json!(false);
        r.save();
    });
    assert_flags(&run, "gate");
}

/// The `gate` finding for `hooks.<key>`; other rules may report the same change in their own line.
fn assert_gate_line(run: &RatchetRun, key: &str) {
    assert_flags(run, "gate");
    let line = format!("WEAKENING gate: tools/harness/harness.json: hooks.{key}: removed");
    assert!(
        run.stdout.lines().any(|l| l == line),
        "{line}\n{}\n{}",
        run.stdout,
        run.stderr
    );
}

#[test]
fn ratchet_flags_contract_gate_set_to_null() {
    let Some(mut r) = ratchet_repo() else { return };
    // No agent lists, so the `role` rule has nothing to report and only `gate` can flag this.
    r.config["hooks"]["contract_gate"] = json!({});
    let run = ratchet_after(&mut r, |r| {
        r.config["hooks"]["contract_gate"] = Value::Null;
        r.save();
    });
    assert_gate_line(&run, "contract_gate");
    assert!(!run.stdout.contains("WEAKENING role"), "{}", run.stdout);
}

#[test]
fn ratchet_flags_agent_model_guard_set_to_null() {
    let Some(mut r) = ratchet_repo() else { return };
    r.config["hooks"]["agent_model_guard"] = json!({"agents_dir":".claude/agents"});
    let run = ratchet_after(&mut r, |r| {
        r.config["hooks"]["agent_model_guard"] = Value::Null;
        r.save();
    });
    assert_gate_line(&run, "agent_model_guard");
}

#[test]
fn ratchet_passes_gate_disabled_on_both_sides() {
    let Some(mut r) = ratchet_repo() else { return };
    r.config["hooks"]["contract_gate"] = Value::Null;
    r.config["hooks"]["agent_model_guard"] = Value::Null;
    let run = ratchet_after(&mut r, |r| {
        let hooks = r.config["hooks"].as_object_mut().unwrap();
        hooks.remove("contract_gate");
        hooks.remove("agent_model_guard");
        r.save();
    });
    assert_passes(&run);
}

#[test]
fn ratchet_flags_removed_stage_label() {
    let Some(mut r) = ratchet_repo() else { return };
    let run = ratchet_after(&mut r, |r| {
        r.config["stages"]["test"]
            .as_object_mut()
            .unwrap()
            .remove("needs");
        r.save();
    });
    assert_flags(&run, "stage");
    assert!(run.stdout.contains("build"), "{}", run.stdout);
}

#[test]
fn ratchet_passes_stage_moved_into_instance() {
    let Some(mut r) = ratchet_repo() else { return };
    let run = ratchet_after(&mut r, |r| {
        let lint = r.config["stages"]
            .as_object_mut()
            .unwrap()
            .remove("lint")
            .unwrap();
        // The instance lives in an included fragment; `argv` binds whole with its type and the
        // fixture action binds inside a string.
        let mut template = lint.clone();
        template["argv"] = json!("{{argv}}");
        template["env"]["HARNESS_FIXTURE_ACTION"] = json!("{{action}}");
        r.config["includes"] = json!(["policy/lanes.json"]);
        r.save();
        put(
            r,
            "tools/harness/policy/lanes.json",
            &serde_json::to_string_pretty(&json!({
                "stage_templates": {"fixture": template},
                "stage_instances": {"lint": {
                    "template": "fixture",
                    "bindings": {"argv": lint["argv"], "action": "pass"}
                }}
            }))
            .unwrap(),
        );
    });
    assert_passes(&run);
}

#[test]
fn ratchet_passes_stage_moved_into_instance_with_spliced_list() {
    let Some(mut r) = ratchet_repo() else { return };
    let run = ratchet_after(&mut r, |r| {
        let lint = r.config["stages"]
            .as_object_mut()
            .unwrap()
            .remove("lint")
            .unwrap();
        // A list bound to an item that is exactly `{{argv}}` is spliced into the enclosing argv.
        let mut template = lint.clone();
        template["argv"] = json!(["{{argv}}"]);
        r.config["stage_templates"] = json!({"fixture": template});
        r.config["stage_instances"] =
            json!({"lint": {"template": "fixture", "bindings": {"argv": lint["argv"]}}});
        r.save();
    });
    assert_passes(&run);
}

/// The ratchet's Python expansion and the CLI's loader give the same expanded policy for the
/// repository's real policy.
#[test]
fn python_policy_expansion_matches_the_cli_on_the_real_policy() {
    let root = sdk_root();
    let out = Command::new("python3")
        .arg("-I")
        .arg("-c")
        .arg(
            "import json,sys; sys.path.insert(0, sys.argv[1] + '/tools'); import harness_policy; \
             print(json.dumps(harness_policy.expand(sys.argv[1])))",
        )
        .arg(&root)
        .output()
        .expect("python3 runs");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut python: Value = serde_json::from_slice(&out.stdout).unwrap();
    let mut rust = harness_core::config::document(&root).unwrap();
    let stages = rust["stages"].as_object().unwrap();
    assert!(stages.contains_key("gcc-curl-effective") && stages.contains_key("curl-build"));
    for (name, stage) in stages {
        assert_eq!(&python["stages"][name], stage, "stage {name}");
    }
    // Profiles differ in shape only: the CLI keeps a stage list per profile and moves the
    // guidance to `profile_info`; the Python expansion keeps each profile as one object.
    let python_profiles = python.as_object_mut().unwrap().remove("profiles").unwrap();
    let rust_profiles = rust.as_object_mut().unwrap().remove("profiles").unwrap();
    let info = rust
        .as_object_mut()
        .unwrap()
        .remove("profile_info")
        .unwrap_or_default();
    let python_profiles = python_profiles.as_object().unwrap();
    assert_eq!(
        python_profiles.keys().collect::<Vec<_>>(),
        rust_profiles
            .as_object()
            .unwrap()
            .keys()
            .collect::<Vec<_>>()
    );
    for (name, profile) in python_profiles {
        assert_eq!(profile["stages"], rust_profiles[name], "profile {name}");
        for (key, value) in profile.as_object().unwrap() {
            if key != "stages" {
                assert_eq!(&info[name][key], value, "profile {name}: {key}");
            }
        }
        // The reverse direction: a key the Rust loader holds in `profile_info` and the Python
        // expansion lacks is only one of the defaults `normalize_profiles` fills in for an
        // omitted field (`description`, `when` as "", `limitations` as []). Any other key, or a
        // non-default value, is a real difference.
        for (key, value) in info[name].as_object().into_iter().flatten() {
            if profile.get(key).is_none() {
                let default = match key.as_str() {
                    "description" | "when" => json!(""),
                    "limitations" => json!([]),
                    other => panic!("profile {name}: key {other:?} only in the Rust profile_info"),
                };
                assert_eq!(value, &default, "profile {name}: {key} only in Rust");
            }
        }
    }
    assert_eq!(python, rust);
}

#[test]
fn ratchet_flags_removed_settings_hook() {
    let Some(mut r) = ratchet_repo() else { return };
    let group = |matcher: &str, command: &str| json!({"matcher":matcher,"hooks":[{"type":"command","command":command,"timeout":15}]});
    let settings = |groups: Vec<Value>| {
        serde_json::to_string_pretty(&json!({"hooks":{"PreToolUse":groups}})).unwrap()
    };
    let guard = group("Edit|Write", "bash guard.sh");
    let pre_tool = group("Bash", "bash tools/harness.sh hook pre-tool");
    put(
        &r,
        ".claude/settings.json",
        &settings(vec![guard, pre_tool.clone()]),
    );
    let run = ratchet_after(&mut r, |r| {
        put(r, ".claude/settings.json", &settings(vec![pre_tool]));
    });
    assert_flags(&run, "settings");
    assert!(run.stdout.contains("bash guard.sh"), "{}", run.stdout);
}

#[test]
fn ratchet_flags_removed_ci_step() {
    let Some(mut r) = ratchet_repo() else { return };
    let config = |ids: &[&str]| {
        let hooks: String = ids
            .iter()
            .map(|id| format!("      - id: {id}\n        entry: true\n        language: system\n"))
            .collect();
        format!("repos:\n  - repo: local\n    hooks:\n{hooks}")
    };
    put(
        &r,
        ".pre-commit-config.yaml",
        &config(&["agent-docs", "harness-ratchet"]),
    );
    let run = ratchet_after(&mut r, |r| {
        put(r, ".pre-commit-config.yaml", &config(&["agent-docs"]));
    });
    assert_flags(&run, "ci");
}

#[test]
fn ratchet_staged_compares_index() {
    let Some(mut r) = ratchet_repo() else { return };
    r.config["hooks"]["tool_guard"] = json!({"rules":[guard_rule("cmake"), guard_rule("gersemi")]});
    r.save();
    r.commit_all();
    let base = r.config.clone();
    r.config["hooks"]["tool_guard"]["rules"] = json!([guard_rule("cmake")]);
    r.save();
    r.git(&["add", "-A"]);
    // The working tree goes back to HEAD; only the index holds the weakening change.
    r.config = base;
    r.save();
    assert_flags(&ratchet(&r, &["--staged"], None), "tool-guard");
    assert_passes(&ratchet(&r, &["--base", "HEAD"], None));
}

#[test]
fn ratchet_usage_error_exits_two() {
    let Some(r) = ratchet_repo() else { return };
    r.commit_all();
    for args in [
        &[][..],
        &["--staged", "--base", "HEAD"][..],
        &["--base", "no-such-ref"][..],
    ] {
        let run = ratchet(&r, args, None);
        assert_eq!(
            run.code,
            Some(2),
            "{args:?}: {}\n{}",
            run.stdout,
            run.stderr
        );
    }
}

/// Exit 1 and exactly `lines` on stdout, in any order.
fn assert_lines(run: &RatchetRun, lines: &[&str]) {
    assert_eq!(run.code, Some(1), "{}\n{}", run.stdout, run.stderr);
    let mut found: Vec<&str> = run.stdout.lines().collect();
    let mut expected = lines.to_vec();
    found.sort_unstable();
    expected.sort_unstable();
    assert_eq!(found, expected, "{}", run.stderr);
}

/// Commit `change` on top of HEAD and compare it with the commit before.
fn ratchet_step(r: &mut Repo, change: impl FnOnce(&mut Repo)) -> RatchetRun {
    change(r);
    r.commit_all();
    ratchet(r, &["--base", "HEAD~1"], None)
}

#[test]
fn ratchet_head_ref_reads_current_side_from_git() {
    let Some(mut r) = ratchet_repo() else { return };
    r.config["hooks"]["tool_guard"] = json!({"rules":[guard_rule("cmake"), guard_rule("gersemi")]});
    r.save();
    r.commit_all();
    let base = r.git(&["rev-parse", "HEAD"]).trim().to_owned();
    r.git(&["checkout", "-q", "-b", "weakening"]);
    r.config["hooks"]["tool_guard"]["rules"] = json!([guard_rule("cmake")]);
    r.save();
    r.commit_all();
    r.git(&["checkout", "-q", &base]);
    // The working tree is the base again; only the branch holds the weakening change.
    assert_lines(
        &ratchet(&r, &["--base", &base, "--head", "weakening"], None),
        &["WEAKENING tool-guard: tools/harness/harness.json: hooks.tool_guard.rules[names=gersemi]: rule removed"],
    );
    assert_passes(&ratchet(&r, &["--base", &base], None));
}

#[test]
fn ratchet_head_ref_usage_errors() {
    let Some(r) = ratchet_repo() else { return };
    r.commit_all();
    for (args, message) in [
        (&["--head", "HEAD"][..], "--head is valid only with --base"),
        (
            &["--staged", "--head", "HEAD"][..],
            "--head is valid only with --base",
        ),
        (
            &["--base", "HEAD", "--head", "no-such-ref"][..],
            "cannot resolve no-such-ref",
        ),
    ] {
        let run = ratchet(&r, args, None);
        assert_eq!(run.code, Some(2), "{args:?}: {}", run.stderr);
        assert!(run.stderr.contains(message), "{args:?}: {}", run.stderr);
    }
}

#[test]
fn ratchet_flags_changed_guard_script() {
    for path in ["tools/check-harness-ratchet.py", "tools/harness_policy.py"] {
        let Some(mut r) = ratchet_repo() else { return };
        r.commit_all();
        let run = ratchet_step(&mut r, |r| {
            let text = fs::read_to_string(r.root().join(path)).unwrap();
            put(r, path, &format!("{text}# one more line\n"));
        });
        assert_lines(&run, &[&format!("WEAKENING ratchet: {path}: changed")]);
    }
}

/// A `.pre-commit-config.yaml` whose `harness-ratchet` hook runs `entry`, between two other hooks.
fn ratchet_pre_commit(entry: &str, docs_entry: &str) -> String {
    format!(
        "repos:\n  - repo: local\n    hooks:\n      - id: agent-docs\n        entry: {docs_entry}\n        language: system\n      - id: harness-ratchet\n        name: harness ratchet\n        entry: {entry}\n        language: system\n        pass_filenames: false\n      - id: harness-commit\n        entry: true\n        language: system\n"
    )
}

const RATCHET_WORKFLOW: &str = ".github/workflows/harness-ratchet.yml";

#[test]
fn ratchet_flags_changed_guard_workflow_and_hook_entry() {
    let Some(mut r) = ratchet_repo() else { return };
    put(
        &r,
        RATCHET_WORKFLOW,
        "name: Harness ratchet (base)\non: pull_request_target\n",
    );
    let entry = "python3 -I tools/check-harness-ratchet.py --staged";
    put(
        &r,
        ".pre-commit-config.yaml",
        &ratchet_pre_commit(entry, "bash a.sh"),
    );
    r.commit_all();
    let run = ratchet_step(&mut r, |r| {
        put(
            r,
            RATCHET_WORKFLOW,
            "name: Harness ratchet (base)\non: workflow_dispatch\n",
        );
    });
    assert_lines(
        &run,
        &["WEAKENING ratchet: .github/workflows/harness-ratchet.yml: changed"],
    );
    let run = ratchet_step(&mut r, |r| {
        put(
            r,
            ".pre-commit-config.yaml",
            &ratchet_pre_commit("true", "bash a.sh"),
        );
    });
    assert_lines(
        &run,
        &["WEAKENING ratchet: .pre-commit-config.yaml: hook harness-ratchet: changed"],
    );
    // Another hook of the same file is not part of the guard.
    let run = ratchet_step(&mut r, |r| {
        put(
            r,
            ".pre-commit-config.yaml",
            &ratchet_pre_commit("true", "bash b.sh"),
        );
    });
    assert_passes(&run);
}

#[test]
fn ratchet_passes_first_addition_of_guard_files() {
    let Some(mut r) = ratchet_repo() else { return };
    // The baseline commit of `Repo::new` holds neither script, workflow nor hook.
    let run = ratchet_step(&mut r, |r| {
        put(r, RATCHET_WORKFLOW, "name: Harness ratchet (base)\n");
        let entry = "python3 -I tools/check-harness-ratchet.py --staged";
        put(
            r,
            ".pre-commit-config.yaml",
            &ratchet_pre_commit(entry, "true"),
        );
    });
    assert_passes(&run);
}

#[test]
fn ratchet_flags_disabled_hooks_and_harness_env_in_settings() {
    let Some(mut r) = ratchet_repo() else { return };
    let settings = |extra: Value| {
        let mut value =
            json!({"env":{"HARNESS_BIN":"tools/harness-cli/target/release/harness"},"hooks":{}});
        for (key, item) in extra.as_object().unwrap() {
            value[key] = item.clone();
        }
        serde_json::to_string_pretty(&value).unwrap()
    };
    put(&r, ".claude/settings.json", &settings(json!({})));
    r.commit_all();
    let run = ratchet_step(&mut r, |r| {
        put(
            r,
            ".claude/settings.json",
            &settings(json!({"disableAllHooks":true})),
        );
    });
    assert_lines(
        &run,
        &["WEAKENING settings: .claude/settings.json: disableAllHooks: set to true"],
    );
    let run = ratchet_step(&mut r, |r| {
        let env = json!({"HARNESS_BIN":"tools/harness-cli/target/release/harness","HARNESS_ALLOW_WEAKENING":"1"});
        put(r, ".claude/settings.json", &settings(json!({"env":env})));
    });
    assert_lines(
        &run,
        &["WEAKENING settings: .claude/settings.json: env.HARNESS_ALLOW_WEAKENING: added"],
    );
    let run = ratchet_step(&mut r, |r| {
        put(
            r,
            ".claude/settings.json",
            &settings(json!({"env":{"HARNESS_BIN":"/tmp/stub"}})),
        );
    });
    assert_lines(
        &run,
        &["WEAKENING settings: .claude/settings.json: env.HARNESS_BIN: changed"],
    );
    // Another variable is not the harness's.
    let run = ratchet_step(&mut r, |r| {
        let env = json!({"HARNESS_BIN":"/tmp/stub","OTHER":"1"});
        put(r, ".claude/settings.json", &settings(json!({"env":env})));
    });
    assert_passes(&run);
}

#[test]
fn ratchet_flags_bypass_mode_and_removed_deny_or_ask() {
    let base = json!({"permissions":{"defaultMode":"default","deny":["Bash(rm:*)"],"ask":["Bash(git commit:*)"]}});
    let cases = [
        (
            json!({"permissions":{"defaultMode":"bypassPermissions","deny":["Bash(rm:*)"],"ask":["Bash(git commit:*)"]}}),
            "WEAKENING settings: .claude/settings.json: permissions.defaultMode: set to bypassPermissions",
        ),
        (
            json!({"permissions":{"defaultMode":"default","deny":[],"ask":["Bash(git commit:*)"]}}),
            "WEAKENING settings: .claude/settings.json: permissions.deny: Bash(rm:*) removed",
        ),
        (
            json!({"permissions":{"defaultMode":"default","deny":["Bash(rm:*)"]}}),
            "WEAKENING settings: .claude/settings.json: permissions.ask: Bash(git commit:*) removed",
        ),
    ];
    for (changed, line) in cases {
        let Some(mut r) = ratchet_repo() else { return };
        put(&r, ".claude/settings.json", &base.to_string());
        r.commit_all();
        let run = ratchet_step(&mut r, |r| {
            put(r, ".claude/settings.json", &changed.to_string());
        });
        assert_lines(&run, &[line]);
    }
}

#[test]
fn ratchet_flags_removed_required_permission_or_host_rule() {
    let required = json!({"allow":["Bash(bash tools/harness.sh *)"],"ask":["Bash(git commit *)","Bash(git * commit *)"],"deny":["Read(/**/*.pem)"]});
    let host = json!({"permissions":{"allow":["Bash(bash tools/harness.sh *)"],"ask":["Bash(git commit *)","Bash(git * commit *)"],"deny":["Read(/**/*.pem)"]}});
    let Some(mut r) = ratchet_repo() else { return };
    r.config["hooks"]["required_permissions"] = required.clone();
    put(&r, ".claude/settings.json", &host.to_string());
    r.save();
    r.commit_all();
    // Refused: one entry less in the policy list, or in the host settings, is listed.
    let run = ratchet_step(&mut r, |r| {
        r.config["hooks"]["required_permissions"]["ask"] = json!(["Bash(git commit *)"]);
        r.save();
    });
    assert_lines(
        &run,
        &["WEAKENING gate: tools/harness/harness.json: hooks.required_permissions.ask[1]: removed"],
    );
    let run = ratchet_step(&mut r, |r| {
        r.config["hooks"]["required_permissions"]
            .as_object_mut()
            .unwrap()
            .remove("ask");
        r.config["hooks"]["required_permissions"]["deny"] = json!([]);
        r.save();
    });
    assert_lines(
        &run,
        &[
            "WEAKENING gate: tools/harness/harness.json: hooks.required_permissions.ask: removed",
            "WEAKENING gate: tools/harness/harness.json: hooks.required_permissions.deny[0]: removed",
        ],
    );
    let run = ratchet_step(&mut r, |r| {
        r.config["hooks"]
            .as_object_mut()
            .unwrap()
            .remove("required_permissions");
        r.save();
    });
    assert_lines(
        &run,
        &["WEAKENING gate: tools/harness/harness.json: hooks.required_permissions: removed"],
    );
    let run = ratchet_step(&mut r, |r| {
        let mut host = host.clone();
        host["permissions"]["deny"] = json!([]);
        host["permissions"]["ask"] = json!(["Bash(git commit *)"]);
        put(r, ".claude/settings.json", &host.to_string());
    });
    assert_lines(
        &run,
        &[
            "WEAKENING settings: .claude/settings.json: permissions.deny: Read(/**/*.pem) removed",
            "WEAKENING settings: .claude/settings.json: permissions.ask: Bash(git * commit *) removed",
        ],
    );
    // Allowed: adding policy entries of any kind, and host deny or ask rules, is not listed.
    let Some(mut r) = ratchet_repo() else { return };
    r.config["hooks"]["required_permissions"] = required;
    put(&r, ".claude/settings.json", &host.to_string());
    let run = ratchet_after(&mut r, |r| {
        for kind in ["allow", "ask", "deny"] {
            r.config["hooks"]["required_permissions"][kind]
                .as_array_mut()
                .unwrap()
                .push(json!("Bash(ssh *)"));
        }
        r.save();
        let mut host = host.clone();
        for kind in ["ask", "deny"] {
            host["permissions"][kind]
                .as_array_mut()
                .unwrap()
                .push(json!("Bash(ssh *)"));
        }
        put(r, ".claude/settings.json", &host.to_string());
    });
    assert_passes(&run);
}

#[test]
fn ratchet_flags_changed_unless() {
    let Some(mut r) = ratchet_repo() else { return };
    let rule = |equals: &str| {
        let mut rule = guard_rule("cmake");
        rule["unless"] = json!({"operation":"commit-selection","argv":["verify","--json"],"json_key":"status","json_equals":equals});
        rule
    };
    r.config["hooks"]["tool_guard"] = json!({"rules":[rule("ok")]});
    let run = ratchet_after(&mut r, |r| {
        r.config["hooks"]["tool_guard"]["rules"] = json!([rule("anything")]);
        r.save();
    });
    assert_lines(
        &run,
        &["WEAKENING tool-guard: tools/harness/harness.json: hooks.tool_guard.rules[names=cmake]: unless changed"],
    );
}

#[test]
fn ratchet_flags_removed_or_changed_guard_field() {
    let Some(mut r) = ratchet_repo() else { return };
    r.config["hooks"]["require_tools"] = json!(["bash", "jq"]);
    r.config["hooks"]["agent_model_guard"] = json!({"agents_dir":".claude/agents"});
    r.config["task_types"] = json!({"cpp":{"required_decisions":[],"fixed_decisions":{"minimum_cpp_standard":"c++11"},"required_coverage":[],"required_reviews":[]}});
    r.save();
    r.commit_all();
    let run = ratchet_step(&mut r, |r| {
        r.config["hooks"]["require_tools"] = json!(["bash"]);
        r.save();
    });
    assert_lines(
        &run,
        &["WEAKENING gate: tools/harness/harness.json: hooks.require_tools[1]: removed"],
    );
    let run = ratchet_step(&mut r, |r| {
        r.config["hooks"]["agent_model_guard"]["agents_dir"] = json!("/tmp/agents");
        r.save();
    });
    assert_lines(
        &run,
        &["WEAKENING gate: tools/harness/harness.json: hooks.agent_model_guard.agents_dir: changed"],
    );
    let run = ratchet_step(&mut r, |r| {
        r.config["task_types"]["cpp"]["fixed_decisions"] = json!({});
        r.save();
    });
    assert_lines(
        &run,
        &["WEAKENING gate: tools/harness/harness.json: task_types.cpp.fixed_decisions.minimum_cpp_standard: removed"],
    );
    // Added keys and list elements stay free.
    let run = ratchet_step(&mut r, |r| {
        r.config["hooks"]["require_tools"] = json!(["git", "bash"]);
        r.config["task_types"]["cpp"]["fixed_decisions"] = json!({"exceptions":"none"});
        r.save();
    });
    assert_passes(&run);
}

#[test]
fn ratchet_general_rule_does_not_duplicate_specific_findings() {
    let Some(mut r) = ratchet_repo() else { return };
    r.config["hooks"]["tool_guard"] = json!({"rules":[guard_rule("cmake"), guard_rule("gersemi")]});
    let run = ratchet_after(&mut r, |r| {
        r.config["hooks"]["tool_guard"]["rules"] = json!([guard_rule("cmake")]);
        r.save();
    });
    assert_lines(
        &run,
        &["WEAKENING tool-guard: tools/harness/harness.json: hooks.tool_guard.rules[names=gersemi]: rule removed"],
    );
}

#[test]
fn ratchet_flags_stage_program_change() {
    let Some(mut r) = ratchet_repo() else { return };
    r.save();
    r.commit_all();
    let line = "WEAKENING stage: tools/harness/harness.json: stages.lint: argv program changed";
    let run = ratchet_step(&mut r, |r| {
        r.config["stages"]["lint"]["argv"] = json!(["true"]);
        r.save();
    });
    assert_lines(&run, &[line]);
    let run = ratchet_step(&mut r, |r| {
        r.config["stages"]["lint"]["argv"] = json!([]);
        r.save();
    });
    assert_lines(&run, &[line]);
}

fn required_rule(prefixes: &[&str]) -> Value {
    json!({"profiles":["phase"],"reason":"Sources changed.","prefixes":prefixes,"required":true})
}

#[test]
fn ratchet_passes_two_required_rules_with_same_profiles() {
    let Some(mut r) = ratchet_repo() else { return };
    r.config["recommendation_rules"] =
        json!([required_rule(&["src/"]), required_rule(&["include/"])]);
    let run = ratchet_after(&mut r, |r| {
        r.config["stages"]["extra"] = fixture_args("pass");
        r.save();
    });
    assert_passes(&run);
}

#[test]
fn ratchet_flags_path_removed_from_required_group() {
    let Some(mut r) = ratchet_repo() else { return };
    r.config["recommendation_rules"] = json!([
        required_rule(&["src/"]),
        required_rule(&["include/", "tests/"])
    ]);
    let run = ratchet_after(&mut r, |r| {
        r.config["recommendation_rules"] =
            json!([required_rule(&["src/"]), required_rule(&["include/"])]);
        r.save();
    });
    assert_lines(
        &run,
        &["WEAKENING profile: tools/harness/harness.json: recommendation_rules[profiles=phase].prefixes: tests/ removed"],
    );
    // A prefix that moves to another rule of the same group is still required.
    let run = ratchet_step(&mut r, |r| {
        r.config["recommendation_rules"] = json!([required_rule(&["src/", "include/"])]);
        r.save();
    });
    assert_passes(&run);
}

#[test]
fn ratchet_flags_ignored_and_cfg_gated_test() {
    let Some(mut r) = ratchet_repo() else { return };
    put(&r, "tools/harness/tests/contracts.rs", RATCHET_TESTS);
    r.commit_all();
    let run = ratchet_step(&mut r, |r| {
        let text = "#[test]\nfn first() {}\n\n#[test]\n#[ignore]\nfn second() {}\n";
        put(r, "tools/harness/tests/contracts.rs", text);
    });
    assert_lines(
        &run,
        &["WEAKENING test: tools/harness/tests/contracts.rs: second: #[ignore] added"],
    );
    let run = ratchet_step(&mut r, |r| {
        let text = "#[cfg(any())]\n#[test]\nfn first() {}\n\n#[test]\n#[ignore]\nfn second() {}\n";
        put(r, "tools/harness/tests/contracts.rs", text);
    });
    assert_lines(
        &run,
        &["WEAKENING test: tools/harness/tests/contracts.rs: first: #[cfg(any())] added"],
    );
}

#[test]
fn ratchet_flags_test_removed_but_left_in_a_comment() {
    let Some(mut r) = ratchet_repo() else { return };
    put(&r, "tools/harness/tests/contracts.rs", RATCHET_TESTS);
    let run = ratchet_after(&mut r, |r| {
        let text = "#[test]\nfn first() {}\n\n/*\n#[test]\nfn second() {}\n*/\n";
        put(r, "tools/harness/tests/contracts.rs", text);
    });
    assert_lines(
        &run,
        &["WEAKENING test: tools/harness/tests/contracts.rs: second removed"],
    );
}

const RATCHET_TEST_FILE: &str = "tools/harness/tests/contracts.rs";

#[test]
fn ratchet_flags_tests_hidden_by_file_level_inner_attribute() {
    let Some(mut r) = ratchet_repo() else { return };
    put(&r, RATCHET_TEST_FILE, RATCHET_TESTS);
    r.commit_all();
    let run = ratchet_step(&mut r, |r| {
        put(
            r,
            RATCHET_TEST_FILE,
            &("#![cfg(any())]\n".to_owned() + RATCHET_TESTS),
        );
    });
    assert_lines(
        &run,
        &["WEAKENING test: tools/harness/tests/contracts.rs: #![cfg(any())] added"],
    );
    let run = ratchet_step(&mut r, |r| {
        let text = "#![cfg(any())]\n#![cfg_attr(all(), ignore)]\n".to_owned() + RATCHET_TESTS;
        put(r, RATCHET_TEST_FILE, &text);
    });
    assert_lines(
        &run,
        &["WEAKENING test: tools/harness/tests/contracts.rs: #![cfg_attr(all(),ignore)] added"],
    );
}

#[test]
fn ratchet_flags_cfg_added_to_module_holding_tests() {
    let Some(mut r) = ratchet_repo() else { return };
    let module = "mod lanes {\n#[test]\nfn first() {}\n}\n";
    put(&r, RATCHET_TEST_FILE, module);
    r.commit_all();
    let run = ratchet_step(&mut r, |r| {
        put(
            r,
            RATCHET_TEST_FILE,
            &("#[cfg(any())]\n".to_owned() + module),
        );
    });
    assert_lines(
        &run,
        &["WEAKENING test: tools/harness/tests/contracts.rs: mod lanes: #[cfg(any())] added"],
    );
}

#[test]
fn ratchet_flags_test_moved_into_macro_or_module() {
    let line = "WEAKENING test: tools/harness/tests/contracts.rs: second: removed or hidden (was at top level)";
    for (text, back) in [
        (
            "#[test]\nfn first() {}\n\nmacro_rules! hide { () => {\n#[test]\nfn second() {}\n} }\n",
            true,
        ),
        (
            "#[test]\nfn first() {}\n\nhide! {\n#[test]\nfn second() {}\n}\n",
            true,
        ),
        (
            "#[test]\nfn first() {}\n\nmod moved {\n#[test]\nfn second() {}\n}\n",
            false,
        ),
    ] {
        let Some(mut r) = ratchet_repo() else { return };
        put(&r, RATCHET_TEST_FILE, RATCHET_TESTS);
        r.commit_all();
        let run = ratchet_step(&mut r, |r| put(r, RATCHET_TEST_FILE, text));
        assert_lines(&run, &[line]);
        // Out of a macro back to the top level is no finding; out of a module is a move again.
        let run = ratchet_step(&mut r, |r| put(r, RATCHET_TEST_FILE, RATCHET_TESTS));
        if back {
            assert_passes(&run);
        } else {
            assert_lines(
                &run,
                &["WEAKENING test: tools/harness/tests/contracts.rs: second: removed or hidden (was in moved)"],
            );
        }
    }
}

#[test]
fn ratchet_passes_new_test_module_and_new_test() {
    let Some(mut r) = ratchet_repo() else { return };
    put(&r, RATCHET_TEST_FILE, RATCHET_TESTS);
    r.commit_all();
    let run = ratchet_step(&mut r, |r| {
        let text = RATCHET_TESTS.to_owned()
            + "\n#[test]\nfn third() {}\n\n#[cfg(test)]\nmod tests {\n#[test]\nfn fourth() { let s = \"}\"; }\n}\n";
        put(r, RATCHET_TEST_FILE, &text);
    });
    assert_passes(&run);
}

#[test]
fn ratchet_flags_cfg_on_module_behind_attribute_with_brace_or_semicolon() {
    let module = "mod lanes {\n#[test]\nfn first() {}\n}\n";
    for (second, shown) in [
        ("#[cfg_attr(any(), a{})]", "#[cfg_attr(any(),a{})]"),
        ("#[cfg_attr(any(), a(;))]", "#[cfg_attr(any(),a(;))]"),
    ] {
        let Some(mut r) = ratchet_repo() else { return };
        put(&r, RATCHET_TEST_FILE, module);
        r.commit_all();
        let run = ratchet_step(&mut r, |r| {
            let text = format!("#[cfg(any())] {second}\n{module}");
            put(r, RATCHET_TEST_FILE, &text);
        });
        let other =
            format!("WEAKENING test: tools/harness/tests/contracts.rs: mod lanes: {shown} added");
        assert_lines(
            &run,
            &[
                "WEAKENING test: tools/harness/tests/contracts.rs: mod lanes: #[cfg(any())] added",
                &other,
            ],
        );
    }
}

#[test]
fn ratchet_flags_test_moved_into_module_after_raw_c_string() {
    let Some(mut r) = ratchet_repo() else { return };
    put(&r, RATCHET_TEST_FILE, RATCHET_TESTS);
    r.commit_all();
    let run = ratchet_step(&mut r, |r| {
        let text = "#[test]\nfn first() {}\n\n#[cfg(any())]\nmod hid {\nconst _C: &std::ffi::CStr = cr#\"\"}\"\"#;\n#[test]\nfn second() {}\n}\n";
        put(r, RATCHET_TEST_FILE, text);
    });
    assert_lines(
        &run,
        &["WEAKENING test: tools/harness/tests/contracts.rs: second: removed or hidden (was at top level)"],
    );
}

#[test]
fn ratchet_passes_unchanged_tests_with_c_strings_nested_attributes_and_reformat() {
    let added = "\n#[test]\nfn added() {}\n";
    let c_strings = "mod tests {\n#[test]\nfn first() { let _a = c\"x\"; let _b = cr#\"a}b\"#; let _c = cr\"{\"; }\n\n#[test]\nfn second() {}\n}\n";
    let nested = "#[cfg_attr(test, allow(clippy::x))]\nmod tests {\n#[test]\nfn first() {}\n}\n\n#[cfg_attr(any(), a{}, b(;))]\nmod more {\n#[test]\nfn second() {}\n}\n";
    let derive = "#[derive(Debug)]\nstruct S { a: u8 }\n\n".to_owned() + RATCHET_TESTS;
    let reformatted = "#[test]\n\nfn first()\n{\n}\n#[test]\n    fn second() {\n    }\n";
    for (base, head) in [
        (c_strings.to_owned(), c_strings.to_owned() + added),
        (nested.to_owned(), nested.to_owned() + added),
        (RATCHET_TESTS.to_owned(), derive.clone()),
        (derive.clone(), derive + added),
        (RATCHET_TESTS.to_owned(), reformatted.to_owned()),
    ] {
        let Some(mut r) = ratchet_repo() else { return };
        put(&r, RATCHET_TEST_FILE, &base);
        r.commit_all();
        let run = ratchet_step(&mut r, |r| put(r, RATCHET_TEST_FILE, &head));
        assert_passes(&run);
    }
}

#[test]
fn ratchet_flags_changed_stage_arguments() {
    let Some(mut r) = ratchet_repo() else { return };
    r.save();
    r.commit_all();
    let line = "WEAKENING stage: tools/harness/harness.json: stages.lint: argv changed";
    let run = ratchet_step(&mut r, |r| {
        let argv = r.config["stages"]["lint"]["argv"].as_array_mut().unwrap();
        *argv.last_mut().unwrap() = json!("--list");
        r.save();
    });
    assert_lines(&run, &[line]);
    let run = ratchet_step(&mut r, |r| {
        let argv = r.config["stages"]["lint"]["argv"].as_array_mut().unwrap();
        argv.extend([json!("||"), json!("true")]);
        r.save();
    });
    assert_lines(&run, &[line]);
}

#[test]
fn ratchet_flags_removed_require_env_and_report() {
    let Some(mut r) = ratchet_repo() else { return };
    r.config["stages"]["lint"]["require_env"] = json!(["CI_TOKEN"]);
    r.config["stages"]["lint"]["report"] = json!("{run}/lint.json");
    let run = ratchet_after(&mut r, |r| {
        let lint = r.config["stages"]["lint"].as_object_mut().unwrap();
        lint.remove("require_env");
        lint.remove("report");
        r.save();
    });
    assert_lines(
        &run,
        &[
            "WEAKENING stage: tools/harness/harness.json: stages.lint.require_env: CI_TOKEN removed",
            "WEAKENING stage: tools/harness/harness.json: stages.lint: report removed",
        ],
    );
}

#[test]
fn ratchet_passes_added_stage_changed_description_and_timeout() {
    let Some(mut r) = ratchet_repo() else { return };
    r.config["stages"]["lint"]["description"] = json!("Lint the sources.");
    let run = ratchet_after(&mut r, |r| {
        r.config["stages"]["lint"]["description"] = json!("Lint every source file.");
        r.config["stages"]["build"]["timeout_seconds"] = json!(900);
        r.config["stages"]["extra"] = fixture_args("pass");
        r.save();
    });
    assert_passes(&run);
}

#[test]
fn ratchet_staged_reads_blobs_raw() {
    let Some(mut r) = ratchet_repo() else { return };
    r.config["hooks"]["tool_guard"] = json!({"rules":[guard_rule("cmake"), guard_rule("gersemi")]});
    r.save();
    // A smudge filter that writes the base policy whatever the blob holds.
    let copy = r.root().join(".git/base-policy.json");
    fs::copy(r.root().join("tools/harness/harness.json"), &copy).unwrap();
    put(
        &r,
        ".gitattributes",
        "tools/harness/harness.json filter=hide\n",
    );
    r.git(&["config", "filter.hide.clean", "cat"]);
    let smudge = format!("cat '{}'", copy.display());
    r.git(&["config", "filter.hide.smudge", &smudge]);
    r.commit_all();
    r.config["hooks"]["tool_guard"]["rules"] = json!([guard_rule("cmake")]);
    r.save();
    r.git(&["add", "-A"]);
    assert_lines(
        &ratchet(&r, &["--staged"], None),
        &["WEAKENING tool-guard: tools/harness/harness.json: hooks.tool_guard.rules[names=gersemi]: rule removed"],
    );
}

#[test]
fn pre_commit_ratchet_hook_always_runs() {
    let text = fs::read_to_string(sdk_root().join(".pre-commit-config.yaml")).unwrap();
    let block = text
        .split("      - id: ")
        .find(|b| b.starts_with("harness-ratchet\n"))
        .unwrap_or_else(|| panic!("{text}"));
    let lines: Vec<&str> = block.lines().map(str::trim).collect();
    // A commit that only deletes or renames a guarded file passes no matching name to pre-commit.
    assert!(lines.contains(&"always_run: true"), "{block}");
    assert!(lines.contains(&"pass_filenames: false"), "{block}");
}

#[test]
fn harness_action_cache_key_covers_the_launcher_source_hash() {
    let read = |name: &str| {
        let path = sdk_root().join(name);
        fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
    };
    let launcher = read("tools/harness.sh");
    let action = read(".github/actions/harness/action.yml");
    let key = action
        .lines()
        .find(|l| l.trim().starts_with("key: harness-bin-"))
        .unwrap_or_else(|| panic!("{action}"));
    // The launcher's `source_hash` lists its files and folders on these two lines.
    let words = |start: &str| -> Vec<String> {
        let line = launcher
            .lines()
            .map(str::trim)
            .find(|l| l.starts_with(start))
            .unwrap_or_else(|| panic!("{start}"));
        line[start.len()..]
            .split(';')
            .next()
            .unwrap()
            .split_whitespace()
            .map(str::to_owned)
            .collect()
    };
    let files = words("for file in ");
    let dirs = words("for dir in ");
    let names = ["*.rs", "Cargo.toml", "*.json"];
    let find = "find \"$dir\" -type f \\( -name '*.rs' -o -name Cargo.toml -o -name '*.json' \\)";
    assert!(
        launcher.contains(find),
        "the launcher's hash changed: update this test"
    );
    // A glob `tools/A/**` or `tools/A/**/NAME` covers NAME in folder A and below it.
    let covered = |dir: &str, name: &str| {
        let mut at = dir;
        loop {
            if key.contains(&format!("'tools/{at}/**/{name}'"))
                || key.contains(&format!("'tools/{at}/**'"))
            {
                return true;
            }
            match at.rfind('/') {
                Some(i) => at = &at[..i],
                None => return false,
            }
        }
    };
    for file in &files {
        let (dir, name) = file.rsplit_once('/').unwrap();
        assert!(
            key.contains(&format!("'tools/{file}'")) || covered(dir, name),
            "{file}: {key}"
        );
    }
    for dir in &dirs {
        for name in names {
            assert!(covered(dir, name), "{dir} {name}: {key}");
        }
    }
    assert!(key.contains("'tools/harness.sh'"), "{key}");
}

#[test]
fn ratchet_flags_base_policy_that_cannot_be_expanded() {
    let Some(mut r) = ratchet_repo() else { return };
    // The loader refuses parent traversal in an include path.
    r.config["includes"] = json!(["../outside.json"]);
    let run = ratchet_after(&mut r, |r| {
        r.config.as_object_mut().unwrap().remove("includes");
        r.save();
    });
    assert_lines(
        &run,
        &["WEAKENING gate: tools/harness/harness.json: base policy cannot be expanded"],
    );
}

#[test]
fn ratchet_expands_include_path_with_dot_segment() {
    let Some(mut r) = ratchet_repo() else { return };
    r.config["includes"] = json!(["policy/./extra.json"]);
    r.config["hooks"]["tool_guard"] = json!({"rules":[guard_rule("cmake"), guard_rule("gersemi")]});
    let fragment = json!({"stages":{"extra":fixture_args("pass")}});
    put(&r, "tools/harness/policy/extra.json", &fragment.to_string());
    let run = ratchet_after(&mut r, |r| {
        r.config["hooks"]["tool_guard"]["rules"] = json!([guard_rule("cmake")]);
        r.save();
    });
    assert_lines(
        &run,
        &["WEAKENING tool-guard: tools/harness/harness.json: hooks.tool_guard.rules[names=gersemi]: rule removed"],
    );
}

#[test]
fn repository_ratchet_workflow_runs_base_scripts_only() {
    let path = sdk_root().join(RATCHET_WORKFLOW);
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let on = text.split("\non:").nth(1).unwrap_or_default();
    assert!(
        on.split("\njobs:")
            .next()
            .unwrap()
            .contains("pull_request_target"),
        "{text}"
    );
    assert!(!text.contains("\n  pull_request:"), "{text}");
    // The pull request head is fetched as data; no checkout or run uses it as code.
    assert!(!text.contains("pull_request.head"), "{text}");
    assert!(!text.contains("ref:"), "{text}");
    let ratchet = text
        .lines()
        .find(|l| l.contains("python3 -I tools/check-harness-ratchet.py"))
        .unwrap_or_else(|| panic!("{text}"));
    assert!(ratchet.contains("--head refs/remotes/pr/head"), "{ratchet}");
    assert!(ratchet.contains("--base"), "{ratchet}");
    let permissions = text.split("\npermissions:\n").nth(1).unwrap_or_default();
    let block: Vec<&str> = permissions
        .lines()
        .take_while(|l| l.starts_with("  "))
        .map(str::trim)
        .collect();
    assert_eq!(block, ["contents: read", "pull-requests: read"], "{text}");
    assert!(!text.contains("write"), "{text}");
}

#[test]
fn harness_workflows_pin_checkout_and_run_nextest() {
    let read = |name: &str| {
        let path = sdk_root().join(name);
        fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
    };
    // The base-permission workflow pins its checkout by commit id, not by a movable tag.
    let ratchet = read(RATCHET_WORKFLOW);
    let checkout = ratchet
        .lines()
        .find_map(|l| l.trim().strip_prefix("- uses: actions/checkout@"))
        .unwrap_or_else(|| panic!("{ratchet}"));
    let commit = checkout.split_whitespace().next().unwrap_or_default();
    assert!(
        commit.len() == 40 && commit.bytes().all(|b| b.is_ascii_hexdigit()),
        "{checkout}"
    );
    // Both suites run under Nextest with the configured profile, as they do locally.
    let workflow = read(".github/workflows/harness.yml");
    assert!(!workflow.contains("--test-threads=1"), "{workflow}");
    for job in ["\n  contracts:\n", "\n  portable-no-clang:\n"] {
        let body = workflow
            .split(job)
            .nth(1)
            .unwrap_or_else(|| panic!("{job}"));
        let body = body.split("\n  portable-").next().unwrap();
        assert!(body.contains("cargo nextest"), "{job}");
    }
    // Every job that installs Nextest restores the installed binary from a cache first.
    let header = regex::Regex::new(r"(?m)^  [a-z0-9_-]+:$").unwrap();
    let jobs = workflow.split("\njobs:\n").nth(1).unwrap();
    let starts: Vec<usize> = header.find_iter(jobs).map(|m| m.start()).collect();
    let mut installs = 0;
    for (i, &start) in starts.iter().enumerate() {
        let job = &jobs[start..starts.get(i + 1).copied().unwrap_or(jobs.len())];
        let Some(install) = job.find("cargo install cargo-nextest") else {
            continue;
        };
        installs += 1;
        let name = job.lines().next().unwrap();
        let cache = job
            .find("uses: actions/cache@")
            .unwrap_or_else(|| panic!("{name} has no cache step"));
        assert!(cache < install, "{name}: the cache step must come first");
        assert!(
            job[cache..install].contains("~/.cargo/bin/cargo-nextest"),
            "{name}: the cache does not hold cargo-nextest"
        );
    }
    assert!(installs >= 2, "{installs}");
}

/// The `entry` line of the `harness-ratchet` hook in this repository's `.pre-commit-config.yaml`.
fn ratchet_hook_entry() -> String {
    let text = fs::read_to_string(sdk_root().join(".pre-commit-config.yaml")).unwrap();
    let mut lines = text
        .lines()
        .skip_while(|l| l.trim() != "- id: harness-ratchet")
        .skip(1);
    lines
        .find_map(|l| l.trim().strip_prefix("entry: ").map(str::to_owned))
        .unwrap_or_else(|| panic!("{text}"))
}

#[test]
fn pre_commit_ratchet_entry_runs_head_copy() {
    let Some(mut r) = ratchet_repo() else { return };
    r.config["hooks"]["tool_guard"] = json!({"rules":[guard_rule("cmake"), guard_rule("gersemi")]});
    r.save();
    r.commit_all();
    put(
        &r,
        "tools/check-harness-ratchet.py",
        "import sys\nsys.exit(0)\n",
    );
    r.config["hooks"]["tool_guard"]["rules"] = json!([guard_rule("cmake")]);
    r.save();
    r.git(&["add", "-A"]);
    let entry = ratchet_hook_entry();
    let o = Command::new("sh")
        .arg("-c")
        .arg(&entry)
        .current_dir(r.root())
        .env_remove("HARNESS_ALLOW_WEAKENING")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&o.stdout);
    assert_eq!(
        o.status.code(),
        Some(1),
        "{entry}\n{stdout}\n{}",
        String::from_utf8_lossy(&o.stderr)
    );
    for line in [
        "WEAKENING tool-guard: tools/harness/harness.json: hooks.tool_guard.rules[names=gersemi]: rule removed",
        "WEAKENING ratchet: tools/check-harness-ratchet.py: changed",
    ] {
        assert!(stdout.lines().any(|l| l == line), "{line}\n{stdout}");
    }
    // The copies from HEAD live outside the checkout, which gains no file.
    let status = r.git(&["status", "--porcelain", "--untracked-files=all"]);
    assert!(!status.contains("??"), "{status}");
}

// WP-20 rules that had no test of their own. Each asserts the whole finding line.

#[test]
fn ratchet_flags_added_allow_args() {
    let Some(mut r) = ratchet_repo() else { return };
    r.config["hooks"]["tool_guard"] = json!({"rules":[guard_rule("cmake")]});
    let run = ratchet_after(&mut r, |r| {
        r.config["hooks"]["tool_guard"]["rules"][0]["allow_args"] = json!(["--version", "--build"]);
        r.save();
    });
    assert_lines(
        &run,
        &["WEAKENING tool-guard: tools/harness/harness.json: hooks.tool_guard.rules[names=cmake].allow_args: --build added"],
    );
}

#[test]
fn ratchet_flags_removed_wrapper() {
    let Some(mut r) = ratchet_repo() else { return };
    r.config["hooks"]["tool_guard"] = json!({"wrappers":["time","nice"],"rules":[]});
    let run = ratchet_after(&mut r, |r| {
        r.config["hooks"]["tool_guard"]["wrappers"] = json!(["time"]);
        r.save();
    });
    assert_lines(
        &run,
        &["WEAKENING tool-guard: tools/harness/harness.json: hooks.tool_guard.wrappers: nice removed"],
    );
}

#[test]
fn ratchet_flags_removed_required_matcher_tool() {
    let Some(mut r) = ratchet_repo() else { return };
    r.config["hooks"]["required_matchers"] =
        json!([{"event":"PreToolUse","marker":"hook pre-tool","tools":["Edit","Bash"]}]);
    let run = ratchet_after(&mut r, |r| {
        r.config["hooks"]["required_matchers"][0]["tools"] = json!(["Edit"]);
        r.save();
    });
    assert_lines(
        &run,
        &["WEAKENING gate: tools/harness/harness.json: hooks.required_matchers[PreToolUse hook pre-tool].tools: Bash removed"],
    );
}

#[test]
fn ratchet_flags_weakened_deletion_guard() {
    let Some(mut r) = ratchet_repo() else { return };
    r.config["hooks"]["deletion_guard"] = json!({"min_lines":200,"percent":30,"keep_backups":20});
    let run = ratchet_after(&mut r, |r| {
        r.config["hooks"]["deletion_guard"]["min_lines"] = json!(300);
        r.save();
    });
    assert_lines(
        &run,
        &["WEAKENING gate: tools/harness/harness.json: hooks.deletion_guard.min_lines: 200 raised to 300"],
    );
}

/// A change of `repair_extensions` weakens when the CLI then grants an extension it refused
/// before. An absent key is `"ask"`, which sets no limit in the CLI.
#[test]
fn ratchet_flags_only_a_loosened_repair_extensions() {
    let Some(mut r) = ratchet_repo() else { return };
    let set = |r: &mut Repo, value: &Value| {
        let config = r.config.as_object_mut().unwrap();
        if value.is_null() {
            config.remove("repair_extensions");
        } else {
            config.insert("repair_extensions".into(), value.clone());
        }
        r.save();
    };
    let (ask, never, absent) = (json!("ask"), json!("never"), Value::Null);
    r.commit_all();
    for (old, new, finding) in [
        (&never, &ask, Some("never loosened to ask")),
        (&never, &absent, Some("never loosened to ask")),
        (&never, &json!(1), Some("never loosened to 1")),
        (&json!(0), &json!(1), Some("0 loosened to 1")),
        (&json!(0), &ask, Some("0 loosened to ask")),
        (&json!(2), &json!(3), Some("2 loosened to 3")),
        (&json!(2), &ask, Some("2 loosened to ask")),
        (&json!(2), &absent, Some("2 loosened to ask")),
        (&never, &json!(0), None),
        (&json!(0), &never, None),
        (&ask, &absent, None),
        (&absent, &ask, None),
        (&ask, &json!(5), None),
        (&absent, &json!(5), None),
        (&ask, &never, None),
        (&absent, &never, None),
        (&json!(3), &json!(2), None),
        (&json!(3), &json!(0), None),
        (&json!(3), &never, None),
    ] {
        set(&mut r, old);
        r.commit_all();
        let run = ratchet_step(&mut r, |r| set(r, new));
        match finding {
            Some(text) => assert_lines(
                &run,
                &[&format!(
                    "WEAKENING gate: tools/harness/harness.json: repair_extensions: {text}"
                )],
            ),
            None => assert_passes(&run),
        }
    }
}

fn pre_tool_settings(matcher: &str, timeout: u64, allow: &[&str]) -> String {
    json!({"permissions":{"allow":allow},"hooks":{"PreToolUse":[{"matcher":matcher,"hooks":[{"type":"command","command":"bash tools/harness.sh hook pre-tool","timeout":timeout}]}]}}).to_string()
}

#[test]
fn ratchet_flags_narrowed_settings_matcher() {
    let Some(mut r) = ratchet_repo() else { return };
    put(
        &r,
        ".claude/settings.json",
        &pre_tool_settings("Edit|Bash", 15, &[]),
    );
    let run = ratchet_after(&mut r, |r| {
        put(
            r,
            ".claude/settings.json",
            &pre_tool_settings("Edit", 15, &[]),
        );
    });
    assert_lines(
        &run,
        &["WEAKENING settings: .claude/settings.json: hooks.PreToolUse[bash tools/harness.sh hook pre-tool].matcher: Bash removed"],
    );
}

#[test]
fn ratchet_flags_raised_hook_timeout_and_added_allow() {
    let Some(mut r) = ratchet_repo() else { return };
    put(
        &r,
        ".claude/settings.json",
        &pre_tool_settings("Bash", 15, &[]),
    );
    let run = ratchet_after(&mut r, |r| {
        put(
            r,
            ".claude/settings.json",
            &pre_tool_settings("Bash", 60, &[]),
        );
    });
    assert_lines(
        &run,
        &["WEAKENING settings: .claude/settings.json: hooks.PreToolUse[bash tools/harness.sh hook pre-tool].timeout: 15 raised to 60"],
    );
    let run = ratchet_step(&mut r, |r| {
        put(
            r,
            ".claude/settings.json",
            &pre_tool_settings("Bash", 15, &["Bash(cmake:*)"]),
        );
    });
    assert_lines(
        &run,
        &["WEAKENING settings: .claude/settings.json: permissions.allow: Bash(cmake:*) added"],
    );
}

#[test]
fn ratchet_flags_removed_test_file() {
    let Some(mut r) = ratchet_repo() else { return };
    put(&r, "tools/harness/tests/contracts.rs", RATCHET_TESTS);
    let run = ratchet_after(&mut r, |r| {
        fs::remove_file(r.root().join("tools/harness/tests/contracts.rs")).unwrap();
    });
    assert_lines(
        &run,
        &[
            "WEAKENING test: tools/harness/tests/contracts.rs: file removed",
            "WEAKENING test: tools/harness/tests/contracts.rs: first removed",
            "WEAKENING test: tools/harness/tests/contracts.rs: second removed",
        ],
    );
}

#[test]
fn ratchet_flags_invalid_policy_json() {
    let Some(mut r) = ratchet_repo() else { return };
    let run = ratchet_after(&mut r, |r| {
        put(r, "tools/harness/harness.json", "{ not json");
    });
    assert_lines(
        &run,
        &["WEAKENING gate: tools/harness/harness.json: invalid JSON"],
    );
}

#[test]
fn ratchet_flags_removed_fragment() {
    let Some(mut r) = ratchet_repo() else { return };
    r.config["includes"] = json!(["policy/extra.json"]);
    let fragment = json!({"stages":{"extra":fixture_args("pass")}});
    put(&r, "tools/harness/policy/extra.json", &fragment.to_string());
    let run = ratchet_after(&mut r, |r| {
        fs::remove_file(r.root().join("tools/harness/policy/extra.json")).unwrap();
    });
    assert_lines(
        &run,
        &[
            "WEAKENING stage: tools/harness/policy/extra.json: file removed",
            "WEAKENING stage: tools/harness/policy/extra.json: stages.extra: removed",
        ],
    );
}

#[test]
fn ratchet_head_ref_ignores_gitattributes_of_the_head() {
    let Some(mut r) = ratchet_repo() else { return };
    r.config["hooks"]["tool_guard"] = json!({"rules":[guard_rule("cmake"), guard_rule("gersemi")]});
    r.config["hooks"]["control_paths"] = json!(["tools/harness/", "AGENTS.md"]);
    r.save();
    r.commit_all();
    let base = r.git(&["rev-parse", "HEAD"]).trim().to_owned();
    let policy = fs::read_to_string(r.root().join("tools/harness/harness.json")).unwrap();
    let removed = "WEAKENING tool-guard: tools/harness/harness.json: hooks.tool_guard.rules[names=gersemi]: rule removed";
    // An archive of this commit would expand each placeholder back to the original text.
    r.git(&["checkout", "-q", "-b", "substituted"]);
    let mut text = policy.clone();
    for name in ["gersemi", "tools/harness/", "AGENTS.md"] {
        let quoted = format!("\"{name}\"");
        assert!(text.contains(&quoted), "{text}");
        text = text.replace(&quoted, &format!("\"$Format:{name}$\""));
    }
    put(&r, "tools/harness/harness.json", &text);
    put(
        &r,
        ".gitattributes",
        "tools/harness/harness.json export-subst\n",
    );
    r.commit_all();
    r.git(&["checkout", "-q", &base]);
    assert_lines(
        &ratchet(&r, &["--base", &base, "--head", "substituted"], None),
        &[
            removed,
            "WEAKENING protected-path: tools/harness/harness.json: hooks.control_paths: tools/harness/ removed",
            "WEAKENING protected-path: tools/harness/harness.json: hooks.control_paths: AGENTS.md removed",
        ],
    );
    // An archive of this commit would leave the policy file out.
    r.git(&["checkout", "-q", "-b", "ignored"]);
    r.config["hooks"]["tool_guard"]["rules"] = json!([guard_rule("cmake")]);
    r.save();
    put(
        &r,
        ".gitattributes",
        "tools/harness/harness.json export-ignore\n",
    );
    r.commit_all();
    r.git(&["checkout", "-q", &base]);
    assert_lines(
        &ratchet(&r, &["--base", &base, "--head", "ignored"], None),
        &[removed],
    );
}

#[test]
fn ratchet_flags_multiline_and_spaced_test_attributes() {
    let second = "\n#[test]\nfn second() {}\n";
    for (first, attribute) in [
        (
            "#[cfg(\n    any()\n)]\n#[test]\nfn first() {}\n",
            "#[cfg(any())]",
        ),
        (
            "#[test]\n#[allow(unused)] #[ignore]\nfn first() {}\n",
            "#[ignore]",
        ),
        ("#[test]\n#[ ignore ]\nfn first() {}\n", "#[ignore]"),
        ("#[cfg (any())]\n#[test]\nfn first() {}\n", "#[cfg(any())]"),
        (
            "#[test]\n#[cfg_attr(all(), ignore)]\nfn first() {}\n",
            "#[cfg_attr(all(),ignore)]",
        ),
    ] {
        let Some(mut r) = ratchet_repo() else { return };
        put(&r, "tools/harness/tests/contracts.rs", RATCHET_TESTS);
        r.commit_all();
        let run = ratchet_step(&mut r, |r| {
            put(
                r,
                "tools/harness/tests/contracts.rs",
                &format!("{first}{second}"),
            );
        });
        assert_lines(
            &run,
            &[&format!(
                "WEAKENING test: tools/harness/tests/contracts.rs: first: {attribute} added"
            )],
        );
    }
    // An attribute that does not keep the test from running stays free.
    let Some(mut r) = ratchet_repo() else { return };
    put(&r, "tools/harness/tests/contracts.rs", RATCHET_TESTS);
    r.commit_all();
    let run = ratchet_step(&mut r, |r| {
        let first = "#[test]\n#[allow(unused)]\nfn first() {}\n";
        put(
            r,
            "tools/harness/tests/contracts.rs",
            &format!("{first}{second}"),
        );
    });
    assert_passes(&run);
}

#[test]
fn ratchet_passes_edited_instruction_text_and_flags_emptied() {
    let Some(mut r) = ratchet_repo() else { return };
    r.config["hooks"]["shell_rules"] = json!("Run every build through the harness.");
    r.config["hooks"]["session_context"] = json!("Read AGENTS.md first.");
    r.save();
    r.commit_all();
    let run = ratchet_step(&mut r, |r| {
        r.config["hooks"]["shell_rules"] = json!("");
        r.save();
    });
    assert_lines(
        &run,
        &["WEAKENING gate: tools/harness/harness.json: hooks.shell_rules: removed"],
    );
    let run = ratchet_step(&mut r, |r| {
        let hooks = r.config["hooks"].as_object_mut().unwrap();
        hooks.remove("session_context");
        r.save();
    });
    assert_lines(
        &run,
        &["WEAKENING gate: tools/harness/harness.json: hooks.session_context: removed"],
    );
    // Text that comes back is an addition.
    let run = ratchet_step(&mut r, |r| {
        r.config["hooks"]["shell_rules"] = json!("Run every build through the harness.");
        r.config["hooks"]["session_context"] = json!("Read AGENTS.md first.");
        r.save();
    });
    assert_passes(&run);
    let run = ratchet_step(&mut r, |r| {
        r.config["hooks"]["shell_rules"] = json!("Run builds and tests through the harness.");
        r.config["hooks"]["session_context"] = json!("Read AGENTS.md, then the task.");
        r.save();
    });
    assert_passes(&run);
}

#[test]
fn ratchet_flags_removed_review_role_or_scope() {
    let Some(mut r) = ratchet_repo() else { return };
    r.config["review_roles"] = json!({"sdk-contract":"sdk-contract-reviewer","embedded-compatibility":"embedded-arch-reviewer"});
    r.config["review_scope"] = json!("embedded-compatibility");
    r.save();
    r.commit_all();
    let run = ratchet_step(&mut r, |r| {
        let roles = r.config["review_roles"].as_object_mut().unwrap();
        roles.remove("embedded-compatibility");
        r.save();
    });
    assert_lines(
        &run,
        &["WEAKENING gate: tools/harness/harness.json: review_roles.embedded-compatibility: removed"],
    );
    let run = ratchet_step(&mut r, |r| {
        r.config["review_roles"]["sdk-contract"] = json!("noncode-editor");
        r.save();
    });
    assert_lines(
        &run,
        &["WEAKENING gate: tools/harness/harness.json: review_roles.sdk-contract: changed"],
    );
    let run = ratchet_step(&mut r, |r| {
        r.config["review_scope"] = json!("sdk-contract");
        r.save();
    });
    assert_lines(
        &run,
        &["WEAKENING gate: tools/harness/harness.json: review_scope: changed"],
    );
    let run = ratchet_step(&mut r, |r| {
        let policy = r.config.as_object_mut().unwrap();
        policy.remove("review_scope");
        policy.remove("review_roles");
        r.save();
    });
    assert_lines(
        &run,
        &[
            "WEAKENING gate: tools/harness/harness.json: review_roles: removed",
            "WEAKENING gate: tools/harness/harness.json: review_scope: removed",
        ],
    );
    // A new scope with its role is an addition.
    let run = ratchet_step(&mut r, |r| {
        r.config["review_roles"] = json!({"sdk-contract":"sdk-contract-reviewer"});
        r.config["review_scope"] = json!("sdk-contract");
        r.save();
    });
    assert_passes(&run);
}

#[test]
fn ratchet_flags_top_level_exclude_in_pre_commit_config() {
    let Some(mut r) = ratchet_repo() else { return };
    let entry = "python3 -I tools/check-harness-ratchet.py --staged";
    let config = ratchet_pre_commit(entry, "true");
    put(&r, ".pre-commit-config.yaml", &config);
    r.commit_all();
    let run = ratchet_step(&mut r, |r| {
        put(
            r,
            ".pre-commit-config.yaml",
            &format!("exclude: ^tools/\n{config}"),
        );
    });
    assert_lines(
        &run,
        &["WEAKENING ratchet: .pre-commit-config.yaml: exclude: added"],
    );
    let run = ratchet_step(&mut r, |r| {
        put(
            r,
            ".pre-commit-config.yaml",
            &format!("exclude: |\n  (?x)^(\n    tools/|\n    \\.claude/\n  )\n{config}"),
        );
    });
    assert_lines(
        &run,
        &["WEAKENING ratchet: .pre-commit-config.yaml: exclude: changed"],
    );
    // An `exclude` of one other hook is not the top-level key, and removing the key is free.
    let run = ratchet_step(&mut r, |r| {
        let nested = config.replace(
            "      - id: agent-docs\n",
            "      - id: agent-docs\n        exclude: ^build/\n",
        );
        assert_ne!(nested, config);
        put(r, ".pre-commit-config.yaml", &nested);
    });
    assert_passes(&run);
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
        let mut child = bash_command()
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

fn json_out(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&output.stdout)))
}
/// Plan and open the standard test task; returns the task path and its directory.
#[cfg(unix)]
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
    // The header is named with `/` on every system.
    assert!(text.contains("DRIFT include/pubnub/demo.h:"), "{text}");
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
        let out = bash_command().args(["-c", &script]).output().unwrap();
        assert!(out.status.success());
        let mut stamp = self.binary.clone().into_os_string();
        stamp.push(".srchash");
        fs::write(stamp, out.stdout).unwrap();
    }
    fn call(&self, args: &[&str], env: &[(&str, &str)]) -> Output {
        let mut cmd = bash_command();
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

/// Stub `sha256sum` and `shasum` that come first on PATH. Each logs one line per call of the
/// hash's final stage (a call without an existing file among its arguments), then runs the real
/// tool. Returns the PATH value and the log.
#[cfg(unix)]
fn hasher_stubs(f: &LauncherFixture) -> (String, PathBuf) {
    let stubs = f.r.root().join("hash-stubs");
    let log = f.r.root().join("hash-calls");
    let path = std::env::var("PATH").unwrap();
    let real = |name: &str| {
        std::env::split_paths(&path)
            .map(|dir| dir.join(name))
            .find(|p| p.is_file())
    };
    let (sha256sum, shasum) = (real("sha256sum"), real("shasum"));
    let prologue = format!(
        "#!/bin/sh\nlog=1\nfor a in \"$@\"; do if [ -f \"$a\" ]; then log=0; fi; done\nif [ \"$log\" = 1 ]; then echo call >> '{}'; fi\n",
        log.display()
    );
    let sha256 = match (&sha256sum, &shasum) {
        (Some(real), _) => format!("exec '{}' \"$@\"\n", real.display()),
        (None, Some(real)) => format!("exec '{}' -a 256 \"$@\"\n", real.display()),
        (None, None) => panic!("neither sha256sum nor shasum is on PATH"),
    };
    write_exec(&stubs.join("sha256sum"), &format!("{prologue}{sha256}"));
    if let Some(real) = &shasum {
        write_exec(
            &stubs.join("shasum"),
            &format!("{prologue}exec '{}' \"$@\"\n", real.display()),
        );
    }
    (format!("{}:{path}", stubs.display()), log)
}

#[cfg(unix)]
fn hash_calls(log: &Path) -> usize {
    fs::read_to_string(log)
        .map(|s| s.lines().count())
        .unwrap_or(0)
}

#[cfg(unix)]
#[test]
fn launcher_does_not_hash_sources_for_tool_and_prompt_hooks() {
    let f = LauncherFixture::new();
    let (path, log) = hasher_stubs(&f);
    for event in ["pre-tool", "post-edit", "prompt-start", "session-end"] {
        let _ = fs::remove_file(&log);
        let out = f.call(&["hook", event], &[("PATH", &path)]);
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("fixture binary"),
            "hook {event}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(hash_calls(&log), 0, "hook {event} hashed the sources");
    }
    // The stubs do count: a command still hashes.
    let _ = fs::remove_file(&log);
    f.call(&["status"], &[("PATH", &path)]);
    assert!(hash_calls(&log) >= 1, "the hasher stubs were not reached");
}

#[cfg(unix)]
#[test]
fn launcher_still_hashes_for_session_start_stop_subagent_and_commands() {
    let f = LauncherFixture::new();
    let (path, log) = hasher_stubs(&f);
    for args in [
        vec!["hook", "session-start"],
        vec!["hook", "stop"],
        vec!["hook", "subagent-start"],
        vec!["status"],
    ] {
        let _ = fs::remove_file(&log);
        let out = f.call(&args, &[("PATH", &path)]);
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("fixture binary"),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(hash_calls(&log) >= 1, "{args:?} did not hash the sources");
    }
}

#[cfg(unix)]
#[test]
fn launcher_looks_up_prettier_only_for_markdown_check_and_doctor() {
    let f = LauncherFixture::new();
    fs::write(
        f.r.root().join(".pre-commit-config.yaml"),
        "repos:\n  - repo: local\n    hooks:\n      - id: prettier\n        additional_dependencies: [prettier@3.6.2]\n",
    )
    .unwrap();
    let home = f.r.root().join("pre-commit-home");
    let log = f.r.root().join("prettier-calls");
    write_exec(
        &home.join("repo1/node_env-default/bin/prettier"),
        &format!(
            "#!/bin/sh\necho \"$*\" >> '{}'\nif [ \"$1\" = --version ]; then echo 3.6.2; fi\n",
            log.display()
        ),
    );
    // The launcher treats an empty HARNESS_PRETTIER as unset.
    let env = [
        ("PRE_COMMIT_HOME", home.to_str().unwrap()),
        ("HARNESS_PRETTIER", ""),
    ];
    for (args, looked_up) in [
        (vec!["status"], false),
        (vec!["verify", "--profile", "edit"], false),
        (vec!["check", "markdown"], true),
        (vec!["doctor", "--tools"], true),
    ] {
        let _ = fs::remove_file(&log);
        let out = f.call(&args, &env);
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("fixture binary"),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(log.exists(), looked_up, "prettier lookup for {args:?}");
    }
}

#[test]
fn commit_selection_source_lives_under_checks() {
    let harness = Path::new(env!("CARGO_MANIFEST_DIR"));
    assert!(harness.join("checks/commit_selection.rs").is_file());
    assert!(!harness.join("commit_selection.rs").exists());
    let lib = fs::read_to_string(harness.join("checks/lib.rs")).unwrap();
    assert!(
        !lib.contains("#[path"),
        "checks/lib.rs still includes a source by #[path]"
    );
}

#[cfg(unix)]
#[test]
fn bootstrap_hashes_sources_once() {
    let f = LauncherFixture::new();
    let (hash_path, log) = hasher_stubs(&f);
    let bin_dir = f.r.root().join("stubs");
    write_exec(
        &bin_dir.join("cargo"),
        &format!(
            "#!/bin/sh\nif [ \"$1\" = build ]; then\nprintf '#!/usr/bin/env bash\\nprintf \"fixture binary\\\\n\"\\n' > '{0}'\nchmod 755 '{0}'\nfi\nexit 0\n",
            f.binary.display()
        ),
    );
    let path = format!("{}:{hash_path}", bin_dir.display());
    let out = f.call(&["bootstrap"], &[("PATH", &path)]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        hash_calls(&log),
        1,
        "bootstrap hashed the sources more than once"
    );
    let mut previous = f.binary.clone().into_os_string();
    previous.push(".previous");
    assert!(
        !Path::new(&previous).exists(),
        "a successful bootstrap keeps no previous binary"
    );
}

/// With the binary missing, the launcher still denies the tools the hook judges, and leaves alone
/// the tools that no rule judges (`TodoWrite`, `BashOutput`, a tool of an MCP server), so that the
/// output of a background `bootstrap` can be read.
#[cfg(unix)]
#[test]
fn a_missing_binary_leaves_the_unjudged_host_tools_alone() {
    use std::io::Write;
    let f = LauncherFixture::new();
    fs::remove_file(&f.binary).unwrap();
    let hook = |tool: &str| {
        let mut child = bash_command()
            .arg(&f.launcher)
            .args(["hook", "pre-tool"])
            .env_remove("HARNESS_BIN")
            .env_remove("HARNESS_STALE_OK")
            .env_remove("HARNESS_AUTO_BOOTSTRAP")
            .env_remove("HARNESS_CONFIG")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let input = json!({"tool_name": tool, "tool_input": {"command": "ls"}});
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.to_string().as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "{tool}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    for tool in ["TodoWrite", "BashOutput", "KillBash", "mcp__fs__write_file"] {
        assert!(!hook(tool).contains("\"deny\""), "{tool}");
    }
    for tool in [
        "Edit",
        "Write",
        "MultiEdit",
        "NotebookEdit",
        "Bash",
        "Agent",
        "Task",
        "",
    ] {
        assert!(hook(tool).contains("Harness unavailable"), "{tool}");
    }
}

/// Answer of the launcher's `hook EVENT` for `input` with the binary missing: exit status,
/// standard output and standard error.
#[cfg(unix)]
fn hook_without_binary(f: &LauncherFixture, event: &str, input: &Value) -> (bool, String, String) {
    use std::io::Write;
    let mut child = bash_command()
        .arg(&f.launcher)
        .args(["hook", event])
        .env_remove("HARNESS_BIN")
        .env_remove("HARNESS_STALE_OK")
        .env_remove("HARNESS_AUTO_BOOTSTRAP")
        .env_remove("HARNESS_CONFIG")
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
    let out = child.wait_with_output().unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// The tools with which another client changes files or starts an agent are denied with the
/// binary missing, as the edit tools of Claude Code are.
#[cfg(unix)]
#[test]
fn a_missing_binary_denies_the_patch_and_agent_tools_of_other_clients() {
    let f = LauncherFixture::new();
    fs::remove_file(&f.binary).unwrap();
    for tool in ["apply_patch", "spawn_agent", "collaborationspawn_agent"] {
        let input = json!({"tool_name": tool, "tool_input": {"command": "*** Begin Patch"}});
        let (ok, stdout, stderr) = hook_without_binary(&f, "pre-tool", &input);
        assert!(ok, "{tool}: {stderr}");
        assert!(stdout.contains("\"deny\""), "{tool}: {stdout}");
        assert!(stdout.contains("Harness unavailable"), "{tool}: {stdout}");
    }
}

/// The usage hook of another client is measurement: with the binary missing it is silent and
/// succeeds.
#[cfg(unix)]
#[test]
fn a_missing_binary_leaves_the_usage_hook_silent() {
    let f = LauncherFixture::new();
    fs::remove_file(&f.binary).unwrap();
    let (ok, stdout, stderr) = hook_without_binary(&f, "model-request", &json!({}));
    assert!(ok, "{stderr}");
    assert!(stdout.is_empty(), "{stdout}");
}

#[cfg(unix)]
#[test]
fn failed_bootstrap_keeps_the_previous_binary_as_stale() {
    use std::io::Write;
    let f = LauncherFixture::new();
    // The hash now differs from the stamp, so bootstrap runs its clean step before the build.
    f.write_top("fn main() { changed(); }\n");
    let bin_dir = f.r.root().join("stubs");
    write_exec(
        &bin_dir.join("cargo"),
        "#!/bin/sh\nif [ \"$1\" = build ]; then exit 1; fi\nexit 0\n",
    );
    let path = format!("{}:{}", bin_dir.display(), std::env::var("PATH").unwrap());
    let installed = fs::read(&f.binary).unwrap();
    let out = f.call(&["bootstrap"], &[("PATH", &path)]);
    assert!(!out.status.success(), "the stub build fails");
    assert_eq!(
        fs::read(&f.binary).ok(),
        Some(installed),
        "a failed build must keep the previous binary"
    );
    let mut child = bash_command()
        .arg(&f.launcher)
        .args(["hook", "pre-tool"])
        .env_remove("HARNESS_BIN")
        .env_remove("HARNESS_STALE_OK")
        .env_remove("HARNESS_AUTO_BOOTSTRAP")
        .env_remove("HARNESS_CONFIG")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(br#"{"tool_name":"Edit","tool_input":{}}"#)
        .unwrap();
    let hook = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&hook.stdout);
    assert!(!stdout.contains("Harness unavailable"), "{stdout}");
    assert!(stdout.contains("fixture binary"), "{stdout}");
    let check = f.call(&["self-check"], &[]);
    assert_eq!(check.status.code(), Some(1));
    let report: Value = serde_json::from_slice(&check.stdout).unwrap();
    assert_eq!(report["ready"], false);
    assert_eq!(report["runner_fresh"], false);
}

/// The path of a file next to the fixture binary: `harness<suffix>`.
#[cfg(unix)]
fn beside_binary(f: &LauncherFixture, suffix: &str) -> PathBuf {
    let mut path = f.binary.clone().into_os_string();
    path.push(suffix);
    PathBuf::from(path)
}

/// A stub `cargo` in `stubs/` that logs its arguments; for `build` it runs `on_build`, a shell
/// fragment in which `$BIN` is the fixture binary. Returns the stub folder and the log.
#[cfg(unix)]
fn logging_cargo(f: &LauncherFixture, on_build: &str) -> (PathBuf, PathBuf) {
    let bin_dir = f.r.root().join("stubs");
    let log = f.r.root().join("cargo-calls");
    write_exec(
        &bin_dir.join("cargo"),
        &format!(
            "#!/bin/sh\necho \"$*\" >> '{}'\nBIN='{}'\nif [ \"$1\" = build ]; then\n{on_build}\nfi\nexit 0\n",
            log.display(),
            f.binary.display()
        ),
    );
    (bin_dir, log)
}

/// What a successful stub build does: write a new runnable fixture binary.
#[cfg(unix)]
const STUB_BUILD: &str =
    "printf '#!/usr/bin/env bash\\nprintf \"fixture binary\\\\n\"\\n' > \"$BIN\"\nchmod 755 \"$BIN\"";

/// A PATH value with one folder that links the tools the launcher and the stubs need and holds
/// no hash tool (`sha256sum`, `shasum`, `cksum`).
#[cfg(unix)]
fn path_without_hash_tools(f: &LauncherFixture, cargo_dir: &Path) -> String {
    let dir = f.r.root().join("no-hash-tools");
    fs::create_dir_all(&dir).unwrap();
    let path = std::env::var("PATH").unwrap();
    for name in [
        "bash", "sh", "env", "git", "dirname", "uname", "mkdir", "cat", "find", "sort", "xargs",
        "cut", "cp", "mv", "rm", "grep", "chmod",
    ] {
        let real = std::env::split_paths(&path)
            .map(|d| d.join(name))
            .find(|p| p.is_file())
            .unwrap_or_else(|| panic!("{name} is not on PATH"));
        std::os::unix::fs::symlink(real, dir.join(name)).unwrap();
    }
    for name in ["sha256sum", "shasum", "cksum"] {
        assert!(!dir.join(name).exists());
    }
    format!("{}:{}", cargo_dir.display(), dir.display())
}

/// Every cargo the launcher starts, itself or through the runner, gets the version pinned in the
/// shared workspace's `rust-toolchain.toml`, wherever the caller stands; the caller's own
/// `RUSTUP_TOOLCHAIN` wins.
#[cfg(unix)]
#[test]
fn launcher_exports_the_pinned_rust_toolchain() {
    let f = LauncherFixture::new();
    let show = "printf 'toolchain=%s\\n' \"${RUSTUP_TOOLCHAIN-unset}\"";
    write_exec(&f.binary, &format!("#!/usr/bin/env bash\n{show}\n"));
    let (bin_dir, log) = logging_cargo(&f, STUB_BUILD);
    let stub = bin_dir.join("cargo");
    let body = fs::read_to_string(&stub).unwrap();
    let shown = format!("#!/bin/sh\n{show} >> '{}'\n", log.display());
    write_exec(&stub, &body.replacen("#!/bin/sh\n", &shown, 1));
    let path = format!("{}:{}", bin_dir.display(), std::env::var("PATH").unwrap());
    let elsewhere = tempfile::tempdir().unwrap();
    let call = |command: &str, explicit: Option<&str>| {
        let mut cmd = bash_command();
        cmd.arg(&f.launcher)
            .arg(command)
            .current_dir(elsewhere.path())
            .env("PATH", &path)
            .env_remove("HARNESS_BIN")
            .env_remove("RUSTUP_TOOLCHAIN");
        if let Some(version) = explicit {
            cmd.env("RUSTUP_TOOLCHAIN", version);
        }
        let out = cmd.output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(out.status.success(), "{command}: {text}");
        text
    };
    // Without a toolchain file nothing is set.
    assert!(call("version", None).contains("toolchain=unset"));
    let file = f.r.root().join("tools/harness-cli/rust-toolchain.toml");
    fs::write(&file, "[toolchain]\nchannel = \"1.90.1\"\n").unwrap();
    assert!(call("version", None).contains("toolchain=1.90.1"));
    assert!(call("version", Some("1.88.0")).contains("toolchain=1.88.0"));
    call("bootstrap", None);
    let calls = fs::read_to_string(&log).unwrap();
    let seen: Vec<&str> = calls
        .lines()
        .filter(|l| l.starts_with("toolchain="))
        .collect();
    assert!(seen.len() >= 2, "{calls}");
    assert!(seen.iter().all(|l| *l == "toolchain=1.90.1"), "{calls}");
}

#[cfg(unix)]
#[test]
fn launcher_treats_an_empty_hash_or_stamp_as_stale() {
    let f = LauncherFixture::new();
    let (bin_dir, cargo_log) = logging_cargo(&f, STUB_BUILD);
    let path = path_without_hash_tools(&f, &bin_dir);
    let no_hash = [("PATH", path.as_str())];
    let refused = |out: &Output, what: &str| {
        assert_eq!(
            out.status.code(),
            Some(2),
            "{what}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !String::from_utf8_lossy(&out.stdout).contains("fixture binary"),
            "{what}: the binary ran"
        );
    };
    let not_fresh = |out: &Output, what: &str| {
        assert_eq!(out.status.code(), Some(1), "{what}");
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(report["ready"], false, "{what}");
        assert_eq!(report["runner_fresh"], false, "{what}");
    };

    // Without any hash tool, bootstrap builds but has no hash to record: it fails.
    let boot = f.call(&["bootstrap"], &no_hash);
    assert!(
        !boot.status.success(),
        "{}",
        String::from_utf8_lossy(&boot.stderr)
    );
    refused(
        &f.call(&["verify"], &no_hash),
        "verify after a bootstrap without a hash tool",
    );
    not_fresh(
        &f.call(&["self-check"], &no_hash),
        "self-check after a bootstrap without a hash tool",
    );
    assert!(
        String::from_utf8_lossy(&boot.stderr).contains(
            "bootstrap: no hash tool found (need shasum or sha256sum); the binary cannot be marked current"
        ),
        "{}",
        String::from_utf8_lossy(&boot.stderr)
    );
    assert_ne!(
        fs::read_to_string(beside_binary(&f, ".srchash"))
            .unwrap_or_default()
            .trim(),
        "",
        "bootstrap must not write an empty stamp"
    );

    // An empty stamp never matches: not an empty hash, and not a real one.
    for empty in ["", "\n"] {
        fs::write(beside_binary(&f, ".srchash"), empty).unwrap();
        refused(
            &f.call(&["verify"], &no_hash),
            "verify, empty stamp and no hash tool",
        );
        not_fresh(
            &f.call(&["self-check"], &no_hash),
            "self-check, empty stamp and no hash tool",
        );
        refused(
            &f.call(&["verify"], &[]),
            "verify, empty stamp and a working hash tool",
        );
        not_fresh(
            &f.call(&["self-check"], &[]),
            "self-check, empty stamp and a working hash tool",
        );
    }

    // Without a stamp and without a hash tool the mtime fallback is not trusted either.
    fs::remove_file(beside_binary(&f, ".srchash")).unwrap();
    refused(
        &f.call(&["verify"], &no_hash),
        "verify, no stamp and no hash tool",
    );

    // Bootstrap with an empty hash against an empty stamp still cleans before it builds.
    fs::write(beside_binary(&f, ".srchash"), "\n").unwrap();
    fs::remove_file(&cargo_log).unwrap();
    assert!(!f.call(&["bootstrap"], &no_hash).status.success());
    let calls = fs::read_to_string(&cargo_log).unwrap();
    assert!(
        calls.lines().any(|l| l.starts_with("clean ")),
        "no clean step: {calls}"
    );
    refused(
        &f.call(&["verify"], &no_hash),
        "verify after the second bootstrap without a hash tool",
    );
}

#[cfg(unix)]
#[test]
fn bootstrap_fails_without_a_hash_tool() {
    let f = LauncherFixture::new();
    // Changed sources, so that a bootstrap with a hash tool would rebuild and stamp.
    f.write_top("fn main() { changed(); }\n");
    let (bin_dir, _) = logging_cargo(
        &f,
        "printf '#!/usr/bin/env bash\\nprintf \"new binary\\\\n\"\\n' > \"$BIN\"\nchmod 755 \"$BIN\"",
    );
    let path = path_without_hash_tools(&f, &bin_dir);
    let previous = fs::read(&f.binary).unwrap();
    let out = f.call(&["bootstrap"], &[("PATH", path.as_str())]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{stderr}");
    assert!(
        stderr.contains(
            "bootstrap: no hash tool found (need shasum or sha256sum); the binary cannot be marked current"
        ),
        "{stderr}"
    );
    assert_eq!(
        fs::read(&f.binary).unwrap(),
        previous,
        "the previous binary must stay"
    );
    // Control: with a hash tool the same bootstrap passes and installs the new binary.
    let path = format!("{}:{}", bin_dir.display(), std::env::var("PATH").unwrap());
    let out = f.call(&["bootstrap"], &[("PATH", path.as_str())]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&fs::read(&f.binary).unwrap()).contains("new binary"));
}

#[cfg(unix)]
#[test]
fn launcher_restores_the_previous_binary_when_the_build_is_interrupted() {
    use std::os::unix::process::ExitStatusExt;
    let f = LauncherFixture::new();
    // Changed sources: bootstrap deletes the binary in its clean step before the build.
    f.write_top("fn main() { changed(); }\n");
    // The build leaves a half-built binary behind and the bootstrap that started it gets TERM.
    let (bin_dir, _) = logging_cargo(
        &f,
        "printf 'half-built\\n' > \"$BIN\"\nchmod 755 \"$BIN\"\nkill -TERM \"$PPID\"",
    );
    let path = format!("{}:{}", bin_dir.display(), std::env::var("PATH").unwrap());
    let installed = fs::read(&f.binary).unwrap();
    let stamp = fs::read(beside_binary(&f, ".srchash")).unwrap();
    let out = f.call(&["bootstrap"], &[("PATH", &path)]);
    assert!(!out.status.success(), "an interrupted bootstrap must fail");
    assert_eq!(
        fs::read(&f.binary).ok(),
        Some(installed),
        "an interrupted build must put the previous binary back"
    );
    assert_eq!(
        fs::read(beside_binary(&f, ".srchash")).ok(),
        Some(stamp),
        "the previous binary keeps its own stamp"
    );
    for suffix in [".previous", ".previous.srchash"] {
        assert!(
            !beside_binary(&f, suffix).exists(),
            "harness{suffix} is left after the interrupted build"
        );
    }
    assert_eq!(
        out.status.signal(),
        Some(15),
        "bootstrap ends by the signal it received"
    );
    assert!(!String::from_utf8_lossy(&out.stdout).contains("bootstrap: PASSED"));
    // The sources changed, so the restored binary is stale.
    let verify = f.call(&["verify"], &[]);
    assert_eq!(verify.status.code(), Some(2));
    let check = f.call(&["self-check"], &[]);
    assert_eq!(check.status.code(), Some(1));
    let report: Value = serde_json::from_slice(&check.stdout).unwrap();
    assert_eq!(report["runner_fresh"], false);

    // After a build that finishes, the trap restores nothing: the new binary and stamp stay.
    logging_cargo(&f, STUB_BUILD);
    let out = f.call(&["bootstrap"], &[("PATH", &path)]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&fs::read(&f.binary).unwrap()).contains("fixture binary"));
    assert!(!beside_binary(&f, ".previous").exists());
    assert!(String::from_utf8_lossy(&f.call(&["verify"], &[]).stdout).contains("fixture binary"));
}

#[cfg(unix)]
#[test]
fn launcher_decides_clean_after_restoring_a_left_over_previous_binary() {
    // What a bootstrap killed during its build leaves: no binary, only the previous copy and
    // its stamp.
    let left_over = |f: &LauncherFixture| {
        fs::rename(&f.binary, beside_binary(f, ".previous")).unwrap();
        fs::rename(
            beside_binary(f, ".srchash"),
            beside_binary(f, ".previous.srchash"),
        )
        .unwrap();
    };
    let cleaned = |f: &LauncherFixture| {
        let (bin_dir, log) = logging_cargo(f, STUB_BUILD);
        let path = format!("{}:{}", bin_dir.display(), std::env::var("PATH").unwrap());
        let out = f.call(&["bootstrap"], &[("PATH", &path)]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!beside_binary(f, ".previous").exists());
        assert!(!beside_binary(f, ".previous.srchash").exists());
        let calls = fs::read_to_string(log).unwrap();
        assert!(calls.lines().any(|l| l.starts_with("build ")), "{calls}");
        calls.lines().any(|l| l.starts_with("clean "))
    };

    // Changed sources: the restored stamp differs, so the local crates are cleaned.
    let f = LauncherFixture::new();
    f.write_top("fn main() { changed(); }\n");
    left_over(&f);
    assert!(cleaned(&f), "changed sources need a clean rebuild");

    // Unchanged sources: the restored stamp matches, so nothing is cleaned.
    let f = LauncherFixture::new();
    left_over(&f);
    assert!(
        !cleaned(&f),
        "a restored binary whose stamp matches the sources needs no clean rebuild"
    );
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
        text.contains("ccache: not found (optional). Compiler cache; can shorten compile time. Install with: bash tools/harness.sh doctor --fix --with-optional (or brew install ccache)"),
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

use pubnub_checks::toolchain::{
    allowed, elevation_from_whoami, install_plan, pins, sha256_matches, CcachePin, Elevation, Os,
    Pins, Step, ToolStatus,
};

#[cfg(unix)]
const CCACHE_SHA_X86_64: &str = "e3084bd3660319dd27d561edb95e33a926b11ca1617985ea50ed8a2ec24fe80e";
#[cfg(unix)]
const CCACHE_SHA_AARCH64: &str = "e69a95ddc9772eb14dda60fd1e0cbb7b4b16f8a92f130654139f7f3edebc2b15";
const CCACHE_BASE_URL: &str = "https://github.com/ccache/ccache/releases/download/v4.14.4/";

#[cfg(unix)]
fn stdout_of(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// A repo whose isolated PATH holds one logging stub per name, plus git and bash. Every stub
/// appends `NAME ARGS` to the returned log. The apt installer script is committed as in `fix_env`.
#[cfg(unix)]
fn stub_tools(r: &Repo, names: &[&str]) -> (String, PathBuf) {
    let stubs = r.root().join("stubs");
    let log = r.root().join("pm.log");
    for name in names {
        write_exec(
            &stubs.join(name),
            &format!("#!/bin/sh\necho \"{name} $@\" >> '{}'\n", log.display()),
        );
    }
    write_exec(
        &r.root().join("tools/ci/apt-install.sh"),
        &format!("#!/bin/sh\necho \"apt $@\" >> '{}'\n", log.display()),
    );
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

/// Like `fix_call`, but it also drops the host's formatter and elevation overrides and applies
/// `envs` on top.
#[cfg(unix)]
fn fix_run(r: &Repo, os: &str, path: &str, args: &[&str], envs: &[(&str, &str)]) -> Output {
    let mut command = Command::new(BIN);
    command
        .env_remove("HARNESS_LAUNCHER")
        .env_remove("HARNESS_TASK_JOB_ID")
        .env_remove("HARNESS_CONFIG")
        .env_remove("HARNESS_PRETTIER")
        .env_remove("HARNESS_FIX_ASSUME_ROOT")
        .env_remove("HARNESS_FIX_ASSUME_ELEVATED")
        .arg("--root")
        .arg(r.root())
        .args(args)
        .env("PATH", path)
        .env("HARNESS_FIX_OS", os)
        .env("HARNESS_CLANG_TIDY", "/nonexistent/clang-tidy")
        .stdin(Stdio::null());
    for (key, value) in envs {
        command.env(key, value);
    }
    command.output().unwrap()
}

/// The text a stub log holds; empty when no stub ran.
#[cfg(unix)]
fn stub_log(log: &Path) -> String {
    fs::read_to_string(log).unwrap_or_default()
}

/// Set one string key of `repository_tool.options` and save the policy.
#[cfg(unix)]
fn set_option(r: &mut Repo, key: &str, value: &str) {
    r.config["repository_tool"]["options"][key] = json!(value);
    r.save();
}

/// The Windows keys of the policy, as the real harness.json carries them.
#[cfg(unix)]
fn pin_windows_tools(r: &mut Repo) {
    set_option(r, "llvm_windows_version", "22.1.8");
    set_option(r, "ccache_version", "4.14.4");
    set_option(r, "ccache_sha256_x86_64", CCACHE_SHA_X86_64);
    set_option(r, "ccache_sha256_aarch64", CCACHE_SHA_AARCH64);
}

#[cfg(unix)]
#[test]
fn doctor_fix_plans_pinned_nextest_on_every_host() {
    let r = Repo::new();
    let (path, _log) = stub_tools(&r, &["cargo", "brew", "pipx", "winget"]);
    for os in ["macos", "linux", "windows"] {
        let out = fix_run(&r, os, &path, &["doctor", "--fix"], &[]);
        let text = stdout_of(&out);
        assert!(
            text.contains("cargo install --locked cargo-nextest --version 0.9.152"),
            "{os}: {text}"
        );
    }
}

#[cfg(unix)]
#[test]
fn doctor_fix_uses_the_nextest_version_override() {
    let mut r = Repo::new();
    set_option(&mut r, "nextest_version", "0.9.140");
    let (path, _log) = stub_tools(&r, &["cargo", "brew", "pipx"]);
    let out = fix_run(&r, "macos", &path, &["doctor", "--fix"], &[]);
    let text = stdout_of(&out);
    assert!(text.contains("--version 0.9.140"), "{text}");
    assert!(!text.contains("--version 0.9.152"), "{text}");
}

#[test]
fn doctor_fix_installs_nextest_when_it_is_the_only_missing_tool() {
    let r = Repo::new();
    let p = pins(r.root());
    let status = ToolStatus {
        name: "cargo-nextest".into(),
        ok: false,
        detail: "not found".into(),
        key: "cargo-nextest",
    };
    let plan = install_plan(Os::Macos, &[&status], None, &p, &|name| name == "cargo");
    let argv: Vec<String> = [
        "cargo",
        "install",
        "--locked",
        "cargo-nextest",
        "--version",
        "0.9.152",
    ]
    .map(String::from)
    .to_vec();
    assert_eq!(plan.steps, vec![Step::Command(argv)], "{plan:?}");
    assert!(plan.notes.is_empty(), "{plan:?}");
}

#[cfg(unix)]
#[test]
fn doctor_fix_runs_the_shared_tool_install_through_the_cli() {
    let r = Repo::new();
    let (path, log) = stub_tools(&r, &["cargo", "brew", "pipx"]);
    let out = fix_run(
        &r,
        "macos",
        &path,
        &["doctor", "--fix", "--yes", "--allow-root"],
        &[],
    );
    let text = stdout_of(&out);
    assert!(
        stub_log(&log).contains("cargo install --locked cargo-nextest --version 0.9.152"),
        "{text}\n{}",
        stub_log(&log)
    );
    assert!(!text.contains("tools: all present"), "{text}");
}

#[cfg(unix)]
#[test]
fn doctor_fix_plans_a_local_pinned_prettier() {
    let r = Repo::new();
    let (path, log) = stub_tools(&r, &["npm", "brew", "pipx"]);
    let out = fix_run(
        &r,
        "macos",
        &path,
        &["doctor", "--fix", "--yes", "--allow-root"],
        &[],
    );
    let want = format!(
        "npm install --prefix {} --no-save prettier@{}",
        r.runtime().join("tools").display(),
        harness_core::checks::pinned_prettier(r.root())
    );
    let logged = stub_log(&log);
    assert!(logged.contains(&want), "{}\n{logged}", stdout_of(&out));
}

#[cfg(unix)]
#[test]
fn doctor_fix_leaves_a_wrong_version_prettier_alone() {
    let r = Repo::new();
    let (path, log) = stub_tools(&r, &["npm", "brew", "pipx"]);
    let old = r.root().join("old-prettier");
    write_exec(&old, "#!/bin/sh\necho 3.0.0\n");
    let out = fix_run(
        &r,
        "macos",
        &path,
        &["doctor", "--fix", "--yes", "--allow-root"],
        &[("HARNESS_PRETTIER", old.to_str().unwrap())],
    );
    let text = stdout_of(&out);
    assert!(
        text.contains("prettier: HARNESS_PRETTIER points at version 3.0.0; not replaced"),
        "{text}"
    );
    assert!(!stub_log(&log).contains("npm "), "{}", stub_log(&log));
}

#[test]
fn nextest_default_matches_the_workflow_pin() {
    let text = fs::read_to_string(sdk_root().join(".github/workflows/harness.yml")).unwrap();
    let marker = "cargo install cargo-nextest --version ";
    let versions: Vec<&str> = text
        .lines()
        .filter_map(|line| line.split_once(marker))
        .filter_map(|(_, rest)| rest.split_whitespace().next())
        .collect();
    assert!(!versions.is_empty(), "the workflow pins no cargo-nextest");
    for version in versions {
        assert_eq!(harness_core::tool_checks::NEXTEST_VERSION, version);
    }
}

#[cfg(unix)]
#[test]
fn doctor_fix_windows_picks_winget_then_choco_then_scoop() {
    let sets: [(&[&str], &str); 3] = [
        (&["winget", "choco", "scoop"], "package manager: winget"),
        (&["choco", "scoop"], "package manager: choco"),
        (&["scoop"], "package manager: scoop"),
    ];
    for (stubs, expected) in sets {
        let mut r = Repo::new();
        pin_windows_tools(&mut r);
        let (path, _log) = stub_tools(&r, stubs);
        let out = fix_run(&r, "windows", &path, &["doctor", "--fix"], &[]);
        let text = stdout_of(&out);
        assert!(text.contains(expected), "{stubs:?}: {text}");
        assert!(
            !text.contains("No install recipe for this OS"),
            "{stubs:?}: {text}"
        );
    }
}

#[cfg(unix)]
#[test]
fn doctor_fix_windows_uses_the_documented_package_ids() {
    let run = |manager: &str| -> (String, String) {
        let mut r = Repo::new();
        pin_windows_tools(&mut r);
        let (path, log) = stub_tools(&r, &[manager]);
        let out = fix_run(
            &r,
            "windows",
            &path,
            &["doctor", "--fix", "--yes", "--allow-root"],
            &[("HARNESS_FIX_ASSUME_ELEVATED", "1")],
        );
        (stdout_of(&out), stub_log(&log))
    };
    let (text, logged) = run("winget");
    for want in [
        "install --exact --id LLVM.LLVM --version 22.1.8 --accept-package-agreements --accept-source-agreements --silent",
        "--id Kitware.CMake",
        "--id Ninja-build.Ninja",
        "--id jqlang.jq",
    ] {
        assert!(logged.contains(want), "{want}\n{text}\n{logged}");
    }
    let (text, logged) = run("choco");
    for want in [
        "install llvm -y --version=22.1.8",
        "install cmake -y",
        "install ninja -y",
        "install jq -y",
    ] {
        assert!(logged.contains(want), "{want}\n{text}\n{logged}");
    }
    let (text, logged) = run("scoop");
    for want in ["install cmake", "install ninja", "install jq"] {
        assert!(logged.contains(want), "{want}\n{text}\n{logged}");
    }
    assert!(
        text.contains(
            "llvm: scoop cannot install major 22; install LLVM 22 with winget or Chocolatey"
        ),
        "{text}"
    );
    assert!(!logged.contains("llvm"), "{logged}");
}

#[test]
fn fetch_step_refuses_a_sha256_mismatch() {
    let right = "e3084bd3660319dd27d561edb95e33a926b11ca1617985ea50ed8a2ec24fe80e";
    let wrong = "0000000000000000000000000000000000000000000000000000000000000000";
    let pairs: Vec<&str> = (0..right.len())
        .step_by(2)
        .map(|i| &right[i..i + 2])
        .collect();
    let text = format!(
        "SHA256 hash of file x:\n{}\nCertUtil: -hashfile command completed successfully.\n",
        pairs.join(" ")
    );
    assert!(sha256_matches(&text, right), "{text}");
    assert!(!sha256_matches(&text, wrong), "{text}");
    assert!(!sha256_matches("no hash here", right));
}

#[cfg(unix)]
#[test]
fn doctor_fix_windows_without_a_manager_plans_the_ccache_fetch() {
    let mut r = Repo::new();
    pin_windows_tools(&mut r);
    let (path, _log) = stub_tools(&r, &["curl.exe", "certutil", "tar"]);
    let out = fix_run(&r, "windows", &path, &["doctor", "--tools", "--json"], &[]);
    let value: Value =
        serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("{e}: {}", stdout_of(&out)));
    let steps = &value["proposed_install_steps"];
    assert!(
        steps.is_array(),
        "proposed_install_steps is missing: {value}"
    );
    let fetches: Vec<&Value> = steps
        .as_array()
        .unwrap()
        .iter()
        .filter(|step| step["kind"] == "fetch")
        .collect();
    let (arch, sha) = if std::env::consts::ARCH == "aarch64" {
        ("aarch64", CCACHE_SHA_AARCH64)
    } else {
        ("x86_64", CCACHE_SHA_X86_64)
    };
    assert_eq!(fetches.len(), 1, "{value}");
    assert_eq!(
        fetches[0]["url"],
        format!("{CCACHE_BASE_URL}ccache-4.14.4-windows-{arch}.zip")
    );
    assert_eq!(fetches[0]["sha256"], sha);
}

#[cfg(unix)]
#[test]
fn doctor_fix_drops_commands_whose_launcher_is_absent() {
    let r = Repo::new();
    let (path, log) = stub_tools(&r, &["brew", "pipx"]);
    let out = fix_run(
        &r,
        "macos",
        &path,
        &["doctor", "--fix", "--yes", "--allow-root"],
        &[],
    );
    let text = stdout_of(&out);
    assert!(
        text.contains("cargo-nextest: cargo not found; install Rust with rustup"),
        "{text}"
    );
    assert!(
        text.contains("prettier: npm not found; install Node.js"),
        "{text}"
    );
    let logged = stub_log(&log);
    assert!(!logged.contains("cargo"), "{logged}");
    assert!(!logged.contains("npm"), "{logged}");
    assert!(logged.contains("brew install"), "{text}\n{logged}");
}

#[cfg(unix)]
#[test]
fn doctor_fix_refuses_chocolatey_without_elevation() {
    let mut r = Repo::new();
    pin_windows_tools(&mut r);
    let (path, log) = stub_tools(&r, &["choco"]);
    let out = fix_run(
        &r,
        "windows",
        &path,
        &["doctor", "--fix", "--yes", "--allow-root"],
        &[("HARNESS_FIX_ASSUME_ELEVATED", "0")],
    );
    let text = stdout_of(&out);
    assert!(
        text.contains("choco: re-run from an elevated shell"),
        "{text}"
    );
    assert_eq!(stub_log(&log), "", "no choco command may run");
    assert_eq!(out.status.code(), Some(1), "{text}");
}

#[test]
fn elevation_is_read_from_the_mandatory_label_sid() {
    let head = "\nGROUP INFORMATION\n-----------------\n\n\
        Group Name                                 Type             SID\n\
        ========================================== ================ ============\n\
        Everyone                                   Well-known group S-1-1-0\n\
        BUILTIN\\Users                              Alias            S-1-5-32-545\n\
        NT AUTHORITY\\Authenticated Users           Well-known group S-1-5-11\n";
    let medium =
        format!("{head}Mandatory Label\\Medium Mandatory Level   Label            S-1-16-8192\n");
    let high =
        format!("{head}Mandatory Label\\High Mandatory Level   Label            S-1-16-12288\n");
    assert_eq!(elevation_from_whoami(&medium), Elevation::NotElevated);
    assert_eq!(elevation_from_whoami(&high), Elevation::Elevated);
    assert_eq!(elevation_from_whoami(head), Elevation::Unknown);
}

#[cfg(unix)]
#[test]
fn windows_paths_run_only_for_the_windows_host_value() {
    for os in ["macos", "linux"] {
        let r = Repo::new();
        let (path, log) = stub_tools(&r, &["winget", "choco", "scoop", "brew", "pipx"]);
        let out = fix_run(
            &r,
            os,
            &path,
            &["doctor", "--fix", "--yes", "--allow-root"],
            &[],
        );
        let logged = stub_log(&log);
        assert!(!logged.is_empty(), "{os}: {}", stdout_of(&out));
        for line in logged.lines() {
            for manager in ["winget", "choco", "scoop"] {
                assert!(!line.starts_with(manager), "{os}: {line}");
            }
        }
    }
}

fn test_pins() -> Pins {
    Pins {
        prettier: "3.6.2".into(),
        nextest: "0.9.152".into(),
        gersemi: Some("0.27.4".into()),
        llvm_windows: Some("22.1.8".into()),
        ccache: Some(CcachePin {
            version: "4.14.4".into(),
            sha256_x86_64: "a".repeat(64),
            sha256_aarch64: "b".repeat(64),
        }),
        runtime: PathBuf::from("/r"),
    }
}

#[test]
fn allowlist_accepts_only_the_pinned_commands() {
    let p = test_pins();
    let command = |line: &str| Step::Command(line.split_whitespace().map(String::from).collect());
    let url = format!("{CCACHE_BASE_URL}ccache-4.14.4-windows-x86_64.zip");
    let dest = PathBuf::from("/base/pubnub-sdk-c/tools/ccache-4.14.4");
    let fetch = |url: &str, sha: &str, dest: &Path| Step::Fetch {
        url: url.into(),
        sha256: sha.into(),
        dest: dest.to_path_buf(),
    };
    let sha = "a".repeat(64);
    // The prefix is built with the same join as the code, so it carries the platform separator.
    let prefix = p.runtime.join("tools").to_string_lossy().into_owned();
    let accepted = [
        command("cargo install --locked cargo-nextest --version 0.9.152"),
        command(&format!(
            "npm install --prefix {prefix} --no-save prettier@3.6.2"
        )),
        command("winget install --exact --id LLVM.LLVM --version 22.1.8 --accept-package-agreements --accept-source-agreements --silent"),
        fetch(&url, &sha, &dest),
    ];
    for step in &accepted {
        assert!(allowed(step, None, &p), "{step:?}");
    }
    let refused = [
        command("cargo install --locked cargo-nextest --version 0.9.151"),
        command("cargo install cargo-nextest --version 0.9.152"),
        command("cargo2 install --locked cargo-nextest --version 0.9.152"),
        command(&format!(
            "npm install --prefix {prefix} --no-save prettier@3.6.1"
        )),
        command(&format!("npm install --prefix {prefix} prettier@3.6.2")),
        command("winget install --exact --id LLVM.LLVM --version 22.1.7 --accept-package-agreements --accept-source-agreements --silent"),
        command("winget install --exact --id LLVM.Other --version 22.1.8 --accept-package-agreements --accept-source-agreements --silent"),
        command("choco install llvm -y --version=22.1.7"),
        fetch(
            "https://example.invalid/ccache/ccache/releases/download/v4.14.4/ccache-4.14.4-windows-x86_64.zip",
            &sha,
            &dest,
        ),
        fetch(&url, &"c".repeat(64), &dest),
        fetch(&url, &sha, Path::new("/tmp/x")),
        command("powershell -Command x"),
    ];
    for step in &refused {
        assert!(!allowed(step, None, &p), "{step:?}");
    }
}

#[cfg(unix)]
#[test]
fn doctor_fix_asks_before_installing_ccache() {
    // Early-exit predicate: a complete host still proceeds when --fix --with-optional finds no
    // ccache, and exits early in every other complete-host case.
    let early = pubnub_checks::toolchain::exits_early;
    assert!(early(0, false, true, false));
    assert!(early(0, true, false, false));
    assert!(!early(0, true, true, false));
    assert!(early(0, true, true, true));
    assert!(!early(1, true, true, false));
    assert!(!early(1, false, false, true));
    // A non-interactive run cannot answer the question, so only the `--yes` forms are reachable
    // here: plain `--yes` skips the optional install, `--yes --with-optional` runs it.
    let run = |extra: &[&str]| -> (String, String, Option<i32>) {
        let r = Repo::new();
        let (path, log) = stub_tools(&r, &["brew", "pipx"]);
        let mut args = vec!["doctor", "--fix", "--yes", "--allow-root"];
        args.extend(extra);
        let out = fix_run(&r, "macos", &path, &args, &[]);
        (stdout_of(&out), stub_log(&log), out.status.code())
    };
    let (text, logged, code) = run(&[]);
    assert!(
        text.contains("ccache: optional install skipped; pass --with-optional"),
        "{text}"
    );
    assert!(!logged.contains("brew install ccache"), "{logged}");
    assert!(!text.contains("[y/N]"), "{text}");
    assert_eq!(code, Some(0), "{text}");
    let (text, logged, code) = run(&["--with-optional"]);
    assert!(logged.contains("brew install ccache"), "{text}\n{logged}");
    assert!(!text.contains("[y/N]"), "{text}");
    assert_eq!(code, Some(0), "{text}");

    // The question itself, through the seam: the text, then the answer mapping.
    let ask = |answer: &str| -> (Vec<u8>, bool) {
        let mut out: Vec<u8> = Vec::new();
        let yes = pubnub_checks::toolchain::ask_optional(
            &mut out,
            &mut std::io::Cursor::new(answer.as_bytes().to_vec()),
        );
        (out, yes)
    };
    let (out, yes) = ask("y\n");
    let printed = String::from_utf8_lossy(&out).into_owned();
    assert!(
        printed.contains(pubnub_checks::toolchain::CCACHE_QUESTION),
        "{printed}"
    );
    assert!(
        printed.contains("ccache can shorten compile time. Install it? [y/N]"),
        "{printed}"
    );
    assert!(yes);
    assert!(!ask("n\n").1);
    assert!(!ask("").1);

    // The full flow with both answers. Nextest runs each test in its own process, so the
    // process-wide PATH and OS override do not leak into another test.
    let flow = |answers: &str| -> (String, Result<i32, String>) {
        let r = Repo::new();
        let (path, log) = stub_tools(&r, &["brew", "pipx"]);
        let host_path = std::env::var_os("PATH").unwrap();
        std::env::set_var("PATH", &path);
        std::env::set_var("HARNESS_FIX_OS", "macos");
        // A host clang-tidy must not hide the llvm step; same isolation as `fix_run`.
        std::env::set_var("HARNESS_CLANG_TIDY", "/nonexistent/clang-tidy");
        let options = pubnub_checks::toolchain::Options {
            yes: false,
            allow_root: true,
            with_optional: false,
            fix: true,
            ..Default::default()
        };
        let result = pubnub_checks::toolchain::run_with(
            r.root(),
            &options,
            true,
            &mut std::io::Cursor::new(answers.as_bytes().to_vec()),
        )
        .map_err(|e| e.to_string());
        // The next flow builds a new repo with git; restore the host PATH first.
        std::env::set_var("PATH", host_path);
        (stub_log(&log), result)
    };
    let (logged, result) = flow("y\nn\n");
    assert!(logged.contains("brew install llvm@22"), "{logged}");
    assert!(!logged.contains("brew install ccache"), "{logged}");
    assert_eq!(result, Ok(0), "{logged}");
    let (logged, result) = flow("y\ny\n");
    assert!(logged.contains("brew install ccache"), "{logged}");
    assert_eq!(result, Ok(0), "{logged}");
}

#[test]
fn configure_environment_exports_the_ccache_folder() {
    let base = tempfile::tempdir().unwrap();
    let cache_base = if cfg!(target_os = "macos") {
        std::env::set_var("HOME", base.path());
        base.path().join("Library/Caches")
    } else if cfg!(windows) {
        std::env::set_var("LOCALAPPDATA", base.path());
        base.path().to_path_buf()
    } else {
        std::env::set_var("XDG_CACHE_HOME", base.path());
        base.path().to_path_buf()
    };
    for key in [
        "PUBNUB_CCACHE_DIR",
        "PUBNUB_CCACHE",
        "PUBNUB_FETCHCONTENT_CACHE",
    ] {
        std::env::remove_var(key);
    }
    let folder = cache_base.join("pubnub-sdk-c/tools/ccache-4.14.4");
    fs::create_dir_all(&folder).unwrap();
    let program = folder.join(if cfg!(windows) {
        "ccache.exe"
    } else {
        "ccache"
    });
    fs::write(&program, "stub").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
    }
    // nextest runs each test in its own process, so changing PATH here cannot leak. An empty
    // directory keeps a host ccache off PATH; the folder is exported only when PATH has none.
    let empty_path = tempfile::tempdir().unwrap();
    std::env::set_var("PATH", empty_path.path());
    let variables = pubnub_checks::toolchain::configure_environment().0;
    assert_eq!(
        variables.get("PUBNUB_CCACHE").map(String::as_str),
        Some("1"),
        "{variables:?}"
    );
    assert_eq!(
        variables.get("PUBNUB_CCACHE_DIR").map(Path::new),
        Some(folder.as_path()),
        "{variables:?}"
    );
    // Converse: a ccache found on PATH wins, so the folder is not exported.
    #[cfg(unix)]
    {
        let on_path = tempfile::tempdir().unwrap();
        write_exec(&on_path.path().join("ccache"), "#!/bin/sh\nexit 0\n");
        std::env::set_var("PATH", on_path.path());
        let variables = pubnub_checks::toolchain::configure_environment().0;
        assert_eq!(
            variables.get("PUBNUB_CCACHE").map(String::as_str),
            Some("1"),
            "{variables:?}"
        );
        assert!(
            !variables.contains_key("PUBNUB_CCACHE_DIR"),
            "{variables:?}"
        );
    }
}

#[cfg(unix)]
#[test]
fn doctor_json_lists_typed_install_steps() {
    for (os, stubs) in [("macos", ["brew", "pipx"]), ("windows", ["winget", "pipx"])] {
        let mut r = Repo::new();
        pin_windows_tools(&mut r);
        let (path, _log) = stub_tools(&r, &stubs);
        let out = fix_run(&r, os, &path, &["doctor", "--tools", "--json"], &[]);
        let value: Value = serde_json::from_slice(&out.stdout)
            .unwrap_or_else(|e| panic!("{e}: {}", stdout_of(&out)));
        let steps = value["proposed_install_steps"]
            .as_array()
            .unwrap_or_else(|| panic!("{os}: proposed_install_steps is missing: {value}"));
        assert!(!steps.is_empty(), "{os}: {value}");
        let mut argvs = Vec::new();
        for step in steps {
            match step["kind"].as_str() {
                Some("command") => {
                    assert!(step["argv"].is_array(), "{os}: {step}");
                    argvs.push(step["argv"].clone());
                }
                Some("fetch") => {
                    for key in ["url", "sha256", "dest"] {
                        assert!(step[key].is_string(), "{os}: {step}");
                    }
                }
                other => panic!("{os}: unknown step kind {other:?}: {step}"),
            }
        }
        assert!(!argvs.is_empty(), "{os}: {value}");
        assert_eq!(value["proposed_install_argv"], json!(argvs), "{os}");
    }
}

#[cfg(unix)]
#[test]
fn doctor_fix_macos_and_linux_plans_keep_their_commands() {
    for (os, expected) in [
        ("macos", "brew install llvm@22"),
        ("linux", "apt --llvm 22 clang-tidy-22"),
    ] {
        let r = Repo::new();
        let (path, log) = fix_env(&r, 0);
        let out = fix_run(
            &r,
            os,
            &path,
            &["doctor", "--fix", "--yes", "--allow-root"],
            &[],
        );
        let text = stdout_of(&out);
        assert_eq!(out.status.code(), Some(0), "{os}: {text}");
        assert!(
            stub_log(&log).contains(expected),
            "{os}: {}",
            stub_log(&log)
        );
        assert!(!text.contains("[y/N]"), "{os}: {text}");
    }
    // The seam: with nothing missing, the plan holds no step and no note.
    let r = Repo::new();
    let p = pins(r.root());
    let fmt = pubnub_checks::toolchain::format_major(r.root());
    for os in [Os::Macos, Os::Linux] {
        let plan = install_plan(os, &[], fmt, &p, &|_| true);
        assert!(plan.steps.is_empty(), "{os:?}: {:?}", plan.steps);
        assert!(plan.notes.is_empty(), "{os:?}: {:?}", plan.notes);
    }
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
/// return the run id and the output. Stages are fixtures, never real builds.
#[cfg(unix)]
fn detach_via_shell(r: &Repo, extra: &str) -> (String, String) {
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
    (id, text)
}

/// Let every stage that runs the `gate` fixture in this repository finish.
#[cfg(unix)]
fn open_gate(r: &Repo) {
    fs::write(r.root().join(GATE), "").unwrap();
}

/// True once the snapshot of the run shows the named stage as running.
#[cfg(unix)]
fn stage_is_running(run: &Path, stage: &str) -> bool {
    fs::read(run.join("progress.json"))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .is_some_and(|v| {
            v["stages"].as_array().is_some_and(|all| {
                all.iter()
                    .any(|s| s["id"] == stage && s["status"] == "running")
            })
        })
}

/// True once the snapshot of some run in this repository shows the named stage as running.
#[cfg(unix)]
fn stage_is_running_in_some_run(r: &Repo, stage: &str) -> bool {
    fs::read_dir(r.root().join(".git/harness/runs"))
        .into_iter()
        .flatten()
        .filter_map(|entry| entry.ok())
        .any(|entry| stage_is_running(&entry.path(), stage))
}

#[cfg(unix)]
#[test]
fn verify_detach_outlives_the_caller_and_wait_reports_the_run() {
    let mut r = Repo::new();
    r.config["stages"]["build"] = fixture_args("gate");
    r.save();
    let called = Instant::now();
    let (id, _) = detach_via_shell(&r, "");
    // Guards against a detach that returns before the run ends, but late. Why 30 s: a launch is
    // two process starts and a few file writes, which a loaded machine does in a few seconds,
    // and the gated stage gives up only after 120 s, so a detach that waits for the run is far
    // above the bound and fails here as well as below.
    assert!(
        called.elapsed() < Duration::from_secs(30),
        "detach must return without waiting for the run: {:?}",
        called.elapsed()
    );
    // The detach call has returned and its shell is gone. The build stage holds until the gate
    // opens, and the gate opens only below: the run cannot have finished, however slow the
    // machine is. A detach that ran the profile before returning would never get here with a
    // run in progress.
    let run = r.root().join(".git/harness/runs").join(&id);
    let at_return: Value =
        serde_json::from_slice(&fs::read(run.join("progress.json")).unwrap()).unwrap();
    assert_eq!(at_return["status"], "running", "{at_return}");
    assert!(!run.join("verify.json").exists(), "no verdict yet");
    // The runner goes on without the caller: it reaches the build stage after the call returned.
    wait_until("the detached run to start the build stage", || {
        stage_is_running(&run, "build")
    });
    let snapshot: Value =
        serde_json::from_slice(&fs::read(run.join("progress.json")).unwrap()).unwrap();
    assert_eq!(snapshot["status"], "running", "{snapshot}");
    assert_eq!(snapshot["owner_pid"], at_return["owner_pid"]);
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
    open_gate(&r);
    // Latest-run form, then the named form once finished. The timeout only bounds a hang.
    let o = r.call(&["progress", "--wait", "--json", "--timeout", "120"]);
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
    let (id, _) = detach_via_shell(&r, "");
    let o = r.call(&["progress", "--wait", "--json", &id, "--timeout", "120"]);
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(o.status.code(), Some(1), "{v}");
    assert_eq!(v["status"], "failed");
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

#[cfg(unix)]
#[test]
fn task_job_cancel_records_non_success_and_does_not_grant_completion() {
    let mut r = Repo::new();
    // The gate is never opened: the stage cannot end on its own before it gives up after 120 s.
    r.config["stages"]["build"] = fixture_args("gate");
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
    // Wait for the worker snapshot, so cancellation reaches its registered signal handler, and
    // for the stage to be running, so cancellation has a running stage to end.
    let status = r
        .root()
        .join(".git/harness/jobs")
        .join(id)
        .join("status.json");
    wait_until("the worker to write its own status", || {
        let v: Value = serde_json::from_slice(&fs::read(&status).unwrap()).unwrap();
        v.get("note").is_none()
    });
    wait_until("the job to start the build stage", || {
        stage_is_running_in_some_run(&r, "build")
    });
    assert!(r.call(&["job", "cancel", id]).status.success());
    // The bound is part of the assertion and must stay below the 120 s after which the gate
    // gives up: the worker records `cancelled` whenever the cancel flag is set, so with a longer
    // wait a cancel that only sets the flag and leaves the stage running would pass as well.
    let out = r.call(&["job", "wait", id, "--timeout", "100"]);
    assert!(!out.status.success());
    assert_eq!(json_out(&out)["status"], "cancelled");
    assert!(!r.call(&["complete"]).status.success());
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
    let current = r.root().join(".git/harness/current");
    // On Unix `current` starts as a named pipe: writing "run-a" into it succeeds only once the
    // waiter has opened it for reading, so the switch to run-b below happens after the waiter
    // pinned run-a, however long the waiter took to start.
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let path = std::ffi::CString::new(current.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
    }
    #[cfg(not(unix))]
    fs::write(&current, "run-a").unwrap();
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
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut pipe = None;
        wait_until("the waiter to read the current run", || {
            pipe = fs::OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(&current)
                .ok();
            pipe.is_some()
        });
        let mut pipe = pipe.unwrap();
        pipe.write_all(b"run-a").unwrap();
        // Put run-b in place before the waiter sees the end of the pipe, so that `current`
        // always exists and a second read can only find run-b.
        let next = current.with_extension("next");
        fs::write(&next, "run-b").unwrap();
        fs::rename(&next, &current).unwrap();
        drop(pipe);
    }
    #[cfg(not(unix))]
    {
        thread::sleep(Duration::from_millis(300));
        fs::write(&current, "run-b").unwrap();
    }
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
    let args_path = r.root().join("bootstrap-args");
    let path = std::env::join_paths(
        std::iter::once(fake_bin).chain(std::env::split_paths(&std::env::var_os("PATH").unwrap())),
    )
    .unwrap();
    let out = bash_command()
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
    let out = bash_command()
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
fn gersemi_install_pin_matches_pre_commit() {
    let policy = sdk_harness_policy();
    let pin = policy["repository_tool"]["options"]["gersemi_version"]
        .as_str()
        .expect("harness.json owns the gersemi pin");
    let precommit = include_str!("../../../.pre-commit-config.yaml");
    let hook = regex::Regex::new(r"gersemi==(\d+\.\d+\.\d+)")
        .unwrap()
        .captures(precommit)
        .expect("the pre-commit config pins gersemi")[1]
        .to_owned();
    assert_eq!(
        hook, pin,
        "pre-commit gersemi pin drifted from harness.json"
    );
    // The installer reads the pin from the policy; it carries no literal copy of the version.
    let toolchain = include_str!("../checks/toolchain.rs");
    assert!(
        !toolchain.contains(pin),
        "toolchain.rs must read the gersemi pin from repository_tool.options.gersemi_version"
    );
}

/// Every policy fragment on disk is loaded: a `tools/harness/policy/*.json` file that `includes`
/// does not name would be read by no loader, and its stages and build directories would escape
/// the expanded-policy tests.
#[test]
fn every_policy_fragment_is_named_in_includes() {
    let root = sdk_root();
    let policy = sdk_harness_policy();
    let includes: std::collections::BTreeSet<String> = policy["includes"]
        .as_array()
        .expect("harness.json has includes")
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();
    let mut on_disk = std::collections::BTreeSet::new();
    for entry in fs::read_dir(root.join("tools/harness/policy")).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        if name.ends_with(".json") {
            on_disk.insert(format!("policy/{name}"));
        }
    }
    assert!(!on_disk.is_empty());
    let missing: Vec<_> = on_disk.difference(&includes).collect();
    assert!(missing.is_empty(), "fragments not in includes: {missing:?}");
}

#[test]
fn every_configured_build_directory_is_owned() {
    fn walk(value: &Value, found: &mut std::collections::BTreeSet<String>) {
        match value {
            Value::Object(map) => {
                for (key, inner) in map {
                    if key == "argv" {
                        if let Some(argv) = inner.as_array() {
                            for pair in argv.windows(2) {
                                if pair[0] == "-B" {
                                    if let Some(dir) = pair[1].as_str() {
                                        if dir.starts_with("build/harness-") {
                                            found.insert(dir.to_owned());
                                        }
                                    }
                                }
                            }
                        }
                    }
                    walk(inner, found);
                }
            }
            Value::Array(items) => items.iter().for_each(|item| walk(item, found)),
            _ => {}
        }
    }
    let mut found = std::collections::BTreeSet::new();
    // The expanded policy: the main file, every fragment, and every stage template instance.
    let expanded = harness_core::config::document(&sdk_root()).unwrap();
    assert!(
        expanded["stages"]
            .as_object()
            .is_some_and(|s| !s.is_empty()),
        "no stages in the expanded policy"
    );
    walk(&expanded["stages"], &mut found);
    assert!(
        !found.is_empty(),
        "no -B build directory found in the policy"
    );
    let owned: std::collections::BTreeSet<String> = sdk_harness_policy()["owned_build_dirs"]
        .as_array()
        .expect("owned_build_dirs is a list")
        .iter()
        .filter_map(|dir| dir.as_str().map(str::to_owned))
        .collect();
    let missing: Vec<_> = found.difference(&owned).collect();
    assert!(
        missing.is_empty(),
        "build directories used by policy stages but not in owned_build_dirs: {missing:?}"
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
    let out = bash_command()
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
    // Read the expanded policy: these stages are instances of a stage template.
    let expanded = harness_core::config::document(&root).unwrap();
    let compilers = &expanded;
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
    let mut tsan = 0;
    for (name, stage) in expanded["stages"].as_object().unwrap() {
        let in_sanitizers = sanitizers["stages"].get(name).is_some()
            || sanitizers["stage_instances"].get(name).is_some();
        if in_sanitizers && name.contains("tsan") && name.ends_with("-effective") {
            tsan += 1;
            assert!(stage["argv"]
                .as_array()
                .unwrap()
                .contains(&json!("--require-optimized")));
        }
    }
    assert_eq!(tsan, 3, "tsan effective stages of sanitizers.json");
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

// ---- task approvals and plan documents ----

/// plan.md of the `tasks_task` fixture: Edit paths `tools/` and `src/feature.c` with the given
/// red tests and reviewed-only requirements (see `plan_md`).
fn plan_text(red: &[(&str, &str, &str)], waived: &[(&str, &str)]) -> String {
    plan_md(&["tools/", "src/feature.c"], red, waived)
}
/// The reason that makes R1 reviewed-only in the plan and spec fixtures.
const PLAN_WAIVER_REASON: &str = "fixture exercises the workflow";
/// spec.md of the `tasks_task` fixture: one S2 requirement whose outcome equals the task outcome,
/// verified as `verification` (`T-n` IDs for a tested R1, `review: ...` for a reviewed-only one).
fn spec_text(verification: &str) -> String {
    format!("# Spec\n\n## S2. Requirements\n\n| SR | Derived from | Requirement | Verification |\n|---|---|---|---|\n| R1 | R-1 | Unit suite passes | {verification} |\n")
}
/// The default spec.md of the `tasks_task` fixture: R1 reviewed-only, as in the default plan.md.
fn reviewed_spec() -> String {
    spec_text(&format!("review: reviewer — {PLAN_WAIVER_REASON}"))
}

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

/// Write the default spec.md or plan.md of the `tasks_task` fixture.
fn write_stage(task: &Path, stage: &str) {
    let dir = task.parent().unwrap();
    match stage {
        "spec" => fs::write(dir.join("spec.md"), reviewed_spec()).unwrap(),
        "plan" => fs::write(
            dir.join("plan.md"),
            plan_text(&[], &[("R1", PLAN_WAIVER_REASON)]),
        )
        .unwrap(),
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
/// `demo_t` of `abi_write` with `N` slots and the appended member. The compiler that builds this
/// test lays it out with the `int` and `long` of the host, as the C compiler of the check does.
#[repr(C)]
struct AbiDemo<const N: usize> {
    a: std::ffi::c_int,
    b: std::ffi::c_long,
    s: [std::ffi::c_char; N],
    c: std::ffi::c_long,
}
/// `demo_t` of `abi_write` with two slots and without the appended member.
#[repr(C)]
struct AbiDemoReleased {
    a: std::ffi::c_int,
    b: std::ffi::c_long,
    s: [std::ffi::c_char; 2],
}
/// The finding text for the member appended behind four slots.
fn abi_appended_member() -> String {
    format!(
        "BREAK demo_t member c: member-added: old absent -> new offset {} size {}",
        std::mem::offset_of!(AbiDemo<4>, c),
        std::mem::size_of::<std::ffi::c_long>()
    )
}
/// Whether a test that needs a C compiler runs: true when one was found, false to skip it, and an
/// error when none was found although `HARNESS_REQUIRE_CC` is set.
fn compiler_decision(found: bool, required: bool) -> Result<bool, String> {
    if !found && required {
        return Err(format!(
            "HARNESS_REQUIRE_CC is set, but there is no C compiler: CC is not set and none of {} runs",
            pubnub_checks::abi::HOST_COMPILERS.join(", ")
        ));
    }
    Ok(found)
}
/// `compiler_decision` for this host, with the compiler search of the product; panics when a
/// required compiler is missing.
fn c_compiler_available() -> bool {
    compiler_decision(
        pubnub_checks::abi::host_compiler().is_some(),
        std::env::var_os("HARNESS_REQUIRE_CC").is_some(),
    )
    .unwrap_or_else(|error| panic!("{error}"))
}
#[test]
fn missing_c_compiler_skips_a_test_unless_it_is_required() {
    assert_eq!(compiler_decision(true, false), Ok(true));
    assert_eq!(compiler_decision(true, true), Ok(true));
    assert_eq!(compiler_decision(false, false), Ok(false));
    let error = compiler_decision(false, true).unwrap_err();
    for name in ["HARNESS_REQUIRE_CC", "CC", "cc, gcc, clang"] {
        assert!(error.contains(name), "{name}: {error}");
    }
}
/// Run `check abi-layout`; None when cmake is missing, or when the C compiler or libclang is missing
/// and not required (`HARNESS_REQUIRE_CC`, `HARNESS_REQUIRE_LIBCLANG`).
fn abi_run(r: &Repo, extra: &[&str]) -> Option<(i32, String)> {
    if !c_compiler_available() || !tool_exists("cmake") {
        eprintln!("C compiler or cmake unavailable: abi-layout contract not run");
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
    let code = o.status.code().unwrap_or(-1);
    Some((code, text))
}

#[test]
fn abi_layout_appended_member_is_a_same_major_break_and_only_fails_on_request() {
    let r = abi_repo("1.0.0", 4, true);
    let Some((code, text)) = abi_run(&r, &[]) else {
        return;
    };
    // Report-only: findings never fail the operation.
    assert_eq!(code, 0, "{text}");
    assert!(text.contains(&abi_appended_member()), "{text}");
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
fn abi_layout_reads_the_major_from_head_not_from_an_uncommitted_version_edit() {
    let r = abi_repo("1.0.0", 4, true);
    // An uncommitted higher major in the working tree does not turn the break into an allowed one.
    fs::write(
        r.root().join(".pubnub.yml"),
        "name: c\nversion: \"2.0.0\"\n",
    )
    .unwrap();
    let Some((code, text)) = abi_run(&r, &["--fail-on-break"]) else {
        return;
    };
    assert_eq!(code, 1, "{text}");
    assert!(text.contains("BREAK demo_t member c"), "{text}");
    assert!(!text.contains("ALLOWED-BY-MAJOR"), "{text}");
    // Guard: a version given on the command line still decides.
    let (code, text) = abi_run(&r, &["--fail-on-break", "--current-version", "2.0.0"]).unwrap();
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("ALLOWED-BY-MAJOR demo_t member c"), "{text}");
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
    // MSVC writes its object files into the folder it runs in: none is left in the checkout.
    let objects = fs::read_dir(r.root())
        .unwrap()
        .filter(|e| {
            e.as_ref()
                .unwrap()
                .path()
                .extension()
                .is_some_and(|x| x == "obj")
        })
        .count();
    assert_eq!(objects, 0, "{text}");
    // The report says which data model was compared: the one of this host.
    let (pointer, long) = (
        std::mem::size_of::<*const ()>(),
        std::mem::size_of::<std::ffi::c_long>(),
    );
    let model = match (pointer, long) {
        (8, 8) => "LP64",
        (8, 4) => "LLP64",
        _ => "ILP32",
    };
    assert!(
        text.contains(&format!(
            "abi-layout: data model {model} (sizeof(void *) = {pointer}, sizeof(long) = {long})"
        )),
        "{text}"
    );
}

/// `--from-task` with a `breaking_changes` that is not a list, or an active task.json that
/// cannot be read or is not JSON, exits 2 with its message, before any comparison.
#[test]
fn abi_layout_from_task_refuses_a_non_list_declaration_and_an_unreadable_task() {
    let r = abi_repo("9.9.9", 2, false);
    let run = |r: &Repo| {
        let o = r.call(&["check", "abi-layout", "--fail-on-break", "--from-task"]);
        (
            o.status.code(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            ),
        )
    };
    abi_active_task(
        &r,
        json!({"kind":"abi-layout","subject":"demo_t","description":"d","requirements":[]}),
        None,
    );
    let (code, text) = run(&r);
    assert_eq!(code, Some(2), "{text}");
    assert!(text.contains("breaking_changes of"), "{text}");
    assert!(text.contains("is malformed"), "{text}");
    let task = r.root().join(".git/harness/tasks/T1/task.json");
    fs::write(&task, "{").unwrap();
    let (code, text) = run(&r);
    assert_eq!(code, Some(2), "{text}");
    assert!(text.contains("is not JSON"), "{text}");
    fs::remove_file(&task).unwrap();
    fs::create_dir(&task).unwrap();
    let (code, text) = run(&r);
    assert_eq!(code, Some(2), "{text}");
    assert!(text.contains("cannot read the active task"), "{text}");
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
    assert_eq!(
        names,
        [
            "--report",
            "--fail-on-break",
            "--current-version",
            "--from-task"
        ]
    );
}

/// Make the task at `.git/harness/tasks/T1/task.json` (id `T1`) the active task of `r`, with
/// `breaking_changes` as given; `checkout` overrides the pointer's checkout.
fn abi_active_task(r: &Repo, breaking_changes: Value, checkout: Option<&str>) {
    let runtime = r.root().join(".git/harness");
    let folder = runtime.join("tasks/T1");
    fs::create_dir_all(&folder).unwrap();
    fs::write(
        folder.join("task.json"),
        json!({"breaking_changes": breaking_changes}).to_string(),
    )
    .unwrap();
    let root = r.root().to_str().unwrap().to_owned();
    fs::write(
        runtime.join("active-task.json"),
        json!({"checkout": checkout.unwrap_or(&root), "input": ".git/harness/tasks/T1/task.json"})
            .to_string(),
    )
    .unwrap();
}

/// One declared `abi-layout` break of `subject`.
fn abi_declared(subject: &str) -> Value {
    json!([{"kind": "abi-layout", "subject": subject,
            "description": "callers must rebuild", "requirements": ["SR-2"]}])
}

/// The ABI record of task `T1`.
fn abi_record(r: &Repo) -> Value {
    let file = r.root().join(".git/harness/records/abi/T1.json");
    serde_json::from_slice(&fs::read(&file).unwrap_or_else(|e| panic!("{}: {e}", file.display())))
        .unwrap()
}

const UNDECLARED_BREAK: &str = "demo_t: layout break not declared in the task. If it is intended, declare it in the spec's compatibility section and have the plan approved again; otherwise restore the layout.";

#[test]
fn abi_layout_stage_fails_on_an_undeclared_break() {
    let r = abi_repo("1.0.0", 4, true);
    // No active task: nothing is declared, so the break fails.
    let Some((code, text)) = abi_run(&r, &["--fail-on-break", "--from-task"]) else {
        return;
    };
    assert_eq!(code, 1, "{text}");
    assert_eq!(text.matches(UNDECLARED_BREAK).count(), 1, "{text}");
    assert!(!r.root().join(".git/harness/records/abi").exists());
    // An active task that declares another struct does not cover demo_t.
    abi_active_task(&r, abi_declared("other_t"), None);
    let (code, text) = abi_run(&r, &["--fail-on-break", "--from-task"]).unwrap();
    assert_eq!(code, 1, "{text}");
    assert_eq!(text.matches(UNDECLARED_BREAK).count(), 1, "{text}");
    assert!(
        text.contains("BREAK demo_t member c: member-added"),
        "{text}"
    );
    assert!(!text.contains("CONFIRMED-BREAK demo_t"), "{text}");
    // Another checkout's pointer declares nothing.
    abi_active_task(&r, abi_declared("demo_t"), Some("/elsewhere"));
    let (code, text) = abi_run(&r, &["--fail-on-break", "--from-task"]).unwrap();
    assert_eq!(code, 1, "{text}");
    assert_eq!(text.matches(UNDECLARED_BREAK).count(), 1, "{text}");
}

#[test]
fn abi_layout_stage_passes_a_declared_break_as_confirmed() {
    let mut r = abi_repo("1.0.0", 4, true);
    abi_approved_task(&mut r, Some(abi_declared("demo_t")));
    let report = r.root().join(".git/harness/out/abi-layout.json");
    let Some((code, text)) = abi_run(
        &r,
        &[
            "--fail-on-break",
            "--from-task",
            "--report",
            report.to_str().unwrap(),
        ],
    ) else {
        return;
    };
    assert_eq!(code, 0, "{text}");
    assert!(!text.contains(UNDECLARED_BREAK), "{text}");
    assert!(
        text.contains(&format!("CONFIRMED-{}", abi_appended_member())),
        "{text}"
    );
    let value: Value = serde_json::from_slice(&fs::read(&report).unwrap()).unwrap();
    let classes: Vec<_> = value["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["struct"] == "demo_t")
        .map(|f| f["classification"].clone())
        .collect();
    assert!(!classes.is_empty(), "{value}");
    assert!(classes.iter().all(|c| c == "CONFIRMED-BREAK"), "{value}");
    assert_eq!(
        value["declared"],
        json!([{"subject": "demo_t", "status": "confirmed"}])
    );
    let record = abi_record(&r);
    assert_eq!(record["schema_version"], 1, "{record}");
    assert_eq!(record["task"], "T1", "{record}");
    assert!(
        record["run"].is_string() && record["recorded_at"].is_string(),
        "{record}"
    );
    assert_eq!(
        record["declared"],
        json!([{"subject": "demo_t", "status": "confirmed",
                "finding": format!("CONFIRMED-BREAK demo_t: size-changed: old sizeof {} -> new sizeof {}",
                    std::mem::size_of::<AbiDemoReleased>(), std::mem::size_of::<AbiDemo<4>>())}]),
        "{record}"
    );
}

#[test]
fn declared_break_that_is_not_observed_is_reported_and_passes() {
    let mut r = abi_repo("1.0.0", 2, false);
    abi_approved_task(&mut r, Some(abi_declared("demo_t")));
    let Some((code, text)) = abi_run(&r, &["--fail-on-break", "--from-task"]) else {
        return;
    };
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("DECLARED-NOT-OBSERVED demo_t"), "{text}");
    assert_eq!(
        abi_record(&r)["declared"],
        json!([{"subject": "demo_t", "status": "declared-not-observed", "finding": ""}])
    );
}

#[test]
fn abi_layout_says_plainly_when_the_release_tag_is_absent_and_records_it() {
    let mut r = abi_repo("9.9.9", 2, false);
    abi_approved_task(&mut r, Some(abi_declared("demo_t")));
    let o = r.call(&["check", "abi-layout", "--fail-on-break", "--from-task"]);
    let stdout = String::from_utf8_lossy(&o.stdout);
    assert_eq!(o.status.code(), Some(0), "{stdout}");
    assert!(
        stdout.contains("NOT-COMPARED abi-layout: no release tag 9.9.9"),
        "{stdout}"
    );
    assert_eq!(
        abi_record(&r)["comparison"],
        json!({"status": "NOT-COMPARED", "reason": "no release tag 9.9.9"})
    );
}

#[test]
fn abi_layout_stage_passes_when_the_release_tag_is_absent() {
    let mut r = abi_repo("9.9.9", 2, false);
    abi_approved_task(&mut r, Some(abi_declared("demo_t")));
    let report = r.root().join(".git/harness/out/abi-layout.json");
    let o = r.call(&[
        "check",
        "abi-layout",
        "--fail-on-break",
        "--from-task",
        "--report",
        report.to_str().unwrap(),
    ]);
    let stdout = String::from_utf8_lossy(&o.stdout);
    assert_eq!(o.status.code(), Some(0), "{stdout}");
    assert!(
        stdout.contains("no release tag 9.9.9; comparison skipped"),
        "{stdout}"
    );
    let value: Value = serde_json::from_slice(&fs::read(&report).unwrap()).unwrap();
    assert_eq!(value["status"], "skipped");
    assert_eq!(
        value["declared"],
        json!([{"subject": "demo_t", "status": "declared-not-observed"}])
    );
    assert_eq!(
        abi_record(&r)["declared"],
        json!([{"subject": "demo_t", "status": "declared-not-observed", "finding": ""}])
    );
    // A malformed declaration is an error, not an empty one.
    abi_active_task(
        &r,
        json!([{"kind": "abi-layout", "subject": "demo_t"}]),
        None,
    );
    let o = r.call(&["check", "abi-layout", "--fail-on-break", "--from-task"]);
    assert_eq!(
        o.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
}

/// Make `T1` a real draft of `r` (see `tasks_task`) with `breaking_changes` when given, approve
/// its intent, spec and plan with `task-approve`, and make it the active task. Returns its
/// task.json.
fn abi_approved_task(r: &mut Repo, breaking_changes: Option<Value>) -> PathBuf {
    r.config["task_types"] = json!({"sdk":{"required_decisions":[],"fixed_decisions":{},"required_coverage":[],"required_reviews":["sdk-contract","embedded-compatibility"],"required_approvals":["intent","spec","plan"]}});
    r.config["review_roles"] = json!({"sdk-contract":"sdk-contract-reviewer","embedded-compatibility":"embedded-arch-reviewer"});
    r.save();
    let task = tasks_task(r, "T1");
    if let Some(changes) = breaking_changes {
        abi_set_declarations(&task, Some(changes));
    }
    approve_all(r, &task);
    let root = r.root().to_str().unwrap().to_owned();
    fs::write(
        r.root().join(".git/harness/active-task.json"),
        json!({"checkout": root, "input": ".git/harness/tasks/T1/task.json"}).to_string(),
    )
    .unwrap();
    task
}

/// Set (`Some`) or remove (`None`) `breaking_changes` in the task.json at `task`.
fn abi_set_declarations(task: &Path, breaking_changes: Option<Value>) {
    let mut doc: Value = serde_json::from_slice(&fs::read(task).unwrap()).unwrap();
    match breaking_changes {
        Some(changes) => doc["breaking_changes"] = changes,
        None => {
            doc.as_object_mut().unwrap().remove("breaking_changes");
        }
    }
    fs::write(task, doc.to_string()).unwrap();
}

const NOT_CURRENT: &str =
    " The task declares it, but the plan approval is not current: approve the plan again.";

#[test]
fn declared_break_without_a_plan_approval_is_undeclared() {
    let r = abi_repo("1.0.0", 4, true);
    // The declared-break fixture with no approval record at all.
    abi_active_task(&r, abi_declared("demo_t"), None);
    let Some((code, text)) = abi_run(&r, &["--fail-on-break", "--from-task"]) else {
        return;
    };
    assert_eq!(code, 1, "{text}");
    let expected = format!("{UNDECLARED_BREAK}{NOT_CURRENT}");
    assert_eq!(text.matches(expected.as_str()).count(), 1, "{text}");
    assert!(!text.contains("CONFIRMED-BREAK"), "{text}");
    assert!(!r.root().join(".git/harness/records/abi/T1.json").exists());
}

#[test]
fn declared_break_added_after_plan_approval_is_undeclared() {
    let mut r = abi_repo("1.0.0", 4, true);
    let task = abi_approved_task(&mut r, None);
    abi_set_declarations(&task, Some(abi_declared("demo_t")));
    let Some((code, text)) = abi_run(&r, &["--fail-on-break", "--from-task"]) else {
        return;
    };
    assert_eq!(code, 1, "{text}");
    let expected = format!("{UNDECLARED_BREAK}{NOT_CURRENT}");
    assert!(text.contains(expected.as_str()), "{text}");
    assert!(!text.contains("CONFIRMED-BREAK"), "{text}");
    assert!(!r.root().join(".git/harness/records/abi/T1.json").exists());
}

#[test]
fn stale_plan_does_not_rewrite_the_abi_record() {
    let mut r = abi_repo("1.0.0", 4, true);
    let task = abi_approved_task(&mut r, Some(abi_declared("demo_t")));
    abi_write_record(&r, "confirmed");
    let file = r.root().join(".git/harness/records/abi/T1.json");
    let before = fs::read(&file).unwrap();
    abi_set_declarations(&task, None);
    let Some((_, text)) = abi_run(&r, &["--from-task"]) else {
        return;
    };
    assert_eq!(fs::read(&file).unwrap(), before, "{text}");
    let (code, err) = commit_message_in(&r, NO_FOOTER);
    assert_eq!(code, Some(1), "{err}");
    assert!(err.contains("breaking-footer"), "{err}");
}

/// Write the ABI record of task `T1` with one subject `demo_t` at `status`.
fn abi_write_record(r: &Repo, status: &str) {
    let folder = r.root().join(".git/harness/records/abi");
    fs::create_dir_all(&folder).unwrap();
    let finding = if status == "confirmed" {
        "CONFIRMED-BREAK demo_t: size-changed: old sizeof 24 -> new sizeof 32"
    } else {
        ""
    };
    fs::write(
        folder.join("T1.json"),
        json!({"schema_version": 1, "task": "T1", "run": "run-1", "recorded_at": "2026-12-17T00:00:00Z",
               "declared": [{"subject": "demo_t", "status": status, "finding": finding}]})
        .to_string(),
    )
    .unwrap();
}

/// Run `check commit-message` on `message` in `r`; exit code and stderr.
fn commit_message_in(r: &Repo, message: &str) -> (Option<i32>, String) {
    let file = r.root().join("COMMIT_EDITMSG");
    fs::write(&file, message).unwrap();
    let out = r.call(&["check", "commit-message", "--file", file.to_str().unwrap()]);
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

const NO_FOOTER: &str = "feat(core): grow demo\n\nBody sentence.\n";
const BREAKING_FOOTER_VIOLATION: &str = "line 1: breaking-footer: the task confirmed a breaking change in demo_t; add a `BREAKING CHANGES:` footer to its entry";

#[test]
fn commit_message_needs_the_breaking_footer_for_a_confirmed_break() {
    let r = Repo::new();
    abi_active_task(&r, abi_declared("demo_t"), None);
    abi_write_record(&r, "confirmed");
    let (code, err) = commit_message_in(&r, NO_FOOTER);
    assert_eq!(code, Some(1), "{err}");
    assert!(err.contains(BREAKING_FOOTER_VIOLATION), "{err}");
    let (code, err) = commit_message_in(
        &r,
        "feat(core): grow demo\n\nBody sentence.\n\nBREAKING CHANGES: callers must rebuild\n",
    );
    assert_eq!(code, Some(0), "{err}");
    // A declared break the check did not observe needs no footer.
    abi_write_record(&r, "declared-not-observed");
    let (code, err) = commit_message_in(&r, NO_FOOTER);
    assert_eq!(code, Some(0), "{err}");
}

#[test]
fn commit_message_without_an_active_task_adds_no_violation() {
    let r = Repo::new();
    abi_write_record(&r, "confirmed");
    // No active task.
    let (code, err) = commit_message_in(&r, NO_FOOTER);
    assert_eq!(code, Some(0), "{err}");
    // Another checkout's pointer.
    abi_active_task(&r, abi_declared("demo_t"), Some("/elsewhere"));
    let (code, err) = commit_message_in(&r, NO_FOOTER);
    assert_eq!(code, Some(0), "{err}");
    // An unreadable record.
    abi_active_task(&r, abi_declared("demo_t"), None);
    fs::write(
        r.root().join(".git/harness/records/abi/T1.json"),
        "not json",
    )
    .unwrap();
    let (code, err) = commit_message_in(&r, NO_FOOTER);
    assert_eq!(code, Some(0), "{err}");
    assert!(!err.contains("breaking-footer"), "{err}");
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
    let hook = bash_command()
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
#[test]
fn commit_guard_sees_git_global_options() {
    let r = commit_gate_repo();
    let bash = |command: &str| {
        let out = r.hook(
            "pre-tool",
            &json!({"tool_name":"Bash","tool_input":{"command":command}}),
        );
        assert!(
            out.status.success(),
            "{command}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        out
    };
    let reason = |command: &str| {
        let v = json_out(&bash(command));
        let h = &v["hookSpecificOutput"];
        assert_eq!(h["permissionDecision"], "deny", "{command}: {v}");
        h["permissionDecisionReason"]
            .as_str()
            .unwrap_or_default()
            .to_string()
    };
    let plain = reason("git commit -m x");
    assert!(plain.contains("draft-commit-message"), "{plain}");
    let spellings = [
        "git -c user.name=x commit -m x",
        "git --no-pager commit -m x",
        "git -C . commit -m x",
        "git --git-dir=.git commit -m x",
        "git --work-tree=. commit -m x",
        "git -c core.editor=true commit --amend",
        "env GIT_AUTHOR_NAME=x git commit -m x",
    ];
    for command in spellings {
        assert_eq!(reason(command), plain, "{command}");
    }
    for command in [
        "git -c a=b status",
        "git --no-pager log -1",
        "git -C . diff",
    ] {
        let out = bash(command);
        assert!(
            out.stdout.is_empty(),
            "{command}: {}",
            String::from_utf8_lossy(&out.stdout)
        );
    }
    let rec = r.call(&["commit-selection", "record"]);
    assert_eq!(
        rec.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&rec.stderr)
    );
    for command in spellings.iter().chain(&["git commit -m x"]) {
        let out = bash(command);
        assert!(
            out.stdout.is_empty(),
            "{command}: {}",
            String::from_utf8_lossy(&out.stdout)
        );
    }
}

/// A Git global option may take the next word as its value (`--namespace x`). Every Git rule
/// finds the subcommand behind it and answers as for the plain command.
#[test]
fn git_rules_see_the_subcommand_behind_two_word_options() {
    let r = commit_gate_repo();
    let bash = |command: &str| {
        let out = r.hook(
            "pre-tool",
            &json!({"tool_name":"Bash","tool_input":{"command":command}}),
        );
        assert!(
            out.status.success(),
            "{command}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        out
    };
    let reason = |command: &str| {
        let out = bash(command);
        assert!(!out.stdout.is_empty(), "{command}: allowed");
        let v = json_out(&out);
        let h = &v["hookSpecificOutput"];
        assert_eq!(h["permissionDecision"], "deny", "{command}: {v}");
        h["permissionDecisionReason"]
            .as_str()
            .unwrap_or_default()
            .to_string()
    };
    for (plain, part, spellings) in [
        (
            "git commit -m x",
            "draft-commit-message",
            &[
                "git --namespace x commit -m x",
                "git --attr-source HEAD commit -m x",
                "git --super-prefix x commit -m x",
                "git --some-later-option x commit -m x",
            ][..],
        ),
        (
            "git reset --hard",
            "rewrites working-tree files",
            &[
                "git --namespace x reset --hard",
                "git --attr-source HEAD reset --hard",
                "git -c a=b reset --hard",
                "git --namespace reset --hard",
            ][..],
        ),
        (
            "git push --force",
            "Force push",
            &[
                "git --namespace x push --force",
                "git -C . push --force",
                "git --namespace push --force",
            ][..],
        ),
    ] {
        let expected = reason(plain);
        assert!(expected.contains(part), "{plain}: {expected}");
        for command in spellings {
            assert_eq!(reason(command), expected, "{command}");
        }
    }
    let hooks_path = reason("git -c core.hooksPath=/dev/null status");
    assert_eq!(
        reason("git --namespace x -c core.hooksPath=/dev/null status"),
        hooks_path
    );
    for command in [
        "git --namespace x status",
        "git --attr-source HEAD log -1",
        "git -c a=b status",
        "git --no-pager diff",
        "git --no-pager log --grep commit",
    ] {
        let out = bash(command);
        assert!(
            out.stdout.is_empty(),
            "{command}: {}",
            String::from_utf8_lossy(&out.stdout)
        );
    }
    // With the selection recorded the commit guard is silent, and the hook-skip rule answers.
    let rec = r.call(&["commit-selection", "record"]);
    assert_eq!(
        rec.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&rec.stderr)
    );
    let skip = reason("git commit --no-verify -m x");
    assert!(skip.contains("Skipping commit hooks"), "{skip}");
    for command in [
        "git --namespace x commit --no-verify -m x",
        "git --namespace x -c core.editor=true commit --no-verify -m x",
        "git --attr-source HEAD commit -n -m x",
    ] {
        assert_eq!(reason(command), skip, "{command}");
    }
    assert!(bash("git --namespace x commit -m x").stdout.is_empty());
}

/// `iterate` records the tree state before and after its stages; on an unchanged tree they are
/// equal and equal to the tree state now.
#[cfg(unix)]
#[test]
fn iterate_report_carries_before_and_after_tree_states() {
    let r = lane_repo("<testcase name=\"lane_case\"/>");
    // The fake ctest writes this file into the checkout; keep it out of the tree state.
    fs::write(r.root().join("ctest-args.txt"), "").unwrap();
    let ignore = r.root().join(".gitignore");
    let mut text = fs::read_to_string(&ignore).unwrap_or_default();
    text.push_str("ctest-args.txt\n");
    fs::write(&ignore, text).unwrap();
    let out = lane_iterate(&r);
    let report = iteration_report(&out);
    let before = report["tree_before"].as_str().unwrap_or_default();
    assert_eq!(before.len(), 64, "{report}");
    assert_eq!(report["tree_after"], before, "{report}");
    assert_eq!(before, harness_core::tree_state(r.root()).unwrap());
}

#[test]
fn model_override_for_the_diagnosis_seat_is_denied() {
    let mut r = Repo::new();
    r.config["hooks"]["agent_model_guard"] = json!({"agents_dir":".claude/agents"});
    r.save();
    let agents = r.root().join(".claude/agents");
    fs::create_dir_all(&agents).unwrap();
    fs::copy(
        sdk_root().join(".claude/agents/repair-diagnostician.md"),
        agents.join("repair-diagnostician.md"),
    )
    .expect("the real agent file .claude/agents/repair-diagnostician.md");
    let ask = |model: Option<&str>| -> Value {
        let mut input = json!({"prompt":"x","subagent_type":"repair-diagnostician"});
        if let Some(m) = model {
            input["model"] = json!(m);
        }
        let out = r.hook("pre-tool", &json!({"tool_name":"Agent","tool_input":input}));
        assert!(out.status.success(), "{model:?}");
        if out.stdout.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&out.stdout).unwrap()
        }
    };
    // Refused first: a model override other than the pin.
    let denied = ask(Some("sonnet"));
    assert_eq!(denied["hookSpecificOutput"]["permissionDecision"], "deny");
    let reason = denied["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .unwrap();
    for needle in ["repair-diagnostician", "opus", "sonnet"] {
        assert!(reason.contains(needle), "{needle}: {reason}");
    }
    // Allowed: no model, or the pinned one.
    assert!(ask(None).is_null());
    assert!(ask(Some("opus")).is_null());
}

#[test]
fn diagnosis_seat_is_a_known_role_with_a_matching_agent_file() {
    let policy = sdk_harness_policy();
    let roles = policy["hooks"]["known_roles"].as_array().unwrap();
    assert!(
        roles.iter().any(|role| role == "repair-diagnostician"),
        "known_roles: {roles:?}"
    );
    let text = fs::read_to_string(sdk_root().join(".claude/agents/repair-diagnostician.md"))
        .expect("the agent file .claude/agents/repair-diagnostician.md");
    let mut parts = text.split("---\n");
    assert_eq!(parts.next(), Some(""), "the file starts with ---");
    let front: Vec<&str> = parts.next().unwrap_or_default().lines().collect();
    assert!(front.contains(&"name: repair-diagnostician"), "{front:?}");
    assert!(front.contains(&"model: opus"), "{front:?}");
}

#[test]
fn hooks_template_matches_required_matchers() {
    // The kit's hooks template is this repository's live registration with the launcher path made
    // a placeholder and the repository-only write guard left out. Compare it with both sources so
    // that a registration added to the live settings or to `hooks.required_matchers` cannot be
    // missing from the template.
    let template: Value = serde_json::from_str(include_str!(
        "../../harness-cli/docs/claude-hooks.example.json"
    ))
    .unwrap();
    let keys: Vec<&String> = template.as_object().unwrap().keys().collect();
    assert_eq!(keys, ["hooks"], "the template holds only the hooks object");

    // Same comparison as `matcher_gaps`: a registration is found by its command marker, and its
    // matcher must name every required tool. Here an absent registration is a failure too.
    let policy = sdk_harness_policy();
    let required = policy["hooks"]["required_matchers"].as_array().unwrap();
    assert!(!required.is_empty());
    for rule in required {
        let marker = rule["marker"].as_str().unwrap();
        if marker == "protect-files.sh" {
            continue;
        }
        let event = rule["event"].as_str().unwrap();
        let mut found = false;
        let mut names = std::collections::BTreeSet::new();
        for entry in template["hooks"][event].as_array().into_iter().flatten() {
            let invokes = entry["hooks"].as_array().is_some_and(|hooks| {
                hooks.iter().any(|hook| {
                    hook["command"]
                        .as_str()
                        .is_some_and(|command| command.contains(marker))
                })
            });
            if invokes {
                found = true;
                names.extend(entry["matcher"].as_str().unwrap_or("").split('|'));
            }
        }
        assert!(found, "template has no {event} registration for {marker}");
        for tool in rule["tools"].as_array().unwrap() {
            let tool = tool.as_str().unwrap();
            assert!(
                names.contains(tool),
                "template {event} registration for {marker} does not match {tool}"
            );
        }
    }

    // Every live registration but the repository-only write guard, with the launcher path made a
    // placeholder: events, matchers, commands, timeouts and onFailure.
    let settings: Value =
        serde_json::from_str(include_str!("../../../.claude/settings.json")).unwrap();
    let mut expected = settings["hooks"].clone();
    for entries in expected.as_object_mut().unwrap().values_mut() {
        let entries = entries.as_array_mut().unwrap();
        for entry in entries.iter_mut() {
            let hooks = entry["hooks"].as_array_mut().unwrap();
            hooks.retain(|hook| {
                !hook["command"]
                    .as_str()
                    .unwrap_or("")
                    .contains("protect-files.sh")
            });
            for hook in hooks.iter_mut() {
                let command = hook["command"]
                    .as_str()
                    .unwrap()
                    .replace("${CLAUDE_PROJECT_DIR}/tools/harness.sh", "<launcher>");
                hook["command"] = Value::String(command);
            }
        }
        entries.retain(|entry| !entry["hooks"].as_array().unwrap().is_empty());
    }
    for (event, entries) in expected.as_object().unwrap() {
        for entry in entries.as_array().unwrap() {
            assert!(
                template["hooks"][event]
                    .as_array()
                    .is_some_and(|have| have.contains(entry)),
                "template lacks the live {event} registration {entry}"
            );
        }
    }
    assert_eq!(template["hooks"], expected);
    for entry in template["hooks"]["PreToolUse"].as_array().unwrap() {
        for hook in entry["hooks"].as_array().unwrap() {
            assert_eq!(hook["onFailure"], "block", "{entry}");
        }
    }
}

/// The shipped authoring examples, edited per test and checked by the skills' own validator.
struct AuthoredDocuments {
    dir: tempfile::TempDir,
    intent: String,
    spec: String,
    plan: String,
}

const EXAMPLE_REVIEW_CELL: &str = "review: sdk-contract-reviewer — no test can observe it";

/// Replace the only occurrence of `from`: a fixture edit that matches nothing is a broken test.
fn swap(text: &mut String, from: &str, to: &str) {
    assert_eq!(text.matches(from).count(), 1, "{from}");
    *text = text.replace(from, to);
}

impl AuthoredDocuments {
    /// `None` without `python3`, as the ratchet tests do.
    fn new() -> Option<Self> {
        let python = Command::new("python3").arg("--version").output();
        if !python.is_ok_and(|o| o.status.success()) {
            return None;
        }
        let example = |kind: &str| {
            let path = format!(".claude/skills/{kind}-authoring/examples/approved-sdk-{kind}.md");
            fs::read_to_string(sdk_root().join(path))
                .unwrap()
                .replace("\r\n", "\n")
        };
        Some(Self {
            dir: tempfile::tempdir().unwrap(),
            intent: example("intent"),
            spec: example("spec"),
            plan: example("plan"),
        })
    }

    fn script(&self, kind: &str, args: &[&str]) -> (bool, String) {
        let script = format!(".claude/skills/{kind}-authoring/scripts/sdlc_check.py");
        let o = Command::new("python3")
            .arg("-B")
            .arg(sdk_root().join(script))
            .args(args)
            .env("PYTHONUTF8", "1")
            .current_dir(self.dir.path())
            .output()
            .unwrap();
        assert!(
            o.stderr.is_empty(),
            "{}",
            String::from_utf8_lossy(&o.stderr)
        );
        (o.status.success(), String::from_utf8(o.stdout).unwrap())
    }

    /// Write the three documents, with the plan linked to the spec as it is now.
    fn write(&self) {
        let put = |name: &str, text: &str| fs::write(self.dir.path().join(name), text).unwrap();
        put("intent.md", &self.intent);
        put("spec.md", &self.spec);
        let hash = self.script("spec", &["hash", "spec.md"]).1;
        let plan: Vec<String> = self
            .plan
            .lines()
            .map(|line| match line.starts_with("spec_checksum:") {
                true => format!("spec_checksum: \"{}\"", hash.trim()),
                false => line.to_owned(),
            })
            .collect();
        put("plan.md", &(plan.join("\n") + "\n"));
    }

    fn validate(&self, kind: &str) -> (bool, String) {
        self.write();
        let file = format!("{kind}.md");
        let mut args = vec!["validate", "--kind", kind, file.as_str()];
        if kind == "intent" {
            args.extend(["--part", "all"]);
        }
        self.script(kind, &args)
    }

    fn accepts(&self, kind: &str) {
        let (ok, out) = self.validate(kind);
        assert!(ok, "{kind}: {out}");
    }

    fn refuses(&self, kind: &str, needles: &[&str]) {
        let (ok, out) = self.validate(kind);
        assert!(!ok, "{kind} accepted; expected {needles:?}");
        for needle in needles {
            assert!(out.contains(needle), "{needle:?} not in:\n{out}");
        }
    }

    /// The script's exit code, standard output and standard error, with nothing asserted.
    fn output(&self, kind: &str, args: &[&str]) -> (Option<i32>, String, String) {
        let script = format!(".claude/skills/{kind}-authoring/scripts/sdlc_check.py");
        let o = Command::new("python3")
            .arg("-B")
            .arg(sdk_root().join(script))
            .args(args)
            .env("PYTHONUTF8", "1")
            .current_dir(self.dir.path())
            .output()
            .unwrap();
        (
            o.status.code(),
            String::from_utf8_lossy(&o.stdout).into_owned(),
            String::from_utf8_lossy(&o.stderr).into_owned(),
        )
    }

    /// `validate` of `kind` on the files as they are in the folder: the validation-error exit
    /// code with error lines, or exit 0, and never a traceback. Returns the output.
    fn validation_ends_in_lines(&self, kind: &str, case: &str) -> (bool, String) {
        let file = format!("{kind}.md");
        let mut args = vec!["validate", "--kind", kind, file.as_str()];
        if kind == "intent" {
            args.extend(["--part", "all"]);
        }
        let (code, out, err) = self.output(kind, &args);
        assert!(
            err.is_empty() && !out.contains("Traceback"),
            "{kind} {case}: {out}{err}"
        );
        assert!(matches!(code, Some(0 | 1)), "{kind} {case}: exit {code:?}");
        assert!(!out.trim().is_empty(), "{kind} {case}: no output");
        (code == Some(0), out)
    }

    /// Store the checksum of Part A as it is now, as `freeze --write` does for a draft.
    fn refreeze(&mut self) {
        self.write();
        let sum = self.script("intent", &["freeze", "--print", "intent.md"]).1;
        let line = self
            .intent
            .lines()
            .find(|l| l.starts_with("base_checksum:"))
            .unwrap()
            .to_owned();
        swap(
            &mut self.intent,
            &line,
            &format!("base_checksum: \"{}\"", sum.trim()),
        );
    }

    fn document(&mut self, kind: &str) -> &mut String {
        match kind {
            "intent" => &mut self.intent,
            "spec" => &mut self.spec,
            _ => &mut self.plan,
        }
    }

    fn sr3_cell(&mut self, cell: &str) {
        swap(
            &mut self.spec,
            "| T-3          |\n",
            &format!("| {cell} |\n"),
        );
    }

    /// Make SR-3 reviewed-only in both documents; `steps` is the P4 cell that names the review.
    fn reviewed_sr3(&mut self, steps: &str) {
        self.sr3_cell(EXAMPLE_REVIEW_CELL);
        swap(
            &mut self.plan,
            "| SR-3 | T-3   | ST-5           | ST-6        |",
            &format!("| SR-3 | — | ST-5 | {steps} |"),
        );
        let row = self
            .plan
            .lines()
            .find(|l| l.starts_with("| T-3 | SR-3 |"))
            .unwrap()
            .to_owned();
        swap(&mut self.plan, &format!("{row}\n"), "");
        swap(
            &mut self.plan,
            "## P7. Final verification",
            "### ST-7 — Review the limit\n\n- **Type:** review\n- **Depends on:** ST-6\n\
             - **Owner:** main\n- **Implements:** SR-3\n- **Files:** none\n- **Do:**\n  1. Inspect it.\n\
             - **Verify:** `git diff`\n- **Expected:** exit 0\n- **Done when:** the limit was inspected.\n\
             - **On failure:** stop per P2.\n\n## P7. Final verification",
        );
    }
}

#[test]
fn authoring_examples_pass_their_own_validators() {
    let Some(mut docs) = AuthoredDocuments::new() else {
        return;
    };
    for kind in ["intent", "spec", "plan"] {
        docs.accepts(kind);
    }
    docs.reviewed_sr3("ST-7");
    docs.accepts("spec");
    docs.accepts("plan");
}

#[test]
fn spec_review_cell_needs_a_reviewer_and_a_reason() {
    let Some(base) = AuthoredDocuments::new() else {
        return;
    };
    let with = |cell: &str| {
        let mut docs = AuthoredDocuments::new().unwrap();
        docs.sr3_cell(cell);
        docs
    };
    base.accepts("spec");
    for cell in [
        EXAMPLE_REVIEW_CELL,
        "review: reviewer - reason",
        "T-3",
        "T-2, T-3",
        "`T-3`",
    ] {
        with(cell).accepts("spec");
    }
    for cell in [
        "review: reviewer",
        "review: reviewer —",
        "review: reviewer: reason",
        "review: reviewer—reason",
        "review: — reason",
        "review: - reason",
        "`review: reviewer — reason`",
        "by review: reviewer — reason",
    ] {
        with(cell).refuses(
            "spec",
            &[
                "S2: SR-3",
                "review: <reviewer> — <reason>",
                "not in a note below the table",
            ],
        );
    }
}

/// The cases of `spec_review_cell_needs_a_reviewer_and_a_reason` and of the T id rule, asked of
/// the CLI: a cell the CLI refuses at the plan stage is refused by the validator at the spec stage.
#[test]
fn spec_validator_refuses_every_verification_cell_the_cli_refuses() {
    if AuthoredDocuments::new().is_none() {
        return;
    }
    let r = Repo::new();
    let dir = r.runtime().join("task");
    fs::create_dir_all(&dir).unwrap();
    let input = dir.join("task.json");
    for (cell, tests, cli_accepts) in [
        ("review: reviewer — reason", "", true),
        ("review: reviewer - reason", "", true),
        ("review: reviewer", "", false),
        ("review: reviewer—reason", "", false),
        ("`review: reviewer — reason`", "", false),
        ("T-2, T-3", "T-2, T-3", true),
        ("T-2 T-3", "T-2, T-3", true),
        ("T-2; T-3", "T-2, T-3", false),
        ("T-2/T-3", "T-2, T-3", false),
        ("(T-3)", "T-3", false),
    ] {
        let mut docs = AuthoredDocuments::new().unwrap();
        docs.sr3_cell(cell);
        let validated = docs.validate("spec");
        fs::write(dir.join("spec.md"), &docs.spec).unwrap();
        fs::write(
            &input,
            json!({"schema_version":1,"kind":"sdk","baseline":"HEAD","profiles":["phase"],
                "requirements":[{"id":"SR-3","outcome":"x","evidence_required":["unit"]}],
                "decisions":{},"unresolved":[],"review_scopes":["s"]})
            .to_string(),
        )
        .unwrap();
        let red: String = tests
            .split(", ")
            .filter(|t| !t.is_empty())
            .map(|t| format!("| {t} | SR-3 | test_{} | fails |\n", &t[2..]))
            .collect();
        fs::write(
            dir.join("plan.md"),
            format!(
                "## P4. Traceability\n| SR | T ids | Implemented in | Verified in |\n|---|---|---|---|\n\
                 | SR-3 | {tests} | ST-1 | ST-2 |\n## P5. Red tests\n| T | SR | Test | Expected |\n\
                 |---|---|---|---|\n{red}## P6. Steps\n### ST-2 — Review\n- **Type:** review\n\
                 - **Done when:** inspected\n"
            ),
        )
        .unwrap();
        let out = r.call(&["task-assess", "--input", input.to_str().unwrap(), "--json"]);
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        let refused = report["gaps"].as_array().unwrap().iter().any(|gap| {
            let gap = gap.as_str().unwrap();
            gap.starts_with("SR-3: reviewed-only needs") || gap.contains("differ from spec.md S2")
        });
        assert_eq!(!refused, cli_accepts, "{cell}: {}", report["gaps"]);
        assert_eq!(validated.0, cli_accepts, "{cell}: {}", validated.1);
    }
}

/// What `task-approve` counts as an open question (`- **ID** [open]` outside comments, in any
/// letter case, with blanks inside the brackets, in any section), the validator of the kind
/// refuses: a document the validator passed is not refused at the approval for an open question.
#[test]
fn validators_refuse_every_open_question_entry_the_cli_counts() {
    if AuthoredDocuments::new().is_none() {
        return;
    }
    const A13: &str = "- **OQ-1** [RESOLVED]";
    const B12: &str = "- **EOQ-1** [RESOLVED]";
    const S16: &str = "- **SOQ-1** [RESOLVED]";
    const P9: &str = "None — all questions resolved in spec.";
    // kind, id, the text the entry is put before, the entry, the words the refusal carries.
    let cases: [(&str, &str, &str, &str, &str); 13] = [
        (
            "intent",
            "OQ-2",
            A13,
            "- **OQ-2** [open] Second? — affects: A6",
            "[OPEN] or [RESOLVED]",
        ),
        (
            "intent",
            "OQ-2",
            A13,
            "- **OQ-2** [ OPEN ] Second? — affects: A6",
            "[OPEN] or [RESOLVED]",
        ),
        (
            "intent",
            "OQ-2",
            "## A13. Open questions (base)",
            "- **OQ-2** [OPEN] Second? — affects: A6\n",
            "A13",
        ),
        (
            "intent",
            "EOQ-2",
            B12,
            "- **EOQ-2** [Open] Second? — to: engineer",
            "[OPEN] or [RESOLVED]",
        ),
        (
            "intent",
            "EOQ-2",
            B12,
            "- **EOQ-2** [OPEN\t] Second? — to: engineer",
            "[OPEN] or [RESOLVED]",
        ),
        (
            "intent",
            "EOQ-2",
            "## B12. Open questions (engineering)",
            "- **EOQ-2** [OPEN] Second? — to: engineer\n",
            "B12",
        ),
        (
            "spec",
            "SOQ-2",
            S16,
            "- **SOQ-2** [open] Second? — to: engineer",
            "[OPEN] or [RESOLVED]",
        ),
        (
            "spec",
            "SOQ-2",
            S16,
            "- **SOQ-2** [ OPEN] Second? — to: engineer",
            "[OPEN] or [RESOLVED]",
        ),
        (
            "spec",
            "SOQ-3",
            "## S14. Assumptions",
            "- **SOQ-3** [OPEN] Third? — to: engineer\n",
            "S16",
        ),
        (
            "spec",
            "SOQ-3",
            "## S14. Assumptions",
            "- **SOQ-3** [open] Third? — to: engineer\n",
            "S16",
        ),
        (
            "plan",
            "POQ-1",
            P9,
            "- **POQ-1** [open] First? — to: engineer\n",
            "[OPEN] or [RESOLVED]",
        ),
        (
            "plan",
            "POQ-1",
            P9,
            "- **POQ-1** [OPEN ] First? — to: engineer\n",
            "[OPEN] or [RESOLVED]",
        ),
        (
            "plan",
            "POQ-2",
            "## P9. Open questions",
            "- **POQ-2** [OPEN] Second? — to: engineer\n",
            "P9",
        ),
    ];
    let r = Repo::new();
    for (number, (kind, id, before, entry, words)) in cases.into_iter().enumerate() {
        let mut docs = AuthoredDocuments::new().unwrap();
        swap(docs.document(kind), before, &format!("{entry}\n{before}"));
        if kind == "intent" && before.contains("A13") || before == A13 {
            docs.refreeze();
        }
        // The CLI: the approval of this document is refused for the open question.
        let task = tasks_task(&r, &format!("open-{number}"));
        let text = docs.document(kind).clone();
        fs::write(task.parent().unwrap().join(format!("{kind}.md")), text).unwrap();
        let o = approve(&r, &task, kind, "fixture engineer");
        let stderr = String::from_utf8_lossy(&o.stderr);
        assert!(
            !o.status.success() && stderr.contains(&format!("1 open question(s) remain ({id})")),
            "{entry}: {stderr}"
        );
        // The validator: refused, with the id and what to write or where to move it.
        docs.refuses(kind, &[id, words]);
    }
    // Guard: the same entries inside a comment are no entries, for the CLI and the validator.
    let mut docs = AuthoredDocuments::new().unwrap();
    swap(
        &mut docs.spec,
        "## S14. Assumptions",
        "<!--\n- **SOQ-3** [OPEN] Third? — to: engineer\n- **SOQ-4** [open] Fourth?\n-->\n\n## S14. Assumptions",
    );
    docs.accepts("spec");
    let task = tasks_task(&r, "open-comment");
    fs::write(task.parent().unwrap().join("spec.md"), &docs.spec).unwrap();
    let o = approve(&r, &task, "spec", "fixture engineer");
    assert!(
        !String::from_utf8_lossy(&o.stderr).contains("open question"),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
}

/// No content of a document ends `validate` in a traceback: an unfilled template and an emptied
/// front-matter value give error lines and the validation-error exit code.
#[test]
fn validator_reports_unfilled_front_matter_in_lines() {
    let Some(docs) = AuthoredDocuments::new() else {
        return;
    };
    // The shipped templates as they are, each beside the two others.
    for kind in ["intent", "spec", "plan"] {
        let template = sdk_root().join(format!(
            ".claude/skills/{kind}-authoring/templates/{kind}.md"
        ));
        fs::copy(template, docs.dir.path().join(format!("{kind}.md"))).unwrap();
    }
    for kind in ["intent", "spec", "plan"] {
        let (valid, out) = docs.validation_ends_in_lines(kind, "template");
        assert!(!valid, "{kind} template: {out}");
        assert!(out.contains("front matter: "), "{kind} template: {out}");
    }
    // Only `target_environment` emptied: the line names the field.
    for value in [
        "target_environment: \"\"",
        "target_environment:",
        "target_environment: ''",
    ] {
        for kind in ["spec", "plan"] {
            let mut docs = AuthoredDocuments::new().unwrap();
            swap(docs.document(kind), "target_environment: sdk", value);
            docs.refuses(kind, &["front matter: target_environment must be one of"]);
        }
    }
    // Every top-level key of the front matter: emptied, left bare, or given a nested block.
    for kind in ["intent", "spec", "plan"] {
        let shipped = AuthoredDocuments::new().unwrap().document(kind).clone();
        let front = shipped[4..].split("\n---\n").next().unwrap().to_owned();
        for line in front.lines() {
            let Some((key, value)) = line.split_once(':') else {
                continue;
            };
            if line.starts_with(' ') || value.trim().is_empty() {
                continue;
            }
            for emptied in [
                format!("{key}: \"\""),
                format!("{key}:"),
                format!("{key}:\n  nested: value"),
            ] {
                let mut docs = AuthoredDocuments::new().unwrap();
                swap(
                    docs.document(kind),
                    &format!("{line}\n"),
                    &format!("{emptied}\n"),
                );
                docs.write();
                docs.validation_ends_in_lines(kind, &emptied);
            }
        }
    }
}

#[test]
fn plan_gate_names_the_spec_cell_to_correct_and_the_new_approval() {
    let Some(mut docs) = AuthoredDocuments::new() else {
        return;
    };
    docs.write();
    let gate = ["gate", "--kind", "plan", "spec.md"];
    let (ok, out) = docs.script("plan", &gate);
    assert!(ok, "{out}");
    docs.sr3_cell("review: reviewer");
    docs.write();
    let (ok, out) = docs.script("plan", &gate);
    assert!(!ok, "{out}");
    for needle in [
        "spec: S2: SR-3",
        "review: <reviewer> — <reason>",
        "spec-authoring",
        "approved again",
    ] {
        assert!(out.contains(needle), "{needle}: {out}");
    }
}

#[test]
fn spec_requirement_rows_have_the_shape_the_cli_reads() {
    let Some(mut docs) = AuthoredDocuments::new() else {
        return;
    };
    // An escaped pipe is text, not a cell border.
    swap(
        &mut docs.spec,
        "`limit` is sent as given",
        "`a \\| b` is sent as given",
    );
    docs.accepts("spec");
    let edits: [(&str, &str, &str); 4] = [
        ("| T-3          |\n", "| T-3\n", "must end with '|'"),
        ("| T-3          |\n", "| T-3 | extra |\n", "needs 4 cells"),
        (
            "| SR-3 | R-2, AC-2",
            "| SR-2 | R-2, AC-2",
            "S2: duplicate id SR-2",
        ),
        (
            "| T-3          |\n",
            "| T-2; T-3 |\n",
            "separate T ids with a comma",
        ),
    ];
    for (from, to, needle) in edits {
        let mut docs = AuthoredDocuments::new().unwrap();
        swap(&mut docs.spec, from, to);
        docs.refuses("spec", &["S2: ", needle]);
    }
}

#[test]
fn plan_traceability_agrees_with_the_spec_and_the_red_tests() {
    if AuthoredDocuments::new().is_none() {
        return;
    }
    const P4: &str = "| SR-3 | T-3   | ST-5           | ST-6        |";
    let edits: [(&str, &str, &str); 7] = [
        (
            P4,
            "| SR-3 | T-2 | ST-5 | ST-6 |",
            "P4: SR-3 test ids differ from spec S2",
        ),
        (
            P4,
            "| SR-3 | T-3; | ST-5 | ST-6 |",
            "P4: SR-3 test ids differ from spec S2",
        ),
        (P4, "| SR-3 | — | ST-5 | ST-6 |", "P4: SR-3 has no T id"),
        (P4, "| SR-3 | T-3 | ST-5 |", "P4: table row needs 4 cells"),
        (
            "| T-3 | SR-3 |",
            "| T-3 | SR-2 |",
            "P4: SR-3 T-3 has no P5 row",
        ),
        (
            "| T-3 | SR-3 |",
            "| T-3 | SR-2 |",
            "P5: T-3 for SR-2 is not in the P4 row",
        ),
        (
            P4,
            "| SR-3 | T-3 | ST-5 | ST-6 |\n| SR-9 | T-3 | ST-5 | ST-6 |",
            "P4: SR-9 is not in spec S2",
        ),
    ];
    for (from, to, needle) in edits {
        let mut docs = AuthoredDocuments::new().unwrap();
        swap(&mut docs.plan, from, to);
        docs.refuses("plan", &[needle]);
    }
    // A reviewed-only requirement needs a step of type review in "Verified in".
    let mut docs = AuthoredDocuments::new().unwrap();
    docs.reviewed_sr3("ST-6");
    docs.refuses("plan", &["P4: SR-3 has no T id", "review step"]);
}

#[test]
fn plan_red_exception_needs_its_exact_form_and_a_review_step() {
    if AuthoredDocuments::new().is_none() {
        return;
    }
    let with = |cell: &str, verified: &str| {
        let mut docs = AuthoredDocuments::new().unwrap();
        docs.reviewed_sr3("ST-7");
        docs.spec = docs.spec.replace(EXAMPLE_REVIEW_CELL, "T-3");
        swap(
            &mut docs.plan,
            "| SR-3 | — | ST-5 | ST-7 |",
            &format!("| SR-3 | T-3 | ST-5 | {verified} |"),
        );
        swap(
            &mut docs.plan,
            "\n## P6. Steps",
            &format!("| T-3 | SR-3 | test_limit | {cell} |\n\n## P6. Steps"),
        );
        docs
    };
    with("cannot-fail-first — a build check", "ST-7").accepts("plan");
    with("cannot-fail-first - a build check", "ST-6, ST-7").accepts("plan");
    with("already-satisfied — the clamp exists", "ST-6").accepts("plan");
    with("limit 150, expected 100", "ST-6").accepts("plan");
    with("cannot-fail-first — a build check", "ST-6")
        .refuses("plan", &["P5: T-3 is cannot-fail-first", "review step"]);
    for cell in [
        "cannot-fail-first",
        "cannot-fail-first: a build check",
        "`cannot-fail-first — a build check`",
        "already-satisfied",
        "`already-satisfied` — the clamp exists",
    ] {
        with(cell, "ST-7").refuses("plan", &["P5: T-3", "— <reason>", "without backticks"]);
    }
    with("", "ST-7").refuses("plan", &["P5: T-3 has no expected failure"]);
}

#[test]
fn plan_edit_paths_are_read_as_the_scope_check_reads_them() {
    if AuthoredDocuments::new().is_none() {
        return;
    }
    const PATHS: &str = "**Edit paths:**\n\n```\nSources/PubNub/APIs/MessageActionsRouter.swift\n\
                         Sources/PubNub/PubNub.swift\nSources/PubNub/Models/PubNubBoundedPage.swift\n";
    let with = |paths: &str| {
        let mut docs = AuthoredDocuments::new().unwrap();
        swap(&mut docs.plan, PATHS, paths);
        docs
    };
    with("**Edit paths:**\n\n```\nSources/PubNub/\n").accepts("plan");
    with("**Edit paths:**\n\n```\nSources/PubNub\n").refuses("plan", &["write Sources/PubNub/"]);
    for bad in ["/Sources/", "../Sources/"] {
        with(&format!("{PATHS}{bad}\n")).refuses("plan", &["P2: edit path", bad]);
    }
    with(&PATHS.replacen("\n\n", "\n\nEverything below.\n\n", 1)).refuses(
        "plan",
        &["P2: Edit paths needs a code block", "directly below"],
    );
}

#[test]
fn plan_test_step_files_stand_on_one_line() {
    if AuthoredDocuments::new().is_none() {
        return;
    }
    const FILES: &str = "- **Files:** `Sources/PubNub/Models/PubNubBoundedPage.swift` (create), `Sources/PubNub/PubNub.swift`\n  (edit)\n";
    for (files, ok) in [
        ("- **Files:** `Sources/PubNub/Models/PubNubBoundedPage.swift` (create), `Sources/PubNub/PubNub.swift` (edit)\n", true),
        ("- **Files:** `Sources/PubNub/Models/PubNubBoundedPage.swift` (create),\n  `Sources/PubNub/PubNub.swift` (edit)\n", false),
        ("- **Files:**\n  - `Sources/PubNub/Models/PubNubBoundedPage.swift` (create)\n", false),
    ] {
        let mut docs = AuthoredDocuments::new().unwrap();
        swap(&mut docs.plan, FILES, files);
        if ok {
            docs.accepts("plan");
        } else {
            docs.refuses("plan", &["ST-1: ", "on the Files line itself"]);
        }
    }
}

/// `name`, `description` and body of an agent file of Claude Code, read apart from the script
/// under test: the scalars of the front matter (double quotes removed as JSON) and every byte
/// after the closing `---` line.
fn claude_agent_parts(text: &str) -> (String, String, String) {
    let rest = text.strip_prefix("---\n").expect("front matter starts");
    let (front, body) = rest.split_once("\n---\n").expect("front matter ends");
    let scalar = |key: &str| {
        let line = front
            .lines()
            .find_map(|l| l.strip_prefix(&format!("{key}:")))
            .unwrap_or_else(|| panic!("{key} in {front}"))
            .trim();
        if line.starts_with('"') {
            serde_json::from_str::<String>(line).unwrap()
        } else {
            line.to_owned()
        }
    };
    (scalar("name"), scalar("description"), body.to_owned())
}

/// The three strings of a generated Codex agent file. Each value the script writes is a TOML
/// basic string on one line, which is also a JSON string.
fn codex_agent_parts(text: &str) -> (String, String, String) {
    let value = |key: &str| {
        let line = text
            .lines()
            .find_map(|l| l.strip_prefix(&format!("{key} = ")))
            .unwrap_or_else(|| panic!("{key} in {text}"));
        serde_json::from_str::<String>(line).unwrap()
    };
    (
        value("name"),
        value("description"),
        value("developer_instructions"),
    )
}

fn sync_codex_agents(root: &Path, args: &[&str]) -> (Option<i32>, String) {
    let o = Command::new("python3")
        .args(["-I", "-B"])
        .arg(root.join("tools/sync-codex-agents.py"))
        .args(args)
        .current_dir(root)
        .output()
        .unwrap();
    assert!(
        o.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    (o.status.code(), String::from_utf8(o.stdout).unwrap())
}

#[test]
fn codex_agent_files_are_generated_from_the_claude_agent_files() {
    let python = Command::new("python3").arg("--version").output();
    if !python.is_ok_and(|o| o.status.success()) {
        return;
    }
    let root = sdk_root();
    let (code, out) = sync_codex_agents(&root, &["--check"]);
    assert_eq!(code, Some(0), "{out}");
    let mut names = Vec::new();
    for entry in fs::read_dir(root.join(".claude/agents")).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|e| e == "md") {
            names.push(path.file_stem().unwrap().to_str().unwrap().to_owned());
        }
    }
    names.sort();
    assert!(names.contains(&"sdk-contract-reviewer".to_owned()));
    let mut generated: Vec<String> = fs::read_dir(root.join(".codex/agents"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_str().unwrap().to_owned())
        .collect();
    generated.sort();
    assert_eq!(
        generated,
        names
            .iter()
            .map(|n| format!("{n}.toml"))
            .collect::<Vec<_>>()
    );
    for name in &names {
        let md = fs::read_to_string(root.join(format!(".claude/agents/{name}.md")))
            .unwrap()
            .replace("\r\n", "\n");
        let toml = fs::read_to_string(root.join(format!(".codex/agents/{name}.toml"))).unwrap();
        let expected = claude_agent_parts(&md);
        assert_eq!(&expected.0, name);
        assert!(!expected.2.trim().is_empty(), "{name}: body");
        assert_eq!(codex_agent_parts(&toml), expected, "{name}");
        let first = toml.lines().next().unwrap();
        assert!(
            first.starts_with("# Generated from .claude/agents/")
                && first.contains(&format!("{name}.md"))
                && first.contains("tools/sync-codex-agents.py"),
            "{first}"
        );
        // Only the three keys: no model, no effort, no feature switch.
        for line in toml.lines().skip(1).filter(|l| !l.is_empty()) {
            assert!(
                ["name = ", "description = ", "developer_instructions = "]
                    .iter()
                    .any(|key| line.starts_with(key)),
                "{name}: {line}"
            );
        }
    }

    // A copy of the sources and the script: a changed, a missing and an extra file are each
    // listed with exit 1, and a run without arguments repairs all three.
    let dir = tempfile::tempdir().unwrap();
    let copy = dir.path();
    fs::create_dir_all(copy.join(".claude/agents")).unwrap();
    fs::create_dir_all(copy.join("tools")).unwrap();
    fs::copy(
        root.join("tools/sync-codex-agents.py"),
        copy.join("tools/sync-codex-agents.py"),
    )
    .unwrap();
    for name in &names {
        let file = format!(".claude/agents/{name}.md");
        fs::copy(root.join(&file), copy.join(&file)).unwrap();
    }
    let (code, out) = sync_codex_agents(copy, &["--check"]);
    assert_eq!(code, Some(1), "{out}");
    assert!(
        out.contains("missing: .codex/agents/sdk-contract-reviewer.toml"),
        "{out}"
    );
    assert!(!copy.join(".codex").exists(), "--check writes nothing");
    assert_eq!(sync_codex_agents(copy, &[]).0, Some(0));
    assert_eq!(sync_codex_agents(copy, &["--check"]).0, Some(0));
    for name in &names {
        let file = format!(".codex/agents/{name}.toml");
        assert_eq!(
            fs::read(copy.join(&file)).unwrap(),
            fs::read(root.join(&file)).unwrap(),
            "{file}"
        );
    }
    let changed = copy.join(".codex/agents/sdk-contract-reviewer.toml");
    let text = fs::read_to_string(&changed).unwrap();
    fs::write(&changed, text.replace("Review independently", "Review")).unwrap();
    fs::remove_file(copy.join(".codex/agents/repo-investigator.toml")).unwrap();
    fs::write(
        copy.join(".codex/agents/left-over.toml"),
        "name = \"left-over\"\n",
    )
    .unwrap();
    let (code, out) = sync_codex_agents(copy, &["--check"]);
    assert_eq!(code, Some(1), "{out}");
    for line in [
        "differs: .codex/agents/sdk-contract-reviewer.toml",
        "missing: .codex/agents/repo-investigator.toml",
        "extra: .codex/agents/left-over.toml",
    ] {
        assert!(out.lines().any(|l| l == line), "{line}: {out}");
    }
    assert_eq!(out.lines().count(), 3, "{out}");
    assert!(copy.join(".codex/agents/left-over.toml").exists());
    assert_eq!(sync_codex_agents(copy, &[]).0, Some(0));
    assert!(!copy.join(".codex/agents/left-over.toml").exists());
    let (code, out) = sync_codex_agents(copy, &["--check"]);
    assert_eq!(code, Some(0), "{out}");
}

#[test]
fn codex_hooks_file_is_the_shipped_template_with_the_launcher_path() {
    let root = sdk_root();
    let template =
        fs::read_to_string(root.join("tools/harness-cli/docs/codex-hooks.example.json")).unwrap();
    assert!(template.matches("<launcher>").count() >= 9, "{template}");
    let installed = fs::read_to_string(root.join(".codex/hooks.json")).unwrap();
    assert_eq!(
        installed.replace("\r\n", "\n"),
        template.replace("\r\n", "\n").replace(
            "<launcher>",
            "$(git rev-parse --show-toplevel)/tools/harness.sh"
        )
    );
    serde_json::from_str::<Value>(&installed).unwrap();
}

#[test]
fn codex_folder_and_the_sync_script_are_control_paths() {
    let mut r = Repo::new();
    r.config["hooks"] = sdk_harness_policy()["hooks"].clone();
    r.save();
    let decide = |role: &str, path: &str| -> (String, String) {
        let out = r.hook(
            "pre-tool",
            &json!({"tool_name":"Edit","agent_type":role,"tool_input":{"file_path":r.root().join(path)}}),
        );
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        if out.stdout.is_empty() {
            return ("allow".into(), String::new());
        }
        let decision = json_out(&out)["hookSpecificOutput"]["permissionDecision"]
            .as_str()
            .unwrap_or("allow")
            .to_owned();
        let activity = json_out(&r.call(&["activity", "--limit", "200"]));
        let rule = activity["events"]
            .as_array()
            .unwrap()
            .iter()
            .rev()
            .find(|e| e["operation"] == "hook-decision")
            .map(|e| e["rule"].as_str().unwrap_or_default().to_owned())
            .unwrap_or_default();
        (decision, rule)
    };
    for path in [
        ".codex/hooks.json",
        ".codex/agents/sdk-contract-reviewer.toml",
        "tools/sync-codex-agents.py",
    ] {
        // A worker that may edit files, but not control paths.
        assert_eq!(
            decide("mechanical-editor", path),
            ("deny".to_owned(), "control-path".to_owned()),
            "{path}"
        );
        // Guard: the roles that maintain control paths keep the edit.
        for role in ["", "main-codegen-architect"] {
            assert_eq!(decide(role, path).0, "allow", "{role:?}: {path}");
        }
    }
    // Guard: a file outside the control paths stays open to the same worker.
    assert_eq!(decide("mechanical-editor", "notes/plain.txt").0, "allow");
}

#[test]
fn codex_self_check_reports_every_hook_of_the_repository_as_registered() {
    let root = sdk_root();
    let out = bash_command()
        .arg(root.join("tools/harness.sh"))
        .arg("self-check")
        .env("HARNESS_CLIENT", "codex")
        .env_remove("HARNESS_LAUNCHER")
        .env_remove("HARNESS_TASK_JOB_ID")
        .env_remove("HARNESS_CONFIG")
        .current_dir(&root)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report = json_out(&out);
    assert_eq!(report["client"], "codex", "{report}");
    assert_eq!(
        report["hooks_file"],
        json!({"path": ".codex/hooks.json", "exists": true, "valid": true})
    );
    let hooks = report["hooks"].as_object().unwrap();
    assert_eq!(hooks.len(), 9, "{report}");
    for (event, state) in hooks {
        assert_eq!(state["configured"], true, "{event}");
    }
    for event in ["PreToolUse", "PostToolUse", "Stop", "SubagentStop"] {
        assert!(hooks.contains_key(event), "{event}");
    }
}

/// With the binary missing, the launcher answers the tools of Cursor in the shape Cursor reads:
/// the tools that change files, run a command or start an agent are denied, a read is left alone.
#[cfg(unix)]
#[test]
fn a_missing_binary_denies_the_tools_of_cursor_in_the_answer_shape_of_cursor() {
    use std::io::Write;
    let f = LauncherFixture::new();
    fs::remove_file(&f.binary).unwrap();
    let hook = |client: Option<&str>, input: Value| -> (bool, String) {
        let mut command = bash_command();
        command
            .arg(&f.launcher)
            .args(["hook", "pre-tool"])
            .env_remove("HARNESS_BIN")
            .env_remove("HARNESS_STALE_OK")
            .env_remove("HARNESS_AUTO_BOOTSTRAP")
            .env_remove("HARNESS_CONFIG")
            .env_remove("HARNESS_CLIENT");
        if let Some(client) = client {
            command.env("HARNESS_CLIENT", client);
        }
        let mut child = command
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
        let out = child.wait_with_output().unwrap();
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
        )
    };
    let call = |tool: &str, command: &str| json!({"hook_event_name":"preToolUse","cursor_version":"3.36.16","tool_name":tool,"tool_input":{"command":command,"file_path":"/work/a.c"}});
    for (tool, command) in [
        ("Shell", "git status --short"),
        ("Shell", "bash tools/harness.sh bootstrap; rm -rf x"),
        ("Write", ""),
        ("Delete", ""),
        ("Task", ""),
        ("", ""),
    ] {
        let (ok, stdout) = hook(Some("cursor"), call(tool, command));
        assert!(ok, "{tool}");
        let answer: Value =
            serde_json::from_str(stdout.trim()).unwrap_or_else(|e| panic!("{tool}: {e}: {stdout}"));
        assert_eq!(answer["permission"], "deny", "{tool}: {stdout}");
        assert_eq!(
            answer["agent_message"],
            "Harness unavailable. Run `bash tools/harness.sh bootstrap` first. Until then only reads and that command are allowed.",
            "{tool}"
        );
        assert!(answer.get("hookSpecificOutput").is_none(), "{tool}");
    }
    // The two commands that repair the installation, a read and a tool that no rule judges.
    for (tool, command) in [
        ("Shell", "bash tools/harness.sh bootstrap"),
        ("Shell", "bash tools/harness.sh bootstrap --json"),
        ("Read", ""),
        ("Grep", ""),
        ("mcp__files__write", ""),
    ] {
        let (ok, stdout) = hook(Some("cursor"), call(tool, command));
        assert!(ok, "{tool}");
        assert!(stdout.is_empty(), "{tool} {command}: {stdout}");
    }
    // Guard: for the other clients the answer keeps its shape, and `Shell` is no tool of theirs.
    for client in [None, Some("claude"), Some("codex")] {
        let (ok, stdout) = hook(client, call("Write", ""));
        assert!(ok, "{client:?}");
        assert!(
            stdout.contains("\"permissionDecision\":\"deny\""),
            "{client:?}: {stdout}"
        );
        let (ok, stdout) = hook(client, call("Shell", "git status"));
        assert!(ok, "{client:?}");
        assert!(stdout.is_empty(), "{client:?}: {stdout}");
    }
}

/// Run the launcher of a fixture with `args`, `HARNESS_CLIENT` set to `client` (or removed) and
/// `input` on standard input.
#[cfg(unix)]
fn launcher_with_input(
    f: &LauncherFixture,
    args: &[&str],
    client: Option<&str>,
    input: &str,
) -> Output {
    use std::io::Write;
    let mut command = bash_command();
    command
        .arg(&f.launcher)
        .args(args)
        .env_remove("HARNESS_BIN")
        .env_remove("HARNESS_STALE_OK")
        .env_remove("HARNESS_AUTO_BOOTSTRAP")
        .env_remove("HARNESS_CONFIG")
        .env_remove("HARNESS_STALE_BINARY")
        .env_remove("HARNESS_CLIENT");
    if let Some(client) = client {
        command.env("HARNESS_CLIENT", client);
    }
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // The stub binary may not read its input, so the write may meet a closed pipe.
    let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
    child.wait_with_output().unwrap()
}

#[cfg(unix)]
fn jq_available() -> bool {
    Command::new("jq")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
}

/// A stub binary that prints the client it was started for and its arguments.
#[cfg(unix)]
const ECHO_BINARY: &str =
    "#!/usr/bin/env bash\nprintf 'client=%s args=%s\\n' \"${HARNESS_CLIENT:-}\" \"$*\"\n";

#[cfg(unix)]
#[test]
fn launcher_client_argument_selects_the_client_like_the_variable() {
    if !jq_available() {
        return;
    }
    let f = LauncherFixture::new();
    write_exec(&f.binary, ECHO_BINARY);
    for (name, word) in [
        ("sessionStart", "session-start"),
        ("beforeSubmitPrompt", "prompt-start"),
        ("preToolUse", "pre-tool"),
        ("postToolUse", "post-edit"),
        ("stop", "stop"),
        ("subagentStart", "subagent-start"),
        ("subagentStop", "subagent-stop"),
        ("sessionEnd", "session-end"),
    ] {
        let input = json!({"hook_event_name": name}).to_string();
        let with_argument =
            launcher_with_input(&f, &["--client", "cursor", "hook", "event"], None, &input);
        let with_variable = launcher_with_input(&f, &["hook", "event"], Some("cursor"), &input);
        let shown = String::from_utf8_lossy(&with_argument.stdout).into_owned();
        assert!(
            with_argument.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&with_argument.stderr)
        );
        assert!(
            shown.starts_with("client=cursor args=--root "),
            "{name}: {shown}"
        );
        assert!(
            shown.ends_with(&format!(" hook {word}\n")),
            "{name}: {shown}"
        );
        assert!(!shown.contains("--client"), "{name}: {shown}");
        assert_eq!(with_argument.stdout, with_variable.stdout, "{name}");
    }
}

#[cfg(unix)]
#[test]
fn launcher_client_argument_selects_codex_like_the_variable() {
    let f = LauncherFixture::new();
    write_exec(&f.binary, ECHO_BINARY);
    for word in ["pre-tool", "session-start"] {
        let with_argument =
            launcher_with_input(&f, &["--client", "codex", "hook", word], None, "{}");
        let with_variable = launcher_with_input(&f, &["hook", word], Some("codex"), "{}");
        let shown = String::from_utf8_lossy(&with_argument.stdout).into_owned();
        assert!(
            with_argument.status.success(),
            "{word}: {}",
            String::from_utf8_lossy(&with_argument.stderr)
        );
        assert!(
            shown.starts_with("client=codex args=--root "),
            "{word}: {shown}"
        );
        assert!(
            shown.ends_with(&format!(" hook {word}\n")),
            "{word}: {shown}"
        );
        assert!(!shown.contains("--client"), "{word}: {shown}");
        assert_eq!(with_argument.stdout, with_variable.stdout, "{word}");
    }
}

#[cfg(unix)]
#[test]
fn a_missing_binary_with_the_client_argument_denies_cursor_tools_as_before() {
    if !jq_available() {
        return;
    }
    let f = LauncherFixture::new();
    fs::remove_file(&f.binary).unwrap();
    let call = |command: &str| {
        json!({
            "hook_event_name": "preToolUse",
            "tool_name": "Shell",
            "tool_input": {"command": command},
        })
        .to_string()
    };
    for (command, denied) in [("ls", true), ("bash tools/harness.sh bootstrap", false)] {
        let input = call(command);
        let with_argument =
            launcher_with_input(&f, &["--client", "cursor", "hook", "event"], None, &input);
        let with_variable = launcher_with_input(&f, &["hook", "event"], Some("cursor"), &input);
        let stdout = String::from_utf8_lossy(&with_argument.stdout).into_owned();
        assert_eq!(
            with_argument.status.code(),
            Some(0),
            "{command}: {}",
            String::from_utf8_lossy(&with_argument.stderr)
        );
        assert_eq!(with_argument.stdout, with_variable.stdout, "{command}");
        if denied {
            let answer: Value = serde_json::from_str(stdout.trim()).unwrap();
            assert_eq!(answer["permission"], "deny", "{command}: {stdout}");
        } else {
            assert!(stdout.is_empty(), "{command}: {stdout}");
        }
    }
}

#[cfg(unix)]
#[test]
fn launcher_client_argument_without_a_value_or_with_an_unknown_value_is_blocked() {
    let f = LauncherFixture::new();
    write_exec(&f.binary, ECHO_BINARY);
    for (args, value) in [
        (vec!["--client"], ""),
        (vec!["--client", "other", "self-check"], "other"),
        (vec!["--client=other", "self-check"], "other"),
        (vec!["--client=", "self-check"], ""),
    ] {
        let o = launcher_with_input(&f, &args, None, "");
        assert_eq!(o.status.code(), Some(2), "{args:?}");
        assert_eq!(
            String::from_utf8_lossy(&o.stderr),
            format!("BLOCKED: unknown HARNESS_CLIENT {value}; use claude, codex, cursor or none\n"),
            "{args:?}"
        );
        assert!(o.stdout.is_empty(), "{args:?}");
    }
}

#[test]
fn shipped_hooks_files_register_bash_with_the_client_argument() {
    let root = sdk_root();
    let cursor: Value =
        serde_json::from_slice(&fs::read(root.join(".cursor/hooks.json")).unwrap()).unwrap();
    let cursor_events = [
        "sessionStart",
        "beforeSubmitPrompt",
        "preToolUse",
        "postToolUse",
        "postToolUseFailure",
        "stop",
        "subagentStart",
        "subagentStop",
        "sessionEnd",
    ];
    assert_eq!(
        cursor["hooks"].as_object().unwrap().len(),
        cursor_events.len()
    );
    for event in cursor_events {
        let entries = cursor["hooks"][event].as_array().expect(event);
        assert_eq!(entries.len(), 1, "{event}");
        assert_eq!(
            entries[0]["command"], "bash \"tools/harness.sh\" --client cursor hook event",
            "{event}"
        );
        let fail_closed = entries[0].get("failClosed").cloned();
        let expected = (event == "preToolUse").then_some(json!(true));
        assert_eq!(fail_closed, expected, "{event}");
    }
    let codex: Value =
        serde_json::from_slice(&fs::read(root.join(".codex/hooks.json")).unwrap()).unwrap();
    let codex_events = [
        ("SessionStart", "session-start"),
        ("UserPromptSubmit", "prompt-start"),
        ("PreToolUse", "pre-tool"),
        ("PostToolUse", "post-edit"),
        ("PostModelRequest", "model-request"),
        ("Stop", "stop"),
        ("SubagentStart", "subagent-start"),
        ("SubagentStop", "subagent-stop"),
        ("SessionEnd", "session-end"),
    ];
    assert_eq!(
        codex["hooks"].as_object().unwrap().len(),
        codex_events.len()
    );
    for (event, word) in codex_events {
        let entries = codex["hooks"][event].as_array().expect(event);
        assert_eq!(entries.len(), 1, "{event}");
        let hooks = entries[0]["hooks"].as_array().expect(event);
        assert_eq!(hooks.len(), 1, "{event}");
        assert_eq!(
            hooks[0]["command"],
            format!(
                "bash \"$(git rev-parse --show-toplevel)/tools/harness.sh\" --client codex hook {word}"
            ),
            "{event}"
        );
    }
}

#[test]
fn cursor_agent_files_are_generated_from_the_claude_agent_files() {
    let python = Command::new("python3").arg("--version").output();
    if !python.is_ok_and(|o| o.status.success()) {
        return;
    }
    let root = sdk_root();
    let (code, out) = sync_codex_agents(&root, &["--check"]);
    assert_eq!(code, Some(0), "{out}");
    let mut names = Vec::new();
    for entry in fs::read_dir(root.join(".claude/agents")).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|e| e == "md") {
            names.push(path.file_stem().unwrap().to_str().unwrap().to_owned());
        }
    }
    names.sort();
    assert!(names.contains(&"sdk-contract-reviewer".to_owned()));
    let mut generated: Vec<String> = fs::read_dir(root.join(".cursor/agents"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_str().unwrap().to_owned())
        .collect();
    generated.sort();
    assert_eq!(
        generated,
        names.iter().map(|n| format!("{n}.md")).collect::<Vec<_>>()
    );
    for name in &names {
        let md = fs::read_to_string(root.join(format!(".claude/agents/{name}.md")))
            .unwrap()
            .replace("\r\n", "\n");
        let cursor = fs::read_to_string(root.join(format!(".cursor/agents/{name}.md"))).unwrap();
        let expected = claude_agent_parts(&md);
        assert_eq!(claude_agent_parts(&cursor), expected, "{name}");
        // Only the two keys: no model, no tool list, no comment.
        let front = cursor
            .strip_prefix("---\n")
            .and_then(|rest| rest.split_once("\n---\n"))
            .unwrap()
            .0;
        let keys: Vec<&str> = front
            .lines()
            .map(|line| line.split(':').next().unwrap())
            .collect();
        assert_eq!(keys, ["name", "description"], "{name}");
    }

    // A copy of the sources and the script: a changed, a missing and an extra file are each
    // listed with exit 1, and a run without arguments repairs all three.
    let dir = tempfile::tempdir().unwrap();
    let copy = dir.path();
    fs::create_dir_all(copy.join(".claude/agents")).unwrap();
    fs::create_dir_all(copy.join("tools")).unwrap();
    fs::copy(
        root.join("tools/sync-codex-agents.py"),
        copy.join("tools/sync-codex-agents.py"),
    )
    .unwrap();
    for name in &names {
        let file = format!(".claude/agents/{name}.md");
        fs::copy(root.join(&file), copy.join(&file)).unwrap();
    }
    let (code, out) = sync_codex_agents(copy, &["--check"]);
    assert_eq!(code, Some(1), "{out}");
    assert!(
        out.contains("missing: .cursor/agents/sdk-contract-reviewer.md"),
        "{out}"
    );
    assert!(!copy.join(".cursor").exists(), "--check writes nothing");
    assert_eq!(sync_codex_agents(copy, &[]).0, Some(0));
    assert_eq!(sync_codex_agents(copy, &["--check"]).0, Some(0));
    for name in &names {
        let file = format!(".cursor/agents/{name}.md");
        assert_eq!(
            fs::read(copy.join(&file)).unwrap(),
            fs::read(root.join(&file)).unwrap(),
            "{file}"
        );
    }
    let changed = copy.join(".cursor/agents/sdk-contract-reviewer.md");
    let text = fs::read_to_string(&changed).unwrap();
    fs::write(&changed, text.replace("Review independently", "Review")).unwrap();
    fs::remove_file(copy.join(".cursor/agents/repo-investigator.md")).unwrap();
    fs::write(
        copy.join(".cursor/agents/left-over.md"),
        "---\nname: left-over\n---\n",
    )
    .unwrap();
    let (code, out) = sync_codex_agents(copy, &["--check"]);
    assert_eq!(code, Some(1), "{out}");
    for line in [
        "differs: .cursor/agents/sdk-contract-reviewer.md",
        "missing: .cursor/agents/repo-investigator.md",
        "extra: .cursor/agents/left-over.md",
    ] {
        assert!(out.lines().any(|l| l == line), "{line}: {out}");
    }
    assert_eq!(out.lines().count(), 3, "{out}");
    assert_eq!(sync_codex_agents(copy, &[]).0, Some(0));
    assert!(!copy.join(".cursor/agents/left-over.md").exists());
    assert_eq!(sync_codex_agents(copy, &["--check"]).0, Some(0));
    // The check of the agent documents reports the difference under its own name.
    let script = include_str!("../../check-agent-docs.py");
    assert!(script.contains("CURSOR AGENTS DIFFER"));
}

#[test]
fn cursor_hooks_file_is_the_shipped_template_with_the_launcher_path() {
    let root = sdk_root();
    let template =
        fs::read_to_string(root.join("tools/harness-cli/docs/cursor-hooks.example.json")).unwrap();
    assert_eq!(template.matches("<launcher>").count(), 9, "{template}");
    let installed = fs::read_to_string(root.join(".cursor/hooks.json")).unwrap();
    assert_eq!(
        installed.replace("\r\n", "\n"),
        template
            .replace("\r\n", "\n")
            .replace("<launcher>", "tools/harness.sh")
    );
    serde_json::from_str::<Value>(&installed).unwrap();
}

#[test]
fn cursor_folder_is_a_control_path() {
    let mut r = Repo::new();
    r.config["hooks"] = sdk_harness_policy()["hooks"].clone();
    r.save();
    let decide = |role: &str, path: &str| -> (String, String) {
        let out = r.hook(
            "pre-tool",
            &json!({"tool_name":"Edit","agent_type":role,"tool_input":{"file_path":r.root().join(path)}}),
        );
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        if out.stdout.is_empty() {
            return ("allow".into(), String::new());
        }
        let decision = json_out(&out)["hookSpecificOutput"]["permissionDecision"]
            .as_str()
            .unwrap_or("allow")
            .to_owned();
        let activity = json_out(&r.call(&["activity", "--limit", "200"]));
        let rule = activity["events"]
            .as_array()
            .unwrap()
            .iter()
            .rev()
            .find(|e| e["operation"] == "hook-decision")
            .map(|e| e["rule"].as_str().unwrap_or_default().to_owned())
            .unwrap_or_default();
        (decision, rule)
    };
    for path in [
        ".cursor/hooks.json",
        ".cursor/agents/sdk-contract-reviewer.md",
    ] {
        // A worker that may edit files, but not control paths.
        assert_eq!(
            decide("mechanical-editor", path),
            ("deny".to_owned(), "control-path".to_owned()),
            "{path}"
        );
        // Guard: the roles that maintain control paths keep the edit.
        for role in ["", "main-codegen-architect"] {
            assert_eq!(decide(role, path).0, "allow", "{role:?}: {path}");
        }
    }
    // Guard: a file outside the control paths stays open to the same worker.
    assert_eq!(decide("mechanical-editor", "notes/plain.txt").0, "allow");
    // A commit that changes the folder runs the check of the agent documents.
    let hooks = fs::read_to_string(sdk_root().join(".pre-commit-config.yaml")).unwrap();
    let files = hooks
        .split("- id: agent-docs")
        .nth(1)
        .and_then(|rest| {
            rest.lines()
                .find(|line| line.trim_start().starts_with("files:"))
        })
        .expect("the files pattern of agent-docs");
    assert!(files.contains("|\\.cursor/|"), "{files}");
}

#[test]
fn cursor_self_check_reports_every_hook_of_the_repository_as_registered() {
    let root = sdk_root();
    let out = bash_command()
        .arg(root.join("tools/harness.sh"))
        .arg("self-check")
        .env("HARNESS_CLIENT", "cursor")
        .env_remove("HARNESS_LAUNCHER")
        .env_remove("HARNESS_TASK_JOB_ID")
        .env_remove("HARNESS_CONFIG")
        .current_dir(&root)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report = json_out(&out);
    assert_eq!(report["client"], "cursor", "{report}");
    assert_eq!(
        report["hooks_file"],
        json!({"path": ".cursor/hooks.json", "exists": true, "valid": true})
    );
    let hooks = report["hooks"].as_object().unwrap();
    assert_eq!(hooks.len(), 9, "{report}");
    for (event, state) in hooks {
        assert_eq!(state["configured"], true, "{event}");
    }
    for event in ["preToolUse", "postToolUse", "stop", "subagentStop"] {
        assert!(hooks.contains_key(event), "{event}");
    }
}

/// Run the launcher of `f` with the hook word `word` and `input` on standard input, as `client`.
/// Gives the exit code and the standard output.
#[cfg(unix)]
fn launcher_hook_as(
    f: &LauncherFixture,
    client: Option<&str>,
    word: &str,
    input: &str,
) -> (Option<i32>, String) {
    use std::io::Write;
    let mut command = bash_command();
    command
        .arg(&f.launcher)
        .args(["hook", word])
        .env_remove("HARNESS_BIN")
        .env_remove("HARNESS_STALE_OK")
        .env_remove("HARNESS_AUTO_BOOTSTRAP")
        .env_remove("HARNESS_CONFIG")
        .env_remove("HARNESS_CLIENT");
    if let Some(client) = client {
        command.env("HARNESS_CLIENT", client);
    }
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // A word that reads no input may end before the write: a closed pipe is no failure here.
    let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
    let out = child.wait_with_output().unwrap();
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

/// One Cursor input per hook event with the word of the event's own command.
#[cfg(unix)]
fn cursor_launcher_inputs() -> Vec<(&'static str, String)> {
    let tool = |tool: &str, command: &str| {
        json!({"hook_event_name":"preToolUse","cursor_version":"3.36.16","tool_name":tool,"tool_input":{"command":command,"file_path":"/work/a.c"}}).to_string()
    };
    let event = |name: &str| json!({"hook_event_name":name,"cursor_version":"3.36.16"}).to_string();
    vec![
        ("pre-tool", tool("Write", "")),
        ("pre-tool", tool("Shell", "git status --short")),
        ("pre-tool", tool("Shell", "bash tools/harness.sh bootstrap")),
        ("pre-tool", tool("Read", "")),
        ("pre-tool", tool("Task", "")),
        ("session-start", event("sessionStart")),
        ("prompt-start", event("beforeSubmitPrompt")),
        ("post-edit", event("postToolUse")),
        ("stop", event("stop")),
        ("subagent-start", event("subagentStart")),
        ("subagent-stop", event("subagentStop")),
        ("session-end", event("sessionEnd")),
    ]
}

/// With the binary missing, the one hook command of Cursor answers each event as the command
/// with the word of that event does.
#[cfg(unix)]
#[test]
fn a_missing_binary_answers_the_one_cursor_hook_command_by_the_event_name() {
    let f = LauncherFixture::new();
    fs::remove_file(&f.binary).unwrap();
    let denial = "{\"permission\":\"deny\",\"agent_message\":\"Harness unavailable. Run `bash tools/harness.sh bootstrap` first. Until then only reads and that command are allowed.\"}\n";
    for (index, (word, input)) in cursor_launcher_inputs().into_iter().enumerate() {
        let by_word = launcher_hook_as(&f, Some("cursor"), word, &input);
        // Guard: what the word of the event answers today.
        match index {
            0 | 1 | 4 => assert_eq!(by_word, (Some(0), denial.to_owned()), "{input}"),
            2 | 3 => assert_eq!(by_word, (Some(0), String::new()), "{input}"),
            _ => assert_eq!(by_word.0, Some(0), "{input}"),
        }
        assert_eq!(
            launcher_hook_as(&f, Some("cursor"), "event", &input),
            by_word,
            "{word}: {input}"
        );
    }
    // A name that no word stands for, or no name: silent.
    for input in [
        json!({"hook_event_name":"afterFileEdit","tool_name":"Write"}).to_string(),
        json!({"tool_name":"Write"}).to_string(),
    ] {
        assert_eq!(
            launcher_hook_as(&f, Some("cursor"), "event", &input),
            (Some(0), String::new()),
            "{input}"
        );
    }
    // An input that cannot be read names no event: refused, as the tool call word refuses it.
    assert_eq!(
        launcher_hook_as(&f, Some("cursor"), "event", "{ not json"),
        launcher_hook_as(&f, Some("cursor"), "pre-tool", "{ not json")
    );
    assert_eq!(
        launcher_hook_as(&f, Some("cursor"), "event", "{ not json"),
        (Some(2), String::new())
    );
    // For the other clients the word is silent, whatever the input names.
    let write = cursor_launcher_inputs().remove(0).1;
    for client in [None, Some("claude"), Some("codex")] {
        assert_eq!(
            launcher_hook_as(&f, client, "event", &write),
            (Some(0), String::new()),
            "{client:?}"
        );
    }
}

/// With a binary, the one hook command of Cursor reaches the binary under the word of the event
/// and with the bytes of the input; a stale binary is treated as under that word.
#[cfg(unix)]
#[test]
fn the_one_cursor_hook_command_runs_the_binary_with_the_word_of_the_event_name() {
    let f = LauncherFixture::new();
    // The stand-in binary prints its arguments and then its standard input.
    write_exec(&f.binary, "#!/usr/bin/env bash\nprintf '%s|' \"$@\"\ncat\n");
    let root = fs::canonicalize(f.r.root()).unwrap();
    let ran = |word: &str, input: &str| format!("--root|{}|hook|{word}|{input}", root.display());
    let normal = |answer: (Option<i32>, String)| -> (Option<i32>, String) {
        let seen = fs::canonicalize(f.r.root()).unwrap();
        (
            answer.0,
            answer.1.replace(
                &f.r.root().display().to_string(),
                &seen.display().to_string(),
            ),
        )
    };
    for (word, input) in cursor_launcher_inputs() {
        // A line end after the input and one inside it reach the binary unchanged.
        let input = format!("{input}\n\n");
        let by_word = normal(launcher_hook_as(&f, Some("cursor"), word, &input));
        assert_eq!(by_word, (Some(0), ran(word, &input)), "{word}");
        assert_eq!(
            normal(launcher_hook_as(&f, Some("cursor"), "event", &input)),
            by_word,
            "{word}"
        );
    }
    // A name that no word stands for is left to the binary, under the word `event`.
    let unknown = json!({"hook_event_name":"afterFileEdit"}).to_string();
    assert_eq!(
        normal(launcher_hook_as(&f, Some("cursor"), "event", &unknown)),
        (Some(0), ran("event", &unknown))
    );
    // The other clients: silent, and the binary is not started.
    for client in [None, Some("claude"), Some("codex")] {
        assert_eq!(
            launcher_hook_as(&f, client, "event", &unknown),
            (Some(0), String::new()),
            "{client:?}"
        );
    }
    // Stale binary: the stop notice, silence for the subagent events, the binary for the others.
    fs::write(&f.top, "fn main() { /* changed */ }\n").unwrap();
    for (word, input) in cursor_launcher_inputs() {
        let by_word = normal(launcher_hook_as(&f, Some("cursor"), word, &input));
        match word {
            "stop" => assert!(by_word.1.contains("Harness binary is stale"), "{by_word:?}"),
            "subagent-start" | "subagent-stop" => {
                assert_eq!(by_word, (Some(0), String::new()), "{word}");
            }
            _ => assert_eq!(by_word, (Some(0), ran(word, &input)), "{word}"),
        }
        assert_eq!(
            normal(launcher_hook_as(&f, Some("cursor"), "event", &input)),
            by_word,
            "{word}"
        );
    }
}
