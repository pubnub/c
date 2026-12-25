//! Executable contracts for the registry, command plans and native report handling.
use harness_adapters::{capabilities, drift, plan, reports, Request};
use serde_json::{json, Value};
fn request(adapter: &str, operation: &str, options: Value) -> Request {
    serde_json::from_value(json!({"adapter":adapter,"operation":operation,"options":options}))
        .unwrap()
}
#[test]
fn every_advertised_operation_has_an_executable_plan() {
    let dir = tempfile::tempdir().unwrap();
    let caps = capabilities();
    assert_eq!(caps["operations"].as_array().unwrap().len(), 52);
    // csharp lint reads its required config (given as "example" below) while planning.
    std::fs::write(
        dir.path().join("example"),
        r#"{"projects":[{"path":"example.csproj"}],"critical":{"CS4014":""}}"#,
    )
    .unwrap();
    for op in caps["operations"].as_array().unwrap() {
        let mut opts = serde_json::Map::new();
        for k in op["options_schema"]["required"].as_array().unwrap() {
            let k = k.as_str().unwrap();
            opts.insert(
                k.into(),
                match k {
                    "files" | "paths" | "projects" => json!(["tests/example.c"]),
                    "destination" => json!("platform=macOS"),
                    _ => json!("example"),
                },
            );
        }
        if op["adapter"] == "go" && op["operation"] == "lint" {
            // go lint plans the repository's library packages, so the sample tree needs one.
            std::fs::write(dir.path().join("sample.go"), "package sample\n").unwrap();
        }
        if op["adapter"] == "php" && op["operation"] == "lint" {
            // php lint takes paths or base; the sample uses paths.
            opts.insert("paths".into(), json!(["tests/example.php"]));
        }
        let r = request(
            op["adapter"].as_str().unwrap(),
            op["operation"].as_str().unwrap(),
            Value::Object(opts),
        );
        let stages =
            plan(dir.path(), &r).unwrap_or_else(|e| panic!("{} {}: {e}", r.adapter, r.operation));
        assert!(!stages.is_empty());
        assert!(stages.iter().all(|s| !s.argv.is_empty()));
    }
}
#[test]
fn unknown_missing_and_wrong_type_options_are_rejected() {
    let d = tempfile::tempdir().unwrap();
    for r in [
        request("python", "unknown", json!({})),
        request("c", "build", json!({})),
        request("rust", "format", json!({"filter":"x"})),
        request("python", "lint", json!({"paths":[]})),
        request("python", "lint", json!({"paths":"src"})),
        request("ruby", "lint", json!({"paths":["--fix"]})),
        request("c", "build", json!({"build":"../elsewhere"})),
    ] {
        assert!(plan(d.path(), &r).is_err());
    }
}
#[test]
fn frameworks_generate_native_reports_and_no_shell() {
    let d = tempfile::tempdir().unwrap();
    for (adapter, operation, options, format) in [
        ("c", "test", json!({"build":"build/a"}), "junit"),
        ("python", "test-pytest", json!({"paths":["tests"]}), "junit"),
        (
            "python",
            "test-unittest",
            json!({"start":"tests"}),
            "unittest",
        ),
        ("rust", "test", json!({}), "cargo-test"),
        ("ruby", "test-rspec", json!({"paths":["spec"]}), "rspec"),
        (
            "ruby",
            "test-minitest",
            json!({"files":["test/test_one.rb"]}),
            "minitest",
        ),
        (
            "objective-c",
            "test",
            json!({"scheme":"App","destination":"platform=macOS"}),
            "xctest",
        ),
    ] {
        let p = plan(d.path(), &request(adapter, operation, options)).unwrap();
        assert_eq!(p.last().unwrap().report.as_ref().unwrap().format, format);
        assert!(p
            .iter()
            .all(|s| !["sh", "bash", "cmd"].contains(&s.argv[0].as_str())));
    }
}
#[test]
fn selected_patterns_are_single_argv_and_mutation_is_not_implicit() {
    let d = tempfile::tempdir().unwrap();
    let p = plan(
        d.path(),
        &request(
            "python",
            "test-pytest",
            json!({"paths":["tests"],"filter":"x or y; echo BAD"}),
        ),
    )
    .unwrap();
    assert!(p[0].argv.contains(&"x or y; echo BAD".into()));
    for (a, o, v) in [
        ("python", "format", json!({"paths":["src"]})),
        ("rust", "format", json!({})),
        ("ruby", "format", json!({"paths":["lib"]})),
    ] {
        let p = plan(d.path(), &request(a, o, v)).unwrap();
        assert!(p.iter().all(|s| !s
            .argv
            .iter()
            .any(|x| x == "--fix" || x == "-A" || x == "--autocorrect")));
    }
}
#[test]
fn rust_test_output_is_not_compiler_json() {
    assert!(reports::parse(
        "cargo-test",
        r#"{"reason":"build-finished","success":true}"#
    )
    .is_err());
    let s=reports::parse("cargo-test","test result: ok. 2 passed; 0 failed; 1 ignored; 0 measured;\ntest result: ok. 3 passed; 0 failed; 0 ignored; 0 measured;\n").unwrap();
    assert_eq!(s.total, 6);
    assert!(s.successful());
}
#[test]
fn all_test_frameworks_reject_zero_and_skipped_only() {
    for (format, zero, skipped) in [
        (
            "rspec",
            r#"{"summary":{"example_count":0,"failure_count":0,"pending_count":0}}"#,
            r#"{"summary":{"example_count":2,"failure_count":0,"pending_count":2}}"#,
        ),
        (
            "xctest",
            r#"{"totalTestCount":0,"passedTests":0,"failedTests":0,"skippedTests":0}"#,
            r#"{"totalTestCount":1,"passedTests":0,"failedTests":0,"skippedTests":1}"#,
        ),
        (
            "cargo-test",
            "test result: ok. 0 passed; 0 failed; 0 ignored;",
            "test result: ok. 0 passed; 0 failed; 2 ignored;",
        ),
        (
            "minitest",
            "0 runs, 0 assertions, 0 failures, 0 errors, 0 skips",
            "1 runs, 0 assertions, 0 failures, 0 errors, 1 skips",
        ),
        (
            "unittest",
            "Ran 0 tests in 0.0s\nOK\n",
            "Ran 1 test in 0.1s\nOK (skipped=1)\n",
        ),
    ] {
        for text in [zero, skipped] {
            assert!(
                !reports::parse(format, text).unwrap().successful(),
                "{format}"
            );
        }
    }
}
#[test]
fn native_failure_malformed_and_inconsistent_summaries_never_pass() {
    for (f, t) in [
        ("rspec", "{}"),
        (
            "xctest",
            r#"{"totalTestCount":1,"passedTests":1,"failedTests":1,"skippedTests":0}"#,
        ),
        ("unittest", "Ran 1 test in 0.0s\nFAILED (errors=1)"),
        ("minitest", "nothing"),
        (
            "rspec",
            r#"{"summary":{"example_count":1,"failure_count":0,"pending_count":0,"errors_outside_of_examples_count":1}}"#,
        ),
    ] {
        assert!(reports::parse(f, t)
            .map(|s| !s.successful())
            .unwrap_or(true));
    }
}
#[test]
fn junit_uses_cases_not_claimed_suite_totals() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("tests.xml");
    std::fs::write(
        &p,
        "<testsuite tests='999'><testcase name='one'/></testsuite>",
    )
    .unwrap();
    assert_eq!(reports::junit(&p).unwrap().total, 1);
    std::fs::write(&p, "<testsuite tests='999'/>").unwrap();
    assert!(!reports::junit(&p).unwrap().successful());
    std::fs::write(&p, "<testsuite><testcase><failure/></testcase></testsuite>").unwrap();
    assert!(!reports::junit(&p).unwrap().successful());
}
#[test]
fn junit_suite_errors_keep_counts_and_never_pass() {
    // phpunit shape: testcase <error> children match the suite `errors` count. Counts are kept.
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("tests.xml");
    std::fs::write(
        &p,
        "<testsuite tests='3' errors='1'><testcase name='a'/><testcase name='b'/><testcase name='c'><error/></testcase></testsuite>",
    )
    .unwrap();
    let s = reports::junit(&p).unwrap();
    assert_eq!((s.total, s.failed, s.passed, s.skipped), (3, 1, 2, 0));
    assert!(!s.successful());
    // Suite-only errors with no testcase evidence are added as failed cases, not dropped.
    std::fs::write(&p, "<testsuite errors='2'><testcase name='a'/></testsuite>").unwrap();
    let extra = reports::junit(&p).unwrap();
    assert_eq!((extra.total, extra.failed, extra.passed), (3, 2, 1));
    assert!(!extra.successful());
}
#[test]
fn objective_c_analyzer_does_not_silently_analyze_a_cached_build() {
    let d = tempfile::tempdir().unwrap();
    let s = plan(
        d.path(),
        &request(
            "objective-c",
            "analyze",
            json!({"scheme":"SDK","destination":"platform=macOS"}),
        ),
    )
    .unwrap();
    assert_eq!(s[0].argv[0], "scan-build");
    assert!(s[0].argv.contains(&"--status-bugs".into()));
    assert!(s[0].argv.contains(&"clean".into()));
    assert_eq!(s[0].platform.as_deref(), Some("macos"));
}

#[test]
fn rust_lock_features_target_and_test_options_map_to_cargo_flags() {
    let d = tempfile::tempdir().unwrap();
    let default = plan(d.path(), &request("rust", "build", json!({}))).unwrap();
    assert!(default[0].argv.contains(&"--locked".into()));
    let s = plan(
        d.path(),
        &request(
            "rust",
            "test",
            json!({"locked":"false","no_default_features":"true","target":"thumbv7m-none-eabi","test":"contract_test"}),
        ),
    )
    .unwrap();
    assert!(!s[0].argv.contains(&"--locked".into()));
    assert!(s[0].argv.contains(&"--no-default-features".into()));
    assert!(s[0]
        .argv
        .windows(2)
        .any(|w| w == ["--target", "thumbv7m-none-eabi"]));
    assert!(s[0]
        .argv
        .windows(2)
        .any(|w| w == ["--test", "contract_test"]));
}

#[test]
fn rust_switches_and_targets_reject_ambiguous_values() {
    let d = tempfile::tempdir().unwrap();
    assert!(plan(d.path(), &request("rust", "build", json!({"locked":"yes"}))).is_err());
    assert!(plan(
        d.path(),
        &request("rust", "build", json!({"target":"--evil"}))
    )
    .is_err());
    assert!(plan(d.path(), &request("rust", "test", json!({"test":"-x"}))).is_err());
}

#[test]
fn objective_c_analyzer_selects_xcodebuild_analyze_without_scan_build() {
    let d = tempfile::tempdir().unwrap();
    let s = plan(
        d.path(),
        &request(
            "objective-c",
            "analyze",
            json!({"scheme":"SDK","destination":"platform=macOS","analyzer":"xcodebuild","project":"Framework/PubNub Framework.xcodeproj"}),
        ),
    )
    .unwrap();
    assert_eq!(s[0].argv[0], "xcodebuild");
    assert!(s[0].argv.contains(&"analyze".into()));
    assert!(!s[0].argv.contains(&"scan-build".into()));
    assert!(plan(
        d.path(),
        &request(
            "objective-c",
            "analyze",
            json!({"scheme":"SDK","destination":"platform=macOS","analyzer":"clang"})
        ),
    )
    .is_err());
}

#[test]
fn pytest_ignore_option_excludes_manual_tests_and_rejects_dash_or_escape() {
    let d = tempfile::tempdir().unwrap();
    let s = plan(
        d.path(),
        &request(
            "python",
            "test-pytest",
            json!({"paths":["tests"],"ignore":"tests/manual"}),
        ),
    )
    .unwrap();
    assert!(s[0].argv.contains(&"--ignore=tests/manual".into()));
    assert!(plan(
        d.path(),
        &request(
            "python",
            "test-pytest",
            json!({"paths":["tests"],"ignore":"--x"})
        )
    )
    .is_err());
    assert!(plan(
        d.path(),
        &request(
            "python",
            "test-pytest",
            json!({"paths":["tests"],"ignore":"../x"})
        )
    )
    .is_err());
}

fn drift_repo(ci: &str) -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(d.path().join(".github/workflows")).unwrap();
    std::fs::write(d.path().join(".github/workflows/run-tests.yml"), ci).unwrap();
    d
}

fn rust_test_mapping(allowed_extra: Value) -> Vec<harness_core::model::CommandMapping> {
    serde_json::from_value(json!([{
        "id": "rust-test",
        "adapter": "rust",
        "operation": "test",
        "options": {"locked": "false", "features": "full"},
        "source": ".github/workflows/run-tests.yml",
        "expect": "cargo test --features=\"full\"",
        "allowed_extra": allowed_extra
    }]))
    .unwrap()
}

#[test]
fn command_drift_matches_mirrored_ci_and_reports_changes() {
    let ci = "jobs:\n  test:\n    steps:\n      - name: test\n        run: |\n          cargo test --features=\"full\"\n";
    let d = drift_repo(ci);
    let report = drift::check(
        d.path(),
        &rust_test_mapping(json!(["--workspace", "--color"])),
    );
    assert_eq!(report["checked"], 1, "{report}");
    assert_eq!(report["drift"], 0, "{report}");
    let gone =
        drift_repo("jobs:\n  test:\n    steps:\n      - run: cargo test --features=\"default\"\n");
    let report = drift::check(
        gone.path(),
        &rust_test_mapping(json!(["--workspace", "--color"])),
    );
    assert_eq!(report["results"][0]["status"], "drift", "{report}");
}

#[test]
fn command_drift_flags_unlisted_extra_flags_and_blocks_missing_sources() {
    let ci = "jobs:\n  test:\n    steps:\n      - run: cargo test --features=\"full\"\n";
    let d = drift_repo(ci);
    let report = drift::check(d.path(), &rust_test_mapping(json!([])));
    assert_eq!(report["results"][0]["status"], "drift", "{report}");
    let empty = tempfile::tempdir().unwrap();
    let report = drift::check(
        empty.path(),
        &rust_test_mapping(json!(["--workspace", "--color"])),
    );
    assert_eq!(report["results"][0]["status"], "blocked", "{report}");
    assert_eq!(drift::check(d.path(), &[])["checked"], 0);
}

fn ci_repo(files: &[(&str, &str)]) -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(d.path().join(".github/workflows")).unwrap();
    for (name, text) in files {
        std::fs::write(d.path().join(".github/workflows").join(name), text).unwrap();
    }
    d
}

fn mappings(value: Value) -> Vec<harness_core::model::CommandMapping> {
    serde_json::from_value(value).unwrap()
}

#[test]
fn pubnub_rust_mappings_match_recorded_ci_runs() {
    let d = ci_repo(&[
        (
            "run-tests.yml",
            include_str!("fixtures/pubnub-ci/rust-run-tests.yml"),
        ),
        (
            "run-validations.yml",
            include_str!("fixtures/pubnub-ci/rust-run-validations.yml"),
        ),
    ]);
    let m = mappings(json!([
        {"id":"rust-test","adapter":"rust","operation":"test","options":{"locked":"false","features":"full"},
         "source":".github/workflows/run-tests.yml","expect":"cargo test --features=\"full\"",
         "allowed_extra":["--workspace","--color"],"note":"pubnub/rust: no Cargo.lock; CI has no --workspace or --color"},
        {"id":"rust-lint","adapter":"rust","operation":"lint","options":{"locked":"false","features":"full"},
         "source":".github/workflows/run-validations.yml",
         "expect":"cargo clippy --workspace --all-targets --features=\"full\" -- -D warnings"},
        {"id":"rust-format","adapter":"rust","operation":"format","options":{},
         "source":".github/workflows/run-validations.yml","expect":"cargo fmt --check --verbose --all",
         "allowed_missing":["--verbose"],"note":"CI prints verbose output; the adapter does not"}
    ]));
    let report = drift::check(d.path(), &m);
    assert_eq!(report["drift"], 0, "{report}");
}

#[test]
fn pubnub_ruby_and_python_mappings_match_recorded_ci_runs() {
    let ruby = ci_repo(&[
        (
            "run-tests.yml",
            include_str!("fixtures/pubnub-ci/ruby-run-tests.yml"),
        ),
        (
            "run-validations.yml",
            include_str!("fixtures/pubnub-ci/ruby-run-validations.yml"),
        ),
    ]);
    let m = mappings(json!([
        {"id":"ruby-test","adapter":"ruby","operation":"test-rspec","options":{"paths":["spec"]},
         "source":".github/workflows/run-tests.yml","expect":"bundle exec rspec",
         "allowed_extra":["--format","--out"]},
        {"id":"ruby-lint","adapter":"ruby","operation":"lint","options":{},
         "source":".github/workflows/run-validations.yml","expect":"bundle exec rubocop",
         "allowed_extra":["--format"]}
    ]));
    let report = drift::check(ruby.path(), &m);
    assert_eq!(report["drift"], 0, "{report}");
    let python = ci_repo(&[(
        "run-validations.yml",
        include_str!("fixtures/pubnub-ci/python-run-validations.yml"),
    )]);
    let m = mappings(json!([
        {"id":"python-lint","adapter":"python","operation":"lint","options":{},
         "source":".github/workflows/run-validations.yml","expect":"ruff check ."}
    ]));
    let report = drift::check(python.path(), &m);
    assert_eq!(report["drift"], 0, "{report}");
}

#[test]
fn ci_change_that_drops_a_planned_feature_is_reported_as_drift() {
    let d = ci_repo(&[(
        "run-validations.yml",
        "jobs:\n  lint:\n    steps:\n      - run: cargo clippy --workspace --all-targets -- -D warnings\n",
    )]);
    let m = mappings(json!([
        {"id":"rust-lint","adapter":"rust","operation":"lint","options":{"locked":"false","features":"full"},
         "source":".github/workflows/run-validations.yml",
         "expect":"cargo clippy --workspace --all-targets --features=\"full\" -- -D warnings"}
    ]));
    let report = drift::check(d.path(), &m);
    assert_eq!(report["results"][0]["status"], "drift", "{report}");
}

#[test]
fn shipped_placeholder_templates_load_and_report_blocked_until_filled() {
    let templates = [
        include_str!("../../../templates/command-mapping/rust.json"),
        include_str!("../../../templates/command-mapping/python.json"),
        include_str!("../../../templates/command-mapping/ruby.json"),
        include_str!("../../../templates/command-mapping/objective-c.json"),
    ];
    let empty = tempfile::tempdir().unwrap();
    for text in templates {
        let doc: Value = serde_json::from_str(text).unwrap();
        let m: Vec<harness_core::model::CommandMapping> =
            serde_json::from_value(doc["command_mapping"].clone()).unwrap();
        let report = drift::check(empty.path(), &m);
        assert_eq!(report["checked"], m.len() as u64, "{report}");
        assert_eq!(report["drift"], m.len() as u64, "{report}");
        assert!(report["results"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["status"] == "blocked"));
    }
}

#[test]
fn swift_operations_plan_swiftlint_swift_format_and_spm_without_mutation() {
    let d = tempfile::tempdir().unwrap();
    let lint = plan(
        d.path(),
        &request("objective-c", "lint-swiftlint", json!({})),
    )
    .unwrap();
    assert_eq!(lint[0].argv, ["swiftlint", "lint", "--strict", "--quiet"]);
    let fmt = plan(
        d.path(),
        &request("objective-c", "format-swift", json!({"paths": ["Sources"]})),
    )
    .unwrap();
    assert_eq!(fmt[0].argv[..2], ["swift-format", "lint"]);
    assert!(!fmt[0].argv.contains(&"--in-place".into()));
    let spm = plan(
        d.path(),
        &request(
            "objective-c",
            "test-spm",
            json!({"package_path": "Pkg", "filter": "PubNubTests"}),
        ),
    )
    .unwrap();
    assert_eq!(
        spm[0].argv,
        [
            "swift",
            "test",
            "--package-path",
            "Pkg",
            "--filter",
            "PubNubTests"
        ]
    );
    assert_eq!(spm[0].report.as_ref().unwrap().format, "xctest-summary");
    assert!(plan(
        d.path(),
        &request("objective-c", "test-spm", json!({"package_path": "/etc"}))
    )
    .is_err());
    assert!(plan(
        d.path(),
        &request("objective-c", "test-spm", json!({"filter": "-x"}))
    )
    .is_err());
}

#[test]
fn xctest_summary_counts_the_last_bundle_and_rejects_zero_tests() {
    let text = "Test Suite 'PubNubTests' passed\n\tExecuted 3 tests, with 0 failures (0 unexpected) in 0.1 (0.2) seconds\nTest Suite 'All tests' passed\n\tExecuted 401 tests, with 0 failures (0 unexpected) in 178.845 (179.181) seconds\n";
    let s = reports::parse("xctest-summary", text).unwrap();
    assert_eq!((s.total, s.passed, s.failed), (401, 401, 0));
    assert!(s.successful());
    let zero = reports::parse(
        "xctest-summary",
        "Executed 0 tests, with 0 failures (0 unexpected)\n",
    )
    .unwrap();
    assert!(!zero.successful());
    assert!(reports::parse("xctest-summary", "build failed\n").is_err());
}

#[test]
fn ruby_and_python_lint_without_paths_run_the_native_default_target() {
    let d = tempfile::tempdir().unwrap();
    let ruff = plan(d.path(), &request("python", "lint", json!({}))).unwrap();
    assert_eq!(ruff[0].argv, ["ruff", "check"]);
    let rubocop = plan(d.path(), &request("ruby", "lint", json!({}))).unwrap();
    assert_eq!(
        rubocop[0].argv,
        ["bundle", "exec", "rubocop", "--format", "simple"]
    );
    let explicit = plan(
        d.path(),
        &request("python", "lint", json!({"paths": ["pubnub"]})),
    )
    .unwrap();
    assert_eq!(explicit[0].argv, ["ruff", "check", "--", "pubnub"]);
}

#[test]
fn xctest_summary_reads_skipped_before_failures_as_printed_by_swiftpm() {
    // Recorded from `swift test` in pubnub/swift (PubNub SDK public checkout), 2026-11-24.
    let text = "\t Executed 927 tests, with 1 test skipped and 892 failures (60 unexpected) in 37.100 (37.180) seconds\n";
    let s = reports::parse("xctest-summary", text).unwrap();
    assert_eq!((s.total, s.skipped, s.failed, s.passed), (927, 1, 892, 34));
    assert!(!s.successful());
}

fn counts(s: &reports::TestSummary) -> (u64, u64, u64, u64) {
    (s.total, s.passed, s.failed, s.skipped)
}

#[test]
fn b5_parsers_read_recorded_and_documented_fixtures_exactly() {
    let go = reports::parse(
        "go-test-json",
        include_str!("fixtures/reports/go-test-json.jsonl"),
    )
    .unwrap();
    assert_eq!(counts(&go), (3, 1, 1, 1));
    let dart = reports::parse(
        "dart-json",
        include_str!("fixtures/reports/dart-test.jsonl"),
    )
    .unwrap();
    assert_eq!(counts(&dart), (3, 1, 1, 1));
    let mocha = reports::parse("mocha-json", include_str!("fixtures/reports/mocha.json")).unwrap();
    assert_eq!(counts(&mocha), (3, 1, 1, 1));
    let trx = reports::parse("trx", include_str!("fixtures/reports/trx.trx")).unwrap();
    assert_eq!(counts(&trx), (3, 1, 1, 1));
    let dir =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/reports/junit-dir");
    let junit = reports::junit_directory(&dir).unwrap();
    assert_eq!(counts(&junit), (3, 1, 1, 1));
}

#[test]
fn b5_parsers_block_empty_unfinished_and_inconsistent_reports() {
    assert!(reports::parse("go-test-json", "").is_err());
    let package_only = "{\"Action\":\"fail\",\"Package\":\"fixture\"}\n";
    assert!(reports::parse("go-test-json", package_only).is_err());
    let no_done =
        "{\"type\":\"testDone\",\"result\":\"success\",\"skipped\":false,\"hidden\":false}\n";
    assert!(reports::parse("dart-json", no_done).is_err());
    // Stats without the per-test arrays cannot be checked, so they are blocked.
    assert!(reports::parse(
        "mocha-json",
        "{\"stats\":{\"tests\":2,\"passes\":2,\"failures\":0,\"pending\":0}}"
    )
    .is_err());
    // Stats that disagree with the arrays are blocked.
    assert!(reports::parse(
        "mocha-json",
        "{\"stats\":{\"tests\":3,\"passes\":2,\"failures\":0,\"pending\":0},\"passes\":[{},{}],\"failures\":[],\"pending\":[]}"
    )
    .is_err());
    // Hook failures count as failures even though stats.tests does not include them.
    let hook = reports::parse(
        "mocha-json",
        "{\"stats\":{\"tests\":1,\"passes\":1,\"failures\":1,\"pending\":0},\"passes\":[{}],\"failures\":[{}],\"pending\":[]}",
    )
    .unwrap();
    assert_eq!(counts(&hook), (2, 1, 1, 0));
    let trx_bad =
        "<ResultSummary><Counters total=\"2\" passed=\"2\" failed=\"1\" /></ResultSummary>";
    assert!(reports::parse("trx", trx_bad).is_err());
    let empty_dir = tempfile::tempdir().unwrap();
    assert!(reports::junit_directory(empty_dir.path()).is_err());
    assert!(reports::parse("unknown-format", "x").is_err());
}

#[test]
fn go_test_and_vet_plan_direct_argv_with_cache_disabled() {
    let d = tempfile::tempdir().unwrap();
    let test = plan(
        d.path(),
        &request("go", "test", json!({"filter": "TestPublish"})),
    )
    .unwrap();
    assert_eq!(
        test[0].argv,
        [
            "go",
            "test",
            "-json",
            "-count=1",
            "-run",
            "TestPublish",
            "./..."
        ]
    );
    assert_eq!(test[0].report.as_ref().unwrap().format, "go-test-json");
    let vet = plan(
        d.path(),
        &request("go", "lint", json!({"packages": ["./pubnub/..."]})),
    )
    .unwrap();
    assert_eq!(
        vet[0].argv,
        [
            "go",
            "vet",
            "-overlay",
            "{run}/go-vet-overlay.json",
            "./pubnub/..."
        ]
    );
    assert!(plan(
        d.path(),
        &request("go", "test", json!({"packages": ["-exec"]}))
    )
    .is_err());
    assert!(plan(d.path(), &request("go", "test", json!({"filter": "-x"}))).is_err());
}

#[test]
fn dart_test_analyze_and_format_plan_direct_argv_with_exit_on_change() {
    let d = tempfile::tempdir().unwrap();
    let test = plan(
        d.path(),
        &request("dart", "test", json!({"filter": "passes"})),
    )
    .unwrap();
    assert_eq!(
        test[0].argv,
        ["dart", "test", "--reporter", "json", "--name", "passes"]
    );
    assert_eq!(test[0].report.as_ref().unwrap().format, "dart-json");
    let lint = plan(d.path(), &request("dart", "lint", json!({}))).unwrap();
    assert_eq!(lint[0].argv, ["dart", "analyze", "--fatal-warnings"]);
    let fmt = plan(
        d.path(),
        &request("dart", "format", json!({"paths": ["lib"]})),
    )
    .unwrap();
    assert_eq!(
        fmt[0].argv,
        [
            "dart",
            "format",
            "-o",
            "none",
            "--set-exit-if-changed",
            "lib"
        ]
    );
    assert!(plan(d.path(), &request("dart", "format", json!({}))).is_err());
}

#[test]
fn php_operations_plan_junit_phpunit_phpcs_and_phpstan_and_require_paths() {
    let d = tempfile::tempdir().unwrap();
    let test = plan(
        d.path(),
        &request(
            "php",
            "test",
            json!({"paths": ["tests"], "filter": "testAdds"}),
        ),
    )
    .unwrap();
    assert_eq!(
        test[0].argv,
        [
            "phpunit",
            "--log-junit",
            "{run}/tests.xml",
            "--filter",
            "testAdds",
            "tests"
        ]
    );
    assert_eq!(test[0].report.as_ref().unwrap().format, "junit");
    let lint = plan(d.path(), &request("php", "lint", json!({"paths": ["src"]}))).unwrap();
    assert_eq!(lint[0].argv, ["phpcs", "--standard=PSR12", "src"]);
    let analyze = plan(
        d.path(),
        &request("php", "analyze", json!({"paths": ["src"]})),
    )
    .unwrap();
    assert_eq!(
        analyze[0].argv,
        [
            "phpstan",
            "analyse",
            "--no-progress",
            "--memory-limit",
            "512M",
            "src"
        ]
    );
    assert!(plan(d.path(), &request("php", "test", json!({}))).is_err());
    assert!(plan(d.path(), &request("php", "lint", json!({}))).is_err());
}

#[test]
fn javascript_mocha_and_eslint_plan_repository_config_and_ci_glob() {
    let d = tempfile::tempdir().unwrap();
    let test = plan(
        d.path(),
        &request("javascript", "test", json!({"filter": "publish"})),
    )
    .unwrap();
    assert_eq!(
        test[0].argv,
        ["mocha", "--reporter", "json", "--grep", "publish"]
    );
    assert_eq!(test[0].report.as_ref().unwrap().format, "mocha-json");
    let lint = plan(
        d.path(),
        &request("javascript", "lint", json!({"config": ".eslintrc.cjs"})),
    )
    .unwrap();
    assert_eq!(
        lint[0].argv,
        ["eslint", "--config", ".eslintrc.cjs", "src/**/*"]
    );
    assert!(plan(
        d.path(),
        &request("javascript", "lint", json!({"config": "/etc/x"}))
    )
    .is_err());
    assert!(plan(
        d.path(),
        &request("javascript", "test", json!({"filter": "-x"}))
    )
    .is_err());
}

#[test]
fn csharp_test_plans_trx_into_the_run_directory_with_a_fixed_name() {
    let d = tempfile::tempdir().unwrap();
    let s = plan(
        d.path(),
        &request(
            "csharp",
            "test",
            json!({"project": "tests/Fixture.csproj", "filter": "FullyQualifiedName~Adds"}),
        ),
    )
    .unwrap();
    assert_eq!(
        s[0].argv,
        [
            "dotnet",
            "test",
            "tests/Fixture.csproj",
            "--results-directory",
            "{run}",
            "--logger",
            "trx;LogFileName=tests.trx",
            "--filter",
            "FullyQualifiedName~Adds"
        ]
    );
    assert_eq!(s[0].report.as_ref().unwrap().format, "trx");
    assert!(plan(d.path(), &request("csharp", "test", json!({}))).is_err());
    assert!(plan(
        d.path(),
        &request("csharp", "test", json!({"project": "../x.csproj"}))
    )
    .is_err());
}

#[test]
fn trx_from_real_dotnet_run_counts_outcomes_despite_inconsistent_summary_counters() {
    // Recorded from `dotnet test` (xUnit, one skipped test) on 2026-11-24: summary counters say
    // notExecuted=0 while a test is NotExecuted, so the per-test outcomes are the source of truth.
    let s = reports::parse("trx", include_str!("fixtures/reports/xunit-dotnet.trx")).unwrap();
    assert_eq!(counts(&s), (3, 1, 1, 1));
}

#[test]
fn kotlin_lint_runs_the_ci_gradle_task_set_with_continue() {
    let d = tempfile::tempdir().unwrap();
    let s = plan(d.path(), &request("kotlin", "lint", json!({}))).unwrap();
    assert_eq!(
        s[0].argv,
        [
            "./gradlew",
            "ktlintCheck",
            "detekt",
            "checkstyleMain",
            "spotbugsMain",
            "--continue"
        ]
    );
    let p = plan(
        d.path(),
        &request("kotlin", "lint", json!({"project": "sdk"})),
    )
    .unwrap();
    assert_eq!(p[0].argv[..3], ["./gradlew", "-p", "sdk"]);
}

#[test]
fn kotlin_test_reads_repository_results_with_rerun_and_no_run_copy() {
    let d = tempfile::tempdir().unwrap();
    let s = plan(
        d.path(),
        &request("kotlin", "test", json!({"project": "sdk"})),
    )
    .unwrap();
    assert_eq!(s[0].argv, ["./gradlew", "-p", "sdk", "test", "--rerun"]);
    let report = s[0].report.as_ref().unwrap();
    assert_eq!(report.format, "repo-junit-directory");
    assert_eq!(report.path, "sdk/build/test-results/test");
    let explicit = plan(
        d.path(),
        &request(
            "kotlin",
            "test",
            json!({"results": "lib/build/test-results/test"}),
        ),
    )
    .unwrap();
    assert_eq!(
        explicit[0].report.as_ref().unwrap().path,
        "lib/build/test-results/test"
    );
    assert!(plan(
        d.path(),
        &request("kotlin", "test", json!({"results": "../outside"}))
    )
    .is_err());
}

#[test]
fn ruby_and_kotlin_cucumber_plan_the_ci_profiles_with_junit_reports() {
    let d = tempfile::tempdir().unwrap();
    let ruby = plan(
        d.path(),
        &request("ruby", "cucumber", json!({"features": "/specs/features"})),
    )
    .unwrap();
    assert_eq!(
        ruby[0].argv,
        [
            "bundle",
            "exec",
            "cucumber",
            "/specs/features",
            "-p",
            "mock",
            "-p",
            "run_main",
            "-f",
            "junit",
            "--out",
            "{run}/cucumber"
        ]
    );
    let report = ruby[0].report.as_ref().unwrap();
    assert_eq!(
        (report.format.as_str(), report.path.as_str()),
        ("junit-directory", "cucumber")
    );
    let prod = plan(
        d.path(),
        &request(
            "ruby",
            "cucumber",
            json!({"features": "/specs", "profile": "prod"}),
        ),
    )
    .unwrap();
    assert_eq!(prod[0].argv[5], "prod");
    assert!(plan(
        d.path(),
        &request(
            "ruby",
            "cucumber",
            json!({"features": "/specs", "profile": "beta"})
        )
    )
    .is_err());
    assert!(plan(
        d.path(),
        &request("ruby", "cucumber", json!({"features": "--tags=@x"}))
    )
    .is_err());
    assert!(plan(d.path(), &request("ruby", "cucumber", json!({}))).is_err());
    let kotlin = plan(
        d.path(),
        &request(
            "kotlin",
            "cucumber",
            json!({"features": "/specs/features/", "project": "pubnub-kotlin/pubnub-kotlin-impl"}),
        ),
    )
    .unwrap();
    assert_eq!(
        kotlin[0].argv,
        [
            "./gradlew",
            "-p",
            "pubnub-kotlin/pubnub-kotlin-impl",
            "cucumber",
            "--tests",
            "RunMainCucumberTest",
            "-Dcucumber.features=/specs/features/",
            "-i"
        ]
    );
    let kreport = kotlin[0].report.as_ref().unwrap();
    assert_eq!(kreport.format, "repo-junit-directory");
    assert_eq!(
        kreport.path,
        "pubnub-kotlin/pubnub-kotlin-impl/build/test-results/cucumber"
    );
    assert!(plan(
        d.path(),
        &request("kotlin", "cucumber", json!({"features": "/specs"}))
    )
    .is_err());
}
#[test]
fn go_vet_uses_ci_package_selection_and_blanks_every_test_file() {
    // Mirrors pubnub/go run-vet.yml: library packages only, every _test.go overlaid as empty.
    let d = tempfile::tempdir().unwrap();
    let root = d.path();
    for (path, body) in [
        ("main.go", "package p\n"),
        ("main_test.go", "package p\n"),
        ("crypto/c.go", "package crypto\n"),
        ("crypto/c_test.go", "package crypto\n"),
        ("examples/ex/e.go", "package ex\n"),
        ("tests/e2e/t.go", "package e2e\n"),
        ("tests/e2e/t_test.go", "package e2e\n"),
        ("vendor/v/v.go", "package v\n"),
        ("testdata/x.go", "package x\n"),
    ] {
        std::fs::create_dir_all(root.join(path).parent().unwrap()).unwrap();
        std::fs::write(root.join(path), body).unwrap();
    }
    let s = plan(root, &request("go", "lint", json!({}))).unwrap();
    assert_eq!(
        s[0].argv,
        [
            "go",
            "vet",
            "-overlay",
            "{run}/go-vet-overlay.json",
            "./",
            "./crypto"
        ]
    );
    let overlay = s[0].overlay.as_ref().unwrap();
    assert_eq!(overlay.file, "go-vet-overlay.json");
    assert_eq!(overlay.replace.len(), 3, "{:?}", overlay.replace);
    assert!(overlay.replace.iter().all(|f| f.ends_with("_test.go")));
    let explicit = plan(
        root,
        &request("go", "lint", json!({"packages": ["./crypto"]})),
    )
    .unwrap();
    assert_eq!(explicit[0].argv.last().unwrap(), "./crypto");
    assert!(explicit[0].overlay.is_some());
}
#[test]
fn go_build_and_format_plan_gofmt_as_a_failing_on_output_check() {
    let d = tempfile::tempdir().unwrap();
    let b = plan(d.path(), &request("go", "build", json!({}))).unwrap();
    assert_eq!(b[0].argv, ["go", "build", "./..."]);
    let f = plan(d.path(), &request("go", "format", json!({}))).unwrap();
    assert_eq!(f[0].argv, ["gofmt", "-l", "."]);
    assert!(f[0].fail_on_stdout);
    assert!(!b[0].fail_on_stdout);
    let p = plan(
        d.path(),
        &request("go", "format", json!({"paths": ["pkg"]})),
    )
    .unwrap();
    assert_eq!(p[0].argv, ["gofmt", "-l", "pkg"]);
}

#[test]
fn csharp_build_and_lint_gate_only_listed_critical_warnings() {
    let d = tempfile::tempdir().unwrap();
    let b = plan(
        d.path(),
        &request("csharp", "build", json!({"project": "src/Lib/Lib.csproj"})),
    )
    .unwrap();
    assert_eq!(
        b[0].argv,
        ["dotnet", "build", "src/Lib/Lib.csproj", "-c", "Release"]
    );
    write_csharp_config(
        d.path(),
        json!({"projects": [{"path": "src/A/A.csproj"}, {"path": "src/B/B.csproj", "configuration": "Debug"}],
               "critical": {"CS4014": "fire and forget", "CS0108": "hides member"}}),
    );
    let report = plan(
        d.path(),
        &request(
            "csharp",
            "lint",
            json!({"config": "critical-warnings.json"}),
        ),
    )
    .unwrap();
    assert_eq!(report.len(), 2);
    assert_eq!(
        report[0].argv,
        [
            "dotnet",
            "build",
            "src/A/A.csproj",
            "-c",
            "Release",
            "--no-incremental",
            "-nologo",
            "-clp:ErrorsOnly",
            "-flp:logfile={run}/lint-0.warnings.log;warningsonly;verbosity=quiet"
        ]
    );
    assert_eq!(report[1].argv[4], "Debug");
    assert!(report[0].warning_gate.is_none());
    let gate = report[1].warning_gate.as_ref().unwrap();
    assert_eq!(gate.base, "origin/master");
    assert_eq!(gate.critical, ["CS0108", "CS4014"]);
    assert_eq!(gate.logs, ["lint-0.warnings.log", "lint-1.warnings.log"]);
    assert!(plan(
        d.path(),
        &request(
            "csharp",
            "lint",
            json!({"config": "critical-warnings.json", "projects": ["src/A.csproj"]})
        ),
    )
    .is_err());
}

fn write_csharp_config(root: &std::path::Path, config: Value) {
    std::fs::write(root.join("critical-warnings.json"), config.to_string()).unwrap();
}

#[test]
fn javascript_build_analyze_format_and_web_plan_tsc_prettier_and_karma() {
    let d = tempfile::tempdir().unwrap();
    let b = plan(d.path(), &request("javascript", "build", json!({}))).unwrap();
    assert_eq!(b[0].argv, ["tsc", "-p", "tsconfig.json"]);
    let a = plan(
        d.path(),
        &request(
            "javascript",
            "analyze",
            json!({"project": "tsconfig.build.json"}),
        ),
    )
    .unwrap();
    assert_eq!(a[0].argv, ["tsc", "-p", "tsconfig.build.json", "--noEmit"]);
    let f = plan(
        d.path(),
        &request("javascript", "format", json!({"paths": ["src"]})),
    )
    .unwrap();
    assert_eq!(f[0].argv, ["prettier", "--check", "src"]);
    let w = plan(
        d.path(),
        &request(
            "javascript",
            "test-web",
            json!({"karma_config": "karma/web.config.cjs", "results": "build/karma-junit"}),
        ),
    )
    .unwrap();
    assert_eq!(
        w[0].argv,
        [
            "karma",
            "start",
            "karma/web.config.cjs",
            "--reporters",
            "junit"
        ]
    );
    assert_eq!(w[0].report.as_ref().unwrap().format, "repo-junit-directory");
    assert!(plan(d.path(), &request("javascript", "format", json!({}))).is_err());
}

#[test]
fn kotlin_build_format_and_analyze_use_gradle_tasks_per_ci_set() {
    let d = tempfile::tempdir().unwrap();
    let b = plan(
        d.path(),
        &request("kotlin", "build", json!({"project": "sdk"})),
    )
    .unwrap();
    assert_eq!(b[0].argv, ["./gradlew", "-p", "sdk", "assemble"]);
    let f = plan(d.path(), &request("kotlin", "format", json!({}))).unwrap();
    assert_eq!(f[0].argv, ["./gradlew", "ktlintCheck"]);
    let a = plan(d.path(), &request("kotlin", "analyze", json!({}))).unwrap();
    assert_eq!(
        a[0].argv,
        [
            "./gradlew",
            "detekt",
            "checkstyleMain",
            "spotbugsMain",
            "--continue"
        ]
    );
}

#[test]
fn php_lint_with_base_checks_only_php_files_committed_since_base() {
    let d = tempfile::tempdir().unwrap();
    let git = |args: &[&str]| {
        let ok = std::process::Command::new("git")
            .arg("-C")
            .arg(d.path())
            .args(args)
            .status()
            .unwrap()
            .success();
        assert!(ok, "git {args:?}");
    };
    git(&["init", "-q"]);
    git(&["config", "user.email", "ci@example.invalid"]);
    git(&["config", "user.name", "ci"]);
    std::fs::create_dir_all(d.path().join("src")).unwrap();
    std::fs::write(d.path().join("src/Old.php"), "<?php\n").unwrap();
    std::fs::write(d.path().join("README.md"), "x\n").unwrap();
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "base"]);
    git(&["tag", "base"]);
    std::fs::write(d.path().join("src/New.php"), "<?php\n").unwrap();
    std::fs::write(d.path().join("src/Old.php"), "<?php\n// changed\n").unwrap();
    std::fs::write(d.path().join("README.md"), "y\n").unwrap();
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "change"]);
    let s = plan(d.path(), &request("php", "lint", json!({"base": "base"}))).unwrap();
    assert_eq!(
        s[0].argv,
        ["phpcs", "--standard=PSR12", "src/New.php", "src/Old.php"]
    );
    git(&["commit", "-q", "--allow-empty", "-m", "no php"]);
    let none = plan(d.path(), &request("php", "lint", json!({"base": "HEAD~1"}))).unwrap();
    assert!(none.is_empty(), "HEAD~1..HEAD adds no PHP file");
    let nothing = plan(d.path(), &request("php", "lint", json!({"base": "HEAD"}))).unwrap();
    assert!(nothing.is_empty(), "no committed change, no lint step");
    assert!(plan(
        d.path(),
        &request("php", "lint", json!({"base": "base", "paths": ["src"]}))
    )
    .is_err());
    assert!(plan(
        d.path(),
        &request("php", "lint", json!({"base": "--output=x"}))
    )
    .is_err());
    assert!(plan(d.path(), &request("php", "lint", json!({}))).is_err());
}
#[test]
fn php_has_no_format_operation_because_phpcbf_writes_files() {
    // phpcbf 3.7.2 has no check-only mode: -n only skips warnings and still rewrites files.
    // CI has no PHP format step, so the operation is absent rather than made read-only.
    let d = tempfile::tempdir().unwrap();
    assert!(plan(
        d.path(),
        &request("php", "format", json!({"paths": ["src"]}))
    )
    .is_err());
    assert!(!capabilities()["operations"]
        .as_array()
        .unwrap()
        .iter()
        .any(|op| op["adapter"] == "php" && op["operation"] == "format"));
}

#[test]
fn dart_test_switches_to_flutter_machine_output_for_flutter_packages() {
    let d = tempfile::tempdir().unwrap();
    let f = plan(
        d.path(),
        &request("dart", "test", json!({"flutter": "true"})),
    )
    .unwrap();
    assert_eq!(f[0].argv, ["flutter", "test", "--machine"]);
    assert_eq!(f[0].report.as_ref().unwrap().format, "dart-json");
    let plain = plan(d.path(), &request("dart", "test", json!({}))).unwrap();
    assert_eq!(plain[0].argv, ["dart", "test", "--reporter", "json"]);
    assert!(plan(
        d.path(),
        &request("dart", "test", json!({"flutter": "yes"}))
    )
    .is_err());
}

#[test]
fn mocha_report_is_found_after_test_output_printed_before_it() {
    // Real pubnub/javascript run: a test printed a line before mocha's JSON reporter output.
    let text = format!(
        "Request failed with HTTP status 500\n{}",
        include_str!("fixtures/reports/mocha.json")
    );
    let s = reports::parse("mocha-json", &text).unwrap();
    assert_eq!(counts(&s), (3, 1, 1, 1));
    assert!(reports::parse("mocha-json", "only logs, no report\n").is_err());
}

#[test]
fn dart_profile_and_project_select_the_preset_and_package_directory() {
    let d = tempfile::tempdir().unwrap();
    let s = plan(
        d.path(),
        &request(
            "dart",
            "test",
            json!({"profile": "unit", "project": "pubnub"}),
        ),
    )
    .unwrap();
    assert_eq!(
        s[0].argv,
        ["dart", "run", "test", "-P", "unit", "--reporter", "json"]
    );
    assert_eq!(s[0].cwd.as_deref(), Some("pubnub"));
    let lint = plan(
        d.path(),
        &request(
            "dart",
            "lint",
            json!({"project": "pubnub", "paths": ["lib"]}),
        ),
    )
    .unwrap();
    assert_eq!(lint[0].cwd.as_deref(), Some("pubnub"));
    assert_eq!(lint[0].argv, ["dart", "analyze", "--fatal-warnings", "lib"]);
    let plain = plan(d.path(), &request("dart", "test", json!({}))).unwrap();
    assert!(plain[0].cwd.is_none());
    assert!(plan(
        d.path(),
        &request("dart", "test", json!({"project": "../outside"}))
    )
    .is_err());
}

#[test]
fn javascript_mocha_config_selects_the_live_endpoints_tier_without_changing_the_default() {
    let d = tempfile::tempdir().unwrap();
    let live = plan(
        d.path(),
        &request("javascript", "test", json!({"mocha_config": "test/integration/live/.mocharc.endpoints.cjs", "paths": ["test/integration/live/endpoints/history.test.ts"]})),
    )
    .unwrap();
    assert_eq!(
        live[0].argv,
        [
            "mocha",
            "--reporter",
            "json",
            "--config",
            "test/integration/live/.mocharc.endpoints.cjs",
            "test/integration/live/endpoints/history.test.ts"
        ]
    );
    let plain = plan(d.path(), &request("javascript", "test", json!({}))).unwrap();
    assert_eq!(plain[0].argv, ["mocha", "--reporter", "json"]);
    assert!(plan(
        d.path(),
        &request("javascript", "test", json!({"mocha_config": "../x.cjs"}))
    )
    .is_err());
}

#[test]
fn csharp_critical_ids_accept_cs_nu_and_msb_codes_only() {
    let d = tempfile::tempdir().unwrap();
    write_csharp_config(
        d.path(),
        json!({"projects": [{"path": "src/A.csproj"}],
               "critical": {"MSB3245": "", "NU1903": "", "CS4014": ""}}),
    );
    let s = plan(
        d.path(),
        &request(
            "csharp",
            "lint",
            json!({"config": "critical-warnings.json"}),
        ),
    )
    .unwrap();
    assert_eq!(
        s[0].warning_gate.as_ref().unwrap().critical,
        ["CS4014", "MSB3245", "NU1903"]
    );
    write_csharp_config(
        d.path(),
        json!({"projects": [{"path": "src/A.csproj"}], "critical": {"MSB324": ""}}),
    );
    assert!(plan(
        d.path(),
        &request(
            "csharp",
            "lint",
            json!({"config": "critical-warnings.json"})
        ),
    )
    .is_err());
    write_csharp_config(
        d.path(),
        json!({"projects": [{"path": "src/A.csproj"}], "critical": {"XX1234": ""}}),
    );
    assert!(plan(
        d.path(),
        &request(
            "csharp",
            "lint",
            json!({"config": "critical-warnings.json"})
        ),
    )
    .is_err());
}
#[test]
fn csharp_warning_gate_blocks_outside_a_git_checkout() {
    let d = tempfile::tempdir().unwrap();
    write_csharp_config(
        d.path(),
        json!({"projects": [{"path": "src/A.csproj"}], "critical": {"CS4014": ""}}),
    );
    let s = plan(
        d.path(),
        &request(
            "csharp",
            "lint",
            json!({"config": "critical-warnings.json"}),
        ),
    )
    .unwrap();
    let gate = s[0].warning_gate.as_ref().unwrap();
    std::fs::write(d.path().join("lint-0.warnings.log"), "").unwrap();
    let outcome = harness_adapters::warnings::evaluate(d.path(), gate, d.path());
    assert!(outcome.blocked);
    assert!(!outcome.passed);
    assert!(outcome.diagnostics[0].contains("no merge base"));
}
#[test]
fn csharp_warning_gate_fails_only_critical_warnings_on_changed_lines() {
    let d = tempfile::tempdir().unwrap();
    let git = |args: &[&str]| {
        let ok = std::process::Command::new("git")
            .arg("-C")
            .arg(d.path())
            .args(args)
            .status()
            .unwrap()
            .success();
        assert!(ok, "git {args:?}");
    };
    git(&["init", "-q"]);
    git(&["config", "user.email", "gate@example.invalid"]);
    git(&["config", "user.name", "gate"]);
    std::fs::create_dir_all(d.path().join("src")).unwrap();
    std::fs::write(d.path().join("src/A.cs"), "one\ntwo\nthree\n").unwrap();
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "base"]);
    // Only line 2 changes; warnings on lines 1 and 3 must not count as new.
    std::fs::write(d.path().join("src/A.cs"), "one\nchanged\nthree\n").unwrap();
    write_csharp_config(
        d.path(),
        json!({"projects": [{"path": "src/A.csproj"}], "critical": {"CS4014": ""}}),
    );
    let s = plan(
        d.path(),
        &request(
            "csharp",
            "lint",
            json!({"config": "critical-warnings.json", "base": "HEAD"}),
        ),
    )
    .unwrap();
    let gate = s[0].warning_gate.as_ref().unwrap();
    let root = d.path().display();
    let log = |lines: &str| std::fs::write(d.path().join("lint-0.warnings.log"), lines).unwrap();
    log(&format!(
        "{root}/src/A.cs(1,1): warning CS4014: unchanged line [{root}/src/A.csproj::TargetFramework=net8.0]\n\
         {root}/src/A.cs(3,1): warning CS4014: other unchanged line [{root}/src/A.csproj]\n"
    ));
    let clean = harness_adapters::warnings::evaluate(d.path(), gate, d.path());
    assert!(!clean.blocked);
    assert!(clean.passed, "{:?}", clean.diagnostics);
    log(&format!(
        "{root}/src/A.cs(2,1): warning CS4014: changed line [{root}/src/A.csproj]\n\
         {root}/src/A.cs(2,1): warning CS0168: noncritical on changed line [{root}/src/A.csproj]\n"
    ));
    let failing = harness_adapters::warnings::evaluate(d.path(), gate, d.path());
    assert!(!failing.blocked);
    assert!(!failing.passed);
    assert!(failing
        .diagnostics
        .iter()
        .any(|line| line.starts_with("critical CS4014: src/A.cs:2")));
    assert!(failing
        .diagnostics
        .iter()
        .any(|line| line.starts_with("warning CS0168: src/A.cs:2")));
    assert!(failing.markdown.contains("**critical**"));
}

#[test]
fn changed_header_outside_source_roots_is_not_broad() {
    let dir = tempfile::tempdir().unwrap();
    // `entries` canonicalizes each entry's file and `production` compares it with `root/src`, so
    // the root must be canonical too (macOS temp folders sit behind a symlink).
    let root = harness_core::paths::canonicalize(dir.path()).unwrap();
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::create_dir_all(root.join("build")).unwrap();
    let file = root.join("src/a.c");
    std::fs::write(&file, "int a;\n").unwrap();
    std::fs::write(
        root.join("build/compile_commands.json"),
        json!([{"directory": root, "file": file, "arguments": ["cc", "-c", file]}]).to_string(),
    )
    .unwrap();
    let roots = ["src".to_string()];
    let fallback = |changed: &str| {
        let (_, report) = harness_adapters::c_family::affected(
            &root,
            "build",
            &[root.join(changed)],
            false,
            &roots,
        )
        .unwrap();
        report["header_fallback"].as_str().unwrap().to_string()
    };
    // A test header outside the production roots does not select every production entry.
    assert_eq!(fallback("tests/x.h"), "changed translation units");
    // A production header, or a CMake file wherever it is, still does.
    assert_eq!(
        fallback("src/a.h"),
        "all production entries in this configuration"
    );
    assert_eq!(
        fallback("CMakeLists.txt"),
        "all production entries in this configuration"
    );
}
