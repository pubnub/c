//! Contracts for the shared advisory-coverage readers: each format maps executed, unexecuted and
//! non-executable lines and rejects unreadable text, and the changed-line mapping and scope reader
//! behave the same for every repository.
use harness_adapters::coverage::{
    align, contract_scopes, evaluate, parse_changed, parse_clover, parse_cobertura,
    parse_gcov_json, parse_go_profile, parse_istanbul, parse_jacoco, parse_lang_report, parse_lcov,
    parse_python_json, parse_simplecov, parse_xccov, scope_changed, unavailable, Changed, Lang,
    Lcov, COVERED, NOT_COVERED, UNAVAILABLE,
};
use serde_json::json;
use std::path::Path;

const ROOT: &str = "/repo";

fn changed(file: &str, lines: &[usize]) -> Changed {
    Changed::from([(file.to_owned(), lines.iter().copied().collect())])
}

/// Verdict for changed `file` lines against `lcov`.
fn verdict(file: &str, lines: &[usize], lcov: &Lcov) -> String {
    evaluate("r", "t", &changed(file, lines), lcov)["result"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[test]
fn lcov_counts_sum_and_absolute_paths_become_relative() {
    let text = "SF:/repo/src/a.c\nDA:1,2\nDA:1,3\nDA:2,0\nend_of_record\nDA:9,9\n";
    let lcov = parse_lcov(text, Path::new(ROOT));
    assert_eq!(lcov["src/a.c"][&1], 5);
    assert_eq!(lcov["src/a.c"][&2], 0);
    assert!(!lcov["src/a.c"].contains_key(&9));
}

#[test]
fn evaluate_distinguishes_covered_uncovered_and_non_executable() {
    let lcov = parse_lcov(
        "SF:src/a.c\nDA:1,1\nDA:2,0\nend_of_record\n",
        Path::new(ROOT),
    );
    assert_eq!(verdict("src/a.c", &[1], &lcov), COVERED);
    assert_eq!(verdict("src/a.c", &[1, 2], &lcov), NOT_COVERED);
    // Line 3 has no DA record: non-executable, so nothing is claimed.
    let doc = evaluate("r", "t", &changed("src/a.c", &[3]), &lcov);
    assert_eq!(doc["result"], NOT_COVERED);
    assert_eq!(doc["claimed"], false);
    assert_eq!(doc["non_executable_lines"], 1);
    // A source file missing from the report was never linked or run.
    assert_eq!(verdict("src/b.c", &[1], &lcov), NOT_COVERED);
    let header = evaluate("r", "t", &changed("src/b.h", &[1]), &lcov);
    assert_eq!(header["non_executable_lines"], 1);
}

#[test]
fn unavailable_record_names_the_reason_and_claims_nothing() {
    let doc = unavailable("r", "t", "tool missing: x");
    assert_eq!(doc["result"], UNAVAILABLE);
    assert_eq!(doc["claimed"], false);
    assert_eq!(doc["reason"], "tool missing: x");
}

#[test]
fn changed_line_mapping_reads_hunks_and_filters_source_roots() {
    let patch = "diff --git a/src/a.c b/src/a.c\n--- a/src/a.c\n+++ b/src/a.c\n@@ -2 +2 @@\n-x\n+y\n@@ -5,0 +6,3 @@\n+a\n+b\n+c\n@@ -9,2 +11,0 @@\n-gone\n-gone\n+++ b/docs/x.md\n@@ -1 +1 @@\n";
    let roots = ["src".to_owned()];
    let out = parse_changed(patch, &roots);
    assert_eq!(out.len(), 1);
    let lines: Vec<usize> = out["src/a.c"].iter().copied().collect();
    assert_eq!(lines, vec![2, 6, 7, 8]);
    // A root name must match a whole path segment.
    assert!(parse_changed("+++ b/srcx/a.c\n@@ -1 +1 @@\n", &roots).is_empty());
}

#[test]
fn scope_keeps_files_equal_to_or_below_the_scope() {
    let mut all = changed("src/a.c", &[1]);
    all.extend(changed("src/p/p.c", &[1]));
    all.extend(changed("srcx/q.c", &[1]));
    let kept = scope_changed(&all, &["src/p/".to_owned(), "src/a.c".to_owned()]);
    let names: Vec<&String> = kept.keys().collect();
    assert_eq!(names, vec!["src/a.c", "src/p/p.c"]);
}

#[test]
fn contract_scopes_read_only_the_matching_active_task() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    assert!(contract_scopes(root).is_empty());
    let runtime = harness_core::state::directory(root);
    std::fs::create_dir_all(&runtime).unwrap();
    std::fs::write(
        root.join("task.json"),
        json!({"requirements":[{"id":"r1","coverage_paths":["src/a.c"]},{"id":"r2"},{"id":"r3","coverage_paths":[]}]})
            .to_string(),
    )
    .unwrap();
    std::fs::write(
        runtime.join("active-task.json"),
        json!({"checkout":root.to_str().unwrap(),"input":"task.json"}).to_string(),
    )
    .unwrap();
    let scopes = contract_scopes(root);
    assert_eq!(scopes.len(), 1);
    assert_eq!(scopes["r1"], vec!["src/a.c".to_owned()]);
    // Another checkout's pointer yields no scopes.
    std::fs::write(
        runtime.join("active-task.json"),
        json!({"checkout":"/elsewhere","input":"task.json"}).to_string(),
    )
    .unwrap();
    assert!(contract_scopes(root).is_empty());
    // A malformed contract yields no scopes.
    std::fs::write(root.join("task.json"), "not json").unwrap();
    std::fs::write(
        runtime.join("active-task.json"),
        json!({"checkout":root.to_str().unwrap(),"input":"task.json"}).to_string(),
    )
    .unwrap();
    assert!(contract_scopes(root).is_empty());
}

#[test]
fn gcov_json_reads_relative_names_and_sums_repeated_lines() {
    let doc = json!({"current_working_directory":"/repo/build","files":[{"file":"../src/a.c","lines":[{"line_number":1,"count":1},{"line_number":2,"count":0},{"line_number":2,"count":0}]}]});
    let text = format!("noise\n{doc}\n{doc}\n");
    let lcov = parse_gcov_json(&text, Path::new(ROOT)).unwrap();
    assert_eq!(lcov["src/a.c"][&1], 2);
    assert_eq!(verdict("src/a.c", &[1], &lcov), COVERED);
    assert_eq!(verdict("src/a.c", &[2], &lcov), NOT_COVERED);
    for bad in ["", "no documents", "{\"files\":3}", "{broken"] {
        assert!(parse_gcov_json(bad, Path::new(ROOT)).is_err(), "{bad}");
    }
}

#[test]
fn python_json_maps_executed_missing_and_excluded_lines() {
    let text = json!({"files":{"/repo/src/m.py":{"executed_lines":[1,2],"missing_lines":[3]}}})
        .to_string();
    let lcov = parse_python_json(&text, Path::new(ROOT)).unwrap();
    assert_eq!(verdict("src/m.py", &[1, 2], &lcov), COVERED);
    assert_eq!(verdict("src/m.py", &[3], &lcov), NOT_COVERED);
    // Line 4 is in neither list: non-executable.
    assert_eq!(
        evaluate("r", "t", &changed("src/m.py", &[4]), &lcov)["non_executable_lines"],
        1
    );
    for bad in ["garbage", "{}", "{\"files\":{\"a.py\":{}}}"] {
        assert!(parse_python_json(bad, Path::new(ROOT)).is_err(), "{bad}");
    }
}

#[test]
fn go_profile_spreads_block_counts_over_lines_and_aligns_import_paths() {
    let profile =
        "mode: set\nexample.com/m/pkg/f.go:3.10,5.2 2 1\nexample.com/m/pkg/f.go:7.1,8.2 1 0\n";
    let lcov = parse_go_profile(profile).unwrap();
    assert_eq!(lcov["example.com/m/pkg/f.go"][&4], 1);
    let ch = changed("pkg/f.go", &[4, 7]);
    let aligned = align(lcov, &ch);
    assert!(aligned.contains_key("pkg/f.go"));
    assert_eq!(evaluate("r", "t", &ch, &aligned)["covered_lines"], 1);
    assert_eq!(evaluate("r", "t", &ch, &aligned)["not_covered_lines"], 1);
    for bad in [
        "",
        "no mode\n",
        "mode: set\nbroken\n",
        "mode: set\nf.go:5.1,3.1 1 1\n",
    ] {
        assert!(parse_go_profile(bad).is_err(), "{bad:?}");
    }
}

/// One language case: report text with line 2 executed or not, and texts that must not parse.
struct Case {
    lang: Lang,
    path: &'static str,
    report: fn(bool) -> String,
    unreadable: &'static [&'static str],
}

fn check_case(case: &Case) {
    let root = Path::new(ROOT);
    let ran = parse_lang_report(case.lang, &(case.report)(true), root).unwrap();
    assert_eq!(verdict(case.path, &[2], &ran), COVERED, "{:?}", case.lang);
    let missed = parse_lang_report(case.lang, &(case.report)(false), root).unwrap();
    assert_eq!(
        verdict(case.path, &[2], &missed),
        NOT_COVERED,
        "{:?}",
        case.lang
    );
    // A line the report does not list is non-executable and claims nothing.
    let doc = evaluate("r", "t", &changed(case.path, &[40]), &ran);
    assert_eq!(doc["non_executable_lines"], 1, "{:?}", case.lang);
    for text in case.unreadable {
        assert!(
            parse_lang_report(case.lang, text, root).is_err(),
            "{:?} accepted {text:?}",
            case.lang
        );
    }
}

#[test]
fn language_readers_map_covered_uncovered_non_executable_and_unreadable() {
    let cases = [
        Case {
            lang: Lang::Ruby,
            path: "src/m.rb",
            report: |ran| {
                json!({"RSpec":{"coverage":{"src/m.rb":{"lines":[1, if ran {2} else {0}, null]}}}})
                    .to_string()
            },
            unreadable: &[
                "garbage",
                "[]",
                "{\"a\":{}}",
                "{\"a\":{\"coverage\":{\"f\":3}}}",
            ],
        },
        Case {
            lang: Lang::Js,
            path: "src/m.js",
            report: |ran| {
                json!({"/repo/src/m.js":{"path":"/repo/src/m.js","statementMap":{"0":{"start":{"line":1}},"1":{"start":{"line":2}}},"s":{"0":1,"1":if ran {1} else {0}}}})
                    .to_string()
            },
            unreadable: &["garbage", "{}", "{\"f\":{}}"],
        },
        Case {
            lang: Lang::Js,
            path: "src/m.js",
            report: |ran| {
                format!(
                    "SF:/repo/src/m.js\nDA:1,1\nDA:2,{}\nend_of_record\n",
                    u8::from(ran)
                )
            },
            unreadable: &["garbage"],
        },
        Case {
            lang: Lang::CSharp,
            path: "src/m.cs",
            report: |ran| {
                format!("<coverage><packages><package><classes><class filename=\"src/m.cs\"><lines><line number=\"1\" hits=\"1\"/><line number=\"2\" hits=\"{}\"/></lines></class></classes></package></packages></coverage>", u8::from(ran))
            },
            unreadable: &["garbage", "<coverage/>"],
        },
        Case {
            lang: Lang::Kotlin,
            path: "src/main/m.kt",
            report: |ran| {
                format!("<report><package name=\"src/main\"><sourcefile name=\"m.kt\"><line nr=\"1\" mi=\"0\" ci=\"1\"/><line nr=\"2\" mi=\"{}\" ci=\"{}\"/></sourcefile></package></report>", u8::from(!ran), u8::from(ran))
            },
            unreadable: &["garbage", "<coverage/>"],
        },
        Case {
            lang: Lang::Php,
            path: "src/m.php",
            report: |ran| {
                format!("<coverage><project><file name=\"src/m.php\"><line num=\"1\" type=\"stmt\" count=\"1\"/><line num=\"2\" type=\"stmt\" count=\"{}\"/><line num=\"40\" type=\"method\" count=\"0\"/></file></project></coverage>", u8::from(ran))
            },
            unreadable: &["garbage", "<coverage/>"],
        },
        Case {
            lang: Lang::Dart,
            path: "lib/m.dart",
            report: |ran| {
                format!(
                    "SF:lib/m.dart\nDA:1,1\nDA:2,{}\nend_of_record\n",
                    u8::from(ran)
                )
            },
            unreadable: &["garbage"],
        },
        Case {
            lang: Lang::Xcode,
            path: "src/m.m",
            report: |ran| {
                json!({"targets":[{"files":[{"path":"/repo/src/m.m","lines":[{"line":1,"isExecutable":true,"executionCount":1},{"line":2,"isExecutable":true,"executionCount":u8::from(ran)},{"line":40,"isExecutable":false}]}]}]}).to_string()
            },
            unreadable: &["garbage", "{}", "{\"files\":[{\"path\":\"a\"}]}"],
        },
        Case {
            lang: Lang::Rust,
            path: "src/m.rs",
            report: |ran| {
                format!(
                    "SF:/repo/src/m.rs\nDA:1,1\nDA:2,{}\nend_of_record\n",
                    u8::from(ran)
                )
            },
            unreadable: &["garbage"],
        },
    ];
    for case in &cases {
        check_case(case);
    }
}

#[test]
fn language_names_resolve_and_unknown_names_do_not() {
    assert_eq!(Lang::from_name("typescript"), Some(Lang::Js));
    assert_eq!(Lang::from_name("swift"), Some(Lang::Xcode));
    assert_eq!(Lang::from_name("cobol"), None);
}

#[test]
fn direct_parsers_reject_text_of_another_format() {
    let root = Path::new(ROOT);
    assert!(parse_simplecov("<x/>", root).is_err());
    assert!(parse_istanbul("<x/>", root).is_err());
    assert!(parse_cobertura("{}", root).is_err());
    assert!(parse_jacoco("{}", root).is_err());
    assert!(parse_clover("{}", root).is_err());
    assert!(parse_xccov("<x/>", root).is_err());
}

#[test]
fn report_entries_carry_a_toolchain_and_the_changed_files_the_report_lists() {
    // Unavailable entries and evaluated entries both carry the key; `unknown` until a caller sets it.
    assert_eq!(unavailable("r", "t", "x")["toolchain"], "unknown");
    let lcov = parse_lcov("SF:src/a.c\nDA:1,1\nend_of_record\n", Path::new(ROOT));
    let mut changed_two = changed("src/a.c", &[1]);
    changed_two.extend(changed("src/b.h", &[1]));
    let doc = evaluate("r", "t", &changed_two, &lcov);
    assert_eq!(doc["toolchain"], "unknown");
    assert_eq!(doc["reported_files"], json!(["src/a.c"]));
    // Language toolchain ids are distinct and stable.
    let ids: std::collections::BTreeSet<_> = [
        Lang::Ruby,
        Lang::Js,
        Lang::CSharp,
        Lang::Kotlin,
        Lang::Php,
        Lang::Dart,
        Lang::Xcode,
        Lang::Rust,
    ]
    .iter()
    .map(|l| l.toolchain_id())
    .collect();
    assert_eq!(ids.len(), 8);
    assert_eq!(Lang::Js.toolchain_id(), "js-istanbul");
}

#[test]
fn run_writes_the_measuring_callers_toolchain_into_the_report() {
    use harness_adapters::coverage::{run, Request};
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .arg("-C")
            .arg(root)
            .args(["-c", "user.name=T", "-c", "user.email=t@example.invalid"])
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success());
    };
    git(&["init", "-q"]);
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::write(root.join("src/a.c"), "int a;\nint b = 1;\n").unwrap();
    git(&["add", "."]);
    git(&["commit", "-qm", "base"]);
    std::fs::write(root.join("src/a.c"), "int a;\nint b = 2;\n").unwrap();
    std::fs::write(root.join("req.lcov"), "SF:src/a.c\nDA:2,1\nend_of_record\n").unwrap();
    let report = root.join("coverage.json");
    let request = Request {
        requirement: vec!["measured=T".into()],
        lcov: vec!["supplied=req.lcov".into()],
        report: Some(report.to_str().unwrap().into()),
        base: "HEAD".into(),
        base_given: true,
        ..Request::default()
    };
    let measure = |_: &str, _: &Path| {
        Ok((
            "SF:src/a.c\nDA:2,1\nend_of_record\n".to_owned(),
            "c-test-toolchain".to_owned(),
        ))
    };
    assert_eq!(
        run(root, &request, &["src".to_owned()], &measure).unwrap(),
        0
    );
    let doc: serde_json::Value = serde_json::from_slice(&std::fs::read(&report).unwrap()).unwrap();
    let find = |id: &str| {
        doc["requirements"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["id"] == id)
            .unwrap()
            .clone()
    };
    assert_eq!(find("measured")["toolchain"], "c-test-toolchain");
    assert_eq!(find("measured")["result"], "covered by test");
    // Neither a supplied LCOV nor a failed measurement names a toolchain.
    assert_eq!(find("supplied")["toolchain"], "unknown");
    let failing = |_: &str, _: &Path| Err::<(String, String), String>("tool missing".into());
    let request = Request {
        lcov: vec![],
        ..request
    };
    assert_eq!(
        run(root, &request, &["src".to_owned()], &failing).unwrap(),
        0
    );
    let doc: serde_json::Value = serde_json::from_slice(&std::fs::read(&report).unwrap()).unwrap();
    assert_eq!(doc["requirements"][0]["result"], "unavailable");
    assert_eq!(doc["requirements"][0]["toolchain"], "unknown");
    assert_eq!(doc["kind"], "advisory-changed-line-coverage");
}
