//! Normalize native framework results without treating exit zero or compilation JSON as tests.
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{fs, path::Path};
/// Counts of reported test cases (CTest counts registered executables, not inner assertions).
#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TestSummary {
    pub passed: u64,
    pub failed: u64,
    pub skipped: u64,
    pub total: u64,
}
impl TestSummary {
    /// Zero and skipped-only suites cannot supply successful coverage.
    pub fn successful(&self) -> bool {
        self.passed > 0
            && self.failed == 0
            && self.total == self.passed + self.failed + self.skipped
    }
}
fn count(v: &Value, key: &str) -> Result<u64, String> {
    v.get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("missing/invalid count {key}"))
}
fn numbers(total: u64, failed: u64, skipped: u64) -> Result<TestSummary, String> {
    let nonpassed = failed.checked_add(skipped).ok_or("count overflow")?;
    let passed = total
        .checked_sub(nonpassed)
        .ok_or("inconsistent test counts")?;
    Ok(TestSummary {
        passed,
        failed,
        skipped,
        total,
    })
}
/// Parse one documented report format. Unknown schema/version is a blocked result, not a pass.
pub fn parse(format: &str, text: &str) -> Result<TestSummary, String> {
    match format {
        "rspec" => {
            let v: Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
            let s = &v["summary"];
            if s["errors_outside_of_examples_count"].as_u64().unwrap_or(0) > 0 {
                return Err("RSpec errors outside examples".into());
            }
            numbers(
                count(s, "example_count")?,
                count(s, "failure_count")?,
                count(s, "pending_count")?,
            )
        }
        "xctest" => {
            let v: Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
            let s = numbers(
                count(&v, "totalTestCount")?,
                count(&v, "failedTests")?,
                count(&v, "skippedTests")?,
            )?;
            if count(&v, "passedTests")? != s.passed {
                return Err("unsupported/inconsistent xcresult summary".into());
            }
            Ok(s)
        }
        "cargo-test" => {
            let re = Regex::new(
                r"(?m)^test result: (?:ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored;",
            )
            .unwrap();
            let mut s = TestSummary::default();
            let mut found = false;
            for c in re.captures_iter(text) {
                found = true;
                s.passed += c[1].parse::<u64>().map_err(|e| e.to_string())?;
                s.failed += c[2].parse::<u64>().map_err(|e| e.to_string())?;
                s.skipped += c[3].parse::<u64>().map_err(|e| e.to_string())?;
            }
            if !found {
                return Err(
                    "no stable libtest summaries; Cargo compiler JSON is not test evidence".into(),
                );
            }
            s.total = s.passed + s.failed + s.skipped;
            Ok(s)
        }
        "minitest" => {
            let re = Regex::new(
                r"(?m)^(\d+) runs, \d+ assertions, (\d+) failures, (\d+) errors, (\d+) skips",
            )
            .unwrap();
            let c = re.captures(text).ok_or("missing Minitest summary")?;
            let get = |i: usize| c[i].parse::<u64>().map_err(|e| e.to_string());
            numbers(get(1)?, get(2)? + get(3)?, get(4)?)
        }
        "unittest" => {
            let re = Regex::new(r"(?m)^Ran (\d+) tests? in ").unwrap();
            let c = re.captures(text).ok_or("missing unittest summary")?;
            let total = c[1].parse::<u64>().map_err(|e| e.to_string())?;
            let skipped = Regex::new(r"skipped=(\d+)")
                .unwrap()
                .captures(text)
                .map(|c| c[1].parse::<u64>())
                .transpose()
                .map_err(|e| e.to_string())?
                .unwrap_or(0);
            if !Regex::new(r"(?m)^OK(?:\s|$)").unwrap().is_match(text) {
                return Err("unittest did not report OK".into());
            }
            numbers(total, 0, skipped)
        }
        "xctest-summary" => {
            // SwiftPM prints one summary per bundle; the last one covers "All tests". Skipped can
            // appear before or after the failure count, so read the whole tail of that line.
            let line = Regex::new(r"(?m)^\s*Executed (\d+) tests?, with (.*)$").unwrap();
            let c = line
                .captures_iter(text)
                .last()
                .ok_or("missing XCTest summary")?;
            let total = c[1].parse::<u64>().map_err(|e| e.to_string())?;
            let failed = Regex::new(r"(\d+) failures?")
                .unwrap()
                .captures(&c[2])
                .ok_or("missing XCTest failure count")?[1]
                .parse::<u64>()
                .map_err(|e| e.to_string())?;
            let skipped = Regex::new(r"(\d+) tests? skipped")
                .unwrap()
                .captures(&c[2])
                .map(|m| m[1].parse::<u64>())
                .transpose()
                .map_err(|e| e.to_string())?
                .unwrap_or(0);
            numbers(total, failed, skipped)
        }
        "go-test-json" => {
            // `go test -json`: test-level events carry "Test"; package-level fail has none.
            let (mut passed, mut failed, mut skipped, mut events) = (0u64, 0u64, 0u64, 0u64);
            let mut package_failed = false;
            for line in text.lines().filter(|l| !l.trim().is_empty()) {
                let v: Value =
                    serde_json::from_str(line).map_err(|e| format!("invalid go test JSON: {e}"))?;
                let action = v["Action"]
                    .as_str()
                    .ok_or("go test JSON event without Action")?;
                events += 1;
                match (action, v["Test"].as_str()) {
                    ("pass", Some(_)) => passed += 1,
                    ("fail", Some(_)) => failed += 1,
                    ("skip", Some(_)) => skipped += 1,
                    ("fail", None) => package_failed = true,
                    _ => {}
                }
            }
            if events == 0 {
                return Err("no go test JSON events".into());
            }
            if package_failed && failed == 0 {
                return Err(
                    "package failed without a failing test (build or setup failure)".into(),
                );
            }
            numbers(passed + failed + skipped, failed, skipped)
        }
        "dart-json" => {
            // `dart test --reporter json`: hidden testDone events are loader or group wrappers.
            let (mut passed, mut failed, mut skipped, mut done) = (0u64, 0u64, 0u64, false);
            for line in text.lines().filter(|l| !l.trim().is_empty()) {
                let v: Value =
                    serde_json::from_str(line).map_err(|e| format!("invalid dart JSON: {e}"))?;
                match v["type"].as_str() {
                    Some("testDone") if v["hidden"] == true => {}
                    Some("testDone") if v["skipped"] == true => skipped += 1,
                    Some("testDone") => match v["result"].as_str() {
                        Some("success") => passed += 1,
                        Some("failure" | "error") => failed += 1,
                        _ => return Err("unknown dart test result".into()),
                    },
                    Some("done") => done = true,
                    _ => {}
                }
            }
            if !done {
                return Err("dart JSON has no done event".into());
            }
            numbers(passed + failed + skipped, failed, skipped)
        }
        "trx" => {
            // Count each UnitTestResult outcome. VSTest summary counters can disagree with the
            // per-test outcomes (for example notExecuted=0 with a NotExecuted test), so the counter
            // is only a total cross-check.
            let outcome = Regex::new(r#"<UnitTestResult\b[^>]*?\boutcome="([^"]*)""#).unwrap();
            let (mut failed, mut skipped, mut total) = (0u64, 0u64, 0u64);
            for c in outcome.captures_iter(text) {
                total += 1;
                match &c[1] {
                    "Passed" => {}
                    "Failed" | "Error" | "Timeout" | "Aborted" => failed += 1,
                    "NotExecuted" | "Inconclusive" | "NotRunnable" | "Pending" => skipped += 1,
                    other => return Err(format!("unknown TRX outcome {other}")),
                }
            }
            if total == 0 {
                return Err("no TRX test results".into());
            }
            let counters = Regex::new(r"(?s)<ResultSummary[^>]*>.*?<Counters ([^>]*?)/>")
                .unwrap()
                .captures(text)
                .ok_or("missing TRX ResultSummary counters")?;
            let declared = Regex::new(r#"\btotal="(\d+)""#)
                .unwrap()
                .captures(&counters[1])
                .ok_or("missing TRX total counter")?[1]
                .parse::<u64>()
                .map_err(|e| e.to_string())?;
            if declared != total {
                return Err("inconsistent TRX counters".into());
            }
            numbers(total, failed, skipped)
        }
        "mocha-json" => {
            // `mocha --reporter json`: stats.tests = passes + failures + pending. Test code may print
            // lines before the report, so the report is the first top-level object with `stats`
            // that starts at the beginning of a line.
            let v: Value = text
                .match_indices('{')
                .filter(|(i, _)| *i == 0 || text[..*i].ends_with('\n'))
                .find_map(|(i, _)| {
                    serde_json::Deserializer::from_str(&text[i..])
                        .into_iter::<Value>()
                        .next()
                        .and_then(Result::ok)
                        .filter(|v| v.get("stats").is_some())
                })
                .ok_or("no mocha JSON report with stats found")?;
            let s = &v["stats"];
            if s.is_null() {
                return Err("missing mocha stats".into());
            }
            // stats.tests does not count hook failures, so the per-test arrays are the source:
            // each test is in exactly one of passes, failures or pending (a failed hook is a failure).
            let list = |key: &str| -> Result<u64, String> {
                v[key]
                    .as_array()
                    .map(|a| a.len() as u64)
                    .ok_or_else(|| format!("missing mocha {key} array"))
            };
            let (passes, failures, pending) =
                (list("passes")?, list("failures")?, list("pending")?);
            if count(s, "passes")? != passes
                || count(s, "failures")? != failures
                || count(s, "pending")? != pending
            {
                return Err("inconsistent mocha stats".into());
            }
            // stats.tests excludes hook failures, so it can be lower than the arrays but never higher.
            if count(s, "tests")? > passes + failures + pending {
                return Err("inconsistent mocha stats".into());
            }
            numbers(passes + failures + pending, failures, pending)
        }
        _ => Err("unknown text/JSON report format".into()),
    }
}
/// Parse JUnit using the same implementation as the existing C SDK harness.
pub fn junit(path: &Path) -> Result<TestSummary, String> {
    let (v, _) = harness_core::junit::parse(path)?;
    // Suite-level `errors` (phpunit, Gradle) is not an unknown format: keep the counts and fail.
    // Errors already listed as testcase children are counted there. Suite errors beyond those are
    // added as extra failed cases, so the run cannot pass.
    let failed = count(&v, "failed")?;
    let suite_errors = v["suite_errors"].as_u64().unwrap_or(0);
    let extra = suite_errors.saturating_sub(failed);
    numbers(
        count(&v, "executables")?.saturating_add(extra),
        failed.saturating_add(extra),
        count(&v, "skipped")?,
    )
}

/// Parse every `*.xml` JUnit file in a directory (Gradle writes one per test class) and sum them.
/// No files is blocked, never an empty pass.
pub fn junit_directory(dir: &Path) -> Result<TestSummary, String> {
    let mut files: Vec<_> = fs::read_dir(dir)
        .map_err(|e| format!("JUnit directory unreadable: {e}"))?
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "xml"))
        .collect();
    files.sort();
    if files.is_empty() {
        return Err("no JUnit XML files in directory".into());
    }
    let (mut total, mut failed, mut skipped) = (0u64, 0u64, 0u64);
    for file in files {
        let (v, _) = harness_core::junit::parse(&file)?;
        if v["suite_errors"].as_u64().unwrap_or(0) > 0 {
            return Err("JUnit suite errors".into());
        }
        total += count(&v, "executables")?;
        failed += count(&v, "failed")?;
        skipped += count(&v, "skipped")?;
    }
    numbers(total, failed, skipped)
}
