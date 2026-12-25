//! JUnit XML accounting for CTest reports.
//!
//! Counts actual testcase elements, including failure status attributes and skipped tests.
//! An empty or entirely skipped report cannot establish successful test coverage.
//!
//! # Usage
//! ```sh
//! bash tools/harness.sh check junit report.xml
//! ```

use serde_json::{json, Value};
use std::{fs, path::Path};
/// Parse JUnit XML and return (summary, unsuccessful); empty/all-skipped reports are unsuccessful.
///
/// # Parameters
/// - `path`: Input or output path for this operation.
/// # Returns
/// A JSON count summary and an unsuccessful flag; I/O or malformed XML returns an error.
///
/// # Example
/// ```text
/// let (counts, unsuccessful) = parse(Path::new("ctest.xml"))?;
/// ```
pub fn parse(path: &Path) -> Result<(Value, bool), String> {
    let text = fs::read_to_string(path).map_err(|e| e.to_string())?;
    let document =
        roxmltree::Document::parse(&text).map_err(|e| format!("invalid JUnit XML: {e}"))?;
    let mut passed = 0;
    let mut failed = 0;
    let mut skipped = 0;
    let mut failed_names = vec![];
    let mut tests = vec![];
    let mut suite_errors = 0;
    for node in document.descendants().filter(|n| n.is_element()) {
        if node.tag_name().name() == "testsuite" {
            suite_errors += node
                .attribute("errors")
                .unwrap_or("0")
                .parse::<usize>()
                .map_err(|_| "invalid suite errors count")?;
        }
        if node.tag_name().name() != "testcase" {
            continue;
        }
        let bad = node
            .children()
            .any(|n| n.is_element() && ["failure", "error"].contains(&n.tag_name().name()))
            || matches!(node.attribute("status"), Some("fail" | "failed" | "error"));
        let skip = node
            .children()
            .any(|n| n.is_element() && n.tag_name().name() == "skipped")
            || matches!(
                node.attribute("status"),
                Some("notrun" | "disabled" | "skipped")
            );
        let name = node.attribute("name").unwrap_or("unnamed");
        let status = if bad {
            failed += 1;
            failed_names.push(name);
            "failed"
        } else if skip {
            skipped += 1;
            "skipped"
        } else {
            passed += 1;
            "passed"
        };
        tests.push(json!({"name": name, "status": status}));
    }
    let total = passed + failed + skipped;
    let value = json!({"executables":total,"passed":passed,"failed":failed,"skipped":skipped,"suite_errors":suite_errors,"failed_names":failed_names,"tests":tests});
    Ok((
        value,
        failed > 0 || suite_errors > 0 || passed + failed == 0,
    ))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    /// Check failed skipped and empty.
    fn failed_skipped_and_empty() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("j.xml");
        fs::write(&p,"<testsuite><testcase name='fail' status='fail'/><testcase name='skip'><skipped/></testcase></testsuite>").unwrap();
        let (v, bad) = parse(&p).unwrap();
        assert!(bad);
        assert_eq!(v["failed"], 1);
        assert_eq!(v["skipped"], 1);
        assert_eq!(v["tests"][0], json!({"name": "fail", "status": "failed"}));
        assert_eq!(v["tests"][1], json!({"name": "skip", "status": "skipped"}));
        fs::write(&p, "<testsuite/>").unwrap();
        assert!(parse(&p).unwrap().1);
    }
    #[test]
    /// Check malformed blocks.
    fn malformed_blocks() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("j.xml");
        fs::write(&p, "<wrong").unwrap();
        assert!(parse(&p).is_err());
    }
}
