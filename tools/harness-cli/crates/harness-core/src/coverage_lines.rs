//! Changed-line mapping and the opt-in coverage gate judgement.
//!
//! The advisory coverage capability (`harness_adapters::coverage`) and `complete` share this
//! module: the `git diff --unified=0` mapping, the scope matcher, the result vocabulary and the
//! gate rule. The gate reads a coverage report from a fresh verification record; the report is
//! evidence, never a coverage label.

use crate::{evidence::git, Result};
use regex::Regex;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

/// Result of a requirement whose every changed executable line ran under the cited test.
pub const COVERED: &str = "covered by test";
/// Result of a requirement with a changed line the cited test did not execute, or none to claim.
pub const NOT_COVERED: &str = "reason not covered";
/// Result of a requirement that could not be measured; the reason names the cause.
pub const UNAVAILABLE: &str = "unavailable";
/// Result of a changed executable line that no requirement's `coverage_paths` claim.
pub const OUTSIDE: &str = "outside requirements";
/// Report `kind` of the coverage check; `complete` reads reports of this kind for gated requirements.
pub const REPORT_KIND: &str = "advisory-changed-line-coverage";
/// Toolchain id of a report entry whose toolchain is not known.
pub const UNKNOWN_TOOLCHAIN: &str = "unknown";

/// Changed new-side line numbers per repository-relative file.
pub type Changed = BTreeMap<String, BTreeSet<usize>>;

/// Parse a zero-context unified diff into changed new-side lines of files under `source_roots`.
///
/// # Parameters
/// - `patch`: Output of `git diff --unified=0`.
/// - `source_roots`: Repository-relative production roots.
pub fn parse_changed(patch: &str, source_roots: &[String]) -> Changed {
    let hunk = Regex::new(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@").expect("static regex");
    let mut out = Changed::new();
    let mut file: Option<String> = None;
    for line in patch.lines() {
        if let Some(path) = line.strip_prefix("+++ ") {
            file = path
                .strip_prefix("b/")
                .filter(|p| in_roots(p, source_roots))
                .map(str::to_owned);
        } else if let (Some(c), Some(f)) = (hunk.captures(line), file.as_ref()) {
            let start: usize = c[1].parse().unwrap_or(0);
            let count: usize = c.get(2).map_or(1, |n| n.as_str().parse().unwrap_or(0));
            out.entry(f.clone())
                .or_default()
                .extend(start..start + count);
        }
    }
    out.retain(|_, lines| !lines.is_empty());
    out
}

/// Whether a repository-relative path lies below one of the production roots.
fn in_roots(path: &str, source_roots: &[String]) -> bool {
    source_roots.iter().any(|r| {
        path.strip_prefix(r.as_str())
            .is_some_and(|t| t.starts_with('/'))
    })
}

/// Changed lines against `base`: tracked diffs plus every line of an untracked file.
pub fn changed_lines(root: &Path, base: &str, source_roots: &[String]) -> Result<Changed> {
    let patch = git(
        root,
        &[
            "-c",
            "core.quotepath=off",
            "diff",
            "--unified=0",
            "--no-color",
            "--no-ext-diff",
            base,
            "--",
        ],
    )?;
    let mut changed = parse_changed(&String::from_utf8_lossy(&patch), source_roots);
    let untracked = git(root, &["ls-files", "--others", "--exclude-standard", "-z"])?;
    for name in String::from_utf8_lossy(&untracked).split('\0') {
        if name.is_empty() || !in_roots(name, source_roots) {
            continue;
        }
        if let Ok(text) = fs::read_to_string(root.join(name)) {
            let n = text.lines().count();
            if n > 0 {
                changed.entry(name.to_owned()).or_default().extend(1..=n);
            }
        }
    }
    Ok(changed)
}

/// Whether a missing report entry means "code never measured" rather than "no code here".
pub fn is_translation_unit(path: &str) -> bool {
    matches!(
        Path::new(path).extension().and_then(|s| s.to_str()),
        Some(
            "c" | "cc"
                | "cpp"
                | "cxx"
                | "py"
                | "go"
                | "rb"
                | "js"
                | "jsx"
                | "mjs"
                | "ts"
                | "tsx"
                | "cs"
                | "kt"
                | "php"
                | "dart"
                | "swift"
                | "m"
                | "mm"
                | "rs"
        )
    )
}

/// Whether a repository-relative `path` equals `scope` or lies below it as a directory prefix.
pub fn in_scope(path: &str, scope: &str) -> bool {
    let s = scope.trim_start_matches("./");
    let dir = s.trim_end_matches('/');
    !dir.is_empty() && (path == dir || path.strip_prefix(dir).is_some_and(|t| t.starts_with('/')))
}

/// Changed lines whose file matches any of `scopes`.
pub fn scope_changed(changed: &Changed, scopes: &[String]) -> Changed {
    changed
        .iter()
        .filter(|(f, _)| scopes.iter().any(|s| in_scope(f, s)))
        .map(|(f, l)| (f.clone(), l.clone()))
        .collect()
}

/// Judge one gated requirement against the coverage reports of fresh records.
///
/// Rule: a report entry exists for the requirement (entries named with its id; entries of other
/// requirements never count);
/// no entry is `unavailable`; every entry's toolchain is in `verified`; every changed executable
/// line in `paths` is `covered by test`; a changed translation unit the report lacks is missing;
/// a `reason not covered` line is missing and names `file:line`. Non-executable changed lines
/// claim nothing, and a gate that claims no executable line at all is missing too.
///
/// # Parameters
/// - `id`: Task requirement id.
/// - `paths`: The requirement's `coverage_paths`.
/// - `changed`: Changed lines against the task baseline, limited to the source roots.
/// - `reports`: Coverage report documents from fresh, non-focused passed stages.
/// - `verified`: Toolchain ids the repository policy accepts for a gate.
///
/// # Returns
/// The verdict counts and one problem per unmet condition; empty problems mean the gate passed.
pub fn judge_gate(
    id: &str,
    paths: &[String],
    changed: &Changed,
    reports: &[&Value],
    verified: &[String],
) -> (Value, Vec<String>) {
    let all: Vec<&Value> = reports
        .iter()
        .flat_map(|r| r["requirements"].as_array().into_iter().flatten())
        .collect();
    // Only the requirement's own entries count: another requirement's lines prove nothing here.
    let entries: Vec<&Value> = all.into_iter().filter(|e| e["id"] == id).collect();
    let mut problems = vec![];
    let (mut covered, mut not_covered, mut unavailable, mut non_executable) = (0, 0, 0, 0);
    if reports.is_empty() {
        problems.push(format!(
            "{id}: gate has no fresh coverage report; select a profile whose stage writes one"
        ));
    } else if entries.is_empty() {
        problems.push(format!(
            "{id}: no coverage entry for this requirement; the coverage stage must run for this task"
        ));
    }
    let mut usable = vec![];
    for e in &entries {
        let eid = e["id"].as_str().unwrap_or("");
        if e["result"] == UNAVAILABLE {
            unavailable += 1;
            problems.push(format!(
                "{id}: {UNAVAILABLE} coverage for {eid}: {}",
                e["reason"].as_str().unwrap_or("no reason recorded")
            ));
            continue;
        }
        let toolchain = e["toolchain"].as_str().unwrap_or(UNKNOWN_TOOLCHAIN);
        if !verified.iter().any(|v| v == toolchain) {
            problems.push(format!(
                "{id}: coverage toolchain {toolchain} is not verified for a gate (entry {eid}; verified: {})",
                if verified.is_empty() { "none".to_owned() } else { verified.join(", ") }
            ));
            continue;
        }
        usable.push(*e);
    }
    if !usable.is_empty() {
        let mut reported = BTreeSet::new();
        let mut ran = BTreeSet::new();
        let mut missed: BTreeMap<(String, usize), String> = BTreeMap::new();
        for e in &usable {
            for f in e["reported_files"].as_array().into_iter().flatten() {
                reported.extend(f.as_str().map(str::to_owned));
            }
            for l in e["lines"].as_array().into_iter().flatten() {
                let (Some(file), Some(line)) = (l["file"].as_str(), l["line"].as_u64()) else {
                    continue;
                };
                reported.insert(file.to_owned());
                let key = (file.to_owned(), line as usize);
                if l["result"] == COVERED {
                    ran.insert(key);
                } else if l["result"] == NOT_COVERED {
                    let reason = l["reason"].as_str().unwrap_or("not executed");
                    missed.insert(key, reason.to_owned());
                }
            }
        }
        for (file, lines) in scope_changed(changed, paths) {
            if !reported.contains(&file) && is_translation_unit(&file) {
                not_covered += 1;
                problems.push(format!(
                    "{id}: {file}: changed file is missing from the coverage report"
                ));
                continue;
            }
            for line in lines {
                let key = (file.clone(), line);
                if ran.contains(&key) {
                    covered += 1;
                } else if let Some(reason) = missed.get(&key) {
                    not_covered += 1;
                    problems.push(format!("{id}: {file}:{line}: {NOT_COVERED}: {reason}"));
                } else {
                    non_executable += 1;
                }
            }
        }
        if covered == 0 && not_covered == 0 {
            problems.push(format!(
                "{id}: no changed executable line in coverage_paths was claimed by the coverage report"
            ));
        }
    }
    let result = if problems.is_empty() {
        COVERED
    } else if unavailable > 0 {
        UNAVAILABLE
    } else {
        NOT_COVERED
    };
    (
        json!({"result":result,"covered_lines":covered,"not_covered_lines":not_covered,"unavailable_entries":unavailable,"non_executable_lines":non_executable}),
        problems,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const V: &str = "c-apple-clang-llvm";

    fn paths() -> Vec<String> {
        vec!["src/".into()]
    }
    fn changed() -> Changed {
        Changed::from([("src/a.c".to_owned(), BTreeSet::from([2usize, 3]))])
    }
    fn report(entry: Value) -> Value {
        json!({"kind":REPORT_KIND,"requirements":[entry]})
    }
    fn judge(entry: Value) -> (Value, Vec<String>) {
        let r = report(entry);
        judge_gate("R1", &paths(), &changed(), &[&r], &[V.to_owned()])
    }

    #[test]
    fn covered_lines_pass_and_non_executable_lines_claim_nothing() {
        let (v, p) = judge(json!({"id":"R1","toolchain":V,"reported_files":["src/a.c"],
            "lines":[{"file":"src/a.c","line":2,"result":COVERED}]}));
        assert!(p.is_empty(), "{p:?}");
        assert_eq!(v["covered_lines"], 1);
        assert_eq!(v["non_executable_lines"], 1);
    }

    #[test]
    fn uncovered_line_names_file_and_line() {
        let (_, p) = judge(json!({"id":"R1","toolchain":V,"reported_files":["src/a.c"],
            "lines":[{"file":"src/a.c","line":2,"result":COVERED},
                     {"file":"src/a.c","line":3,"result":NOT_COVERED,"reason":"not executed"}]}));
        assert_eq!(p.len(), 1);
        assert!(p[0].contains("R1") && p[0].contains("src/a.c:3"), "{p:?}");
    }

    #[test]
    fn changed_unit_absent_from_report_is_missing() {
        let (_, p) = judge(json!({"id":"R1","toolchain":V,"reported_files":["src/b.c"],
            "lines":[{"file":"src/b.c","line":1,"result":COVERED}]}));
        assert!(p.iter().any(|s| s.contains("src/a.c")), "{p:?}");
    }

    #[test]
    fn unavailable_unverified_and_empty_reports_are_missing() {
        let (v, p) = judge(json!({"id":"R1","result":UNAVAILABLE,"reason":"tool missing"}));
        assert_eq!(v["result"], UNAVAILABLE);
        assert!(p[0].contains("tool missing"));
        let (_, p) = judge(json!({"id":"R1","toolchain":"c-gcc-gcov","lines":[]}));
        assert!(
            p[0].contains("c-gcc-gcov") && p[0].contains("not verified"),
            "{p:?}"
        );
        let (_, p) = judge(json!({"id":"R1","lines":[]}));
        assert!(p[0].contains(UNKNOWN_TOOLCHAIN), "{p:?}");
        let (_, p) = judge_gate("R1", &paths(), &changed(), &[], &[V.to_owned()]);
        assert!(p[0].contains("no fresh coverage report"));
    }

    #[test]
    fn gate_with_no_entry_for_the_requirement_is_a_gap_not_a_fallback() {
        // Another requirement's entry covers the changed lines; R1 must not borrow it.
        let other = report(
            json!({"id":"pilot","toolchain":V,"reported_files":["src/a.c"],
            "lines":[{"file":"src/a.c","line":2,"result":COVERED},
                     {"file":"src/a.c","line":3,"result":COVERED}]}),
        );
        let (v, p) = judge_gate("R1", &paths(), &changed(), &[&other], &[V.to_owned()]);
        assert_eq!(
            p,
            ["R1: no coverage entry for this requirement; the coverage stage must run for this task"],
            "{p:?}"
        );
        assert_ne!(v["result"], COVERED);
        // A fresh report with no entries at all is the same problem, not "no fresh report".
        let empty = json!({"kind":REPORT_KIND,"requirements":[]});
        let (_, p) = judge_gate("R1", &paths(), &changed(), &[&empty], &[V.to_owned()]);
        assert!(
            p[0].contains("no coverage entry for this requirement"),
            "{p:?}"
        );
    }

    #[test]
    fn nothing_claimed_is_missing() {
        let (_, p) = judge_gate(
            "R1",
            &paths(),
            &Changed::new(),
            &[&report(json!({"id":"R1","toolchain":V,"lines":[]}))],
            &[V.to_owned()],
        );
        assert!(p[0].contains("no changed executable line"), "{p:?}");
    }
}
