//! Build-warning gate that mirrors pubnub/c-sharp `build-warnings/Test-NewBuildWarnings.ps1`.
//! Warnings come from MSBuild file logs written during report-only builds. A warning fails the gate
//! only when its ID is critical and it sits on a line changed since the merge base with `base`.
//! Warnings without a line count as new when their file or project file changed.
use crate::WarningGate;
use regex::Regex;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    process::Command,
};

/// Result of one gate evaluation. `blocked` means the gate could not run (exit 2 in the script).
pub struct Outcome {
    pub passed: bool,
    pub blocked: bool,
    pub diagnostics: Vec<String>,
    pub markdown: String,
}

struct Warning {
    id: String,
    file: Option<String>,
    raw_file: String,
    line: u64,
    column: u64,
    message: String,
    project: Option<String>,
}

fn blocked(message: String) -> Outcome {
    Outcome {
        passed: false,
        blocked: true,
        diagnostics: vec![message.clone()],
        markdown: format!("## New build warnings\n\n{message}\n"),
    }
}

fn git(root: &Path, args: &[&str]) -> Option<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Repository-relative path for an absolute MSBuild path, or None when outside the checkout.
fn repo_path(roots: &[String], value: &str) -> Option<String> {
    let normalized = value.replace('\\', "/");
    roots.iter().find_map(|root| {
        normalized
            .strip_prefix(&format!("{}/", root.trim_end_matches('/')))
            .map(str::to_string)
    })
}

fn parse_logs(
    text: &str,
    pattern: &Regex,
    out: &mut BTreeMap<String, Warning>,
    roots: &[String],
) -> usize {
    let mut reported = 0;
    for line in text.lines() {
        let Some(m) = pattern.captures(line) else {
            continue;
        };
        reported += 1;
        let raw_file = m["file"].trim().to_string();
        let file = repo_path(roots, &raw_file);
        let project = m.name("proj").and_then(|p| {
            let path = p.as_str().split("::TargetFramework=").next()?;
            repo_path(roots, path)
        });
        let line_no: u64 = m
            .name("line")
            .and_then(|v| v.as_str().parse().ok())
            .unwrap_or(0);
        let column: u64 = m
            .name("col")
            .and_then(|v| v.as_str().parse().ok())
            .unwrap_or(0);
        let id = m["id"].to_uppercase();
        let message = m["msg"].to_string();
        let location = file
            .clone()
            .unwrap_or_else(|| raw_file.clone())
            .to_lowercase();
        let key = format!("{id}|{location}|{line_no}|{column}|{message}");
        let warning = out.entry(key).or_insert(Warning {
            id,
            file,
            raw_file,
            line: line_no,
            column,
            message,
            project: None,
        });
        if warning.project.is_none() {
            warning.project = project;
        }
    }
    reported
}

/// Changed inclusive line ranges per repository-relative file.
type ChangedLines = BTreeMap<String, Vec<(u64, u64)>>;

fn changed_lines(root: &Path, base: &str) -> Result<(String, ChangedLines), String> {
    let merge_base = git(root, &["merge-base", base, "HEAD"])
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            format!("no merge base between '{base}' and HEAD; fetch full history or pass base")
        })?;
    let diff = git(
        root,
        &[
            "-c",
            "core.quotePath=false",
            "diff",
            "--no-color",
            "--no-ext-diff",
            "--unified=0",
            "-M",
            "--diff-filter=AMR",
            "--src-prefix=a/",
            "--dst-prefix=b/",
            &merge_base,
            "--",
        ],
    )
    .ok_or("git diff against the merge base failed")?;
    let hunk = Regex::new(r"^@@ -\d+(?:,\d+)? \+(?P<start>\d+)(?:,(?P<count>\d+))? @@").unwrap();
    let mut changed: BTreeMap<String, Vec<(u64, u64)>> = BTreeMap::new();
    let mut current: Option<String> = None;
    let mut previous = String::new();
    for text in diff.lines() {
        let is_header = text.starts_with("+++ ") && previous.starts_with("--- ");
        previous = text.to_string();
        if is_header {
            current = text[4..]
                .strip_prefix("b/")
                .map(|p| p.trim_end().to_string());
            if let Some(path) = &current {
                changed.entry(path.clone()).or_default();
            }
        } else if let (Some(path), Some(m)) = (&current, hunk.captures(text)) {
            let start: u64 = m["start"].parse().unwrap_or(0);
            let count: u64 = m
                .name("count")
                .and_then(|c| c.as_str().parse().ok())
                .unwrap_or(1);
            if count > 0 {
                changed
                    .entry(path.clone())
                    .or_default()
                    .push((start, start + count - 1));
            }
        }
    }
    let untracked = git(
        root,
        &[
            "-c",
            "core.quotePath=false",
            "ls-files",
            "--others",
            "--exclude-standard",
        ],
    )
    .unwrap_or_default();
    for path in untracked.lines().filter(|p| !p.is_empty()) {
        changed.insert(path.to_string(), vec![(1, u64::MAX)]);
    }
    Ok((merge_base, changed))
}

/// Evaluate the gate for the logs in `run`. Logs are the files named in the gate, relative to `run`.
pub fn evaluate(root: &Path, gate: &WarningGate, run: &Path) -> Outcome {
    let (merge_base, changed) = match changed_lines(root, &gate.base) {
        Ok(v) => v,
        Err(e) => return blocked(e),
    };
    let mut roots = vec![root.to_string_lossy().replace('\\', "/")];
    if let Ok(real) = harness_core::paths::canonicalize(root) {
        roots.push(real.to_string_lossy().replace('\\', "/"));
    }
    let pattern = Regex::new(
        r"^(?P<file>.+?)(?:\((?P<line>\d+)(?:,(?P<col>\d+))?(?:,\d+,\d+)?\))?\s*:\s+warning\s+(?P<id>[A-Za-z]+\d+)\s*:\s*(?P<msg>.*?)(?:\s+\[(?P<proj>[^\[\]]+)\])?\s*$",
    )
    .unwrap();
    let mut unique: BTreeMap<String, Warning> = BTreeMap::new();
    let mut reported = 0;
    for name in &gate.logs {
        let path: PathBuf = run.join(name);
        match fs::read_to_string(&path) {
            Ok(text) => reported += parse_logs(&text, &pattern, &mut unique, &roots),
            Err(_) => return blocked(format!("build log missing: {name}")),
        }
    }
    let critical: BTreeSet<&str> = gate.critical.iter().map(String::as_str).collect();
    let is_new = |w: &Warning| -> bool {
        match (&w.file, w.line) {
            (Some(file), line) if line > 0 => changed
                .get(file)
                .is_some_and(|ranges| ranges.iter().any(|(s, e)| line >= *s && line <= *e)),
            (Some(file), _) if changed.contains_key(file) => true,
            _ => w.project.as_ref().is_some_and(|p| changed.contains_key(p)),
        }
    };
    let mut new: Vec<&Warning> = unique.values().filter(|w| is_new(w)).collect();
    new.sort_by_key(|w| {
        (
            !critical.contains(w.id.as_str()),
            w.file.clone(),
            w.line,
            w.column,
            w.id.clone(),
        )
    });
    let critical_count = new
        .iter()
        .filter(|w| critical.contains(w.id.as_str()))
        .count();
    let short = &merge_base[..merge_base.len().min(10)];
    let headline = format!(
        "{} unique warning(s) in the build ({reported} reported); {} on changed lines since {short} ({}): {critical_count} critical",
        unique.len(),
        new.len(),
        gate.base
    );
    let location = |w: &Warning| {
        let mut text = w.file.clone().unwrap_or_else(|| w.raw_file.clone());
        if w.line > 0 {
            text.push_str(&format!(":{}", w.line));
        }
        if w.column > 0 {
            text.push_str(&format!(":{}", w.column));
        }
        text
    };
    let mut markdown = String::from("## New build warnings\n\n");
    markdown.push_str(&format!("{headline}.\n\n"));
    let mut diagnostics = vec![];
    if !new.is_empty() {
        markdown.push_str(
            "| Severity | ID | Location | Message | Project |\n| --- | --- | --- | --- | --- |\n",
        );
        for w in new.iter().take(300) {
            let is_critical = critical.contains(w.id.as_str());
            let severity = if is_critical {
                "**critical**"
            } else {
                "warning"
            };
            let project = w.project.clone().unwrap_or_default();
            markdown.push_str(&format!(
                "| {severity} | {} | `{}` | {} | {} |\n",
                w.id,
                location(w),
                w.message.replace('|', "\\|"),
                project.replace('|', "\\|")
            ));
        }
        markdown.push_str("\nCritical IDs are listed in the configured critical-warnings file.\n");
        diagnostics.extend(new.iter().take(300).map(|w| {
            let tag = if critical.contains(w.id.as_str()) {
                "critical"
            } else {
                "warning"
            };
            format!("{tag} {}: {} {}", w.id, location(w), w.message)
        }));
    }
    let passed = critical_count == 0;
    diagnostics.insert(
        0,
        if passed {
            format!("OK: {headline}")
        } else {
            format!("FAIL: {headline}")
        },
    );
    Outcome {
        passed,
        blocked: false,
        diagnostics,
        markdown,
    }
}
