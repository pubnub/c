//! Commit-message format check for the template in `.github/pull_request_template.md`.
//!
//! Why: the release bot builds the change log from the same text, so a malformed message breaks
//! release notes. Rules live here, not in the shared engine, because the types, the limits and the
//! trailer ban are SDK policy.
use harness_core::*;
use regex::Regex;
use std::path::Path;

/// Allowed types in change-log order; entries in one message must follow this order.
const TYPES: [&str; 9] = [
    "feat", "fix", "perf", "refactor", "style", "build", "test", "docs", "ci",
];
const SUBJECT_MAX: usize = 60;
const LINE_MAX: usize = 100;

/// One broken rule at a 1-based line of the message file.
#[derive(Debug, PartialEq, Eq)]
pub struct Violation {
    pub line: usize,
    pub rule: &'static str,
    pub detail: String,
}

fn violation(line: usize, rule: &'static str, detail: impl Into<String>) -> Violation {
    Violation {
        line,
        rule,
        detail: detail.into(),
    }
}

/// Validate a whole message. Lines starting with `#` are Git comments and are skipped, but keep
/// their numbers so reported lines match the file the author sees.
pub fn validate(message: &str) -> Vec<Violation> {
    let header_re = Regex::new(r"^([A-Za-z]+)(?:\(([^)]*)\))?(!)?: (.*)$").expect("header regex");
    let later_header_re = Regex::new(r"^[a-z]+(?:\([^)]*\))?!?: \S").expect("entry regex");
    let footer_re =
        Regex::new(r"^(?:Closes|Fixes|Refs|BREAKING[ -]CHANGES?)\b").expect("footer regex");
    let trailer_re = Regex::new(r"(?i)^co-authored-by\s*:").expect("trailer regex");
    let mut found = Vec::new();
    let lines: Vec<(usize, &str)> = message
        .lines()
        .enumerate()
        .map(|(i, l)| (i + 1, l.trim_end_matches('\r')))
        .filter(|(_, l)| !l.starts_with('#'))
        .collect();
    if lines.iter().all(|(_, l)| l.trim().is_empty()) {
        return vec![violation(1, "empty", "the message is empty")];
    }
    let mut previous_blank = true;
    let mut seen_header = false;
    // Highest type rank so far, and the body/footer state of the current entry.
    let mut last_rank = 0usize;
    let mut has_body = false;
    let mut in_footer = false;
    for (n, text) in lines.iter().copied() {
        if text.chars().count() > LINE_MAX {
            found.push(violation(
                n,
                "line-length",
                format!("line is longer than {LINE_MAX} characters"),
            ));
        }
        if trailer_re.is_match(text) {
            found.push(violation(
                n,
                "co-authored-by",
                "a Co-Authored-By trailer is not allowed",
            ));
        }
        if text.trim().is_empty() {
            previous_blank = true;
            continue;
        }
        let is_header = !seen_header || (previous_blank && later_header_re.is_match(text));
        if is_header {
            seen_header = true;
            has_body = false;
            in_footer = false;
            if text.chars().count() > SUBJECT_MAX {
                found.push(violation(
                    n,
                    "subject-length",
                    format!("subject is longer than {SUBJECT_MAX} characters"),
                ));
            }
            match header_re.captures(text) {
                None => found.push(violation(n, "format", "expected `type(scope): subject`")),
                Some(c) => {
                    let kind = &c[1];
                    match TYPES.iter().position(|t| *t == kind) {
                        None => found.push(violation(
                            n,
                            "type",
                            format!("type `{kind}` is not allowed; use {}", TYPES.join(", ")),
                        )),
                        Some(rank) => {
                            if rank < last_rank {
                                found.push(violation(
                                    n,
                                    "order",
                                    format!(
                                        "entry `{kind}` must come before `{}`; order is {}",
                                        TYPES[last_rank],
                                        TYPES.join(", ")
                                    ),
                                ));
                            } else {
                                last_rank = rank;
                            }
                        }
                    }
                    if c.get(2).is_none_or(|s| s.as_str().trim().is_empty()) {
                        found.push(violation(
                            n,
                            "scope",
                            "scope is required: `type(scope): ...`",
                        ));
                    }
                    if c[4].trim().is_empty() {
                        found.push(violation(n, "subject", "subject is empty"));
                    }
                }
            }
        } else if previous_blank && footer_re.is_match(text) {
            in_footer = true;
            if !has_body {
                found.push(violation(n, "footer", "a footer needs a body before it"));
            }
        } else if !in_footer && previous_blank {
            has_body = true;
        } else if in_footer && previous_blank {
            found.push(violation(n, "footer", "body text may not follow a footer"));
        }
        previous_blank = false;
    }
    found
}

/// Violations for breaks that the active task's ABI record confirms when the message has no
/// `BREAKING CHANGES:` footer. No active task of this checkout, or an unreadable record, adds none:
/// the check also runs in CI, where there is no task.
fn breaking_footer(root: &Path, message: &str) -> Vec<Violation> {
    let footer = Regex::new(r"(?m)^BREAKING[ -]CHANGES?:").expect("footer regex");
    if footer.is_match(message) {
        return vec![];
    }
    let Some((_, file)) =
        crate::abi::active_task_input(root).and_then(|input| crate::abi::record_path(root, &input))
    else {
        return vec![];
    };
    let Some(record) = std::fs::read(file)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
    else {
        return vec![];
    };
    record["declared"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|d| d["status"] == "confirmed")
        .filter_map(|d| d["subject"].as_str())
        .map(|subject| {
            violation(
                1,
                "breaking-footer",
                format!("the task confirmed a breaking change in {subject}; add a `BREAKING CHANGES:` footer to its entry"),
            )
        })
        .collect()
}

/// Check the message file and print each violation as `line N: rule: detail` on stderr.
/// Exit 1 on any violation so a `commit-msg` hook refuses the commit.
pub fn run(root: &Path, files: &[String]) -> Result<i32> {
    let [file] = files else {
        return Err("check commit-message requires exactly one --file".into());
    };
    let path = root.join(file);
    let bytes = std::fs::read(&path)
        .map_err(|e| format!("cannot read commit message {}: {e}", path.display()))?;
    let message = String::from_utf8_lossy(&bytes);
    let mut found = validate(&message);
    found.extend(breaking_footer(root, &message));
    for v in &found {
        eprintln!("line {}: {}: {}", v.line, v.rule, v.detail);
    }
    if found.is_empty() {
        println!("commit message OK");
        Ok(0)
    } else {
        eprintln!("commit message rejected; format: .github/pull_request_template.md");
        Ok(1)
    }
}
