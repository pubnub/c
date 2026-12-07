//! Bounded compiler, linker, sanitizer and test diagnostic presentation.
//!
//! Preserves context within each output stream, deduplicates complete blocks, and explicitly
//! marks truncation. Summaries never decide process success; full logs remain authoritative.
//!
//! # Usage
//! Call `summarize` with log paths and stream labels, then `render` for console lines.

use regex::Regex;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::File,
    io::{BufRead, BufReader, Read, Seek, SeekFrom},
    path::Path,
    sync::OnceLock,
};

const MAX_SCAN_BYTES: u64 = 8 * 1024 * 1024;
const MAX_SCAN_LINES: usize = 100_000;
const MAX_BLOCK_LINES: usize = 48;
const MAX_BLOCKS: usize = 8;
const MAX_SUMMARY_CHARS: usize = 24_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
/// One diagnostic and its associated context, bounded for presentation.
pub struct Block {
    pub kind: String,
    pub severity: String,
    pub stream: String,
    pub start_line: usize,
    pub lines: Vec<String>,
    pub occurrences: usize,
    pub truncated: bool,
    #[serde(default)]
    pub tail: bool,
}
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
/// Bounded diagnostic blocks with counters and explicit omission/fallback flags.
pub struct Summary {
    pub blocks: Vec<Block>,
    pub observed_blocks: usize,
    pub omitted_blocks: usize,
    pub scan_truncated: bool,
    pub fallback_used: bool,
}
/// Return the lazily initialized ANSI control-sequence removal pattern.
fn ansi() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\x1b\[[0-?]*[ -/]*[@-~]").expect("constant regex"))
}
/// Return the lazily initialized compiler error/warning recognition pattern.
fn compiler() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(?:^|:\s|\)\s*:\s*)(?:fatal\s+)?(error|warning)(?:\s+[A-Z]+\d+)?\s*:")
            .expect("constant regex")
    })
}
/// Classify a primary diagnostic line by kind and severity, or return None.
///
/// # Parameters
/// - `line`: Logical source/log line, or its one-based location.
fn anchor(line: &str) -> Option<(&'static str, &'static str)> {
    let lower = line.to_lowercase();
    if [
        "undefined reference",
        "undefined symbols for architecture",
        "unresolved external symbol",
        "ld.lld: error",
        "linker command failed",
        "lnk1120",
        "lnk2019",
    ]
    .iter()
    .any(|s| lower.contains(s))
    {
        return Some(("linker", "error"));
    }
    if [
        "error: addresssanitizer",
        "warning: threadsanitizer",
        "runtime error:",
        "error: leaksanitizer",
        "undefinedbehaviorsanitizer",
    ]
    .iter()
    .any(|s| lower.contains(s))
    {
        return Some(("sanitizer", "error"));
    }
    if let Some(cap) = compiler().captures(line) {
        return Some((
            "compiler",
            if cap[1].eq_ignore_ascii_case("warning") {
                "warning"
            } else {
                "error"
            },
        ));
    }
    if lower.starts_with("cmake error") || lower.starts_with("blocked:") {
        return Some(("tool", "error"));
    }
    if lower.contains("***failed")
        || lower.contains("***exception")
        || lower.contains("***timeout")
        || lower.contains("[  failed  ]")
        || lower.starts_with("fail ")
        || lower.contains("assertion failed")
        || lower.contains("assertion `")
    {
        return Some(("test", "error"));
    }
    None
}
/// Recognize diagnostic continuation text such as source excerpts, notes and stack frames.
///
/// # Parameters
/// - `line`: Logical source/log line, or its one-based location.
fn context(line: &str) -> bool {
    let l = line.to_lowercase();
    l.contains("in instantiation")
        || l.contains("required from")
        || l.contains("in substitution")
        || l.contains("in file included from")
        || l.contains("in function")
        || l.contains("in member function")
        || l.contains("while substituting")
        || l.contains("see reference to")
}
/// Limit one displayed line and return whether truncation occurred.
///
/// # Parameters
/// - `line`: Logical source/log line, or its one-based location.
fn bounded_line(line: &str) -> (String, bool) {
    let truncated = line.chars().count() > 1600;
    (line.chars().take(1600).collect(), truncated)
}
/// Append a bounded diagnostic line while enforcing the per-block limit.
///
/// # Parameters
/// - `block`: Diagnostic block being accumulated.
/// - `line`: Logical source/log line, or its one-based location.
fn push_line(block: &mut Block, line: &str) {
    if block.lines.len() < MAX_BLOCK_LINES {
        let (line, cut) = bounded_line(line);
        block.truncated |= cut;
        block.lines.push(line);
    } else {
        block.truncated = true;
    }
}
/// Group one labeled stream into diagnostic blocks, preserving template preambles and related context.
///
/// # Parameters
/// - `lines`: Ordered lines from one stream.
/// - `stream`: Stream label retained in diagnostics.
fn parse_stream(lines: &[String], stream: &str) -> Vec<Block> {
    let mut result = vec![];
    let mut current: Option<Block> = None;
    let mut preamble: Vec<(usize, String)> = vec![];
    for (index, line) in lines.iter().enumerate() {
        if let Some((kind, severity)) = anchor(line) {
            if let Some(block) = current.take() {
                result.push(block);
            }
            let mut block = Block {
                kind: kind.into(),
                severity: severity.into(),
                stream: stream.into(),
                start_line: index + 1,
                lines: vec![],
                occurrences: 1,
                truncated: false,
                tail: false,
            };
            if !preamble.is_empty() {
                block.start_line = preamble[0].0;
                for (_, line) in preamble.drain(..) {
                    push_line(&mut block, &line);
                }
            }
            push_line(&mut block, line);
            current = Some(block);
        } else if context(line) {
            if let Some(block) = current.as_mut() {
                push_line(block, line);
            }
            if preamble.len() == 16 {
                preamble.remove(0);
            }
            preamble.push((index + 1, line.clone()));
        } else if let Some(block) = current.as_mut() {
            // Preserve notes, carets, candidate signatures, symbols and stack frames as a block.
            if line.is_empty() && block.lines.last().is_some_and(|s| s.is_empty()) {
                continue;
            }
            push_line(block, line);
        } else if !preamble.is_empty() && preamble.len() < 16 {
            preamble.push((index + 1, line.clone()));
        }
    }
    if let Some(block) = current {
        result.push(block);
    }
    result
}
/// Read bounded log regions, prioritize and deduplicate diagnostic blocks, and use a bounded tail for unrecognized failures. Unreadable files are skipped.
///
/// # Parameters
/// - `paths`: Log paths paired with stream labels, such as stderr or stdout.
/// - `failed`: Whether execution failed; enables unknown-format fallback.
/// # Example
/// ```text
/// let summary = summarize(&[(Path::new("build.stderr.log"), "stderr")], true);
/// let lines = render(&summary);
/// ```
pub fn summarize(paths: &[(&Path, &str)], failed: bool) -> Summary {
    let mut summary = Summary::default();
    let mut blocks = vec![];
    let mut fallback = vec![];
    for (path, stream) in paths {
        let Ok(file) = File::open(path) else {
            continue;
        };
        let length = file.metadata().map(|m| m.len()).unwrap_or(0);
        summary.scan_truncated |= length > MAX_SCAN_BYTES;
        let reader = BufReader::new(file.take(MAX_SCAN_BYTES));
        let mut lines = vec![];
        for (index, line) in reader.lines().enumerate() {
            if index == MAX_SCAN_LINES {
                summary.scan_truncated = true;
                break;
            }
            let Ok(line) = line else {
                summary.scan_truncated = true;
                break;
            };
            let line = crate::process::strip_log_timestamp(&line);
            lines.push(ansi().replace_all(line, "").into_owned());
        }
        blocks.extend(parse_stream(&lines, stream));
        let mut tail_lines = vec![];
        if length > MAX_SCAN_BYTES {
            if let Ok(mut tail_file) = File::open(path) {
                let offset = length.saturating_sub(256 * 1024).max(MAX_SCAN_BYTES);
                if tail_file.seek(SeekFrom::Start(offset)).is_ok() {
                    let mut bytes = vec![];
                    if tail_file.take(256 * 1024).read_to_end(&mut bytes).is_ok() {
                        let text = String::from_utf8_lossy(&bytes);
                        tail_lines = text
                            .lines()
                            .skip(1)
                            .map(|s| {
                                let s = crate::process::strip_log_timestamp(s);
                                ansi().replace_all(s, "").into_owned()
                            })
                            .collect();
                        let mut tail_blocks = parse_stream(&tail_lines, stream);
                        for block in &mut tail_blocks {
                            block.tail = true;
                            block.start_line = 0;
                        }
                        blocks.extend(tail_blocks);
                    }
                }
            }
        }
        let from_tail = !tail_lines.is_empty();
        let fallback_lines = if from_tail { &tail_lines } else { &lines };
        if !fallback_lines.is_empty() {
            let mut tail = Block {
                kind: "unclassified".into(),
                severity: "error".into(),
                stream: (*stream).into(),
                start_line: if from_tail {
                    0
                } else {
                    lines.len().saturating_sub(20) + 1
                },
                lines: vec![],
                occurrences: 1,
                truncated: lines.len() > 20,
                tail: from_tail,
            };
            let window: Vec<String> = fallback_lines
                .iter()
                .skip(fallback_lines.len().saturating_sub(20))
                .cloned()
                .collect();
            for line in collapse_repeats(&window) {
                push_line(&mut tail, &line);
            }
            fallback.push(tail);
        }
    }
    if blocks.is_empty() && failed {
        blocks = fallback;
        summary.fallback_used = !blocks.is_empty();
    }
    let mut keys: BTreeMap<String, usize> = BTreeMap::new();
    let mut unique: Vec<Block> = vec![];
    for block in blocks {
        let key = block.lines.join("\n");
        if let Some(index) = keys.get(&key).copied() {
            unique[index].occurrences += 1;
        } else {
            keys.insert(key, unique.len());
            unique.push(block);
        }
    }
    unique.sort_by_key(|b| if b.severity == "error" { 0 } else { 1 });
    summary.observed_blocks = unique.len();
    let mut remaining = MAX_SUMMARY_CHARS;
    for mut block in unique {
        if summary.blocks.len() == MAX_BLOCKS || remaining == 0 {
            summary.omitted_blocks += 1;
            continue;
        }
        let mut kept = vec![];
        for line in &block.lines {
            if remaining == 0 {
                block.truncated = true;
                break;
            }
            let value: String = line.chars().take(remaining).collect();
            if value.len() < line.len() {
                block.truncated = true;
            }
            remaining = remaining.saturating_sub(value.chars().count() + 1);
            kept.push(value);
        }
        block.lines = kept;
        summary.blocks.push(block);
    }
    summary
}
/// Render summary blocks and explicit omission/truncation notices as console lines.
///
/// # Parameters
/// - `summary`: Structured diagnostic summary.
pub fn render(summary: &Summary) -> Vec<String> {
    let mut lines = vec![];
    for block in &summary.blocks {
        lines.push(format!(
            "[{} {} / {}:{}; occurrences={}]",
            block.kind,
            block.severity,
            block.stream,
            if block.tail {
                "tail".into()
            } else {
                block.start_line.to_string()
            },
            block.occurrences
        ));
        lines.extend(block.lines.clone());
        if block.truncated {
            lines.push("[block truncated; full log retained]".into());
        }
    }
    if summary.omitted_blocks > 0 {
        lines.push(format!(
            "[{} additional blocks omitted; full logs retained]",
            summary.omitted_blocks
        ));
    }
    if summary.scan_truncated {
        lines.push("[diagnostic scan bounded; inspect full logs for additional output]".into());
    }
    if summary.fallback_used {
        lines.push("[unrecognized failure format: showing bounded log tail]".into());
    }
    lines
}
/// Collapse repeated lines in first-seen order. Timestamps, process ids and long numbers are masked
/// before comparing, so per-event noise such as log timestamps still groups. Each group prints once
/// with its count, for example `line (x4)`.
fn collapse_repeats(lines: &[String]) -> Vec<String> {
    let stamp = Regex::new(r"\d{4}-\d{2}-\d{2}T[\d:.+\-]+").expect("constant regex");
    let pid = Regex::new(r"#\d+").expect("constant regex");
    let long = Regex::new(r"\d{5,}").expect("constant regex");
    let mut index: BTreeMap<String, usize> = BTreeMap::new();
    let mut groups: Vec<(String, usize)> = vec![];
    for line in lines {
        let key = long
            .replace_all(
                &pid.replace_all(&stamp.replace_all(line, "<ts>"), "#<pid>"),
                "<n>",
            )
            .into_owned();
        match index.get(&key) {
            Some(&at) => groups[at].1 += 1,
            None => {
                index.insert(key, groups.len());
                groups.push((line.clone(), 1));
            }
        }
    }
    groups
        .into_iter()
        .map(|(line, count)| {
            if count > 1 {
                format!("{line} (x{count})")
            } else {
                line
            }
        })
        .collect()
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_lines_collapse_with_counts_and_masked_stamps() {
        let lines: Vec<String> = [
            "D, [2026-11-24T10:53:43.173073 #26703] DEBUG -- client created",
            "D, [2026-11-24T10:53:44.000000 #26999] DEBUG -- client created",
            "PHP Deprecated:  APNS is deprecated on line 70",
            "PHP Deprecated:  APNS is deprecated on line 70",
            "other failure text",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let out = collapse_repeats(&lines);
        assert_eq!(out.len(), 3, "{out:?}");
        assert!(out[0].ends_with("(x2)"), "{out:?}");
        assert!(out[1].ends_with("(x2)"), "{out:?}");
        assert_eq!(out[2], "other failure text");
    }
    /// Check summary.
    fn summary(text: &str, failed: bool) -> Summary {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("log");
        std::fs::write(&p, text).unwrap();
        summarize(&[(&p, "stderr")], failed)
    }
    #[test]
    /// Check gcc template block keeps context.
    fn gcc_template_block_keeps_context() {
        let lines = [
            "x.cpp: In instantiation of 'void f(T)':",
            "x.cpp:9: required from here",
            "x.cpp:2:3: error: no member named value",
            "    2 | t.value();",
            "      |   ^~~~~",
            "x.cpp:1: note: candidate f(T)",
            "  candidate signature",
        ]
        .map(str::to_string);
        let blocks = parse_stream(&lines, "stderr");
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].lines.len(), 7);
    }
    #[test]
    /// Check clang notes after error are not dropped.
    fn clang_notes_after_error_are_not_dropped() {
        let s=summary("a.cpp:2: error: invalid type\na.cpp:8: note: in instantiation of template requested here\n  f<X>();\n  ^~~~~~\n",true);
        assert!(s.blocks[0]
            .lines
            .iter()
            .any(|l| l.contains("requested here")));
        assert!(s.blocks[0].lines.iter().any(|l| l.contains("^~~~~~")));
    }
    #[test]
    /// Check msvc and linker blocks.
    fn msvc_and_linker_blocks() {
        assert_eq!(
            anchor("C:\\repo\\a.cpp(18,4): error C2039: no member"),
            Some(("compiler", "error"))
        );
        assert_eq!(
            anchor("a.obj : error LNK2019: unresolved external symbol _create"),
            Some(("linker", "error"))
        );
        assert_eq!(
            anchor("Undefined symbols for architecture arm64:"),
            Some(("linker", "error"))
        );
        let s=summary("Undefined symbols for architecture arm64:\n  \"_pn_create\", referenced from:\n      wrapper.o\nld: symbol(s) not found\n",true);
        assert!(s.blocks[0].lines.iter().any(|l| l.contains("wrapper.o")));
    }
    #[test]
    /// Check sanitizer stack is kept.
    fn sanitizer_stack_is_kept() {
        let s=summary("ERROR: AddressSanitizer: heap-use-after-free\n    #0 release /src/a.c:10\n    #1 destroy /src/b.cpp:20\nSUMMARY: AddressSanitizer: heap-use-after-free\n",true);
        assert_eq!(s.blocks[0].kind, "sanitizer");
        assert!(s.blocks[0].lines.iter().any(|l| l.contains("#1 destroy")));
    }
    #[test]
    /// Check duplicate blocks have occurrence counts.
    fn duplicate_blocks_have_occurrence_counts() {
        let s = summary(
            "a.cpp:1: error: bad\n  bad();\n  ^~~\na.cpp:1: error: bad\n  bad();\n  ^~~\n",
            true,
        );
        assert_eq!(s.blocks.len(), 1);
        assert_eq!(s.blocks[0].occurrences, 2);
    }
    #[test]
    /// Check unknown failure has a bounded tail.
    fn unknown_failure_has_a_bounded_tail() {
        let s = summary(
            "unexpected custom tool result\nno recognized diagnostics\n",
            true,
        );
        assert!(s.fallback_used);
        assert!(s.blocks[0].lines[0].contains("custom tool"));
    }
    #[test]
    /// Check truncation is explicit.
    fn truncation_is_explicit() {
        let text = format!(
            "a.cpp:1: error: bad\n{}",
            (0..100).fold(String::new(), |mut output, n| {
                use std::fmt::Write as _;
                writeln!(output, "candidate {n}").unwrap();
                output
            })
        );
        let s = summary(&text, true);
        assert!(s.blocks[0].truncated);
        assert!(render(&s).iter().any(|s| s.contains("block truncated")));
    }
    #[test]
    /// Check logs are not mistaken for compiler success.
    fn logs_are_not_mistaken_for_compiler_success() {
        assert!(anchor("[100%] Built target error_reporting").is_none());
    }
}
