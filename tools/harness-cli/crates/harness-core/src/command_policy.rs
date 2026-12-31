//! Bounded shell-command mistake guards. This does not interpret shell programs or sandbox them.
//! Split literal commands with quote-aware separators, then inspect argv, never message substrings.
//!
//! Limits: shell functions, Git aliases, `eval`, interpreters that hide the path, command
//! substitution, dynamic paths, all option grammars and indirect writes by builds or scripts are not
//! resolved. Parsing known tokens cannot establish that an arbitrary Bash program is safe. Hook JSON,
//! including `agent_type`, is caller-supplied, so a forged hook call can fake it.
use crate::Result;

/// Split simple shell clauses, retaining redirections as tokens for a later path policy check.
/// Quoted separators stay data. Dynamic expansion is deliberately not executed or resolved.
pub fn clauses(command: &str) -> Result<Vec<Vec<String>>> {
    split_clauses(command, false)
}

/// Like `clauses`, except that `2>&1` stays in its clause, as the words `2`, the redirection token
/// and `&1`: standard error duplicated onto standard output is a redirection of that clause, not a
/// command after it. Only this exact word counts, unquoted; every other `&` still splits.
pub fn clauses_keeping_stderr_dup(command: &str) -> Result<Vec<Vec<String>>> {
    split_clauses(command, true)
}

/// Whether the unquoted `&` at byte `at` of `command` is the `&` of a word `2>&1`.
fn in_stderr_dup(command: &str, at: usize) -> bool {
    let ends_word = |c: char| c.is_whitespace() || matches!(c, ';' | '&' | '|');
    let Some(before) = command[..at].strip_suffix("2>") else {
        return false;
    };
    let Some(after) = command[at + 1..].strip_prefix('1') else {
        return false;
    };
    before.chars().next_back().is_none_or(char::is_whitespace)
        && after.chars().next().is_none_or(ends_word)
}

/// The file that a redirection writes when a character that the splitter reads as something else
/// stands between the `>` and the file: `>|FILE` and zsh `>!FILE` (write although `noclobber` is
/// set), `>&FILE` (both streams; zsh also `>&|FILE` and `>&!FILE`), each with or without blanks
/// before the file. `rest` is the command text after the `>`; so the same holds after `>>` and
/// after `&>`. A descriptor after `>&` (`>&2`, `2>&1`, `>&-`, `>&3-`) is a duplication and names
/// no file. The word is returned as written, quotes included.
fn hidden_redirect_target(rest: &str) -> Option<&str> {
    let (after, duplication) = match rest.strip_prefix('&') {
        Some(after) => match after.strip_prefix(['|', '!']) {
            Some(after) => (after, false),
            None => (after, true),
        },
        None => (rest.strip_prefix(['|', '!'])?, false),
    };
    let after = after.trim_start_matches([' ', '\t']);
    let mut quote = None;
    let mut escaped = false;
    let mut end = after.len();
    for (at, ch) in after.char_indices() {
        if escaped {
            escaped = false;
        } else if ch == '\\' && quote != Some('\'') {
            escaped = true;
        } else if matches!(ch, '\'' | '"') {
            if quote == Some(ch) {
                quote = None;
            } else if quote.is_none() {
                quote = Some(ch);
            }
        } else if quote.is_none()
            && (ch.is_whitespace() || matches!(ch, ';' | '&' | '|' | '<' | '>' | '(' | ')'))
        {
            end = at;
            break;
        }
    }
    let word = &after[..end];
    let descriptor = word.strip_suffix('-').unwrap_or(word);
    if word.is_empty() || (duplication && descriptor.chars().all(|c| c.is_ascii_digit())) {
        return None;
    }
    Some(word)
}

fn split_clauses(command: &str, keep_stderr_dup: bool) -> Result<Vec<Vec<String>>> {
    let command = without_heredoc_bodies(command)?;
    let mut segments = vec![];
    let mut expanded = String::new();
    let mut quote = None;
    let mut escaped = false;
    for (at, ch) in command.char_indices() {
        if escaped {
            expanded.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && quote != Some('\'') {
            expanded.push(ch);
            escaped = true;
            continue;
        }
        if matches!(ch, '\'' | '"') {
            if quote == Some(ch) {
                quote = None;
            } else if quote.is_none() {
                quote = Some(ch);
            }
            expanded.push(ch);
        } else if keep_stderr_dup && quote.is_none() && ch == '&' && in_stderr_dup(&command, at) {
            expanded.push(ch);
        } else if quote.is_none() && matches!(ch, ';' | '&' | '|' | '\n') {
            segments.push(std::mem::take(&mut expanded));
        } else if quote.is_none() && ch == '>' {
            // `>|`, `>&` and zsh `>!` put a separator or a `!` between the operator and its
            // target: name the target in this clause, where a redirection is looked for.
            if let Some(target) = hidden_redirect_target(&command[at + 1..]) {
                expanded.push_str(" __HARNESS_REDIRECT__ ");
                expanded.push_str(target);
            }
            expanded.push_str(" __HARNESS_REDIRECT__ ");
        } else {
            expanded.push(ch);
        }
    }
    if quote.is_some() {
        return Err("unclosed shell quote; use a simple explicit command".into());
    }
    segments.push(expanded);
    segments
        .into_iter()
        .filter(|s| !s.trim().is_empty())
        .map(|s| {
            shell_words::split(&s)
                .map(split_glued_pattern)
                .map_err(Into::into)
        })
        .collect()
}

/// A `case` pattern glued to its command (`case x in x)make`, a later `y)make`) split into the
/// pattern word and the command word, so that the command is read where a command stands. Only a
/// first word (or the word after `case WORD in`) whose text before its first `)` is pattern text.
fn split_glued_pattern(mut words: Vec<String>) -> Vec<String> {
    let at = if words.len() > 3 && words[0] == "case" && words[2] == "in" {
        3
    } else {
        0
    };
    let Some(word) = words.get(at) else {
        return words;
    };
    let Some(close) = word.find(')') else {
        return words;
    };
    let pattern = &word[..close];
    if close + 1 < word.len()
        && !pattern.is_empty()
        && pattern.chars().all(|ch| {
            ch.is_ascii_alphanumeric()
                || matches!(
                    ch,
                    '_' | '.' | '*' | '?' | '|' | '-' | '[' | ']' | '(' | '/' | '+' | ','
                )
        })
    {
        let command = word[close + 1..].to_owned();
        let pattern = word[..=close].to_owned();
        words[at] = pattern;
        words.insert(at + 1, command);
    }
    words
}

/// The denial of a command whose nested shells lie deeper than a check reads.
pub const NESTED_TOO_DEEP: &str =
    "This command is nested too deeply to check. Run the inner command directly.";
/// How many nested `bash -c` scripts every Bash check opens. A script below that is not read, and
/// the command is refused.
pub const NESTING_LIMIT: usize = 3;
/// How many levels the tool guard opens once a `harness.sh run --` is among them; that route has
/// its own refusal of what lies deeper (rule `cli-command`, in the client hook).
const RUN_NESTING_LIMIT: usize = 2;

/// Whether `argv` starts with a wrapper in the form that only looks a program up and runs
/// nothing: `command -v NAME` or `command -V NAME`, and `xcrun` with `--find` or `-f` among its
/// own options (`xcrun --sdk macosx --find clang`). Such a clause is not unwrapped: the word
/// after it is a name to find, not the program of the clause.
pub fn looks_up_only(argv: &[String]) -> bool {
    let Some(first) = argv.first() else {
        return false;
    };
    match program_name(first).as_str() {
        "command" => argv.get(1).is_some_and(|a| a == "-v" || a == "-V"),
        "xcrun" => {
            let mut i = 1;
            while let Some(a) = argv.get(i) {
                if a == "--find" || a == "-f" {
                    return true;
                }
                if !a.starts_with('-') {
                    return false;
                }
                i += if matches!(a.as_str(), "--sdk" | "-sdk" | "--toolchain" | "-toolchain") {
                    2
                } else {
                    1
                };
            }
            false
        }
        _ => false,
    }
}

/// Strip assignments and common invocation wrappers from a literal argv clause.
pub fn invocation(words: &[String]) -> &[String] {
    let mut i = 0;
    while i < words.len() {
        if looks_up_only(&words[i..]) {
            break;
        }
        if words[i].contains('=')
            || matches!(
                without_program_suffix(&words[i], cfg!(windows)),
                "env" | "command" | "builtin"
            )
        {
            i += 1;
        } else {
            break;
        }
    }
    &words[i..]
}

/// A Git denial: a stable reason id (`git-no-verify`, `git-force-push` and the like, which hook
/// decision receipts record) and the message.
pub type GitReason = (&'static str, &'static str);

/// Reject obvious Git history/protected-branch changes and hook-bypass options.
/// `head` is the current symbolic branch; missing/detached HEAD cannot imply a destination.
/// Shell aliases, indirect execution and user-defined Git aliases are outside this recognizer.
pub fn git_reason(words: &[String], head: Option<&str>) -> Option<GitReason> {
    // Behind wrappers as every Bash check sees the program; the words before it are the
    // assignments and wrapper options that the `SKIP` check below reads.
    git_reason_behind(words, command_argv(words, &[]).0, head)
}

/// The Git global options whose value is always the next word.
const GIT_VALUE_OPTIONS: [&str; 5] = ["-c", "-C", "--git-dir", "--work-tree", "--config-env"];

/// The Git global options that never take a value.
const GIT_FLAG_OPTIONS: [&str; 21] = [
    "-v",
    "--version",
    "-h",
    "--help",
    "--exec-path",
    "--html-path",
    "--man-path",
    "--info-path",
    "-p",
    "--paginate",
    "-P",
    "--no-pager",
    "--no-replace-objects",
    "--no-lazy-fetch",
    "--no-optional-locks",
    "--no-advice",
    "--bare",
    "--literal-pathspecs",
    "--glob-pathspecs",
    "--noglob-pathspecs",
    "--icase-pathspecs",
];

/// How many words a Git global option at this place may take; empty for the subcommand. The first
/// width is the reading the Git rules always had. Any other word starting with `-` and without
/// `=` (`--namespace`, `--attr-source`, an option of a later Git) is not guessed: it may stand
/// alone or take the next word as its value, and the caller judges both readings.
fn git_option_widths(word: &str) -> &'static [usize] {
    if GIT_VALUE_OPTIONS.contains(&word) {
        &[2]
    } else if !word.starts_with('-') {
        &[]
    } else if word.contains('=') || GIT_FLAG_OPTIONS.contains(&word) {
        &[1]
    } else {
        &[1, 2]
    }
}

/// Every place in `argv` (program first) where the Git subcommand may stand behind the global
/// options: one per reading of the options whose value may be the next word. The first is the
/// reading in which only the options of `GIT_VALUE_OPTIONS` take the next word. A place at
/// `argv.len()` or more is a reading without a subcommand. A caller denies the command when any
/// reading is denied, the first reading first.
pub fn git_subcommand_readings(argv: &[String]) -> Vec<usize> {
    let mut found = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    let mut pending = vec![1usize];
    while let Some(i) = pending.pop() {
        if !seen.insert(i) {
            continue;
        }
        match argv.get(i).map(|word| git_option_widths(word)) {
            Some(widths) if !widths.is_empty() => {
                // Last pushed is read first: the first width leads to the first reading.
                pending.extend(widths.iter().rev().map(|width| i + width));
            }
            _ => found.push(i),
        }
    }
    found
}

/// `git_reason` for a clause whose program the caller has found: `argv` is the part of `words`
/// from the program on, behind whatever wrappers the caller sees through (the policy's
/// `tool_guard.wrappers` among them). The words in front of it stay visible, so that `SKIP=` or
/// `HUSKY=0` before a wrapper is read like the same assignment before `git`.
pub fn git_reason_behind(
    words: &[String],
    argv: &[String],
    head: Option<&str>,
) -> Option<GitReason> {
    if argv.first().map(|s| program_file(s)) != Some("git") {
        return None;
    }
    if words.iter().any(|s| {
        matches!(
            assignment(s),
            Some(("HUSKY", "0")) | Some(("HUSKY_SKIP_HOOKS", "1"))
        )
    }) {
        return Some((
            "git-hook-bypass",
            "Git hook bypass environment is not allowed",
        ));
    }
    git_subcommand_readings(argv)
        .into_iter()
        .find_map(|at| git_reason_at(words, argv, at, head))
}

/// The name and value of a shell assignment word, `NAME=VALUE` or the appending `NAME+=VALUE`.
pub fn assignment(word: &str) -> Option<(&str, &str)> {
    let (name, value) = word.split_once('=')?;
    let name = name.strip_suffix('+').unwrap_or(name);
    let mut chars = name.chars();
    let first = chars.next()?;
    ((first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_'))
    .then_some((name, value))
}

/// The assignments that `export`, `declare -x` or `typeset -x` in `words` hand to every later
/// program of the same command line.
pub fn exported_assignments(words: &[String]) -> Vec<String> {
    let Some(program) = words.first() else {
        return vec![];
    };
    let exports = match program.as_str() {
        "export" => true,
        "declare" | "typeset" => words[1..]
            .iter()
            .take_while(|w| w.starts_with('-'))
            .any(|w| w[1..].contains('x')),
        _ => false,
    };
    if !exports {
        return vec![];
    }
    words[1..]
        .iter()
        .filter(|w| assignment(w).is_some())
        .cloned()
        .collect()
}

/// The assignment words of one clause that set a variable for a program or for the shell: the
/// words in front of the program, the operands of `env` that precede its command, and the
/// operands of `export`, `declare`, `typeset`, `local` and `readonly`. A word that only mentions
/// `NAME=` inside an argument of another program is not one of them.
pub fn assignment_words(words: &[String]) -> Vec<&str> {
    let mut out = vec![];
    let mut i = 0;
    while i < words.len() && assignment(&words[i]).is_some() {
        out.push(words[i].as_str());
        i += 1;
    }
    let Some(program) = words.get(i).map(|w| program_file(w)) else {
        return out;
    };
    match program {
        "env" => {
            for w in &words[i + 1..] {
                if assignment(w).is_some() {
                    out.push(w.as_str());
                } else if !w.starts_with('-') {
                    break;
                }
            }
        }
        "export" | "declare" | "typeset" | "local" | "readonly" => {
            out.extend(
                words[i + 1..]
                    .iter()
                    .filter(|w| assignment(w).is_some())
                    .map(String::as_str),
            );
        }
        _ => {}
    }
    out
}

/// `git_reason_behind` for one reading: the subcommand stands at `argv[i]`, the words before it
/// are global options and their values.
fn git_reason_at(
    words: &[String],
    argv: &[String],
    i: usize,
    head: Option<&str>,
) -> Option<GitReason> {
    let mut redirected_context = false;
    let mut value = false;
    for a in &argv[1..i.min(argv.len())] {
        if std::mem::take(&mut value) {
            // The value of a `GIT_VALUE_OPTIONS` option.
            if a.starts_with("core.hooksPath=") {
                return Some(("git-hooks-path", "Overriding Git hooks is not allowed"));
            }
            continue;
        }
        if a.starts_with("-C") || a.starts_with("--git-dir") || a.starts_with("--work-tree") {
            redirected_context = true;
        }
        if a.contains("core.hooksPath") || a.starts_with("--config-env=core.hooksPath") {
            return Some(("git-hooks-path", "Overriding Git hooks is not allowed"));
        }
        value = GIT_VALUE_OPTIONS.contains(&a.as_str());
    }
    let action = argv.get(i)?.as_str();
    let args = &argv[i + 1..];
    if action == "commit" {
        // pre-commit skips the named hooks with `SKIP`, and runs none without a config file with
        // `PRE_COMMIT_ALLOW_NO_CONFIG`; both bypass the ratchet like `HUSKY=0`.
        let assignments = &words[..words.len().saturating_sub(argv.len())];
        if assignments.iter().any(|s| {
            assignment(s)
                .is_some_and(|(name, _)| matches!(name, "SKIP" | "PRE_COMMIT_ALLOW_NO_CONFIG"))
        }) {
            return Some((
                "git-hook-bypass",
                "Git hook bypass environment is not allowed",
            ));
        }
        let mut i = 0;
        while i < args.len() {
            let a = &args[i];
            if a == "--" {
                break;
            }
            if a == "--no-verify" {
                return Some(("git-no-verify", "Skipping commit hooks is not allowed"));
            }
            if matches!(
                a.as_str(),
                "--message"
                    | "--file"
                    | "--author"
                    | "--date"
                    | "--reuse-message"
                    | "--reedit-message"
            ) {
                i += 2;
                continue;
            }
            if a.starts_with('-') && !a.starts_with("--") {
                for flag in a[1..].chars() {
                    if flag == 'n' {
                        return Some(("git-no-verify", "Skipping commit hooks is not allowed"));
                    }
                    if matches!(flag, 'm' | 'F' | 'C' | 'c') {
                        if a.ends_with(flag) {
                            i += 1;
                        }
                        break;
                    }
                }
            }
            i += 1;
        }
    }
    if action == "push" {
        let mut positional = Vec::new();
        let mut explicit_repo = false;
        let mut i = 0;
        while i < args.len() {
            let a = &args[i];
            let short_force = if a.starts_with('-') && !a.starts_with("--") {
                a[1..].chars().take_while(|c| *c != 'o').any(|c| c == 'f')
            } else {
                false
            };
            if a == "--force" || a.starts_with("--force=") || short_force {
                return Some(("git-force-push", "Force push is not allowed; use an explicitly reviewed force-with-lease if appropriate"));
            }
            if matches!(a.as_str(), "--mirror" | "--all" | "--prune") {
                return Some((
                    "git-broad-push",
                    "Broad push can modify protected branches; use an explicit feature ref",
                ));
            }
            if a.starts_with("--repo=") {
                explicit_repo = true;
            }
            if a == "--repo" {
                explicit_repo = true;
            }
            if matches!(
                a.as_str(),
                "-o" | "--push-option" | "--repo" | "--receive-pack" | "--exec"
            ) {
                i += 2;
                continue;
            }
            if !a.starts_with('-') {
                positional.push(a.as_str());
            }
            i += 1;
        }
        let refs = if explicit_repo {
            positional.as_slice()
        } else {
            positional.get(1..).unwrap_or_default()
        };
        if refs.is_empty() {
            return Some(("git-implicit-push", "Push destination depends on Git configuration; use an explicit feature source:destination refspec"));
        }
        for reference in refs {
            if reference.starts_with('+') {
                return Some(("git-forced-refspec", "Forced refspec is not allowed"));
            }
            let target =
                if let Some((_, destination)) = reference.split_once(':') {
                    destination
                } else if matches!(*reference, "HEAD" | "@") {
                    if redirected_context {
                        return Some((
                            "git-redirected-context",
                            "Redirected Git context requires an explicit feature destination",
                        ));
                    }
                    match head {
                        Some(branch) if branch != "HEAD" => branch,
                        _ => return Some((
                            "git-detached-push",
                            "Detached or unresolved HEAD requires an explicit feature destination",
                        )),
                    }
                } else {
                    reference
                }
                .trim_start_matches("refs/heads/");
            if target.is_empty() || target == "HEAD" || target.contains('$') || target.contains('`')
            {
                return Some((
                    "git-ambiguous-push",
                    "Ambiguous push destination requires an explicit feature branch",
                ));
            }
            if matches!(target, "main" | "master") || target.contains('*') {
                return Some((
                    "git-protected-branch",
                    "Direct pushes/deletions of main/master require a human",
                ));
            }
        }
    }
    None
}

/// Deny direct use of tools the harness CLI wraps. Returns the configured message that names the
/// CLI command to use, or `NESTED_TOO_DEEP` for nested shells deeper than the guard reads. Only
/// literal argv is inspected: quoted text, such as a commit message that mentions a tool, is data.
/// Shell functions, aliases and command substitution are not followed.
pub fn tool_reason(command: &str, guard: &crate::model::ToolGuard) -> Result<Option<String>> {
    tool_reason_with(command, guard, &|_| false)
}

/// Decides whether a rule's `unless` condition holds (the command is then allowed).
pub type ConditionCheck<'a> = &'a dyn Fn(&crate::model::ToolCondition) -> bool;

/// Like `tool_reason`; `holds` evaluates a rule's `unless` condition, so the caller decides how
/// the named operation runs. A rule without a condition never calls it.
pub fn tool_reason_with(
    command: &str,
    guard: &crate::model::ToolGuard,
    holds: ConditionCheck,
) -> Result<Option<String>> {
    Ok(
        tool_reason_expanded(command, guard, holds, &|word| word.to_string())?.map(|denial| {
            match denial {
                ToolDenial::Tool(reason) => reason,
                ToolDenial::TooDeep => NESTED_TOO_DEEP.to_string(),
            }
        }),
    )
}

/// Why the tool guard refuses a command line.
#[derive(Debug, PartialEq, Eq)]
pub enum ToolDenial {
    /// A rule's message for a tool the command runs directly.
    Tool(String),
    /// A nested `bash -c` script below `NESTING_LIMIT`, which the guard does not read. It does not
    /// depend on the rules: a policy without rules refuses it too.
    TooDeep,
}

/// Rewrites one argv word of `harness.sh run --` the way the CLI will before it runs the argv.
pub type Expand<'a> = &'a dyn Fn(&str) -> String;

/// Like `tool_reason_with`, with the kind of denial; `expand` is applied to every word of an argv
/// given to `harness.sh run --` before that argv is checked, as the CLI expands placeholders in
/// it. Nested `bash -c` scripts are read `NESTING_LIMIT` levels deep.
pub fn tool_reason_expanded(
    command: &str,
    guard: &crate::model::ToolGuard,
    holds: ConditionCheck,
    expand: Expand,
) -> Result<Option<ToolDenial>> {
    tool_reason_nested(command, guard, holds, expand, Nesting::default())
}

/// Where the tool guard is: `depth` levels of `bash -c` and `harness.sh run --` below the command
/// line, and whether a `run --` is among them.
#[derive(Clone, Copy, Default)]
struct Nesting {
    depth: usize,
    via_run: bool,
}

impl Nesting {
    /// Whether a nested shell script at this place is opened. Below a `run --` the count stays as
    /// that route defines it.
    fn opens_shell(self) -> bool {
        self.depth
            < if self.via_run {
                RUN_NESTING_LIMIT
            } else {
                NESTING_LIMIT
            }
    }

    fn deeper(self, via_run: bool) -> Self {
        Self {
            depth: self.depth + 1,
            via_run: self.via_run || via_run,
        }
    }
}

fn tool_reason_nested(
    command: &str,
    guard: &crate::model::ToolGuard,
    holds: ConditionCheck,
    expand: Expand,
    at: Nesting,
) -> Result<Option<ToolDenial>> {
    // No early return for a guard without rules: nesting below the limit is refused all the same.
    for words in clauses(command)? {
        if let Some(denial) = tool_words_reason(&words, guard, holds, expand, at) {
            return Ok(Some(denial));
        }
    }
    Ok(None)
}

/// The name of the program that a command word starts: its last path component. On Windows one
/// trailing `.exe`, `.cmd`, `.bat` or `.com` is taken off, because `cp.exe` runs what `cp` runs
/// there. Every rule that compares a program by name reads it through this function; the word
/// itself is left to the rules that need the full text.
pub fn program_file(word: &str) -> &str {
    let name = std::path::Path::new(word)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    without_program_suffix(name, cfg!(windows))
}

/// `name` without one trailing `.exe`, `.cmd`, `.bat` or `.com` in any letter case on Windows, and
/// `name` itself elsewhere, where a file `cp.exe` is not `cp`. A name that is only a suffix stays.
fn without_program_suffix(name: &str, windows: bool) -> &str {
    let Some((stem, suffix)) = name.rsplit_once('.').filter(|_| windows) else {
        return name;
    };
    let starts_a_program = ["exe", "cmd", "bat", "com"]
        .iter()
        .any(|known| suffix.eq_ignore_ascii_case(known));
    if starts_a_program && !stem.is_empty() {
        stem
    } else {
        name
    }
}

fn program_name(word: &str) -> String {
    let name = program_file(word);
    if cfg!(windows) {
        return name.to_string();
    }
    name.strip_suffix(".exe").unwrap_or(name).to_string()
}

#[cfg(test)]
mod program_suffix_tests {
    use super::without_program_suffix;

    /// Windows starts `cp.exe` for `cp`: one such suffix is not part of the program's name.
    /// Elsewhere the file name is the name.
    #[test]
    fn one_windows_program_suffix_is_taken_off_on_windows_only() {
        for (name, program) in [
            ("cp.exe", "cp"),
            ("CP.EXE", "CP"),
            ("npx.cmd", "npx"),
            ("run.Bat", "run"),
            ("more.com", "more"),
            ("cp.exe.exe", "cp.exe"),
            ("python3.12.exe", "python3.12"),
            ("cp", "cp"),
            ("cpexe", "cpexe"),
            ("my.exe.txt", "my.exe.txt"),
            ("harness.sh", "harness.sh"),
            (".exe", ".exe"),
            ("cp.", "cp."),
            (".", "."),
            ("", ""),
        ] {
            assert_eq!(without_program_suffix(name, true), program, "{name}");
            assert_eq!(without_program_suffix(name, false), name, "{name}");
        }
    }
}

/// `env -i VAR=1 prog`: the words after the assignments, the wrappers that `invocation` strips
/// and the options of such a wrapper.
fn after_launcher_options(words: &[String]) -> &[String] {
    let argv = invocation(words);
    let dashes = argv.iter().take_while(|s| s.starts_with('-')).count();
    if dashes > 0 && words.len() > argv.len() {
        invocation(&argv[dashes..])
    } else {
        argv
    }
}

/// The argv the tool guard classified for one clause before `command_argv`: the words after the
/// assignments, the options of `env` and `command`, and the policy's wrappers with their options.
/// The tool guard and the nesting check still read it beside `command_argv`, so that no command
/// denied through this reading is allowed.
pub fn tool_guard_argv<'a>(words: &'a [String], guard: &crate::model::ToolGuard) -> &'a [String] {
    let mut argv = after_launcher_options(words);
    // Launchers such as `time` or `xcrun` run the next word; skip their own options.
    while let Some(first) = argv.first() {
        if !guard.wrappers.contains(&program_name(first)) || looks_up_only(argv) {
            break;
        }
        let skip = argv[1..]
            .iter()
            .take_while(|s| s.starts_with('-') || s.contains('='))
            .count();
        argv = invocation(&argv[1 + skip..]);
    }
    argv
}

fn tool_words_reason(
    words: &[String],
    guard: &crate::model::ToolGuard,
    holds: ConditionCheck,
    expand: Expand,
    at: Nesting,
) -> Option<ToolDenial> {
    // The clause as written, then as `further_readings` rewrites it (`env -S STRING` and the
    // like), each checked as a clause at the same place.
    tool_clause_reason(words, guard, holds, expand, at).or_else(|| {
        further_readings(words, &guard.wrappers)
            .iter()
            .find_map(|reading| tool_clause_reason(reading, guard, holds, expand, at))
    })
}

fn tool_clause_reason(
    words: &[String],
    guard: &crate::model::ToolGuard,
    holds: ConditionCheck,
    expand: Expand,
    at: Nesting,
) -> Option<ToolDenial> {
    // `harness.sh run -- ARGV` runs ARGV, so ARGV is checked like the same command run directly.
    // The clause itself is still checked below: its words can hold more than the harness call.
    if let Some(inner) = harness_run_argv(words) {
        if at.depth < RUN_NESTING_LIMIT {
            let inner: Vec<String> = inner.iter().map(|word| expand(word)).collect();
            if let Some(denial) = tool_words_reason(&inner, guard, holds, expand, at.deeper(true)) {
                return Some(denial);
            }
        } else if !at.via_run && at.depth >= NESTING_LIMIT {
            // Below every shell the guard opens, with no `run --` above it: the client hook's
            // refusal for the `run --` route does not look this deep, so the argv is refused here
            // instead of allowed unread.
            return Some(ToolDenial::TooDeep);
        }
    }
    // The program as every Bash check finds it; the guard's own earlier reading is checked too
    // when it differs, so that no command it denied before is allowed now.
    let argv = command_argv(words, &guard.wrappers).0;
    let legacy = tool_guard_argv(words, guard);
    let mut forms = vec![argv];
    if legacy != argv {
        forms.push(legacy);
    }
    forms
        .into_iter()
        .find_map(|argv| tool_argv_reason(argv, guard, holds, expand, at))
}

/// The tool-guard reason for the argv one clause runs.
fn tool_argv_reason(
    argv: &[String],
    guard: &crate::model::ToolGuard,
    holds: ConditionCheck,
    expand: Expand,
    at: Nesting,
) -> Option<ToolDenial> {
    let name = program_name(argv.first()?);
    let args = &argv[1..];
    // An option value that the program runs (`git rebase -x CMD`) is read as a nested script.
    if at.opens_shell() {
        for script in option_scripts(argv) {
            if let Some(denial) =
                tool_reason_nested(&script, guard, holds, expand, at.deeper(false))
                    .ok()
                    .flatten()
            {
                return Some(denial);
            }
        }
    }
    if matches!(name.as_str(), "bash" | "sh" | "zsh" | "dash" | "ksh") {
        let script = args
            .iter()
            .position(|a| a.starts_with('-') && !a.starts_with("--") && a.ends_with('c'))
            .and_then(|option| args.get(option + 1));
        if at.opens_shell() {
            return tool_reason_nested(script?, guard, holds, expand, at.deeper(false))
                .ok()
                .flatten();
        }
        // Not opened. Outside the `run --` route the command is refused instead of allowed
        // unexamined; inside it the client hook refuses it with that route's rule.
        if script.is_some() && !at.via_run {
            return Some(ToolDenial::TooDeep);
        }
    }
    if guard.allow_names.contains(&name) {
        return None;
    }
    let rule = guard.rules.iter().find(|r| {
        r.names.contains(&name)
            || r.prefixes.iter().any(|p| name.starts_with(p))
            || argv_has_prefix(argv, &r.argv_prefix)
    })?;
    if args.iter().any(|a| rule.allow_args.contains(a)) {
        return None;
    }
    if rule.unless.as_ref().is_some_and(holds) {
        return None;
    }
    Some(ToolDenial::Tool(format!(
        "{} (blocked direct `{name}`)",
        rule.message
    )))
}

#[cfg(test)]
mod protection_tests {
    use super::*;

    #[test]
    fn argv_prefix_denies_module_invocations_only() {
        let guard: crate::model::ToolGuard = serde_json::from_str(
            r#"{"rules":[{"argv_prefix":["python3","-m","pytest"],"message":"use verify --profile P"}]}"#,
        )
        .unwrap();
        assert!(tool_reason("/usr/bin/python3 -m pytest -q", &guard)
            .unwrap()
            .is_some());
        assert!(tool_reason("python3 -m mypy pubnub", &guard)
            .unwrap()
            .is_none());
        assert!(tool_reason("python3 scripts/run.py", &guard)
            .unwrap()
            .is_none());
    }

    #[test]
    fn protected_bash_paths_match_words_and_prefixes() {
        let patterns = vec![".env".to_string(), "secrets/*".to_string()];
        assert!(protected_bash_reason("cat .env", &patterns)
            .unwrap()
            .is_some());
        assert!(protected_bash_reason("set -a; source ./.env", &patterns)
            .unwrap()
            .is_some());
        assert!(protected_bash_reason("cp config/.env /tmp/x", &patterns)
            .unwrap()
            .is_some());
        assert!(protected_bash_reason("cat secrets/key.pem", &patterns)
            .unwrap()
            .is_some());
        assert!(protected_bash_reason("cat README.md", &patterns)
            .unwrap()
            .is_none());
        assert!(protected_bash_reason("cat .envrc", &patterns)
            .unwrap()
            .is_none());
        assert!(protected_bash_reason("cat .env", &[]).unwrap().is_none());
        let env = vec![".env.*".to_string()];
        assert!(protected_bash_reason("cat config/.env.local", &env)
            .unwrap()
            .is_some());
        assert!(protected_bash_reason("cat .env.production", &env)
            .unwrap()
            .is_some());
        assert!(protected_bash_reason("cat notenv.local", &env)
            .unwrap()
            .is_none());
    }
}

/// True when the invocation starts with `prefix`; the first word matches by program file name.
fn argv_has_prefix(argv: &[String], prefix: &[String]) -> bool {
    let literal = !prefix.is_empty()
        && prefix.len() <= argv.len()
        && prefix.iter().enumerate().all(|(i, word)| {
            if i == 0 {
                program_name(&argv[0]) == *word
            } else {
                argv[i] == *word
            }
        });
    // A prefix naming a Git subcommand also matches it behind Git's global options, as the shell
    // Git rules find it: `git -C . commit` runs `commit` like `git commit`. Every reading counts.
    literal
        || (prefix.len() > 1
            && prefix[0] == "git"
            && argv
                .first()
                .is_some_and(|first| program_name(first) == "git")
            && git_subcommand_readings(argv).into_iter().any(|at| {
                argv.get(at..)
                    .is_some_and(|rest| rest.starts_with(&prefix[1..]))
            }))
}

/// Deny a Bash command that names a protected file as one of its words, whether it reads, copies,
/// sources or redirects it. A pattern ending in `*` matches any path with that prefix; a plain
/// pattern matches the file name, with or without a leading directory.
/// One word against one protected pattern. A plain pattern matches the whole word or a trailing
/// path; a `*` pattern without a directory matches the file name prefix, so `.env.*` covers
/// `config/.env.local`; a `*` pattern with a directory matches the path prefix.
fn protected_token_matches(token: &str, pattern: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(prefix) if prefix.contains('/') => token.starts_with(prefix),
        Some(prefix) => {
            let name = token.rsplit('/').next().unwrap_or(token);
            token.starts_with(prefix) || name.starts_with(prefix)
        }
        None => token == pattern || token.ends_with(&format!("/{pattern}")),
    }
}

pub fn protected_bash_reason(command: &str, patterns: &[String]) -> Result<Option<String>> {
    protected_bash_reason_resolved(command, patterns, &|_, _| (vec![], false))
}

/// How a caller reads one Bash word as a path: see [`protected_bash_reason_resolved`].
pub type WordForms<'a> = dyn Fn(&str, &[String]) -> (Vec<String>, bool) + 'a;

/// [`protected_bash_reason`] for a caller that can read a word as a path. `forms` gives, for one
/// word and the literal directories of the `cd` and `pushd` clauses before it, the further
/// spellings to test (the path it resolves to, a symbolic link followed) and whether the word
/// names nothing that exists, in which case it is also compared without regard to ASCII case. The
/// exact match on the word itself always applies.
pub fn protected_bash_reason_resolved(
    command: &str,
    patterns: &[String],
    forms: &WordForms,
) -> Result<Option<String>> {
    if patterns.is_empty() {
        return Ok(None);
    }
    let mut dirs: Vec<String> = vec![];
    for words in clauses(command)? {
        let entered = matches!(words.first().map(String::as_str), Some("cd" | "pushd"))
            .then(|| words.iter().skip(1).find(|word| !word.starts_with('-')))
            .flatten()
            .cloned();
        let readings = further_readings(&words, &[]);
        for word in words.iter().chain(readings.iter().flatten()) {
            let token = word.trim_start_matches("./");
            let (resolved, fold) = forms(token, &dirs);
            let folded = fold.then(|| token.to_ascii_lowercase());
            if patterns.iter().any(|pattern| {
                protected_token_matches(token, pattern)
                    || resolved
                        .iter()
                        .any(|form| protected_token_matches(form, pattern))
                    || folded.as_deref().is_some_and(|token| {
                        protected_token_matches(token, &pattern.to_ascii_lowercase())
                    })
            }) {
                return Ok(Some(format!(
                    "Bash may not use protected file `{token}`; ask the user, or let the harness read it through its own operations"
                )));
            }
        }
        dirs.extend(entered);
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn guard() -> crate::model::ToolGuard {
        serde_json::from_str(
            r#"{"wrappers":["time","xcrun"],"allow_names":["clang-format.sh"],"rules":[
            {"names":["cmake"],"allow_args":["--version","--help","-E","--system-information"],
             "message":"use verify --profile NAME"},
            {"names":["ctest","ninja","make"],"allow_args":["--version","--help"],
             "message":"use verify --profile NAME --tests REGEX"},
            {"names":["gersemi"],"allow_args":["--version","--help"],
             "message":"use check cmake-format --file F"},
            {"prefixes":["clang-format"],"allow_args":["--version","--help"],
             "message":"use check format --file F"},
            {"prefixes":["clang-tidy","run-clang-tidy"],"allow_args":["--version","--help"],
             "message":"use check tidy"}]}"#,
        )
        .unwrap()
    }

    fn denied(command: &str) -> bool {
        tool_reason(command, &guard()).unwrap().is_some()
    }

    #[test]
    fn wrapped_tools_are_denied_in_every_spelling() {
        for command in [
            "cmake --preset dev -B /tmp/pn-cpp-on -DPUBNUB_ENABLE_CPP_WRAPPER=ON",
            "cmake --build build/x --parallel 4",
            "cmake --install build/x",
            "/opt/homebrew/bin/cmake --build build",
            "env FOO=1 cmake --build build",
            "FOO=1 ctest --test-dir build",
            "cd build && ctest -R cpp",
            "true; ninja -C build",
            "make -j4",
            "gersemi --check CMakeLists.txt tests/CMakeLists.txt",
            "clang-format -i src/a.c",
            "clang-format-19 --dry-run a.c",
            "/usr/local/bin/clang-tidy -p build a.c",
            "clang-tidy-22 a.c",
            "run-clang-tidy -p build",
            "time cmake --build build",
            "xcrun cmake --build build",
            "env -i PATH=/bin cmake --build build",
            "bash -c 'cmake --build build'",
            "sh -lc \"cd x && ctest\"",
            "echo hi | cmake --build build",
            "cmake.exe --build build",
        ] {
            assert!(denied(command), "{command}");
        }
    }

    #[test]
    fn cli_wrapper_queries_and_text_are_allowed() {
        for command in [
            "bash tools/harness.sh verify --profile cpp",
            "bash tools/harness.sh verify --profile cpp --tests cpp_foo",
            "bash tools/clang-format.sh -i src/a.c",
            "./tools/clang-format.sh --dry-run a.c",
            "cmake --version",
            "cmake --help",
            "cmake -E copy a b",
            "cmake --system-information",
            "ctest --version",
            "gersemi --version",
            "clang-format --version",
            "clang-tidy --version",
            "git commit -m 'run cmake --build and ctest'",
            "printf '%s' 'cmake --build x'",
            "echo cmake",
            "grep -rn cmake docs",
            "cat CMakeLists.txt",
            "ls build/cmake",
            "git commit -m \"fix make; clang-format later\"",
            "bash -c 'echo cmake'",
            "bash tools/harness.sh check cmake-format --file CMakeLists.txt",
            "cat <<'EOF'\ncmake --build x\nEOF\ngit status",
        ] {
            assert!(!denied(command), "{command}");
        }
    }

    #[test]
    fn tool_guard_reads_three_nested_shells_and_refuses_a_fourth() {
        let nest = |shell: &str, levels: usize, inner: &str| {
            let mut text = inner.to_string();
            for _ in 0..levels {
                text = format!("{shell} -c '{}'", text.replace('\'', "'\\''"));
            }
            text
        };
        for shell in ["bash", "sh"] {
            let reason = tool_reason(&nest(shell, 3, "cmake --build x"), &guard()).unwrap();
            assert!(
                reason.is_some_and(|r| r.contains("blocked direct `cmake`")),
                "{shell}"
            );
            // Deeper than the guard reads: refused, with or without rules.
            for guard in [guard(), crate::model::ToolGuard::default()] {
                let reason = tool_reason(&nest(shell, 4, "ls"), &guard).unwrap();
                assert_eq!(reason.as_deref(), Some(NESTED_TOO_DEEP), "{shell}");
                let reason = tool_reason(&nest(shell, 3, "ls"), &guard).unwrap();
                assert_eq!(reason, None, "{shell}");
            }
        }
    }

    #[test]
    fn stderr_onto_stdout_is_not_a_clause_of_its_own() {
        let count = |command: &str| clauses_keeping_stderr_dup(command).unwrap().len();
        for command in [
            "a b 2>&1 | c",
            "a b 2>&1; c",
            "a b >&2",
            "a b 1>&2",
            "a b &> x",
        ] {
            assert_eq!(count(command), 2, "{command}");
        }
        for command in [
            "a b 2>&12",
            "a b 2>&1x",
            "a b x2>&1",
            "a b '2>'&1",
            "a b 2> &1",
        ] {
            assert_eq!(count(command), 2, "{command}");
        }
        for command in ["a b 2>&1", "a 2>&1 b", "a b 2>/dev/null", "a b 2>&1 &"] {
            assert_eq!(count(command), 1, "{command}");
        }
        assert_eq!(clauses("a b 2>&1").unwrap().len(), 2);
    }

    #[test]
    fn a_redirect_target_behind_a_separator_stays_in_its_clause() {
        let mark = "__HARNESS_REDIRECT__";
        let first = |command: &str| clauses(command).unwrap().remove(0);
        let named = |command: &str| {
            let words = first(command);
            (1..words.len())
                .filter(|i| words[i - 1] == mark && words[*i] != mark)
                .map(|i| words[i].clone())
                .collect::<Vec<_>>()
        };
        for command in [
            "a >|f",
            "a >| f",
            "a >&f",
            "a >& f",
            "a 2>|f",
            "a 1>& f",
            "a >>|f",
            "a >>| f",
            "a >!f",
            "a >! f",
            "a >>!f",
            "a >&|f",
            "a >&! f",
            "a >>&f",
            "a >| 'f'",
            "a >&\"f\"",
            "a >|f; b",
            "a >&f && b",
            "a >| f | b",
        ] {
            assert!(named(command).contains(&"f".to_string()), "{command}");
        }
        // A descriptor duplication names no file, and the clauses stay as they were split.
        for command in [
            "a >&2",
            "a 2>&1",
            "a >&-",
            "a 2>&1 | b",
            "a >&3-",
            "a > f | b",
        ] {
            assert!(!named(command).iter().any(|w| w != "f"), "{command}");
        }
        assert!(named("a >&2").is_empty());
        assert!(named("a 2>&1 | b").is_empty());
        for (command, count) in [("a >| f", 2), ("a >& f", 2), ("a >&2", 2), ("a >! f", 1)] {
            assert_eq!(clauses(command).unwrap().len(), count, "{command}");
        }
        // The words after the separator are still read as a clause, as before.
        assert_eq!(clauses("a >| f").unwrap()[1], ["f"]);
    }

    #[test]
    fn denial_names_the_cli_command() {
        let reason = tool_reason("cmake --build build", &guard())
            .unwrap()
            .unwrap();
        assert!(reason.contains("verify --profile"), "{reason}");
        assert!(tool_reason("echo ok", &crate::model::ToolGuard::default())
            .unwrap()
            .is_none());
    }

    #[test]
    fn hook_bypass_assignments_are_read_in_the_appending_form() {
        for command in [
            "SKIP+=harness-ratchet git commit -m x",
            "PRE_COMMIT_ALLOW_NO_CONFIG+=1 git commit",
            "HUSKY+=0 git commit -m x",
            "HUSKY_SKIP_HOOKS+=1 git commit -m x",
        ] {
            let c = clauses(command).unwrap();
            assert_eq!(
                git_reason(&c[0], None).map(|r| r.0),
                Some("git-hook-bypass"),
                "{command}"
            );
        }
        // The words that `export` hands on, read in front of a later `git commit`.
        let mut words = exported_assignments(&clauses("export SKIP=x").unwrap()[0]);
        words.extend(clauses("git commit -m x").unwrap().remove(0));
        assert_eq!(
            git_reason(&words, None).map(|r| r.0),
            Some("git-hook-bypass")
        );
        assert!(exported_assignments(&clauses("declare SKIP=x").unwrap()[0]).is_empty());
        assert!(git_reason(&clauses("SKIPX=1 git commit -m x").unwrap()[0], None).is_none());
    }

    #[test]
    fn git_flags_and_literal_messages() {
        for command in [
            "git push origin +master",
            "git push -uf origin feature",
            "git push origin :master",
            "git push origin HEAD:main",
            "git commit -nm nope",
            "git -c core.hooksPath=/dev/null commit",
            "HUSKY=0 git commit -m ok",
        ] {
            let c = clauses(command).unwrap();
            assert!(git_reason(&c[0], None).is_some(), "{command}");
        }
        for command in [
            "git commit -m 'literal -n text'",
            "git commit -mn",
            "git push --force-with-lease origin feature",
            "git diff",
            "printf '%s' 'git push origin +master'",
            "git -c color.ui=never status",
        ] {
            let c = clauses(command).unwrap();
            assert!(git_reason(&c[0], None).is_none(), "{command}");
        }
        assert_eq!(clauses("printf 'x;y'&&git status").unwrap().len(), 2);
    }

    #[test]
    fn git_subcommand_is_found_in_every_reading_of_the_global_options() {
        let readings = |command: &str| git_subcommand_readings(&clauses(command).unwrap()[0]);
        assert_eq!(readings("git commit -m x"), [1]);
        assert_eq!(readings("git -c a=b -C . --no-pager commit"), [6]);
        assert_eq!(readings("git --namespace=x --exec-path=/tmp commit"), [3]);
        assert_eq!(readings("git --namespace x commit"), [2, 3]);
        assert_eq!(readings("git --attr-source HEAD reset --hard"), [2, 3]);
        assert_eq!(readings("git --later-option x -c a=b push"), [2, 5]);
        assert_eq!(readings("git --namespace"), [2, 3]);
        assert_eq!(readings("git -c"), [3]);
        let guard: crate::model::ToolGuard = serde_json::from_str(
            r#"{"rules":[{"argv_prefix":["git","commit"],"message":"use the commit skill"}]}"#,
        )
        .unwrap();
        for command in [
            "git --namespace x commit -m x",
            "git --attr-source HEAD commit -m x",
            "git --super-prefix x commit -m x",
            "git --later-option x -c a=b commit",
            "git --namespace commit -m x",
        ] {
            assert!(tool_reason(command, &guard).unwrap().is_some(), "{command}");
        }
        for command in [
            "git --namespace x status",
            "git --attr-source HEAD log -1",
            "git --no-pager log --grep commit",
            "git -c a=b status",
        ] {
            assert!(tool_reason(command, &guard).unwrap().is_none(), "{command}");
            let c = clauses(command).unwrap();
            assert!(git_reason(&c[0], None).is_none(), "{command}");
        }
        for (command, id) in [
            ("git --namespace x commit --no-verify -m x", "git-no-verify"),
            ("git --namespace commit --no-verify -m x", "git-no-verify"),
            ("git --namespace x push --force", "git-force-push"),
            (
                "git --attr-source HEAD push origin +master",
                "git-forced-refspec",
            ),
            (
                "git --namespace x -c core.hooksPath=/dev/null status",
                "git-hooks-path",
            ),
            (
                "git -c xcore.hooksPath=1 commit --no-verify",
                "git-no-verify",
            ),
        ] {
            let c = clauses(command).unwrap();
            assert_eq!(git_reason(&c[0], None).map(|r| r.0), Some(id), "{command}");
        }
        assert!(changes_head(
            &clauses("git --namespace x switch main").unwrap()[0]
        ));
        assert!(!changes_head(
            &clauses("git --namespace x status").unwrap()[0]
        ));
    }

    #[test]
    fn every_git_message_has_one_reason_id() {
        let cases = [
            ("HUSKY=0 git commit -m ok", None, "git-hook-bypass"),
            ("SKIP=ratchet git commit -m ok", None, "git-hook-bypass"),
            (
                "git -c core.hooksPath=/dev/null commit",
                None,
                "git-hooks-path",
            ),
            ("git commit --no-verify -m x", None, "git-no-verify"),
            ("git commit -nm x", None, "git-no-verify"),
            ("git push --force origin feature", None, "git-force-push"),
            ("git push --all origin", None, "git-broad-push"),
            ("git push", None, "git-implicit-push"),
            ("git push origin +feature", None, "git-forced-refspec"),
            (
                "git -C other push origin HEAD",
                Some("feature"),
                "git-redirected-context",
            ),
            ("git push origin HEAD", None, "git-detached-push"),
            ("git push origin HEAD:$BRANCH", None, "git-ambiguous-push"),
            ("git push origin HEAD:main", None, "git-protected-branch"),
        ];
        let mut messages = std::collections::BTreeMap::new();
        for (command, head, id) in cases {
            let c = clauses(command).unwrap();
            let (got, message) = git_reason(&c[0], head).unwrap();
            assert_eq!(got, id, "{command}");
            // One id per message, and one message per id.
            assert_eq!(*messages.entry(id).or_insert(message), message, "{command}");
        }
        let distinct: std::collections::BTreeSet<_> = messages.values().collect();
        assert_eq!(distinct.len(), 11);
    }
}

/// Exclude heredoc data from command inspection, preserving the header and following commands.
/// Supports literal quoted/unquoted delimiters, multiple heredocs and <<- tab stripping.
/// Expansion inside unquoted heredoc bodies remains outside this bounded mistake guard.
fn without_heredoc_bodies(command: &str) -> Result<String> {
    let mut pending = std::collections::VecDeque::<(String, bool)>::new();
    let mut body = false;
    let mut quote = None;
    let mut result = String::new();
    for line in command.split_inclusive('\n') {
        if body {
            let text = line.strip_suffix('\n').unwrap_or(line);
            if let Some((delimiter, tabs)) = pending.front() {
                if (if *tabs {
                    text.trim_start_matches('\t')
                } else {
                    text
                }) == delimiter
                {
                    pending.pop_front();
                    body = !pending.is_empty();
                }
            }
            continue;
        }
        result.push_str(line);
        let chars: Vec<char> = line.chars().collect();
        let mut i = 0;
        let mut continued = false;
        while i < chars.len() {
            let ch = chars[i];
            if ch == '\\' && quote != Some('\'') {
                continued = chars.get(i + 1) == Some(&'\n');
                i += 2;
                continue;
            }
            if matches!(ch, '\'' | '"') {
                if quote == Some(ch) {
                    quote = None;
                } else if quote.is_none() {
                    quote = Some(ch);
                }
                i += 1;
                continue;
            }
            if quote.is_none() && ch == '#' && (i == 0 || chars[i - 1].is_whitespace()) {
                // Comments are neither shell commands nor quote syntax.
                let suffix: String = chars[i..].iter().collect();
                result.truncate(result.len() - suffix.len());
                if line.ends_with('\n') {
                    result.push('\n');
                }
                break;
            }
            if quote.is_none()
                && ch == '<'
                && chars.get(i + 1) == Some(&'<')
                && chars.get(i + 2) != Some(&'<')
                && (i == 0 || chars[i - 1] != '<')
            {
                i += 2;
                let tabs = chars.get(i) == Some(&'-');
                if tabs {
                    i += 1;
                }
                while chars.get(i).is_some_and(|c| matches!(c, ' ' | '\t')) {
                    i += 1;
                }
                let start = i;
                let mut word_quote = None;
                while i < chars.len() {
                    let c = chars[i];
                    if c == '\\' && word_quote != Some('\'') {
                        i = (i + 2).min(chars.len());
                        continue;
                    }
                    if matches!(c, '\'' | '"') {
                        if word_quote == Some(c) {
                            word_quote = None;
                        } else if word_quote.is_none() {
                            word_quote = Some(c);
                        }
                    } else if word_quote.is_none()
                        && (c.is_whitespace() || matches!(c, ';' | '&' | '|' | '<' | '>'))
                    {
                        break;
                    }
                    i += 1;
                }
                let word: String = chars[start..i].iter().collect();
                if let Some(delimiter) = shell_words::split(&word)?.into_iter().next() {
                    pending.push_back((delimiter, tabs));
                }
                continue;
            }
            i += 1;
        }
        if quote.is_none() && !continued {
            body = !pending.is_empty();
        }
    }
    Ok(result)
}

/// Identify literal Git operations that can invalidate a pre-command symbolic HEAD observation.
/// They are not simulated: later bare-HEAD pushes must use an explicit destination instead.
pub fn changes_head(words: &[String]) -> bool {
    let argv = command_argv(words, &[]).0;
    if argv.first().map(|s| program_file(s)) != Some("git") {
        return false;
    }
    git_subcommand_readings(argv)
        .into_iter()
        .any(|i| match argv.get(i).map(String::as_str) {
            Some(
                "checkout" | "switch" | "reset" | "symbolic-ref" | "update-ref" | "rebase" | "pull",
            ) => true,
            Some("branch") => argv[i + 1..]
                .iter()
                .any(|s| matches!(s.as_str(), "-m" | "-M" | "--move")),
            _ => false,
        })
}

#[cfg(test)]
mod shell_data_tests {
    use super::*;
    #[test]
    fn heredoc_data_is_not_commands_and_following_commands_are_visible() {
        let text = "cat > /tmp/probe <<'EOF'\ncd $T\ngit switch master && git push origin HEAD\ndon't parse this quote\nEOF\ngit status\n";
        let words = clauses(text).unwrap();
        assert_eq!(words.len(), 2);
        assert_eq!(words[0][0], "cat");
        assert_eq!(words[1][0], "git");
        assert_eq!(words[1][1], "status");
        let words = clauses(
            "cat <<A <<-\"B\"\ncd $T\nA\n\tgit push origin master\n\tB\ngit push origin master",
        )
        .unwrap();
        assert_eq!(words.len(), 2);
        assert_eq!(words[1][1], "push");
        assert_eq!(clauses("printf '%s' '<<EOF'\ngit status").unwrap().len(), 2);
        assert_eq!(clauses("cat <<< 'cd $T'\ngit status").unwrap().len(), 2);
        assert_eq!(
            clauses("git status # don't parse this as a quote\n")
                .unwrap()
                .len(),
            1
        );
        assert_eq!(clauses("printf 'a\nb'\ngit status").unwrap().len(), 2);
    }
}

/// Programs that are the harness CLI: the launcher script and the binary.
pub const HARNESS_PROGRAMS: [&str; 2] = ["harness.sh", "harness"];

/// Shells that run a script file, or with `-c` a script text.
const SHELLS: [&str; 5] = ["bash", "sh", "zsh", "dash", "ksh"];

/// The words from the script file on of `bash [OPTIONS] FILE ARGS`. `None` for `bash -c SCRIPT`:
/// there the next word is a script text, which the callers check as a nested command, and the
/// words after it are only its positional parameters.
fn shell_file_argv(argv: &[String]) -> Option<&[String]> {
    let mut i = 1;
    while let Some(a) = argv.get(i) {
        if a == "--" {
            i += 1;
            break;
        }
        if !a.starts_with('-') && !a.starts_with('+') {
            break;
        }
        if a.starts_with('-') && !a.starts_with("--") && a.contains('c') {
            return None;
        }
        i += if matches!(
            a.as_str(),
            "-o" | "+o" | "-O" | "+O" | "--rcfile" | "--init-file"
        ) {
            2
        } else {
            1
        };
    }
    Some(&argv[i.min(argv.len())..])
}

/// The words of a clause from the harness program on; `None` when the clause does not run the
/// harness CLI. The program is reached with the unwrapping a direct command gets (`command_argv`:
/// assignments, wrappers with their options and option values, `.` and `source`), then a shell
/// that runs the launcher script (`bash -o pipefail tools/harness.sh`) and the other launchers.
/// The reading of `legacy_harness_invocation` is the fallback, so no call found before is missed.
pub fn harness_invocation(words: &[String]) -> Option<&[String]> {
    let mut argv = words;
    let found = loop {
        argv = command_argv(argv, &[]).0;
        let Some(first) = argv.first() else {
            break None;
        };
        let name = program_name(first);
        if SHELLS.contains(&name.as_str()) {
            match shell_file_argv(argv) {
                Some(rest) => argv = rest,
                None => break None,
            }
        } else if LAUNCHERS.contains(&name.as_str()) {
            let skip = argv[1..].iter().take_while(|s| s.starts_with('-')).count();
            argv = &argv[1 + skip..];
        } else {
            break HARNESS_PROGRAMS.contains(&name.as_str()).then_some(argv);
        }
    };
    found.or_else(|| legacy_harness_invocation(words))
}

/// `harness_invocation` as it read a clause before `command_argv`.
fn legacy_harness_invocation(words: &[String]) -> Option<&[String]> {
    let mut argv = after_launcher_options(words);
    loop {
        argv = unwrap_command(argv).0;
        let name = program_name(argv.first()?);
        if SHELLS.contains(&name.as_str()) {
            argv = shell_file_argv(argv)?;
        } else if LAUNCHERS.contains(&name.as_str()) {
            let skip = argv[1..].iter().take_while(|s| s.starts_with('-')).count();
            argv = invocation(&argv[1 + skip..]);
        } else {
            return HARNESS_PROGRAMS.contains(&name.as_str()).then_some(argv);
        }
    }
}

/// The argv that `harness.sh run [--json] -- ARGV` runs, when the clause is such a call with a
/// non-empty ARGV.
pub fn harness_run_argv(words: &[String]) -> Option<Vec<String>> {
    let rest = harness_invocation(words)?;
    if harness_command(rest).as_deref() != Some("run") {
        return None;
    }
    let split = rest.iter().position(|w| w == "--")?;
    let argv = rest[split + 1..].to_vec();
    (!argv.is_empty()).then_some(argv)
}

/// The words after the program of a harness invocation, without the global `--root VALUE` and
/// `--config VALUE` options; `rest` starts with the program, as for `harness_command`. Other words
/// that start with `-` are kept.
pub fn harness_command_words(rest: &[String]) -> Vec<String> {
    let mut out = vec![];
    let mut words = rest.iter().skip(1);
    while let Some(word) = words.next() {
        if out.is_empty() && (word == "--root" || word == "--config") {
            words.next();
        } else {
            out.push(word.clone());
        }
    }
    out
}

/// Join argv words into one shell command line that `clauses` splits back into the same words.
pub fn join_words(words: &[String]) -> String {
    words
        .iter()
        .map(|w| shell_words::quote(w).into_owned())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Text filters whose use on harness output hides verdicts and failures.
const OUTPUT_FILTERS: [&str; 12] = [
    "head", "tail", "grep", "egrep", "fgrep", "cut", "awk", "gawk", "mawk", "sed", "tr", "rg",
];
/// Programs that list or enter a runtime `runs` or `jobs` directory, which is a guess at an ID.
const STATE_LISTERS: [&str; 5] = ["ls", "find", "stat", "cd", "pushd"];
/// Programs that read files; a specific file path the CLI named is allowed, a directory, a glob or
/// a path with a shell expansion is not.
const STATE_READERS: [&str; 2] = ["cat", "jq"];
/// Other programs that read files: only a state path with a shell expansion or a glob is denied.
const EXPANDED_STATE_READERS: [&str; 16] = [
    "head", "tail", "less", "more", "wc", "grep", "rg", "sed", "awk", "sort", "tac", "nl", "od",
    "xxd", "strings", "cut",
];

/// Whether `arg` names the runtime folder inside the Git directory, or a folder below it other
/// than the output folder: a `cd` there hides every later relative path.
fn enters_runtime(arg: &str) -> bool {
    let path = arg.trim_end_matches('/');
    let Some(at) = path.find(".git/harness") else {
        return false;
    };
    if at > 0 && !path[..at].ends_with('/') {
        return false;
    }
    let rest = &path[at + ".git/harness".len()..];
    (rest.is_empty() || rest.starts_with('/')) && !(rest == "/out" || rest.starts_with("/out/"))
}
/// State directories whose entries are found with `job list`, `status` and command output.
/// The names match as a path suffix, so both the git-private runtime (`.git/harness/runs`) and the
/// checkout-local one are covered.
const STATE_DIRS: [&str; 2] = ["harness/runs", "harness/jobs"];

/// The path text after a state directory in `arg` (empty for the directory itself), when `arg`
/// names one as a whole path component: `harness/runs-old` does not match `harness/runs`.
fn state_rest(arg: &str) -> Option<&str> {
    for dir in STATE_DIRS {
        let mut from = 0;
        while let Some(at) = arg[from..].find(dir) {
            let end = from + at + dir.len();
            let rest = &arg[end..];
            if rest.is_empty() || rest.starts_with('/') {
                return Some(rest);
            }
            from = end;
        }
    }
    None
}

/// `find` primaries that run a program, remove a file or write one.
pub const FIND_ACTIONS: [&str; 9] = [
    "-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint", "-fprint0", "-fprintf", "-fls",
];
/// Whether `text` ends inside a word, so that what follows continues that word.
fn ends_in_word(text: &str) -> bool {
    text.chars().next_back().is_some_and(|c| !c.is_whitespace())
}

/// Characters the shell expands in a word; the path that results is not the one written.
const EXPANSIONS: [char; 7] = ['{', '}', '$', '`', '(', ')', '~'];

/// True for listing or globbing the top of a state directory and for the active-job pointer:
/// those are guesses at an ID. `ls`, `find` without an action and `stat` are allowed below a
/// named run or job when the path has no shell expansion; reading one named file is allowed.
/// `cd` into a state directory is denied at every depth, because the clauses after it use
/// relative paths this rule cannot see. `glued` tells that a substitution continues the last word.
fn state_discovery(program: &str, argv: &[String], glued: bool) -> bool {
    let lister = STATE_LISTERS.contains(&program);
    if EXPANDED_STATE_READERS.contains(&program) {
        let last = argv.len().saturating_sub(1);
        return argv
            .iter()
            .enumerate()
            .skip(1)
            .filter_map(|(at, a)| Some((at, state_rest(a)?)))
            .any(|(at, rest)| {
                (glued && at == last) || rest.contains(EXPANSIONS) || rest.contains(['*', '?', '['])
            });
    }
    if !lister && !STATE_READERS.contains(&program) {
        return false;
    }
    let entering = matches!(program, "cd" | "pushd");
    if entering && argv.iter().skip(1).any(|a| enters_runtime(a)) {
        return true;
    }
    let always =
        entering || (program == "find" && argv.iter().any(|a| FIND_ACTIONS.contains(&a.as_str())));
    let last = argv.len().saturating_sub(1);
    argv.iter()
        .enumerate()
        .skip(1)
        .filter_map(|(at, a)| Some((at, state_rest(a)?)))
        .any(|(at, rest)| {
            always
                || (lister && glued && at == last)
                || rest.trim_matches('/').is_empty()
                || rest.contains(['*', '?', '['])
                || rest.contains(EXPANSIONS)
                || rest.trim_start_matches('/') == "active.json"
                || rest.split('/').any(|piece| piece == "." || piece == "..")
        })
}
/// The part of [`state_discovery`] that answers before the write rules: listing, entering or
/// reading a `runs` or `jobs` directory with `ls`, `find`, `stat`, `cd`, `cat` or `jq`. The rest
/// of that rule (`pushd`, the runtime folder itself, the other readers, an expansion in a read
/// path) yields to a rule that denies the same command line for a write.
fn state_discovery_first(program: &str, argv: &[String], glued: bool) -> bool {
    let lister = program != "pushd" && STATE_LISTERS.contains(&program);
    if !lister && !STATE_READERS.contains(&program) {
        return false;
    }
    let always = program == "cd"
        || (program == "find" && argv.iter().any(|a| FIND_ACTIONS.contains(&a.as_str())));
    let last = argv.len().saturating_sub(1);
    argv.iter()
        .enumerate()
        .skip(1)
        .filter_map(|(at, a)| Some((at, state_rest(a)?)))
        .any(|(at, rest)| {
            always
                || (lister && glued && at == last)
                || rest.trim_matches('/').is_empty()
                || rest.contains(['*', '?', '['])
                || (lister && rest.contains(EXPANSIONS))
                || rest.trim_start_matches('/') == "active.json"
                || rest.split('/').any(|piece| piece == "." || piece == "..")
        })
}
/// Launchers that run the next word; their own options are skipped when looking for the program.
const LAUNCHERS: [&str; 11] = [
    "bash", "sh", "zsh", "dash", "ksh", "time", "xcrun", "nice", "nohup", "exec", "sudo",
];
/// Marks an unquoted `>` so the target word of a redirection can be told from arguments.
const REDIRECT_MARK: &str = "__HARNESS_REDIRECT__";
/// Commands only the launcher script runs; they are not `help --json` ids, so a message that names
/// one must not point at `help --json --command` for it.
pub const LAUNCHER_COMMANDS: [&str; 1] = ["bootstrap"];
/// Why a pipe or redirect is denied, appended after the replacement the denial opens with.
fn output_rule(runtime: &RuntimeDir) -> String {
    format!(
        "Harness output is not filtered with head/tail/grep/cut/awk/sed/tr, piped into tee or redirected outside the output directory {}: stdout is the result, stderr is diagnostics, the exit code is the verdict. Write the redirect target as the literal path that `paths --json` prints in the field output: a command substitution in a redirect target is not evaluated.",
        runtime.shown
    )
}

/// The output folder of the runtime directory that the output rule names, as `paths --json`
/// reports it (field `output`). Redirects into it are allowed, by its absolute path or by its path
/// relative to the repository root; the rest of the runtime directory holds harness records.
pub struct RuntimeDir {
    shown: String,
    prefixes: Vec<String>,
    /// The folder is known: a target must start with it (or with `./` and its relative path), not
    /// merely contain a folder of the same name.
    exact: bool,
}

/// Conventional output folder of the runtime directory inside the Git directory, used when the
/// caller has no root to ask; `paths --json` is the source of the real value.
const GIT_OUTPUT: &str = ".git/harness/out";

impl RuntimeDir {
    /// The output folder of the repository at `root`; `runtime` is the `paths --json` value of
    /// the runtime directory, which holds the folder `state::OUTPUT_DIR`.
    pub fn new(root: &std::path::Path, runtime: &std::path::Path) -> Self {
        let output = runtime.join(crate::state::OUTPUT_DIR);
        let shown = crate::paths::shown(&output).display().to_string();
        let mut prefixes = vec![shown.clone()];
        if let Ok(relative) = output.strip_prefix(root) {
            prefixes.push(crate::paths::shown(relative).display().to_string());
        }
        // On Windows the folder is also matched in the spelling of the system's own separator.
        #[cfg(windows)]
        {
            prefixes.push(output.display().to_string());
            if let Ok(relative) = output.strip_prefix(root) {
                prefixes.push(relative.display().to_string());
            }
        }
        Self {
            shown,
            prefixes,
            exact: true,
        }
    }

    fn fallback() -> Self {
        Self {
            shown: GIT_OUTPUT.into(),
            prefixes: vec![GIT_OUTPUT.into()],
            exact: false,
        }
    }

    /// Whether `target` names a file below the output folder. The part after the folder must not
    /// climb out of it with `..`, which the Git-metadata rule of the hook refuses as well.
    fn contains(&self, target: &str) -> bool {
        self.prefixes.iter().any(|prefix| {
            if prefix.is_empty() {
                return false;
            }
            let inner = format!("/{prefix}/");
            let target = match self.exact {
                true => target.trim_start_matches("./"),
                false => target,
            };
            let rest = target.strip_prefix(&format!("{prefix}/")).or_else(|| {
                (!prefix.starts_with('/') && !self.exact)
                    .then(|| target.find(&inner).map(|at| &target[at + inner.len()..]))
                    .flatten()
            });
            // On Windows `\` separates names as well, so a `..` written with it is a parent step.
            #[cfg(windows)]
            let separators: &[char] = &['/', '\\'];
            #[cfg(not(windows))]
            let separators: &[char] = &['/'];
            rest.is_some_and(|rest| {
                let names: Vec<&str> = rest
                    .split(separators)
                    .filter(|n| !n.is_empty() && *n != ".")
                    .collect();
                !names.is_empty() && !names.contains(&"..")
            })
        })
    }
}
/// Table key of the replacement for guessing a run or job ID in the runtime directory.
const RUN_DISCOVERY: &str = "run-discovery";
/// Table key of the replacement for a harness command that has no entry of its own.
const FALLBACK: &str = "fallback";
/// Replacement text per harness command word, for a denied pipe, redirect or ID guess. `{L}` is the
/// launcher prefix. Every backticked command that starts with `{L}` is checked against
/// `help --json` (command, options, jq keys) by a contract test, so a message cannot name a
/// command that fails.
pub const ALTERNATIVES: &[(&str, &str)] = &[
    ("plan", "`{L} plan --all --summary --json | jq -r '.profiles|keys[]'`, or `{L} plan --profile NAME --json`"),
    ("inspect", "`{L} inspect --section tasks --json | jq '.task_types'` (sections: profiles, tasks, reviews, tools)"),
    ("help", "`{L} help --json | jq -r '.commands[].id'`, or `{L} help --json --command ID | jq '.output'`"),
    ("status", "`{L} status --json | jq '{fresh, last_run, profile_last_run}'`"),
    ("progress", "`{L} progress --json | jq '{status, run_id, finished_stages, total_stages}'`"),
    ("explain", "`{L} explain RUN --stage ID --json | jq -r '.stages[].diagnostics[]'` for the parsed failures first, then `{L} explain RUN --stage ID --tail 40` for the end of the log"),
    ("timings", "`{L} timings | jq '.runs[] | {profile, wall_seconds}'`"),
    ("doctor", "`{L} doctor --profile P | jq '{ready, checks}'`"),
    ("self-check", "`{L} self-check | jq '{ready, hooks}'`"),
    ("complete", "`{L} complete | jq '{complete, missing}'`"),
    ("task-status", "`{L} complete | jq '{complete, missing}'`"),
    ("task-assess", "`{L} task-assess --input TASK.json | jq '{ready, gaps}'`"),
    ("verify", "`{L} verify --profile P --detach`, then ONE `{L} progress --wait RUN`"),
    ("task-verify", "`{L} task-verify --reuse-fresh --detach --json | jq '{job_id, next_argv}'`, then ONE `{L} job wait JOB_ID`; when it is BLOCKED, the error JSON names the running job in `.error.job_id` and the next command in `.error.next_argv`; `{L} job list` shows all jobs"),
    ("task-plan", "`{L} task-plan --input T --output P | jq '{plan_hash, ready: .assessment.ready, gaps: .assessment.gaps}'`"),
    ("task-open", "`{L} task-open --input T --plan P --reviews-dir D | jq '{active, reviews}'` (a refresh of the open task needs no flag; add `--replace` only to switch to another task)"),
    ("task-brief", "`{L} task-brief | jq '{ready, runs, review_scopes}'`"),
    ("job", "`{L} job list | jq -c '.jobs[] | {job_id, status, active}'`, or `{L} job status JOB_ID | jq '{status, profiles}'`"),
    ("schema", "`{L} schema --name NAME | jq '.schema.required'`"),
    ("recommend", "`{L} recommend --json | jq '.recommendations[].profile'`"),
    ("check", "`{L} check ACTION --json | jq '{status, exit_code, diagnostics}'`"),
    ("iterate", "`{L} iterate --profile P --target T --tests REGEX --json | jq '{status, exit_code, tests}'`"),
    ("version", "`{L} version --json`"),
    ("bootstrap", "`{L} bootstrap` with no pipe (it prints a one-line verdict and the tool report; the verdict reports the cargo log path), or `{L} bootstrap --json | jq '{status, ready, errors}'`"),
    (RUN_DISCOVERY, "`{L} job list | jq -c '.jobs[] | {job_id, status, active}'` for task jobs, `{L} job wait JOB_ID | jq -c '.profiles[] | {profile, run_id, exit_code}'` for the run of each task profile, `{L} status --profile P --json | jq '.profile_last_run'` for the newest run of a profile, `{L} progress --wait` for the most recently started run, then `{L} explain RUN --stage ID --json`. Run ids and job ids come from command output; `verify --detach` prints the run id"),
    (FALLBACK, "`{L} help --json | jq -r '.commands[].id'` lists the commands; add `--json | jq` to the command itself for its fields, and read its keys with `{L} help --json --command ID | jq '.output'`"),
];

/// The replacement for `key` with the launcher prefix filled in; the fallback when it has none.
fn alternative(key: &str) -> String {
    let text = ALTERNATIVES
        .iter()
        .find(|(name, _)| *name == key)
        .or_else(|| ALTERNATIVES.iter().find(|(name, _)| *name == FALLBACK))
        .map_or("", |(_, text)| text);
    text.replace("{L}", crate::cli::launcher_label())
}

#[derive(Default)]
struct Frame {
    /// The next segment of this group is the right side of a pipe.
    next_linked: bool,
    /// The current pipeline already contains a harness invocation.
    has_harness: bool,
    /// Any harness invocation was seen in this group.
    any: bool,
    /// A closed group with a harness invocation precedes the segment being read.
    pending: bool,
    /// The group was opened by a backtick rather than a parenthesis.
    tick: bool,
    /// Harness command word of the current pipeline (for example `plan`), when it is known.
    command: Option<String>,
    /// The current pipeline holds a harness invocation that is not a known
    /// [`NO_VERDICT_COMMANDS`] command: its exit code may be a verdict.
    verdict: bool,
    /// Any harness invocation with a verdict was seen in this group.
    any_verdict: bool,
    /// A `{ ...; }` group: it runs in the current shell, and only a verdict in it makes the
    /// closed group count as a harness invocation, as before for the commands without one.
    brace: bool,
    /// A `<(...)` group, or a `$(...)` fed to its command by `<<<`: another program reads its
    /// output, so a verdict in it is hidden.
    consumed: bool,
    /// Harness command word last seen in this group, for the denial text.
    seen: Option<String>,
    /// The segment just finished was cut by a `$(...)` or backtick among its words: the text
    /// after the group continues that command, with its pipe.
    resumable: bool,
}

/// Shell keywords that may stand in front of a pipeline (`! CMD | F`, `if CMD | F; then`).
const PIPELINE_KEYWORDS: [&str; 8] = ["!", "if", "then", "elif", "else", "while", "until", "do"];

/// The body of a `$(...)` or backtick substitution that starts at `chars[start]` (after `$(` or
/// the opening backtick), and the index after its end. Quotes and escapes inside are skipped.
fn substitution_body(chars: &[char], start: usize, tick: bool) -> Option<(String, usize)> {
    group_body(chars, start, if tick { '`' } else { ')' })
}

/// Like [`substitution_body`] for a group closed by `close`: `)`, `}` or a backtick.
fn group_body(chars: &[char], start: usize, close: char) -> Option<(String, usize)> {
    let tick = close == '`';
    let open = if close == '}' { '{' } else { '(' };
    let mut depth = 1;
    let mut quote = None;
    let mut i = start;
    while i < chars.len() {
        let ch = chars[i];
        i += 1;
        match (quote, ch) {
            (_, '\\') if quote != Some('\'') => i += 1,
            (Some(q), c) if c == q => quote = None,
            (Some(_), _) => {}
            (None, '\'' | '"') => quote = Some(ch),
            (None, '`') if tick => {
                return Some((chars[start..i - 1].iter().collect(), i));
            }
            (None, c) if !tick && c == open => depth += 1,
            (None, c) if !tick && c == close => {
                depth -= 1;
                if depth == 0 {
                    return Some((chars[start..i - 1].iter().collect(), i));
                }
            }
            _ => {}
        }
    }
    None
}

/// Names of the shell functions that `command` defines with a body that runs a harness command with
/// a verdict (`NAME() { ...; }`, `NAME () ( ... )`, `function NAME { ...; }`).
fn verdict_functions(command: &str, depth: usize, runtime: &RuntimeDir) -> Vec<String> {
    let mut out = vec![];
    if depth >= 3 {
        return out;
    }
    for name in defined_functions(command) {
        let mut from = 0;
        while let Some(at) = command[from..].find(name.as_str()) {
            from += at + name.len();
            let after = command[from..].trim_start();
            let after = after.strip_prefix("()").map_or(after, str::trim_start);
            let chars: Vec<char> = after.chars().collect();
            let close = match chars.first() {
                Some('{') => '}',
                Some('(') => ')',
                _ => continue,
            };
            let runs_verdict = group_body(&chars, 1, close).is_some_and(|(body, _)| {
                scan_output(&body, depth + 1, runtime, false).is_ok_and(|a| a.verdict)
            });
            if runs_verdict {
                out.push(name);
                break;
            }
        }
    }
    out
}

/// Names of the shell functions that `command` defines (`NAME() ...`, `NAME () ...`, `function
/// NAME ...`), read from its words; empty when it does not split.
fn defined_functions(command: &str) -> Vec<String> {
    let Ok(words) = shell_words::split(command) else {
        return vec![];
    };
    let mut out = vec![];
    for (i, word) in words.iter().enumerate() {
        let name = if let Some(name) = word.strip_suffix("()") {
            if name.is_empty() {
                i.checked_sub(1).map(|p| words[p].clone())
            } else {
                Some(name.to_owned())
            }
        } else if i > 0 && words[i - 1] == "function" {
            Some(word.clone())
        } else {
            None
        };
        out.extend(name.filter(|n| !n.is_empty()));
    }
    out
}

/// First harness command word after the program, skipping the global `--root`/`--config` options.
pub fn harness_command(rest: &[String]) -> Option<String> {
    let mut words = rest.iter().skip(1);
    while let Some(word) = words.next() {
        if word == "--root" || word == "--config" {
            words.next();
        } else if !word.starts_with('-') {
            return Some(word.clone());
        }
    }
    None
}

/// The denial text for filtered or redirected harness output. It opens with the runnable
/// replacement for the command that was seen (the discovery fallback when it has no entry), then
/// states the rule. `ALTERNATIVES` is checked against `help --json` by a contract test.
fn output_message(command: Option<&str>, runtime: &RuntimeDir) -> String {
    format!(
        "Run instead: {}. {}",
        alternative(command.unwrap_or(FALLBACK)),
        output_rule(runtime)
    )
}

/// Rule name recorded for a denied filter or redirect of harness output.
pub const RULE_OUTPUT_FILTER: &str = "output-filter";
/// Why a shell command may not write into the runtime folder outside its output folder.
pub const RUNTIME_RECORDS_MESSAGE: &str = "Harness records are written by the harness. Send command output to the output folder that `paths --json` reports (field output).";
/// Rule name recorded for guessing a run or job ID in the state directories.
pub const RULE_STATE_DISCOVERY: &str = "state-discovery";
/// Programs that pass their input through unchanged, so a filter behind them still hides the verdict.
const PASS_THROUGH: [&str; 2] = ["cat", "tee"];
/// Harness commands whose exit code carries no verdict a caller could act on wrongly when a pipe
/// hides it: their result is the text they print (a listing, an inspection, a schema, paths, a
/// report), and they exit non-zero only for a usage or environment error. Three of them write a
/// file on request, which changes no verdict: `paths` creates the output folder, `task-brief
/// --patch` writes the patch files, `cost-report --output` writes its report. A filter of
/// [`READING_FILTERS`] may read their output as the last command of the pipeline.
/// Every other command, a new one included, is a verdict until it is classified here; the test
/// `every_command_is_classified_as_verdict_or_no_verdict` holds the classification.
pub const NO_VERDICT_COMMANDS: [&str; 11] = [
    "capabilities",
    "schema",
    "inspect",
    "recommend",
    "paths",
    "task-brief",
    "task-stats",
    "timings",
    "usage-report",
    "activity",
    "cost-report",
];
/// Output filters that read their input and change no file or state: not `sed`, `awk` or `rg`,
/// which can write files or run programs, nor `tee`.
const READING_FILTERS: [&str; 7] = ["head", "tail", "grep", "egrep", "fgrep", "cut", "tr"];

#[derive(Default)]
struct Analysis {
    reason: Option<String>,
    rule: &'static str,
    harness: bool,
    /// A harness invocation with a verdict was seen (see `Frame::verdict`).
    verdict: bool,
    /// A state-discovery denial that answers only when no other rule denies the command line.
    yielding: Option<String>,
}

impl Analysis {
    /// Record the first denial only, with the rule that produced it.
    fn deny(&mut self, rule: &'static str, reason: String) {
        if self.reason.is_none() {
            self.reason = Some(reason);
            self.rule = rule;
        }
    }
}

struct Scanner<'a> {
    frames: Vec<Frame>,
    out: Analysis,
    depth: usize,
    runtime: &'a RuntimeDir,
    /// The segment being finished ends in a word that a `$(...)`, `(...)` or backtick group
    /// continues: the shell joins the group's output to that word.
    glued: bool,
    /// The segment being read holds a substitution inside double quotes with a verdict in it.
    quoted_verdict: bool,
    /// The shell functions the command line defines that run a verdict command.
    functions: Vec<String>,
    /// Read the line as the rules before the consumed-verdict reading did: no `{ }` groups,
    /// keywords, `eval`, `watch`, functions, process substitutions or quoted substitutions.
    legacy: bool,
}

/// Deny harness output being filtered or discovered by guesswork. Quote-aware scan of pipelines,
/// `&&`/`;`, parentheses, `$(...)`, backticks and nested `sh -c` scripts. Unsure cases (an
/// unparsable command that names the harness) are denied; commands without a harness invocation
/// are never touched. Aliases, functions and variables holding the program name are not followed.
pub fn harness_output_reason(command: &str) -> Result<Option<String>> {
    Ok(harness_output_denial(command)?.map(|(_, reason)| reason))
}

/// Like [`harness_output_reason`], with the rule name to record: [`RULE_OUTPUT_FILTER`] or
/// [`RULE_STATE_DISCOVERY`].
pub fn harness_output_denial(command: &str) -> Result<Option<(&'static str, String)>> {
    harness_output_denial_in(command, &RuntimeDir::fallback())
}

/// Like [`harness_output_denial`], naming and allowing the output folder of the repository's runtime
/// directory.
pub fn harness_output_denial_in(
    command: &str,
    runtime: &RuntimeDir,
) -> Result<Option<(&'static str, String)>> {
    Ok(harness_output_denial_ordered(command, runtime)?
        .map(|(rule, reason, _)| (rule, reason))
        .or(consumed_verdict_denial(command, runtime)))
}

/// Like [`harness_output_denial_in`], telling also whether the denial yields: a yielding denial
/// answers only when no other rule denies the same command line, so that a write into the runtime
/// folder keeps the message of the write rule. The consumed-verdict reading is not part of it: see
/// [`consumed_verdict_denial`].
pub fn harness_output_denial_ordered(
    command: &str,
    runtime: &RuntimeDir,
) -> Result<Option<(&'static str, String, bool)>> {
    let unparsed = || {
        format!(
            "{} (the command could not be parsed; use a simple explicit command)",
            output_message(None, runtime)
        )
    };
    match scan_output(command, 0, runtime, true) {
        Ok(analysis) => Ok(match (analysis.reason, analysis.yielding) {
            (Some(reason), _) => Some((analysis.rule, reason, false)),
            (None, Some(reason)) => Some((RULE_STATE_DISCOVERY, reason, true)),
            (None, None) => None,
        }),
        Err(_) if command.contains("harness.sh") => {
            Ok(Some((RULE_OUTPUT_FILTER, unparsed(), false)))
        }
        Err(_) => Ok(None),
    }
}

/// A harness verdict consumed through a `{ }` group, `eval`, `watch`, a function, a process
/// substitution, a quoted substitution, a shell keyword or a substitution among its arguments:
/// the denial that only this reading finds. It answers after every other rule, which decides
/// first, so that a line another rule denies keeps that rule's message.
pub fn consumed_verdict_denial(
    command: &str,
    runtime: &RuntimeDir,
) -> Option<(&'static str, String)> {
    if !matches!(
        scan_output(command, 0, runtime, true),
        Ok(Analysis {
            reason: None,
            yielding: None,
            ..
        })
    ) {
        return None;
    }
    match scan_output(command, 0, runtime, false) {
        Ok(analysis) => analysis
            .reason
            .map(|reason| (analysis.rule, reason))
            .or(analysis
                .yielding
                .map(|reason| (RULE_STATE_DISCOVERY, reason))),
        Err(_) if command.contains("harness.sh") => Some((
            RULE_OUTPUT_FILTER,
            format!(
                "{} (the command could not be parsed; use a simple explicit command)",
                output_message(None, runtime)
            ),
        )),
        Err(_) => None,
    }
}

fn scan_output(
    command: &str,
    depth: usize,
    runtime: &RuntimeDir,
    legacy: bool,
) -> Result<Analysis> {
    let command = without_heredoc_bodies(command)?;
    let chars: Vec<char> = command.chars().collect();
    let mut scanner = Scanner {
        frames: vec![Frame::default()],
        out: Analysis::default(),
        depth,
        runtime,
        glued: false,
        quoted_verdict: false,
        // A function matters only on a line that names the harness.
        functions: if !legacy && command.contains("harness") {
            verdict_functions(&command, depth, runtime)
        } else {
            vec![]
        },
        legacy,
    };
    let mut current = String::new();
    let mut quote = None;
    let mut escaped = false;
    let mut prev = ' ';
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        i += 1;
        if escaped {
            current.push(ch);
            escaped = false;
            prev = ch;
            continue;
        }
        if ch == '\\' && quote != Some('\'') {
            current.push(ch);
            escaped = true;
            continue;
        }
        // A substitution inside double quotes runs a command line of its own: it is read as
        // one, and its text stays in the word as before.
        let dollar = ch == '$' && chars.get(i) == Some(&'(');
        if !legacy && quote == Some('"') && (dollar || ch == '`') {
            let Some((body, end)) =
                substitution_body(&chars, if dollar { i + 1 } else { i }, !dollar)
            else {
                current.push(ch);
                prev = ch;
                continue;
            };
            if let Some(nested) = (depth < 3)
                .then(|| scan_output(&body, depth + 1, runtime, legacy).ok())
                .flatten()
            {
                if let Some(reason) = nested.reason {
                    scanner.out.deny(nested.rule, reason);
                }
                scanner.quoted_verdict |= nested.verdict;
            }
            current.extend(&chars[i - 1..end]);
            i = end;
            prev = chars[end - 1];
            continue;
        }
        if matches!(ch, '\'' | '"') {
            if quote == Some(ch) {
                quote = None;
            } else if quote.is_none() {
                quote = Some(ch);
            }
            current.push(ch);
            prev = ch;
            continue;
        }
        if quote.is_some() {
            current.push(ch);
            prev = ch;
            continue;
        }
        match ch {
            '>' => {
                // `>|FILE`, `>&FILE` and zsh `>!FILE` write FILE, as the path rules read them.
                let rest: String = chars[i..].iter().collect();
                if let Some(target) = hidden_redirect_target(&rest) {
                    current.push_str(&format!(" {REDIRECT_MARK} {target}"));
                }
                current.push_str(&format!(" {REDIRECT_MARK} "));
                if chars.get(i) == Some(&'&') {
                    // `2>&1`: the descriptor duplication stays data, not a separator.
                    current.push('&');
                    i += 1;
                }
                // The `|` or `!` of `>|`, `>&|` and `>!` is part of the operator, not a pipe.
                if matches!(chars.get(i), Some('|') | Some('!')) {
                    i += 1;
                }
            }
            '&' if prev == '<' || chars.get(i) == Some(&'>') => current.push('&'),
            ';' | '\n' | '&' => scanner.end(&mut current, false)?,
            '|' => {
                let mut pipe = true;
                if chars.get(i) == Some(&'|') {
                    pipe = false;
                    i += 1;
                } else if chars.get(i) == Some(&'&') {
                    i += 1;
                }
                scanner.end(&mut current, pipe)?;
            }
            '(' => {
                let substitution = current.ends_with('$');
                if substitution {
                    current.pop();
                }
                // `<(...)`, and `$(...)` behind `<<<`: another program reads the group's output.
                // `>(...)`: the group reads the output of the command in front of it.
                let consumed =
                    !legacy && (prev == '<' || (substitution && current.contains("<<<")));
                let feeds = !legacy && prev == '>';
                // A substitution among the words of a command: the text after it continues it.
                let resumable = !legacy && substitution && !current.trim().is_empty();
                scanner.glued = ends_in_word(&current);
                scanner.end(&mut current, false)?;
                scanner.frames.last_mut().expect("root frame").resumable = resumable;
                scanner.open(false);
                let frame = scanner.frames.last_mut().expect("group frame");
                frame.consumed = consumed;
                if feeds && frame.has_harness {
                    frame.next_linked = true;
                }
            }
            ')' => scanner.close(&mut current)?,
            '{' if !legacy
                && chars.get(i).is_none_or(|c| c.is_whitespace())
                && (current.trim().is_empty()
                    || PIPELINE_KEYWORDS.contains(&current.trim())
                    || current.trim().starts_with("function ")) =>
            {
                scanner.end(&mut current, false)?;
                scanner.open(false);
                scanner.frames.last_mut().expect("group frame").brace = true;
            }
            '}' if !legacy
                && current.trim().is_empty()
                && scanner.frames.last().is_some_and(|f| f.brace) =>
            {
                scanner.close(&mut current)?
            }
            '`' => {
                if scanner.frames.last().is_some_and(|f| f.tick) {
                    scanner.close(&mut current)?;
                } else {
                    let resumable = !legacy && !current.trim().is_empty();
                    scanner.glued = ends_in_word(&current);
                    scanner.end(&mut current, false)?;
                    scanner.frames.last_mut().expect("root frame").resumable = resumable;
                    scanner.open(true);
                }
            }
            _ => current.push(ch),
        }
        prev = ch;
    }
    if quote.is_some() {
        return Err("unclosed shell quote; use a simple explicit command".into());
    }
    scanner.end(&mut current, false)?;
    while scanner.frames.len() > 1 {
        scanner.close(&mut current)?;
    }
    Ok(scanner.out)
}

impl Scanner<'_> {
    /// Start a group that inherits the pipe state of the position where it opens.
    fn open(&mut self, tick: bool) {
        let parent = self.frames.last().expect("root frame");
        let frame = Frame {
            next_linked: parent.next_linked,
            has_harness: parent.has_harness,
            verdict: parent.verdict,
            tick,
            ..Frame::default()
        };
        self.frames.push(frame);
    }

    /// Finish the group; a harness invocation inside it makes the closed group count as one.
    fn close(&mut self, current: &mut String) -> Result<()> {
        self.end(current, false)?;
        if self.frames.len() > 1 {
            let child = self.frames.pop().expect("group frame");
            if child.consumed && child.any_verdict {
                self.out.deny(
                    RULE_OUTPUT_FILTER,
                    output_message(child.seen.as_deref(), self.runtime),
                );
            }
            let parent = self.frames.last_mut().expect("root frame");
            parent.pending |= if child.brace {
                child.any_verdict
            } else {
                child.any
            };
            parent.any_verdict |= child.any_verdict;
        }
        Ok(())
    }

    /// Judge one finished command segment. `next_pipe` tells whether a pipe follows it.
    fn end(&mut self, text: &mut String, next_pipe: bool) -> Result<()> {
        let text = std::mem::take(text);
        let glued = std::mem::take(&mut self.glued);
        let quoted_verdict = std::mem::take(&mut self.quoted_verdict);
        let frame = self.frames.last_mut().expect("root frame");
        // The rest of a command that a substitution cut keeps the pipeline of its first part.
        let resumed = std::mem::take(&mut frame.resumable);
        if text.trim().is_empty() && !frame.pending {
            if resumed && next_pipe {
                frame.next_linked = true;
            }
            return Ok(());
        }
        let linked = frame.next_linked || resumed;
        frame.next_linked = next_pipe;
        if !linked {
            frame.has_harness = false;
            frame.command = None;
            frame.verdict = false;
        }
        let pipeline_has_harness = frame.has_harness;
        let pipeline_verdict = frame.verdict;
        let pipeline_command = frame.command.clone();
        let pending = std::mem::take(&mut frame.pending);
        let words = shell_words::split(&text)?;
        let (argv, targets) = split_redirects(&words);
        // The pipeline behind `!`, `if`, `while`, `until` and the like is read as the pipeline.
        let keywords = argv
            .iter()
            .take_while(|w| !self.legacy && PIPELINE_KEYWORDS.contains(&w.as_str()))
            .count();
        let argv = argv[keywords..].to_vec();
        let mut nested_harness = false;
        // `eval TEXT` runs TEXT, and `watch CMD` runs CMD and hides its exit code: both are read
        // as a command line of their own, as a nested `bash -c` script is.
        let program = command_argv(&argv, &[])
            .0
            .first()
            .map(|w| program_name(w))
            .unwrap_or_default();
        let watched = program == "watch";
        let evaluated = match program.as_str() {
            _ if self.legacy => None,
            "eval" => Some(command_argv(&argv, &[]).0[1..].join(" ")),
            "watch" => {
                let args = &command_argv(&argv, &[]).0[1..];
                let mut i = 0;
                while let Some(a) = args.get(i) {
                    if !a.starts_with('-') {
                        break;
                    }
                    let value = matches!(a.as_str(), "-n" | "--interval" | "-q" | "--equexit");
                    i += if value { 2 } else { 1 };
                }
                Some(args[i.min(args.len())..].join(" "))
            }
            _ => None,
        };
        if let Some(script) = evaluated.filter(|_| self.depth < 3) {
            if let Ok(nested) = scan_output(&script, self.depth + 1, self.runtime, false) {
                if let Some(reason) = nested.reason {
                    self.out.deny(nested.rule, reason);
                }
                if watched && nested.verdict {
                    self.out
                        .deny(RULE_OUTPUT_FILTER, output_message(None, self.runtime));
                }
                nested_harness |= nested.harness;
                self.out.verdict |= nested.verdict;
            }
        }
        // A call of a function that this line defines may run the harness.
        nested_harness |= self.functions.contains(&program);
        nested_harness |= quoted_verdict;
        if self.depth < 3 {
            // The script as this scan read it before `command_argv`; an error in it fails the scan
            // as it did. A script found only behind the other wrappers is scanned in addition.
            let legacy = shell_script(&argv);
            for script in nested_scripts(&argv, &[]) {
                let nested = if legacy.as_ref() == Some(&script) {
                    scan_output(&script, self.depth + 1, self.runtime, self.legacy)?
                } else if let Ok(nested) =
                    scan_output(&script, self.depth + 1, self.runtime, self.legacy)
                {
                    nested
                } else {
                    continue;
                };
                if let Some(reason) = nested.reason {
                    self.out.deny(nested.rule, reason);
                }
                if self.out.yielding.is_none() {
                    self.out.yielding = nested.yielding;
                }
                nested_harness |= nested.harness;
            }
        }
        // The clause as `further_readings` rewrites it (`env -S STRING` and the like): its nested
        // scripts, its program and a harness call in it count beside those of the clause.
        let readings = further_readings(&argv, &[]);
        if self.depth < 3 {
            let seen = nested_scripts(&argv, &[]);
            for script in readings.iter().flat_map(|r| nested_scripts(r, &[])) {
                if seen.contains(&script) {
                    continue;
                }
                let Ok(nested) = scan_output(&script, self.depth + 1, self.runtime, self.legacy)
                else {
                    continue;
                };
                if let Some(reason) = nested.reason {
                    self.out.deny(nested.rule, reason);
                }
                if self.out.yielding.is_none() {
                    self.out.yielding = nested.yielding;
                }
                nested_harness |= nested.harness;
            }
        }
        // The program behind wrappers as every Bash check finds it, and as this scan found it.
        let unwrapped = command_argv(&argv, &[]).0;
        let mut forms = vec![invocation(&argv), unwrapped];
        forms.extend(readings.iter().map(|r| command_argv(r, &[]).0));
        let rest = harness_invocation(&argv)
            .or_else(|| {
                let rest = strip_launchers(invocation(&argv));
                rest.first()
                    .is_some_and(|w| HARNESS_PROGRAMS.contains(&program_name(w).as_str()))
                    .then_some(rest)
            })
            .or_else(|| readings.iter().find_map(|r| harness_invocation(r)));
        let direct = rest.is_some();
        // `tee` keeps the text but replaces the pipeline's exit code, which is the verdict.
        let filter = forms.iter().any(|argv| {
            argv.first()
                .map(|w| program_name(w))
                .is_some_and(|name| OUTPUT_FILTERS.contains(&name.as_str()) || name == "tee")
        });
        let seen_command = rest.and_then(harness_command);
        // Behind commands whose exit code is no verdict, a filter that changes nothing hides
        // none: only as the last command of the pipeline, with no redirection of its output to a
        // file, so that no later program is fed by it.
        let reading = forms.iter().all(|argv| {
            argv.first()
                .is_some_and(|w| READING_FILTERS.contains(&program_name(w).as_str()))
        });
        let exempt =
            !pipeline_verdict && reading && !next_pipe && targets.iter().all(|t| t == "/dev/null");
        if linked && pipeline_has_harness && filter && !exempt {
            self.out.deny(
                RULE_OUTPUT_FILTER,
                output_message(pipeline_command.as_deref(), self.runtime),
            );
        }
        // A filter fed a verdict by a substitution in its own words (`head <<< "$(CMD)"`).
        if quoted_verdict && filter {
            self.out.deny(
                RULE_OUTPUT_FILTER,
                output_message(seen_command.as_deref(), self.runtime),
            );
        }
        let harness = direct || nested_harness || pending;
        if harness && targets.iter().any(|t| !redirect_allowed(t, self.runtime)) {
            self.out.deny(
                RULE_OUTPUT_FILTER,
                output_message(seen_command.as_deref(), self.runtime),
            );
        }
        let firsts: Vec<String> = forms
            .iter()
            .filter_map(|argv| argv.first().map(|w| program_name(w)))
            .collect();
        // `job list`, `job wait` and `status --profile P` give every run and job id, so reading
        // the state directories to find one is denied for the common inspection programs.
        let discovers = |first: bool| {
            forms.iter().any(|argv| {
                argv.first().is_some_and(|w| {
                    let program = program_name(w);
                    if first {
                        state_discovery_first(&program, argv, glued)
                    } else {
                        state_discovery(&program, argv, glued)
                    }
                })
            })
        };
        if discovers(true) {
            // An action on a named run or job folder writes there: the records message first.
            let acts = forms.iter().any(|argv| {
                argv.first().is_some_and(|w| program_name(w) == "find")
                    && argv.iter().any(|a| FIND_ACTIONS.contains(&a.as_str()))
            });
            let records = if acts {
                format!("{RUNTIME_RECORDS_MESSAGE} To find a run or job: ")
            } else {
                String::new()
            };
            self.out.deny(
                RULE_STATE_DISCOVERY,
                format!("{records}Run instead: {}.", alternative(RUN_DISCOVERY)),
            );
        } else if discovers(false) && self.out.yielding.is_none() {
            self.out.yielding = Some(format!("Run instead: {}.", alternative(RUN_DISCOVERY)));
        }
        // Once a program that transforms its input (jq, wc, sort ...) has consumed the harness
        // output, the verdict is gone and a later filter hides nothing; only pass-through programs
        // keep the output verbatim.
        // The rest of a command cut by a substitution is no program of its own.
        if linked
            && !resumed
            && !harness
            && !firsts.iter().any(|n| PASS_THROUGH.contains(&n.as_str()))
        {
            self.frames.last_mut().expect("root frame").has_harness = false;
        }
        if harness {
            let no_verdict = direct
                && !nested_harness
                && !pending
                && seen_command
                    .as_deref()
                    .is_some_and(|c| NO_VERDICT_COMMANDS.contains(&c));
            let frame = self.frames.last_mut().expect("root frame");
            frame.has_harness = true;
            frame.verdict |= !no_verdict;
            frame.any_verdict |= !no_verdict;
            if seen_command.is_some() {
                frame.seen.clone_from(&seen_command);
                frame.command = seen_command;
            }
            frame.any = true;
            self.out.harness = true;
            self.out.verdict |= !no_verdict;
        }
        Ok(())
    }
}

/// Split words into arguments and redirection targets (`>`, `>>`, `&>`; `>&N` duplicates stay out).
fn split_redirects(words: &[String]) -> (Vec<String>, Vec<String>) {
    let mut argv = vec![];
    let mut targets = vec![];
    let mut i = 0;
    while i < words.len() {
        if words[i] == REDIRECT_MARK {
            while words.get(i) == Some(&REDIRECT_MARK.to_string()) {
                i += 1;
            }
            if let Some(target) = words.get(i) {
                targets.push(target.clone());
            }
        } else {
            argv.push(words[i].clone());
        }
        i += 1;
    }
    (argv, targets)
}

/// A redirect is harmless to the harness contract when it stays in the output folder of the
/// runtime directory, discards output or duplicates a descriptor.
fn redirect_allowed(target: &str, runtime: &RuntimeDir) -> bool {
    target.starts_with('&') || target == "/dev/null" || runtime.contains(target)
}

/// Skip launchers and their options to reach the program they run.
pub fn strip_launchers(mut argv: &[String]) -> &[String] {
    while let Some(first) = argv.first() {
        if !LAUNCHERS.contains(&program_name(first).as_str()) {
            break;
        }
        let skip = argv[1..].iter().take_while(|s| s.starts_with('-')).count();
        argv = invocation(&argv[1 + skip..]);
    }
    argv
}

/// Program names that run another program; the wrapped command is the one classified.
const WRAPPERS: [&str; 9] = [
    "time", "nice", "nohup", "sudo", "exec", "xargs", "env", "command", "builtin",
];

/// Whether wrapper `wrapper` takes the next word as the value of `option`.
fn wrapper_option_takes_value(wrapper: &str, option: &str) -> bool {
    match wrapper {
        "nice" => option == "-n",
        "sudo" => matches!(
            option,
            "-u" | "-g" | "-h" | "-p" | "-C" | "-D" | "-R" | "-T" | "-U"
        ),
        "xargs" => matches!(
            option,
            "-n" | "-I" | "-L" | "-P" | "-s" | "-d" | "-E" | "-a"
        ),
        _ => false,
    }
}

/// The command a wrapper (`time`, `nice`, `nohup`, `sudo`, `exec`, `xargs`, `find -exec`) runs, and
/// the start paths of a `find -exec`, whose write targets are the paths it visits.
pub fn unwrap_command(mut argv: &[String]) -> (&[String], Vec<String>) {
    let mut start_paths = vec![];
    while let Some(first) = argv.first() {
        let wrapper = program_file(first);
        if looks_up_only(argv) {
            break;
        }
        if WRAPPERS.contains(&wrapper) {
            let mut i = 1;
            while let Some(a) = argv.get(i) {
                if a == "--" {
                    i += 1;
                    break;
                }
                if !a.starts_with('-') {
                    break;
                }
                i += if wrapper_option_takes_value(wrapper, a) {
                    2
                } else {
                    1
                };
            }
            argv = invocation(&argv[i.min(argv.len())..]);
        } else if wrapper == "find" {
            let Some((command, paths)) = find_exec(argv) else {
                break;
            };
            start_paths.extend(paths);
            argv = command;
        } else {
            break;
        }
    }
    (argv, start_paths)
}

/// The `cd`, `pushd` or `popd` with which a clause moves the shell that runs it, from that word
/// on, and whether every shell moves. The shell moves only when it runs the builtin: as the first
/// word after assignments and the keyword `time`, or behind `builtin`. Behind `command`, `time -p`
/// and a chain of `command` and `builtin` Bash runs the builtin, and zsh starts a program; with an
/// option of `command` or `builtin` in front of it the word is not followed. Behind every other program (`env`, `nice`, `sudo`, `/usr/bin/time`), and written as a
/// path, `cd` is a program that moves nothing.
pub fn directory_builtin(words: &[String]) -> Option<(&[String], bool)> {
    let assignments = |from: usize| {
        let rest = words.get(from..).unwrap_or_default();
        rest.iter().take_while(|w| assignment(w).is_some()).count()
    };
    let word = |at: usize| words.get(at).map(String::as_str);
    let mut every_shell = true;
    let mut at = assignments(0);
    if word(0) == Some("time") {
        at = 1;
        if word(1) == Some("-p") {
            at = 2;
            every_shell = false;
        }
        at += assignments(at);
    }
    loop {
        match word(at)? {
            "cd" | "pushd" | "popd" => return Some((&words[at..], every_shell)),
            "builtin" => {
                at += 1;
                every_shell &= matches!(word(at), Some("cd" | "pushd" | "popd"));
            }
            "command" => {
                every_shell = false;
                at += 1;
            }
            _ => return None,
        }
    }
}

/// Wrappers whose grammar `command_argv` knows: the program they run follows their options, the
/// values of those options and, for `timeout`, the duration. `.` and `source` run the file after
/// them, which is taken as the program.
const KNOWN_WRAPPERS: [&str; 12] = [
    "time", "nice", "nohup", "sudo", "exec", "xargs", "env", "command", "builtin", "timeout", ".",
    "source",
];

/// Whether wrapper `wrapper` takes the next word as the value of `option`, for `command_argv`.
fn known_option_takes_value(wrapper: &str, option: &str) -> bool {
    wrapper_option_takes_value(wrapper, option)
        || match wrapper {
            "env" => matches!(option, "-u" | "--unset" | "-C" | "--chdir" | "-P"),
            "timeout" => matches!(option, "-s" | "--signal" | "-k" | "--kill-after"),
            _ => false,
        }
}

/// The argv one clause runs, and the start paths of a `find -exec`, whose write targets are the
/// paths it visits. Skipped: leading assignments; the wrappers of `KNOWN_WRAPPERS` with their
/// options, the value of an option that takes one and the duration of `timeout`; `wrappers`, the
/// policy's `tool_guard.wrappers`, with the words that start with `-` or hold `=`; `find -exec`.
/// The next word is never an option value. Every Bash check finds the program with this.
pub fn command_argv<'a>(words: &'a [String], wrappers: &[String]) -> (&'a [String], Vec<String>) {
    command_argv_until(words, wrappers, &|_, _| false)
}

/// The argv one clause runs when only leading assignments and known wrappers written with no
/// option or other word after them stand in front of it (`nice ls cmake`, `nohup ls make`); the
/// clause from its first wrapper on as soon as any word stands between a wrapper and the next
/// program (`nice -n 5 ls`, `xcrun -toolchain ls`, `timeout 5 ls`), where that word may be an
/// option value and the next word the program. `.` and `source` run a file: no wrapper here.
pub fn bare_wrapped_argv<'a>(words: &'a [String], wrappers: &[String]) -> &'a [String] {
    let mut argv = &words[words.iter().take_while(|w| assignment(w).is_some()).count()..];
    while let Some(first) = argv.first() {
        let name = program_name(first);
        let wrapper = (KNOWN_WRAPPERS.contains(&name.as_str()) || wrappers.contains(&name))
            && !matches!(name.as_str(), "." | "source");
        match argv.get(1) {
            Some(next) if wrapper && !next.starts_with('-') && !next.contains('=') => {
                argv = &argv[1..];
            }
            _ => break,
        }
    }
    argv
}

/// The argv of the `find` that one clause runs, from the word `find` on, behind the wrappers that
/// `command_argv` reads; `None` when the clause runs no `find` there.
pub fn find_argv<'a>(words: &'a [String], wrappers: &[String]) -> Option<&'a [String]> {
    let argv = command_argv_until(words, wrappers, &|name, _| name == "find").0;
    argv.first()
        .is_some_and(|first| program_name(first) == "find")
        .then_some(argv)
}

/// `command_argv`, stopping at the first program for which `stop` holds (given its name and the
/// argv from it on), and returning the argv from that program on.
fn command_argv_until<'a>(
    words: &'a [String],
    wrappers: &[String],
    stop: &dyn Fn(&str, &[String]) -> bool,
) -> (&'a [String], Vec<String>) {
    let mut argv = words;
    let mut start_paths = vec![];
    loop {
        argv = &argv[argv.iter().take_while(|w| w.contains('=')).count()..];
        let Some(first) = argv.first() else {
            break;
        };
        let name = if first == "." {
            ".".to_string()
        } else {
            program_name(first)
        };
        if stop(&name, argv) || looks_up_only(argv) {
            break;
        }
        if KNOWN_WRAPPERS.contains(&name.as_str()) {
            let mut i = 1;
            while let Some(a) = argv.get(i) {
                if a == "--" {
                    i += 1;
                    break;
                }
                if !a.starts_with('-') {
                    break;
                }
                i += if known_option_takes_value(&name, a) {
                    2
                } else {
                    1
                };
            }
            if name == "timeout" && i < argv.len() {
                i += 1;
            }
            argv = &argv[i.min(argv.len())..];
        } else if wrappers.contains(&name) {
            let skip = argv[1..]
                .iter()
                .take_while(|s| s.starts_with('-') || s.contains('='))
                .count();
            argv = &argv[1 + skip..];
        } else if name == "find" {
            let Some((command, paths)) = find_exec(argv) else {
                break;
            };
            start_paths.extend(paths);
            argv = command;
        } else {
            break;
        }
    }
    (argv, start_paths)
}

/// The string that `env -S STRING`, `env --split-string=STRING` (also abbreviated, or with the
/// string as the next word) or a short cluster ending in `S` splits into the command `env` runs,
/// and the number of words of `argv` up to and including it. `argv` starts with `env`.
fn env_split_string(argv: &[String]) -> Option<(String, usize)> {
    let mut i = 1;
    while let Some(a) = argv.get(i) {
        if a == "--" || !a.starts_with('-') {
            return None;
        }
        let next = || argv.get(i + 1).map(|value| (value.clone(), i + 2));
        if a.starts_with("--") {
            let (name, value) = match a.split_once('=') {
                Some((name, value)) => (name, Some(value)),
                None => (a.as_str(), None),
            };
            if name.len() >= 3 && "--split-string".starts_with(name) {
                return match value {
                    Some(value) => Some((value.to_string(), i + 1)),
                    None => next(),
                };
            }
        } else if let Some(at) = a.find('S') {
            // `-uS` is `-u` with the value `S`; otherwise the rest of the word is the string.
            if !a[1..at].chars().any(|c| matches!(c, 'u' | 'C' | 'P')) {
                let rest = &a[at + 1..];
                return if rest.is_empty() {
                    next()
                } else {
                    Some((rest.to_string(), i + 1))
                };
            }
        }
        i += if known_option_takes_value("env", a) {
            2
        } else {
            1
        };
    }
    None
}

/// Another reading of the wrapper `name` at the start of `argv`: the words that stand for the
/// first `n` words of `argv`, and `n`.
///
/// - `env -S STRING`: the words `STRING` splits into, in place of `env`, its options and `STRING`;
///   they are the command `env` runs, followed by the words after `STRING`.
/// - `nice --adjustment N` and `exec -a NAME`: the wrapper without that option and its value.
///   `command_argv` does not consume these two values, because the checks before it read the
///   value as the program and that reading is kept.
fn wrapper_rewrite(name: &str, argv: &[String]) -> Option<(Vec<String>, usize)> {
    let option = match name {
        "env" => {
            let (string, used) = env_split_string(argv)?;
            let words = shell_words::split(&string)
                .unwrap_or_else(|_| string.split_whitespace().map(str::to_owned).collect());
            return Some((words, used));
        }
        "nice" => "--adjustment",
        "exec" => "-a",
        _ => return None,
    };
    let mut i = 1;
    while let Some(a) = argv.get(i) {
        if a == "--" || !a.starts_with('-') {
            return None;
        }
        if a == option {
            return (i + 1 < argv.len()).then(|| (argv[..i].to_vec(), i + 2));
        }
        i += if known_option_takes_value(name, a) {
            2
        } else {
            1
        };
    }
    None
}

/// Further readings of one clause, each checked by every Bash check like the clause itself and
/// beside it: the clause with the first wrapper that `wrapper_rewrite` knows rewritten, then that
/// result rewritten again, until nothing is left to rewrite. Each step drops at least one word
/// and adds no character, so the list ends.
pub fn further_readings(words: &[String], wrappers: &[String]) -> Vec<Vec<String>> {
    let mut out: Vec<Vec<String>> = vec![];
    let mut current = words.to_vec();
    while out.len() < 64 {
        let argv = command_argv_until(&current, wrappers, &|name, argv| {
            wrapper_rewrite(name, argv).is_some()
        })
        .0;
        let Some((replacement, used)) = argv
            .first()
            .and_then(|first| wrapper_rewrite(&program_name(first), argv))
        else {
            break;
        };
        // `argv` is a part of `current`: the words in front of it and behind the rewritten ones
        // are kept as they are.
        let start = ((argv.as_ptr() as usize).saturating_sub(current.as_ptr() as usize)
            / std::mem::size_of::<String>())
        .min(current.len());
        let mut next = current[..start].to_vec();
        next.extend(replacement);
        next.extend_from_slice(&current[(start + used).min(current.len())..]);
        out.push(next.clone());
        current = next;
    }
    out
}

/// The command of `find PATHS ... -exec COMMAND ;` and the start paths, when `argv` has `-exec`.
fn find_exec(argv: &[String]) -> Option<(&[String], Vec<String>)> {
    let at = argv
        .iter()
        .position(|a| matches!(a.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir"))?;
    let paths = argv[1..]
        .iter()
        .take_while(|a| !a.starts_with('-') && !matches!(a.as_str(), "(" | "!"))
        .cloned()
        .collect();
    let end = argv[at + 1..]
        .iter()
        .position(|a| a == ";" || a == "+")
        .map_or(argv.len(), |p| at + 1 + p);
    Some((&argv[at + 1..end], paths))
}

/// The script texts of a nested `bash -c SCRIPT` in one clause: behind the wrappers of
/// `command_argv`, and, where they differ, as the checks read the clause before it.
pub fn nested_scripts(words: &[String], wrappers: &[String]) -> Vec<String> {
    let mut out = vec![];
    for argv in [
        command_argv(words, wrappers).0,
        unwrap_command(invocation(words)).0,
        words,
    ] {
        for script in shell_script(argv).into_iter().chain(option_scripts(argv)) {
            if !out.contains(&script) {
                out.push(script);
            }
        }
    }
    out
}

/// The values of options that a program runs as a command: `git rebase -x CMD` and `--exec CMD`,
/// `git grep -OCMD` and `--open-files-in-pager=CMD`, `git push --receive-pack`/`--exec`, `git
/// fetch`/`pull`/`ls-remote --upload-pack`, `git clone -u`/`--upload-pack`, `git archive --exec`,
/// `git difftool -x`/`--extcmd`, the command words of `git submodule foreach`, the text after an
/// `ext::` transport in any Git argument, `rg --pre CMD`. Each is read as a command
/// line of its own, as the script of `bash -c` is.
fn option_scripts(argv: &[String]) -> Vec<String> {
    let argv = invocation(argv);
    let Some(first) = argv.first() else {
        return vec![];
    };
    let value = |args: &[String], short: Option<&str>, long: &str| -> Vec<String> {
        let mut out = vec![];
        for (at, a) in args.iter().enumerate() {
            if a == "--" {
                break;
            }
            // Git takes a unique abbreviation of a long option: every prefix of at least three
            // letters after the dashes is read as the full name.
            let (name, attached) = match a.split_once('=') {
                Some((name, v)) => (name, Some(v)),
                None => (a.as_str(), None),
            };
            let abbreviates = name.len() >= 5 && name.starts_with("--") && long.starts_with(name);
            if abbreviates {
                match attached {
                    Some(v) => out.push(v.to_owned()),
                    None => out.extend(args.get(at + 1).cloned()),
                }
            } else if short.is_some_and(|s| a == s) {
                out.extend(args.get(at + 1).cloned());
            }
        }
        out
    };
    match program_name(first).as_str() {
        "rg" => value(&argv[1..], None, "--pre"),
        "git" => {
            let mut out = vec![];
            for at in git_subcommand_readings(argv) {
                let args = argv.get(at + 1..).unwrap_or_default();
                // The `ext` transport runs the text after `ext::` (`git fetch 'ext::CMD'`, also
                // as an option value, `--remote=ext::CMD`).
                for a in args {
                    if let Some(at) = a.find("ext::") {
                        out.push(a[at + "ext::".len()..].to_owned());
                    }
                }
                match argv.get(at).map(String::as_str) {
                    Some("rebase") => out.extend(value(args, Some("-x"), "--exec")),
                    Some("push") => {
                        out.extend(value(args, None, "--receive-pack"));
                        out.extend(value(args, None, "--exec"));
                    }
                    Some("fetch" | "pull" | "ls-remote") => {
                        out.extend(value(args, None, "--upload-pack"));
                    }
                    Some("clone") => out.extend(value(args, Some("-u"), "--upload-pack")),
                    Some("archive") => out.extend(value(args, None, "--exec")),
                    Some("difftool") => out.extend(value(args, Some("-x"), "--extcmd")),
                    // `git submodule [--quiet] foreach [--recursive] COMMAND…`: the words run as
                    // one command line.
                    Some("submodule") => {
                        let mut words = args.iter().skip_while(|a| a.starts_with('-'));
                        if words.next().is_some_and(|w| w == "foreach") {
                            let rest: Vec<&str> = words
                                .map(String::as_str)
                                .skip_while(|a| a.starts_with('-'))
                                .collect();
                            if !rest.is_empty() {
                                out.push(rest.join(" "));
                            }
                        }
                    }
                    Some("grep") => {
                        out.extend(value(args, None, "--open-files-in-pager"));
                        // `-O` takes its value only attached: `-Oless`, also after other flags.
                        for a in args.iter().take_while(|a| *a != "--") {
                            if a.starts_with('-') && !a.starts_with("--") {
                                if let Some((at, _)) = a.char_indices().find(|(_, c)| *c == 'O') {
                                    let v = &a[at + 1..];
                                    if !v.is_empty() {
                                        out.push(v.to_owned());
                                    }
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
            out
        }
        _ => vec![],
    }
}

/// The script text of `sh -c SCRIPT` style invocations.
pub fn shell_script(argv: &[String]) -> Option<String> {
    let argv = invocation(argv);
    let name = program_name(argv.first()?);
    if !matches!(name.as_str(), "bash" | "sh" | "zsh" | "dash" | "ksh") {
        return None;
    }
    let args = &argv[1..];
    let at = args
        .iter()
        .position(|a| a.starts_with('-') && !a.starts_with("--") && a.ends_with('c'))?;
    args.get(at + 1).cloned()
}

#[cfg(test)]
mod output_guard_tests {
    use super::*;

    fn denied(command: &str) -> bool {
        harness_output_reason(command).unwrap().is_some()
    }

    #[test]
    fn filters_on_harness_output_are_denied() {
        for command in [
            "bash tools/harness.sh verify --profile cpp | tail -3",
            "bash tools/harness.sh verify --profile cpp 2>&1 | head -1",
            "./tools/harness.sh progress --wait 2>&1 | awk '/status/'",
            "bash tools/harness.sh progress --wait RUN | grep -E 'PASSED|FAILED'",
            "bash tools/harness.sh verify --profile cpp | cut -d' ' -f1",
            "bash tools/harness.sh plan --all | sed -n 1,5p",
            "bash tools/harness.sh plan --all | tr a b",
            "bash tools/harness.sh plan --all | egrep x",
            "harness verify | grep PASSED",
            "/repo/target/release/harness --root . verify | head",
            "bash tools/harness.sh verify |& tail",
            "bash tools/harness.sh verify | cat | tail",
            "bash tools/harness.sh verify --json | grep run_id",
            "bash tools/harness.sh bootstrap | head -1; bash tools/harness.sh verify | cut -c1-5",
            "cd x && bash tools/harness.sh verify 2>&1 | tail -5",
            "(bash tools/harness.sh verify) | tail",
            "x=$(bash tools/harness.sh verify | head -1)",
            "echo $(bash tools/harness.sh verify) | cut -c1-3",
            "`bash tools/harness.sh verify` | tail",
            "bash -c 'bash tools/harness.sh verify | tail'",
            "bash -c \"bash tools/harness.sh verify\" | tail",
            "env FOO=1 bash tools/harness.sh verify | tail",
            "time bash tools/harness.sh verify | tail",
            "bash tools/harness.sh verify > /tmp/out.txt",
            "bash tools/harness.sh verify >> out.log 2>&1",
            "bash tools/harness.sh verify &> /tmp/out",
            "bash tools/harness.sh verify 2>/tmp/err",
            // The runtime directory outside its output folder holds harness records.
            "bash tools/harness.sh verify > .git/harness/out.txt",
            "bash tools/harness.sh verify > /repo/.git/harness/tmp/out.txt",
            "bash tools/harness.sh verify > .git/harness/out/../runs/r1/verify.json",
            "bash tools/harness.sh verify | \\\n tail",
            "ls -t .git/harness/runs | head -1",
            "ls .git/harness/runs",
            "ls -t /repo/.git/harness/runs/",
            "bash -c 'ls .git/harness/runs'",
            "ls .git/harness/jobs",
            "cat .git/harness/jobs/active.json",
            "find .git/harness/runs -maxdepth 1 -newer x",
            "jq .status .git/harness/jobs/*/status.json",
            "cat .git/harness/runs/*/verify.json",
            "jq . .git/harness/jobs",
            "cd .git/harness/runs",
            "bash tools/harness.sh verify | 'tail' -1",
            "bash tools/harness.sh \"verify' | tail",
        ] {
            assert!(denied(command), "{command}");
        }
    }

    #[test]
    fn entering_the_runtime_folder_and_expanded_state_paths_are_denied() {
        let denied = |command: &str| {
            harness_output_denial(command)
                .unwrap()
                .is_some_and(|(rule, _)| rule == RULE_STATE_DISCOVERY)
        };
        for command in [
            "cd .git/harness && ls runs",
            "cd .git/harness/",
            "pushd .git/harness",
            "cd .git/harness/records",
            "cd /repo/.git/harness/tasks/x",
            "pushd .git/harness/runs/run-1",
            "cat .git/harness/runs/$X/verify.json",
            "cat \".git/harness/runs/${X}/verify.json\"",
            "jq . .git/harness/runs/$(echo r)/verify.json",
            "head .git/harness/jobs/`x`/stdout.log",
            "tail .git/harness/jobs/job-{1,2}/stdout.log",
            "tail -5 .git/harness/jobs/job-*/stdout.log",
            "wc -l .git/harness/runs/~x/verify.json",
        ] {
            assert!(denied(command), "{command}");
        }
        for command in [
            "cd .git/harness/out",
            "cd .git/harness/out/x",
            "cd .git",
            "cd tools/harness",
            "cd my.git/harness",
            "cat .git/harness/runs/run-1/verify.json",
            "tail -5 .git/harness/jobs/job-1/stdout.log",
            "grep -n fail .git/harness/jobs/job-1/stdout.log",
            "cat $HOME/notes.txt",
            "grep -rn fail .git/harness/runs",
        ] {
            assert!(!denied(command), "{command}");
        }
    }

    #[test]
    fn other_state_readers_are_denied_on_an_expanded_state_path() {
        let denied = |command: &str| {
            harness_output_denial(command)
                .unwrap()
                .is_some_and(|(rule, _)| rule == RULE_STATE_DISCOVERY)
        };
        for command in [
            "sed -n 1p .git/harness/runs/$X/verify.json",
            "awk 1 .git/harness/runs/$X/verify.json",
            "sort .git/harness/jobs/*/stdout.log",
            "tac .git/harness/jobs/`x`/stdout.log",
            "nl .git/harness/runs/$X/verify.json",
            "od -c .git/harness/runs/$X/verify.json",
            "xxd .git/harness/runs/$X/verify.json",
            "strings .git/harness/runs/$X/verify.json",
        ] {
            assert!(denied(command), "{command}: expected denied, was allowed");
        }
        for command in [
            "cd .git/harness/out",
            "cd build",
            "cd tools/harness-cli",
            "cd ..",
            "cd my.git",
            "sed -n 1p .git/harness/runs/run-1/verify.json",
            "awk 1 .git/harness/runs/run-1/verify.json",
        ] {
            assert!(!denied(command), "{command}: expected allowed, was denied");
        }
    }

    #[test]
    fn harness_output_redirects_are_read_in_every_spelling() {
        let runtime = RuntimeDir::new(
            std::path::Path::new("/repo"),
            std::path::Path::new("/repo/.git/harness"),
        );
        let denied = |command: &str| {
            harness_output_denial_in(command, &runtime)
                .unwrap()
                .is_some_and(|(rule, _)| rule == RULE_OUTPUT_FILTER)
        };
        for command in [
            "bash tools/harness.sh status --json >| /tmp/x.json",
            "bash tools/harness.sh status --json >|/tmp/x.json",
            "bash tools/harness.sh status --json >& /tmp/x.json",
            "bash tools/harness.sh status --json >&/tmp/x.json",
            "bash tools/harness.sh status --json &> /tmp/x.json",
            "bash tools/harness.sh status --json &>> /tmp/x.json",
            "bash tools/harness.sh status --json >! /tmp/x.json",
            // Only the checkout's own output folder counts, not a folder of the same name.
            "bash tools/harness.sh status > /tmp/x/.git/harness/out/y",
            "bash tools/harness.sh status > other/.git/harness/out/y",
            // `tee` hides the exit code of the harness command as `tail` does.
            "bash tools/harness.sh verify --profile commit | tee /tmp/x",
            "bash tools/harness.sh verify --profile commit 2>&1 | tee .git/harness/out/v.txt",
        ] {
            assert!(denied(command), "{command}");
        }
        for command in [
            "bash tools/harness.sh status --json 2>&1",
            "bash tools/harness.sh status --json 2>&-",
            "bash tools/harness.sh status --json >&2",
            "bash tools/harness.sh status --json > .git/harness/out/x.json",
            "bash tools/harness.sh status --json >| .git/harness/out/x.json",
            "bash tools/harness.sh status --json >& ./.git/harness/out/x.json",
            "bash tools/harness.sh status --json > /repo/.git/harness/out/x.json",
            "bash tools/harness.sh status --json | jq .fresh",
            "ls | tee /tmp/x",
            "echo x >| /tmp/x",
        ] {
            assert!(!denied(command), "{command}");
        }
    }

    /// On Windows `\` separates names as `/` does, so a `..` written with it climbs out of the
    /// output folder too; a file below the folder in either spelling stays inside.
    #[cfg(windows)]
    #[test]
    fn a_parent_step_written_with_a_backslash_leaves_the_output_folder() {
        let runtime = RuntimeDir::new(
            std::path::Path::new(r"C:\repo"),
            std::path::Path::new(r"C:\repo\.git\harness"),
        );
        for target in [
            r".git/harness/out/..\..\HEAD",
            r"C:/repo/.git/harness/out/..\..\HEAD",
            r"C:/repo/.git/harness/out/x\..\..\..\HEAD",
            r".git/harness/out/x/..\..\..\HEAD",
        ] {
            assert!(!runtime.contains(target), "{target}");
        }
        for target in [
            r".git/harness/out/x.json",
            r".git/harness/out/sub\x.json",
            r"C:/repo/.git/harness/out/sub\x.json",
        ] {
            assert!(runtime.contains(target), "{target}");
        }
    }

    #[test]
    fn unfiltered_harness_use_and_harmless_filters_are_allowed() {
        for command in [
            "bash tools/harness.sh verify --profile cpp",
            "bash tools/harness.sh verify --profile cpp 2>&1",
            "bash tools/harness.sh verify --profile cpp > /dev/null 2>&1",
            "bash tools/harness.sh verify > .git/harness/out/out.txt",
            "bash tools/harness.sh verify > /repo/.git/harness/out/tmp/out.txt",
            "bash tools/harness.sh verify --profile cpp --detach",
            "bash tools/harness.sh progress --wait RUN",
            "bash tools/harness.sh explain RUN --stage cpp-test",
            "bash tools/harness.sh verify --json | jq .status",
            "bash tools/harness.sh verify --json 2>&1 | jq -r '.stages[].id'",
            "bash tools/harness.sh verify && bash tools/harness.sh verify --profile edit",
            "echo hello | grep h",
            "git log --oneline | head -5",
            "cat file | tr a b > out.txt",
            "grep -rn harness.sh docs",
            "echo tools/harness.sh | grep x",
            "ls build",
            "cat .git/harness/jobs/job-1-2/stdout.log",
            "jq .status .git/harness/jobs/job-1-2/status.json",
            "cat /repo/.git/harness/runs/run-1-2/verify.json",
            // Below a named run or job is not a guess at an id.
            "stat .git/harness/runs/run-1/verify.json",
            "ls /repo/.git/harness/jobs/job-1-2",
            "ls .git/harness/runs-old",
            "cat .git/harness/runs-old/x.json",
            "ls .git/harness/jobsx",
            "ls -t build/runs",
            "bash tools/harness.sh verify --profile cpp; git log | head -1",
            "bash tools/harness.sh verify && echo done | grep done",
            "grep x file | bash tools/harness.sh run -- cat",
            "git commit -m 'pipe harness.sh to tail'",
            "printf '%s' 'bash tools/harness.sh verify | tail'",
            "bash -c 'echo ok | grep ok'",
            "bash -c 'bash tools/harness.sh verify --detach'",
            "cat <<'EOF'\nbash tools/harness.sh verify | tail\nEOF\ngit status",
            "bash tools/harness.sh verify 2>&1 # | tail",
            "bash tools/harness.sh verify '|' tail",
        ] {
            assert!(!denied(command), "{command}");
        }
    }

    /// Every command of the CLI is classified. A new command fails here until someone decides; it
    /// is a verdict meanwhile, because only [`NO_VERDICT_COMMANDS`] are exempt.
    #[test]
    fn every_command_is_classified_as_verdict_or_no_verdict() {
        // The exit code is a verdict: pass or fail, ready or not, fresh or stale, approved or not,
        // an action done or not, or a hook decision.
        const VERDICT: [&str; 34] = [
            "adapter",
            "doctor",
            "verify",
            "status",
            "run",
            "check",
            "iterate",
            "task-init",
            "task-approve",
            "task-red",
            "task-deviation",
            "task-attempt",
            "task-retro",
            "task-history",
            "task-archive",
            "task-outcome",
            "task-assess",
            "task-plan",
            "task-open",
            "task-verify",
            "task-review",
            "task-status",
            "complete",
            "review-pack",
            "review-record",
            "review-status",
            "progress",
            "job",
            "prune",
            "checkpoint",
            "restore",
            "hook",
            "self-check",
            "compare",
        ];
        // No verdict in their exit code either, still denied behind a filter: older tests pin
        // that denial.
        const NO_VERDICT_KEPT: [&str; 4] = ["help", "version", "plan", "explain"];
        for command in crate::machine::COMMANDS {
            let homes = [
                VERDICT.contains(command),
                NO_VERDICT_KEPT.contains(command),
                NO_VERDICT_COMMANDS.contains(command),
            ];
            assert_eq!(
                homes.iter().filter(|h| **h).count(),
                1,
                "classify {command} once"
            );
        }
        assert_eq!(
            VERDICT.len() + NO_VERDICT_KEPT.len() + NO_VERDICT_COMMANDS.len(),
            crate::machine::COMMANDS.len()
        );
    }

    #[test]
    fn a_filter_is_denied_only_when_harness_output_reaches_it_through_pass_throughs() {
        assert!(!denied("bash tools/harness.sh version --json | jq -r keys"));
        assert!(!denied(
            "bash tools/harness.sh version --json | jq -r 'keys[]' | head -2"
        ));
        assert!(denied("bash tools/harness.sh version --json | head -2"));
        assert!(denied(
            "bash tools/harness.sh version --json | cat | head -2"
        ));
        assert!(denied(
            "bash tools/harness.sh version --json | tee .git/harness/x | tail -1"
        ));
        assert!(!denied(
            "bash tools/harness.sh version --json | wc -l | head -1"
        ));
    }

    #[test]
    fn run_id_guessing_is_recorded_under_its_own_rule() {
        let rule = |c: &str| harness_output_denial(c).unwrap().unwrap().0;
        assert_eq!(rule("ls .git/harness/runs"), RULE_STATE_DISCOVERY);
        assert_eq!(
            rule("bash tools/harness.sh verify | tail"),
            RULE_OUTPUT_FILTER
        );
        assert_eq!(RULE_OUTPUT_FILTER, "output-filter");
    }

    #[test]
    fn listing_the_runs_folder_is_still_denied() {
        let rule = |c: &str| harness_output_denial(c).unwrap().map(|d| d.0);
        for command in [
            "ls .git/harness/runs",
            "ls .git/harness/runs/",
            "ls .git/harness/runs//",
            "ls .git/harness/runs/.",
            "ls .git/harness/runs/run-1/..",
            "ls .git/harness/runs/run-1/../run-2",
            "ls .git/harness/runs/./run-1",
            "ls .git/harness/runs/*",
            "ls .git/harness/runs/run-1/../*",
            "ls .git/harness/runs/run-*",
            "ls -t /repo/.git/harness/runs/",
            "ls .git/harness/jobs",
            "ls .git/harness/jobs/active.json",
            "find .git/harness/runs -maxdepth 1",
            "find .git/harness/jobs/job-1-2/.. -name status.json",
            "stat .git/harness/runs/.",
            "cd .git/harness/runs",
            "cd .git/harness/jobs/job-1-2/..",
            // After a `cd` the later clauses use relative paths the rule cannot see.
            "cd .git/harness/jobs/job-1-2",
            "cd .git/harness/runs/run-1 && ls ..",
            "cd .git/harness/runs/run-1 && cd .. && ls",
            "cd .git/harness/runs/run-1; ls ../..",
            "cd .git/harness/runs/run-1 && find .. -name verify.json",
            "cd .git/harness/runs/run-1 && perl -e 'unlink \"verify.json\"'",
            "cd .git/harness/jobs/job-1-2 && python3 -c 'open(\"status.json\",\"w\")'",
            // A shell expansion can produce the top folder, `..` or another id.
            "ls .git/harness/runs/{,}",
            "ls .git/harness/runs/{.,x}",
            "ls .git/harness/runs/$X",
            "ls .git/harness/runs/$'.'",
            "ls .git/harness/runs/+(run-1)",
            "ls .git/harness/runs/~",
            "ls .git/harness/runs/`echo run-1`",
            "ls .git/harness/runs/run-1/{..,x}",
            "ls .git/harness/runs/run-1/$(echo ..)",
            "ls .git/harness/runs/run-1/${D}",
            "ls .git/harness/runs/run-1/$'..'",
            "find .git/harness/runs/{,} -type f",
            "find .git/harness/jobs/job-1-2/$(echo ..) -type f",
            "stat .git/harness/jobs/$X",
            "stat .git/harness/runs/run-1/{..,x}",
            "ls .git/harness/jobs/{,}",
            "ls .git/harness/jobs/job-1-2/${D}",
            // `find` with an action writes, removes or runs a program.
            "find .git/harness/runs/run-1 -type f -exec sh -c 'echo x > {}' \\;",
            "find .git/harness/runs/run-1 -type f -exec sh -c 'rm $1' _ {} \\;",
            "find .git/harness/runs/run-1 -type f -execdir rm {} +",
            "find .git/harness/runs/run-1 -type f -ok rm {} \\;",
            "find .git/harness/runs/run-1 -type f -okdir rm {} \\;",
            "find .git/harness/runs/run-1 -type f -delete",
            "find .git/harness/runs/run-1 -fprint .git/harness/runs/run-1/x",
            "find .git/harness/runs/run-1 -fprint0 /tmp/x",
            "find .git/harness/runs/run-1 -fprintf /tmp/x %p",
            "find .git/harness/jobs/job-1-2 -fls .git/harness/jobs/job-1-2/x",
            "cat .git/harness/runs/run-1/../run-2/verify.json",
            "time ls .git/harness/runs/.",
            "env ls .git/harness/runs/run-1/..",
            "bash -c 'ls .git/harness/runs/run-1/..'",
        ] {
            assert_eq!(rule(command), Some(RULE_STATE_DISCOVERY), "{command}");
        }
    }

    #[test]
    fn listing_a_named_run_folder_is_allowed() {
        // The guesses at an id stay denied next to the named folder.
        assert!(denied("ls .git/harness/runs"));
        assert!(denied("ls .git/harness/runs/run-1/.."));
        for command in [
            "ls .git/harness/runs/run-1/",
            "ls .git/harness/runs/run-1",
            "ls -la /repo/.git/harness/jobs/job-1-2",
            "find .git/harness/runs/run-1 -name verify.json",
            "stat .git/harness/runs/run-1/verify.json",
            "find .git/harness/runs/run-1 -name '*.log'",
            "find .git/harness/runs/run-1 -type f",
            "find .git/harness/runs/run-1 -maxdepth 2",
        ] {
            assert!(!denied(command), "{command}");
        }
    }

    #[test]
    fn unparsable_commands_deny_only_when_they_name_the_harness() {
        assert!(denied("bash tools/harness.sh verify 'oops | tail"));
        assert!(!denied("echo 'oops | tail"));
    }

    #[test]
    fn denial_names_the_structured_option_of_the_command_it_saw() {
        let reason = |c: &str| harness_output_reason(c).unwrap().unwrap();
        let l = crate::cli::launcher_label();
        let plan = reason("bash tools/harness.sh plan --all | head -5");
        assert!(plan.starts_with(&format!(
            "Run instead: `{l} plan --all --summary --json | jq -r '.profiles|keys[]'`"
        )));
        assert!(plan.contains("plan --profile NAME"));
        assert!(
            reason("bash tools/harness.sh --root . status 2>&1 | tail").contains(&format!(
                "`{l} status --json | jq '{{fresh, last_run, profile_last_run}}'`"
            ))
        );
        assert!(reason("bash tools/harness.sh timings > /tmp/t.json").contains("timings | jq"));
        let explain = reason("bash tools/harness.sh explain RUN --stage s | tail -20");
        let diagnostics = explain
            .find(&format!(
                "`{l} explain RUN --stage ID --json | jq -r '.stages[].diagnostics[]'`"
            ))
            .expect("names the diagnostics read");
        let tail = explain
            .find(&format!("`{l} explain RUN --stage ID --tail 40`"))
            .expect("names the tail read");
        assert!(diagnostics < tail, "diagnostics come first");
        // Pipelines of several harness commands name the one that feeds the filter.
        assert!(reason("bash tools/harness.sh help --json | grep id")
            .starts_with(&format!("Run instead: `{l} help --json")));
        // A word that is not a discovery id gets a replacement that runs, never `--command NAME`.
        let unknown = reason("bash tools/harness.sh frobnicate | head");
        assert!(unknown.starts_with("Run instead:"));
        assert!(unknown.contains("help --json | jq -r '.commands[].id'"));
        assert!(!unknown.contains("--command NAME"));
        // The generic message still applies when the command word is unknown.
        assert!(reason("bash -c 'bash tools/harness.sh verify | tail'").contains("--detach"));
    }

    #[test]
    fn every_denial_opens_with_a_replacement_and_bootstrap_is_not_sent_to_help() {
        let l = crate::cli::launcher_label();
        for command in [
            "bash tools/harness.sh bootstrap 2>&1 | head -30",
            "bash tools/harness.sh check format --file F | tail",
            "bash tools/harness.sh iterate --profile p --target t --tests r | head",
            "bash tools/harness.sh version 2>&1 | head -3",
            "bash tools/harness.sh frobnicate | head",
            "bash tools/harness.sh verify > /tmp/out",
            "ls .git/harness/runs",
        ] {
            let reason = harness_output_reason(command).unwrap().unwrap();
            assert!(reason.starts_with("Run instead: `"), "{command}: {reason}");
        }
        let bootstrap = harness_output_reason("bash tools/harness.sh bootstrap 2>&1 | head -30")
            .unwrap()
            .unwrap();
        assert!(bootstrap.contains(&format!("`{l} bootstrap`")));
        assert!(bootstrap.contains(&format!("`{l} bootstrap --json | jq")));
        assert!(!bootstrap.contains("--command"));
        // Text-default commands name a JSON option only where one exists.
        let version = harness_output_reason("bash tools/harness.sh version | head")
            .unwrap()
            .unwrap();
        assert!(version.contains(&format!("`{l} version --json`")) && !version.contains("jq '"));
    }

    #[test]
    fn denial_names_the_allowed_alternative() {
        let reason = harness_output_reason("bash tools/harness.sh verify | tail")
            .unwrap()
            .unwrap();
        assert!(reason.contains("--detach") && reason.contains("progress --wait"));
        let reason = harness_output_reason("ls .git/harness/runs")
            .unwrap()
            .unwrap();
        assert!(reason.contains("progress --wait"));
        assert!(reason.contains("job list") && reason.contains("profile_last_run"));
        // The task-verify block names its own follow-up, not the verify one.
        let reason = harness_output_reason("bash tools/harness.sh task-verify --json | tail")
            .unwrap()
            .unwrap();
        assert!(reason.contains("job wait JOB_ID") && reason.contains(".error.job_id"));
    }
}

/// Program names in capitals, on the systems whose file systems find `cp` for `CP`.
///
/// One rule: when the word in command position of a simple command (its first word after the
/// assignments, or the first word after a wrapper that [`command_argv`] recognises by its exact
/// name) is no function of the line, and its last path component in ASCII lower case names an
/// external program that a rule names, the command is judged as if that component were written in
/// lower case. Builtins, keywords and wrappers count only in their exact spelling, and no word in
/// argument position is read.
mod letter_case {
    use super::{
        command_argv, command_argv_until, harness_run_argv, option_scripts, program_name,
        shell_file_argv, without_program_suffix, wrapper_rewrite, OUTPUT_FILTERS, SHELLS,
    };
    use crate::model::ToolGuard;
    use std::collections::BTreeSet;

    /// Whether the file systems of this system normally ignore letter case.
    const FOLDS: bool = cfg!(any(windows, target_os = "macos"));

    /// External programs that a rule names, besides the shells, the output filters, the launcher
    /// and the programs of the tool guard: Git, the programs that write or remove files, and the
    /// interpreters. A program that only runs the words after it (`env`, `nice`, `xargs`, `ssh`)
    /// is not here: in capitals it is a program the checks do not know.
    const PROGRAMS: [&str; 53] = [
        "awk",
        "bsdtar",
        "bun",
        "chgrp",
        "chmod",
        "chown",
        "cmake",
        "cp",
        "curl",
        "dd",
        "deno",
        "ed",
        "ex",
        "find",
        "fish",
        "git",
        "gsed",
        "gsort",
        "gtar",
        "install",
        "ln",
        "mv",
        "nawk",
        "node",
        "nodejs",
        "nvim",
        "openssl",
        "osascript",
        "patch",
        "perl",
        "php",
        "rm",
        "rmdir",
        "rsync",
        "ruby",
        "shred",
        "sort",
        "tar",
        "tclsh",
        "tee",
        "touch",
        "truncate",
        "unlink",
        "unzip",
        "vi",
        "view",
        "vim",
        "wget",
        "wish",
        "zip",
        "lua",
        "luajit",
        "python",
    ];

    /// Interpreters whose name may go on with a version (`python3.12`).
    const VERSIONED: [&str; 4] = ["python2", "python3", "pypy", "lua5"];

    /// Words that may stand in front of a simple command without being its program.
    const KEYWORDS: [&str; 12] = [
        "if", "then", "elif", "else", "fi", "do", "done", "while", "until", "!", "{", "}",
    ];

    /// A character of the command line and the byte where it stands.
    type Mark = (char, usize);
    type Word = Vec<Mark>;

    fn string(word: &[Mark]) -> String {
        word.iter().map(|(ch, _)| ch).collect()
    }

    /// Whether `name`, in lower case, is a program that a rule names.
    fn named(name: &str, guard: &ToolGuard) -> bool {
        PROGRAMS.contains(&name)
            || SHELLS.contains(&name)
            || OUTPUT_FILTERS.contains(&name)
            || VERSIONED.iter().any(|stem| name.starts_with(stem))
            || guard.rules.iter().any(|rule| {
                rule.names.iter().any(|known| known == name)
                    || rule.prefixes.iter().any(|known| name.starts_with(known))
                    || rule.argv_prefix.first().is_some_and(|known| known == name)
            })
    }

    /// The bytes to write in lower case, and what finding them needs.
    struct Fold<'a> {
        guard: &'a ToolGuard,
        /// The functions that the line defines, in the case they are written in.
        functions: BTreeSet<String>,
        bytes: BTreeSet<usize>,
    }

    /// `command` with every program name that the rule of this module covers in lower case, and
    /// its functions: those of `outer`, the line that holds it, and its own. Only letters change,
    /// so every other word, quote and blank stands where it stood.
    pub fn with_lower_case_programs(
        command: &str,
        guard: &ToolGuard,
        outer: &BTreeSet<String>,
    ) -> (String, BTreeSet<String>) {
        folded(command, guard, outer, FOLDS)
    }

    fn folded(
        command: &str,
        guard: &ToolGuard,
        outer: &BTreeSet<String>,
        folds: bool,
    ) -> (String, BTreeSet<String>) {
        if !folds || !command.bytes().any(|b| b.is_ascii_uppercase()) {
            return (command.to_owned(), outer.clone());
        }
        let text: Vec<Mark> = command.char_indices().map(|(at, ch)| (ch, at)).collect();
        let mut fold = Fold {
            guard,
            functions: outer.clone(),
            bytes: BTreeSet::new(),
        };
        // The first reading finds the functions of the whole line.
        fold.line(&text);
        fold.bytes.clear();
        fold.line(&text);
        let lower = command
            .char_indices()
            .map(|(at, ch)| match fold.bytes.contains(&at) {
                true => ch.to_ascii_lowercase(),
                false => ch,
            })
            .collect();
        (lower, fold.functions)
    }

    /// The index after the quoted text that opens at `text[at]`, and the characters in it.
    fn quoted(text: &[Mark], at: usize) -> (Word, usize) {
        let quote = text[at].0;
        let mut out = vec![];
        let mut i = at + 1;
        while let Some(&(ch, place)) = text.get(i) {
            i += 1;
            if ch == quote {
                break;
            }
            match text.get(i) {
                Some(&next) if ch == '\\' && quote == '"' => {
                    i += 1;
                    if !"\"\\$`\n".contains(next.0) {
                        out.push((ch, place));
                    }
                    if next.0 != '\n' {
                        out.push(next);
                    }
                }
                _ => out.push((ch, place)),
            }
        }
        (out, i)
    }

    /// The words of `text` split at blanks, quotes removed.
    fn words_of(text: &[Mark]) -> Vec<Word> {
        let mut out = vec![];
        let mut word: Option<Word> = None;
        let mut i = 0;
        while let Some(&(ch, _)) = text.get(i) {
            i += 1;
            match ch {
                '\'' | '"' => {
                    let (inner, end) = quoted(text, i - 1);
                    word.get_or_insert_default().extend(inner);
                    i = end;
                }
                '\\' => {
                    word.get_or_insert_default().extend(text.get(i));
                    i += 1;
                }
                _ if ch.is_whitespace() => out.extend(word.take()),
                _ => word.get_or_insert_default().push(text[i - 1]),
            }
        }
        out.extend(word);
        out
    }

    /// The index after the group that opens just before `text[at]` and closes with `)`, `}` or a
    /// backtick.
    fn group_end(text: &[Mark], at: usize, close: char) -> usize {
        let open = match close {
            ')' => '(',
            '}' => '{',
            _ => '\0',
        };
        let mut depth = 1;
        let mut i = at;
        while let Some(&(ch, _)) = text.get(i) {
            i += 1;
            match ch {
                '\\' => i += 1,
                '\'' | '"' => i = quoted(text, i - 1).1,
                _ if ch == close => {
                    depth -= 1;
                    if depth == 0 {
                        return i;
                    }
                }
                _ if ch == open => depth += 1,
                _ => {}
            }
        }
        text.len()
    }

    /// Where a line is read.
    #[derive(Default)]
    struct State {
        words: Vec<Word>,
        word: Option<Word>,
        /// The next word is the target of a redirection.
        target: bool,
        /// Here-documents opened on this line: their end word and whether tabs are dropped.
        pending: Vec<(String, bool)>,
        /// Open subshells and `case` statements; `pattern` while a pattern of a `case` is read.
        open: usize,
        cases: usize,
        pattern: bool,
    }

    impl State {
        fn end_word(&mut self) {
            let Some(word) = self.word.take() else {
                return;
            };
            if std::mem::take(&mut self.target) {
                return;
            }
            self.words.push(word);
            if let [before @ .., case, _, last] = self.words.as_slice() {
                if string(case) == "case" && string(last) == "in" && only_keywords(before) {
                    self.cases += 1;
                    self.pattern = true;
                }
            }
        }

        /// Whether the last word was just read, is `word` and stands where a command starts.
        fn starts_with(&self, word: &str) -> bool {
            self.word.is_none()
                && self
                    .words
                    .split_last()
                    .is_some_and(|(last, before)| string(last) == word && only_keywords(before))
        }
    }

    fn only_keywords(words: &[Word]) -> bool {
        words
            .iter()
            .all(|word| KEYWORDS.contains(&string(word).as_str()))
    }

    impl Fold<'_> {
        /// Read a command line: every simple command in it, in every list, pipeline, group and
        /// substitution, is handed to [`Fold::command`].
        fn line(&mut self, text: &[Mark]) {
            let mut s = State::default();
            let at = |i: usize| text.get(i).map(|(ch, _)| *ch);
            let mut i = 0;
            while let Some(ch) = at(i) {
                let start = i;
                i += 1;
                match ch {
                    '\\' => {
                        if at(i) != Some('\n') {
                            s.word.get_or_insert_default().extend(text.get(i));
                        }
                        i += 1;
                    }
                    '\'' | '"' => {
                        let (inner, end) = quoted(text, start);
                        s.word.get_or_insert_default().extend(inner);
                        if ch == '"' {
                            self.substitutions(&text[i..end]);
                        }
                        i = end;
                    }
                    '#' if s.word.is_none() => {
                        while at(i).is_some_and(|ch| ch != '\n') {
                            i += 1;
                        }
                    }
                    '`' => {
                        i = group_end(text, i, '`');
                        self.line(&text[start + 1..i.max(start + 2) - 1]);
                        s.word.get_or_insert_default().extend(&text[start..i]);
                    }
                    '$' if at(i) == Some('{') => {
                        i = group_end(text, i + 1, '}');
                        s.word.get_or_insert_default().extend(&text[start..i]);
                    }
                    '$' | '<' | '>' if at(i) == Some('(') => {
                        let end = group_end(text, i + 1, ')');
                        // `$(( … ))` computes and runs nothing.
                        if ch != '$' || at(i + 1) != Some('(') {
                            self.line(&text[i + 1..end.max(i + 2) - 1]);
                        }
                        s.word.get_or_insert_default().extend(&text[start..end]);
                        i = end;
                    }
                    '<' | '>' => {
                        // A number in front of the operator is a descriptor.
                        if s.word
                            .as_ref()
                            .is_some_and(|w| w.iter().all(|(ch, _)| ch.is_ascii_digit()))
                        {
                            s.word = None;
                        }
                        s.end_word();
                        let here = ch == '<' && at(i) == Some('<');
                        if here && at(i + 1) == Some('<') {
                            i += 2;
                            s.target = true;
                        } else if here {
                            i += 1;
                            let tabs = at(i) == Some('-');
                            i += usize::from(tabs);
                            while at(i).is_some_and(|ch| ch == ' ' || ch == '\t') {
                                i += 1;
                            }
                            let from = i;
                            while at(i)
                                .is_some_and(|ch| !ch.is_whitespace() && !";&|<>()".contains(ch))
                            {
                                i = match at(i) {
                                    Some('\'' | '"') => quoted(text, i).1,
                                    Some('\\') => i + 2,
                                    _ => i + 1,
                                };
                            }
                            let end = words_of(&text[from..i.min(text.len())]);
                            s.pending.extend(end.first().map(|w| (string(w), tabs)));
                        } else {
                            while at(i).is_some_and(|ch| ">&|!".contains(ch)) {
                                i += 1;
                            }
                            s.target = true;
                        }
                    }
                    '&' if at(i) == Some('>') => s.end_word(),
                    '(' => {
                        let function = at(i) == Some(')') || {
                            let blanks = text[i..].iter().take_while(|(ch, _)| *ch == ' ').count();
                            at(i + blanks) == Some(')')
                        };
                        if s.word.is_none() && at(i) == Some('(') && s.words.is_empty() {
                            // `(( … ))` computes and runs nothing.
                            i = group_end(text, i, ')');
                        } else if function && !s.pattern {
                            i = group_end(text, i, ')');
                            s.end_word();
                            self.functions
                                .extend(s.words.pop().map(|name| string(&name)));
                            s.words.clear();
                        } else if s.word.is_some() {
                            // The word list of an array, or a pattern: no command.
                            i = group_end(text, i, ')');
                            s.word.get_or_insert_default().extend(&text[start..i]);
                        } else if !s.pattern {
                            self.command(std::mem::take(&mut s.words));
                            s.open += 1;
                        }
                    }
                    ')' => {
                        s.end_word();
                        let words = std::mem::take(&mut s.words);
                        if std::mem::take(&mut s.pattern) {
                            continue;
                        }
                        if s.open > 0 {
                            s.open -= 1;
                            self.command(words);
                        }
                    }
                    ';' | '&' | '|' | '\n' if s.pattern => {
                        s.end_word();
                        s.words.clear();
                    }
                    ';' | '&' | '|' | '\n' => {
                        s.end_word();
                        s.target = false;
                        self.command(std::mem::take(&mut s.words));
                        if ch == ';' && at(i) == Some(';') && s.cases > 0 {
                            i += 1;
                            s.pattern = true;
                        }
                        if ch == '\n' {
                            i = after_bodies(text, i, &mut s.pending);
                        }
                    }
                    _ if ch.is_whitespace() => s.end_word(),
                    _ => s.word.get_or_insert_default().push(text[start]),
                }
                if s.starts_with("esac") {
                    s.cases = s.cases.saturating_sub(1);
                    s.pattern = false;
                    s.words.clear();
                }
                // `[[ … ]]` holds operands only.
                if s.starts_with("[[") {
                    while i < text.len() && !(at(i) == Some(']') && at(i + 1) == Some(']')) {
                        i += 1;
                    }
                    s.words.clear();
                }
            }
            s.end_word();
            self.command(s.words);
        }

        /// The substitutions inside double-quoted text.
        fn substitutions(&mut self, text: &[Mark]) {
            let mut i = 0;
            while let Some(&(ch, _)) = text.get(i) {
                i += 1;
                let start = match (ch, text.get(i).map(|(ch, _)| *ch)) {
                    ('\\', _) => {
                        i += 1;
                        continue;
                    }
                    ('`', _) => i,
                    ('$', Some('(')) if text.get(i + 1).is_none_or(|(ch, _)| *ch != '(') => i + 1,
                    _ => continue,
                };
                i = group_end(text, start, if ch == '`' { '`' } else { ')' });
                self.line(&text[start..i.max(start + 1) - 1]);
            }
        }

        /// Whether the word `word` in command position is judged in lower case; its last path
        /// component is then recorded. The launcher counts by its path.
        fn program(&mut self, word: &[Mark]) -> bool {
            let slash = |ch: char| ch == '/' || (cfg!(windows) && ch == '\\');
            let base = word
                .iter()
                .rposition(|(ch, _)| slash(*ch))
                .map_or(0, |at| at + 1);
            let written = string(&word[base..]);
            if !written.bytes().any(|b| b.is_ascii_uppercase())
                || self.functions.contains(&string(word))
            {
                return false;
            }
            let lower = written.to_ascii_lowercase();
            let folder = string(&word[..base.saturating_sub(1)]).to_ascii_lowercase();
            let launcher = lower == "harness.sh"
                && folder
                    .rsplit(slash)
                    .next()
                    .is_some_and(|name| name == "tools");
            if !launcher && !named(without_program_suffix(&lower, cfg!(windows)), self.guard) {
                return false;
            }
            self.bytes.extend(word[base..].iter().map(|(_, at)| *at));
            true
        }

        /// One simple command: find its program behind keywords, assignments and wrappers, and
        /// the command lines that its words hold.
        fn command(&mut self, mut words: Vec<Word>) {
            while let Some(first) = words.first().map(|word| string(word)) {
                if KEYWORDS.contains(&first.as_str()) {
                    words.remove(0);
                } else if first == "function" {
                    self.functions.extend(words.get(1).map(|name| string(name)));
                    words.drain(..words.len().min(2));
                } else if matches!(first.as_str(), "for" | "select" | "case") {
                    return;
                } else {
                    break;
                }
            }
            let mut strings: Vec<String> = words.iter().map(|word| string(word)).collect();
            let guard = self.guard;
            let wrappers = &guard.wrappers;
            loop {
                let rewritten = command_argv_until(&strings, wrappers, &|name, argv| {
                    wrapper_rewrite(name, argv).is_some()
                })
                .0;
                let at = place(&strings, rewritten);
                if let Some((replaced, used)) = rewritten
                    .first()
                    .and_then(|first| wrapper_rewrite(&program_name(first), rewritten))
                {
                    let rest = words[(at + used).min(words.len())..].to_vec();
                    let mut next = words[..at].to_vec();
                    if program_name(&rewritten[0]) == "env" {
                        // `env -S STRING`: the end of the last word used, or that whole word.
                        let last = &words[at + used - 1];
                        next.extend(words_of(
                            &last[split_string_start(&strings[at + used - 1])..],
                        ));
                    } else {
                        next.extend_from_slice(&words[at..at + replaced.len()]);
                    }
                    next.extend(rest);
                    return self.command(next);
                }
                let at = place(&strings, command_argv(&strings, wrappers).0);
                if at < words.len() && self.program(&words[at]) {
                    let word = &mut words[at];
                    for (ch, place) in word.iter_mut() {
                        if self.bytes.contains(place) {
                            *ch = ch.to_ascii_lowercase();
                        }
                    }
                    strings[at] = string(word);
                    continue;
                }
                return self.nested(&words[at..], &strings[at..], &strings);
            }
        }

        /// The command lines in the words of the program `argv`: a script of `-c`, the text of
        /// `eval`, `trap` and `watch`, an option that runs its value, the argv of `run --` and of
        /// `cmake -E env`, and the launcher that a shell runs.
        fn nested(&mut self, words: &[Word], argv: &[String], clause: &[String]) {
            let Some(name) = argv.first().map(|first| program_name(first)) else {
                return;
            };
            if let Some(run) = harness_run_argv(clause) {
                if run.len() < words.len() {
                    self.command(words[words.len() - run.len()..].to_vec());
                }
                return;
            }
            if SHELLS.contains(&name.as_str()) {
                let option = argv
                    .iter()
                    .skip(1)
                    .position(|a| a.starts_with('-') && !a.starts_with("--") && a.ends_with('c'));
                if let Some(script) = option.and_then(|at| words.get(at + 2)) {
                    self.line(script);
                } else if let Some(rest) = shell_file_argv(argv).filter(|rest| !rest.is_empty()) {
                    let at = argv.len() - rest.len();
                    let path = &words[at];
                    let ends = path.len().saturating_sub("harness.sh".len());
                    if string(&path[ends..]).eq_ignore_ascii_case("harness.sh")
                        && self.program(path)
                    {
                        let mut strings = clause.to_vec();
                        let at = clause.len() - rest.len();
                        strings[at] = string(&path[..ends]) + "harness.sh";
                        if let Some(run) = harness_run_argv(&strings) {
                            self.command(words[words.len() - run.len()..].to_vec());
                        }
                    }
                }
                return;
            }
            match name.as_str() {
                "eval" => self.line(&joined(&words[1..])),
                "trap" => {
                    if let Some(text) = words[1..].iter().find(|w| string(w) != "--") {
                        self.line(text);
                    }
                }
                "watch" => {
                    let mut at = 1;
                    while argv.get(at).is_some_and(|a| a.starts_with('-')) {
                        let valued = matches!(argv[at].as_str(), "-n" | "--interval" | "-q");
                        at += 1 + usize::from(valued);
                    }
                    self.line(&joined(&words[at.min(words.len())..]));
                }
                "cmake" if argv.get(1).is_some_and(|a| a == "-E") => {
                    let from = match argv.get(2).map(String::as_str) {
                        Some("time") => 3,
                        Some("chdir") => 4,
                        Some("env") => {
                            let options = argv[3..]
                                .iter()
                                .take_while(|a| a.starts_with('-') || a.contains('='));
                            3 + options.count()
                        }
                        _ => return,
                    };
                    self.command(words[from.min(words.len())..].to_vec());
                }
                _ => {
                    for script in option_scripts(argv) {
                        if let Some(text) = located(words, &script) {
                            self.line(&text);
                        }
                    }
                }
            }
        }
    }

    /// The index in `words` where its tail `argv` starts.
    fn place(words: &[String], argv: &[String]) -> usize {
        if argv.is_empty() {
            return words.len();
        }
        let bytes = (argv.as_ptr() as usize).saturating_sub(words.as_ptr() as usize);
        (bytes / std::mem::size_of::<String>()).min(words.len())
    }

    /// Where the string of `env -S STRING` starts in the last word that holds it.
    fn split_string_start(word: &str) -> usize {
        let end = if let Some(at) = word.strip_prefix("--").and_then(|rest| rest.find('=')) {
            at + 3
        } else if word.starts_with('-') && !word.starts_with("--") {
            word.find('S').map_or(0, |at| at + 1)
        } else {
            0
        };
        word[..end].chars().count()
    }

    fn joined(words: &[Word]) -> Word {
        words.join(&(' ', usize::MAX))
    }

    /// The characters of `words` that make up `script`: the end of one word, or the last words
    /// joined by blanks.
    fn located(words: &[Word], script: &str) -> Option<Word> {
        let length = script.chars().count();
        words
            .iter()
            .find(|word| string(word).ends_with(script))
            .map(|word| word[word.len() - length..].to_vec())
            .or_else(|| {
                (0..words.len())
                    .map(|from| joined(&words[from..]))
                    .find(|text| string(text) == script)
            })
    }

    /// The index after the bodies of the here-documents in `pending`, whose first line starts at
    /// `text[from]`. A body without its end line is read to the end.
    fn after_bodies(text: &[Mark], from: usize, pending: &mut Vec<(String, bool)>) -> usize {
        let mut i = from;
        for (end, tabs) in pending.drain(..) {
            while i < text.len() {
                let stop = text[i..]
                    .iter()
                    .position(|(ch, _)| *ch == '\n')
                    .map_or(text.len(), |at| i + at);
                let line = string(&text[i..stop]);
                i = (stop + 1).min(text.len());
                if (if tabs {
                    line.trim_start_matches('\t')
                } else {
                    &line
                }) == end
                {
                    break;
                }
            }
        }
        i
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// Only a program that a rule names, only where a command stands, only where the system
        /// ignores letter case; the text keeps its length and every other character.
        #[test]
        fn only_a_named_program_in_command_position_is_written_in_lower_case() {
            let guard: ToolGuard = serde_json::from_str(
                r#"{"wrappers":["xcrun"],"rules":[{"names":["ninja","MSBuild"],"message":"m"},{"prefixes":["clang-tidy"],"message":"m"}]}"#,
            )
            .unwrap();
            for (line, lower) in [
                ("CP A B", "cp A B"),
                ("/Bin/CP A", "/Bin/cp A"),
                ("\"C\"P\\\n A", "\"c\"p\\\n A"),
                ("A=1 > F CP X", "A=1 > F cp X"),
                ("2>&1 CP X &> F; RM X", "2>&1 cp X &> F; rm X"),
                ("Clang-Tidy-22 X | Ninja", "clang-tidy-22 X | ninja"),
                ("xcrun -v CP X", "xcrun -v cp X"),
                ("nice --adjustment 5 CP X", "nice --adjustment 5 cp X"),
                ("exec -a CP RM X", "exec -a CP rm X"),
                ("env -S'CP X' Y", "env -S'cp X' Y"),
                (
                    "env --split-string='A=1 CP' CP",
                    "env --split-string='A=1 cp' CP",
                ),
                ("git rebase -x 'RM X' MAKE", "git rebase -x 'rm X' MAKE"),
                ("watch -n 5 CP X", "watch -n 5 cp X"),
                (
                    "cat <(CP X) <<E; RM Y\nCP X\nE\nMV Z",
                    "cat <(cp X) <<E; rm Y\nCP X\nE\nmv Z",
                ),
                (
                    "case CP in (CP|RM) CP;; RM) RM;; esac; CP",
                    "case CP in (CP|RM) cp;; RM) rm;; esac; cp",
                ),
                (
                    "bash -x TOOLS/HARNESS.SH run -- CP X",
                    "bash -x TOOLS/harness.sh run -- cp X",
                ),
                ("\u{c4} && CP \u{c4}", "\u{c4} && cp \u{c4}"),
                ("CP() { RM X; }; CP Y; Cp Y", "CP() { rm X; }; CP Y; cp Y"),
                ("eval 'Rm() { :; }'; Rm X", "eval 'Rm() { :; }'; Rm X"),
                // Kept: other names, wrappers and words that are no program.
                ("ENV CP X", "ENV CP X"),
                ("nice NICE CP X", "nice NICE CP X"),
                ("ECHO CP", "ECHO CP"),
                ("MSBuild CP", "MSBuild CP"),
                ("Rscript X", "Rscript X"),
                ("bash X/HARNESS.SH", "bash X/HARNESS.SH"),
                ("HARNESS.SH X", "HARNESS.SH X"),
                (
                    "x CP; echo \"CP\" $CP ${CP} # CP",
                    "x CP; echo \"CP\" $CP ${CP} # CP",
                ),
                (
                    "X=(CP) $((CP)); ((CP)); [[ CP && CP ]]",
                    "X=(CP) $((CP)); ((CP)); [[ CP && CP ]]",
                ),
                ("CP 'open", "cp 'open"),
                ("", ""),
            ] {
                let none = BTreeSet::new();
                assert_eq!(folded(line, &guard, &none, true).0, lower, "{line}");
                assert_eq!(folded(line, &guard, &none, false).0, line, "{line}");
                assert_eq!(folded(lower, &guard, &none, true).0, lower, "{lower}");
            }
        }
    }
}
pub use letter_case::with_lower_case_programs;
