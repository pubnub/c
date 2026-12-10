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
    let command = without_heredoc_bodies(command)?;
    let mut segments = vec![];
    let mut expanded = String::new();
    let mut quote = None;
    let mut escaped = false;
    for ch in command.chars() {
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
        } else if quote.is_none() && matches!(ch, ';' | '&' | '|' | '\n') {
            segments.push(std::mem::take(&mut expanded));
        } else if quote.is_none() && ch == '>' {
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
        .map(|s| shell_words::split(&s).map_err(Into::into))
        .collect()
}

/// Strip assignments and common invocation wrappers from a literal argv clause.
pub fn invocation(words: &[String]) -> &[String] {
    let mut i = 0;
    while i < words.len() {
        if words[i].contains('=') || matches!(words[i].as_str(), "env" | "command" | "builtin") {
            i += 1;
        } else {
            break;
        }
    }
    &words[i..]
}

/// Reject obvious Git history/protected-branch changes and hook-bypass options.
/// `head` is the current symbolic branch; missing/detached HEAD cannot imply a destination.
/// Shell aliases, indirect execution and user-defined Git aliases are outside this recognizer.
pub fn git_reason(words: &[String], head: Option<&str>) -> Option<&'static str> {
    let argv = invocation(words);
    if argv
        .first()
        .map(|s| std::path::Path::new(s).file_name().and_then(|s| s.to_str()))
        != Some(Some("git"))
    {
        return None;
    }
    if words
        .iter()
        .any(|s| s == "HUSKY=0" || s == "HUSKY_SKIP_HOOKS=1")
    {
        return Some("Git hook bypass environment is not allowed");
    }
    let mut redirected_context = false;
    let mut i = 1;
    while i < argv.len() {
        let a = &argv[i];
        if a.starts_with("-C") || a.starts_with("--git-dir") || a.starts_with("--work-tree") {
            redirected_context = true;
        }
        if a.contains("core.hooksPath") || a.starts_with("--config-env=core.hooksPath") {
            return Some("Overriding Git hooks is not allowed");
        }
        if matches!(
            a.as_str(),
            "-c" | "-C" | "--git-dir" | "--work-tree" | "--config-env"
        ) {
            if argv
                .get(i + 1)
                .is_some_and(|s| s.starts_with("core.hooksPath="))
            {
                return Some("Overriding Git hooks is not allowed");
            }
            i += 2;
        } else if a.starts_with('-') {
            i += 1;
        } else {
            break;
        }
    }
    let action = argv.get(i)?.as_str();
    let args = &argv[i + 1..];
    if action == "commit" {
        let mut i = 0;
        while i < args.len() {
            let a = &args[i];
            if a == "--" {
                break;
            }
            if a == "--no-verify" {
                return Some("Skipping commit hooks is not allowed");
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
                        return Some("Skipping commit hooks is not allowed");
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
                return Some("Force push is not allowed; use an explicitly reviewed force-with-lease if appropriate");
            }
            if matches!(a.as_str(), "--mirror" | "--all" | "--prune") {
                return Some(
                    "Broad push can modify protected branches; use an explicit feature ref",
                );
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
            return Some("Push destination depends on Git configuration; use an explicit feature source:destination refspec");
        }
        for reference in refs {
            if reference.starts_with('+') {
                return Some("Forced refspec is not allowed");
            }
            let target = if let Some((_, destination)) = reference.split_once(':') {
                destination
            } else if matches!(*reference, "HEAD" | "@") {
                if redirected_context {
                    return Some("Redirected Git context requires an explicit feature destination");
                }
                match head {
                    Some(branch) if branch != "HEAD" => branch,
                    _ => {
                        return Some(
                            "Detached or unresolved HEAD requires an explicit feature destination",
                        )
                    }
                }
            } else {
                reference
            }
            .trim_start_matches("refs/heads/");
            if target.is_empty() || target == "HEAD" || target.contains('$') || target.contains('`')
            {
                return Some("Ambiguous push destination requires an explicit feature branch");
            }
            if matches!(target, "main" | "master") || target.contains('*') {
                return Some("Direct pushes/deletions of main/master require a human");
            }
        }
    }
    None
}

/// Deny direct use of tools the harness CLI wraps. Returns the configured message that names the
/// CLI command to use. Only literal argv is inspected: quoted text, such as a commit message that
/// mentions a tool, is data. Shell functions, aliases and command substitution are not followed.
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
    tool_reason_nested(command, guard, holds, 0)
}

fn tool_reason_nested(
    command: &str,
    guard: &crate::model::ToolGuard,
    holds: ConditionCheck,
    depth: usize,
) -> Result<Option<String>> {
    if guard.rules.is_empty() {
        return Ok(None);
    }
    for words in clauses(command)? {
        if let Some(reason) = tool_words_reason(&words, guard, holds, depth) {
            return Ok(Some(reason));
        }
    }
    Ok(None)
}

fn program_name(word: &str) -> String {
    let name = std::path::Path::new(word)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    name.strip_suffix(".exe").unwrap_or(name).to_string()
}

fn tool_words_reason(
    words: &[String],
    guard: &crate::model::ToolGuard,
    holds: ConditionCheck,
    depth: usize,
) -> Option<String> {
    let mut argv = invocation(words);
    // `env -i VAR=1 prog`: options of the launcher that `invocation` stripped.
    let dashes = argv.iter().take_while(|s| s.starts_with('-')).count();
    if dashes > 0 && words.len() > argv.len() {
        argv = invocation(&argv[dashes..]);
    }
    // Launchers such as `time` or `xcrun` run the next word; skip their own options.
    while let Some(first) = argv.first() {
        if !guard.wrappers.contains(&program_name(first)) {
            break;
        }
        let skip = argv[1..]
            .iter()
            .take_while(|s| s.starts_with('-') || s.contains('='))
            .count();
        argv = invocation(&argv[1 + skip..]);
    }
    let name = program_name(argv.first()?);
    let args = &argv[1..];
    if matches!(name.as_str(), "bash" | "sh" | "zsh" | "dash" | "ksh") && depth < 2 {
        let at = args
            .iter()
            .position(|a| a.starts_with('-') && !a.starts_with("--") && a.ends_with('c'))?;
        let script = args.get(at + 1)?;
        return tool_reason_nested(script, guard, holds, depth + 1)
            .ok()
            .flatten();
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
    Some(format!("{} (blocked direct `{name}`)", rule.message))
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
    !prefix.is_empty()
        && prefix.len() <= argv.len()
        && prefix.iter().enumerate().all(|(i, word)| {
            if i == 0 {
                program_name(&argv[0]) == *word
            } else {
                argv[i] == *word
            }
        })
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
    if patterns.is_empty() {
        return Ok(None);
    }
    for words in clauses(command)? {
        for word in &words {
            let token = word.trim_start_matches("./");
            if patterns
                .iter()
                .any(|pattern| protected_token_matches(token, pattern))
            {
                return Ok(Some(format!(
                    "Bash may not use protected file `{token}`; ask the user, or let the harness read it through its own operations"
                )));
            }
        }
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
    let argv = invocation(words);
    if argv
        .first()
        .and_then(|s| std::path::Path::new(s).file_name())
        .and_then(|s| s.to_str())
        != Some("git")
    {
        return false;
    }
    let mut i = 1;
    while let Some(a) = argv.get(i) {
        if matches!(
            a.as_str(),
            "-C" | "-c" | "--git-dir" | "--work-tree" | "--config-env"
        ) {
            i += 2;
        } else if a.starts_with('-') {
            i += 1;
        } else {
            break;
        }
    }
    match argv.get(i).map(String::as_str) {
        Some(
            "checkout" | "switch" | "reset" | "symbolic-ref" | "update-ref" | "rebase" | "pull",
        ) => true,
        Some("branch") => argv[i + 1..]
            .iter()
            .any(|s| matches!(s.as_str(), "-m" | "-M" | "--move")),
        _ => false,
    }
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
const HARNESS_PROGRAMS: [&str; 3] = ["harness.sh", "sdk-harness", "harness"];
/// Text filters whose use on harness output hides verdicts and failures.
const OUTPUT_FILTERS: [&str; 12] = [
    "head", "tail", "grep", "egrep", "fgrep", "cut", "awk", "gawk", "mawk", "sed", "tr", "rg",
];
/// Programs that list or enter a runtime `runs` or `jobs` directory, which is a guess at an ID.
const STATE_LISTERS: [&str; 4] = ["ls", "find", "stat", "cd"];
/// Programs that read files; a specific file path the CLI named is allowed, a directory or glob is not.
const STATE_READERS: [&str; 2] = ["cat", "jq"];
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

/// True for listing, entering or globbing the state directories and for the active-job pointer;
/// reading one named file, such as a job's `stdout.log`, is allowed.
fn state_discovery(program: &str, argv: &[String]) -> bool {
    let lister = STATE_LISTERS.contains(&program);
    if !lister && !STATE_READERS.contains(&program) {
        return false;
    }
    argv.iter()
        .skip(1)
        .filter_map(|a| state_rest(a))
        .any(|rest| {
            lister
                || rest.trim_matches('/').is_empty()
                || rest.contains(['*', '?', '['])
                || rest.trim_start_matches('/') == "active.json"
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
        "Harness output is not filtered with head/tail/grep/cut/awk/sed/tr or redirected outside the runtime directory {}: stdout is the result, stderr is diagnostics, the exit code is the verdict.",
        runtime.shown
    )
}

/// The runtime directory the output rule names, as `paths --json` reports it. Redirects into it
/// are allowed, by its absolute path or by its path relative to the repository root.
pub struct RuntimeDir {
    shown: String,
    prefixes: Vec<String>,
}

/// Conventional runtime directory inside the Git directory, used when the caller has no root to
/// ask; `paths --json` is the source of the real value.
const GIT_RUNTIME: &str = ".git/harness";

impl RuntimeDir {
    /// The runtime directory of the repository at `root`; `runtime` is the `paths --json` value.
    pub fn new(root: &std::path::Path, runtime: &std::path::Path) -> Self {
        let shown = runtime.display().to_string();
        let mut prefixes = vec![shown.clone()];
        if let Ok(relative) = runtime.strip_prefix(root) {
            prefixes.push(relative.display().to_string());
        }
        Self { shown, prefixes }
    }

    fn fallback() -> Self {
        Self {
            shown: GIT_RUNTIME.into(),
            prefixes: vec![GIT_RUNTIME.into()],
        }
    }

    fn contains(&self, target: &str) -> bool {
        self.prefixes.iter().any(|prefix| {
            !prefix.is_empty()
                && (target.starts_with(&format!("{prefix}/"))
                    || (!prefix.starts_with('/') && target.contains(&format!("/{prefix}/"))))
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
    ("task-open", "`{L} task-open --input T --plan P --reviews-dir D | jq '{active, reviews}'`"),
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
}

/// First harness command word after the program, skipping the global `--root`/`--config` options.
fn harness_command(rest: &[String]) -> Option<String> {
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
/// Rule name recorded for guessing a run or job ID in the state directories.
pub const RULE_STATE_DISCOVERY: &str = "state-discovery";
/// Programs that pass their input through unchanged, so a filter behind them still hides the verdict.
const PASS_THROUGH: [&str; 2] = ["cat", "tee"];

#[derive(Default)]
struct Analysis {
    reason: Option<String>,
    rule: &'static str,
    harness: bool,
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

/// Like [`harness_output_denial`], naming and allowing the repository's runtime directory.
pub fn harness_output_denial_in(
    command: &str,
    runtime: &RuntimeDir,
) -> Result<Option<(&'static str, String)>> {
    match scan_output(command, 0, runtime) {
        Ok(analysis) => Ok(analysis.reason.map(|reason| (analysis.rule, reason))),
        Err(_) if command.contains("harness.sh") || command.contains("sdk-harness") => Ok(Some((
            RULE_OUTPUT_FILTER,
            format!(
                "{} (the command could not be parsed; use a simple explicit command)",
                output_message(None, runtime)
            ),
        ))),
        Err(_) => Ok(None),
    }
}

fn scan_output(command: &str, depth: usize, runtime: &RuntimeDir) -> Result<Analysis> {
    let command = without_heredoc_bodies(command)?;
    let chars: Vec<char> = command.chars().collect();
    let mut scanner = Scanner {
        frames: vec![Frame::default()],
        out: Analysis::default(),
        depth,
        runtime,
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
                current.push_str(&format!(" {REDIRECT_MARK} "));
                if chars.get(i) == Some(&'&') {
                    // `2>&1`: the descriptor duplication stays data, not a separator.
                    current.push('&');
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
                if current.ends_with('$') {
                    current.pop();
                }
                scanner.end(&mut current, false)?;
                scanner.open(false);
            }
            ')' => scanner.close(&mut current)?,
            '`' => {
                if scanner.frames.last().is_some_and(|f| f.tick) {
                    scanner.close(&mut current)?;
                } else {
                    scanner.end(&mut current, false)?;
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
            let parent = self.frames.last_mut().expect("root frame");
            parent.pending |= child.any;
        }
        Ok(())
    }

    /// Judge one finished command segment. `next_pipe` tells whether a pipe follows it.
    fn end(&mut self, text: &mut String, next_pipe: bool) -> Result<()> {
        let text = std::mem::take(text);
        let frame = self.frames.last_mut().expect("root frame");
        if text.trim().is_empty() && !frame.pending {
            return Ok(());
        }
        let linked = frame.next_linked;
        frame.next_linked = next_pipe;
        if !linked {
            frame.has_harness = false;
            frame.command = None;
        }
        let pipeline_has_harness = frame.has_harness;
        let pipeline_command = frame.command.clone();
        let pending = std::mem::take(&mut frame.pending);
        let words = shell_words::split(&text)?;
        let (argv, targets) = split_redirects(&words);
        let mut nested_harness = false;
        if self.depth < 3 {
            if let Some(script) = shell_script(&argv) {
                let nested = scan_output(&script, self.depth + 1, self.runtime)?;
                if let Some(reason) = nested.reason {
                    self.out.deny(nested.rule, reason);
                }
                nested_harness = nested.harness;
            }
        }
        let rest = strip_launchers(invocation(&argv));
        let program = rest.first().map(|w| program_name(w)).unwrap_or_default();
        let direct = HARNESS_PROGRAMS.contains(&program.as_str());
        let filter = invocation(&argv)
            .first()
            .map(|w| program_name(w))
            .is_some_and(|name| OUTPUT_FILTERS.contains(&name.as_str()));
        let seen_command = if direct { harness_command(rest) } else { None };
        if linked && pipeline_has_harness && filter {
            self.out.deny(
                RULE_OUTPUT_FILTER,
                output_message(pipeline_command.as_deref(), self.runtime),
            );
        }
        let harness = direct || nested_harness || pending;
        if harness && targets.iter().any(|t| !redirect_allowed(t, self.runtime)) {
            self.out.deny(
                RULE_OUTPUT_FILTER,
                output_message(seen_command.as_deref(), self.runtime),
            );
        }
        let first = invocation(&argv).first().map(|w| program_name(w));
        // `job list`, `job wait` and `status --profile P` give every run and job id, so reading
        // the state directories to find one is denied for the common inspection programs.
        if first
            .as_deref()
            .is_some_and(|name| state_discovery(name, invocation(&argv)))
        {
            self.out.deny(
                RULE_STATE_DISCOVERY,
                format!("Run instead: {}.", alternative(RUN_DISCOVERY)),
            );
        }
        // Once a program that transforms its input (jq, wc, sort ...) has consumed the harness
        // output, the verdict is gone and a later filter hides nothing; only pass-through programs
        // keep the output verbatim.
        if linked && !harness && !first.as_deref().is_some_and(|n| PASS_THROUGH.contains(&n)) {
            self.frames.last_mut().expect("root frame").has_harness = false;
        }
        if harness {
            let frame = self.frames.last_mut().expect("root frame");
            frame.has_harness = true;
            if seen_command.is_some() {
                frame.command = seen_command;
            }
            frame.any = true;
            self.out.harness = true;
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

/// A redirect is harmless to the harness contract when it stays in the runtime directory, discards
/// output or duplicates a descriptor.
fn redirect_allowed(target: &str, runtime: &RuntimeDir) -> bool {
    target.starts_with('&') || target == "/dev/null" || runtime.contains(target)
}

/// Skip launchers and their options to reach the program they run.
fn strip_launchers(mut argv: &[String]) -> &[String] {
    while let Some(first) = argv.first() {
        if !LAUNCHERS.contains(&program_name(first).as_str()) {
            break;
        }
        let skip = argv[1..].iter().take_while(|s| s.starts_with('-')).count();
        argv = invocation(&argv[1 + skip..]);
    }
    argv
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
            "sdk-harness verify | grep PASSED",
            "/repo/target/release/sdk-harness --root . verify | head",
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
            "bash tools/harness.sh verify | \\\n tail",
            "ls -t .git/harness/runs | head -1",
            "ls .git/harness/runs",
            "ls -t /repo/.git/harness/runs/",
            "bash -c 'ls .git/harness/runs'",
            "ls .git/harness/jobs",
            "cat .git/harness/jobs/active.json",
            "find .git/harness/runs -maxdepth 1 -newer x",
            "stat .git/harness/runs/run-1/verify.json",
            "jq .status .git/harness/jobs/*/status.json",
            "cat .git/harness/runs/*/verify.json",
            "jq . .git/harness/jobs",
            "cd .git/harness/runs",
            "ls /repo/.git/harness/jobs/job-1-2",
            "bash tools/harness.sh verify | 'tail' -1",
            "bash tools/harness.sh \"verify' | tail",
        ] {
            assert!(denied(command), "{command}");
        }
    }

    #[test]
    fn unfiltered_harness_use_and_harmless_filters_are_allowed() {
        for command in [
            "bash tools/harness.sh verify --profile cpp",
            "bash tools/harness.sh verify --profile cpp 2>&1",
            "bash tools/harness.sh verify --profile cpp > /dev/null 2>&1",
            "bash tools/harness.sh verify > .git/harness/out.txt",
            "bash tools/harness.sh verify > /repo/.git/harness/tmp/out.txt",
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
