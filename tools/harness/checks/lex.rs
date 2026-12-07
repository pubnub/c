//! Conservative C preprocessing-token scanning for comment-only changes.
//!
//! This is not a compiler or a C++ verifier. Unknown lexical forms fail closed. Directive
//! boundaries, literal bytes and macro whitespace that may affect stringification are retained.
//!
//! # Usage
//! Compare `signature(before)? == signature(after)?`; use `scan` when comment spans are needed.

use regex::Regex;
use std::sync::OnceLock;
#[derive(Debug, Clone, PartialEq, Eq)]
/// Conservative preprocessing token with exact spelling and logical source line.
pub struct Token {
    pub kind: &'static str,
    pub text: String,
    pub line: usize,
}
#[derive(Debug)]
/// Scanned tokens and comment locations; not a full compiler parse.
pub struct Scan {
    pub tokens: Vec<Token>,
    pub comments: Vec<(usize, String)>,
}
/// Return the cached preprocessing-token recognition pattern.
fn token_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(||Regex::new(r#"^(?:(?:u8|u|U|L)?"(?:\\.|[^"\\\n])*"|(?:u|U|L)?'(?:\\.|[^'\\\n])*'|[A-Za-z_][A-Za-z_0-9]*|(?:\.?[0-9])(?:[eEpP][+-]|[A-Za-z_0-9.])*|%:%:|>>=|<<=|\.\.\.|->|\+\+|--|&&|\|\||<=|>=|==|!=|\*=|/=|%=|\+=|-=|<<|>>|&=|\^=|\|=|##|<:|:>|<%|%>|%:|[^\s])"#).expect("constant regex"))
}
/// Recognize an ASCII C identifier without preprocessing or macro expansion.
///
/// # Parameters
/// - `s`: String template or identifier to inspect.
fn ident(s: &str) -> bool {
    let mut c = s.chars();
    c.next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && c.all(|c| c.is_ascii_alphanumeric() || c == '_')
}
/// Append a token with its classification, spelling and logical line.
///
/// # Parameters
/// - `tokens`: Token vector to append to.
/// - `kind`: Token or diagnostic classification.
/// - `text`: Exact token spelling.
/// - `line`: Logical source/log line, or its one-based location.
fn add(tokens: &mut Vec<Token>, kind: &'static str, text: impl Into<String>, line: usize) {
    tokens.push(Token {
        kind,
        text: text.into(),
        line,
    });
}
/// Scan conservative C tokens and comments after line splicing; reject unsupported or ambiguous forms.
///
/// Rejects `__LINE__` combined with line splices, because token lines are then ambiguous and a
/// comment-only proof depends on them.
///
/// # Parameters
/// - `source`: UTF-8 C source text.
pub fn scan(source: &str) -> Result<Scan, String> {
    scan_with(source, true)
}
/// Scan like `scan`, optionally accepting `__LINE__` together with line splices.
///
/// Pass `strict_lines = false` only when token lines are used to locate findings and no proof
/// depends on `__LINE__` values. With splices removed, reported lines then count logical lines.
///
/// # Parameters
/// - `source`: UTF-8 C source text.
/// - `strict_lines`: Reject `__LINE__` combined with line splices.
pub fn scan_with(source: &str, strict_lines: bool) -> Result<Scan, String> {
    if source.contains("??") {
        return Err("trigraph-like input requires compiler review".into());
    }
    if strict_lines
        && source.contains("__LINE__")
        && (source.contains("\\\n") || source.contains("\\\r\n"))
    {
        return Err("__LINE__ with splices requires compiler review".into());
    }
    let source = source.replace("\\\r\n", "").replace("\\\n", "");
    let (mut tokens, mut comments) = (vec![], vec![]);
    let (mut i, mut line, mut bol, mut directive) = (0, 1, true, false);
    let mut directive_tokens: Vec<String> = vec![];
    let (mut last_end, mut previous_end) = (None, None);
    let mut previous = String::new();
    let mut invocation: Vec<bool> = vec![];
    while i < source.len() {
        let c = source[i..].chars().next().ok_or("invalid UTF-8 boundary")?;
        if c == '\n' {
            if directive {
                add(&mut tokens, "PP_END", "\n", line);
            }
            directive = false;
            directive_tokens.clear();
            bol = true;
            line += 1;
            i += 1;
            continue;
        }
        if c.is_whitespace() {
            i += c.len_utf8();
            continue;
        }
        if source[i..].starts_with("/*") || source[i..].starts_with("//") {
            let start = i;
            let start_line = line;
            if source[i..].starts_with("/*") {
                i = source[i + 2..]
                    .find("*/")
                    .map(|p| i + 2 + p + 2)
                    .ok_or("unterminated block comment")?;
            } else {
                i = source[i..]
                    .find('\n')
                    .map(|p| i + p)
                    .unwrap_or(source.len());
            }
            let value = &source[start..i];
            line += value.matches('\n').count();
            comments.push((start_line, value.into()));
            last_end = None;
            continue;
        }
        let header = directive
            && ((directive_tokens.len() == 1
                && matches!(directive_tokens[0].as_str(), "include" | "include_next"))
                || (directive_tokens.len() >= 2
                    && matches!(
                        directive_tokens[directive_tokens.len() - 2].as_str(),
                        "__has_include" | "__has_include_next"
                    )
                    && directive_tokens.last().is_some_and(|s| s == "(")));
        if c == '<' && header {
            let end = source[i..]
                .find('>')
                .map(|n| i + n)
                .ok_or("unterminated header name")?;
            if source[i..end].contains('\n') {
                return Err("unterminated header name".into());
            }
            let text = &source[i..=end];
            add(&mut tokens, "HEADER_NAME", text, line);
            directive_tokens.push(text.into());
            i = end + 1;
            last_end = Some(i);
            bol = false;
            continue;
        }
        if !c.is_ascii() || c == '\\' {
            return Err(
                "non-ASCII identifier or universal-character escape requires compiler review"
                    .into(),
            );
        }
        let m = token_re().find(&source[i..]).ok_or("unsupported token")?;
        let value = &source[i..i + m.end()];
        if matches!(value, "\"" | "'") {
            return Err(format!("unterminated literal at line {line}"));
        }
        if let Some(end) = previous_end {
            if invocation.iter().any(|b| *b)
                || (directive && directive_tokens.first().is_some_and(|s| s == "define"))
            {
                add(
                    &mut tokens,
                    "ARG_GAP",
                    if i > end { "1" } else { "0" },
                    line,
                );
            }
        }
        if value == "(" {
            let possible = ident(&previous)
                && !matches!(
                    previous.as_str(),
                    "if" | "while"
                        | "for"
                        | "switch"
                        | "return"
                        | "sizeof"
                        | "_Alignof"
                        | "_Generic"
                );
            invocation.push(possible || invocation.iter().any(|b| *b));
        } else if value == ")" {
            invocation.pop();
        }
        previous = value.into();
        previous_end = Some(i + m.end());
        if bol && matches!(value, "#" | "%:") {
            directive = true;
            add(&mut tokens, "PP_START", "#", line);
        } else {
            if directive
                && directive_tokens.len() == 2
                && directive_tokens[0] == "define"
                && value == "("
            {
                add(
                    &mut tokens,
                    "MACRO_ADJ",
                    if last_end == Some(i) { "1" } else { "0" },
                    line,
                );
            }
            add(&mut tokens, "TOKEN", value, line);
            if directive {
                directive_tokens.push(value.into());
            }
        }
        bol = false;
        i += m.end();
        last_end = Some(i);
    }
    if directive {
        add(&mut tokens, "PP_END", "\n", line);
    }
    Ok(Scan { tokens, comments })
}
/// Produce comparison tokens, suppressing line numbers unless __LINE__ makes their positions significant.
///
/// # Parameters
/// - `source`: UTF-8 C source text.
///
/// # Example
/// ```text
/// assert_eq!(signature("int x; /* note */")?, signature("int x;")?);
/// ```
pub fn signature(source: &str) -> Result<Vec<Token>, String> {
    let mut tokens = scan(source)?.tokens;
    if !tokens.iter().any(|t| t.text == "__LINE__") {
        for token in &mut tokens {
            token.line = 0;
        }
    }
    Ok(tokens)
}
/// Prefix of the identifier that stands in for a template placeholder during scanning.
const PLACEHOLDER_PREFIX: &str = "PN_HARNESS_PLACEHOLDER_";
/// Produce comparison tokens for a `.h.in` template, with each `@IDENTIFIER@` as one opaque token.
///
/// A placeholder whose name changes yields a different token, so it never counts as a comment
/// change. Input that already uses the stand-in prefix fails closed.
///
/// # Parameters
/// - `source`: UTF-8 template text.
pub fn template_signature(source: &str) -> Result<Vec<Token>, String> {
    if source.contains(PLACEHOLDER_PREFIX) {
        return Err("template uses the reserved placeholder prefix".into());
    }
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"@([A-Za-z_][A-Za-z_0-9]*)@").expect("constant regex"));
    let replaced = re.replace_all(source, format!("{PLACEHOLDER_PREFIX}${{1}}").as_str());
    signature(&replaced)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    /// Check template placeholders are opaque tokens and comment edits are ignored.
    fn template_placeholders() {
        let a = template_signature("#define X @A@ /* old */\n").unwrap();
        assert_eq!(a, template_signature("#define X @A@ /* new */\n").unwrap());
        assert_ne!(a, template_signature("#define X @B@ /* old */\n").unwrap());
        assert_ne!(a, template_signature("#define X 1 /* old */\n").unwrap());
        assert!(template_signature("int PN_HARNESS_PLACEHOLDER_A;").is_err());
    }
    /// Check different.
    fn different(a: &str, b: &str) {
        assert_ne!(signature(a).unwrap(), signature(b).unwrap());
    }
    #[test]
    /// Check comments and format.
    fn comments_and_format() {
        assert_eq!(
            signature("int x=1;/*one*/").unwrap(),
            signature("int x = 1; //two\n").unwrap()
        );
    }
    #[test]
    /// Check literal bytes.
    fn literal_bytes() {
        different("char*s=\"a b\";", "char*s=\"a  b\";");
    }
    #[test]
    /// Check directive boundaries.
    fn directive_boundaries() {
        different("#define F 1\nint x;", "#define F 1 int x;");
        different(
            "#define F /*\n*/ 42\nint x=F;",
            "#define F /* */\n42\nint x=F;",
        );
    }
    #[test]
    /// Check macro spacing.
    fn macro_spacing() {
        different("#define F(x) x", "#define F (x) x");
        different("F(a+b);", "F(a +b);");
        different("F(a/**/+b);", "F(a+b);");
        different("#define X a+b", "#define X a +b");
    }
    #[test]
    /// Check header and numbers.
    fn header_and_numbers() {
        different("#include <a b.h>", "#include <a  b.h>");
        different("double x=1e+2;", "double x=1e +2;");
    }
    #[test]
    /// Check conservative failures.
    fn conservative_failures() {
        assert!(signature("int café;").is_err());
        assert!(signature("/*").is_err());
        assert!(signature("\"unterminated").is_err());
        assert!(signature("int x=\\\n__LINE__;").is_err());
    }
    #[test]
    /// Check lenient scanning accepts line splices with __LINE__ while strict scanning rejects.
    fn lenient_scan_accepts_line_splices() {
        let source = "#define F(x) \\\n    g((x), __LINE__)\nint y;\n";
        assert!(scan(source).is_err());
        assert!(signature(source).is_err());
        let lenient = scan_with(source, false).unwrap();
        assert!(lenient.tokens.iter().any(|t| t.text == "__LINE__"));
        assert!(scan_with("int x=\"??\";", false).is_err());
    }
    #[test]
    /// Check line sensitive.
    fn line_sensitive() {
        different("int x=__LINE__;", "\nint x=__LINE__;");
    }
}
