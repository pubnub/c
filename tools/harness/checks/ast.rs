//! Optional libclang-backed semantic checks using the real translation-unit arguments.
//!
//! Requires a discoverable shared libclang (or LIBCLANG_PATH). C-only rules are not imposed
//! on C++ units. Findings are restricted to selected changed lines.
//!
//! # Usage
//! ```sh
//! bash tools/harness.sh check ast --build build/harness-curl
//! ```

use crate::{
    checks::{self, Entry, Language},
    Result,
};
use clang::{Entity, EntityKind as K, Index, TypeKind};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};
/// Conservatively classify literal/enum expressions and supported expression trees as constants.
///
/// # Parameters
/// - `node`: libclang AST entity to inspect.
fn constant(node: Entity<'_>) -> bool {
    match node.get_kind() {
        K::IntegerLiteral | K::FloatingLiteral | K::CharacterLiteral | K::StringLiteral => true,
        K::DeclRefExpr => node
            .get_reference()
            .is_some_and(|n| n.get_kind() == K::EnumConstantDecl),
        K::UnexposedExpr
        | K::ParenExpr
        | K::CStyleCastExpr
        | K::UnaryOperator
        | K::BinaryOperator => {
            let children = node.get_children();
            !children.is_empty() && children.into_iter().all(constant)
        }
        _ => false,
    }
}
/// Extract token spellings for a libclang source range, or an empty list without a range.
///
/// # Parameters
/// - `node`: libclang AST entity to inspect.
fn words(node: Entity<'_>) -> Vec<String> {
    node.get_range()
        .map(|r| r.tokenize().into_iter().map(|t| t.get_spelling()).collect())
        .unwrap_or_default()
}
/// The C library name of a called function: `NAME` for `NAME`, `__builtin_NAME` and
/// `__builtin___NAME_chk`. Fortified C libraries (the macOS SDK by default) expand some library
/// calls to these builtins, so every rule that names a library call reads the name through here.
fn library_name(name: &str) -> &str {
    if let Some(checked) = name
        .strip_prefix("__builtin___")
        .and_then(|rest| rest.strip_suffix("_chk"))
    {
        return checked;
    }
    name.strip_prefix("__builtin_").unwrap_or(name)
}
/// The C library name of the function a call expression calls; see [`library_name`].
fn call_name(node: Entity<'_>) -> Option<String> {
    node.get_name().map(|name| library_name(&name).to_owned())
}
/// AST traversal state with changed-line filters and deduplicated findings.
struct Review<'a> {
    root: &'a Path,
    ranges: BTreeMap<PathBuf, Vec<(usize, usize)>>,
    findings: BTreeSet<String>,
    c_language: bool,
}
impl Review<'_> {
    /// Record a deduplicated AST finding only when its file and line intersect the selected ranges.
    ///
    /// # Parameters
    /// - `path`: Input or output path for this operation.
    /// - `line`: Logical source/log line, or its one-based location.
    /// - `id`: Stage or rule identifier.
    /// - `msg`: Diagnostic message.
    /// - `self`: Current entry or analysis state.
    fn emit(&mut self, path: &Path, line: usize, id: &str, msg: &str) {
        if self
            .ranges
            .get(path)
            .is_some_and(|ranges| ranges.iter().any(|(a, b)| *a <= line && line < *b))
        {
            self.findings.insert(format!(
                "{}:{line}: {id} {msg}",
                path.strip_prefix(self.root).unwrap_or(path).display()
            ));
        }
    }
    /// Visit one AST subtree and apply C semantic rules within eligible paths.
    ///
    /// # Parameters
    /// - `node`: libclang AST entity to inspect.
    /// - `self`: Current entry or analysis state.
    fn visit(&mut self, node: Entity<'_>) -> Result<()> {
        let location = node.get_location().map(|s| s.get_file_location());
        let path = location.and_then(|l| l.file.map(|f| f.get_path()));
        if let Some(path) = &path {
            if !path.starts_with(self.root) {
                return Ok(());
            }
        }
        if self.c_language {
            if let (Some(path), Some(location)) = (&path, location) {
                let line = location.line as usize;
                match node.get_kind() {
                    K::BinaryOperator => {
                        let children = node.get_children();
                        if children.len() == 2 && !constant(children[0]) && constant(children[1]) {
                            if let (Some(a), Some(b)) =
                                (children[0].get_range(), children[1].get_range())
                            {
                                let start = a.get_end().get_file_location();
                                let end = b.get_start().get_file_location();
                                if start.file.map(|f| f.get_path()) == Some(path.clone())
                                    && end.file.map(|f| f.get_path()) == Some(path.clone())
                                {
                                    let source = fs::read(path)?;
                                    if let Some(bytes) =
                                        source.get(start.offset as usize..end.offset as usize)
                                    {
                                        let mid = String::from_utf8_lossy(bytes);
                                        if matches!(mid.trim(), "==" | "!=") {
                                            self.emit(
                                                path,
                                                line,
                                                "PN-YODA-001",
                                                "put constant operands on the left of equality",
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    }
                    K::FunctionDecl => {
                        if path.starts_with(self.root.join("include"))
                            && node.get_name().is_some_and(|n| n.starts_with("pubnub_"))
                            && !node.get_comment().is_some_and(|c| c.starts_with("/**"))
                        {
                            self.emit(
                                path,
                                line,
                                "PN-DOC-004",
                                "document public C function declarations with Doxygen",
                            );
                        }
                    }
                    K::CallExpr => {
                        if cfg!(unix) && call_name(node).as_deref() == Some("select") {
                            self.emit(path,line,"PN-POSIX-001","use the configured poll/transport abstraction instead of POSIX select");
                        }
                    }
                    K::CompoundStmt => {
                        let children = node.get_children();
                        for pair in children.windows(2) {
                            let previous = pair[0];
                            let current = pair[1];
                            if previous.get_kind() != K::DeclStmt
                                || current.get_kind() != K::CallExpr
                                || call_name(current).as_deref() != Some("memset")
                            {
                                continue;
                            }
                            let declarations = previous.get_children();
                            let args = current.get_arguments().unwrap_or_default();
                            if declarations.len() != 1 || args.len() < 2 {
                                continue;
                            }
                            let decl = declarations[0];
                            let name = decl.get_name().unwrap_or_default();
                            if words(args[0]) == ["&".to_string(), name]
                                && words(args[1]) == ["0"]
                                && decl.get_type().is_some_and(|t| {
                                    matches!(
                                        t.get_canonical_type().get_kind(),
                                        TypeKind::Record | TypeKind::ConstantArray
                                    )
                                })
                            {
                                let line = current
                                    .get_location()
                                    .map(|l| l.get_file_location().line as usize)
                                    .unwrap_or(line);
                                self.emit(
                                    path,
                                    line,
                                    "PN-INIT-001",
                                    "initialize newly declared aggregates with = {0}",
                                );
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        for child in node.get_children() {
            self.visit(child)?;
        }
        Ok(())
    }
}
/// Parse selected compilation entries with libclang, apply scoped AST rules and print findings; return 1 for issues.
///
/// # Parameters
/// - `root`: Repository root used to resolve paths and execute commands.
/// - `entries`: Compilation entries selected for AST analysis.
/// - `files`: Selected changed file paths.
pub fn analyze(root: &Path, entries: &[Entry], files: &[PathBuf]) -> Result<i32> {
    let clang = crate::libclang().map_err(|e| {
        format!("libclang unavailable; install LLVM/libclang and set LIBCLANG_PATH if needed: {e}")
    })?;
    let index = Index::new(&clang, false, false);
    // libclang reports canonical paths; a symlinked root (macOS /tmp) must not mix with them.
    let canonical_root =
        harness_core::paths::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let mut review = Review {
        root: &canonical_root,
        ranges: BTreeMap::new(),
        findings: BTreeSet::new(),
        c_language: true,
    };
    for file in files {
        if checks::SOURCE_SUFFIXES
            .contains(&file.extension().and_then(|s| s.to_str()).unwrap_or(""))
        {
            let ranges = checks::changed_ranges(root, file)?;
            let key = harness_core::paths::canonicalize(file).unwrap_or_else(|_| file.clone());
            review.ranges.insert(key, ranges);
        }
    }
    let mut failed = false;
    let mut checked = BTreeSet::new();
    for entry in entries {
        let mut args = checks::syntax_args(entry, false)?;
        let key = (entry.file.clone(), args.clone());
        if !checked.insert(key) {
            continue;
        }
        let driver = checks::compiler_driver_index(&args);
        args.drain(..=driver);
        // syntax_args appends the source file last; remove it by position, not by string match.
        args.pop();
        args.retain(|s| s != "-fsyntax-only");
        args.insert(
            0,
            format!("-working-directory={}", entry.directory.display()),
        );
        let tu = index
            .parser(&entry.file)
            .arguments(&args)
            .parse()
            .map_err(|e| {
                format!(
                    "cannot parse {}: {e:?}; args: {}",
                    entry.file.display(),
                    args.join(" ")
                )
            })?;
        let errors: Vec<_> = tu
            .get_diagnostics()
            .into_iter()
            .filter(|d| {
                matches!(
                    d.get_severity(),
                    clang::diagnostic::Severity::Error | clang::diagnostic::Severity::Fatal
                )
            })
            .collect();
        if !errors.is_empty() {
            failed = true;
            for error in errors.iter().take(10) {
                eprintln!("BLOCKED AST: {error}");
            }
            continue;
        }
        review.c_language = entry.language()? == Language::C;
        review.visit(tu.get_entity())?;
    }
    for finding in &review.findings {
        println!("{finding}");
    }
    println!("AST: {} unique compilation entries; {} introduced findings; C-specific rules apply only to C",checked.len(),review.findings.len());
    Ok(i32::from(failed || !review.findings.is_empty()))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    /// Check real ast rules when libclang is available.
    fn real_ast_rules_when_libclang_is_available() {
        let clang = match crate::libclang() {
            Ok(c) => c,
            Err(error) => {
                assert!(
                    std::env::var_os("HARNESS_REQUIRE_LIBCLANG").is_none(),
                    "required AST contract cannot load libclang: {error}"
                );
                eprintln!("libclang unavailable: optional AST contract not run");
                return;
            }
        };
        let index = Index::new(&clang, false, false);
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("include")).unwrap();
        let file = dir.path().join("include/a.h");
        fs::write(
            &file,
            "enum E { A=1 };\nint pubnub_missing(int x);\nstatic int f(int x){return x == A;}\n",
        )
        .unwrap();
        let tu = index
            .parser(&file)
            .arguments(&["-x", "c", "-std=c11"])
            .parse()
            .unwrap();
        let mut r = Review {
            root: dir.path(),
            ranges: BTreeMap::from([(file, vec![(1, 100)])]),
            findings: BTreeSet::new(),
            c_language: true,
        };
        r.visit(tu.get_entity()).unwrap();
        assert!(r.findings.iter().any(|s| s.contains("PN-YODA-001")));
        assert!(r.findings.iter().any(|s| s.contains("PN-DOC-004")));
    }
    #[test]
    /// The clean counterpart of the case above: a constant on the left of `==` and a Doxygen
    /// comment on the public prototype give neither PN-YODA-001 nor PN-DOC-004.
    fn ast_clean_yoda_and_documented_prototype_report_nothing() {
        let clang = match crate::libclang() {
            Ok(c) => c,
            Err(error) => {
                assert!(
                    std::env::var_os("HARNESS_REQUIRE_LIBCLANG").is_none(),
                    "required AST contract cannot load libclang: {error}"
                );
                eprintln!("libclang unavailable: optional AST contract not run");
                return;
            }
        };
        let index = Index::new(&clang, false, false);
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("include")).unwrap();
        let file = dir.path().join("include/a.h");
        fs::write(
            &file,
            "enum E { A=1 };\n/** Documented. */\nint pubnub_documented(int x);\nstatic int f(int x){return A == x;}\n",
        )
        .unwrap();
        let tu = index
            .parser(&file)
            .arguments(&["-x", "c", "-std=c11"])
            .parse()
            .unwrap();
        let mut r = Review {
            root: dir.path(),
            ranges: BTreeMap::from([(file, vec![(1, 100)])]),
            findings: BTreeSet::new(),
            c_language: true,
        };
        r.visit(tu.get_entity()).unwrap();
        assert!(
            !r.findings
                .iter()
                .any(|s| s.contains("PN-YODA-001") || s.contains("PN-DOC-004")),
            "{:?}",
            r.findings
        );
    }
    /// Parse `text` as `src/a.c` of a temporary root and return the AST findings for every line,
    /// or `None` when libclang cannot be loaded and the AST contract is optional.
    fn findings_of(text: &str) -> Option<BTreeSet<String>> {
        let clang = match crate::libclang() {
            Ok(c) => c,
            Err(error) => {
                assert!(
                    std::env::var_os("HARNESS_REQUIRE_LIBCLANG").is_none(),
                    "required AST contract cannot load libclang: {error}"
                );
                eprintln!("libclang unavailable: optional AST contract not run");
                return None;
            }
        };
        let index = Index::new(&clang, false, false);
        let dir = tempfile::tempdir().unwrap();
        let root = harness_core::paths::canonicalize(dir.path()).unwrap();
        fs::create_dir(root.join("src")).unwrap();
        let file = root.join("src/a.c");
        fs::write(&file, text).unwrap();
        let mut args = vec!["-x".to_string(), "c".into(), "-std=c11".into()];
        // Production parses with the SDK the stage environment gives (SDKROOT); without it
        // libclang finds no system headers on a macOS host that has only Xcode.
        if let Some(sdk) = crate::process::macos_sdk_root() {
            args.extend(["-isysroot".into(), sdk.to_string()]);
        }
        let tu = index.parser(&file).arguments(&args).parse().unwrap();
        let errors: Vec<_> = tu
            .get_diagnostics()
            .into_iter()
            .filter(|d| {
                matches!(
                    d.get_severity(),
                    clang::diagnostic::Severity::Error | clang::diagnostic::Severity::Fatal
                )
            })
            .map(|d| d.get_text())
            .collect();
        assert!(errors.is_empty(), "fixture must parse: {errors:?}");
        let mut r = Review {
            root: &root,
            ranges: BTreeMap::from([(file, vec![(1, 100)])]),
            findings: BTreeSet::new(),
            c_language: true,
        };
        r.visit(tu.get_entity()).unwrap();
        Some(r.findings)
    }
    #[test]
    /// A POSIX select call is reported; a file without it is not.
    fn ast_reports_pn_posix_001() {
        if !cfg!(unix) {
            eprintln!("PN-POSIX-001 is active only on unix: not run");
            return;
        }
        let Some(bad) =
            findings_of("#include <sys/select.h>\nvoid f(void){ select(0, 0, 0, 0, 0); }\n")
        else {
            return;
        };
        assert!(
            bad.iter().any(|s| s.contains("src/a.c:2: PN-POSIX-001")),
            "{bad:?}"
        );
        let good = findings_of("void f(void){}\n").unwrap();
        assert!(!good.iter().any(|s| s.contains("PN-POSIX-001")), "{good:?}");
    }
    #[test]
    /// A select call spelled as a builtin, as a C library may map it, is reported too.
    fn ast_reports_pn_posix_001_for_the_builtin_spelling() {
        if !cfg!(unix) {
            eprintln!("PN-POSIX-001 is active only on unix: not run");
            return;
        }
        let Some(bad) = findings_of(
            "int __builtin_select(int, void *, void *, void *, void *);\nvoid f(void){ __builtin_select(0, 0, 0, 0, 0); }\n",
        ) else {
            return;
        };
        assert!(
            bad.iter().any(|s| s.contains("src/a.c:2: PN-POSIX-001")),
            "{bad:?}"
        );
    }
    #[test]
    /// A memset of a just declared aggregate spelled as the checking builtin is reported.
    fn ast_reports_pn_init_001_for_the_builtin_spelling() {
        let Some(bad) = findings_of(
            "struct t { int a; };\nvoid f(void){ struct t x; __builtin___memset_chk(&x, 0, sizeof x, __builtin_object_size(&x, 0)); }\n",
        ) else {
            return;
        };
        assert!(
            bad.iter().any(|s| s.contains("src/a.c:2: PN-INIT-001")),
            "{bad:?}"
        );
    }
    #[test]
    /// The call name strips the builtin and checking-builtin prefixes and nothing else.
    fn call_name_reads_builtin_spellings() {
        assert_eq!(library_name("memset"), "memset");
        assert_eq!(library_name("__builtin_memset"), "memset");
        assert_eq!(library_name("__builtin___memset_chk"), "memset");
        assert_eq!(library_name("__builtin_select"), "select");
        assert_eq!(library_name("my_select"), "my_select");
        assert_eq!(library_name("__builtin___x"), "__x");
    }
    #[test]
    /// A memset of a just declared aggregate is reported; a `= {0}` initializer is not.
    fn ast_reports_pn_init_001() {
        let Some(bad) = findings_of(
            "#include <string.h>\nstruct t { int a; };\nvoid f(void){ struct t x; memset(&x, 0, sizeof x); }\n",
        ) else {
            return;
        };
        assert!(
            bad.iter().any(|s| s.contains("src/a.c:3: PN-INIT-001")),
            "{bad:?}"
        );
        let good =
            findings_of("struct t { int a; };\nvoid f(void){ struct t x = {0}; (void)x; }\n")
                .unwrap();
        assert!(!good.iter().any(|s| s.contains("PN-INIT-001")), "{good:?}");
    }
}
