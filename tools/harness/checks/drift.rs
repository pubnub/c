//! C++ wrapper drift check: public C symbols and provider vtable fields versus the mapping manifest.
//!
//! Every `PUBNUB_API` function declared under `include/pubnub/` and every field of a provider
//! vtable struct (`pubnub_<family>_provider`) must appear exactly once in
//! `docs/engineering/cpp-wrapper-mapping.md`: in a mapping table or in the "Not wrapped" table.
//! A manifest entry whose symbol no longer exists in the headers is stale. The headers are read with
//! the same libclang binding as the AST rules; no new dependency is involved.
//!
//! # Usage
//! ```sh
//! bash tools/harness.sh check cpp-drift --build build/harness-cpp
//! ```

use crate::{
    checks::{self, Language},
    Result,
};
use clang::{Entity, EntityKind as K, Index, Unsaved};
use regex::Regex;
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

/// Manifest path relative to the repository root.
const MANIFEST: &str = "docs/engineering/cpp-wrapper-mapping.md";
/// Public header directory relative to the repository root; its parent is the include root.
const HEADERS: &str = "include/pubnub";
/// Header subdirectory that holds the wrapper itself and is not part of the C surface.
const WRAPPER_DIR: &str = "cpp";
/// Heading of the section whose rows are the deliberately unwrapped entries.
const NOT_WRAPPED: &str = "Not wrapped";

/// Parsed manifest: exact entries from the mapping tables, and the "Not wrapped" entries.
#[derive(Debug, Default, PartialEq)]
struct Manifest {
    /// Exact symbol or `family.field` entries from mapping tables, with their one-based lines.
    mapped: Vec<(String, usize)>,
    /// Exact entries from the "Not wrapped" table.
    not_wrapped: Vec<(String, usize)>,
    /// `*` patterns from the "Not wrapped" table, matched against C symbols.
    patterns: Vec<(String, usize)>,
    /// Problems found while parsing (a pattern outside "Not wrapped").
    errors: Vec<String>,
}

/// Public surface read from the headers: C symbols and `family.field` vtable entries.
#[derive(Debug, Default, PartialEq)]
struct Surface {
    symbols: BTreeMap<String, String>,
    fields: BTreeMap<String, String>,
}

/// Split a Markdown table row into trimmed cells, or None when the line is not a table row.
fn cells(line: &str) -> Option<Vec<&str>> {
    let line = line.trim();
    let inner = line.strip_prefix('|')?.strip_suffix('|')?;
    Some(inner.split('|').map(str::trim).collect())
}

/// Read the first column of every `C symbol` / `C vtable field` table in the manifest.
///
/// A token counts as a C symbol when it starts with `pubnub_`, and as a vtable entry when it is
/// `family.field`; other backticked text (C++ names) is ignored.
fn parse_manifest(text: &str) -> Result<Manifest> {
    let token = Regex::new(r"`([^`]+)`")?;
    let symbol = Regex::new(r"^pubnub_[A-Za-z0-9_*]+$")?;
    let field = Regex::new(r"^[a-z0-9]+\.[a-z0-9_]+$")?;
    let mut m = Manifest::default();
    if !text.lines().any(|l| {
        l.strip_prefix("## ")
            .is_some_and(|t| t.trim() == NOT_WRAPPED)
    }) {
        m.errors.push(format!(
            "{MANIFEST}: no \"## {NOT_WRAPPED}\" section found; the check cannot tell exempt entries from unmapped ones"
        ));
    }
    let mut section = String::new();
    let mut relevant = false;
    for (index, line) in text.lines().enumerate() {
        let number = index + 1;
        if let Some(title) = line.strip_prefix("## ") {
            section = title.trim().to_string();
            relevant = false;
            continue;
        }
        let Some(row) = cells(line) else {
            relevant = false;
            continue;
        };
        let first = row.first().copied().unwrap_or("");
        if first.starts_with("C symbol") || first.starts_with("C vtable field") {
            relevant = true;
            continue;
        }
        if !relevant || first.chars().all(|c| c == '-' || c == ':' || c == ' ') {
            continue;
        }
        let in_not_wrapped = section == NOT_WRAPPED;
        for capture in token.captures_iter(first) {
            let name = capture[1].to_string();
            if symbol.is_match(&name) && name.contains('*') {
                if in_not_wrapped {
                    m.patterns.push((name, number));
                } else {
                    m.errors.push(format!(
                        "{MANIFEST}:{number}: pattern `{name}` is allowed only under \"{NOT_WRAPPED}\""
                    ));
                }
            } else if symbol.is_match(&name) || field.is_match(&name) {
                if in_not_wrapped {
                    m.not_wrapped.push((name, number));
                } else {
                    m.mapped.push((name, number));
                }
            }
        }
    }
    Ok(m)
}

/// Glob match where `*` stands for any run of identifier characters.
fn glob(pattern: &str, name: &str) -> bool {
    let escaped: Vec<String> = pattern.split('*').map(regex::escape).collect();
    Regex::new(&format!("^{}$", escaped.join("[A-Za-z0-9_]*"))).is_ok_and(|r| r.is_match(name))
}

/// Compare the surface with the manifest; return one finding per problem, sorted.
fn compare(surface: &Surface, manifest: &Manifest) -> Vec<String> {
    let mut findings: Vec<String> = manifest.errors.clone();
    let mut seen: BTreeMap<&str, usize> = BTreeMap::new();
    for (name, line) in manifest.mapped.iter().chain(&manifest.not_wrapped) {
        if let Some(first) = seen.insert(name, *line) {
            findings.push(format!(
                "{MANIFEST}:{line}: duplicate entry `{name}` (first listed at line {first}); each entry appears exactly once"
            ));
        }
    }
    let exact: BTreeSet<&str> = seen.keys().copied().collect();
    for (name, place) in &surface.symbols {
        let pattern = manifest.patterns.iter().any(|(p, _)| glob(p, name));
        if !exact.contains(name.as_str()) && !pattern {
            findings.push(format!(
                "{place}: unmapped C symbol `{name}`: add it to a mapping table or to \"{NOT_WRAPPED}\" in {MANIFEST}"
            ));
        }
    }
    for (name, place) in &surface.fields {
        if !exact.contains(name.as_str()) {
            findings.push(format!(
                "{place}: unmapped vtable field `{name}`: add it to a mapping table or to \"{NOT_WRAPPED}\" in {MANIFEST}"
            ));
        }
    }
    for (name, line) in manifest.mapped.iter().chain(&manifest.not_wrapped) {
        if !surface.symbols.contains_key(name) && !surface.fields.contains_key(name) {
            findings.push(format!(
                "{MANIFEST}:{line}: stale entry `{name}`: no such PUBNUB_API symbol or vtable field in {HEADERS}"
            ));
        }
    }
    for (pattern, line) in &manifest.patterns {
        if !surface.symbols.keys().any(|name| glob(pattern, name)) {
            findings.push(format!(
                "{MANIFEST}:{line}: stale entry `{pattern}`: the pattern matches no PUBNUB_API symbol in {HEADERS}"
            ));
        }
    }
    findings.sort();
    findings
}

/// Collect every header under `dir`, skipping the wrapper subdirectory, in sorted order.
pub(crate) fn headers(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    let mut paths: Vec<PathBuf> = fs::read_dir(dir)?
        .map(|e| e.map(|e| e.path()))
        .collect::<std::io::Result<_>>()?;
    paths.sort();
    for path in paths {
        if path.is_dir() {
            if path.file_name().is_some_and(|n| n == WRAPPER_DIR) {
                continue;
            }
            headers(&path, out)?;
        } else if path.extension().is_some_and(|e| e == "h") {
            out.push(path);
        }
    }
    Ok(())
}

/// Record `PUBNUB_API` function declarations and provider vtable fields from one top-level entity.
fn visit(node: Entity<'_>, include: &Path, root: &Path, surface: &mut Surface) {
    let Some(location) = node.get_location().map(|l| l.get_file_location()) else {
        return;
    };
    let Some(file) = location.file.map(|f| f.get_path()) else {
        return;
    };
    if !file.starts_with(include) {
        return;
    }
    // `shown`: one separator (`/`) on Windows, where libclang's path mixes `/` and `\`.
    let place = format!(
        "{}:{}",
        harness_core::paths::shown(file.strip_prefix(root).unwrap_or(&file)).display(),
        location.line
    );
    let name = node.get_name().unwrap_or_default();
    match node.get_kind() {
        K::FunctionDecl | K::VarDecl => {
            // PUBNUB_API expands to nothing in a static build, so the declaration range starts
            // after it and the AST cannot see it: read the spelling just before the range, and
            // also accept the macro inside the range for builds where it expands to an attribute.
            let in_range = node.get_range().is_some_and(|r| {
                r.tokenize()
                    .into_iter()
                    .take_while(|t| t.get_spelling() != "(")
                    .any(|t| t.get_spelling() == "PUBNUB_API")
            });
            let before = node.get_range().is_some_and(|r| {
                let start = r.get_start().get_file_location();
                fs::read(&file).is_ok_and(|bytes| {
                    let head = bytes.get(..start.offset as usize).unwrap_or_default();
                    let head = head.trim_ascii_end();
                    head.ends_with(b"PUBNUB_API")
                        && !head
                            .len()
                            .checked_sub(b"PUBNUB_API".len() + 1)
                            .and_then(|i| head.get(i))
                            .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_')
                })
            });
            let decorated = in_range || before;
            if decorated {
                surface.symbols.entry(name).or_insert(place);
            }
        }
        K::StructDecl if node.is_definition() => {
            add_fields(node, &name, &place, surface);
        }
        // `typedef struct { ... } pubnub_<family>_provider_t;` has no tag, so the typedef name
        // (without `_t`) identifies the provider family.
        K::TypedefDecl => {
            let body = node
                .get_typedef_underlying_type()
                .and_then(|t| t.get_declaration())
                .filter(|d| d.get_kind() == K::StructDecl && d.is_definition());
            if let (Some(body), Some(stem)) = (body, name.strip_suffix("_t")) {
                add_fields(body, stem, &place, surface);
            }
        }
        _ => {}
    }
}

/// Record the fields of a `pubnub_<family>_provider` struct body as `family.field`; other
/// struct names are ignored.
fn add_fields(body: Entity<'_>, name: &str, place: &str, surface: &mut Surface) {
    let family = name
        .strip_prefix("pubnub_")
        .and_then(|n| n.strip_suffix("_provider"));
    if let Some(family) = family {
        for child in body.get_children() {
            if child.get_kind() == K::FieldDecl {
                if let Some(field) = child.get_name() {
                    surface
                        .fields
                        .entry(format!("{family}.{field}"))
                        .or_insert_with(|| place.to_string());
                }
            }
        }
    }
}

/// Parse every public C header as one translation unit and read the surface.
///
/// The compiler arguments come from the first C entry of the build's compilation database, so the
/// generated `config.h` and its feature toggles match the build; without a build the headers are
/// read with only the include root.
fn read_surface(root: &Path, build: Option<&str>) -> Result<Surface> {
    let mut list = vec![];
    headers(&root.join(HEADERS), &mut list)?;
    if list.is_empty() {
        return Err(format!("no public headers under {HEADERS}").into());
    }
    let mut args: Vec<String> = vec![];
    if let Some(build) = build {
        let entry = checks::entries(root, build)?
            .into_iter()
            .find(|e| e.language().is_ok_and(|l| l == Language::C))
            .ok_or("compilation database has no C entry")?;
        let mut full = checks::syntax_args(&entry, false)?;
        let driver = checks::compiler_driver_index(&full);
        full.drain(..=driver);
        full.retain(|s| s != "-fsyntax-only" && s != entry.file.to_string_lossy().as_ref());
        args.push(format!("-working-directory={}", entry.directory.display()));
        args.extend(full);
    }
    // allocator_arena.h refuses to compile unless the arena build configured its cell count; any
    // positive value exposes the same declarations, and no other header needs a stand-in.
    args.extend([
        "-x".into(),
        "c".into(),
        format!("-I{}", root.join("include").display()),
        "-DPUBNUB_ARENA_MAX_ZONE_B_CELLS=1".into(),
    ]);
    let unit = root.join("include/drift-all-headers.c");
    let source: String = list.iter().fold(String::new(), |mut output, path| {
        use std::fmt::Write as _;
        writeln!(output, "#include \"{}\"", path.display()).unwrap();
        output
    });
    let clang = crate::libclang().map_err(|e| {
        format!("libclang unavailable; install LLVM/libclang and set LIBCLANG_PATH if needed: {e}")
    })?;
    let index = Index::new(&clang, false, false);
    let tu = index
        .parser(&unit)
        .unsaved(&[Unsaved::new(&unit, &source)])
        .arguments(&args)
        .parse()
        .map_err(|e| format!("cannot parse the public headers: {e:?}"))?;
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
        for error in errors.iter().take(10) {
            eprintln!("BLOCKED cpp-drift: {error}");
        }
        return Err("the public headers do not parse as C".into());
    }
    let include = harness_core::paths::canonicalize(root.join(HEADERS))?;
    let mut surface = Surface::default();
    for node in tu.get_entity().get_children() {
        visit(
            node,
            &include,
            &harness_core::paths::canonicalize(root)?,
            &mut surface,
        );
    }
    Ok(surface)
}

/// Run the drift check; print findings and a summary, write the optional report, return 1 on drift.
///
/// # Parameters
/// - `root`: Repository root.
/// - `build`: Optional build directory whose compilation database supplies the C arguments.
/// - `report`: Optional JSON report path.
pub fn analyze(root: &Path, build: Option<&str>, report: Option<&str>) -> Result<i32> {
    let text = fs::read_to_string(root.join(MANIFEST))
        .map_err(|e| format!("BLOCKED cpp-drift: cannot read {MANIFEST}: {e}"))?;
    let manifest = parse_manifest(&text)?;
    let surface = read_surface(root, build)?;
    let findings = compare(&surface, &manifest);
    for finding in &findings {
        println!("DRIFT {finding}");
    }
    println!(
        "cpp-drift: {} PUBNUB_API symbols, {} vtable fields, {} mapped entries, {} not wrapped entries; {} findings",
        surface.symbols.len(),
        surface.fields.len(),
        manifest.mapped.len(),
        manifest.not_wrapped.len() + manifest.patterns.len(),
        findings.len()
    );
    if let Some(path) = report {
        crate::write_json(
            Path::new(path),
            &json!({
                "symbols": surface.symbols.len(),
                "vtable_fields": surface.fields.len(),
                "mapped": manifest.mapped.len(),
                "not_wrapped": manifest.not_wrapped.len() + manifest.patterns.len(),
                "findings": findings,
            }),
        )?;
    }
    Ok(i32::from(!findings.is_empty()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const MANIFEST_TEXT: &str = "## A\n\n| C symbol | x |\n| --- | --- |\n| `pubnub_a`, `pubnub_b` | `A::a()` |\n| `pubnub_c_result` accessors in `await` | y |\n\n| Other | x |\n| `pubnub_ignored` | y |\n\n## Providers\n\n| C vtable field | x |\n| --- | --- |\n| `logger.log` | `Logger::log` |\n\n## Not wrapped\n\n| C symbol or field | Reason |\n| --- | --- |\n| `pubnub_*_result` | r |\n| Raw factories (no code) | r |\n";

    #[test]
    /// Parse only the first column of symbol and vtable tables; patterns only under "Not wrapped".
    fn manifest_rows_are_read_from_the_first_column() {
        let m = parse_manifest(MANIFEST_TEXT).unwrap();
        let names: Vec<_> = m.mapped.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(
            names,
            ["pubnub_a", "pubnub_b", "pubnub_c_result", "logger.log"]
        );
        assert_eq!(m.patterns.len(), 1);
        assert_eq!(m.patterns[0].0, "pubnub_*_result");
        assert!(m.not_wrapped.is_empty() && m.errors.is_empty());
        let bad = parse_manifest("## A\n\n| C symbol | x |\n| --- | --- |\n| `pubnub_*_x` | y |\n")
            .unwrap();
        // The pattern error plus the missing "Not wrapped" section.
        assert_eq!(bad.errors.len(), 2);
        let none = parse_manifest("## A\n\n| C symbol | x |\n| --- | --- |\n| `pubnub_a` | y |\n")
            .unwrap();
        assert_eq!(none.errors.len(), 1);
        assert!(none.errors[0].contains(NOT_WRAPPED));
    }

    #[test]
    /// Patterns span identifier characters only.
    fn glob_matches_identifier_runs() {
        assert!(glob("pubnub_*_result", "pubnub_publish_result"));
        assert!(!glob("pubnub_*_result", "pubnub_publish_results"));
    }

    #[test]
    /// Report unmapped, stale and duplicate entries; a clean surface yields none.
    fn compare_reports_each_kind_of_drift() {
        let manifest = parse_manifest(MANIFEST_TEXT).unwrap();
        let mut surface = Surface::default();
        for name in ["pubnub_a", "pubnub_b", "pubnub_c_result"] {
            surface.symbols.insert(name.into(), "h:1".into());
        }
        surface.fields.insert("logger.log".into(), "h:2".into());
        assert!(compare(&surface, &manifest).is_empty());
        surface.symbols.insert("pubnub_new".into(), "h:3".into());
        surface.symbols.remove("pubnub_b");
        let findings = compare(&surface, &manifest);
        assert_eq!(findings.len(), 2, "{findings:?}");
        assert!(findings
            .iter()
            .any(|f| f.contains("unmapped") && f.contains("pubnub_new")));
        assert!(findings
            .iter()
            .any(|f| f.contains("stale") && f.contains("pubnub_b")));
    }
}
