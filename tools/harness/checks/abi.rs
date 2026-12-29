//! Public struct layout comparison against the previous release tag.
//!
//! The previous release is the `version` key of `.pubnub.yml` as committed at HEAD; its git tag of
//! the same name is extracted with `git archive` and configured in a scratch directory with the
//! same CMake toggles as the working tree, so both trees get their own generated `config.h`. Every
//! complete public struct (read with libclang from `include/pubnub/**`, wrapper headers excluded)
//! is dumped by a generated C program (`sizeof`, then name, offset and size of each member), and
//! the two dumps are compared. Without `--fail-on-break` findings are only reported; with it a
//! same-major break that the task did not declare exits 1. The `abi_layout` stage of the `phase`
//! profile runs it with `--fail-on-break` and `--from-task`, so there a break blocks. With
//! `--from-task` the breaks that the checkout's active task declares in `breaking_changes` (kind
//! `abi-layout`) are `CONFIRMED-BREAK` and pass; the status of each declared subject is written to
//! `<runtime>/records/abi/<task id>.json`. A declaration counts only while the task's plan approval
//! is current for its task.json (`harness_core::task::plan_current`); otherwise nothing is
//! declared and the record is left as it is.
//!
//! The dumper is compiled with one host compiler (`CC`, else the first of `cc`, `gcc` and `clang`
//! that runs) as C99 and run on this host, for both trees in the same call. No layout is stored or
//! read from another host, so the comparison holds on every data model; the output names the one
//! compared (LP64 on Linux and macOS, LLP64 on Windows). Two sides that report different data models
//! are BLOCKED, never a pass. A break that only another data model shows is not seen.
//!
//! # Usage
//! ```sh
//! bash tools/harness.sh check abi-layout --report RUNTIME/abi-layout.json
//! bash tools/harness.sh check abi-layout --fail-on-break --from-task --report RUN/abi-layout.json
//! ```

use crate::{drift, Result};
use clang::{Clang, Entity, EntityKind as K, Index, TypeKind, Unsaved};
use regex::Regex;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

/// Version file at the repository root; the `version` key names the previous release tag.
const VERSION_FILE: &str = ".pubnub.yml";
/// Toggles passed identically to both configurations: no tests, examples or network fetches.
const CONFIGURE_ARGS: &[&str] = &[
    "-DPUBNUB_PROFILE=minimal",
    "-DPUBNUB_BUILD_TESTS=OFF",
    "-DPUBNUB_BUILD_EXAMPLES=OFF",
    "-DPUBNUB_BUILD_FUZZ_TESTS=OFF",
    "-DFETCHCONTENT_FULLY_DISCONNECTED=ON",
];
/// Stand-in cell count: allocator_arena.h refuses to compile without one, and any value exposes the
/// same declarations.
const ARENA_DEFINE: &str = "-DPUBNUB_ARENA_MAX_ZONE_B_CELLS=1";

/// Size of one struct and the `(offset, size)` of each named member.
#[derive(Debug, Clone, PartialEq, Default)]
struct Layout {
    size: u64,
    members: BTreeMap<String, (u64, u64)>,
}
type Dump = BTreeMap<String, Layout>;

/// Sizes of a pointer and of `long` that a dumper reports: the data model it was built for.
#[derive(Debug, Clone, Copy, PartialEq)]
struct DataModel {
    pointer: u64,
    long: u64,
}

impl DataModel {
    fn name(self) -> &'static str {
        match (self.pointer, self.long) {
            (8, 8) => "LP64",
            (8, 4) => "LLP64",
            (4, 4) => "ILP32",
            _ => "other",
        }
    }
}

impl std::fmt::Display for DataModel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} (sizeof(void *) = {}, sizeof(long) = {})",
            self.name(),
            self.pointer,
            self.long
        )
    }
}

/// The data model of both sides; an error when they differ, because a size then differs without a
/// change of the struct.
fn common_model(old: DataModel, new: DataModel) -> Result<DataModel> {
    if old == new {
        return Ok(new);
    }
    Err(format!(
        "BLOCKED abi-layout: the previous release was measured as {old} and the working tree as {new}; layouts are not comparable"
    )
    .into())
}

/// One difference between the two layouts.
#[derive(Debug, Clone, PartialEq)]
struct Finding {
    name: String,
    member: Option<String>,
    kind: &'static str,
    old: String,
    new: String,
    class: &'static str,
}

impl Finding {
    fn is_break(&self) -> bool {
        self.kind != "struct-added"
    }
    fn json(&self) -> Value {
        json!({
            "struct": self.name,
            "member": self.member,
            "kind": self.kind,
            "old": self.old,
            "new": self.new,
            "classification": self.class,
        })
    }
    fn line(&self) -> String {
        let member = self
            .member
            .as_ref()
            .map_or(String::new(), |m| format!(" member {m}"));
        format!(
            "{} {}{}: {}: old {} -> new {}",
            self.class, self.name, member, self.kind, self.old, self.new
        )
    }
}

/// A public struct found by libclang: how to spell it in C and which members to dump.
#[derive(Debug, Clone)]
struct StructDesc {
    name: String,
    /// `(member, is_flexible_array)` for each named, non-bit-field member.
    members: Vec<(String, bool)>,
}

/// Read the top-level `version` key of a `.pubnub.yml` text.
fn parse_version(text: &str) -> Option<String> {
    let re = Regex::new(r#"(?m)^version:\s*"?([0-9][^"\s#]*)"?"#).ok()?;
    re.captures(text).map(|c| c[1].to_string())
}

/// Major component of a dotted version, if numeric.
fn major(version: &str) -> Option<u64> {
    version.split('.').next()?.parse().ok()
}

/// Parse the dumper output: the data-model line, then `S|name|size` and `M|struct|member|off|size`.
fn parse_dump(text: &str) -> Result<(DataModel, Dump)> {
    let mut model = None;
    let mut dump = Dump::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split('|').collect();
        match f.as_slice() {
            ["E", pointer, long] => {
                model = Some(DataModel {
                    pointer: pointer.parse()?,
                    long: long.parse()?,
                });
            }
            ["S", name, size] => {
                dump.entry((*name).to_string()).or_default().size = size.parse()?;
            }
            ["M", name, member, offset, size] => {
                dump.entry((*name).to_string())
                    .or_default()
                    .members
                    .insert((*member).to_string(), (offset.parse()?, size.parse()?));
            }
            [""] => {}
            _ => return Err(format!("unexpected dumper line: {line}").into()),
        }
    }
    let model = model.ok_or("dumper printed no data-model line")?;
    Ok((model, dump))
}

/// Compare two dumps; `same_major` selects BREAK versus ALLOWED-BY-MAJOR for breaking findings.
fn compare(old: &Dump, new: &Dump, same_major: bool) -> Vec<Finding> {
    let brk = if same_major {
        "BREAK"
    } else {
        "ALLOWED-BY-MAJOR"
    };
    let at = |l: &(u64, u64)| format!("offset {} size {}", l.0, l.1);
    let mut out = vec![];
    let names: BTreeSet<&String> = old.keys().chain(new.keys()).collect();
    for name in names {
        let finding =
            |member: Option<&String>, kind: &'static str, o: String, n: String, class| Finding {
                name: name.clone(),
                member: member.cloned(),
                kind,
                old: o,
                new: n,
                class,
            };
        match (old.get(name), new.get(name)) {
            (Some(o), None) => out.push(finding(
                None,
                "struct-removed",
                format!("sizeof {}", o.size),
                "absent".into(),
                brk,
            )),
            (None, Some(n)) => out.push(finding(
                None,
                "struct-added",
                "absent".into(),
                format!("sizeof {}", n.size),
                "ADDED",
            )),
            (Some(o), Some(n)) => {
                if o.size != n.size {
                    out.push(finding(
                        None,
                        "size-changed",
                        format!("sizeof {}", o.size),
                        format!("sizeof {}", n.size),
                        brk,
                    ));
                }
                for (member, ol) in &o.members {
                    match n.members.get(member) {
                        None => out.push(finding(
                            Some(member),
                            "member-removed",
                            at(ol),
                            "absent".into(),
                            brk,
                        )),
                        Some(nl) if nl.0 != ol.0 => out.push(finding(
                            Some(member),
                            "member-offset-changed",
                            at(ol),
                            at(nl),
                            brk,
                        )),
                        Some(nl) if nl.1 != ol.1 => out.push(finding(
                            Some(member),
                            "member-size-changed",
                            at(ol),
                            at(nl),
                            brk,
                        )),
                        Some(_) => {}
                    }
                }
                for (member, nl) in &n.members {
                    if !o.members.contains_key(member) {
                        out.push(finding(
                            Some(member),
                            "member-added",
                            "absent".into(),
                            at(nl),
                            brk,
                        ));
                    }
                }
            }
            (None, None) => {}
        }
    }
    out
}

/// `PUBNUB_CFG_*` macro values defined in a generated `config.h`.
fn config_macros(text: &str) -> BTreeMap<String, String> {
    let define = Regex::new(r"(?m)^[ \t]*#[ \t]*define[ \t]+(PUBNUB_CFG_[A-Za-z0-9_]+)[ \t]*(.*)$")
        .expect("static regex");
    let comment = Regex::new(r"/\*.*?\*/|//.*$").expect("static regex");
    let mut out = BTreeMap::new();
    for c in define.captures_iter(text) {
        let value = comment.replace_all(&c[2], "").trim().to_string();
        out.insert(c[1].to_string(), value);
    }
    out
}

/// Rewrite every `#define NAME ...` line of `text` so that `NAME` has `value`.
fn override_macro(text: &str, name: &str, value: &str) -> String {
    let re = Regex::new(&format!(
        r"(?m)^([ \t]*#[ \t]*define[ \t]+{})\b.*$",
        regex::escape(name)
    ))
    .expect("escaped regex");
    re.replace_all(text, |c: &regex::Captures| format!("{} {}", &c[1], value))
        .into_owned()
}

/// Remove the scratch directory on every exit path.
struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Run a command and fail with its last stderr lines when it does not succeed.
fn run(cmd: &mut Command, what: &str) -> Result<Output> {
    let out = cmd
        .output()
        .map_err(|e| format!("BLOCKED abi-layout: cannot run {what}: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        let lines: Vec<&str> = err.lines().collect();
        let tail = lines[lines.len().saturating_sub(15)..].join("\n");
        return Err(format!("BLOCKED abi-layout: {what} failed:\n{tail}").into());
    }
    Ok(out)
}

/// Names tried on PATH, in this order, when `CC` is not set; the first one that runs is used.
pub const HOST_COMPILERS: [&str; 3] = ["cc", "gcc", "clang"];

/// The C compiler of the layout dumpers: `CC` as given, else the first of `HOST_COMPILERS` that
/// answers `--version`; None when there is none.
pub fn host_compiler() -> Option<String> {
    pick_compiler(std::env::var("CC").ok(), |name| {
        Command::new(name)
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
    })
}

/// The choice of `host_compiler`, with the value of `CC` and the probe as arguments. `CC` is not
/// probed: a wrong value must fail the comparison and not fall back to another compiler.
fn pick_compiler(cc: Option<String>, runs: impl Fn(&str) -> bool) -> Option<String> {
    cc.or_else(|| {
        HOST_COMPILERS
            .into_iter()
            .find(|name| runs(name))
            .map(String::from)
    })
}

/// Configure `source` into `build` with the shared toggles; return the generated include root.
///
/// `config.h` is generated early in the configure step, before provider sources are added. With
/// dependency fetching disconnected a later provider step can fail (a JSON provider whose upstream
/// source is not present); that failure does not matter here, so a configure that wrote
/// `config.h` is accepted and noted on stderr. A configure that wrote none is BLOCKED.
fn configure(source: &Path, build: &Path) -> Result<PathBuf> {
    let out = Command::new("cmake")
        .arg("-S")
        .arg(source)
        .arg("-B")
        .arg(build)
        .args(CONFIGURE_ARGS)
        .output()
        .map_err(|e| format!("BLOCKED abi-layout: cannot run cmake: {e}"))?;
    let include = build.join("include");
    if !include.join("pubnub/config.h").is_file() {
        let err = String::from_utf8_lossy(&out.stderr);
        let lines: Vec<&str> = err.lines().collect();
        return Err(format!(
            "BLOCKED abi-layout: configuring {} produced no include/pubnub/config.h:\n{}",
            source.display(),
            lines[lines.len().saturating_sub(15)..].join("\n")
        )
        .into());
    }
    if !out.status.success() {
        eprintln!(
            "abi-layout: configure of {} stopped after generating config.h (offline dependency step); continuing",
            source.display()
        );
    }
    Ok(include)
}

/// Whether a declaration lives under the public header root.
fn in_public(node: &Entity<'_>, public: &Path) -> bool {
    node.get_location()
        .and_then(|l| l.get_file_location().file)
        .map(|f| f.get_path())
        .is_some_and(|p| public_file(&p, public))
}

/// Whether the header `file` lies below the canonical folder `public`. On Windows a path of 260
/// characters or more has another canonical form than its folder: `below` compares both in one.
fn public_file(file: &Path, public: &Path) -> bool {
    let file = harness_core::paths::canonicalize(file).unwrap_or_else(|_| file.to_path_buf());
    harness_core::paths::below(&file, public).is_some()
}

/// Describe a struct definition's dumpable members.
fn describe(def: &Entity<'_>, name: String) -> StructDesc {
    let members = def
        .get_children()
        .into_iter()
        .filter(|c| c.get_kind() == K::FieldDecl && !c.is_bit_field())
        .filter_map(|c| {
            let flexible = c
                .get_type()
                .is_some_and(|t| t.get_kind() == TypeKind::IncompleteArray);
            c.get_name().map(|n| (n, flexible))
        })
        .collect();
    StructDesc { name, members }
}

/// Read every complete public struct (typedef'd, or tagged without a typedef) of one tree.
///
/// # Parameters
/// - `include`: The tree's `include` directory.
/// - `config_include`: Generated include root that holds `pubnub/config.h`.
/// - `headers`: Public header paths.
fn read_structs(
    clang: &Clang,
    include: &Path,
    config_include: &Path,
    headers: &[PathBuf],
) -> Result<Vec<StructDesc>> {
    let mut args = vec![
        "-x".to_string(),
        "c".into(),
        format!("-I{}", include.display()),
        format!("-I{}", config_include.display()),
        ARENA_DEFINE.into(),
    ];
    // libclang does not find the system headers on macOS without the SDK path.
    if let Some(sdk) = crate::process::macos_sdk_root() {
        args.extend(["-isysroot".into(), sdk.to_string()]);
    }
    let unit = include.join("abi-all-headers.c");
    let source: String = headers.iter().fold(String::new(), |mut s, h| {
        use std::fmt::Write as _;
        writeln!(s, "#include \"{}\"", h.display()).unwrap();
        s
    });
    let index = Index::new(clang, false, false);
    let tu = index
        .parser(&unit)
        .unsaved(&[Unsaved::new(&unit, &source)])
        .arguments(&args)
        .parse()
        .map_err(|e| format!("BLOCKED abi-layout: cannot parse the public headers: {e:?}"))?;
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
    if let Some(first) = errors.first() {
        return Err(format!(
            "BLOCKED abi-layout: the public headers of {} do not parse as C: {first}",
            include.display()
        )
        .into());
    }
    let public = harness_core::paths::canonicalize(include.join("pubnub"))?;
    let mut found: BTreeMap<String, StructDesc> = BTreeMap::new();
    let mut covered = BTreeSet::new();
    let mut tagged = vec![];
    for node in tu.get_entity().get_children() {
        if !in_public(&node, &public) {
            continue;
        }
        match node.get_kind() {
            K::TypedefDecl => {
                let def = node
                    .get_typedef_underlying_type()
                    .and_then(|t| t.get_declaration())
                    .filter(|d| d.get_kind() == K::StructDecl)
                    .and_then(|d| d.get_definition())
                    .filter(|d| in_public(d, &public));
                if let (Some(def), Some(name)) = (def, node.get_name()) {
                    if covered.insert(def.get_usr().map(|u| u.0)) {
                        found
                            .entry(name.clone())
                            .or_insert_with(|| describe(&def, name));
                    }
                }
            }
            K::StructDecl if node.is_definition() => tagged.push(node),
            _ => {}
        }
    }
    for def in tagged {
        if let Some(tag) = def.get_name() {
            if covered.insert(def.get_usr().map(|u| u.0)) {
                let name = format!("struct {tag}");
                found
                    .entry(name.clone())
                    .or_insert_with(|| describe(&def, name));
            }
        }
    }
    Ok(found.into_values().collect())
}

/// C source that prints the data model and the layout of every struct.
fn dumper_source(include: &Path, headers: &[PathBuf], structs: &[StructDesc]) -> String {
    use std::fmt::Write as _;
    let mut s = String::from("#include <stddef.h>\n#include <stdio.h>\n");
    for h in headers {
        let rel = h.strip_prefix(include).unwrap_or(h);
        writeln!(
            s,
            "#include \"{}\"",
            rel.to_string_lossy().replace('\\', "/")
        )
        .unwrap();
    }
    s.push_str("int main(void)\n{\n");
    s.push_str("    printf(\"E|%llu|%llu\\n\", (unsigned long long)sizeof(void *), (unsigned long long)sizeof(long));\n");
    for st in structs {
        writeln!(
            s,
            "    printf(\"S|%s|%llu\\n\", \"{0}\", (unsigned long long)sizeof({0}));",
            st.name
        )
        .unwrap();
        for (m, flexible) in &st.members {
            let size = if *flexible {
                "0ull".to_string()
            } else {
                format!("(unsigned long long)sizeof((({}*)0)->{m})", st.name)
            };
            writeln!(
                s,
                "    printf(\"M|%s|%s|%llu|%llu\\n\", \"{0}\", \"{m}\", (unsigned long long)offsetof({0}, {m}), {size});",
                st.name
            )
            .unwrap();
        }
    }
    s.push_str("    return 0;\n}\n");
    s
}

/// Compile the dumper of one tree with the compiler `cc` and run it.
fn dump_tree(
    cc: &str,
    scratch: &Path,
    label: &str,
    include: &Path,
    config_include: &Path,
    headers: &[PathBuf],
    structs: &[StructDesc],
) -> Result<(DataModel, Dump)> {
    let source = scratch.join(format!("dump-{label}.c"));
    let exe = scratch.join(format!("dump-{label}{}", std::env::consts::EXE_SUFFIX));
    fs::write(&source, dumper_source(include, headers, structs))?;
    let mut compile = Command::new(cc);
    compile
        .args(["-std=c99", "-w", ARENA_DEFINE])
        .arg(format!("-I{}", include.display()))
        .arg(format!("-I{}", config_include.display()))
        .arg("-o")
        .arg(&exe)
        .arg(&source);
    if cfg!(windows) {
        // MSVC writes the object file into the folder it runs in, which is the caller's checkout.
        compile.current_dir(scratch);
    }
    run(
        &mut compile,
        &format!("{cc} compile of the {label} layout dumper"),
    )?;
    let out = run(
        &mut Command::new(&exe),
        &format!("the {label} layout dumper"),
    )?;
    parse_dump(&String::from_utf8_lossy(&out.stdout))
}

/// Public headers of a tree's `include/pubnub`, wrapper headers excluded.
fn public_headers(include: &Path) -> Result<Vec<PathBuf>> {
    let mut list = vec![];
    drift::headers(&include.join("pubnub"), &mut list)?;
    if list.is_empty() {
        return Err(format!("no public headers under {}", include.display()).into());
    }
    Ok(list)
}

/// Committed version of `.pubnub.yml` at HEAD, or the working-tree text when HEAD has none.
fn previous_version(root: &Path, working: &str) -> Option<String> {
    let head = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["show", &format!("HEAD:{VERSION_FILE}")])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| parse_version(&String::from_utf8_lossy(&o.stdout)));
    head.or_else(|| parse_version(working))
}

/// Write the optional JSON report.
fn write_report(path: Option<&str>, value: &Value) -> Result<()> {
    if let Some(path) = path {
        crate::write_json(Path::new(path), value)?;
    }
    Ok(())
}

/// Checkout-relative `input` of the checkout's active task, read as `contract_scopes` of the
/// coverage adapter reads it. None without a pointer, for another checkout's pointer, or without
/// an `input`.
pub fn active_task_input(root: &Path) -> Option<PathBuf> {
    let pointer = harness_core::state::directory(root).join("active-task.json");
    let active: Value = serde_json::from_slice(&fs::read(pointer).ok()?).ok()?;
    let same_checkout = active["checkout"].as_str().is_some_and(|c| {
        Path::new(c) == root
            || matches!((harness_core::paths::canonicalize(c), harness_core::paths::canonicalize(root)), (Ok(a), Ok(b)) if a == b)
    });
    let input = active["input"].as_str().filter(|_| same_checkout)?;
    Some(root.join(input))
}

/// ABI record of the task whose task.json is `input`: `<runtime>/records/abi/<task id>.json`,
/// the id being the name of the folder that holds task.json, and that id.
pub fn record_path(root: &Path, input: &Path) -> Option<(String, PathBuf)> {
    let path = harness_core::paths::canonicalize(input).unwrap_or_else(|_| input.to_path_buf());
    let id = path.parent()?.file_name()?.to_str()?.to_owned();
    let file = harness_core::state::directory(root)
        .join("records")
        .join("abi")
        .join(format!("{id}.json"));
    Some((id, file))
}

/// Task id, ABI record path, declared `abi-layout` subjects and whether the plan approval is
/// current, as [`declared_by_task`] reads them.
type ActiveTask = (String, PathBuf, Vec<String>, bool);

/// The active task of this checkout: its id, its ABI record path, the `abi-layout` subjects its
/// task.json declares and whether its plan approval is current for that task.json
/// (`harness_core::task::plan_current`). None when there is no active task of this checkout. An
/// unreadable task.json or a malformed `breaking_changes` is an error (exit 2).
fn declared_by_task(root: &Path) -> Result<Option<ActiveTask>> {
    let Some(input) = active_task_input(root) else {
        return Ok(None);
    };
    let bytes = fs::read(&input).map_err(|e| {
        format!(
            "abi-layout: cannot read the active task {}: {e}",
            input.display()
        )
    })?;
    let task: Value = serde_json::from_slice(&bytes).map_err(|e| {
        format!(
            "abi-layout: the active task {} is not JSON: {e}",
            input.display()
        )
    })?;
    let malformed = || {
        format!(
            "abi-layout: breaking_changes of {} is malformed: each entry needs the strings kind, subject and description and a list requirements",
            input.display()
        )
    };
    let mut subjects = vec![];
    match task.get("breaking_changes") {
        None => {}
        Some(Value::Array(items)) => {
            for item in items {
                let complete = item.as_object().is_some_and(|o| {
                    o.len() == 4
                        && ["kind", "subject", "description"]
                            .iter()
                            .all(|k| o.get(*k).is_some_and(Value::is_string))
                        && o.get("requirements")
                            .and_then(Value::as_array)
                            .is_some_and(|r| r.iter().all(Value::is_string))
                });
                if !complete {
                    return Err(malformed().into());
                }
                if item["kind"] == "abi-layout" {
                    let subject = item["subject"].as_str().unwrap_or_default().to_owned();
                    if !subjects.contains(&subject) {
                        subjects.push(subject);
                    }
                }
            }
        }
        Some(_) => return Err(malformed().into()),
    }
    let (id, file) = record_path(root, &input).ok_or_else(malformed)?;
    let current = harness_core::task::plan_current(root, &input);
    Ok(Some((id, file, subjects, current)))
}

/// Write the ABI record: one entry per declared subject with its status and finding line, and the
/// `comparison` (`status` `COMPARED`, or `NOT-COMPARED` with the `reason`).
fn write_abi_record(
    file: &Path,
    id: &str,
    report: Option<&str>,
    declared: &[(String, &'static str, String)],
    comparison: &Value,
) -> Result<()> {
    // The stage writes its report into the run folder; its name is the run id.
    let run = report
        .and_then(|r| Path::new(r).parent())
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .filter(|n| n.starts_with("run-"))
        .unwrap_or_default();
    crate::write_json(
        file,
        &json!({
            "schema_version": 1,
            "task": id,
            "run": run,
            "recorded_at": harness_core::process::utc_timestamp(),
            "declared": declared.iter().map(|(subject, status, finding)| json!({"subject":subject,"status":status,"finding":finding})).collect::<Vec<_>>(),
            "comparison": comparison,
        }),
    )
}

/// The report's `declared` list: subject and status of each declared subject.
fn declared_json(declared: &[(String, &'static str, String)]) -> Value {
    declared
        .iter()
        .map(|(subject, status, _)| json!({"subject":subject,"status":status}))
        .collect()
}

/// Compare public struct layouts with the previous release; print findings, return the exit code.
///
/// Exit 0 for findings (report only), 1 only with `fail_on_break` and a same-major break that the
/// task did not declare; an unusable environment or a malformed declaration is an error (exit 2).
///
/// # Parameters
/// - `root`: Repository root; its working tree is the "current" side.
/// - `report`: Optional JSON report path.
/// - `fail_on_break`: Exit 1 when a same-major break exists.
/// - `current_version`: Version to judge the major against; defaults to the `.pubnub.yml`
///   version committed at HEAD (the working-tree file when HEAD has none).
/// - `from_task`: Read the declared `abi-layout` breaks of the active task and write its ABI
///   record. Without an active task of this checkout, or when its plan approval is not current
///   for its task.json, nothing is declared and nothing is written.
pub fn analyze(
    root: &Path,
    report: Option<&str>,
    fail_on_break: bool,
    current_version: Option<&str>,
    from_task: bool,
) -> Result<i32> {
    let task = if from_task {
        declared_by_task(root)?
    } else {
        None
    };
    // Subjects the task declares without a current plan approval: not declared, named in the
    // message of their break.
    let unapproved: Vec<String> = task
        .as_ref()
        .filter(|t| !t.3)
        .map(|t| t.2.clone())
        .unwrap_or_default();
    // Only a task whose plan approval is current declares anything or gets its record written.
    let task = task.filter(|t| t.3);
    let subjects: Vec<String> = task.as_ref().map(|t| t.2.clone()).unwrap_or_default();
    let working = fs::read_to_string(root.join(VERSION_FILE))
        .map_err(|e| format!("BLOCKED abi-layout: cannot read {VERSION_FILE}: {e}"))?;
    let previous = previous_version(root, &working)
        .ok_or_else(|| format!("BLOCKED abi-layout: no version key in {VERSION_FILE}"))?;
    // The version as committed at HEAD decides the major: an uncommitted edit of the file cannot
    // turn a break into an allowed one. `previous_version` falls back to the working tree when
    // HEAD has no such file.
    let current = match current_version {
        Some(v) => v.to_string(),
        None => previous.clone(),
    };
    let tag_ok = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["rev-parse", "-q", "--verify"])
        .arg(format!("refs/tags/{previous}^{{commit}}"))
        .output()
        .is_ok_and(|o| o.status.success());
    if !tag_ok {
        println!("abi-layout: no release tag {previous}; comparison skipped");
        println!(
            "NOT-COMPARED abi-layout: no release tag {previous}; the layout was not compared with the previous release (git fetch --tags brings the tags)"
        );
        let declared: Vec<(String, &'static str, String)> = subjects
            .iter()
            .map(|s| (s.clone(), "declared-not-observed", String::new()))
            .collect();
        for (subject, _, _) in &declared {
            println!("DECLARED-NOT-OBSERVED {subject}: declared in the task; comparison skipped");
        }
        write_report(
            report,
            &json!({"status":"skipped","previous_version":previous,"current_version":current,
                    "reason":format!("no release tag {previous}"),"findings":[],
                    "declared":declared_json(&declared)}),
        )?;
        if let Some((id, file, _, _)) = &task {
            let comparison =
                json!({"status":"NOT-COMPARED","reason":format!("no release tag {previous}")});
            write_abi_record(file, id, report, &declared, &comparison)?;
        }
        return Ok(0);
    }
    let (Some(prev_major), Some(cur_major)) = (major(&previous), major(&current)) else {
        return Err(format!(
            "BLOCKED abi-layout: cannot read a major version from {previous} / {current}"
        )
        .into());
    };
    let same_major = cur_major <= prev_major;

    let clang = crate::libclang().map_err(|e| {
        format!("libclang unavailable; install LLVM/libclang and set LIBCLANG_PATH if needed: {e}")
    })?;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    let scratch = Scratch(
        std::env::temp_dir().join(format!("pubnub-abi-layout-{}-{nanos}", std::process::id())),
    );
    let dir = &scratch.0;
    let old_src = dir.join("old-src");
    fs::create_dir_all(&old_src)?;
    let tar = dir.join("old.tar");
    run(
        Command::new("git")
            .arg("-C")
            .arg(root)
            .args(["archive", "--format=tar", "-o"])
            .arg(&tar)
            .arg(format!("refs/tags/{previous}")),
        &format!("git archive of tag {previous}"),
    )?;
    run(
        // The archive comes on stdin: GNU tar reads a `C:/...` file name as a remote host.
        Command::new("tar")
            .arg("-xf")
            .arg("-")
            .stdin(fs::File::open(&tar)?)
            .arg("-C")
            .arg(&old_src),
        "tar extraction of the release tag",
    )?;
    let old_cfg = configure(&old_src, &dir.join("old-build"))?;
    let new_cfg = configure(root, &dir.join("new-build"))?;

    let old_include = old_src.join("include");
    let new_include = root.join("include");
    let old_headers = public_headers(&old_include)?;
    let new_headers = public_headers(&new_include)?;
    let old_structs = read_structs(&clang, &old_include, &old_cfg, &old_headers)?;
    let new_structs = read_structs(&clang, &new_include, &new_cfg, &new_headers)?;
    // One compiler for every dump of this call, so that the sides differ in their sources only.
    let cc = host_compiler().ok_or_else(|| {
        format!(
            "BLOCKED abi-layout: no C compiler: CC is not set and none of {} runs",
            HOST_COMPILERS.join(", ")
        )
    })?;
    let (old_model, old_dump) = dump_tree(
        &cc,
        dir,
        "old",
        &old_include,
        &old_cfg,
        &old_headers,
        &old_structs,
    )?;
    let (new_model, new_dump) = dump_tree(
        &cc,
        dir,
        "new",
        &new_include,
        &new_cfg,
        &new_headers,
        &new_structs,
    )?;
    let model = common_model(old_model, new_model)?;
    let mut findings = compare(&old_dump, &new_dump, same_major);
    for f in &mut findings {
        if f.class == "BREAK" && subjects.contains(&f.name) {
            f.class = "CONFIRMED-BREAK";
        }
    }
    let declared: Vec<(String, &'static str, String)> = subjects
        .iter()
        .map(
            |s| match findings.iter().find(|f| &f.name == s && f.is_break()) {
                Some(f) => (s.clone(), "confirmed", f.line()),
                None => (s.clone(), "declared-not-observed", String::new()),
            },
        )
        .collect();

    // Toggle report: macros whose generated default differs, and those whose old value changes a
    // layout of the new tree.
    let old_macros = config_macros(&fs::read_to_string(old_cfg.join("pubnub/config.h"))?);
    let new_text = fs::read_to_string(new_cfg.join("pubnub/config.h"))?;
    let new_macros = config_macros(&new_text);
    let names: BTreeSet<&String> = old_macros.keys().chain(new_macros.keys()).collect();
    let mut differing = vec![];
    let mut layout_toggles = vec![];
    for (n, name) in names.into_iter().enumerate() {
        let (o, nw) = (old_macros.get(name), new_macros.get(name));
        if o == nw {
            continue;
        }
        differing.push(json!({"macro":name,"old":o,"new":nw}));
        if let (Some(o), Some(_)) = (o, nw) {
            let alt = dir.join(format!("override-{n}"));
            fs::create_dir_all(alt.join("include/pubnub"))?;
            fs::write(
                alt.join("include/pubnub/config.h"),
                override_macro(&new_text, name, o),
            )?;
            let (_, alt_dump) = dump_tree(
                &cc,
                dir,
                &format!("override-{n}"),
                &new_include,
                &alt.join("include"),
                &new_headers,
                &new_structs,
            )?;
            let affected: Vec<&String> = new_dump
                .iter()
                .filter(|(k, v)| alt_dump.get(*k) != Some(*v))
                .map(|(k, _)| k)
                .collect();
            if !affected.is_empty() {
                layout_toggles.push(json!({"macro":name,"old":o,"new":nw,"structs":affected}));
            }
        }
    }

    for f in &findings {
        println!("{}", f.line());
    }
    for t in &layout_toggles {
        println!(
            "TOGGLE {}: old {} -> new {} changes the layout of {}",
            t["macro"].as_str().unwrap_or(""),
            t["old"].as_str().unwrap_or(""),
            t["new"].as_str().unwrap_or(""),
            t["structs"]
        );
    }
    let differing_names: Vec<&str> = differing
        .iter()
        .filter_map(|d| d["macro"].as_str())
        .collect();
    for (subject, status, _) in &declared {
        if *status == "declared-not-observed" {
            println!(
                "DECLARED-NOT-OBSERVED {subject}: declared in the task; no layout break observed"
            );
        }
    }
    let breaks = findings.iter().filter(|f| f.is_break()).count();
    let undeclared: BTreeSet<&str> = findings
        .iter()
        .filter(|f| f.class == "BREAK")
        .map(|f| f.name.as_str())
        .collect();
    println!(
        "abi-layout: previous {previous}, current {current} ({}); toggles that differ: {}",
        if same_major {
            "same major"
        } else {
            "higher major"
        },
        if differing_names.is_empty() {
            "none".into()
        } else {
            differing_names.join(", ")
        }
    );
    println!("abi-layout: data model {model}, both sides compiled with {cc}");
    println!(
        "abi-layout: {} structs in the previous release, {} now; {} findings, {} breaking",
        old_dump.len(),
        new_dump.len(),
        findings.len(),
        breaks
    );
    write_report(
        report,
        &json!({
            "status": "compared",
            "previous_version": previous,
            "current_version": current,
            "same_major": same_major,
            "data_model": model.name(),
            "compiler": cc,
            "structs_previous": old_dump.len(),
            "structs_current": new_dump.len(),
            "breaks": breaks,
            "findings": findings.iter().map(Finding::json).collect::<Vec<_>>(),
            "config_differences": differing,
            "layout_toggles": layout_toggles,
            "declared": declared_json(&declared),
        }),
    )?;
    if let Some((id, file, _, _)) = &task {
        write_abi_record(
            file,
            id,
            report,
            &declared,
            &json!({"status":"COMPARED","reason":""}),
        )?;
    }
    let fails = fail_on_break && same_major && !undeclared.is_empty();
    if fails {
        for name in &undeclared {
            let stale = if unapproved.iter().any(|s| s == name) {
                " The task declares it, but the plan approval is not current: approve the plan again."
            } else {
                ""
            };
            eprintln!("{name}: layout break not declared in the task. If it is intended, declare it in the spec's compatibility section and have the plan approved again; otherwise restore the layout.{stale}");
        }
    }
    Ok(i32::from(fails))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dump(text: &str) -> Dump {
        parse_dump(&format!("E|8|8\n{text}")).unwrap().1
    }
    const OLD: &str = "S|t|16\nM|t|a|0|4\nM|t|b|8|8\nS|gone|4\nM|gone|x|0|4\n";

    #[test]
    /// Read the top-level version key, not a changelog entry; take the major.
    fn version_and_major_are_read_from_the_top_level_key() {
        let text = "name: c\nversion: \"1.2.0\"\nchangelog:\n  - version: 0.9.0\n";
        assert_eq!(parse_version(text).as_deref(), Some("1.2.0"));
        assert_eq!(major("1.2.0"), Some(1));
        assert_eq!(major("x"), None);
    }

    #[test]
    /// `CC` wins without a probe; else the first name that runs, in the documented order.
    fn compiler_is_cc_variable_then_first_name_that_runs() {
        let pick = |cc: Option<&str>, present: &[&str]| {
            pick_compiler(cc.map(String::from), |name| present.contains(&name))
        };
        assert_eq!(pick(Some("cl"), &["cc"]).as_deref(), Some("cl"));
        assert_eq!(pick(None, &["clang", "gcc", "cc"]).as_deref(), Some("cc"));
        assert_eq!(pick(None, &["clang", "gcc"]).as_deref(), Some("gcc"));
        assert_eq!(pick(None, &["clang"]).as_deref(), Some("clang"));
        assert_eq!(pick(None, &[]), None);
    }

    #[test]
    /// An unchanged tree gives no findings.
    fn identical_dumps_have_no_findings() {
        assert!(compare(&dump(OLD), &dump(OLD), true).is_empty());
    }

    #[test]
    /// An appended member is a same-major BREAK naming the struct and both offsets.
    fn appended_member_is_a_break() {
        let new = "S|t|24\nM|t|a|0|4\nM|t|b|8|8\nM|t|c|16|8\nS|gone|4\nM|gone|x|0|4\n";
        let f = compare(&dump(OLD), &dump(new), true);
        assert_eq!(f.len(), 2, "{f:?}");
        let added = f.iter().find(|f| f.kind == "member-added").unwrap();
        assert_eq!((added.name.as_str(), added.class), ("t", "BREAK"));
        assert_eq!(added.member.as_deref(), Some("c"));
        assert_eq!(added.new, "offset 16 size 8");
        assert!(f
            .iter()
            .any(|f| f.kind == "size-changed" && f.old == "sizeof 16" && f.new == "sizeof 24"));
    }

    #[test]
    /// A member appended into tail padding keeps sizeof but is still a break.
    fn append_into_tail_padding_is_a_break() {
        let old = "S|t|16\nM|t|a|0|8\nM|t|b|8|4\n";
        let new = "S|t|16\nM|t|a|0|8\nM|t|b|8|4\nM|t|c|12|4\n";
        let f = compare(&dump(old), &dump(new), true);
        assert_eq!(f.len(), 1);
        assert_eq!((f[0].kind, f[0].class), ("member-added", "BREAK"));
    }

    #[test]
    /// Offset and size changes of a member are separate kinds; removal is a break.
    fn member_offset_size_and_removal_are_classified() {
        let new = "S|t|16\nM|t|a|4|4\nS|gone|4\nM|gone|x|0|8\n";
        let f = compare(&dump(OLD), &dump(new), true);
        let mut kinds: Vec<_> = f.iter().map(|f| f.kind).collect();
        kinds.sort_unstable();
        assert_eq!(
            kinds,
            [
                "member-offset-changed",
                "member-removed",
                "member-size-changed"
            ]
        );
        assert!(f.iter().all(|f| f.class == "BREAK"));
    }

    #[test]
    /// A higher major downgrades breaks to ALLOWED-BY-MAJOR.
    fn higher_major_allows_breaks() {
        let new = "S|t|24\nM|t|a|0|4\nM|t|b|8|8\nM|t|c|16|8\nS|gone|4\nM|gone|x|0|4\n";
        let f = compare(&dump(OLD), &dump(new), false);
        assert!(f.iter().all(|f| f.class == "ALLOWED-BY-MAJOR"), "{f:?}");
    }

    #[test]
    /// A removed struct is a break; an added struct is not.
    fn removed_struct_breaks_and_added_struct_does_not() {
        let new = "S|t|16\nM|t|a|0|4\nM|t|b|8|8\nS|fresh|4\nM|fresh|y|0|4\n";
        let f = compare(&dump(OLD), &dump(new), true);
        assert_eq!(f.len(), 2, "{f:?}");
        let removed = f.iter().find(|f| f.name == "gone").unwrap();
        assert_eq!((removed.kind, removed.class), ("struct-removed", "BREAK"));
        let added = f.iter().find(|f| f.name == "fresh").unwrap();
        assert_eq!((added.kind, added.class), ("struct-added", "ADDED"));
        assert!(!added.is_break() && removed.is_break());
    }

    #[test]
    /// Macro values lose comments; an override rewrites each define of the macro only.
    fn config_macros_are_read_and_overridden() {
        let text = "#ifndef PUBNUB_CFG_A\n#define PUBNUB_CFG_A 4 /* slots */\n#endif\n#define PUBNUB_CFG_AB 9\n#define PUBNUB_CFG_FLAG 1\n";
        let m = config_macros(text);
        assert_eq!(m["PUBNUB_CFG_A"], "4");
        assert_eq!(m["PUBNUB_CFG_AB"], "9");
        let out = override_macro(text, "PUBNUB_CFG_A", "2");
        assert_eq!(config_macros(&out)["PUBNUB_CFG_A"], "2");
        assert_eq!(config_macros(&out)["PUBNUB_CFG_AB"], "9");
    }

    #[test]
    /// A dump without the data-model line is rejected.
    fn dump_requires_the_data_model_line() {
        assert!(parse_dump("S|t|4\n").is_err());
    }

    #[test]
    /// Two dumps of one data model are comparable, whichever it is; two of different ones are not.
    fn only_dumps_of_one_data_model_are_compared() {
        let model = |text: &str| parse_dump(text).unwrap().0;
        for (line, shown) in [
            ("E|8|8", "LP64 (sizeof(void *) = 8, sizeof(long) = 8)"),
            ("E|8|4", "LLP64 (sizeof(void *) = 8, sizeof(long) = 4)"),
            ("E|4|4", "ILP32 (sizeof(void *) = 4, sizeof(long) = 4)"),
        ] {
            let common = common_model(model(line), model(line)).unwrap();
            assert_eq!(common.to_string(), shown);
        }
        let refusal = common_model(model("E|8|8"), model("E|8|4"))
            .unwrap_err()
            .to_string();
        assert!(refusal.starts_with("BLOCKED abi-layout: "), "{refusal}");
        assert!(refusal.ends_with("layouts are not comparable"), "{refusal}");
    }

    #[test]
    /// A public header counts whatever the length of its path; a file beside the folder does not.
    fn a_header_with_a_long_path_is_public() {
        let dir = tempfile::tempdir().unwrap();
        let root = harness_core::paths::canonicalize(dir.path()).unwrap();
        let public = root.join("pubnub");
        let long = (0..5).fold(public.clone(), |p, _| p.join("n".repeat(60)));
        fs::create_dir_all(&long).unwrap();
        for file in [public.join("a.h"), long.join("b.h"), root.join("c.h")] {
            fs::write(file, "").unwrap();
        }
        assert!(public_file(&public.join("a.h"), &public));
        assert!(public_file(&long.join("b.h"), &public));
        assert!(!public_file(&root.join("c.h"), &public));
    }
}
