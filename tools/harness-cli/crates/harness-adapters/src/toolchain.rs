//! Read effective CMake/compiler-database metadata without invoking a compiler.
//! Repository policy decides which identities/architectures are required. Missing values remain
//! null; a host architecture is never substituted for an unknown target.
use crate::c_family::Entry;
use harness_core::Result;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

/// Read simple generated CMake set() values; never execute CMake content.
fn assignments(text: &str) -> BTreeMap<String, String> {
    text.lines()
        .filter_map(|line| {
            let body = line.trim().strip_prefix("set(")?.strip_suffix(')')?;
            let (key, value) = body.split_once(' ')?;
            Some((key.into(), value.trim().trim_matches('"').into()))
        })
        .collect()
}

/// Describe the configured build and selected translation units.
///
/// Compiler identity/version comes from CMake's active-version description, not the program name.
/// Explicit -arch/--target arguments override the configured system processor for target reporting.
/// Optimization reports the final recognized optimization switch per entry; absent switches and
/// -O0 count as unoptimized. Raw target/optimization/sanitizer arguments remain available for audit.
///
/// Example: describe(Path::new("build/host"), &entries(root, "build/host")?)?
pub fn describe(build: &Path, entries: &[Entry]) -> Result<Value> {
    let text = fs::read_to_string(build.join("CMakeCache.txt"))?;
    let cache: BTreeMap<_, _> = text
        .lines()
        .filter_map(|line| {
            if line.starts_with(['#', '/']) {
                return None;
            }
            let (key, value) = line.split_once('=')?;
            Some((key.split_once(':')?.0.to_owned(), value.to_owned()))
        })
        .collect();
    let version = ["MAJOR", "MINOR", "PATCH"]
        .iter()
        .map(|part| cache.get(&format!("CMAKE_CACHE_{part}_VERSION")).cloned())
        .collect::<Option<Vec<_>>>()
        .map(|v| v.join("."));
    let dir = version.map(|v| build.join("CMakeFiles").join(v));
    let read = |file: &str| {
        dir.as_ref()
            .and_then(|d| fs::read_to_string(d.join(file)).ok())
            .map(|s| assignments(&s))
            .unwrap_or_default()
    };
    let system = read("CMakeSystem.cmake");
    let compiler = |lang: &str| {
        let values = read(&format!("CMake{lang}Compiler.cmake"));
        json!({"path":cache.get(&format!("CMAKE_{lang}_COMPILER")),
            "id":values.get(&format!("CMAKE_{lang}_COMPILER_ID")),
            "version":values.get(&format!("CMAKE_{lang}_COMPILER_VERSION")),
            "target":cache.get(&format!("CMAKE_{lang}_COMPILER_TARGET")),
            "architecture_id":values.get(&format!("CMAKE_{lang}_COMPILER_ARCHITECTURE_ID"))})
    };
    let mut targets = BTreeSet::new();
    let mut architectures = BTreeSet::new();
    let mut optimization = BTreeMap::<String, usize>::new();
    let mut arguments = BTreeSet::new();
    let mut unoptimized = 0;
    for entry in entries {
        let argv = entry.argv()?;
        let mut opt = None;
        let mut explicit_arch = false;
        for (i, arg) in argv.iter().enumerate() {
            if [
                "-O0", "-O1", "-O2", "-O3", "-Os", "-Oz", "-Og", "-Ofast", "-O", "/Od", "/O1",
                "/O2", "/Ox",
            ]
            .contains(&arg.as_str())
            {
                opt = Some(arg.clone());
                arguments.insert(arg.clone());
            }
            if arg.starts_with("-fsanitize=") || arg.starts_with("-fno-sanitize=") {
                arguments.insert(arg.clone());
            }
            if arg == "-arch" {
                if let Some(value) = argv.get(i + 1) {
                    architectures.insert(value.clone());
                    explicit_arch = true;
                    arguments.insert(format!("-arch {value}"));
                }
            }
            let target = arg
                .strip_prefix("--target=")
                .or_else(|| arg.strip_prefix("-target="))
                .map(str::to_owned)
                .or_else(|| {
                    if arg == "-target" || arg == "--target" {
                        argv.get(i + 1).cloned()
                    } else {
                        None
                    }
                });
            if let Some(target) = target {
                architectures.insert(target.split('-').next().unwrap_or("").to_owned());
                arguments.insert(format!("--target={target}"));
                targets.insert(target);
                explicit_arch = true;
            }
            if arg == "-m32" || arg == "-m64" {
                // Width alone is not enough to infer architecture.
                explicit_arch = true;
                arguments.insert(arg.clone());
            }
        }
        if !explicit_arch {
            if let Some(arch) = cache
                .get("CMAKE_OSX_ARCHITECTURES")
                .filter(|s| !s.is_empty())
                .or_else(|| system.get("CMAKE_SYSTEM_PROCESSOR"))
            {
                architectures.extend(arch.split(';').map(str::to_owned));
            }
        }
        if opt.as_deref().is_none_or(|s| s == "-O0" || s == "/Od") {
            unoptimized += 1;
        }
        *optimization
            .entry(opt.unwrap_or_else(|| "unspecified".into()))
            .or_default() += 1;
    }
    Ok(
        json!({"c":compiler("C"),"cxx":compiler("CXX"),"system":system.get("CMAKE_SYSTEM_NAME"),
        "system_processor":system.get("CMAKE_SYSTEM_PROCESSOR"),"build_type":cache.get("CMAKE_BUILD_TYPE"),
        "target_architectures":architectures,"target_triples":targets,"optimization_entries":optimization,
        "unoptimized_entries":unoptimized,"effective_arguments":arguments,
        "note":"Metadata is not benchmark evidence. Empty/null means unknown. Architectures retain toolchain spelling."}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn active_cmake_version_and_last_optimization_win() {
        let d = tempfile::tempdir().unwrap();
        fs::create_dir_all(d.path().join("CMakeFiles/3.30.0")).unwrap();
        fs::write(d.path().join("CMakeCache.txt"), "CMAKE_CACHE_MAJOR_VERSION:INTERNAL=3\nCMAKE_CACHE_MINOR_VERSION:INTERNAL=30\nCMAKE_CACHE_PATCH_VERSION:INTERNAL=0\nCMAKE_C_COMPILER:FILEPATH=/usr/bin/clang\nCMAKE_BUILD_TYPE:STRING=Debug\n").unwrap();
        fs::write(
            d.path().join("CMakeFiles/3.30.0/CMakeCCompiler.cmake"),
            "set(CMAKE_C_COMPILER_ID \"AppleClang\")\nset(CMAKE_C_COMPILER_VERSION \"16.0\")\n",
        )
        .unwrap();
        let entry = Entry {
            directory: d.path().into(),
            file: d.path().join("a.c"),
            arguments: Some(
                vec!["clang", "-O0", "-O1", "-arch", "arm64", "-fsanitize=thread"]
                    .into_iter()
                    .map(str::to_owned)
                    .collect(),
            ),
            command: None,
        };
        let v = describe(d.path(), std::slice::from_ref(&entry)).unwrap();
        assert_eq!(v["c"]["id"], "AppleClang");
        assert_eq!(v["c"]["version"], "16.0");
        assert_eq!(v["target_architectures"], json!(["arm64"]));
        assert_eq!(v["unoptimized_entries"], 0);
        let mut entry = entry;
        entry.arguments.as_mut().unwrap().push("-O0".into());
        assert_eq!(
            describe(d.path(), &[entry]).unwrap()["unoptimized_entries"],
            1
        );
    }
    #[test]
    fn unknown_metadata_is_not_host_metadata() {
        let d = tempfile::tempdir().unwrap();
        fs::write(d.path().join("CMakeCache.txt"), "").unwrap();
        let entry = Entry {
            directory: d.path().into(),
            file: d.path().join("a.c"),
            arguments: Some(vec!["cc".into()]),
            command: None,
        };
        let v = describe(d.path(), &[entry]).unwrap();
        assert!(v["c"]["id"].is_null());
        assert_eq!(v["target_architectures"], json!([]));
        assert_eq!(v["unoptimized_entries"], 1);
    }
}
