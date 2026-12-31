//! PubNub-specific C/C++ rules, wrapper drift, libclang and SDK tool recipes.
use harness_core::*;
use serde_json::{json, Value};
use std::{collections::BTreeMap, path::Path};
pub mod abi;
pub mod ast;
pub mod checks;
pub mod commit_message;
pub mod commit_selection;
pub mod coverage;
pub mod drift;
pub mod lex;
pub mod process;
pub mod toolchain;
pub use harness_core::junit;

/// The libclang instance for one use (`ast`, `cpp-drift`, `abi-layout`, the tool reports).
///
/// On Windows the first loaded library is kept for the life of the process. Dropping a `Clang`
/// unloads the DLL; with libclang 20 and 21 a process that did so ends with an access violation
/// (`0xc0000005`) after its work is done, so every check that used libclang failed. Elsewhere
/// this is `Clang::new()`, and the library is unloaded with the last `Clang` as before.
pub fn libclang() -> std::result::Result<clang::Clang, String> {
    let clang = clang::Clang::new()?;
    #[cfg(windows)]
    {
        static KEPT: std::sync::Once = std::sync::Once::new();
        KEPT.call_once(|| std::mem::forget(clang_sys::get_library()));
    }
    Ok(clang)
}
pub struct Pubnub;
pub static PUBNUB: Pubnub = Pubnub;
impl extensions::RepositoryAdapter for Pubnub {
    fn name(&self) -> &'static str {
        "pubnub"
    }
    fn help(&self) -> &str {
        "\nPubNub repository extension:\n  check format|lint|cmake-format [--file F ...]\n  check test --build DIR --report FILE [--tests REGEX]\n  check tidy|ast|c99|effective|comment-only|cpp-drift|cpp-tidy\n  check abi-layout [--report FILE] [--fail-on-break] [--current-version V] [--from-task]  (blocking only with --fail-on-break)\n  check coverage --report FILE (--requirement ID=REGEX --build DIR | --lcov ID=FILE | --from-task --build DIR) [--base REF]  (advisory)\n  doctor --tools; doctor --fix [--yes] [--allow-root] [--allow-modified-script] [--with-optional] (explicit SDK package recipe)\n  iterate --profile P --target TARGET --tests REGEX\n  SDK profiles/task kinds/review roles are declared by the repository, not the core.\n"
    }

    fn check(&self, r: &Path, a: &[String], s: &[String]) -> Result<i32> {
        checks::dispatch(r, a, s)
    }
    fn doctor_tools(&self, r: &Path, a: &[String]) -> Result<i32> {
        let has = |f: &str| a.iter().any(|s| s == f);
        toolchain::run(
            r,
            &toolchain::Options {
                fix: has("--fix"),
                yes: has("--yes") || has("-y"),
                allow_root: has("--allow-root"),
                allow_modified_script: has("--allow-modified-script"),
                with_optional: has("--with-optional"),
            },
        )
    }
    fn iterate(&self, r: &Path, c: &Config, a: &[String]) -> Result<i32> {
        harness_adapters::cmake::iterate(r, c, a)
    }
    fn stage_environment(&self) -> BTreeMap<String, String> {
        process::macos_sdk_root()
            .map(|v| BTreeMap::from([("SDKROOT".into(), v.into())]))
            .unwrap_or_default()
    }
    fn configure_environment(&self) -> BTreeMap<String, String> {
        toolchain::configure_environment().0
    }
    fn configure_directories(&self) -> Vec<String> {
        toolchain::configure_environment().1
    }
    fn extra_inputs(&self, r: &Path) -> Vec<String> {
        if r.join("CMakeUserPresets.json").exists() {
            vec!["CMakeUserPresets.json".into()]
        } else {
            vec![]
        }
    }
    fn focused(&self, stage: &Stage, tests: &str) -> Option<Result<Stage>> {
        let argv = &stage.argv;
        if argv.starts_with(&["cargo".into(), "nextest".into(), "run".into()])
            && argv.ends_with(&["--filterset".into(), "none()".into()])
        {
            // Validate before embedding the regex in Nextest's slash-delimited matcher.
            if tests.is_empty() || tests.contains('/') {
                return Some(Err(
                    "Nextest focus requires a nonempty test regex without /".into(),
                ));
            }
            if let Err(error) = regex::Regex::new(tests) {
                return Some(Err(error.into()));
            }
            let mut selected = stage.clone();
            *selected.argv.last_mut().expect("filterset value") = format!("test(/{tests}/)");
            return Some(Ok(selected));
        }
        if stage.argv.get(1).is_some_and(|s| s == "check")
            && stage.argv.get(2).is_some_and(|s| s == "test")
        {
            let mut s = stage.clone();
            for flag in ["--exclude-tests", "--tests"] {
                if let Some(at) = s.argv.iter().position(|a| a == flag) {
                    s.argv.drain(at..(at + 2).min(s.argv.len()));
                }
            }
            s.argv.extend(["--tests".into(), tests.into()]);
            Some(Ok(s))
        } else {
            None
        }
    }
    fn prerequisites(
        &self,
        r: &Path,
        s: &Stage,
        checks: &mut BTreeMap<String, bool>,
        details: &mut BTreeMap<String, Value>,
    ) -> Result<()> {
        if s.argv.get(1).is_some_and(|s| s == "check") {
            match s.argv.get(2).map(String::as_str) {
                Some("tidy" | "cpp-tidy") => {
                    let v = checks::tidy_resolved();
                    checks.insert(
                        format!("clang-tidy major {}", checks::required_tidy_major()),
                        v.as_ref()
                            .is_some_and(|(_, m)| *m == checks::required_tidy_major()),
                    );
                    details.insert(
                        "clang-tidy".into(),
                        v.map(|(p, m)| json!({"path":p,"major":m}))
                            .unwrap_or(json!({"path":null,"major":null})),
                    );
                }
                Some("ast" | "cpp-drift" | "abi-layout") => {
                    checks.insert("libclang runtime".into(), libclang().is_ok());
                }
                Some("test") => {
                    checks.insert("ctest".into(), tool_exists("ctest"));
                }
                Some("cmake-format") => {
                    checks.insert("gersemi".into(), tool_exists("gersemi"));
                }
                Some("format") => {
                    checks.insert(
                        "project format wrapper".into(),
                        r.join("tools/clang-format.sh").is_file(),
                    );
                }
                _ => {}
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use harness_core::extensions::RepositoryAdapter;

    #[test]
    fn nextest_focus_requires_an_opt_in_filter_and_replaces_it() {
        let mut stage: Stage = serde_json::from_value(json!({
            "argv": ["cargo", "nextest", "run", "--filterset", "none()"]
        }))
        .unwrap();
        let selected = PUBNUB.focused(&stage, "^r1$|^r2$").unwrap().unwrap();
        assert_eq!(selected.argv.last().unwrap(), "test(/^r1$|^r2$/)");
        assert!(PUBNUB.focused(&stage, "").unwrap().is_err());
        assert!(PUBNUB.focused(&stage, "a/b").unwrap().is_err());
        assert!(PUBNUB.focused(&stage, "(").unwrap().is_err());

        stage.argv.truncate(3);
        assert!(PUBNUB.focused(&stage, "^r1$").is_none());
    }
}
