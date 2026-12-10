//! PubNub-specific C/C++ rules, wrapper drift, libclang and SDK tool recipes.
use harness_core::*;
use serde_json::{json, Value};
use std::{collections::BTreeMap, path::Path};
pub mod abi;
pub mod ast;
pub mod checks;
pub mod commit_message;
#[path = "../commit_selection.rs"]
pub mod commit_selection;
pub mod coverage;
pub mod drift;
pub mod lex;
pub mod process;
pub mod toolchain;
pub use harness_core::junit;
pub struct Pubnub;
pub static PUBNUB: Pubnub = Pubnub;
impl extensions::RepositoryAdapter for Pubnub {
    fn name(&self) -> &'static str {
        "pubnub"
    }
    fn help(&self) -> &str {
        "\nPubNub repository extension:\n  check format|lint|cmake-format [--file F ...]\n  check test --build DIR --report FILE [--tests REGEX]\n  check tidy|ast|c99|effective|comment-only|cpp-drift|cpp-tidy\n  check abi-layout [--report FILE] [--fail-on-break] [--current-version V]  (report-only)\n  check coverage --report FILE (--requirement ID=REGEX --build DIR | --lcov ID=FILE) [--base REF]  (advisory)\n  doctor --tools; doctor --fix (explicit SDK package recipe)\n  iterate --profile P --target TARGET --tests REGEX\n  SDK profiles/task kinds/review roles are declared by the repository, not the core.\n"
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
                    checks.insert("libclang runtime".into(), clang::Clang::new().is_ok());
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
