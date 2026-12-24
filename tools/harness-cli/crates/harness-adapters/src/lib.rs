//! Typed, inspectable operation plans for C, Objective-C, Rust, Ruby and Python.
//! Planning never executes or installs tools. Repository policy selects frameworks and paths.
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};
pub mod coverage;
pub mod reports;
pub mod warnings;

/// A strict language operation. Options are checked against the operation's advertised schema.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub adapter: String,
    pub operation: String,
    #[serde(default)]
    pub options: BTreeMap<String, Value>,
}
/// One process step. Report parsing is mandatory for test steps, even after exit zero.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandSpec {
    pub id: String,
    pub argv: Vec<String>,
    pub report: Option<ReportSpec>,
    pub platform: Option<String>,
    /// Step fails when it prints anything: for check tools that exit 0 while listing drift (gofmt -l).
    #[serde(default)]
    pub fail_on_stdout: bool,
    /// Repository-relative working directory for the step (for example a Dart package); repository root when absent.
    #[serde(default)]
    pub cwd: Option<String>,
    /// Build-warning gate evaluated by the executor after this step passes (C# lint).
    #[serde(default)]
    pub warning_gate: Option<WarningGate>,
    /// Go build overlay the executor writes into the run directory before this step.
    #[serde(default)]
    pub overlay: Option<Overlay>,
}
/// Go build overlay (`go vet -overlay`): each listed file is replaced by an empty file.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Overlay {
    /// File name inside the run directory; the step reads it as `{run}/FILE`.
    pub file: String,
    /// Absolute paths of files the overlay blanks.
    pub replace: Vec<String>,
}
/// Warning gate inputs mirroring pubnub/c-sharp CI: base ref, critical IDs, project files and logs.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WarningGate {
    pub base: String,
    pub critical: Vec<String>,
    pub projects: Vec<String>,
    /// Log file names inside the run directory.
    pub logs: Vec<String>,
}
/// Report path is relative to a fresh operation run, or `stdout`/`stderr` for native text formats.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportSpec {
    pub format: String,
    pub path: String,
}

/// Explain an advertised native option without changing validation or command planning.
fn option_description(adapter: &str, key: &str) -> &'static str {
    match key {
        "build" => "CMake build directory for configuration, compilation or analysis.",
        "preset" => "CMake configure preset name.",
        "args" => "Additional CMake -D definitions; arbitrary command switches are rejected.",
        "target" => match adapter {
            "rust" => "Cargo target triple passed through --target.",
            _ => "CMake build target name; omit to use the native default.",
        },
        "locked" => "Cargo lock mode: \"true\" (default) passes --locked, \"false\" omits it.",
        "no_default_features" => {
            "\"true\" passes --no-default-features; \"false\" or omit keeps defaults."
        }
        "test" => "Cargo test target name passed through --test.",
        "analyzer" => "Analyzer: \"scan-build\" (default) or \"xcodebuild\" (xcodebuild analyze).",
        "files" => "Explicit source or test file paths for this operation.",
        "paths" => "Explicit files or directories passed to the selected native tool.",
        "destination" => "Xcode destination specifier passed to xcodebuild.",
        "project" if adapter == "csharp" => "Project or solution file passed to dotnet build and dotnet test.",
        "project" if adapter == "kotlin" => "Gradle project directory passed through -p.",
        "project" if adapter == "dart" => "Package directory the command runs in; paths are relative to it.",
        "project" if adapter == "javascript" => "TypeScript project file passed to tsc -p; default tsconfig.json.",
        "flutter" => "\"true\" runs flutter test --machine for Flutter packages; default dart test.",
        "mocha_config" => "Repository-local Mocha config file passed to mocha --config (for example the live endpoints tier).",
        "profile" if adapter == "ruby" => "cucumber.yml profile: mock (local mock server, default) or prod (live services).",
        "profile" => "dart_test.yaml preset passed to dart run test -P (for example unit or integration).",
        "karma_config" =>"Repository-local Karma config file passed to karma start.",
        "project" => "Xcode project path; select project or workspace as appropriate.",
        "workspace" => "Xcode workspace path; select workspace or project as appropriate.",
        "scheme" => "Xcode scheme to build, test or analyze.",
        "features" if matches!(adapter, "ruby" | "kotlin") => "sdk-specifications feature directory: the cucumber path (Ruby) or -Dcucumber.features (Kotlin). May be outside the repository.",
        "features" => "Cargo feature selection passed through --features.",
        "manifest" => "Cargo.toml path passed through --manifest-path.",
        "package" => "Cargo package selection passed through -p.",
        "start" => "Directory where unittest discovery begins.",
        "pattern" => "Filename pattern for unittest discovery.",
        "ignore" => "Repository-local path excluded from pytest collection through --ignore.",
        "config" if adapter == "csharp" => "Repository-local critical-warnings.json: project list and critical warning IDs, as in the pubnub/c-sharp CI gate.",
        "config" => "Repository-local config file passed through --config.",
        "base" if adapter == "php" => "Git ref; lint only PHP files committed between it and HEAD, as the pubnub/php CI does.",
        "base" => "Git ref whose merge base with HEAD defines changed lines; default origin/master.",
        "configuration" => "Build configuration passed through -c; default Release.",
        "results" => {
            "Repository-local JUnit XML directory written by the test tool."
        }
        "packages" => "Go package patterns passed to go build, go test or go vet; default ./...",
        "package_path" => "Repository-local Swift package directory passed through --package-path.",
        "filter" => match adapter {
            "c" => "CTest test-name regular expression passed through -R.",
            "objective-c" => {
                "Xcode test selector (-only-testing) or SwiftPM test filter (--filter)."
            }
            "rust" => "Cargo test name filter.",
            "ruby" => "RSpec example filter passed through --example.",
            "python" => "pytest selection expression passed through -k.",
            "go" => "Go test name regular expression passed through -run.",
            "dart" => "Dart test name regular expression passed through --name.",
            "php" => "PHPUnit test name filter passed through --filter.",
            "javascript" => "Mocha test title pattern passed through --grep.",
            "csharp" => "Test filter expression passed through dotnet test --filter.",
            _ => unreachable!("registered filter adapter"),
        },
        _ => unreachable!("registered option"),
    }
}

/// Machine-readable discovery uses the same registry as validation and planning.
pub fn capabilities() -> Value {
    let entries:Vec<_>=registry().into_iter().map(|(a,o,required,optional)| {
        let properties:serde_json::Map<String,Value>=required.iter().chain(optional.iter()).map(|k|{
            let kind=if ["files","paths","args","packages"].contains(k){"array"}else{"string"};
            let item = match *k { "args" => "One argument token.", "packages" => "One Go package pattern.", "projects" => "One repository-local project file.", _ => "One repository-local path." };
            ((*k).into(),if kind=="array" {json!({"type":"array","description":option_description(a,k),"items":{"type":"string","description":item},"minItems":1})}else{json!({"type":"string","minLength":1,"description":option_description(a,k)})})
        }).collect();
        json!({"adapter":a,"operation":o,"options_schema":{"type":"object","description":format!("Options for the {a} {o} operation."),"properties":properties,"required":required,"additionalProperties":false},"mutates_source":false,"platform":if a=="objective-c" && o!="format" {"macos"} else {"any"},"requirements":requirements(a,o)})
    }).collect();
    json!({"protocol_version":1,"operations":entries,"discovery":"capabilities; plan validates a request without execution","evidence":"verify records profile evidence; an operation alone is not task completion","installs_tools":false})
}
/// Repository prerequisites an operation depends on. Shown by `capabilities` and by `init`
/// notices; `plan` and `run` do not enforce them.
pub fn requirements(adapter: &str, operation: &str) -> &'static [&'static str] {
    match (adapter, operation) {
        ("objective-c", "build" | "test" | "analyze") => &[
            "Requires macOS and Xcode; the xcresult summary parser needs Xcode 16+.",
        ],
        ("objective-c", "lint-swiftlint" | "format-swift") => {
            &["swiftlint and swift-format must be on PATH; map them with adapter_tools if needed."]
        }
        ("objective-c", "test-spm") => &[
            "Requires the Swift toolchain. Runs swift test directly; CI runs Swift tests through fastlane.",
        ],
        ("ruby", "format") => &["Checks RuboCop Layout cops only; it is not a separate formatter."],
        ("python", "test-pytest" | "test-unittest" | "typecheck" | "lint" | "format") => &[
            "python3 may point at a project virtualenv; dependencies must already be installed.",
        ],
        ("go", "test") => &[
            "-count=1 disables the test cache; packages without tests produce no events and block.",
        ],
        ("go", "format") => &["gofmt -l exits 0 when it lists files; any listed file fails the step."],
        ("dart", "test") => &[
            "flutter: true needs the Flutter SDK on PATH; its version must accept the pubspec SDK constraint.",
            "Set project when the package is not at the repository root.",
        ],
        ("dart", "lint" | "format") => &["Set project when the package is not at the repository root."],
        ("php", "test") => &[
            "paths is required; without a test path PHPUnit runs only a repository phpunit.xml.",
            "Tools are argv[0] names on PATH; map a name through adapter_tools only when PATH has it under another name.",
        ],
        ("php", "lint" | "analyze") => {
            &["Tools are argv[0] names on PATH; map a name through adapter_tools only when PATH has it under another name."]
        }
        ("javascript", "test") => &[
            "Live mocha_config groups need build first and the env that config expects (for example TSX_TSCONFIG_PATH and LIVE_GROUP).",
        ],
        ("javascript", "lint") => &[
            "Without paths, the CI glob src/**/* is passed; config is repository-specific and set in policy.",
        ],
        ("javascript", "test-web") => &[
            "karma-junit-reporter 2.x must be in devDependencies.",
            "Karma reporters must include 'junit' with junitReporter outputDir '../build/karma-junit' (relative to the config file folder) and useBrowserName false.",
        ],
        ("csharp", "test" | "build") => {
            &["dotnet must be on PATH; put the wanted SDK first on PATH, or map dotnet by name with adapter_tools."]
        }
        ("csharp", "lint") => &[
            "Builds are report-only; the gate fails only on critical IDs on lines changed since base.",
            "base needs full git history (fetch-depth 0 in CI); a missing merge base blocks the gate.",
        ],
        ("ruby", "cucumber") => &[
            "profile mock needs the sdk-specifications mock server on localhost:8090 (npx tomato); prod needs live keys.",
            "features is the sdk-specifications feature directory; it may be outside the repository.",
        ],
        ("kotlin", "cucumber") => &[
            "profile mock needs env serverMock=true and serverHostPort=localhost:8090 with the mock server running.",
            "features is passed to -Dcucumber.features, relative to the Gradle module or absolute.",
        ],
        ("kotlin", "test") => &[
            "Gradle test task must write JUnit XML to results; --rerun forces it. Empty or missing XML blocks.",
        ],
        _ => &[],
    }
}
/// Requirement notes for one language, prefixed with the operation name, for `init` output.
pub fn notices(language: &str) -> Vec<String> {
    registry()
        .into_iter()
        .filter(|(a, _, _, _)| *a == language)
        .flat_map(|(a, o, _, _)| {
            requirements(a, o)
                .iter()
                .map(move |note| format!("{o}: {note}"))
        })
        .collect()
}
type Definition = (
    &'static str,
    &'static str,
    Vec<&'static str>,
    Vec<&'static str>,
);
fn registry() -> Vec<Definition> {
    vec![
        ("c", "configure", vec!["build"], vec!["preset", "args"]),
        ("c", "build", vec!["build"], vec!["target"]),
        ("c", "test", vec!["build"], vec!["filter"]),
        ("c", "format", vec!["files"], vec![]),
        ("c", "lint", vec!["build", "files"], vec![]),
        ("c", "analyze", vec!["build"], vec![]),
        (
            "objective-c",
            "build",
            vec!["scheme", "destination"],
            vec!["project", "workspace"],
        ),
        (
            "objective-c",
            "test",
            vec!["scheme", "destination"],
            vec!["project", "workspace", "filter"],
        ),
        (
            "objective-c",
            "analyze",
            vec!["scheme", "destination"],
            vec!["project", "workspace", "analyzer"],
        ),
        ("objective-c", "format", vec!["files"], vec![]),
        ("objective-c", "lint-swiftlint", vec![], vec!["paths"]),
        ("objective-c", "format-swift", vec![], vec!["paths"]),
        (
            "objective-c",
            "test-spm",
            vec![],
            vec!["package_path", "filter"],
        ),
        (
            "rust",
            "build",
            vec![],
            vec![
                "manifest",
                "package",
                "features",
                "locked",
                "no_default_features",
                "target",
                "test",
            ],
        ),
        (
            "rust",
            "test",
            vec![],
            vec![
                "manifest",
                "package",
                "features",
                "filter",
                "locked",
                "no_default_features",
                "target",
                "test",
            ],
        ),
        (
            "rust",
            "lint",
            vec![],
            vec![
                "manifest",
                "package",
                "features",
                "locked",
                "no_default_features",
                "target",
                "test",
            ],
        ),
        ("rust", "format", vec![], vec!["manifest"]),
        ("ruby", "test-rspec", vec!["paths"], vec!["filter"]),
        ("ruby", "test-minitest", vec!["files"], vec![]),
        ("ruby", "lint", vec![], vec!["paths"]),
        ("ruby", "cucumber", vec!["features"], vec!["profile"]),
        ("ruby", "format", vec!["paths"], vec![]),
        (
            "python",
            "test-pytest",
            vec!["paths"],
            vec!["filter", "ignore"],
        ),
        ("python", "test-unittest", vec!["start"], vec!["pattern"]),
        ("python", "lint", vec![], vec!["paths"]),
        ("python", "format", vec!["paths"], vec![]),
        ("python", "typecheck", vec!["paths"], vec![]),
        ("go", "test", vec![], vec!["packages", "filter"]),
        ("go", "lint", vec![], vec!["packages"]),
        ("go", "build", vec![], vec!["packages"]),
        ("go", "format", vec![], vec!["paths"]),
        (
            "dart",
            "test",
            vec![],
            vec!["paths", "filter", "flutter", "profile", "project"],
        ),
        ("dart", "lint", vec![], vec!["paths", "project"]),
        ("dart", "format", vec!["paths"], vec!["project"]),
        ("php", "test", vec!["paths"], vec!["filter"]),
        ("php", "lint", vec![], vec!["paths", "base"]),
        ("php", "analyze", vec!["paths"], vec![]),
        (
            "javascript",
            "test",
            vec![],
            vec!["paths", "filter", "mocha_config"],
        ),
        ("javascript", "build", vec![], vec!["project"]),
        ("javascript", "analyze", vec![], vec!["project"]),
        ("javascript", "format", vec!["paths"], vec![]),
        (
            "javascript",
            "test-web",
            vec!["karma_config", "results"],
            vec![],
        ),
        ("csharp", "test", vec!["project"], vec!["filter"]),
        ("csharp", "build", vec!["project"], vec!["configuration"]),
        ("csharp", "lint", vec!["config"], vec!["base"]),
        ("kotlin", "test", vec![], vec!["project", "results"]),
        ("kotlin", "lint", vec![], vec!["project"]),
        ("kotlin", "build", vec![], vec!["project"]),
        ("kotlin", "format", vec![], vec!["project"]),
        ("kotlin", "analyze", vec![], vec!["project"]),
        ("kotlin", "cucumber", vec!["features", "project"], vec![]),
        ("javascript", "lint", vec![], vec!["paths", "config"]),
    ]
}
fn string(r: &Request, k: &str) -> Result<String, String> {
    r.options
        .get(k)
        .and_then(Value::as_str)
        .filter(|x| !x.is_empty() && !x.contains('\0'))
        .map(str::to_string)
        .ok_or_else(|| format!("{k} must be a nonempty string"))
}
fn opt(r: &Request, k: &str) -> Option<String> {
    r.options.get(k).and_then(Value::as_str).map(str::to_string)
}
/// Boolean option spelled "true" or "false"; absent uses `default`.
fn switch(r: &Request, k: &str, default: bool) -> Result<bool, String> {
    match opt(r, k).as_deref() {
        None => Ok(default),
        Some("true") => Ok(true),
        Some("false") => Ok(false),
        Some(_) => Err(format!("{k} must be \"true\" or \"false\"")),
    }
}
fn list(r: &Request, k: &str) -> Result<Vec<String>, String> {
    let v = r
        .options
        .get(k)
        .and_then(Value::as_array)
        .ok_or_else(|| format!("{k} must be an array"))?;
    if v.is_empty() {
        return Err(format!("{k} cannot be empty"));
    }
    v.iter()
        .map(|s| {
            s.as_str()
                .filter(|s| !s.is_empty() && !s.contains('\0'))
                .map(str::to_string)
                .ok_or_else(|| format!("invalid {k} element"))
        })
        .collect()
}
fn step(id: &str, argv: Vec<String>, format: Option<(&str, &str)>, mac: bool) -> CommandSpec {
    CommandSpec {
        id: id.into(),
        argv,
        report: format.map(|(f, p)| ReportSpec {
            format: f.into(),
            path: p.into(),
        }),
        platform: mac.then(|| "macos".into()),
        fail_on_stdout: false,
        cwd: None,
        warning_gate: None,
        overlay: None,
    }
}
/// Check step whose any output is a failure (see `CommandSpec::fail_on_stdout`).
fn check_step(id: &str, argv: Vec<String>) -> CommandSpec {
    CommandSpec {
        fail_on_stdout: true,
        ..step(id, argv, None, false)
    }
}
fn words(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}
/// PHP files committed between `base` and HEAD, selected as pubnub/php CI does (`--diff-filter=d`).
fn php_changed_since(root: &Path, base: &str) -> Result<Vec<String>, String> {
    if base.is_empty() || base.starts_with('-') || base.contains('\0') {
        return Err("base must be a git ref".into());
    }
    let out = std::process::Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["diff", "--name-only", "--diff-filter=d", base, "HEAD", "--"])
        .output()
        .map_err(|e| format!("git unavailable: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git diff against {base} failed; fetch it or pass paths"
        ));
    }
    let mut files = vec![];
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        if line.ends_with(".php") {
            harness_core::identity::local(root, line)?;
            files.push(line.to_string());
        }
    }
    Ok(files)
}
/// Project (path, configuration) pairs and critical IDs from critical-warnings.json.
type CsharpWarningConfig = (Vec<(String, String)>, Vec<String>);

fn csharp_warning_config(root: &Path, config: &str) -> Result<CsharpWarningConfig, String> {
    let path = harness_core::identity::local(root, config)?;
    let text = fs::read_to_string(&path)
        .map_err(|e| format!("critical-warnings config unreadable: {e}"))?;
    let value: Value = serde_json::from_str(&text)
        .map_err(|e| format!("critical-warnings config invalid: {e}"))?;
    let projects = value["projects"]
        .as_array()
        .filter(|a| !a.is_empty())
        .ok_or("critical-warnings config needs a nonempty projects array")?
        .iter()
        .map(|p| {
            let path = p["path"]
                .as_str()
                .ok_or("project entry needs path")?
                .to_string();
            harness_core::identity::local(root, &path)?;
            let configuration = p["configuration"].as_str().unwrap_or("Release").to_string();
            Ok((path, configuration))
        })
        .collect::<Result<Vec<_>, String>>()?;
    let mut critical = vec![];
    for id in value["critical"]
        .as_object()
        .ok_or("critical-warnings config needs a critical object")?
        .keys()
    {
        let digits = ["CS", "NU", "MSB"].iter().find_map(|p| id.strip_prefix(p));
        if !digits.is_some_and(|d| d.len() == 4 && d.chars().all(|c| c.is_ascii_digit())) {
            return Err(format!("critical warning id must look like CS0108: {id}"));
        }
        critical.push(id.clone());
    }
    Ok((projects, critical))
}
/// Validate and expand an operation to direct argv. No shell concatenation or implicit package install.
/// `{root}`, `{run}` and `{jobs}` are resolved only by the shared executor.
pub fn plan(root: &Path, r: &Request) -> Result<Vec<CommandSpec>, String> {
    let (_, _, required, optional) = registry()
        .into_iter()
        .find(|(a, o, _, _)| *a == r.adapter && *o == r.operation)
        .ok_or("unknown adapter operation; use capabilities")?;
    let allowed: BTreeSet<_> = required.iter().chain(optional.iter()).copied().collect();
    for key in r.options.keys() {
        if !allowed.contains(key.as_str()) {
            return Err(format!("unsupported option {key}"));
        }
    }
    for key in &required {
        if !r.options.contains_key(*key) {
            return Err(format!("required option: {key}"));
        }
    }
    for key in r.options.keys() {
        if ["files", "paths", "args", "packages", "projects"].contains(&key.as_str()) {
            list(r, key)?;
        } else {
            string(r, key)?;
        }
    }
    for key in [
        "build",
        "manifest",
        "project",
        "workspace",
        "start",
        "package_path",
        "config",
        "mocha_config",
    ] {
        if let Some(s) = opt(r, key) {
            harness_core::identity::local(root, &s)?;
        }
    }
    for key in ["files", "paths", "projects"] {
        if r.options.contains_key(key) {
            for s in list(r, key)? {
                if s.starts_with('-') {
                    return Err("file selection must not start with a dash".into());
                }
                harness_core::identity::local(root, &s)?;
            }
        }
    }
    if let Some(filter) = opt(r, "filter") {
        if filter.starts_with('-') {
            return Err("filter must not begin with '-'".into());
        }
    }
    let mut out = vec![];
    match (r.adapter.as_str(), r.operation.as_str()) {
        ("c", "configure") => {
            let mut a = words(&[
                "cmake",
                "-S",
                "{root}",
                "-B",
                &string(r, "build")?,
                "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON",
            ]);
            if let Some(p) = opt(r, "preset") {
                a.extend(words(&["--preset", &p]));
            }
            if r.options.contains_key("args") {
                for arg in list(r, "args")? {
                    if !arg.starts_with("-D") || arg.contains("{run}") {
                        return Err("configure args allow only explicit -D definitions".into());
                    }
                    a.push(arg);
                }
            }
            out.push(step("configure", a, None, false));
        }
        ("c", "build") => {
            let mut a = words(&[
                "cmake",
                "--build",
                &string(r, "build")?,
                "--parallel",
                "{jobs}",
            ]);
            if let Some(t) = opt(r, "target") {
                if t.starts_with('-') {
                    return Err("invalid target".into());
                }
                a.extend(words(&["--target", &t]));
            }
            out.push(step("build", a, None, false));
        }
        ("c", "test") => {
            let mut a = words(&[
                "ctest",
                "--test-dir",
                &string(r, "build")?,
                "--output-on-failure",
                "--no-tests=error",
                "--output-junit",
                "{run}/tests.xml",
                "--parallel",
                "{jobs}",
            ]);
            if let Some(f) = opt(r, "filter") {
                a.extend(words(&["-R", &f]));
            }
            out.push(step("test", a, Some(("junit", "tests.xml")), false));
        }
        ("c" | "objective-c", "format") => {
            let mut a = words(&["clang-format", "--dry-run", "--Werror"]);
            a.extend(list(r, "files")?);
            out.push(step("format", a, None, false));
        }
        ("c", "lint") => {
            let b = string(r, "build")?;
            for (i, f) in list(r, "files")?.into_iter().enumerate() {
                out.push(step(
                    &format!("lint-{i}"),
                    words(&["clang-tidy", "--warnings-as-errors=*", "-p", &b, &f]),
                    None,
                    false,
                ));
            }
        }
        ("c", "analyze") => out.push(step(
            "analyze",
            words(&[
                "cppcheck",
                "--enable=warning,performance,portability",
                "--error-exitcode=1",
                &format!("--project={}/compile_commands.json", string(r, "build")?),
            ]),
            None,
            false,
        )),
        ("go", "build") => {
            let mut a = words(&["go", "build"]);
            a.extend(go_packages(r)?);
            out.push(step("build", a, None, false));
        }
        ("go", "format") => {
            // gofmt -l exits 0 even when it lists files, so any printed line fails the step.
            let mut a = words(&["gofmt", "-l"]);
            if r.options.contains_key("paths") {
                a.extend(list(r, "paths")?);
            } else {
                a.push(".".into());
            }
            out.push(check_step("format", a));
        }
        ("go", "test") => {
            // -count=1 disables the test cache: a cached package would replay without new evidence.
            let mut a = words(&["go", "test", "-json", "-count=1"]);
            if let Some(f) = opt(r, "filter") {
                a.extend(words(&["-run", &f]));
            }
            a.extend(go_packages(r)?);
            out.push(step("test", a, Some(("go-test-json", "stdout")), false));
        }
        ("go", "lint") => {
            // Mirrors pubnub/go run-vet.yml: vet library packages (no examples/ or tests/) with every
            // _test.go blanked through -overlay. Explicit `packages` replace the CI package selection.
            let (ci_packages, test_files) = go_tree(root)?;
            let packages = if r.options.contains_key("packages") {
                go_packages(r)?
            } else {
                ci_packages
            };
            if packages.is_empty() {
                return Err("no Go library packages outside examples and tests".into());
            }
            let mut a = words(&["go", "vet", "-overlay", "{run}/go-vet-overlay.json"]);
            a.extend(packages);
            let mut s = step("lint", a, None, false);
            s.overlay = Some(Overlay {
                file: "go-vet-overlay.json".into(),
                replace: test_files,
            });
            out.push(s);
        }
        ("dart", "test") => {
            // Flutter packages: flutter test --machine emits the same testDone/done events.
            // `profile` selects a dart_test.yaml preset: dart run test -P PROFILE.
            let flutter = switch(r, "flutter", false)?;
            let mut a = if flutter {
                words(&["flutter", "test", "--machine"])
            } else if let Some(p) = opt(r, "profile") {
                words(&["dart", "run", "test", "-P", &p, "--reporter", "json"])
            } else {
                words(&["dart", "test", "--reporter", "json"])
            };
            if let Some(f) = opt(r, "filter") {
                a.extend(words(&["--name", &f]));
            }
            if r.options.contains_key("paths") {
                a.extend(list(r, "paths")?);
            }
            out.push(in_project(
                step("test", a, Some(("dart-json", "stdout")), false),
                r,
            ));
        }
        ("dart", "lint") => {
            let mut a = words(&["dart", "analyze", "--fatal-warnings"]);
            if r.options.contains_key("paths") {
                a.extend(list(r, "paths")?);
            }
            out.push(in_project(step("lint", a, None, false), r));
        }
        ("dart", "format") => {
            // Exit code 1 when files would change; `-o none` writes nothing.
            let mut a = words(&["dart", "format", "-o", "none", "--set-exit-if-changed"]);
            a.extend(list(r, "paths")?);
            out.push(in_project(step("format", a, None, false), r));
        }
        ("php", "test") => {
            // Tools resolve as argv[0] names on PATH; adapter_tools maps a name only to another PATH name.
            let mut a = words(&["phpunit", "--log-junit", "{run}/tests.xml"]);
            if let Some(f) = opt(r, "filter") {
                a.extend(words(&["--filter", &f]));
            }
            a.extend(list(r, "paths")?);
            out.push(step("test", a, Some(("junit", "tests.xml")), false));
        }
        ("php", "lint") => {
            let targets = match (opt(r, "base"), r.options.contains_key("paths")) {
                (Some(base), false) => php_changed_since(root, &base)?,
                (None, true) => list(r, "paths")?,
                (None, false) => return Err("php lint requires paths or base".into()),
                (Some(_), true) => return Err("php lint takes paths or base, not both".into()),
            };
            // No changed PHP files means no step: nothing to lint, as CI's xargs --no-run-if-empty.
            if !targets.is_empty() {
                let mut a = words(&["phpcs", "--standard=PSR12"]);
                a.extend(targets);
                out.push(step("lint", a, None, false));
            }
        }
        ("php", "analyze") => {
            // CI runs phpstan with --memory-limit 512M; the default 128M exhausts on this codebase.
            let mut a = words(&[
                "phpstan",
                "analyse",
                "--no-progress",
                "--memory-limit",
                "512M",
            ]);
            a.extend(list(r, "paths")?);
            out.push(step("analyze", a, None, false));
        }
        ("javascript", "test") => {
            // Mocha reads the repository .mocharc (tsx loader, test globs, live tests excluded).
            // `mocha_config` selects another repository config (for example the live endpoints tier).
            let mut a = words(&["mocha", "--reporter", "json"]);
            if let Some(c) = opt(r, "mocha_config") {
                a.extend(words(&["--config", &c]));
            }
            if let Some(f) = opt(r, "filter") {
                a.extend(words(&["--grep", &f]));
            }
            if r.options.contains_key("paths") {
                a.extend(list(r, "paths")?);
            }
            out.push(step("test", a, Some(("mocha-json", "stdout")), false));
        }
        ("javascript", "build") => {
            let mut a = words(&["tsc"]);
            a.extend(words(&[
                "-p",
                &opt(r, "project").unwrap_or_else(|| "tsconfig.json".into()),
            ]));
            out.push(step("build", a, None, false));
        }
        ("javascript", "analyze") => {
            // tsc --noEmit is the repository static type check (CI "typecheck").
            let mut a = words(&["tsc"]);
            a.extend(words(&[
                "-p",
                &opt(r, "project").unwrap_or_else(|| "tsconfig.json".into()),
                "--noEmit",
            ]));
            out.push(step("analyze", a, None, false));
        }
        ("javascript", "format") => {
            let mut a = words(&["prettier", "--check"]);
            a.extend(list(r, "paths")?);
            out.push(step("format", a, None, false));
        }
        ("javascript", "test-web") => {
            // Karma needs a JUnit reporter configured in the repository; the results directory must match its outputDir.
            let mut a = words(&["karma", "start"]);
            a.push(string(r, "karma_config")?);
            a.extend(words(&["--reporters", "junit"]));
            let results = string(r, "results")?;
            harness_core::identity::local(root, &results)?;
            out.push(step(
                "test",
                a,
                Some(("repo-junit-directory", results.as_str())),
                false,
            ));
        }
        ("javascript", "lint") => {
            let mut a = words(&["eslint"]);
            if let Some(c) = opt(r, "config") {
                a.extend(words(&["--config", &c]));
            }
            // Default matches the CI glob src/**/*; explicit files are linted whatever their extension.
            if r.options.contains_key("paths") {
                a.extend(list(r, "paths")?);
            } else {
                a.push("src/**/*".into());
            }
            out.push(step("lint", a, None, false));
        }
        ("csharp", "build") => {
            let mut a = words(&["dotnet", "build"]);
            a.push(string(r, "project")?);
            let configuration = opt(r, "configuration").unwrap_or_else(|| "Release".into());
            a.push("-c".into());
            a.push(configuration);
            out.push(step("build", a, None, false));
        }
        ("csharp", "lint") => {
            // Mirrors pubnub/c-sharp CI: report-only builds with MSBuild warning logs, then the gate.
            let (projects, critical) = csharp_warning_config(root, &string(r, "config")?)?;
            let base = opt(r, "base").unwrap_or_else(|| "origin/master".into());
            let mut logs = vec![];
            for (i, (project, configuration)) in projects.iter().enumerate() {
                let name = format!("lint-{i}.warnings.log");
                let a = vec![
                    "dotnet".into(),
                    "build".into(),
                    project.clone(),
                    "-c".into(),
                    configuration.clone(),
                    "--no-incremental".into(),
                    "-nologo".into(),
                    "-clp:ErrorsOnly".into(),
                    format!("-flp:logfile={{run}}/{name};warningsonly;verbosity=quiet"),
                ];
                logs.push(name);
                out.push(step(&format!("lint-{i}"), a, None, false));
            }
            let gate = WarningGate {
                base,
                critical,
                projects: projects.iter().map(|(p, _)| p.clone()).collect(),
                logs,
            };
            if let Some(last) = out.last_mut() {
                last.warning_gate = Some(gate);
            }
        }
        ("csharp", "test") => {
            // TRX goes to a fixed file name in the run directory, so the report can be read back.
            let mut a = words(&["dotnet", "test"]);
            a.push(string(r, "project")?);
            a.extend(words(&[
                "--results-directory",
                "{run}",
                "--logger",
                "trx;LogFileName=tests.trx",
            ]));
            if let Some(f) = opt(r, "filter") {
                a.extend(words(&["--filter", &f]));
            }
            out.push(step("test", a, Some(("trx", "tests.trx")), false));
        }
        ("kotlin", "cucumber") => {
            // CI runs `./gradlew cucumber --tests RunMainCucumberTest -Dcucumber.features=...`.
            let mut a = words(&["./gradlew"]);
            let project = string(r, "project")?;
            a.extend(words(&["-p"]));
            a.push(project.clone());
            a.extend(words(&["cucumber", "--tests", "RunMainCucumberTest"]));
            a.push(format!("-Dcucumber.features={}", string(r, "features")?));
            a.push("-i".into());
            let results = format!("{project}/build/test-results/cucumber");
            out.push(step(
                "cucumber",
                a,
                Some(("repo-junit-directory", &results)),
                false,
            ));
        }
        ("kotlin", "test") => {
            // --rerun: an up-to-date test task writes no new XML and would leave stale results behind.
            let mut a = words(&["./gradlew"]);
            let project = opt(r, "project");
            if let Some(p) = &project {
                a.extend(words(&["-p", p]));
            }
            a.extend(words(&["test", "--rerun"]));
            let results = match opt(r, "results") {
                Some(results) => results,
                None => match &project {
                    Some(p) => format!("{p}/build/test-results/test"),
                    None => "build/test-results/test".into(),
                },
            };
            harness_core::identity::local(root, &results)?;
            out.push(step(
                "test",
                a,
                Some(("repo-junit-directory", results.as_str())),
                false,
            ));
        }
        ("kotlin", "build") => {
            let mut a = words(&["./gradlew"]);
            if let Some(p) = opt(r, "project") {
                a.extend(words(&["-p", &p]));
            }
            a.push("assemble".into());
            out.push(step("build", a, None, false));
        }
        ("kotlin", "format") => {
            let mut a = words(&["./gradlew"]);
            if let Some(p) = opt(r, "project") {
                a.extend(words(&["-p", &p]));
            }
            a.push("ktlintCheck".into());
            out.push(step("format", a, None, false));
        }
        ("kotlin", "analyze") => {
            let mut a = words(&["./gradlew"]);
            if let Some(p) = opt(r, "project") {
                a.extend(words(&["-p", &p]));
            }
            a.extend(words(&[
                "detekt",
                "checkstyleMain",
                "spotbugsMain",
                "--continue",
            ]));
            out.push(step("analyze", a, None, false));
        }
        ("kotlin", "lint") => {
            // Same task set as pubnub/kotlin run-validations.yml; --continue reports every failing task.
            let mut a = words(&["./gradlew"]);
            if let Some(p) = opt(r, "project") {
                a.extend(words(&["-p", &p]));
            }
            a.extend(words(&[
                "ktlintCheck",
                "detekt",
                "checkstyleMain",
                "spotbugsMain",
                "--continue",
            ]));
            out.push(step("lint", a, None, false));
        }
        ("objective-c", "lint-swiftlint") => {
            let mut a = words(&["swiftlint", "lint", "--strict", "--quiet"]);
            if r.options.contains_key("paths") {
                a.extend(list(r, "paths")?);
            }
            out.push(step("lint", a, None, true));
        }
        ("objective-c", "format-swift") => {
            // Lint mode only: the operation never rewrites sources.
            let mut a = words(&["swift-format", "lint", "--strict", "--recursive"]);
            if r.options.contains_key("paths") {
                a.extend(list(r, "paths")?);
            }
            out.push(step("format", a, None, true));
        }
        ("objective-c", "test-spm") => {
            let mut a = words(&["swift", "test"]);
            if let Some(p) = opt(r, "package_path") {
                a.extend(words(&["--package-path", &p]));
            }
            if let Some(f) = opt(r, "filter") {
                a.extend(words(&["--filter", &f]));
            }
            out.push(step("test", a, Some(("xctest-summary", "stdout")), true));
        }
        ("objective-c", operation) => {
            if r.options.contains_key("project") && r.options.contains_key("workspace") {
                return Err("choose project OR workspace".into());
            }
            let mut a = words(&[
                "xcodebuild",
                "-scheme",
                &string(r, "scheme")?,
                "-destination",
                &string(r, "destination")?,
                "-derivedDataPath",
                "{state}/portable/xcode-derived",
            ]);
            for (key, flag) in [("project", "-project"), ("workspace", "-workspace")] {
                if let Some(p) = opt(r, key) {
                    a.extend(words(&[flag, &p]));
                }
            }
            if operation == "test" {
                a.extend(words(&[
                    "test",
                    "-resultBundlePath",
                    "{run}/tests.xcresult",
                ]));
                if let Some(f) = opt(r, "filter") {
                    a.push(format!("-only-testing:{f}"));
                }
                out.push(step("test", a, None, true));
                out.push(step(
                    "test-report",
                    words(&[
                        "xcrun",
                        "xcresulttool",
                        "get",
                        "test-results",
                        "summary",
                        "--path",
                        "{run}/tests.xcresult",
                        "--compact",
                    ]),
                    Some(("xctest", "stdout")),
                    true,
                ));
            } else if operation == "analyze" {
                // Clean action is intentional: otherwise a cached build could analyse zero units.
                match opt(r, "analyzer").as_deref().unwrap_or("scan-build") {
                    "scan-build" => {
                        a.extend(words(&["clean", "build"]));
                        let mut b = words(&["scan-build", "--status-bugs", "-o", "{run}/analyzer"]);
                        b.extend(a);
                        out.push(step("analyze", b, None, true));
                    }
                    "xcodebuild" => {
                        a.extend(words(&["clean", "analyze"]));
                        out.push(step("analyze", a, None, true));
                    }
                    _ => return Err("analyzer must be scan-build or xcodebuild".into()),
                }
            } else {
                a.push("build".into());
                out.push(step("build", a, None, true));
            }
        }
        ("rust", operation) => {
            let sub = match operation {
                "lint" => "clippy",
                "format" => "fmt",
                s => s,
            };
            let mut a = words(&["cargo", sub]);
            if operation != "format" {
                if switch(r, "locked", true)? {
                    a.push("--locked".into());
                }
                if !r.options.contains_key("package") {
                    a.push("--workspace".into());
                }
            }
            if let Some(m) = opt(r, "manifest") {
                a.extend(words(&["--manifest-path", &m]));
            }
            if let Some(p) = opt(r, "package") {
                a.extend(words(&["--package", &p]));
            }
            if let Some(f) = opt(r, "features") {
                a.extend(words(&["--features", &f]));
            }
            if switch(r, "no_default_features", false)? {
                a.push("--no-default-features".into());
            }
            if let Some(t) = opt(r, "target") {
                if t.starts_with('-') {
                    return Err("invalid target".into());
                }
                a.extend(words(&["--target", &t]));
            }
            if let Some(t) = opt(r, "test") {
                if t.starts_with('-') {
                    return Err("invalid test target".into());
                }
                a.extend(words(&["--test", &t]));
            }
            let report = if operation == "test" {
                if let Some(f) = opt(r, "filter") {
                    a.push(f);
                }
                a.extend(words(&["--", "--color", "never"]));
                Some(("cargo-test", "stdout"))
            } else if operation == "lint" {
                a.extend(words(&["--all-targets", "--", "-D", "warnings"]));
                None
            } else if operation == "format" {
                a.extend(words(&["--all", "--", "--check"]));
                None
            } else {
                None
            };
            out.push(step(operation, a, report, false));
        }
        ("python", "test-pytest") => {
            let mut a = words(&["python3", "-m", "pytest", "--junitxml={run}/tests.xml"]);
            if let Some(f) = opt(r, "filter") {
                a.extend(words(&["-k", &f]));
            }
            if let Some(i) = opt(r, "ignore") {
                if i.starts_with('-') {
                    return Err("ignore must not begin with '-'".into());
                }
                harness_core::identity::local(root, &i)?;
                a.push(format!("--ignore={i}"));
            }
            a.push("--".into());
            a.extend(list(r, "paths")?);
            out.push(step("test", a, Some(("junit", "tests.xml")), false));
        }
        ("python", "test-unittest") => {
            let mut a = words(&[
                "python3",
                "-m",
                "unittest",
                "discover",
                "-s",
                &string(r, "start")?,
            ]);
            if let Some(p) = opt(r, "pattern") {
                a.extend(words(&["-p", &p]));
            }
            out.push(step("test", a, Some(("unittest", "stderr")), false));
        }
        ("python", "lint") => {
            // CI's run-validations runs bare `ruff check .`; paths only narrow the target.
            let mut a = words(&["ruff", "check"]);
            if r.options.contains_key("paths") {
                a.push("--".into());
                a.extend(list(r, "paths")?);
            }
            out.push(step("lint", a, None, false));
        }
        ("python", "format") => {
            let mut a = words(&["ruff", "format", "--check"]);
            // No paths: ruff's default target, the repository root.
            if r.options.contains_key("paths") {
                a.push("--".into());
                a.extend(list(r, "paths")?);
            }
            out.push(step(&r.operation, a, None, false));
        }
        ("python", "typecheck") => {
            let mut a = words(&["python3", "-m", "mypy", "--"]);
            a.extend(list(r, "paths")?);
            out.push(step("typecheck", a, None, false));
        }
        ("ruby", "cucumber") => {
            // CI runs `bundle exec cucumber <features> -p mock -p run_main`; the profile sets the mock env.
            let profile = opt(r, "profile").unwrap_or_else(|| "mock".into());
            if profile != "mock" && profile != "prod" {
                return Err("ruby cucumber profile must be mock or prod".into());
            }
            let features = string(r, "features")?;
            if features.starts_with('-') {
                return Err("ruby cucumber features must not start with '-'".into());
            }
            let mut a = words(&["bundle", "exec", "cucumber"]);
            a.push(features);
            a.extend(words(&[
                "-p",
                &profile,
                "-p",
                "run_main",
                "-f",
                "junit",
                "--out",
                "{run}/cucumber",
            ]));
            out.push(step(
                "cucumber",
                a,
                Some(("junit-directory", "cucumber")),
                false,
            ));
        }
        ("ruby", "test-rspec") => {
            let mut a = words(&[
                "bundle",
                "exec",
                "rspec",
                "--format",
                "json",
                "--out",
                "{run}/tests.json",
            ]);
            if let Some(f) = opt(r, "filter") {
                a.extend(words(&["--example", &f]));
            }
            a.push("--".into());
            a.extend(list(r, "paths")?);
            out.push(step("test", a, Some(("rspec", "tests.json")), false));
        }
        ("ruby", "test-minitest") => {
            let mut a = words(&[
                "bundle",
                "exec",
                "ruby",
                "-Itest",
                "-e",
                "files=ARGV.dup; ARGV.clear; files.each { |file| require File.expand_path(file) }",
                "--",
            ]);
            a.extend(list(r, "files")?);
            if opt(r, "filter").is_some() {
                return Err(
                    "Minitest file selection is supported; filter is not supported; choose files"
                        .into(),
                );
            }
            out.push(step("test", a, Some(("minitest", "stdout")), false));
        }
        ("ruby", "lint" | "format") => {
            let mut a = words(&["bundle", "exec", "rubocop", "--format", "simple"]);
            if r.operation == "format" {
                a.extend(words(&["--only", "Layout"]));
            }
            // No paths: RuboCop's own file discovery, as CI runs bare `bundle exec rubocop`.
            if r.options.contains_key("paths") {
                a.push("--".into());
                a.extend(list(r, "paths")?);
            }
            out.push(step(&r.operation, a, None, false));
        }
        _ => return Err("operation not implemented".into()),
    }
    Ok(out)
}

/// Go package patterns; default `./...`. Patterns are not repository paths, so only dashes are refused.
/// CI package selection (`go list ./... | grep -Ev '/(examples|tests)(/|$)'`) and every `_test.go`,
/// from the directory tree. Hidden, vendor and testdata directories are skipped as `go list` does.
fn go_tree(root: &Path) -> Result<(Vec<String>, Vec<String>), String> {
    let root = harness_core::paths::canonicalize(root)
        .map_err(|e| format!("repository unreadable: {e}"))?;
    let mut packages = BTreeSet::new();
    let mut tests = BTreeSet::new();
    let mut stack = vec![root.clone()];
    while let Some(dir) = stack.pop() {
        let rel = dir
            .strip_prefix(&root)
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_default();
        let excluded = rel.split('/').any(|c| c == "examples" || c == "tests");
        let mut has_go = false;
        for entry in fs::read_dir(&dir).map_err(|e| format!("directory unreadable: {e}"))? {
            let entry = entry.map_err(|e| e.to_string())?;
            let kind = entry.file_type().map_err(|e| e.to_string())?;
            if kind.is_symlink() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let path = entry.path();
            if kind.is_dir() {
                if !name.starts_with('.') && name != "vendor" && name != "testdata" {
                    stack.push(path);
                }
            } else if name.ends_with("_test.go") {
                tests.insert(path.to_string_lossy().into_owned());
            } else if name.ends_with(".go") {
                has_go = true;
            }
        }
        if has_go && !excluded {
            packages.insert(if rel.is_empty() {
                "./".to_string()
            } else {
                format!("./{rel}")
            });
        }
    }
    Ok((packages.into_iter().collect(), tests.into_iter().collect()))
}
fn go_packages(r: &Request) -> Result<Vec<String>, String> {
    if !r.options.contains_key("packages") {
        return Ok(vec!["./...".into()]);
    }
    let patterns = list(r, "packages")?;
    if patterns.iter().any(|p| p.starts_with('-')) {
        return Err("go package pattern must not start with '-'".into());
    }
    Ok(patterns)
}

pub mod apple;
pub mod c_family;
pub mod cmake;
pub mod drift;

pub mod toolchain;

/// Run a step inside the repository-local `project` directory (paths are then relative to it).
fn in_project(mut s: CommandSpec, r: &Request) -> CommandSpec {
    s.cwd = opt(r, "project");
    s
}
