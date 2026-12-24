# Language adapters

## How a host repository uses an adapter

Discover what an adapter offers with `capabilities --adapter LANGUAGE`, which lists its typed
operations and the request fields of each. Preview a request with `adapter plan --request FILE`: it
prints the native commands without running them. Typed operations sit beside the policy's profiles
and do not replace them: a profile's stage may call `adapter run`, and verification evidence comes
from `verify` and the task workflow. A result of a direct `adapter run` is not task evidence (its
JSON says `"task_completion": false`). A host policy can deny `adapter run` to agents by listing it
in `hooks.denied_cli_commands`.

## Selected tools

These are established ecosystems with useful native reporting, not a measured popularity ranking.
Framework choice is explicit and repository-specific. Format operations check without rewriting.

| Language              | Tests                             | Lint/format/static analysis                    | Notes                                                                                          |
| --------------------- | --------------------------------- | ---------------------------------------------- | ---------------------------------------------------------------------------------------------- |
| C                     | CTest with JUnit                  | clang-format, clang-tidy, Cppcheck             | Works with registered cmocka/Unity/GoogleTest executables; compiler flags stay in CMake policy |
| Objective-C           | XCTest through xcodebuild         | clang-format, scan-build or xcodebuild analyze | Native build/test/analyze requires macOS; xcrun summary requires Xcode 16+                     |
| Rust                  | Cargo/libtest including doc tests | Clippy, rustfmt                                | Stable libtest summaries; Cargo compiler JSON alone is not test evidence                       |
| Ruby                  | RSpec or Minitest                 | RuboCop; Layout-only check for format          | Bundler executes repository-selected gems; Minitest takes explicit files                       |
| Python                | pytest or unittest                | Ruff check/format, mypy                        | python3 can point at a project virtualenv; dependencies must already be installed              |
| Go                    | `go test -json`                   | go vet, gofmt                                  | Count from go-test-json; vet runs through the overlay that mirrors CI                          |
| Dart                  | `dart test` JSON reporter         | dart analyze, dart format                      | `paths` required for format; hidden loader tests are not counted as passing                    |
| PHP                   | PHPUnit JUnit                     | phpcs (PSR-12), PHPStan                        | PHPStan runs with CI's memory limit; PHPUnit needs explicit test paths                         |
| JavaScript/TypeScript | mocha JSON; karma JUnit (web)     | ESLint, Prettier, `tsc --noEmit`               | Repository `build:node` script is not used; tsc build is an explicit project                   |
| C#                    | `dotnet test` TRX                 | `dotnet build` warnings gate                   | Builds are report-only except critical warning IDs on changed lines; `project` required        |
| Kotlin                | Gradle test, JUnit XML            | ktlint check, detekt, SpotBugs, Checkstyle     | Gradle wrapper; ktlint format is check-only and `ktlintFormat` never runs                      |
| Swift                 | `swift test` (xctest-summary)     | swiftlint, swift-format lint                   | Objective-C adapter covers Swift packages; CI runs Swift tests through fastlane                |

## Selection and integration

Run capabilities for every operation's exact schema. `test-pytest` and `test-unittest`, or
`test-rspec` and `test-minitest`, are explicit alternatives. No framework is silently chosen based
on a filename. Ruby format checks only RuboCop Layout cops; it is not a separate formatter. C++
compilation through CMake remains possible, but PubNub wrapper drift/ownership checks are still
repository-specific. Do not claim comprehensive security analysis from one linter.

Map a tool name through policy `adapter_tools` only when PATH has the wanted executable under a
different name, for example `"clang-tidy": "clang-tidy-22"`. The value is a tool name resolved on
PATH, never a path; the CLI rejects path values at config load. An identity mapping such as
`"python3": "python3"` changes nothing and is not needed. Put the wanted executable first on PATH.
Pin packages/toolchains in project-managed lock/config files and include those files in policy
inputs. Doctor probes executable readiness; module/gem/SDK availability and version-specific output
are validated by actual execution. It does not guarantee that an arbitrary Xcode version emits the
supported schema.

## Native reports

- CTest and pytest: actual JUnit testcase elements; failure/error/skipped handling is shared.
- Cargo: all stable `test result:` summaries are aggregated; ignored-only and no-summary outputs
  fail. Custom harness=false targets need a new report adapter, not a fabricated libtest result.
- RSpec: native JSON summary, including errors outside examples.
- Minitest: native runs/assertions/failures/errors/skips summary.
- unittest: native Ran/OK summary; failures and unexpected-success terminal states are non-success.
- XCTest: xcodebuild produces an isolated xcresult, then xcrun reads summary JSON. The parser
  requires coherent totalTestCount/passedTests/failedTests/skippedTests counts. Unsupported schemas
  block; run `xcrun xcresulttool get test-results summary --schema` on the selected Xcode when
  adding support for a different version. Expected failures or repeated-device summaries may require
  an explicit schema adapter; they are not counted as passes.

No successful exit can bypass a test report requirement. Failed command status is retained even if
its report claims success. Unknown schemas require a parser update and fixture, not grep/tail.

## Shared workflow and verification moments

Feedback profiles should contain a small explicit set of files/tests. Acceptance profiles run the
required unfiltered suites and analyzers at coherent milestones/final handoff. Frequent commits
retain their existing index/static hook rather than re-running the full matrix. The runner does not
call an LLM, monitor a model or send keepalives. Long work uses host-managed background completion.
These controls reduce unnecessary work; no dollar/token savings are claimed unmeasured.

## Official references

- [CTest reporting](https://cmake.org/cmake/help/latest/manual/ctest.1.html)
- [Clang Static Analyzer](https://clang.llvm.org/docs/ClangStaticAnalyzer.html)
- [Cppcheck](https://cppcheck.sourceforge.io/manual.html)
- [Apple result bundles](https://help.apple.com/xcode/mac/current/en.lproj/devc38fc7392.html)
- [Xcode 16.3 result-tool changes](https://developer.apple.com/documentation/xcode-release-notes/xcode-16_3-release-notes)
- [Cargo test](https://doc.rust-lang.org/cargo/commands/cargo-test.html)
- [Clippy](https://doc.rust-lang.org/clippy/)
- [RSpec](https://rspec.info/documentation/)
- [Minitest](https://github.com/minitest/minitest)
- [RuboCop](https://docs.rubocop.org/rubocop/)
- [pytest reports](https://docs.pytest.org/en/stable/how-to/output.html)
- [unittest](https://docs.python.org/3/library/unittest.html)
- [Ruff](https://docs.astral.sh/ruff/)
- [mypy](https://mypy.readthedocs.io/en/stable/)

## Operation requirements

- `adapter capabilities --adapter LANGUAGE` returns `requirements` for each operation: notes on
  prerequisites the repository must satisfy. Empty when none is recorded.
- `adapter init --language LANGUAGE` returns `notices`: the requirement notes of that language,
  prefixed by operation name (`test-web: ...`).
- `plan` and `run` do not enforce requirements. A missing prerequisite still fails in the native
  tool, so the note does not replace the step result.

## Cucumber operations

- `ruby cucumber FEATURES [profile]`:
  `bundle exec cucumber FEATURES -p PROFILE -p run_main -f junit --out {run}/cucumber`, the
  pubnub/ruby CI command. Reports through `junit-directory`. `profile` is `mock` (default) or
  `prod`. The `mock` profile sets the mock env from the repository's cucumber.yml.
- `kotlin cucumber PROJECT FEATURES`:
  `./gradlew -p PROJECT cucumber --tests RunMainCucumberTest -Dcucumber.features=FEATURES -i`, the
  pubnub/kotlin CI command. Reports through `repo-junit-directory` at
  `PROJECT/build/test-results/cucumber`.
- `FEATURES` is the sdk-specifications `features` directory and may be outside the repository. Its
  value must not start with `-`.
- The `mock` profile needs the mock server on `localhost:8090`: `npx tomato` in a checkout of
  sdk-specifications. Kotlin also needs `serverMock=true` and `serverHostPort=localhost:8090` in the
  environment. Without the server, these runs fail.

## Repository checks: `reports_tests`

- A repository check descriptor with `"reports_tests": true` runs a test suite. The check passes
  only on a JSON report with a passing, non-empty suite and no failures.
- Other checks keep the exit-code contract. The flag is opt-in because not every check runs tests:
  applying the rule to all checks broke cpp-drift, cpp-tidy and comment-only.
- Implemented in `tools/harness-cli/crates/harness-core/src/repository_tool.rs`.

## Shared completion and configuration

Native operations run as normal stages in harness.json. Use the same verify, task-assess/task-plan,
task-open, task-verify, task-review and complete commands for every language. Job/progress, hooks,
checkpoints and evidence are shared too; there is no separate --policy portable.json interface.
Repository policy defines meaningful coverage and independent review scopes. Configured filters are
part of that scope; ad hoc --tests and iterate runs are feedback and cannot satisfy completion.

## Toolchain metadata ownership

The C-family adapter's toolchain module reads CMake and compile-database metadata without invoking a
compiler. Missing target/version values remain unknown. Repository checks can validate returned
identities and flags; the shared engine does not prefer GNU, Clang or AppleClang or select a
mandatory compiler matrix. Stage timing separates configured build/test operations.

## Command mapping in self-check

`self-check` compares planned adapter operations with the CI commands they mirror. Each mapping in
`command_mapping` names one operation, the YAML CI file (`source`), and the expected command
(`expect`). Matching ignores quotes and whitespace.

- Drift is reported, never gating. `ready` does not change.
- Flags are compared by name and value. Paths are not compared.
- `allowed_extra` lists planned flags CI does not run; `allowed_missing` lists CI flags not planned.
  Give the reason in `note`.
- A placeholder source or command reports `blocked`, so unfilled mappings never pass silently.
- Operations without a mapping are not checked. Shipped placeholders are in
  `templates/command-mapping/`.

## Swift operations on the Objective-C adapter

- `lint-swiftlint`: `swiftlint lint --strict --quiet`. CI runs the same command.
- `format-swift`: `swift-format lint --strict --recursive`. Lint only; CI has no Swift format step.
- `test-spm`: `swift test` with optional `package_path` and `filter`. Reports through
  `xctest-summary`, which reads the last `Executed N tests, with ...` line. A nonzero failure count
  or zero tests never pass. CI runs Swift tests through fastlane instead.

## Go adapter

- `test`: `go test -json -count=1 [-run FILTER] PACKAGES`, parsed by `go-test-json`. `-count=1`
  disables the test cache, so a cached package cannot replay as new evidence. Packages without tests
  produce no events and block.
- `lint`: `go vet -overlay {run}/go-vet-overlay.json PACKAGES`, mirroring pubnub/go `run-vet.yml`.
  The executor writes the overlay before the step: every `_test.go` in the repository is replaced by
  an empty file, so vet checks library code only.
- Without `packages`, the CI selection is used: every directory with non-test `.go` files, excluding
  path segments `examples` and `tests`, and skipping hidden, `vendor` and `testdata` directories. An
  explicit `packages` list replaces the selection, and the overlay still applies.
- Other operations: `packages` defaults to `./...`. Patterns must not start with `-`.
- `build`: `go build PACKAGES`.
- `format`: `gofmt -l PATHS` (default `.`). `gofmt -l` exits 0 even when it lists files, so this
  step uses `fail_on_stdout`: any printed line fails the step and is shown as a diagnostic.

## Dart adapter

- `test`: `dart test --reporter json [--name FILTER] [PATHS]`, parsed by `dart-json`. Hidden loader
  events are excluded; a run without a `done` event blocks.
- `lint`: `dart analyze --fatal-warnings [PATHS]`.
- `format`: `dart format -o none --set-exit-if-changed PATHS`. `paths` is required: without a file
  argument, `dart format` can read standard input.
- Flutter packages: `test` with `flutter: "true"` runs `flutter test --machine`, parsed by the same
  `dart-json` parser. `lint` and `format` use `dart analyze` and `dart format`, which also work in
  Flutter packages.
- `project`: the package directory the step runs in (`cwd`); `paths` are then relative to it. The
  repository root is not a package in pubnub/dart, so `project: "pubnub"` is required there.
- `profile`: `dart run test -P PROFILE --reporter json` selects a `dart_test.yaml` preset. pubnub
  defines `unit` (no keys) and `integration` (needs `SDK_*`, plus `DS_*` for DataSync tests).
- `integration` with only `SDK_*` keys fails the DataSync tests, which need the `DS_*` keyset.

## PHP adapter

- `test`: `phpunit --log-junit {run}/tests.xml [--filter FILTER] PATHS`, parsed as JUnit. `paths` is
  required; PHPUnit without a test path runs only a repository `phpunit.xml`.
- `lint`: `phpcs --standard=PSR12 PATHS`. Use `base` instead of `paths` to lint only the PHP files
  committed between `base` and HEAD, as the pubnub/php CI does
  (`git diff --name-only --diff-filter=d BASE HEAD`). The CI diff is committed-only and ignores
  uncommitted edits. No changed PHP file means no step and a passing lint. Full-tree lint (`paths`)
  is stricter than CI.
- `analyze`: `phpstan analyse --no-progress PATHS`.
- Tool names are argv[0] names, resolved on PATH. Map a name only when PATH has it under another
  name.
- No `format` operation. `phpcbf` 3.7.2 has no check-only mode: `-n` only skips warnings and still
  rewrites files. CI has no PHP format step.
- `analyze` passes `--memory-limit 512M`, as CI does. The default 128M exhausts on this codebase.

## JavaScript adapter

- `test`: `mocha --reporter json [--config MOCHA_CONFIG] [--grep FILTER] [PATHS]`, parsed by
  `mocha-json`. Mocha reads the repository `.mocharc` (loader, test globs, live tests excluded).
  `mocha_config` selects another config, such as `test/integration/live/.mocharc.endpoints.cjs`.
  Live runs need `TSX_TSCONFIG_PATH=test/integration/live/tsconfig.run.json` and `build` first
  (`pubnub` resolves to `lib/node`), and `LIVE_GROUP=endpoints-history` to select the group. Mocha
  `stats.tests` excludes hook failures; the per-test arrays are the count source.
- `lint`: `eslint [--config CONFIG] PATHS`. Without `paths`, the CI glob `src/**/*` is passed;
  `config` is repository-specific and is set in policy, not assumed.
- `build`: `tsc -p PROJECT` (default `tsconfig.json`). Not the repository `build:node` script, which
  also builds type declarations.
- `analyze`: `tsc -p PROJECT --noEmit`, the repository static type check (CI `typecheck`).
- `format`: `prettier --check PATHS`. `paths` is required.
- `test-web`: `karma start KARMA_CONFIG --reporters junit`, parsed from `results` (JUnit XML
  directory). Prerequisite in the repository: `karma-junit-reporter` (2.x) in devDependencies, and
  in the Karma config `reporters: ['spec', 'junit']` with
  `junitReporter: { outputDir: '../build/karma-junit', useBrowserName: false }`. The outputDir is
  resolved from the config file's folder, not the repo root, so `../` is needed for a config under
  `karma/`.
- Tool names are argv[0] names, resolved on PATH. Map a name only when PATH has it under another
  name; a project-local `node_modules/.bin` must be first on PATH.

## C# adapter

- `test`:
  `dotnet test PROJECT --results-directory {run} --logger trx;LogFileName=tests.trx [--filter EXPR]`,
  parsed by `trx`. `project` is required: a project or solution file.
- TRX counts come from the `UnitTestResult` outcomes. VSTest summary counters can disagree with them
  (a skipped test can show `notExecuted="0"`); the counter is a total cross-check only.
- `build`: `dotnet build PROJECT -c Release` (`configuration` overrides Release).
- `lint`: mirrors the pubnub/c-sharp `build-warnings` CI gate. `config` is the repository's
  `critical-warnings.json` (`projects` with optional `configuration`, and `critical` IDs).
  - Each project runs `dotnet build PROJECT -c CONFIG --no-incremental -clp:ErrorsOnly` with an
    MSBuild file logger (`warningsonly`) into the run directory. Builds are report-only.
  - After the last build passes, the gate collects and deduplicates the warnings, then compares them
    with lines changed since the merge base of `base` (default `origin/master`) and HEAD.
    Uncommitted and untracked files count as changed. A warning without a line counts when its file
    or project file changed.
  - Only new warnings with a critical ID fail the step. Others are reported. The markdown summary is
    written to `new-warnings.md` in the run directory.
  - A missing merge base or log blocks the step. Steps stop at the first failing project build.
- `dotnet` must be on PATH; map it by name with `adapter_tools` only when PATH has another name.

## Kotlin adapter

- `test`: `./gradlew [-p PROJECT] test --rerun`, parsed by `repo-junit-directory`. Results are read
  from `results` (repository-local JUnit XML directory, default
  `<project>/build/test-results/test`). `--rerun` forces the test task, so an up-to-date task cannot
  leave older XML as new evidence. Empty or missing results block.
- `build`: `./gradlew [-p PROJECT] assemble`.
- `format`: `./gradlew [-p PROJECT] ktlintCheck` (check only; `ktlintFormat` is never run).
- `analyze`: `./gradlew [-p PROJECT] detekt checkstyleMain spotbugsMain --continue`. `lint` also
  runs these with `ktlintCheck`, the full CI set.
- `lint`: `./gradlew [-p PROJECT] ktlintCheck detekt checkstyleMain spotbugsMain --continue`, the
  task set of pubnub/kotlin run-validations.yml. `--continue` reports every failing task.
- `repo-junit-directory` reads from the repository root instead of the run directory. It is for
  results the build tool writes into the repository; the adapter never copies them.
