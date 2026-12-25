# SDK profile and lane coverage

Setup and task workflow: [task-workflow.md](../../../docs/development/task-workflow.md). Run
`bash tools/harness.sh plan --all --summary --json` for the profiles and
`plan --profile NAME --json` for one profile's purpose, `when` and `limitations`;
`doctor --profile NAME` reports its prerequisites. Pick the smallest profile that covers the change.
Use [the coding workflow](../../../docs/development/verification.md) for iteration, milestone and
final checks; this reference describes what individual configurations cover, not what to run after
every edit or commit.

## CI lanes

| Check or lane    | Workflow and jobs                                                                          | Trigger                                    |
| ---------------- | ------------------------------------------------------------------------------------------ | ------------------------------------------ |
| `Tests`          | `pr-gate.yml`: job `all-tests` aggregates the build, test, sanitizer and wrapper jobs      | non-draft PR update                        |
| `Validations`    | `pr-gate.yml`: job `all-validations` aggregates `pre-commit`, tidy, cppcheck and C99 jobs  | non-draft PR update                        |
| `Extended tests` | `heavy-gate.yml`: calls `heavy-lanes.yml` (sanitizers, valgrind, integration, fuzz, drift) | PR push after approval, approval review    |
| weekly           | `weekly.yml`: `heavy-lanes.yml` plus the `cross-sdk` job; a failure opens an issue         | Monday schedule, manual dispatch           |
| static analysis  | `analysis.yml`: CodeQL, clang static analyzer, Infer; advisory, not a required check       | PR touching sources, push to master, daily |
| harness          | `harness.yml`: runner contract and native-adapter jobs                                     | PR touching harness paths, manual dispatch |

The wrapper jobs of `Tests` are `cpp-linux` (clang++) and `cpp-windows` (MSVC, C++14 and C++17).
`Validations` also holds the `cpp-tidy` job.

- **Required checks.** `Tests`, `Validations` and `Extended tests`.
- **Stale reviews.** `dismiss_stale_reviews` is false because the release bot commits changelog and
  version files, which would otherwise dismiss approvals.
- **Merge queue and drafts.** There is no merge queue. Draft PRs run no checks.
- **Secrets.** Fork PRs get no secrets, so the live integration lane fails on them.
- **Local versus CI.** CI is never a local pass: report CI-pending lanes as CI-pending. CI runs its
  own cmake and ctest steps, not harness profiles, except `check cpp-drift` in the `drift` job of
  `heavy-lanes.yml`, which builds the harness through `.github/actions/harness`.
- **Git hook.** Install it once with `bash tools/install-hooks.sh` (needs `pre-commit`, clang-format
  22 and Node for the Markdown hook).

## Wrapper profiles

The `cpp`, `cpp-asan` and `cpp-tsan` configure stages enable `PUBNUB_CPP_NLOHMANN_JSON=ON`. Without
an installed `nlohmann_json` 3.x package (found with `find_package`) the first configure fetches the
pinned nlohmann/json commit, so it needs network access; later runs reuse the fetched source in the
build directory.

### `cpp-tidy` and `cpp-tidy-full`

- **`cpp-tidy` selection.** It analyses only the wrapper units affected by the changed files: a
  changed unit selects itself, a changed wrapper header every unit.
- **`NOT_APPLICABLE`.** With no changed wrapper file the stage prints `NOT_APPLICABLE` and exits 0,
  but it analysed nothing: the stage has status `not_applicable` in `verify.json`, the console
  prints `NOT_APPLICABLE cpp-tidy` and the profile line reads `PASSED (N stages, M not applicable)`.
  Report it as skipped, never as a pass.
- **Label trap.** `cpp-tidy` supplies no coverage label. `cpp-wrapper` tasks require the `cpp-tidy`
  label, so only `cpp-tidy-full` satisfies `task-assess` and `complete` (owner:
  tools/harness/harness.json § profiles.cpp-tidy.when).
- **`cpp-tidy-full`.** It runs `check cpp-tidy --all` (coverage label `cpp-tidy`), is the CI lane
  and the final-review run, and runs the pinned clang-tidy 22 over every wrapper C++ translation
  unit in the `build/harness-cpp` compile database, with the C++ sections of
  `include/pubnub/cpp/.clang-tidy` and `tests/cpp/.clang-tidy`.
- **Scope of diagnostics.** Wrapper headers are analysed through the units that include them.
  Diagnostics outside the repository are ignored and repeated header diagnostics are counted once.
  The per-check counts are printed.
- **Failure.** Any diagnostic or tool failure fails the stage. A tool failure is a unit that exits
  non-zero without an in-repository diagnostic (for example a missing system header), a unit that
  runs longer than `--timeout` seconds (default 120, the process is killed), or a clang-tidy that
  cannot start.
- **Zero units.** With `--all` (the stage's mode) or a changed wrapper header, zero selected units
  also fails, because a compile database that lost the wrapper roots would otherwise pass with
  nothing analysed. `NOT_APPLICABLE` is only for a changed-file run with no wrapper C++ file.
- **When to run it.** The stage's default is 2 jobs and it is not part of `cpp`. Run it when wrapper
  headers, wrapper tests or the nested `.clang-tidy` files change.
- **Checks that stay off.** The path-sensitive `clang-analyzer-*` (the opt-in `cpp-tidy-analyzer`
  profile runs it), `bugprone-exception-escape` (exception policy undecided; owner:
  docs/engineering/cpp-wrapper.md § Open maintainer decision: `bugprone-exception-escape`), the two
  `cppcoreguidelines-*` rule-of-five and member-init checks, and the test-only disables listed in
  `tests/cpp/.clang-tidy`. Because wrapper headers are analysed through the `tests/cpp` units, those
  test-only disables (including `bugprone-use-after-move`) also apply to the wrapper headers.

### `cpp-tidy-analyzer`

- **Purpose.** The opt-in profile (`check cpp-tidy --analyzer`, coverage label `cpp-analyzer`, which
  no task type requires) runs only `clang-analyzer-*` over every wrapper unit.
- **Compile database.** It uses a filtered database with one entry per source file instead of the
  four test-executable entries (C++17 with exceptions preferred). Only one language standard and one
  exception flavor are analysed per file; evidence is macOS only.
- **When to run it.** Run it for wrapper changes that touch moved-from, ownership or lifetime logic,
  and before a release. It is not part of `cpp`, `cpp-tidy`, `cpp-tidy-full` or CI.
- **Limits.** The default is 2 jobs and the per-unit timeout is 300 s. Findings print with their
  analyzer path notes.
- **Findings.** Each known analyzer false positive on a deliberate test pattern is suppressed at the
  line or test with a `NOLINT` that names the reason, so a new finding is worth reading, not
  silencing by habit.

### `cpp-drift`

- **What fails.** The `cpp` profile runs `check cpp-drift`. It fails when a `PUBNUB_API` symbol or
  provider vtable field in `include/pubnub/**` is missing from
  `docs/engineering/cpp-wrapper-mapping.md` (mapping tables or "Not wrapped"), when a manifest entry
  no longer exists in the headers, or when an entry is listed twice. Fix the manifest, not the
  check.
- **What it does not see.** It compares names only (no signatures, ownership or behavior) and reads
  one configuration, the first C compile-database entry of `build/harness-cpp` with that build's
  feature toggles: a symbol hidden by a toggle that is OFF there reports stale, and a
  toggle-dependent signature change is unseen.

### Installed consumer and template instantiation

- **Installed consumer.** The `cpp` profile installs the SDK from `build/harness-cpp` into a scratch
  prefix and builds the project `tests/cpp/consumer` against that prefix only
  (`cpp-installed-consumer`, script `tests/cpp/check_installed_consumer.cmake`). It runs at C++11,
  C++14 and C++17, fails when the installed CMake files record a build- or source-tree path, and
  supplies the `cpp-installed-consumer` coverage label.
- **Template instantiation.** `cpp-template-instantiation` reuses that prefix and builds a second
  executable that instantiates every public template at the same three levels.
- **nlohmann adapter.** Its consumer is built only when the SDK build found an installed
  `nlohmann_json` package (a fetched copy is not part of the install), so a fetched-nlohmann run
  does not cover `pubnub::cpp_nlohmann` from an installed prefix.
- **Installed package.** The CMake package (`find_package(PubNub CONFIG)`, targets `pubnub::pubnub`,
  `pubnub::cpp`, `pubnub::cpp_nlohmann`) describes a static `pubnub` through its third-party link
  closure. When that closure holds a target built in the tree (for example a fetched libcurl) the
  configure says the package is not installed and the installed-consumer stage fails. Run it with a
  system libcurl.

### Sanitizer and feature-off lanes

- **Lifetime stage.** `cpp-asan` and `cpp-tsan` each add a lifetime stage that runs the future,
  listener, client and file-lifetime cases (destruction, cancellation and callback ownership) and
  fails when no case matches. Together they supply `cpp-lifetime-tests`.
- **Features off.** `cpp-features-off` configures the dev preset with every optional feature
  (presence, history, message actions, signal, PAM, app context, files, channel groups, crypto,
  push, time, compression) OFF, builds the wrapper and runs the `cpp` cases. Publish and subscribe
  stay ON (core protocol); a build without them is not covered.

## ABI layout report

`bash tools/harness.sh check abi-layout [--report FILE] [--fail-on-break] [--current-version V] [--from-task]`
compares the layout of every public struct with the last release. It is a stage of the `phase`
profile: stage `abi_layout` runs it with `--fail-on-break --from-task`, so a break the task did not
declare fails `phase` and blocks `complete`.

- **Previous release.** The `version` key of `.pubnub.yml` committed at HEAD names a git tag. The
  tag is extracted with `git archive` into a scratch directory. With no such tag the operation
  prints `no release tag VERSION; comparison skipped` and exits 0.
- **Configuration.** The tag and the working tree are configured with CMake using the same toggles
  (tests, examples and fuzz tests off, FetchContent disconnected), so each tree gets its own
  generated `config.h`. Output names the `PUBNUB_CFG_*` macros whose generated value differs, and a
  `TOGGLE` line for each one whose old value changes a struct layout of the working tree.
- **Structs.** Every complete struct defined under `include/pubnub/**` (wrapper headers excluded)
  and typedef'd or tagged, found with libclang in each tree. Opaque types are excluded. A generated
  C99 program per tree, both compiled with the host C compiler (`CC`, else the first of `cc`, `gcc`
  and `clang` that runs), prints `sizeof` and every named member's offset and size. Bit-fields and
  unnamed members are not dumped; a flexible array member has size 0.
- **Data model.** Both trees are measured on the same host with the same compiler, so the comparison
  holds on LP64 (Linux, macOS) and on LLP64 (Windows, where `long` has 4 bytes). The line
  `abi-layout: data model NAME (sizeof(void *) = N, sizeof(long) = N), both sides compiled with CC`
  says what was compared. Two sides that report different data models are BLOCKED.
- **Classification.** `size-changed`, `member-offset-changed`, `member-size-changed`, `member-added`
  (also into tail padding), `member-removed` and `struct-removed` are breaks; `struct-added` is not.
  Each finding names the struct, the old and new value and its classification.
- **Semver.** In the same major a break is `BREAK`; with a higher major (`--current-version`, which
  defaults to the `.pubnub.yml` version committed at `HEAD`, or the working-tree file when `HEAD`
  has none) it is `ALLOWED-BY-MAJOR`. An uncommitted edit of `.pubnub.yml` therefore cannot turn a
  break into an allowed one. The operation never edits `.pubnub.yml`.
- **Declared breaks.** With `--from-task` the operation reads `breaking_changes` of the checkout's
  active task (its `active-task.json` pointer, then the task file). A declared `abi-layout` subject
  matches a finding whose struct name is exactly equal (`struct TAG` for a tagged struct without a
  typedef). Its breaks print as `CONFIRMED-BREAK` and pass; a declared subject without a break
  prints `DECLARED-NOT-OBSERVED` and passes. An undeclared break prints once per struct: "STRUCT:
  layout break not declared in the task. If it is intended, declare it in the spec's compatibility
  section and have the plan approved again; otherwise restore the layout." With no active task of
  this checkout nothing is declared. A declaration counts only while the task's intent, spec and
  plan approvals are all current for its documents and its `task.json`; otherwise every break is
  undeclared, the record is left as it is, and for a struct that the task declares the message adds
  "The task declares it, but the plan approval is not current: approve the plan again." The status
  of each declared subject (`confirmed` with its first finding line, or `declared-not-observed`) is
  written to `<runtime>/records/abi/<task id>.json`, also when the comparison is skipped;
  `task-brief`, `task-outcome` and `check commit-message` read it. The record's `comparison` says
  whether the layout was compared: `COMPARED`, or `NOT-COMPARED` with the reason when the release
  tag of the previous version is absent. The check then exits 0 and prints a `NOT-COMPARED` line;
  `task-brief` shows the comparison as `abi_comparison` and `task-outcome` adds an `ABI layout`
  section, so that a skipped comparison is visible to the reviewer.
- **Exit codes.** 0 for any findings without `--fail-on-break`. `--fail-on-break` exits 1 on a
  same-major break that the task did not declare. Exit 2 (BLOCKED) means a broken environment: no C
  compiler, no `cmake`, a failed configure, unparsable headers, two sides with different data
  models, or a malformed `breaking_changes`.
- **Report.** `--report FILE` writes JSON: `status`, `previous_version`, `current_version`,
  `same_major`, `data_model`, `compiler`, `breaks`, `findings`, `config_differences`,
  `layout_toggles` and `declared` (subject and status of each declared subject).
- **CI.** Job `abi-layout` in `pr-gate.yml` runs it without `--fail-on-break` and without a task,
  with full tag history, writes a Markdown summary to the job summary and one `::warning::` per
  `BREAK`, and always exits 0. Locally the `phase` stage blocks; in CI the job stays report-only. No
  aggregator needs it and it uses no secrets or PR comment. The harness lane (`harness.yml`) runs on
  pull requests that touch the harness and on manual dispatch.
- **Commit hook.** Hook `abi-layout-note` prints one reminder line (`tools/abi-layout-note.sh`) when
  a staged public header under `include/pubnub/` (not `cpp/`) changes. It does not run the check.
- **Limits.** One configuration per tree (the CMake defaults); a layout that differs only under
  another toggle or in another data model than the host's (ILP32 on a 32-bit target) is not seen.
  Only the host compiler's layout is compared.

## Advisory changed-line coverage

- **Profile `coverage`.** Optional and outside every task matrix unless a requirement gates on it.
  It builds the socket lane with LLVM source-based instrumentation in `build/harness-coverage` and
  runs the stage `coverage-report`, which supplies no coverage label. By default the report is
  advisory and never affects `complete`.
- **Stage.** `check coverage --requirement ID=CTEST_REGEX` runs the cited tests under profiling,
  writes `coverage-ID.lcov` beside the report and intersects the executed lines with the changed
  lines of `git diff --unified=0` against the task baseline (`HARNESS_BASE`, else `HEAD`), limited
  to the repository source roots. `--lcov ID=FILE` evaluates an existing report instead.
- **Result.** Each requirement is `covered by test` (every changed executable line ran),
  `reason not covered` (a changed line did not run, or no changed executable line exists so nothing
  is claimed) or `unavailable` (missing `llvm-profdata`/`llvm-cov`, failing cited test, unreadable
  diff or report). The check exits 0 in every case; it never installs a tool.
- **Per-requirement scope.** `--coverage-path ID=PATH` (repeatable) limits requirement ID to changed
  files equal to PATH or below the directory prefix PATH; a task requirement's optional
  `coverage_paths` carries the same list. A scoped requirement is judged only on its paths; a scoped
  file absent from the report is still `reason not covered`. When every requirement is scoped, a
  changed file in no requirement's paths is listed in the report's `outside_requirements` with
  result `outside requirements` and no verdict. Without `--coverage-path` the output is unchanged.
- **Python and Go.** `--coverage-json ID=FILE` reads a coverage.py JSON report (`executed_lines`
  count as run, `missing_lines` as not run, anything else is non-executable) and
  `--go-profile ID=FILE` reads a `go test -coverprofile` profile. `--pytest ID=EXPR` and
  `--go-test ID=PACKAGES` measure with `python3 -m coverage run -m pytest -k EXPR` and
  `go test -coverprofile`; a missing `python3`, coverage.py or `go` is `unavailable`. A Go block
  gives every line it spans one verdict, so a changed comment inside an executed block reads as
  executed. Neither measured path is wired into a profile. The readers live in the repository check,
  not the shared adapters: the adapter model has no coverage hook and the changed-line intersection
  is repository policy.
- **Other languages.** `--lang-report LANG:ID=FILE` reads an existing report and
  `--lang-test LANG:ID=SELECTOR` runs the language's own tool, then reads its report. Nothing is
  installed; a missing tool, coverage driver or report is `unavailable`. Neither measured path is
  wired into a profile. Test selectors are passed to the tool as one argument.

  | LANG                     | Report read                            | Measured with                           |
  | ------------------------ | -------------------------------------- | --------------------------------------- |
  | `ruby`                   | SimpleCov `coverage/.resultset.json`   | `rspec SELECTOR`                        |
  | `js`, `ts`               | Istanbul JSON (c8, nyc) or `lcov.info` | `npx --no-install c8 npm test`          |
  | `csharp`                 | coverlet Cobertura XML                 | `dotnet test --collect` coverlet        |
  | `kotlin`                 | JaCoCo XML, `ci > 0` ran, `mi > 0` not | `gradle test jacocoTestReport`          |
  | `php`                    | PHPUnit Clover XML, `stmt` lines only  | `phpunit`, needs Xdebug or PCOV         |
  | `dart`, `flutter`        | `lcov.info`                            | `flutter test --coverage`, else `dart`  |
  | `objc`, `swift`, `xcode` | `xcrun xccov view --report --json`     | `xcodebuild test`, macOS with a project |
  | `rust`                   | llvm-cov subcommand of cargo, LCOV     | the llvm-cov subcommand of cargo        |

  A report path that is a suffix of one changed file (JaCoCo `package/File.kt`) is aligned to it
  only when exactly one changed file matches. The xccov reader needs per-line `line` and
  `executionCount`; a report with only per-file totals is `unavailable`.

- **Opt-in gate.** A task requirement with `coverage_mode` `gate` makes `complete` read the fresh
  coverage report (kind `advisory-changed-line-coverage`, found through the run's stage details).
  Without `coverage_mode` the requirement stays advisory.
  - **Task fields.** A gate needs `coverage_paths`, at least one test and verification `tested`.
  - **Profile.** A gated task must include profile `coverage` (stage `coverage-report`) in its
    verification, because only that stage writes the report. Profile `coverage-gcc` is refused.
  - **Toolchain.** The gate is refused unless the report's toolchain is listed in policy
    `coverage_gate_toolchains` (owner: tools/harness/harness.json § coverage_gate_toolchains).
  - **Blocks.** An `unavailable` entry, an entry with an unknown toolchain and a changed file
    missing from the report each block the gate. Non-executable lines claim nothing.
  - **No coverage entry.** `complete` reports "{id}: no coverage entry for this requirement; the
    coverage stage must run for this task" when the fresh report holds no entry for the gated
    requirement: the stage ran with no active task, with another checkout's task, or while the
    requirement had verification other than `tested` or no tests. Recovery: with the task active in
    this checkout, run `bash tools/harness.sh verify --profile coverage` again.
- **Task requirements.** Any `verify` run whose checkout has an active task (not only `task-verify`)
  makes the stage read the task's requirements: each tested requirement is measured with its own
  tests of plan.md P5 on its own coverage paths. Run outside a task, it claims nothing.
- **Duration.** Profile `coverage` took about 80 s on 2026-12-17 with no active task: configure 16
  s, instrumented build 43 s, report under 1 s. Each tested requirement adds its own CTest run under
  profiling, so the time grows with the number of tested requirements.

## Iteration versus final coverage

Use docs/development/verification.md for the moment table. `iterate` does not run the final graph.
Sanitizer primary stages exclude the dedicated lifetime subset; lifetime stages execute that subset
once, so their union equals the full test selection without duplicate execution. Focused
verify/iterate remove this partition exclusion when replacing the test regex. The lifetime label
still does not prove every sanitizer was run; require cpp-asan and cpp-tsan explicitly in the task
when both are acceptance criteria.
