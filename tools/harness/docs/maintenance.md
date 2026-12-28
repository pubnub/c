# Repository harness maintenance

## When to read this

Read this only when changing harness configuration, checks, hooks or implementation. SDK source, SDK
tests and ordinary SDK documentation use the
[coding verification workflow](../../../docs/development/verification.md). Calling the CLI does not
require testing its implementation. Initial installation is separate from maintenance.

Only for shared engine, language adapter or client adapter changes, also read
[shared maintenance](../../harness-cli/docs/maintenance.md) and its scoped
[instructions](../../harness-cli/AGENTS.md). Keep SDK policy in this repository integration.

Before changing the review gate (`task/review.rs`, `task/completion.rs`, the subagent-stop hook) or
the reviewer agent definitions: MUST read the module docs of
[review.rs](../../harness-cli/crates/harness-core/src/task/review.rs).

## Select checks by the changed component

- **Policy or profile JSON.** Inspect the affected plan; run changed stages and relevant policy
  contracts.
- **Repository checks under `checks/`.** Run focused check regressions and the affected SDK
  configurations.
- **Shared Rust implementation.** Run formatting, Clippy, CLI contracts and clean-export tests.
- **Hooks or agent instructions.** Run document and link checks and the affected hook tests; use the
  live probe for host behavior.
- **Documentation only.** Check formatting, links and the accuracy of changed examples.

The `harness` profile checks the PubNub integration: it validates layout and policy, formats and
lints the repository Rust workspace, and runs the repository contracts against the installed CLI.
The `harness-shared` profile formats, lints and tests the shared CLI workspace from source. It is
required when a path under shared CLI code or build files changed (`crates/`, `schemas/`,
`.config/`, `templates/`, `fixtures/`, `Cargo.toml`, `Cargo.lock`, `verify.sh` under
`tools/harness-cli/`): `recommend` says so and `complete` refuses without it. Documentation changes
do not need it. The clean-export check of the shared workspace runs in CI. A change across both
components needs both sets of checks. Use the
[shared maintenance guide](../../harness-cli/docs/maintenance.md) for shared CLI implementation
checks.

Use focused tests while developing. Do not run the broad profile after every edit or checkpoint
commit. A policy-only change needs its affected configuration and stage checks. Documentation-only
changes do not inherently require the broad profile.

## Focused Rust regressions

Shared CLI regressions run through
`verify --profile harness-shared-focused --tests '^name$' --detach`, or directly with
`bash verify.sh test '^name$'` in the shared workspace. An approved requirement may name a test in
either suite; a shared-suite test needs the `harness-shared` profile in the task's selection. The
`harness` and `harness-shared` profiles run at the freeze, not in the red/green loop.

For repository-owned checks under `tools/harness`, bootstrap the installed tools once the edit batch
is ready, then run:

```sh
bash tools/harness.sh verify --profile harness-repo-focused --tests '^named_regression$' --detach
bash tools/harness.sh progress --wait RUN_ID --timeout 1800
```

Use a nonempty Nextest test-name regex without `/`. Anchor the names from the approved plan. An
omitted filter or an empty selection fails. Nextest JUnit is collected even when an assertion fails,
so the run ID and failing case can be recorded in the Red record with `task-red` (without a Red
record, in `red-baseline.md`). A focused pass is local feedback. Run the full task-required profile
after the implementation batch is ready.

Some repository tests are skipped, and reported as passed, when a host tool is missing. Two
environment variables turn that skip into a failure when they are set to `1`:

- **`HARNESS_REQUIRE_LIBCLANG`.** For tests that load libclang. The two repository test stages in
  `tools/harness/policy/harness.json` set it, and in CI the Linux job that installs libclang.
- **`HARNESS_REQUIRE_CC`.** For the ABI layout tests, which need a C compiler: `CC`, else the first
  of `cc`, `gcc` and `clang` that runs. `.github/workflows/harness.yml` sets it on Linux, macOS and
  Windows. The local stages do not set it, so a machine without a compiler can run the suite.

## Where each change belongs

| Location                                                     | What changes here?                                                   |
| ------------------------------------------------------------ | -------------------------------------------------------------------- |
| tools/harness-cli/crates/harness-cli/src/main.rs             | The reusable executable entry point                                  |
| tools/harness-cli/crates/harness-cli/src/lib.rs              | Assembly of shared language and optional host adapters               |
| tools/harness-cli/crates/harness-core/src/cli.rs             | Workflow parsing/dispatch and canonical option names                 |
| tools/harness-cli/crates/harness-core/src/machine.rs         | Compact JSON help and operation semantics                            |
| tools/harness-cli/crates/harness-core/src/repository_tool.rs | Generic executable extension transport                               |
| tools/harness-cli/crates/harness-core/src/verification.rs    | Stage scheduling and verification records                            |
| tools/harness-cli/crates/harness-core/src/task/              | Contract assessment, plan binding, reviews and complete              |
| tools/harness-cli/crates/harness-core/src/evidence/          | Fingerprints, freshness and record/review validation                 |
| tools/harness-cli/crates/harness-adapters/                   | Native language operations, reports and shared compiler helpers      |
| tools/harness-cli/crates/harness-client-claude/              | Optional Claude lifecycle protocol                                   |
| tools/harness-cli/schemas/                                   | Interface shapes; not a user-authored test implementation            |
| tools/harness-cli/fixtures/                                  | Generic native-tool test projects                                    |
| tools/harness/harness.json and policy/                       | This repository's stages, profiles, pins, task decisions and reviews |
| tools/harness/checks/                                        | SDK lint/AST rules, C++ mapping/drift and wrapper selection          |
| tools/harness/tests/                                         | This repository's integration contracts                              |
| tools/harness.sh                                             | Stable SDK launcher and independent bootstrap builds                 |
| <drafts>/                                                    | Checkout-local task drafts and handoff files                         |
| Runtime and shared directories                               | Run `paths --json` to locate logs, jobs and shared records           |

Choose the code to change by the behavior:

- **SDK test.** Adding one changes its native test registration, not the shared runner.
- **Profile or required evidence.** Changing it changes repository policy.
- **Wrapper-mapping rule.** Changing it changes the SDK check utility.
- **New report format.** Supporting one changes a language adapter.
- **Freshness or completion.** Changing it changes the shared engine and requires failure-case
  contracts.
- **New coding client.** It can use the same explicit CLI without Claude; host hooks are extra
  integration.

Bootstrap builds the generic harness and the repository's pubnub-checks utility independently. The
utility is an analyzer, not another harness engine. The shared runner discovers its configured
executable interface at runtime. Compiler-major policy is repository_tool.options.tidy_major. A
check-utility rebuild or declared-input change invalidates old evidence. Generic C99, CTest, CMake
iteration and Apple SDK helpers live in language tooling.

## Documents and task intent

AGENTS.md is tool-neutral. CLAUDE.md adds Claude-specific routing. Engineering docs describe SDK
invariants. Operator docs explain workflow. Shared architecture and maintenance docs are loaded only
for harness work. Schemas describe valid data; the model authors acceptance outcomes, real tests
supply evidence, reviewers assess adequacy, and the CLI evaluates the recorded conditions.

Keep task intent and its original baseline across checkpoint commits. At final handoff regenerate
the source-bound plan, verify and obtain real reviews. `complete` reads evidence; it does not run
tests or perform reviews. Do not weaken task policy or forge approvals to make a new runner pass.
Native OS/device and live-host execution need their own results. A configured CI job is not a
platform pass.

## Rust formatting and installed binaries

From the repository root, check shared Rust formatting with:

```sh
bash tools/harness.sh check rustfmt --manifest-path tools/harness-cli/Cargo.toml
```

Use `tools/harness/Cargo.toml` instead for repository-check Rust. Add `--write` to format a coherent
edit batch. Formatting uses the installed runner during maintenance. After changing harness Rust,
rebuild once the batch is ready, before verifying the new implementation:

```sh
bash tools/harness.sh bootstrap
bash tools/harness.sh verify --profile harness --detach
```

Add a new policy key in this order: the Rust model and its contract test, then `bootstrap` and
`self-check`, then the key in `harness.json` or `policy/`. The policy model rejects unknown keys, so
a key added before the rebuilt runner makes the policy invalid. The hooks then deny every tool call
except Read, Edit and Write under `tools/harness/` by the main conversation or
main-codegen-architect, and `bash tools/harness.sh bootstrap` or `self-check` for every role.
Recover by running `bash tools/harness.sh bootstrap`, or by removing the key with Edit.

Wait for a detached run with exactly one waiter (owner: docs/development/verification.md § Long
profiles and final task jobs). The `harness` profile builds its Cargo contracts in
`tools/harness/target/contracts`, which must not replace the running release binary: runner
replacement invalidates freshness, so rebuilding a runner invalidates previous evidence and may
require another bootstrap. Use the `harness` profile to verify the PubNub integration against the
rebuilt binaries.

Tool-call and prompt hooks do not check staleness; session start, Stop and every command do. A
bootstrap that is interrupted puts the previous binary back. Without a hash tool (`sha256sum`,
`shasum` or `cksum`) bootstrap fails and puts the previous binary back, because the new one could
not be marked current.

Ordinary SDK edits require neither step. An unavailable or incompatible installed runner is a
tooling/setup issue; it does not make the SDK task a harness implementation task. A centrally
supplied HARNESS_BIN is trusted explicitly; local source-content checks cannot prove that an
external binary is up to date. After bootstrap run `self-check`, then `doctor` for the intended
profile. `ready` is installation readiness, not proof that hooks fired, role attribution works, SDK
verification passed, or local allows are safe.

`HARNESS_AUTO_BOOTSTRAP=1` rebuilds a stale runner before an interactive CLI command. Use it only in
an authorized harness task, for an edit-and-run loop on harness Rust code, set on that one command
(`HARNESS_AUTO_BOOTSTRAP=1 bash tools/harness.sh verify --profile harness --detach`). Never export
it in a shell profile, CI, a hook or a git commit: hooks ignore it, the commit hook relies on
HARNESS_STALE_OK instead, and a rebuild prints bootstrap output on stdout. Do not use it while a
detached run or task job is active, or after task-verify: a rebuilt runner makes earlier evidence
stale, so run task-verify again.

## Rust version

The harness is built, linted and tested with one pinned Rust version, on every machine and in CI. A
new Rust release changes nothing here until the pin is changed. The version stands in:

- `tools/harness-cli/rust-toolchain.toml`, for commands that start in the shared workspace and for
  an exported copy of it;
- `tools/harness/rust-toolchain.toml`, for commands that start in that folder;
- the `toolchain:` input of each Rust step in `.github/workflows/harness.yml` and
  `.github/actions/harness/action.yml`, which CI also makes its default version.

The repository root belongs to the C SDK and has no toolchain file. `rustup` looks for the file from
the current folder upward, not from `--manifest-path`, so the launcher reads the version from the
shared workspace and exports it as `RUSTUP_TOOLCHAIN` for `bootstrap` and every stage, unless the
caller already set that variable. Cargo typed by hand at the root with `--manifest-path` uses the
machine's default version: use the launcher, or `cd` into the workspace.
`tools/check-harness-layout.sh` fails when the versions differ or a toolchain file appears at the
root.

By default `rustup` installs a missing pinned version on the first cargo command. A cargo that does
not come from `rustup` ignores the pin: `bootstrap` and `doctor --tools` print a note when cargo is
not at the pinned version. `rust-version` in the `Cargo.toml` files is something else: the oldest
Rust the code supports, not the version used here.

To change the pinned version:

1. Write the new version in both `rust-toolchain.toml` files and in every `toolchain:` input.
2. Run `bash tools/check-harness-layout.sh`.
3. Run `bash tools/harness.sh bootstrap`.
4. Check format and Clippy of both workspaces, with warnings as errors, then run both suites: the
   `harness` profile does it for `tools/harness`, the `harness-shared` profile for
   `tools/harness-cli`. Fix what the new version reports.
5. Commit the new version and the fixes it needs on their own.

## When the harness stops a session

Hooks only gate the agent. The engineer's own terminal is never gated, so every case below has a way
out there. Do not weaken a rule to get out.

Before changing harness Rust or the launcher, keep a copy of the working binary outside the
checkout:

```sh
cp tools/harness-cli/target/release/harness ~/harness-known-good
```

| What you see                                                                                                                                                                                                                                                                                    | Cause                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          | Way out                                                                                                                                                                                                                                                                                                                                                                                                                 |
| ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Every tool but Read is denied: "Harness unavailable"                                                                                                                                                                                                                                            | The binary is missing: a fresh clone, a cleaned `target`, or an interrupted first build (a failed build keeps the previous binary)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             | The agent may run `bash tools/harness.sh bootstrap`. If the build fails because harness source does not compile, the agent cannot edit to fix it: in your terminal, fix or revert the source (`git stash`, or `git checkout -- tools/harness-cli tools/harness`) and run bootstrap. To keep working meanwhile, start Claude Code with `HARNESS_BIN=~/harness-known-good` in its environment; hooks then use that binary |
| Edits denied: "Harness policy is invalid" or policy missing                                                                                                                                                                                                                                     | `tools/harness/harness.json` or a fragment is broken or absent                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 | Edits under `tools/harness/` stay allowed for the main conversation. Otherwise, in your terminal: repair the file or `git checkout --` it, then `bash tools/harness.sh check config`                                                                                                                                                                                                                                    |
| `verify`, `task-verify`, `complete` refuse: sources differ from the binary; session start says the binary is older than its sources                                                                                                                                                             | Harness source changed since the last build                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    | `bash tools/harness.sh bootstrap` (the agent may run it)                                                                                                                                                                                                                                                                                                                                                                |
| `bootstrap` fails: "no hash tool found (need shasum or sha256sum); the binary cannot be marked current"                                                                                                                                                                                         | Neither `sha256sum`, `shasum` nor `cksum` is on PATH, so the new binary has no stamp; the previous binary is kept                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              | Install `shasum` (Perl) or `sha256sum` (coreutils), or put it on PATH, then `bash tools/harness.sh bootstrap`                                                                                                                                                                                                                                                                                                           |
| A tool call hangs, then is blocked                                                                                                                                                                                                                                                              | A pre-tool hook did not answer in time, and both pre-tool hooks are set to block on failure (`"onFailure": "block"` in `.claude/settings.json`). Blocking needs Claude Code 2.1.295 or later: 2.1.294 still runs the hooks but ignores the key, so a failed or timed-out pre-tool hook lets the call through, as before the key was set (owner: docs/development/enforcement.md § Bootstrap and degraded operation)                                                                                                                                                                                                                                                                            | In your terminal: `bash tools/harness.sh self-check`; look for a stuck `harness` process; retry. Check `claude --version`                                                                                                                                                                                                                                                                                               |
| "jq is missing or the hook input is invalid"                                                                                                                                                                                                                                                    | The binary is missing and `jq` is not installed, or the host sent input the launcher cannot parse                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              | Install `jq`; if it is installed, report the input                                                                                                                                                                                                                                                                                                                                                                      |
| "git rm deletes working-tree files …"                                                                                                                                                                                                                                                           | The agent tried to delete an SDK source or a control file                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      | If the deletion is intended, run `git rm -- PATH` in your terminal                                                                                                                                                                                                                                                                                                                                                      |
| `WEAKENING …` and the commit or CI fails                                                                                                                                                                                                                                                        | The ratchet found a weakening harness change                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   | Read the list. If it is intended, acknowledge it yourself: `HARNESS_ALLOW_WEAKENING=1 git commit …` in your terminal, or the CI label applied by a named approver (owner: docs/development/task-workflow.md § Retrospective and policy repair)                                                                                                                                                                          |
| The host prompts, or refuses without a person                                                                                                                                                                                                                                                   | Host permission rules in `.claude/settings.json` § `permissions` (owner: docs/development/enforcement.md § Host permission rules)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              | Answer the prompt. Without a person, commit, archive and edits to the launcher, the policy, the ratchet and CI are refused through the agent; do them in your terminal                                                                                                                                                                                                                                                  |
| `self-check` reports `ready: false` and `broad_local_allow_categories` is not empty                                                                                                                                                                                                             | `.claude/settings.local.json` holds a broad allow rule: a whole shell, interpreter, version-control, removal, network or remote-shell command, reads of the home directory or the whole filesystem, or edits everywhere (bare `Edit` or `Write`, a file tool's `(*)` form, `Edit(~/**)`). In a linked worktree the main checkout's file counts too, because the host applies it there                                                                                                                                                                                                                                                                                                          | Remove the broad rules from your local settings by hand, in a linked worktree also from the main checkout's file. The harness reports only categories and counts; it never prints or edits that file                                                                                                                                                                                                                    |
| `self-check` reports `ready: false` and `local_settings` is `unreadable` or `invalid`                                                                                                                                                                                                           | `.claude/settings.local.json` cannot be read or is not JSON (in a linked worktree, that file or the main checkout's). The host skips such a file, so the deny and ask rules you added to it are off too                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        | Fix the file by hand: make it readable and valid JSON. The harness never prints or edits it                                                                                                                                                                                                                                                                                                                             |
| A later document cannot be written: "Write {file} only after {stage} is approved and current", or "This file declares a {kind} draft"                                                                                                                                                           | Write order (rule `document-order`): a task document is written only after the approvals before it are current                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 | Present the earlier document and wait for the engineer's approval, or revise it when its approval is stale; then `task-approve` it                                                                                                                                                                                                                                                                                      |
| "{ids}: production code for this requirement opens after its Red is recorded"                                                                                                                                                                                                                   | Red gate (rule `red-gate`): for a task at rules version 2 or later, a path that a tested requirement's `coverage_paths` cover opens only when each of its P5 tests has a valid Red entry                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       | Write and register the test, run it focused, then record Red with `bash tools/harness.sh task-red --input TASK.json --run RUN --case TEST=TEXT`. If Red cannot be obtained, the engineer changes the plan and approves it again                                                                                                                                                                                         |
| "{loop} {item}: the repair limit is reached; report BLOCKED with the records. Only the engineer extends it"                                                                                                                                                                                     | Repair limit (rule `repair-limit` for an edit of a production path that the blocked requirement's `coverage_paths` cover; `task-attempt` refuses another attempt): two approaches and the final attempt failed, or the diagnosis was inconclusive or missing                                                                                                                                                                                                                                                                                                                                                                                                                                   | You decide: `bash tools/harness.sh task-attempt --input TASK.json --loop L --item ITEM --extend --decision TEXT` in your terminal, or stop the task                                                                                                                                                                                                                                                                     |
| "Write task-attempt options literally, without quotes, escapes or variables: only the engineer may extend a blocked repair, and the host must see --extend to ask."                                                                                                                             | Rule `repair-extend`: a `task-attempt` command held a quote, a backslash, `$`, a backtick, a brace or a glob character in or next to an option, or `--extend` in a nested or wrapped call, so the host could not see `--extend` to ask you                                                                                                                                                                                                                                                                                                                                                                                                                                                     | The agent writes the command again with plain options and quoted values only; for `--extend` it starts with `bash tools/harness.sh task-attempt` and the host asks you                                                                                                                                                                                                                                                  |
| "task X is active in this checkout; archive it, use a separate worktree, or pass --replace"                                                                                                                                                                                                     | `task-open` was given another task while an unarchived task is active in this checkout and its `task.json` still exists                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        | Archive the active task, use a separate worktree, or run `task-open` again with `--replace`                                                                                                                                                                                                                                                                                                                             |
| "Hook events are sent by the host, not by a command. Run the harness command that does the work; `bash tools/harness.sh help` lists them."                                                                                                                                                      | Rule `shell`, reason id `hook-forgery`: a Bash command called the harness with the command word `hook` (`hook subagent-stop`, `hook plan-approved` and the others). Hook input is caller-supplied, so such a call could write receipts that only the host writes                                                                                                                                                                                                                                                                                                                                                                                                                               | The host sends hook events; run the harness command that does the work. To test a hook, run it in your own terminal                                                                                                                                                                                                                                                                                                     |
| "The ready task's approval or Red records cannot be read, so production code stays closed. Run `bash tools/harness.sh task-assess` and record Red again with task-red."                                                                                                                         | Red gate (rule `red-gate`) failing closed: the ready task's task.json cannot be parsed, its approvals record file `<runtime>/records/approvals/<task id>.json` is absent or invalid, or its plan file cannot be read. An unreadable Red record does not give this text: it lists the tests as waiting for Red                                                                                                                                                                                                                                                                                                                                                                                  | Run `bash tools/harness.sh task-assess --input TASK.json` to see which file fails. Restore the plan file, or have the engineer approve the stages again with `task-approve`; then record Red again with `task-red`                                                                                                                                                                                                      |
| "deviation D-n is applied, but the reviewer did not find it within the intent; revise the entry or run the reviewer again and record the new verdict with task-deviation"                                                                                                                       | `task-assess` and `complete` gap: the newest verdict recorded for the text of an applied deviation is an APPROVE with `within_intent: false`. `task-deviation` records such a verdict, but it does not count for an applied entry                                                                                                                                                                                                                                                                                                                                                                                                                                                              | Revise the entry, or run the deviation reviewer on the current text again, and record its new verdict with `task-deviation --entry D-n`; the newest verdict decides                                                                                                                                                                                                                                                     |
| "cannot approve plan: R1: coverage path P is outside the protected source boundary; a coverage path must be a protected source path so that the Red gate guards it, or for harness maintenance a path under the control paths"                                                                  | `task-approve --stage plan`: a tested requirement names a coverage path that is neither a protected source path nor a path under the control paths (`hooks.control_paths`). A coverage path must be a protected source path or, for harness maintenance, a path under the control paths. Correct the entry in `coverage_paths` of `task.json`, then approve the plan again                                                                                                                                                                                                                                                                                                                     |
| "cannot approve plan: R1: cannot-fail-first needs a review step in the plan"                                                                                                                                                                                                                    | `task-approve --stage plan`: a P5 row is marked `cannot-fail-first` and P4 names no review step for the requirement. Add the review step to P6, name it in P4, and approve again                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| "cannot approve plan: R1: plan.md P5 T-1 must name one registered test, not 'CELL'; name the registered test (for C and C++ the CTest name) in the P5 row, then ask for approval again"                                                                                                         | `task-approve --stage plan`: the test cell of a P5 row is empty, holds more than one word (a command), starts with `-` or is a T id. `task-assess` and `complete` report the same gap for a plan approved earlier, so the approval refuses it first. Write the one registered test name in the cell and ask the engineer for approval again                                                                                                                                                                                                                                                                                                                                                    |
| "cannot approve plan: R1: coverage_mode gate needs a selected profile with a coverage report stage; add the coverage profile to profiles"                                                                                                                                                       | `task-approve --stage plan`: a requirement with `coverage_mode: gate` while no profile in `profiles` has a stage with a `report`. Add the coverage profile to `profiles` in task.json, or drop the gate mode, and approve again                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| "verification ITEM: the repair limit is reached; report BLOCKED with the records. Only the engineer extends it: `task-attempt --loop verification --item ITEM --extend --decision TEXT`" (also for `review ITEM`)                                                                               | Rule `repair-limit`: a verification or review repair loop is blocked, so every protected production path is closed; the test and setup files of the plan stay open. The engineer extends the loop with `task-attempt --loop LOOP --item ITEM --extend --decision TEXT` in their own terminal                                                                                                                                                                                                                                                                                                                                                                                                   |
| `invalid_reason` "the run kept no log to check the failing case against; run it again"                                                                                                                                                                                                          | `task-red`: the run named by `--run` kept no log, or only empty ones, so the failing case cannot be checked; the entry is stored as invalid. Run the focused check again so that its logs are kept and record Red with the new run                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| "This command hides part of its text from the checks and names a protected target. Run the plain command through its harness route." (also "…runs a file that the same command writes…", "…runs too many script files to check…" and "…runs program text from a place the checks cannot read…") | Rule `shell`, reason id `opaque-command`: program text the checks cannot parse (an interpreter's inline program or standard input, an untracked or temporary script of it, an `awk`, `sed` or `vim` command, or the simple command of a word holding an expansion) names the Git directory (other than the output folder), `harness-shared`, `hook` with a harness program, a guard variable or a destructive Git form; or the line runs a file it writes whose content it does not show, or more than eight distinct untracked or temporary script files; or a shell reads a pipe whose source is not literal text or a readable file, or `bash -c` has no script word. A read is refused too | Run the plain command (the shell command, the Git command or the harness route) so that the checks can read it; write a script in one command and run it in a separate one; save fetched or generated program text to a file, read it, and run that file as its own command; run script files in separate commands; read a harness record with the harness command that shows it                                        |
| Hooks do nothing at all                                                                                                                                                                                                                                                                         | `.claude/settings.json` is broken and the host skipped it, or the folder is not trusted                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        | `bash tools/harness.sh self-check` reports missing registrations; fix the JSON                                                                                                                                                                                                                                                                                                                                          |

The last row is the opposite of a lockout and the more dangerous one: with the settings file
skipped, no gate runs and nothing says so inside the session.

## Markdown prerequisites

`check markdown --file FILE` checks and `--write` formats a Markdown file (owner:
docs/development/verification.md § Documentation edits). The operation requires the Prettier version
pinned in `.pre-commit-config.yaml`; the launcher finds it itself (the pre-commit cache install of
that version, then PATH) and does not install dependencies implicitly. Do not set HARNESS_PRETTIER
or HARNESS_CLANG_TIDY: the Bash hook denies them on an agent's command line, and they are for the
engineer's own terminal. Read focused command help when prerequisites or options are unclear.
Preserve 100-column prose wrapping without breaking tables, code examples or indivisible links.

## Evidence

Record what actually ran. A policy plan is not execution evidence, repository integration tests are
not SDK behavior tests, and a host profile is not proof of native macOS/device/CI coverage. Inspect
affected profiles when changing their coverage; do not weaken task requirements to obtain a passing
completion result. Stage logs are stored raw. A stage must not echo credentials. After a rotation
`self-check` shows a hook as observed again after the next event of that kind.

## Profile and stage guidance

Keep each profile's purpose and timing next to its `stages` in `harness.json`, using `description`
and `when`. Individual stages, including those in `policy/`, use `description` to explain their
role. Template instances may override their template's description. Metadata does not select checks
or grant coverage. Array profiles and `profile_info` are accepted by the shared CLI; inline metadata
wins.

After configuration edits, run `bash tools/harness.sh check config --json`. It validates the JSON
Schema, includes, expanded templates and dependency graph without builds or tests. The harness
maintenance profile also runs this check through `harness-config`. SDK edit and commit profiles have
no extra validation or test stage. See the
[shared schema guide](../../harness-cli/schemas/README.md) for syntax and precedence.
