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

The `harness` profile is the broad integration gate for harness implementation changes. It checks
layout, both Rust formatting/Clippy roots, shared contracts and repository integration contracts.
Use focused tests while developing. Do not run the broad profile after every edit or checkpoint
commit. A policy-only change needs its affected configuration/stage checks; it does not inherently
require compiling Rust. Documentation-only changes do not inherently require the broad profile.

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

Start exactly one waiter in the same step, using `progress --wait RUN` or `job wait JOB_ID` with an
explicit timeout; do not end a turn with a detached job that has no waiter. The `harness` profile
builds its Cargo contracts in `tools/harness/target/contracts`, which must not replace the running
release binary: runner replacement invalidates freshness, so rebuilding a runner invalidates
previous evidence and may require another bootstrap. Use the `harness` profile for
self-verification.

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

## Markdown prerequisites

`check markdown --file FILE` checks and `--write` formats a Markdown file (owner:
docs/development/verification.md § Documentation edits). The operation requires Prettier 3.6.2 on
PATH or selected by HARNESS_PRETTIER and does not install dependencies implicitly. Read focused
command help when prerequisites or options are unclear. Preserve 100-column prose wrapping without
breaking tables, code examples or indivisible links.

## Evidence

Record what actually ran. A policy plan is not execution evidence, repository integration tests are
not SDK behavior tests, and a host profile is not proof of native macOS/device/CI coverage. Inspect
affected profiles when changing their coverage; do not weaken task requirements to obtain a passing
completion result.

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
