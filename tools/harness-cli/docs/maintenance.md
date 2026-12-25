# Shared harness maintenance

## Change the right owner

Repository profiles, compiler pins, SDK checks and review scopes belong to repository integration,
not this tree. Native command plans/parsers belong to harness-adapters. Shared jobs, evidence and
acceptance belong to harness-core. Client event translation belongs to its client adapter.

## Interface work

Update the canonical argument table with each command change. Test help --json and focused command
metadata against execution. Add typed native operation schemas and parser failure fixtures when
extending an adapter. Do not add mandatory schema reading to an ordinary coding-agent workflow.
Discovery and result formats have different meanings; document both exit status and payload fields.

## Checks

Run these commands from the shared workspace root. The workspace carries its own Nextest config in
`.config/nextest.toml` and runs without a host policy, SDK, or installed runner. `check` uses
Rustfmt and Clippy. `test` requires cargo-nextest.

```sh
bash verify.sh check
bash verify.sh test
```

For focused red/green feedback, select the exact registered name. Nextest writes the CI JUnit report
to `target/nextest/ci/junit.xml`.

```sh
bash verify.sh test '^named_regression$'
```

CI also runs the contracts with Cargo's test runner from a clean source export. A host repository
can validate its integration against the built CLI through its own verification entry point.

Test the exported workspace independently of its host repository. Add actual-CLI regressions for
missing/invalid external checks, stale helper bytes, changed policy and acceptance criteria, focused
runs, zero/skipped tests, review scopes and background jobs. A fixture is not proof that native
XCTest, sanitizer or hardware execution ran. Keep logs and report unrun platforms explicitly.

## Rust version

`rust-toolchain.toml` in this workspace pins the Rust version for commands started inside it, also
in an exported copy. `rust-version` in the crates is the oldest supported Rust, not the pin. A host
whose commands start outside this folder passes the version itself, for example as
`RUSTUP_TOOLCHAIN` from its launcher. In the PubNub C SDK, `tools/harness/docs/maintenance.md` §
Rust version owns the pin and the steps to change it.

## Host repositories that carry the shared workspace

A repository that vendors this workspace and changes it must collect this suite as its own evidence.
Otherwise a task that changes the shared CLI is verified only by the host's integration tests. Add
four stages to the host policy: format, Clippy and test stages that run this workspace's commands
with a build directory separate from the installed binary, and a focused test stage whose argv ends
with an empty test filter so that `--tests REGEX` can select cases. Collect
`target/nextest/ci/junit.xml` from the test stages. Put the full test stage in a profile of its own,
and add a recommendation rule for this workspace's path with `"required": true` that names that
profile: `complete` then refuses a task that changed this workspace without a fresh passing run of
the suite, and tasks that did not change it do not pay for it. The stage, profile and rule
definitions in the PubNub C SDK (`tools/harness/harness.json` and
`tools/harness/policy/harness.json`) are a working example; replace its paths with yours.

## Repository program protocol

The external metadata protocol is defined in repository_tool.rs and
schemas/repository-tool.schema.json. Preserve bounded queries, strict version checks and helper-byte
fingerprints. Missing helpers must produce actionable blocked results, never a silent fallback. No
helper may implement a second task, review, job or completion engine. Configured programs are
trusted code; this interface is not a sandbox or authenticated reviewer identity.
