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

These checks apply when changing this shared workspace, not merely using its executable. They are
for a standalone export only: run the following from the shared workspace root. In a host
repository, use its maintenance entry point for launcher commands, repository integration tests and
rebuilding the installed runner.

```sh
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --release --workspace -- --test-threads=1
```

Test the exported workspace independently of its host repository. Add actual-CLI regressions for
missing/invalid external checks, stale helper bytes, changed policy and acceptance criteria, focused
runs, zero/skipped tests, review scopes and background jobs. A fixture is not proof that native
XCTest, sanitizer or hardware execution ran. Keep logs and report unrun platforms explicitly.

## Repository program protocol

The external metadata protocol is defined in repository_tool.rs and
schemas/repository-tool.schema.json. Preserve bounded queries, strict version checks and helper-byte
fingerprints. Missing helpers must produce actionable blocked results, never a silent fallback. No
helper may implement a second task, review, job or completion engine. Configured programs are
trusted code; this interface is not a sandbox or authenticated reviewer identity.
