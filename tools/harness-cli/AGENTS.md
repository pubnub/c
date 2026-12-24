# Reusable harness software

## Scope

Enter this source tree for an explicitly authorized harness task. Ordinary project work uses the
repository operator guide and JSON discovery. Do not add project names, SDK paths, task kinds,
review roles or compiler-version policy to the engine. Language-specific plans/parsers belong in
harness-adapters. Host event translation belongs in the client adapter.

## Discovery and implementation

Use help --json, then help --json --command NAME for focused metadata. Keep option metadata and
runtime validation derived from the same table. Return declared JSON formats without mixing logs
into stdout. Keep full logs on disk and preserve operation-specific exit/payload semantics.

## Verification

Read docs/ARCHITECTURE.md and docs/maintenance.md. Run formatting, Clippy and actual-CLI positive
and failure contracts. Test a clean source export with no repository helper installed. Changes to
repository programs, configuration and inputs must not reuse stale evidence. Never create another
completion evaluator or model-polling loop. A new table test of Bash hook decisions judges its cases
in the test process with `bash_denial_in_process` or `shell_denial_at_in_process`, which send the
first allowed and the first denied case of each test end to end through the binary as well;
assertions that read the activity row keep the end-to-end helper. The in-process helpers need
Nextest, which runs each test in its own process (`bash verify.sh test`). They cover the decision
only: input parsing, the printed output, activity rows, and the degraded and stale-binary paths stay
with end-to-end tests.
