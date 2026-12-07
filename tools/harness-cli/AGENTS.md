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
completion evaluator or model-polling loop.
