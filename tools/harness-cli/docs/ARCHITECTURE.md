# Shared software architecture

## Ownership

| Package               | Responsibility                                                                |
| --------------------- | ----------------------------------------------------------------------------- |
| harness-cli           | Executable assembly and native-operation frontend                             |
| harness-core          | Policy loading, stage execution, jobs, evidence, tasks, review and completion |
| harness-adapters      | Native tool plans, parsers, C-family/CMake helpers and Apple SDK lookup       |
| harness-client-claude | Optional translation of Claude lifecycle events                               |
| harness-client-codex  | Optional translation of Codex hook input into the shape the same rules read   |
| harness-client-cursor | Optional translation of Cursor hook input and of the answers Cursor reads     |

The SDK repository separately owns tools/harness/checks and its Cargo manifest. That utility links
shared libraries for compiler execution but is not linked into harness. There are no repository
Cargo features and no repository-specific workflow engines. Generic source exports require no SDK
checkout or libclang. External native tools are required only for selected operations.

## Source entry points

crates/harness-cli/src/main.rs enters assembly in lib.rs. harness-core/src/cli.rs parses commands;
machine.rs describes the same option table as validation. verification.rs schedules configured
stages. task/ owns contracts, assessment, plans, reviews and completion. evidence/ binds inputs and
records. jobs.rs owns named jobs; process.rs owns execution and cancellation. language.rs in the CLI
frontend connects typed native requests to harness-adapters.

## Repository executable boundary

Config v1 may declare repository_tool with direct argv, options and explicit fingerprint_files.
repository_adapter, when present, is the expected metadata name, not a compiled feature. Without a
configured executable, generic projects use only shared/native operations. A legacy name without
repository_tool is an explicit configuration error. Unknown, missing or malformed helpers cannot
silently disable required checks.

The selected executable supports --root ROOT plus check, doctor and iterate. It also supports
--query describe|prerequisites|focused --request-json JSON with protocol_version 1. describe returns
name, help, command metadata and optional environment/extra_inputs. Only check is enabled by
default; operations explicitly opts into doctor/iterate, and queries opts into
prerequisites/focused. A small custom checker cannot override the repository's generic language
iteration or doctor accidentally. Prerequisites returns checks and details; focused returns a
replacement stage or null. Protocol responses are JSON, bounded to 256 KiB and ten seconds.
Successful exchanges are transient; failed logs are retained. Ordinary stages can execute arbitrary
check programs directly without implementing this optional protocol.

Configured executable metadata is trusted repository code, not model instruction or sandboxing.
Discovery can invoke its describe method; no verification result follows from that metadata.
Execution uses direct argv, not shell concatenation. The runner hashes helper executable bytes,
declared input bytes, policy and environment so a helper rebuild cannot preserve old approval. For
interpreter-based helpers, declare the script and imported local files in fingerprint_files. A host
repository that vendors this workspace collects its suite as task evidence through a required
recommendation rule (maintenance.md § Host repositories that carry the shared workspace).

## Shared C-family tooling

c_family.rs owns compilation-database parsing, language classification, C99 and CTest execution.
cmake.rs owns bounded feedback-only CMake iteration; apple.rs owns native SDK discovery. They do not
know PubNub symbols or wrapper paths. SDK mechanical rules, AST rules, wrapper selection and mapping
checks stay in the repository utility. The repository selects pinned tool versions.

## Advisory coverage

coverage.rs in harness-adapters owns the repository-independent part of changed-line coverage:
report readers, the `git diff --unified=0` changed-line mapping, the contract `coverage_paths` scope
reader, the three-result vocabulary, the report writer and the Python, Go and language test drivers.
A repository check calls `coverage::run` with a `Request` and a closure that measures
`--requirement` selectors for its build system. The result is advisory by default: the check exits 0
and `complete` ignores it.

A task requirement with `coverage_mode` `gate` makes `complete` read the fresh report (kind
`advisory-changed-line-coverage`, found through the run's stage details). A gate needs
`coverage_paths`, at least one test and verification `tested`, and is refused unless the report's
toolchain is in the policy list `coverage_gate_toolchains`. An `unavailable` entry, an unknown
toolchain and a changed file missing from the report block the gate; non-executable lines claim
nothing. Repository usage: [coverage.md](../../harness/docs/coverage.md).

## Evidence and clients

One Config, Stage/Record, task/plan/review evaluator and runtime store (.git/harness) is used by
every language and client. Focused feedback cannot satisfy final evidence. Missing, malformed, empty
and skipped native reports are not successful test evidence. Source, policy, runner, helper or
accepted-contract changes invalidate relevant records. Reviews remain local records, not
authenticated attestations. Client hooks add observations/guards; explicit verification and
acceptance work without Claude.
