# Repository harness: start here

## Scope

This directory owns this SDK's policy, profiles, review requirements and custom checks. The reusable
runner and language adapters live in ../harness-cli. The operator entry point is:

```sh
bash tools/harness.sh help --json
```

Humans may omit --json for text help. All coding clients use the same explicit workflow; Claude
hooks are optional additional integration, not a requirement for task acceptance.

## Discover without guessing

Read the command index's id, summary and detail_argv_template. Request only the needed command's
details:

```sh
bash tools/harness.sh help --json --command verify
bash tools/harness.sh plan --all --summary --json
bash tools/harness.sh inspect --section tasks --json
bash tools/harness.sh capabilities --repository
bash tools/harness.sh help --json --command 'check cpp-drift'
```

For language operations use capabilities --adapter LANGUAGE. For a document shape, request one
schema with schema --name task; do not load every schema. The JSON field contract and examples are
in [the machine interface guide](../../docs/development/harness-machine-interface.md).

JSON discovery describes available interfaces and policy; it is not verification evidence. Read
stdout as JSON, stderr as diagnostics, and preserve the process exit code. Exit zero alone is not
always a pass: assessment has ready, status has fresh and completion has complete/missing.

## What to run and when

Read [verification](../../docs/development/verification.md) for edit, focused iteration, component
milestone, checkpoint commit and final acceptance. Read
[task workflow](../../docs/development/task-workflow.md) for contract authoring and review order. A
commit is not a request to rerun the final matrix. A read-only question needs no implementation
contract. Long runs use the returned ID and one host-managed waiter, not model polling (owner:
docs/development/verification.md § Long profiles and final task jobs).

## What belongs where

| Location            | Owner and purpose                                                                                          |
| ------------------- | ---------------------------------------------------------------------------------------------------------- |
| harness.json        | SDK policy entry point and selected repository executable                                                  |
| policy/             | Eight stage fragments: native, sanitizers, matrix, compilers, integration, harness, dependencies, coverage |
| checks/             | Rust implementation of SDK rules, AST checks and wrapper mapping consistency                               |
| checks.sh           | Low-level utility launcher; ordinary agents use tools/harness.sh                                           |
| tests/              | Integration tests against the reusable runner plus SDK check utility                                       |
| docs/coverage.md    | Detailed SDK lane coverage; retrieve when needed                                                           |
| ../harness-cli/     | Reusable software; inspect only for an authorized harness task                                             |
| ../../.git/harness/ | Local generated state is in the Git directory (.git/harness/), not this directory                          |

SDK policy selects the C++ mapping check for local or CI runs. Bootstrap builds `pubnub-checks`
separately; the shared runner invokes it when the selected stage requires it.

## Maintenance boundary

For an SDK task, do not explore or change runner source, schemas or maintenance history just to
learn commands. Use discovery and bounded diagnostics first. If no harness operation does what you
need, STOP and report a tooling gap; do not silently expand an SDK assignment into harness
development (owner: AGENTS.md § Validation).

Only when changing harness files, read [repository maintenance](docs/maintenance.md). It selects
checks by the files and behavior changed and links to shared software maintenance when needed.
Changing SDK source or SDK tests does not require the harness profile or a runner rebuild.

## Compiler coverage

Use explicit profiles gcc, clang or appleclang when compiler compatibility is a task requirement.
The host profiles phase/cpp and sanitizer profiles retain the configured host compiler; their names
do not assert a compiler family. Read the effective report, not the compiler executable basename.
See [toolchain checks](docs/toolchains.md) for selection, reports and timing.

## Feature and dependency configurations

Read [configuration coverage](docs/configuration-coverage.md) when selecting feature, dependency or
provider checks. The opt-in `config-contracts` and `no-optional-deps` profiles complement
`portable`.
