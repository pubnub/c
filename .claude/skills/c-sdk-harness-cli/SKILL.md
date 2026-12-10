---
name: c-sdk-harness-cli
description: Agent-facing guide to the harness CLI: which commands to discover operations, read schemas, read task policy, and where runtime files live.
---

Run every command from the repository root as `bash tools/harness.sh ...`.

- **Discover.** `help --json` lists operations; `help --json --command ID` describes one.
- **Task policy and kinds.** `inspect --section tasks --json` returns `task_types` with
  `required_approvals`, `required_reviews`, `required_coverage` and `required_decisions`.
- **Profiles.** `plan --all --summary --json`.
- **Schemas.** `schema --name NAME`. The names are the `--name` enum in
  `help --json --command schema`. Never read `tools/harness-cli/schemas/` files or `harness.json` by
  shell to learn a field.
- **Paths.** `paths --json` locates drafts, runtime and shared directories.
- **Output.** stdout is the result and the exit code is the verdict. Read fields with `--json | jq`.
  Never pipe harness output into head, tail, grep, sed, awk, cut or tr.
- **Writes.** Use Edit or Write only. Shell writes to control paths or SDK source paths are denied.
- **Raw tools.** cmake, ctest, ninja, make, clang-format, clang-tidy, cargo, gersemi and prettier
  are denied. Find the operation with `help --json`. If none exists, write a tooling gap note.
- **Long jobs.** Start with `--detach` and start exactly one waiter in the same step.

Before any harness operation: MUST read AGENTS.md § Validation.

Before writing a tooling gap note: MUST read docs/development/verification.md § Tooling gap.
