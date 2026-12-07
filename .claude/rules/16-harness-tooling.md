---
paths:
  - "tools/harness/**"
  - "tools/harness-cli/**"
  - "tools/harness.sh"
---

## SDK stages and checks

The harness layout is described in `tools/harness/README.md`. Add a stage to the appropriate file in
`tools/harness/policy/` and select it in the relevant profile. Change task coverage only when the
acceptance requirement changes. A stage that uses an existing operation needs no new Rust dispatch.

For a new SDK check, register its arguments and dispatch in `tools/harness/checks/checks.rs`. Update
repository prerequisites in `tools/harness/checks/lib.rs` when needed. Exercise the public command
in `tools/harness/tests/contracts.rs`.

## Shared CLI

Shared operations, language adapters and evidence behavior are governed by
`tools/harness-cli/AGENTS.md`. Keep SDK-specific rules in the repository utility. Rebuild steps
apply to harness Rust changes, not SDK edits.

Before changing harness policy, checks, hooks or Rust: MUST read tools/harness/docs/maintenance.md §
Select checks by the changed component.
