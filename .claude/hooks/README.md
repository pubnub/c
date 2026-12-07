# Project hook wiring

## Invocations

Edit/Write invokes the sensitive-path guard and the unified Rust pre-tool adapter. Read, Bash and
Agent invoke the same Rust adapter once. The adapter applies source/control routing and bounded
command checks; it is not a sandbox.

## Lifecycle

UserPromptSubmit checkpoints each turn; SessionStart is a fallback. SessionStart and SubagentStart
inject the shell rules (owner: tools/harness/harness.json § hooks.shell_rules). Stop reminders apply
to current implementation inputs/task activation, not dirty state inherited by read-only requests.
Setup warnings are passive. Missing or stale binary behavior: a missing binary denies editing-tool
writes until bootstrap; a stale one keeps its installed guards but refuses verification and
completion (owner: docs/development/enforcement.md § Bootstrap and degraded operation). Explicit
verify/complete and installed pre-commit remain strict.

## Integration

See [enforcement rules](../../docs/development/enforcement.md) for prerequisites, shell limitations,
control-file ownership and private permissions. The live role probe is in
`tools/harness/docs/boundaries.md`. Configure hooks once, reload the client after changes, and
distinguish registration from actual receipts.
