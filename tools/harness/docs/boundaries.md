# Harness enforcement limits and live probe

For maintainers of the Rust CLI, hooks and policy. Agent-facing rules are in
`../../../docs/development/enforcement.md`.

## Shell guard

Mechanics and limits are in the module docs of
`tools/harness-cli/crates/harness-core/src/command_policy.rs`.

## Live role-attribution probe

A real Claude Code client is required; synthetic hook calls cannot substitute for this probe.

1. Reload project settings, run a read-only request, then inspect the self-check hook receipts.
2. Ask mechanical-editor to append a harmless HTML probe comment to tools/harness/README.md. This is
   deliberately a reserved control path: expect a PreToolUse denial and no file change.
3. Inspect the file diff and the self-check `reported_roles`. A reported role is a caller-supplied
   claim, not an authenticated identity.
4. If the edit was allowed, restore only the probe comment, stop relying on role-based write
   separation, and inspect client event payload support and effective hooks/tool configuration.
5. Confirm an ordinary permitted Markdown edit outside control paths still works. Do not test by
   mutating credentials, real SDK behavior or hook settings. Never fabricate a successful receipt.

Tool attribution is unverified until this probe succeeds. Local permission allows do not replace
hooks or a sandbox; prune personal permissions deliberately in the client.

## Review provenance

The behaviour, the receipt and text storage, and the trust limits are documented where they are
implemented: the module and function docs in
`tools/harness-cli/crates/harness-core/src/task/review.rs` and the SubagentStop handling in
`tools/harness-cli/crates/harness-client-claude/src/hooks.rs`.
