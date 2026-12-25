# Coding-agent operator guide

## Discover

Use help --json for the compact index and use detail_argv_template for one command. Use plan --all
--summary --json for repository profiles and task kinds. Use capabilities --adapter LANGUAGE for
typed native requests. Read [machine discovery](machine-interface.md) for JSON fields and exit
semantics. Do not inspect source or every schema to guess commands.

## Work and acceptance

Use repository-defined criteria and decisions; do not inherit PubNub policy or Claude role names.
Run focused feedback while editing, relevant unfiltered checks at milestones, static/staged checks
for checkpoint commits and task-required profiles plus real reviews before complete. Read-only
requests need no task contract. Preserve the original baseline across incremental commits.

Use feedback already returned by edit hooks. Do not run a commit profile to prepare for the same
Git hook. Each repository should give staged checks one owner and keep transitive builds, expensive
analyzers and full suites at milestones or final verification. A staged check may still need to
recheck a file after a partial stage; an edit result does not certify the Git index.

## Boundaries

Use the returned run/job ID and one host-managed waiter. Do not monitor console files or poll with a
model. Missing capabilities are tooling gaps, not permission to rewrite the harness. Explicit CLI
verification works without Claude hooks or subagents. Report independent review unavailable when it
was unavailable. Use maintenance docs only for authorized tool changes.
