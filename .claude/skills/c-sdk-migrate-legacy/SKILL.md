---
name: c-sdk-migrate-legacy
description: Port an application from legacy pubnub/c-core to the current C SDK using verified API and behavior mappings.
---

1. Use c-sdk-migration-guide-writer to pin both revisions and build the affected mapping.
2. Identify consumer entry points and tests. Put observable behavior in the spec and list source,
   build, and test edits in the plan. Bring unresolved ownership, lifecycle and provider decisions
   to engineer review before editing. Before drafting the artifacts: MUST read
   docs/development/task-workflow.md § Before editing.
3. Migrate one coherent flow at a time. Preserve callback ordering, cancellation, result/error
   semantics, and resource cleanup where promised. Validate compile and link, then run a
   deterministic regression for changed behavior. Avoid inventing an API for a missing legacy
   equivalent.
4. Report tested configurations, remaining incompatibilities, and when a deployment requires a
   native platform or live integration check.
