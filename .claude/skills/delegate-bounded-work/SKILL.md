---
name: delegate-bounded-work
description: Delegate substantial factual investigation or exact mechanical edits to a fast scoped worker while keeping semantic decisions and final verification with the coordinator.
---

Before delegating: MUST read docs/development/agent-routing.md § Decide whether to delegate.

1. Keep a small lookup inline; delegate substantial factual tracing or a repetitive specified edit.
2. Select the role from the routing guide. Keep semantic decisions with the coordinator/architect.
3. Supply the root, bounded question or exact edit spec, paths, constraints, evidence and output
   budget. For a non-trivial implementation handoff, confirm the start map is filled or an
   investigator pass is done.
4. Use fresh context and the host's completion notification; background work requires independent
   work to continue. Keep writes disjoint, use separate worktrees for independent writing tasks and
   do not verify a changing tree. Give the worker its validation moment and explicit target/tests or
   milestone profile; use named jobs and one waiter.
5. Check references, uncertainties, scope and the integrated diff before using the result. A
   worker's output is a handoff; use verify-change for applicable final implementation verification.

When selecting a worker model: MUST read docs/development/agent-routing.md § Roles and requested
model tiers. When a task touches control files: MUST read docs/development/agent-routing.md §
Reserved control files.

## Verification handoff

Give workers the validation moment and the explicit target/tests or milestone profile; do not turn
every commit into final acceptance. Before assigning a validation moment: MUST read
docs/development/verification.md § Choose the moment.
