---
name: fix-sdk-defect
description: Investigate and fix a C SDK defect with a deterministic regression test. Use for incorrect behavior, crashes, leaks, races, cancellation failures or protocol regressions.
---

## Workflow

1. Establish expected versus observed behavior and affected provider/configuration. Classify C-core,
   wrapper or boundary failures; use `change-cpp-wrapper` only for wrapper impact. Classify the
   cause: service or configuration, contract mismatch, timing or resource lifetime, or SDK defect.
   Link the originating issue or support record. Record SDK version, provider, relevant flags, and
   the smallest sanitized input or event sequence needed to reproduce the symptom. Ask for the
   missing detail that would distinguish the likely causes. A cause or fix proposed in the report is
   one hypothesis among the likely causes, not the diagnosis (owner:
   docs/development/task-workflow.md § Reported sources).
2. Delegate bounded factual tracing to repo-investigator when it would keep large searches out of
   main context; keep causal/architectural judgment with the coordinator/architect. Use
   delegate-bounded-work for its handoff. Before reading the applicable ownership/lifecycle/error
   contract: MUST read docs/engineering/README.md § all. Resolve conflicting memories against source
   and authoritative contracts.
3. Build the smallest deterministic reproducer. Prefer scripted transport, fake time, allocator
   failure injection and fixed seeds over live-service timing.
4. Demonstrate failure before the correction and record it as Red. When it cannot fail first, the
   plan row says `cannot-fail-first` with the reason. Do not call a hypothesis confirmed until the
   reproducer ran. Assert externally observable behavior and boundary cases. A guard or mitigation
   needs a test that reaches its condition first (owner: docs/development/task-workflow.md §
   Deviations and test-first changes).
5. Route implementation through the implementer (main-codegen-architect). Follow `verify-change` for
   verification, independent review and revisions. Add TSan for shared state, ASan/UBSan for
   ownership/memory, and portable lanes for configuration boundaries. For a race, name the field and
   its threads in the plan's Shared state entry and follow `change-sdk-contract` step 6 (owner:
   docs/development/task-workflow.md § Before editing).
6. Report the fixed trigger, behavior, regression evidence and remaining limitations, then the four
   closing fields from `AGENTS.md` "Reporting".
