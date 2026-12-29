---
name: c-sdk-test-writer
description: Design and write deterministic C and C++ PubNub SDK regressions from approved behavior and verify the test-first handoff.
---

1. Start with the approved spec and plan. Map each case to a requirement ID and an observable result
   before reading a proposed fix. Read the spec for proof obligations and the plan for test targets,
   fixtures and sequencing. Before editing tests: MUST read docs/development/task-workflow.md §
   Deviations and test-first changes.
2. Follow the closest existing CMocka suite. C tests use `pubnub_add_unit_test`, for example
   `tests/core/future_reentry_units.c`. C++ tests use `pubnub_add_cpp_test`, for example
   `tests/cpp/core/future_units.cpp`. Preserve existing provider and feature guards and the C++11
   lane where relevant. Integration tests depend on their configured credentials and approval.
3. Reuse mock transport, scripted callbacks and existing time or allocation failure fixtures for
   deterministic cases. Keep shared fixtures and registration with `main-codegen-architect`. Return
   the target and expected red condition for the coordinator to run via the harness, then keep the
   accepted assertions stable during implementation. Return the handoff table. The coordinator
   records observed results and case names in the Red record with `task-red` (without a Red record,
   in `red-baseline.md`). A target the plan does not name is `BLOCKED` (owner:
   docs/development/task-workflow.md § Deviations and test-first changes).
4. Ask the coordinator about ambiguous behavior. Change an assertion only after the applicable
   deviation review or engineer approval. Explain which requirement and proof changed.
