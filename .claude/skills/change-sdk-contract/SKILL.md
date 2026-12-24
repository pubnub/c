---
name: change-sdk-contract
description: Change a C SDK API, provider, lifecycle, concurrency or feature-toggle contract. Use when ownership, ABI, locking, cancellation, build configuration or conditional symbols change.
---

## Workflow

1. Read only the applicable guides. For architecture/ownership changes, read the matching rule and
   its Why line. Use a bounded investigator for caller facts if useful; the architect retains the
   semantic decision. If the change reverses a rule, edit the rule and its Why in the same change.
   Before reading any guide: MUST read docs/engineering/README.md § all.
2. For public C signature/ownership/error changes, check whether wrapper mappings are affected; use
   `change-cpp-wrapper` for that boundary:
   - Any change to a public header in `include/pubnub/` requires the matching wrapper and
     `cpp-wrapper-mapping.md` change in the same change (`cpp-drift` fails otherwise; owner:
     docs/engineering/cpp-wrapper.md § Sync rule); run the `cpp` profile. Pure internal C changes
     need no wrapper reference.
   - Trace initialization, ownership transfer, completion/cancel ordering and teardown. Identify all
     consumers, including partial-init and disabled-feature paths.
   - When a public header changes: MUST read docs/engineering/cpp-wrapper.md § Sync rule.
3. Define behavioral and compile/link acceptance checks. Measure layout/stack claims on the relevant
   ABI/toolchain; LP64 host results do not establish ILP32 behavior. A guard or mitigation needs a
   test that reaches its condition first (owner: docs/development/task-workflow.md § Deviations and
   test-first changes).
4. If request or response semantics change, obtain the operation spec (id/path and revision) and
   record it in the task. If it is missing or contradicts current behavior, stop and report the gap.
   Do not infer the wire format from existing code or from behavior scenarios.
5. Preserve 0-as-default option semantics, optional vtable-slot compatibility and the core/runtime
   dependency direction. Document intentional compatibility changes.
6. For toggles, verify effective generated configuration and compile/link disabled code. For
   concurrency, prove synchronization under the C memory model, then run TSan where supported.
   - Before the plan is approved, list each field the change adds or newly accesses from more than
     one thread in the plan's Shared state entry, with its writer and reader threads and its rule
     (owner: docs/development/task-workflow.md § Before editing). A size, count or pointer counts: a
     hardware-sized access is not a C11 atomic.
   - `PUBNUB_ATOMIC_*` covers `uint8_t` only. A wider shared field uses the context lock, or a new
     portability macro in `pubnub_compat.h`, which is a public header change and a design-choice
     case: offer the user a deep-tier seat, and proceed at standard tier if they decline (owner:
     docs/development/agent-routing.md § Deep-tier seats).
   - Cite the `tsan-*` label of each affected transport for every requirement that touches a listed
     field.
7. Dispatch implementation and use `verify-change`. Add required target evidence; explicitly
   distinguish embedded host configurations from real cross-toolchain/hardware results.
8. Close with the four fields from `AGENTS.md` "Reporting".
