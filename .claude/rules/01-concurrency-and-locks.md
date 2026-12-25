---
paths:
  - "src/core/**/*"
  - "src/features/subscribe/**/*"
  - "src/providers/platform/**/*"
  - "src/providers/transport/**/*"
---

## Applicable guidance

Do not call user callbacks, blocking I/O or unbounded operations while holding a context lock. Trace
ownership, initialization, cancellation and teardown before changing lifecycle code. Hardware-sized
reads are not a substitute for C atomics or locks. Use the `change-sdk-contract` skill for
concurrency contract changes.

Before editing locks, publication or cancellation code: MUST read
docs/engineering/01-concurrency-and-locks.md § Lock discipline (non-recursive locks).
