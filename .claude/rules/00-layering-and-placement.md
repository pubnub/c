---
paths:
  - "src/**/*"
  - "include/pubnub/**/*"
---

## Applicable guidance

Keep the core platform-neutral. Feature wire/protocol code belongs to its feature. Preserve the
dependency direction: runtime leaf code cannot call back into core. Do not introduce per-context
global storage. Public headers must not expose internal names.

Before moving code or altering ownership: MUST read docs/engineering/00-layering-and-placement.md §
Layering and dependencies.
