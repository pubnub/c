---
paths:
  - "include/**/*"
  - "src/**/*"
  - "tests/**/*"
---

## Applicable guidance

Preserve public API/ABI within the declared version policy. Test observable requirements and failure
paths, including ownership, cancellation and concurrent-request limits. Do not label
platforms/features supported without appropriate evidence.

Before changing a public API, ABI or result type: MUST read
docs/engineering/20-api-security-reliability-quality-rules.md § Language and ABI.
