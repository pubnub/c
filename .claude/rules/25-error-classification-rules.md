---
paths:
  - "src/core/**/*"
  - "src/providers/transport/**/*"
  - "include/pubnub/**/*"
---

## Applicable guidance

Preserve the producer/consumer error and response-body contract.

Before changing completion classification, `pubnub_res_t` or diagnostic accessors: MUST read
docs/engineering/25-error-classification-rules.md § Boundary policy.
