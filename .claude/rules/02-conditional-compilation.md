---
paths:
  - "src/**/*"
  - "include/pubnub/**/*"
  - "cmake/**/*"
---

## Applicable guidance

`PUBNUB_ENABLE_*` values are defined as 0 or 1: do not test their definedness. Preserve feature-hint
ABI fields. Use runtime constant guards only where declarations/types remain valid; compile and link
the disabled configuration on required toolchains.

For the wrapper build toggle `PUBNUB_ENABLE_CPP_WRAPPER`, target creation is separate from runtime
constant guards; use the `change-cpp-wrapper` skill.

Before adding or changing a preprocessor guard: MUST read
docs/engineering/02-conditional-compilation.md § When to use `#if` instead.
