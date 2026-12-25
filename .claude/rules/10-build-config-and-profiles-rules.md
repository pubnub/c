---
paths:
  - "CMakeLists.txt"
  - "CMakePresets.json"
  - "cmake/**/*"
  - "**/CMakeLists.txt"
  - "include/**/*.h.in"
  - "tools/harness/harness.json"
---

## Applicable guidance

Use explicit providers and 0/1 feature toggles. Preserve user overrides and feature dependencies.
Verify disabled configurations through compile and link, not syntax-only checks. Host
embedded-profile results do not prove RTOS/bare-metal support.

Run build, test, format and lint tools only through `bash tools/harness.sh`. If no harness operation
does what you need, STOP and write a gap note (command tried, capability expected, why existing
operations cannot do it); do not run the raw tool (owner: AGENTS.md § Validation).

For a wrapper toggle, target or C++ standard change, use `change-cpp-wrapper`. The `cpp` and
`cpp-off-c-only` coverage already exist; do not add profiles for them.

Before changing profiles, providers or limits: MUST read
docs/engineering/10-build-config-and-profiles-rules.md § Profiles.
