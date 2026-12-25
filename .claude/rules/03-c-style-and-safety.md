---
paths:
  - "src/**/*.{c,h}"
  - "include/**/*.{h,h.in}"
  - "tests/**/*.{c,h}"
---

## Applicable guidance

These C-specific conventions apply to C implementation and C-owned headers. For C++-owned `.h`
files, use the wrapper contract and retain language-neutral safety constraints; do not infer the
language from `.h` alone.

Use the pinned formatter and analysis configuration. Never format `.h.in` templates. Use
`pn_snprintf`/`pn_vsnprintf` and `PUBNUB_STATIC_ASSERT` outside their implementation. Use
constant-left equality comparisons. C99 permits mixed declarations; follow surrounding style. Trace
initialized state and ownership before reading or clearing fields. A NULL check cannot repair an
uninitialized pointer.

Before initializing structs or reading and clearing fields: MUST read
docs/engineering/03-c-style-and-safety.md § Struct initialization and field access safety.
