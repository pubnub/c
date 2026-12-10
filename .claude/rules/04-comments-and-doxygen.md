---
paths:
  - "src/**/*.{c,h}"
  - "include/**/*.{h,h.in}"
---

## Applicable guidance

Document non-static functions/types and ownership, lifetime and NULL behavior. Keep rationale
self-contained: no internal process references outside TODO/FIXME markers. Preserve meaningful
existing comments and TODO/FIXME markers. Do not add decorative banners.

Before writing or changing a comment or Doxygen block: MUST read
docs/engineering/04-comments-and-doxygen.md § Comments and documentation policy.
