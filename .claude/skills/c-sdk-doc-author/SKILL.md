---
name: c-sdk-doc-author
description: Write or review PubNub C SDK API docs, Doxygen, examples and development guides from the current source and supported configurations.
---

- Find the public declaration, relevant build options and a representative consumer or test. Verify
  ownership, callback thread, lifetime, cancellation, error behavior and platform assumptions
  relevant to the passage. Mark behavior that still needs verification.
- Before editing a comment or Doxygen block: MUST read docs/engineering/04-comments-and-doxygen.md §
  Comments and documentation policy.
- Route source comment edits through the configured roles. Keep explanatory examples grounded in the
  current build interface. Use c-sdk-migration-guide-writer for legacy transition material.
- Run the appropriate Markdown or source comment checks. Report which example or documentation
  checks actually ran.
