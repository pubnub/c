---
paths:
  - "AGENTS.md"
  - "CLAUDE.md"
  - ".claude/**"
  - "docs/**/*.md"
  - "tools/harness*/**/*.md"
---

## Applicable guidance

- Each fact has one owner; elsewhere point to it or keep one line ending `(owner: path § Heading)`.
- Pointers read `Before <action>: MUST read <path> § <Heading>.` with an exact heading.
- Write current behavior, not change history, dates or "for now" text.
- A table cell holds one atomic fact; conditions and sequences become bullets or steps.
- Run `check markdown --file F --write` on every Markdown file you edit.

Before editing instruction files: MUST read docs/development/instruction-maintenance.md § Owner
table.
