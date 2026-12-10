---
name: refactor-sdk
description: Restructure C SDK code without intending behavior change. Use for extraction, consolidation, ownership-neutral moves or cleanup where the public surface, invariants and observable behavior must stay identical.
---

## Workflow

1. The public surface must not change. Run the gate with the phase profile:
   `bash tools/harness.sh verify --profile phase --detach`, then
   `bash tools/harness.sh progress --wait`. The stage `public_surface` must pass. It compares the
   declarations under `include/` with the baseline in `tools/public-surface.conf`; a removed or
   changed declaration fails it, and
   `explain RUN --stage public_surface --json | jq -r '.stages[].diagnostics[]'` prints the lines.
   The gate does not see exported library symbols, struct layout from compiler flags or behavior:
   cover those with the existing tests. A failure is a public API change: stop and report the
   removed lines, or revert the change. Never run `tools/public-surface.sh --update`
   (`.claude/rules/17-public-surface-gate.md`).
2. Map callers and the affected area with `docs/engineering/module-map.md`. Keep provider, platform
   and feature-toggle boundaries intact.
3. Write down the invariants that apply: ownership and free paths, lock order and publication, error
   codes and classification, 0-as-default option semantics, allocation-failure behavior, cancel
   versus complete ordering, wire traffic, behavior with features compiled out.
4. Rely on existing tests. Add characterization tests only for invariants nothing covers, and run
   them before and after the change.
5. Do not mix behavior fixes into a refactor; list any you find as follow-ups.
6. Route code through `main-codegen-architect`; verify with `verify-change`. A pure source move
   still follows the functional route.
7. Report every observable difference, however small, then the four closing fields from `AGENTS.md`
   "Reporting". "Refactor" alone is not a compatibility claim.
