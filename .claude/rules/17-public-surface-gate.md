---
paths:
  - "tools/public-surface.sh"
  - "tools/public-surface.conf"
  - "include/**"
---

## Public surface gate

The stage `public_surface` in profile `phase` compares the public C declarations under `include/`
with the baseline in `tools/public-surface.conf`. Additions pass. A removed or changed declaration
fails the stage and blocks `complete`.

Agents never run `tools/public-surface.sh --update`. The user runs it after approving an intended
break, types `accept` at the prompt, and commits the conf. If the gate fails, restore the
declaration, or stop and report the removed lines to the user.

Agents never edit `tools/public-surface.conf` to move the baseline; the release bot moves it at
release time.

Before changing the gate or its config: MUST read tools/harness/docs/maintenance.md § Select checks
by the changed component.
