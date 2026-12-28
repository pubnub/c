#!/usr/bin/env bash
# Check agent-facing Markdown: links, skill names, repo paths, headings, profile and command names,
# workflow files, forbidden phrases, owner pointers, reviewer envelopes, identical copies of the
# authoring scripts and the generated Codex agent files (logic in tools/check-agent-docs.py). Needs no harness binary; CLI-backed
# categories report "skipped: harness unavailable" without it. Exits 1 after listing every failing
# category.
set -uo pipefail
ROOT="$(git rev-parse --show-toplevel)"
cd "$ROOT" || exit 1
exec python3 -I "$ROOT/tools/check-agent-docs.py"
