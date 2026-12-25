#!/usr/bin/env bash
# Install the pre-commit framework hook. The index guard runs on every commit.
# Production C changes also select the mechanical lint profile.
set -euo pipefail
ROOT="$(git rev-parse --show-toplevel)"
cd "$ROOT"
command -v pre-commit >/dev/null || {
    echo 'BLOCKED: install pre-commit (brew install pre-commit, or pipx install pre-commit)' >&2
    exit 2
}
HOOK="$(git rev-parse --git-path hooks/pre-commit)"
if [ -L "$HOOK" ]; then rm "$HOOK"; fi
pre-commit install --install-hooks
