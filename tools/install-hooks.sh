#!/usr/bin/env bash
# Install the pre-commit framework hooks (pre-commit and commit-msg stages). The index guard runs on
# every commit; the commit-msg stage checks the message format.
# Production C changes also select the mechanical lint profile.
set -euo pipefail
ROOT="$(git rev-parse --show-toplevel)"
cd "$ROOT"
command -v pre-commit >/dev/null || {
    echo 'BLOCKED: install pre-commit (brew install pre-commit, or pipx install pre-commit)' >&2
    exit 2
}
# Hook types come from default_install_hook_types of .pre-commit-config.yaml, e.g. [ a, b ].
TYPES=()
LINE="$(grep -E '^default_install_hook_types:' .pre-commit-config.yaml || true)"
LIST="${LINE#*[}"
LIST="${LIST%%]*}"
if [ -n "$LINE" ]; then
    IFS=',' read -ra PARTS <<<"$LIST"
    for part in "${PARTS[@]}"; do
        part="${part#"${part%%[![:space:]]*}"}"
        part="${part%"${part##*[![:space:]]}"}"
        [ -n "$part" ] && TYPES+=("$part")
    done
fi
if [ "${#TYPES[@]}" -eq 0 ]; then TYPES=(pre-commit commit-msg); fi
ARGS=()
for type in "${TYPES[@]}"; do
    HOOK="$(git rev-parse --git-path "hooks/$type")"
    if [ -L "$HOOK" ]; then rm "$HOOK"; fi
    ARGS+=(--hook-type "$type")
done
pre-commit install --install-hooks "${ARGS[@]}"
