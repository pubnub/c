#!/usr/bin/env bash
# Validate ownership boundaries and tracked modes; no builds or model calls.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
fail=0
for old in src crates schemas fixtures; do
    if [ -d "$ROOT/tools/harness/$old" ]; then
        echo "FAIL harness-layout: obsolete mixed tree remains: tools/harness/$old" >&2
        fail=1
    fi
done
for file in tools/harness-cli/Cargo.toml tools/harness-cli/crates/harness-cli/src/main.rs tools/harness/Cargo.toml tools/harness/checks/main.rs tools/harness/harness.json; do
    if [ ! -f "$ROOT/$file" ]; then echo "FAIL harness-layout: missing $file" >&2; fail=1; fi
done
if grep -Eq '^\[package\]|^\[\[bin\]\]' "$ROOT/tools/harness-cli/Cargo.toml"; then
    echo 'FAIL harness-layout: shared root must be a virtual workspace' >&2; fail=1
fi
if grep -q 'harness-pubnub\|features pubnub\|dep:harness-pubnub' "$ROOT/tools/harness-cli/crates/harness-cli/Cargo.toml"; then
    echo 'FAIL harness-layout: repository code must not be compiled into the shared CLI' >&2; fail=1
fi
if ! grep -Fq -- '-p harness-cli --bin harness' "$ROOT/tools/harness.sh" || ! grep -Fq -- '--bin pubnub-checks' "$ROOT/tools/harness.sh"; then
    echo 'FAIL harness-layout: bootstrap must build runner and repository utility independently' >&2; fail=1
fi
if ! git_root="$(git -C "$ROOT" rev-parse --show-toplevel 2>/dev/null)"; then
    echo 'FAIL harness-layout: a Git checkout is required to verify tracked modes' >&2; exit 1
fi
if [ "$(cd "$git_root" && pwd -P)" != "$ROOT" ]; then
    echo 'FAIL harness-layout: expected this repository root, not an enclosing checkout' >&2; exit 1
fi
for file in tools/harness.sh tools/harness/checks.sh tools/check-harness-layout.sh; do
    case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) ;; *)
        if [ ! -x "$ROOT/$file" ]; then echo "FAIL harness-layout: $file must be executable" >&2; fail=1; fi;;
    esac
    tracked="$(git -C "$ROOT" ls-files --stage -- "$file")"
    if [ "${tracked%% *}" != 100755 ]; then echo "FAIL harness-layout: tracked mode must be 100755: $file" >&2; fail=1; fi
done
if [ "$fail" -ne 0 ]; then exit 1; fi
echo 'PASS harness-layout: reusable CLI and repository checks are separate; launchers executable'
