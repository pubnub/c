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
# One Rust version: both toolchain files and every toolchain step of the workflows name the same one.
# The repository root belongs to the C SDK and has no toolchain file.
for file in rust-toolchain.toml rust-toolchain; do
    if [ -e "$ROOT/$file" ]; then
        echo "FAIL harness-layout: $file must not exist at the repository root; the pin is in tools/harness-cli and tools/harness" >&2; fail=1
    fi
done
toolchain_channel() { sed -n 's/^channel = "\([^"]*\)"$/\1/p' "$ROOT/$1" 2>/dev/null || true; }
rust_pin="$(toolchain_channel tools/harness-cli/rust-toolchain.toml)"
if [[ ! "$rust_pin" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "FAIL harness-layout: tools/harness-cli/rust-toolchain.toml must pin channel = \"X.Y.Z\", found '$rust_pin'" >&2; fail=1
fi
repo_pin="$(toolchain_channel tools/harness/rust-toolchain.toml)"
if [ "$repo_pin" != "$rust_pin" ]; then
    echo "FAIL harness-layout: Rust version differs: tools/harness-cli/rust-toolchain.toml has '$rust_pin', tools/harness/rust-toolchain.toml has '$repo_pin'" >&2; fail=1
fi
while IFS= read -r file; do
    # For each toolchain step, the value of its `toolchain:` input ("none" when the step has none).
    versions="$(awk '
        function flush() { if (open) print value; open = 0 }
        /^[[:space:]]*-[[:space:]]/ { flush() }
        /uses:[[:space:]]*dtolnay\/rust-toolchain@/ { open = 1; value = "none" }
        open && /^[[:space:]]*toolchain:/ { value = $2; gsub(/["\047]/, "", value) }
        END { flush() }
    ' "$file")"
    while IFS= read -r version; do
        if [ "$version" != "$rust_pin" ]; then
            echo "FAIL harness-layout: ${file#"$ROOT/"}: a rust-toolchain step names toolchain '$version', tools/harness-cli/rust-toolchain.toml has '$rust_pin'" >&2; fail=1
        fi
    done <<<"$versions"
done < <(grep -rlE --include='*.yml' --include='*.yaml' 'uses:[[:space:]]*dtolnay/rust-toolchain@' "$ROOT/.github" 2>/dev/null || true)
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
echo 'PASS harness-layout: reusable CLI and repository checks are separate; launchers executable; one Rust version'
