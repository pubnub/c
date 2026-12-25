#!/usr/bin/env bash
# Verify this workspace from either a host checkout or a standalone source export.
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")"

usage() {
    echo "Usage: bash verify.sh check | test [TEST_NAME_REGEX]" >&2
    exit 2
}

case "${1:-}" in
    check)
        [[ $# == 1 ]] || usage
        cargo fmt --all --check
        cargo clippy --locked --workspace --all-targets -- -D warnings
        ;;
    test)
        args=(run --locked --release --workspace --profile ci --no-tests=fail)
        if [[ $# == 2 ]]; then
            [[ -n $2 && $2 != */* ]] || usage
            args+=(-E "test(/$2/)")
        elif [[ $# != 1 ]]; then
            usage
        fi
        cargo nextest "${args[@]}"
        ;;
    *)
        usage
        ;;
esac
