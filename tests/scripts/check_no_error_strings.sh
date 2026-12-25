#!/bin/bash
# Verify PUBNUB_CFG_RES_STR=OFF eliminates the labels table.
set -euo pipefail

ARCHIVE="${1:-build/embedded/libpubnub.a}"
if [[ ! -f "$ARCHIVE" ]]; then
    echo "FAIL: archive not found: $ARCHIVE" >&2
    exit 1
fi

# Use POSIX nm (-P) for portability between BSD nm (macOS) and GNU nm (Linux).
if nm -P "$ARCHIVE" 2>/dev/null | \
   grep -E 'pn_(error|res)_(strings|labels|messages|table)' >&2; then
    echo "FAIL: error string table symbols found in embedded build" >&2
    exit 1
fi

# With the table compiled out, error.c.o holds only the empty-string stub.
# Catches heavy code that lands outside the `#if PUBNUB_CFG_RES_STR` guard.
# The default (Berkeley) `size` output has the text size in the first column on
# both GNU (Linux) and BSD (macOS) tools; the member name is in a later column.
# Measured with the CI configuration: stub-only 25 B (macOS, -O0) and 73 B
# (GNU, -O0, includes unwind data); the table adds about 750 B or more. The
# budget sits between the two.
TEXT_BUDGET=128

if ! command -v size >/dev/null 2>&1; then
    echo "SKIP: 'size' not available; text size budget not checked" >&2
    exit 0
fi

TEXT_SIZE=$(size "$ARCHIVE" 2>/dev/null | awk '/error\.c\.o/ { print $1; exit }')
if [[ -z "$TEXT_SIZE" || ! "$TEXT_SIZE" =~ ^[0-9]+$ ]]; then
    echo "FAIL: could not read the error.c.o text size from $ARCHIVE" >&2
    exit 1
fi
if (( TEXT_SIZE > TEXT_BUDGET )); then
    echo "FAIL: error.c.o text size ${TEXT_SIZE} B exceeds ${TEXT_BUDGET} B budget" >&2
    exit 1
fi

exit 0
