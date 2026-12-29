#!/usr/bin/env bash
# Summarize an existing CTest JUnit report; never rerun executables.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
if [ "$#" -ne 1 ] || [ ! -f "$1" ]; then
    echo 'Usage: tests/scripts/test_summary.sh <ctest-junit.xml>' >&2
    exit 2
fi
exec "$ROOT/tools/harness.sh" check junit "$1"
