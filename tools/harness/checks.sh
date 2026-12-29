#!/usr/bin/env bash
# Low-level repository check utility; normal callers use tools/harness.sh.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
suffix=""
case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) suffix=".exe";; esac
bin="$ROOT/tools/harness/target/release/pubnub-checks$suffix"
if [ ! -x "$bin" ]; then
    echo 'BLOCKED: repository checks are not built; run bash tools/harness.sh bootstrap' >&2
    exit 2
fi
exec "$bin" "$@"
