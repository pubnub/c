#!/usr/bin/env bash
# Compatibility entry point; the Rust runner owns execution and reporting.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
exec "$ROOT/tools/harness.sh" verify "$@"
