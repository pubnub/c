#!/usr/bin/env bash
# Compatibility shim. Language selection and checking live in Rust.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
exec "$ROOT/tools/harness.sh" check c99 --build "${1:-build/ci-lint}"
