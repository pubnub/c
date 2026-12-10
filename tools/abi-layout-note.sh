#!/usr/bin/env bash
# Pre-commit note: printed when a staged public header changes. It never runs the check and never
# fails the commit.
echo 'public headers changed: run `bash tools/harness.sh check abi-layout` for the ABI layout check (not run on commit)'
exit 0
