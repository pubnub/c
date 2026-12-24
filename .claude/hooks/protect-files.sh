#!/bin/bash
# Block agent edits to sensitive paths and to files the release bot writes.
# Known gap: this hook sees only the file tools its matcher names (Edit, MultiEdit, Write,
# NotebookEdit). Edits made through Bash bypass it; the harness command policy and review are the
# controls for those.
set -euo pipefail
if ! file=$(jq -er '.tool_input.file_path // .tool_input.notebook_path // empty'); then
  echo 'Blocked: could not validate the edit path (requires valid hook JSON and jq).' >&2
  exit 2
fi
# Harness task drafts live under .git/harness/tasks (owned by the harness CLI). Allow only that
# folder; a path with a parent-directory segment is never allowed through.
case "$file" in
  */.git/harness/tasks/*|.git/harness/tasks/*)
    case "$file" in
      *..*) ;;
      *) exit 0 ;;
    esac ;;
esac
case "$file" in
  CHANGELOG.md|*/CHANGELOG.md|.pubnub.yml|*/.pubnub.yml)
    echo "Blocked: $file is written by the release bot from PR bodies. Ask a human to change it." >&2
    exit 2 ;;
  *.env|*.env.*|*/secrets/*|*.pem|*.key|id_rsa|id_ed25519|id_ecdsa|*/id_rsa|*/id_ed25519|*/id_ecdsa|.git|*/.git|.git/*|*/.git/*)
    echo "Blocked: $file is a protected path. Ask a human to change it." >&2
    exit 2 ;;
esac
exit 0
