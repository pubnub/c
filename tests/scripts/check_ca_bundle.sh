#!/bin/bash
# Validate a PEM CA bundle: every certificate block must parse with openssl
# and must not be expired. Self-signed certificates (roots) must also verify
# against themselves, which catches bit flips in the signature or TBS data that
# a plain parse accepts.
#
# Usage: check_ca_bundle.sh <bundle.pem> [expected-certificate-count]
set -euo pipefail

BUNDLE="${1:-}"
EXPECTED="${2:-}"

if [[ -z "$BUNDLE" || ! -f "$BUNDLE" ]]; then
    echo "FAIL: bundle not found: '$BUNDLE'" >&2
    exit 1
fi
if ! command -v openssl >/dev/null 2>&1; then
    echo "FAIL: openssl not found" >&2
    exit 1
fi

begins=$(grep -c -e '-----BEGIN CERTIFICATE-----' "$BUNDLE" || true)
ends=$(grep -c -e '-----END CERTIFICATE-----' "$BUNDLE" || true)
if [[ "$begins" -eq 0 || "$begins" -ne "$ends" ]]; then
    echo "FAIL: unbalanced or empty bundle (BEGIN=$begins END=$ends): $BUNDLE" >&2
    exit 1
fi
if [[ -n "$EXPECTED" && "$begins" -ne "$EXPECTED" ]]; then
    echo "FAIL: expected $EXPECTED certificates, found $begins: $BUNDLE" >&2
    exit 1
fi

tmp="$(mktemp -d "${TMPDIR:-/tmp}/pn_ca_bundle.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT

# Split into one file per certificate block.
awk -v dir="$tmp" '
    /-----BEGIN CERTIFICATE-----/ { n++; out = sprintf("%s/cert_%03d.pem", dir, n); inblk = 1 }
    inblk { print > out }
    /-----END CERTIFICATE-----/ { inblk = 0; close(out) }
' "$BUNDLE"

parsed=0
status=0
for f in "$tmp"/cert_*.pem; do
    if ! subject=$(openssl x509 -in "$f" -noout -subject 2>/dev/null); then
        echo "FAIL: $(basename "$f") does not parse as an X.509 certificate" >&2
        status=1
        continue
    fi
    if ! openssl x509 -in "$f" -noout -checkend 0 >/dev/null 2>&1; then
        echo "FAIL: expired certificate: $subject" >&2
        status=1
        continue
    fi
    issuer=$(openssl x509 -in "$f" -noout -issuer 2>/dev/null | sed 's/^issuer=//')
    if [[ "${subject#subject=}" == "$issuer" ]] \
        && ! openssl verify -check_ss_sig -CAfile "$f" "$f" >/dev/null 2>&1; then
        echo "FAIL: self-signature check failed: $subject" >&2
        status=1
        continue
    fi
    parsed=$((parsed + 1))
done

if [[ "$parsed" -ne "$begins" ]]; then
    status=1
fi
if [[ "$status" -ne 0 ]]; then
    echo "FAIL: $parsed of $begins certificates valid: $BUNDLE" >&2
    exit 1
fi
echo "OK: $parsed certificates valid: $BUNDLE"
