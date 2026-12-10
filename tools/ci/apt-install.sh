#!/usr/bin/env bash
# CI helper for Debian/Ubuntu runners: install only what is missing.
#
# Usage: tools/ci/apt-install.sh [--llvm VERSION] PACKAGE...
#
# - Bootstraps wget, gpg, lsb_release, jq and CA certificates only when absent.
# - With --llvm, adds the apt.llvm.org repository (signed-by keyring, no apt-key) when needed.
# - Skips apt entirely when every PACKAGE is already installed.
set -euo pipefail

SUDO=""
if [ "$(id -u)" -ne 0 ]; then
  SUDO="sudo"
fi

LLVM_VERSION=""
if [ "${1:-}" = "--llvm" ]; then
  LLVM_VERSION="${2:?--llvm needs a version}"
  shift 2
fi

is_installed() {
  dpkg-query -W -f='${Status}' "$1" 2>/dev/null | grep -q "install ok installed"
}

missing=()
for pkg in "$@"; do
  is_installed "$pkg" || missing+=("$pkg")
done

llvm_list=""
if [ -n "$LLVM_VERSION" ]; then
  llvm_list="/etc/apt/sources.list.d/llvm-${LLVM_VERSION}.list"
fi

if [ "${#missing[@]}" -eq 0 ] && { [ -z "$llvm_list" ] || [ -f "$llvm_list" ]; }; then
  echo "apt-install: all requested packages already installed"
  exit 0
fi

bootstrap=()
command -v wget >/dev/null 2>&1 || bootstrap+=(wget)
command -v jq >/dev/null 2>&1 || bootstrap+=(jq)
if [ -n "$LLVM_VERSION" ]; then
  command -v gpg >/dev/null 2>&1 || bootstrap+=(gnupg)
  command -v lsb_release >/dev/null 2>&1 || bootstrap+=(lsb-release)
  is_installed ca-certificates || bootstrap+=(ca-certificates)
fi

if [ "${#bootstrap[@]}" -gt 0 ]; then
  $SUDO apt-get update -qq
  $SUDO apt-get install -y -qq "${bootstrap[@]}"
fi

if [ -n "$LLVM_VERSION" ] && [ ! -f "$llvm_list" ]; then
  codename="$(lsb_release -cs)"
  keyring="/etc/apt/keyrings/apt.llvm.org.gpg"
  $SUDO install -d -m 0755 /etc/apt/keyrings
  wget -qO- https://apt.llvm.org/llvm-snapshot.gpg.key | gpg --dearmor | $SUDO tee "$keyring" >/dev/null
  echo "deb [signed-by=${keyring}] http://apt.llvm.org/${codename}/ llvm-toolchain-${codename}-${LLVM_VERSION} main" \
    | $SUDO tee "$llvm_list" >/dev/null
fi

if [ "${#missing[@]}" -gt 0 ]; then
  $SUDO apt-get update -qq
  $SUDO apt-get install -y -qq "${missing[@]}"
fi
