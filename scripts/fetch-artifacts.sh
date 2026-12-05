#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ART="$ROOT/.artifacts"
FC_VERSION="${FC_VERSION:-v1.18.0}"
CI_BASE="${CI_BASE:-https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci/20261202-5d68cf7f7993-0/x86_64}"
KERNEL="${KERNEL:-vmlinux-6.1.188}"

mkdir -p "$ART"

FC_DIR="$ART/release-$FC_VERSION-x86_64"
FC_BIN="$FC_DIR/firecracker-$FC_VERSION-x86_64"
if [[ ! -x "$FC_BIN" ]]; then
  echo "fetching Firecracker $FC_VERSION"
  curl -fsSL -o "$ART/fc.tgz" \
    "https://github.com/firecracker-microvm/firecracker/releases/download/$FC_VERSION/firecracker-$FC_VERSION-x86_64.tgz"
  tar -xzf "$ART/fc.tgz" -C "$ART"
fi

if [[ ! -f "$ART/$KERNEL" ]]; then
  echo "fetching guest kernel $KERNEL"
  curl -fsSL -o "$ART/$KERNEL" "$CI_BASE/$KERNEL"
fi

echo "artifacts ready in $ART"
ls -lh "$FC_BIN" "$ART/$KERNEL"
