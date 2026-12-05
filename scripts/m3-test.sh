#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

cargo build --release

# M3 acceptance: the rootfs build must be byte-for-byte reproducible.
echo "checking rootfs reproducibility"
./scripts/build-rootfs.sh >/dev/null
FIRST="$(sha256sum .artifacts/rootfs.ext4 | cut -d' ' -f1)"
./scripts/build-rootfs.sh >/dev/null
SECOND="$(sha256sum .artifacts/rootfs.ext4 | cut -d' ' -f1)"
if [[ "$FIRST" != "$SECOND" ]]; then
    echo "FAIL: rootfs is not reproducible"
    echo "  first:  $FIRST"
    echo "  second: $SECOND"
    exit 1
fi
MANIFEST_SHA="$(jq -r '.rootfs_sha256' .artifacts/rootfs.manifest.json)"
[[ "$MANIFEST_SHA" == "$SECOND" ]] || {
    echo "FAIL: rootfs manifest hash does not match the image"
    exit 1
}
echo "rootfs reproducible: $SECOND"

exec unshare -Urn --map-root-user env ROOT="$ROOT" bash "$ROOT/scripts/m3-test-inner.sh"
