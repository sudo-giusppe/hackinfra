#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ART="$ROOT/.artifacts"

mkdir -p "$ART"

echo "building static guest init"
docker run --rm \
  -v "$ROOT/guest:/src:ro" \
  -v "$ART:/out" \
  alpine:3.20 sh -c '
    set -e
    apk add --no-cache gcc musl-dev linux-headers >/dev/null
    gcc -static -O2 -Wall -Wextra -o /out/init /src/init.c
  '

rm -rf "$ART/rootfs"
mkdir -p "$ART/rootfs/dev" "$ART/rootfs/proc" "$ART/rootfs/sys" "$ART/rootfs/tmp"
cp "$ART/init" "$ART/rootfs/init"
chmod 0755 "$ART/rootfs/init"

rm -f "$ART/rootfs.ext4"
mkfs.ext4 -q -F -L rootfs -d "$ART/rootfs" "$ART/rootfs.ext4" 64M
echo "rootfs ready: $ART/rootfs.ext4"
ls -lh "$ART/rootfs.ext4"
