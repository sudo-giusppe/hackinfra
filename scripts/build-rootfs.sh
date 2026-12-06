#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ART="$ROOT/.artifacts"

# Reproducibility inputs. The image and timestamps are fixed; the compiler is
# recorded in the manifest. Set USE_DOCKER=1 to use the pinned Alpine builder
# instead of the host compiler.
ALPINE_IMAGE="${ALPINE_IMAGE:-alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc}"
SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1700000000}"
ROOTFS_UUID="11111111-1111-1111-1111-111111111111"
ROOTFS_HASH_SEED="22222222-2222-2222-2222-222222222222"

mkdir -p "$ART"

if [[ "${USE_DOCKER:-0}" == "1" ]]; then
    echo "building static guest init (docker $ALPINE_IMAGE)"
    docker run --rm \
      -e SOURCE_DATE_EPOCH="$SOURCE_DATE_EPOCH" \
      -v "$ROOT/guest:/src:ro" \
      -v "$ART:/out" \
      "$ALPINE_IMAGE" sh -c '
        set -e
        apk add --no-cache gcc musl-dev linux-headers >/dev/null
        gcc -static -O2 -Wall -Wextra \
          -ffile-prefix-map=/src=. \
          -frandom-seed=hackinfra \
          -fno-ident \
          -Wl,--build-id=none \
          -o /out/init /src/init.c
        touch -d "@$SOURCE_DATE_EPOCH" /out/init
      '
    BUILDER="docker:$ALPINE_IMAGE"
else
    CC="${CC:-gcc}"
    echo "building static guest init (host $CC)"
    "$CC" -static -O2 -Wall -Wextra \
      -ffile-prefix-map="$ROOT/guest=." \
      -frandom-seed=hackinfra \
      -fno-ident \
      -Wl,--build-id=none \
      -o "$ART/init" "$ROOT/guest/init.c"
    touch -d "@$SOURCE_DATE_EPOCH" "$ART/init"
    BUILDER="$("$CC" --version | sed -n "1p")"
fi

# Static hybrid scanner agent (Rust, rustls + webpki roots).
echo "building static scan agent"
cargo rustc --release --bin agent -- \
  -C target-feature=+crt-static \
  --remap-path-prefix "$ROOT=." >/dev/null
cp "$ROOT/target/release/agent" "$ART/agent"
touch -d "@$SOURCE_DATE_EPOCH" "$ART/agent"
cp "$ROOT/corpus.json" "$ART/corpus.json"
cp "$ROOT/guest/corpus.json" "$ART/corpus-basic.json"
touch -d "@$SOURCE_DATE_EPOCH" "$ART/corpus.json" "$ART/corpus-basic.json"

rm -f "$ART/rootfs.ext4"
E2FSPROGS_FAKE_TIME="$SOURCE_DATE_EPOCH" mke2fs -q -F -t ext4 \
  -L rootfs \
  -U "$ROOTFS_UUID" \
  -E "hash_seed=$ROOTFS_HASH_SEED,root_owner=0:0" \
  "$ART/rootfs.ext4" 64M

# Populate the image with an explicit, ordered debugfs script. The staging
# directory order is filesystem-dependent, so mke2fs -d is not reproducible.
DEBUGFS_CMDS="$ART/rootfs.debugfs"
cat > "$DEBUGFS_CMDS" <<EOF
mkdir /dev
mkdir /proc
mkdir /sys
mkdir /tmp
mkdir /evidence
mkdir /workspace
write $ART/init /init
set_inode_field /init mode 0100755
write $ART/agent /agent
set_inode_field /agent mode 0100755
write $ART/corpus.json /corpus.json
set_inode_field /corpus.json mode 0100644
write $ART/corpus-basic.json /corpus-basic.json
set_inode_field /corpus-basic.json mode 0100644
EOF
E2FSPROGS_FAKE_TIME="$SOURCE_DATE_EPOCH" debugfs -w -f "$DEBUGFS_CMDS" "$ART/rootfs.ext4" >/dev/null 2>&1
rm -f "$DEBUGFS_CMDS"

ROOTFS_SHA="$(sha256sum "$ART/rootfs.ext4" | cut -d' ' -f1)"
INIT_SHA="$(sha256sum "$ART/init" | cut -d' ' -f1)"
AGENT_SHA="$(sha256sum "$ART/agent" | cut -d' ' -f1)"
CORPUS_SHA="$(sha256sum "$ART/corpus.json" | cut -d' ' -f1)"
CORPUS_BASIC_SHA="$(sha256sum "$ART/corpus-basic.json" | cut -d' ' -f1)"
KERNEL_SHA="$(sha256sum "$ART/vmlinux-6.1.188" 2>/dev/null | cut -d' ' -f1 || true)"
FC_SHA="$(sha256sum "$ART/release-v1.18.0-x86_64/firecracker-v1.18.0-x86_64" 2>/dev/null | cut -d' ' -f1 || true)"
MKE2FS_VERSION="$(mke2fs -V 2>&1 | sed -n '1s/.*mke2fs //p')"

cat > "$ART/rootfs.manifest.json" <<EOF
{
  "rootfs_sha256": "$ROOTFS_SHA",
  "init_sha256": "$INIT_SHA",
  "agent_sha256": "$AGENT_SHA",
  "corpus_sha256": "$CORPUS_SHA",
  "corpus_basic_sha256": "$CORPUS_BASIC_SHA",
  "kernel_sha256": "$KERNEL_SHA",
  "firecracker_sha256": "$FC_SHA",
  "source_date_epoch": $SOURCE_DATE_EPOCH,
  "builder": "$BUILDER",
  "mke2fs": "$MKE2FS_VERSION",
  "ext4": {
    "size_mib": 64,
    "label": "rootfs",
    "uuid": "$ROOTFS_UUID",
    "hash_seed": "$ROOTFS_HASH_SEED"
  }
}
EOF

echo "rootfs ready: $ART/rootfs.ext4"
echo "rootfs sha256: $ROOTFS_SHA"
ls -lh "$ART/rootfs.ext4"
