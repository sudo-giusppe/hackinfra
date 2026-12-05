#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

cargo build --release

# Unprivileged user + network namespace: gives us CAP_NET_ADMIN for the TAP
# device without root. The network namespace has no uplink, so the guest can
# only reach the host side of its TAP.
exec unshare -Urn --map-root-user "$ROOT/target/release/hackinfra" spike
