#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

cargo build --release
exec unshare -Urn --map-root-user env ROOT="$ROOT" bash "$ROOT/scripts/m5-test-inner.sh"
