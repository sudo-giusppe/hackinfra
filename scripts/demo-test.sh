#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

for command in initdb pg_ctl createdb; do
    command -v "$command" >/dev/null || {
        echo "missing $command; install PostgreSQL to run make test-demo"
        exit 1
    }
done

cargo build --release

PGROOT=/tmp/opencode/hackinfra-demo-pg
PGDATA="$PGROOT/data"
PGSOCK="$PGROOT"
PGPORT=55434
if [[ -d "$PGDATA" ]]; then
    pg_ctl -D "$PGDATA" -m immediate stop >/dev/null 2>&1 || true
fi
rm -rf "$PGROOT"
mkdir -p "$PGROOT"

initdb -D "$PGDATA" -A trust -U demo >/dev/null
pg_ctl -D "$PGDATA" -o "-p $PGPORT -h 127.0.0.1 -k $PGSOCK" -l "$PGROOT/postgres.log" start >/dev/null
cleanup() {
    pg_ctl -D "$PGDATA" -m immediate stop >/dev/null 2>&1 || true
}
trap cleanup EXIT

createdb -h 127.0.0.1 -p "$PGPORT" -U demo hackinfra

unshare -Urn --map-root-user env \
    ROOT="$ROOT" \
    PG_SOCK="$PGSOCK" \
    PG_PORT="$PGPORT" \
    bash "$ROOT/scripts/demo-test-inner.sh"
