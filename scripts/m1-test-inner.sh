#!/usr/bin/env bash
set -euo pipefail

ip link set lo up

export HACKINFRA_WORK=/tmp/opencode/hackinfra-m1
export HACKINFRA_EVIDENCE=/tmp/opencode/hackinfra-m1-evidence
export BIND=127.0.0.1:18081
export MAX_CONCURRENT=1
rm -rf "$HACKINFRA_WORK" "$HACKINFRA_EVIDENCE"

# Authorized target for the test: a listener inside the same network namespace.
python3 - <<'PY' &
import socket

s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", 9000))
s.listen(16)
while True:
    try:
        c, _ = s.accept()
        c.close()
    except OSError:
        break
PY
LISTENER=$!

"$ROOT/target/release/hackinfra" serve &
SERVER=$!
cleanup() {
    kill "$SERVER" "$LISTENER" 2>/dev/null || true
    wait "$SERVER" "$LISTENER" 2>/dev/null || true
}
trap cleanup EXIT

for _ in $(seq 1 200); do
    if curl -sf "http://127.0.0.1:18081/v1/healthz" >/dev/null; then
        break
    fi
    sleep 0.05
done
curl -sf "http://127.0.0.1:18081/v1/healthz" >/dev/null

BODY='{"investigation_id":"m1-test-1","tenant_id":"acme","target":{"host":"10.200.255.1","ports":[9000],"criticality":"high","authorization_ref":"authz-1"},"budget":{"max_tokens":1000,"deadline_seconds":60}}'

CODE=$(curl -s -o /tmp/m1-create.json -w '%{http_code}' \
    -H 'content-type: application/json' -d "$BODY" \
    "http://127.0.0.1:18081/v1/investigations")
[[ "$CODE" == "201" ]] || { echo "expected 201, got $CODE"; cat /tmp/m1-create.json; exit 1; }

STATE=""
for _ in $(seq 1 300); do
    curl -s "http://127.0.0.1:18081/v1/investigations/m1-test-1" -o /tmp/m1-job.json
    STATE=$(jq -r '.state' /tmp/m1-job.json)
    [[ "$STATE" == "DESTROYED" ]] && break
    [[ "$STATE" == "FAILED" || "$STATE" == "CANCELLED" ]] && { cat /tmp/m1-job.json; exit 1; }
    sleep 0.05
done
[[ "$STATE" == "DESTROYED" ]] || { echo "job ended in $STATE"; cat /tmp/m1-job.json; exit 1; }

[[ "$(jq -r '.result.reachable' /tmp/m1-job.json)" == "true" ]]
[[ "$(jq -r '.result.egress_blocked' /tmp/m1-job.json)" == "true" ]]

for state in REQUESTED VALIDATED SCHEDULED PROVISIONING RUNNING COLLECTING DESTROYED; do
    [[ "$(jq -r --arg s "$state" '[.events[].state] | index($s)' /tmp/m1-job.json)" != "null" ]] || {
        echo "missing state $state"
        cat /tmp/m1-job.json
        exit 1
    }
done

CODE2=$(curl -s -o /tmp/m1-dup.json -w '%{http_code}' \
    -H 'content-type: application/json' -d "$BODY" \
    "http://127.0.0.1:18081/v1/investigations")
[[ "$CODE2" == "200" ]] || { echo "idempotent create expected 200, got $CODE2"; cat /tmp/m1-dup.json; exit 1; }

COUNT=$(curl -s "http://127.0.0.1:18081/v1/investigations" | jq 'length')
[[ "$COUNT" == "1" ]] || { echo "expected one job, found $COUNT"; exit 1; }

C1=$(curl -s -o /dev/null -w '%{http_code}' -X POST "http://127.0.0.1:18081/v1/investigations/m1-test-1/cancel")
C2=$(curl -s -o /dev/null -w '%{http_code}' -X POST "http://127.0.0.1:18081/v1/investigations/m1-test-1/cancel")
[[ "$C1" == "200" && "$C2" == "200" ]] || { echo "idempotent cancel failed: $C1/$C2"; exit 1; }

D1=$(curl -s -o /dev/null -w '%{http_code}' -X DELETE "http://127.0.0.1:18081/v1/investigations/m1-test-1")
D2=$(curl -s -o /dev/null -w '%{http_code}' -X DELETE "http://127.0.0.1:18081/v1/investigations/m1-test-1")
[[ "$D1" == "200" && "$D2" == "200" ]] || { echo "idempotent destroy failed: $D1/$D2"; exit 1; }

# One slot: B runs, C is queued, C is cancelled without being provisioned.
BODY_B='{"investigation_id":"m1-queued-b","tenant_id":"acme","target":{"host":"10.200.255.1","ports":[9000],"criticality":"low","authorization_ref":"authz-2"},"budget":{"max_tokens":1000,"deadline_seconds":60}}'
BODY_C='{"investigation_id":"m1-queued-c","tenant_id":"acme","target":{"host":"10.200.255.1","ports":[9000],"criticality":"low","authorization_ref":"authz-3"},"budget":{"max_tokens":1000,"deadline_seconds":60}}'

CODEB=$(curl -s -o /dev/null -w '%{http_code}' -H 'content-type: application/json' -d "$BODY_B" "http://127.0.0.1:18081/v1/investigations")
CODEC=$(curl -s -o /dev/null -w '%{http_code}' -H 'content-type: application/json' -d "$BODY_C" "http://127.0.0.1:18081/v1/investigations")
[[ "$CODEB" == "201" && "$CODEC" == "201" ]] || { echo "queued create failed: $CODEB/$CODEC"; exit 1; }

QC=$(curl -s -o /dev/null -w '%{http_code}' -X POST "http://127.0.0.1:18081/v1/investigations/m1-queued-c/cancel")
[[ "$QC" == "200" ]] || { echo "queued cancel expected 200, got $QC"; exit 1; }

STATEB=""
STATEC=""
for _ in $(seq 1 300); do
    curl -s "http://127.0.0.1:18081/v1/investigations/m1-queued-b" -o /tmp/m1-b.json
    curl -s "http://127.0.0.1:18081/v1/investigations/m1-queued-c" -o /tmp/m1-c.json
    STATEB=$(jq -r '.state' /tmp/m1-b.json)
    STATEC=$(jq -r '.state' /tmp/m1-c.json)
    [[ "$STATEB" == "DESTROYED" && "$STATEC" == "CANCELLED" ]] && break
    [[ "$STATEB" == "FAILED" || "$STATEB" == "CANCELLED" ]] && { cat /tmp/m1-b.json; exit 1; }
    sleep 0.05
done
[[ "$STATEB" == "DESTROYED" && "$STATEC" == "CANCELLED" ]] || {
    echo "queued job ended: B=$STATEB C=$STATEC"
    cat /tmp/m1-b.json /tmp/m1-c.json
    exit 1
}
[[ "$(jq -r '[.events[].state] | index("PROVISIONING")' /tmp/m1-c.json)" == "null" ]] || {
    echo "cancelled queued job was provisioned"
    cat /tmp/m1-c.json
    exit 1
}

if ip -br link | grep -qE '^(tap|veth|vpeer)[0-9]+'; then
    echo "network device leaked after job:"
    ip -br link
    exit 1
fi

[[ -z "$(ls -A "$HACKINFRA_WORK" 2>/dev/null)" ]] || {
    echo "work dir not clean:"
    ls -la "$HACKINFRA_WORK"
    exit 1
}

echo "PASS M1 lifecycle"
jq -r '"  states: " + ([.events[].state] | join(" -> ")),
       "  boot_ms: " + (.result.boot_ms | tostring),
       "  target_reply: " + .result.target_reply,
       "  egress_blocked: " + (.result.egress_blocked | tostring)' /tmp/m1-job.json
