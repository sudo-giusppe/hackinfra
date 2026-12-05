#!/usr/bin/env bash
set -euo pipefail

ip link set lo up

# Leftovers from earlier failed runs share this user namespace.
pkill -KILL -f '^/firecracker( |$)' 2>/dev/null || true
pkill -KILL -f '^sleep 3600$' 2>/dev/null || true

BASE=http://127.0.0.1:18085
WORK=/tmp/opencode/hackinfra-m5
EVIDENCE=/tmp/opencode/hackinfra-m5-evidence
EVENTS=/tmp/opencode/m5-events.jsonl
TENANTS=/tmp/opencode/m5-tenants.json
LOG=/tmp/opencode/hackinfra-m5-server.log
export HACKINFRA_WORK="$WORK"
export HACKINFRA_EVIDENCE="$EVIDENCE"
export HACKINFRA_TENANTS="$TENANTS"
export BIND=127.0.0.1:18085
export MAX_CONCURRENT=1
export INFERENCE_PROVIDERS=http://127.0.0.1:9999/v1/chat/completions
export INFERENCE_MODEL=mock-model
export HACKINFRA_REAPER_MS=300
rm -rf "$WORK" "$EVIDENCE" "$EVENTS" "$LOG"

cat >"$TENANTS" <<'JSON'
{
  "acme": {"max_concurrent": 1, "tokens_per_window": 30, "window_seconds": 3600, "evidence_bytes": 1048576},
  "beta": {"max_concurrent": 2, "tokens_per_window": 1000000, "window_seconds": 3600, "evidence_bytes": 1048576},
  "gamma": {"max_concurrent": 2, "tokens_per_window": 1000000, "window_seconds": 3600, "evidence_bytes": 4096}
}
JSON

python3 - <<'PY' &
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("content-length", "0"))
        self.rfile.read(length)
        time.sleep(0.3)
        data = b'{"choices":[{"message":{"content":"OK"}}],"usage":{"total_tokens":8}}'
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass

ThreadingHTTPServer(("127.0.0.1", 9999), Handler).serve_forever()
PY
PROVIDER=$!

python3 - <<'PY' &
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("content-length", "0"))
        body = self.rfile.read(length)
        with open("/tmp/opencode/m5-events.jsonl", "ab") as events:
            events.write(body + b"\n")
        self.send_response(204)
        self.end_headers()

    def log_message(self, *args):
        pass

ThreadingHTTPServer(("127.0.0.1", 9998), Handler).serve_forever()
PY
WEBHOOK=$!

python3 - <<'PY' &
import socket
import threading

def serve(port):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    s.listen(16)
    while True:
        try:
            c, _ = s.accept()
            c.close()
        except OSError:
            break

threading.Thread(target=serve, args=(9000,), daemon=True).start()
serve(9001)
PY
LISTENER=$!

SERVER=""
cleanup() {
    [[ -n "$SERVER" ]] && kill "$SERVER" 2>/dev/null || true
    kill "$LISTENER" "$WEBHOOK" "$PROVIDER" 2>/dev/null || true
    wait 2>/dev/null || true
    pkill -KILL -f '^/firecracker( |$)' 2>/dev/null || true
    pkill -KILL -f '^sleep 3600$' 2>/dev/null || true
}
trap cleanup EXIT

"$ROOT/target/release/hackinfra" serve >>"$LOG" 2>&1 &
SERVER=$!
for _ in $(seq 1 400); do
    curl -sf "$BASE/v1/healthz" >/dev/null && break
    sleep 0.05
done
curl -sf "$BASE/v1/healthz" >/dev/null || { tail -20 "$LOG"; exit 1; }

fail() {
    echo "FAIL: $1"
    [[ -f /tmp/m5-job.json ]] && cat /tmp/m5-job.json
    tail -40 "$LOG" || true
    exit 1
}

body() {
    local id=$1 tenant=$2 tokens=$3 callback=${4:-}
    local callback_json=""
    [[ -n "$callback" ]] && callback_json=',"callback_url":"'"$callback"'"'
    printf '{"investigation_id":"%s","tenant_id":"%s","target":{"host":"10.200.255.1","ports":[9000,9001],"criticality":"high","authorization_ref":"authz-m5"},"finding":{"mode":"known_vulnerability","corpus_id":"CVE-2026-0001","hint":"auth bypass"},"budget":{"max_tokens":%s,"deadline_seconds":60}%s}' \
        "$id" "$tenant" "$tokens" "$callback_json"
}

create() {
    local id=$1 tenant=$2 tokens=$3 callback=${4:-}
    local code
    code=$(curl -s -o "/tmp/m5-$id-create.json" -w '%{http_code}' \
        -H 'content-type: application/json' \
        -d "$(body "$id" "$tenant" "$tokens" "$callback")" \
        "$BASE/v1/investigations")
    echo "$code"
}

job_json() {
    curl -s "$BASE/v1/investigations/$1" -o "/tmp/m5-$1.json"
}

wait_state() {
    local id=$1
    shift
    local wanted=" $* "
    local state=""
    for _ in $(seq 1 600); do
        job_json "$id"
        state=$(jq -r '.state' "/tmp/m5-$id.json")
        [[ "$wanted" == *" $state "* ]] && { echo "$state"; return 0; }
        sleep 0.02
    done
    echo "job $id stayed in $state"
    cat "/tmp/m5-$id.json"
    return 1
}

# --- Platform contract: callback events, report and approval.
ID=beta-1
CODE=$(create "$ID" beta 20 "http://127.0.0.1:9998/events")
[[ "$CODE" == "201" ]] || fail "beta create returned $CODE"
STATE=$(wait_state "$ID" DESTROYED)
[[ "$STATE" == "DESTROYED" ]] || fail "beta job ended in $STATE"
job_json "$ID"

for _ in $(seq 1 200); do
    jq -se --arg id "$ID" 'any(.[]; .job.id == $id and .job.state == "DESTROYED")' "$EVENTS" >/dev/null 2>&1 && break
    sleep 0.02
done
jq -se --arg id "$ID" \
    '[.[] | select(.job.id == $id) | .job.state] == ["SCHEDULED","PROVISIONING","RUNNING","COLLECTING","DESTROYED"]' \
    "$EVENTS" >/dev/null || \
    fail "unexpected webhook states: $(jq -rs '[.[] | select(.job.id == "'"$ID"'") | .job.state]' "$EVENTS")"
jq -se --arg id "$ID" 'any(.[]; .job.id == $id and .event == "investigation.queued")' "$EVENTS" >/dev/null || \
    fail "queued event missing"
jq -se --arg id "$ID" 'any(.[]; .job.id == $id and .job.result.evidence_manifest != null)' "$EVENTS" >/dev/null || \
    fail "webhook did not receive the evidence manifest"

curl -sf "$BASE/v1/investigations/$ID/report" -o /tmp/m5-report.json || fail "report endpoint failed"
jq -e '.status == "completed" and .confirmed == true' /tmp/m5-report.json >/dev/null || \
    fail "report status is wrong"
jq -e '.impact != null and .proposed_fix.summary != null' /tmp/m5-report.json >/dev/null || \
    fail "report has no fix summary"
jq -e '.proposed_fix.artifacts | length == 4' /tmp/m5-report.json >/dev/null || \
    fail "report does not list the artifacts"
jq -e '.finding.corpus_id == "CVE-2026-0001"' /tmp/m5-report.json >/dev/null || \
    fail "report does not echo the finding"
jq -e '.tokens_used > 0 and .evidence_manifest_sha256 != null' /tmp/m5-report.json >/dev/null || \
    fail "report has no token/evidence summary"
jq -e '.approval == null' /tmp/m5-report.json >/dev/null || fail "report has a premature approval"

MANIFEST_SHA=$(jq -r '.evidence_manifest_sha256' /tmp/m5-report.json)
CODE=$(curl -s -o /tmp/m5-decision.json -w '%{http_code}' \
    -H 'content-type: application/json' \
    -d '{"decision":"approved","reviewer":"alice","comment":"patch validated in the microVM"}' \
    "$BASE/v1/investigations/$ID/decision")
[[ "$CODE" == "200" ]] || fail "decision returned $CODE"
DECISION_SHA=$(jq -r '.sha256' /tmp/m5-decision.json)
[[ ${#DECISION_SHA} == 64 ]] || fail "decision has no hash"
[[ "$(jq -r '.evidence_manifest_sha256' /tmp/m5-decision.json)" == "$MANIFEST_SHA" ]] || \
    fail "decision is not bound to the manifest"
DECISION_FILE="$EVIDENCE/beta/$ID/decision.json"
[[ -f "$DECISION_FILE" ]] || fail "decision file was not written"
[[ "$(sha256sum "$DECISION_FILE" | cut -d' ' -f1)" == "$DECISION_SHA" ]] || \
    fail "decision hash does not match the file"

job_json "$ID"
[[ "$(jq -r '.decision.decision' "/tmp/m5-$ID.json")" == "approved" ]] || \
    fail "job does not show the approval"
for _ in $(seq 1 200); do
    jq -se --arg id "$ID" 'any(.[]; .job.id == $id and .event == "investigation.decision" and .job.decision.decision == "approved")' "$EVENTS" >/dev/null 2>&1 && break
    sleep 0.02
done
jq -se --arg id "$ID" 'any(.[]; .job.id == $id and .event == "investigation.decision" and .job.decision.decision == "approved")' "$EVENTS" >/dev/null || \
    fail "decision event was not delivered"

CODE=$(curl -s -o /tmp/m5-decision2.json -w '%{http_code}' \
    -H 'content-type: application/json' \
    -d '{"decision":"rejected","reviewer":"bob"}' \
    "$BASE/v1/investigations/$ID/decision")
[[ "$CODE" == "409" ]] || fail "second decision returned $CODE instead of 409"

# --- Tenant isolation: evidence lives under per-tenant prefixes.
[[ -f "$EVIDENCE/beta/$ID/manifest.json" ]] || fail "beta evidence is not under its prefix"
[[ ! -e "$EVIDENCE/acme/$ID" ]] || fail "beta evidence leaked into acme"

# --- Quota: concurrency, tokens per window and evidence bytes.
ID=acme-1
CODE=$(create "$ID" acme 20)
[[ "$CODE" == "201" ]] || fail "acme first job returned $CODE"
STATE=$(wait_state "$ID" RUNNING)
[[ "$STATE" == "RUNNING" ]] || fail "acme first job did not reach RUNNING"

CODE=$(create acme-blocked acme 5)
[[ "$CODE" == "429" ]] || fail "concurrency quota returned $CODE"
jq -r '.error' /tmp/m5-acme-blocked-create.json | grep -q 'concurrency quota' || \
    fail "wrong concurrency error: $(cat /tmp/m5-acme-blocked-create.json)"

STATE=$(wait_state "$ID" DESTROYED)
[[ "$STATE" == "DESTROYED" ]] || fail "acme first job ended in $STATE"

CODE=$(create acme-tokens acme 20)
[[ "$CODE" == "429" ]] || fail "token quota returned $CODE"
jq -r '.error' /tmp/m5-acme-tokens-create.json | grep -q 'token quota' || \
    fail "wrong token error: $(cat /tmp/m5-acme-tokens-create.json)"

CODE=$(create gamma-evidence gamma 10)
[[ "$CODE" == "429" ]] || fail "evidence quota returned $CODE"
jq -r '.error' /tmp/m5-gamma-evidence-create.json | grep -q 'evidence quota' || \
    fail "wrong evidence error: $(cat /tmp/m5-gamma-evidence-create.json)"

# A different tenant is unaffected by acme's exhausted quota.
CODE=$(create beta-2 beta 10)
[[ "$CODE" == "201" ]] || fail "beta was affected by acme quota: $CODE"
STATE=$(wait_state beta-2 DESTROYED)
[[ "$STATE" == "DESTROYED" ]] || fail "beta second job ended in $STATE"

# --- Input contract and unpredictable generated IDs.
CODE=$(curl -s -o /tmp/m5-bad-callback.json -w '%{http_code}' \
    -H 'content-type: application/json' \
    -d '{"tenant_id":"beta","target":{"host":"10.200.255.1","ports":[9000],"criticality":"high","authorization_ref":"x"},"budget":{"max_tokens":5,"deadline_seconds":30},"callback_url":"file:///etc/passwd"}' \
    "$BASE/v1/investigations")
[[ "$CODE" == "400" ]] || fail "unsafe callback_url returned $CODE"

CODE=$(curl -s -o /tmp/m5-generated.json -w '%{http_code}' \
    -H 'content-type: application/json' \
    -d '{"tenant_id":"beta","target":{"host":"10.200.255.1","ports":[9000],"criticality":"high","authorization_ref":"x"},"budget":{"max_tokens":5,"deadline_seconds":30}}' \
    "$BASE/v1/investigations")
[[ "$CODE" == "201" ]] || fail "generated id create returned $CODE"
GEN=$(jq -r '.id' /tmp/m5-generated.json)
[[ "$GEN" =~ ^inv-[0-9a-f]{32}$ ]] || fail "generated id is predictable: $GEN"
curl -s -X POST "$BASE/v1/investigations/$GEN/cancel" -o /dev/null || true
wait_state "$GEN" DESTROYED FAILED CANCELLED >/dev/null

kill "$SERVER" 2>/dev/null || true
wait "$SERVER" 2>/dev/null || true
SERVER=""

if pgrep -f '^/firecracker( |$)' >/dev/null; then
    echo "firecracker leaked"
    pgrep -af '^/firecracker( |$)'
    exit 1
fi
[[ -z "$(ls -A "$WORK" 2>/dev/null)" ]] || {
    echo "work dir not clean:"
    ls -la "$WORK"
    exit 1
}

echo "PASS M5 platform contract + multi-tenant quotas"
echo "  events: queued -> provisioning -> running -> collecting -> destroyed"
echo "  report: confirmed, fix summary, 4 artifacts, manifest hash"
echo "  approval: approved by alice, bound to manifest"
echo "  quotas: concurrency, tokens per window, evidence bytes"
echo "  isolation: evidence/<tenant>/<id>"
echo "  generated ids: inv-<128 bits>"
