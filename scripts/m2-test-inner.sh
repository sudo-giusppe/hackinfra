#!/usr/bin/env bash
set -euo pipefail

ip link set lo up

export HACKINFRA_WORK=/tmp/opencode/hackinfra-m2
export HACKINFRA_EVIDENCE=/tmp/opencode/hackinfra-m2-evidence
export BIND=127.0.0.1:18082
export MAX_CONCURRENT=1
export INFERENCE_PROVIDERS=http://127.0.0.1:9999/v1/chat/completions
export INFERENCE_MODEL=mock-model
rm -rf "$HACKINFRA_WORK" "$HACKINFRA_EVIDENCE"

# Mock LLM provider. Fixed usage keeps the token accounting deterministic.
python3 - <<'PY' &
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("content-length", "0"))
        self.rfile.read(length)
        data = json.dumps({
            "choices": [{"message": {"content": "OK"}}],
            "usage": {"total_tokens": 8},
        }).encode()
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

# Authorized target: one open port and one extra allowed port.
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

"$ROOT/target/release/hackinfra" serve &
SERVER=$!
cleanup() {
    kill "$SERVER" "$LISTENER" "$PROVIDER" 2>/dev/null || true
    wait "$SERVER" "$LISTENER" "$PROVIDER" 2>/dev/null || true
}
trap cleanup EXIT

for _ in $(seq 1 200); do
    curl -sf "http://127.0.0.1:18082/v1/healthz" >/dev/null && break
    sleep 0.05
done
curl -sf "http://127.0.0.1:18082/v1/healthz" >/dev/null

BODY='{"investigation_id":"m2-inference-1","tenant_id":"acme","target":{"host":"10.200.255.1","ports":[9000,9001],"criticality":"high","authorization_ref":"authz-m2"},"budget":{"max_tokens":20,"deadline_seconds":60}}'

CODE=$(curl -s -o /tmp/m2-create.json -w '%{http_code}' \
    -H 'content-type: application/json' -d "$BODY" \
    "http://127.0.0.1:18082/v1/investigations")
[[ "$CODE" == "201" ]] || { echo "expected 201, got $CODE"; cat /tmp/m2-create.json; exit 1; }

STATE=""
for _ in $(seq 1 400); do
    curl -s "http://127.0.0.1:18082/v1/investigations/m2-inference-1" -o /tmp/m2-job.json
    STATE=$(jq -r '.state' /tmp/m2-job.json)
    [[ "$STATE" == "DESTROYED" ]] && break
    [[ "$STATE" == "FAILED" || "$STATE" == "CANCELLED" ]] && { cat /tmp/m2-job.json; exit 1; }
    sleep 0.05
done
[[ "$STATE" == "DESTROYED" ]] || { echo "job ended in $STATE"; cat /tmp/m2-job.json; exit 1; }

fail() {
    echo "FAIL: $1"
    cat /tmp/m2-job.json
    exit 1
}

[[ "$(jq -r '.result.reachable' /tmp/m2-job.json)" == "true" ]] || fail "target port 9000 not reachable"
[[ "$(jq -r '.result.egress_blocked' /tmp/m2-job.json)" == "true" ]] || fail "internet was not blocked"
[[ "$(jq -r '.result.blocked_port' /tmp/m2-job.json)" == "true" ]] || fail "non-authorized port was not blocked"
PROBED=$(jq -r '.result.blocked_port_probed' /tmp/m2-job.json)
jq -e --argjson p "$PROBED" '.target.ports | index($p) | not' /tmp/m2-job.json >/dev/null \
    || fail "probed port $PROBED is in the allowlist"
[[ "$(jq -r '.result.metadata_blocked' /tmp/m2-job.json)" == "true" ]] || fail "metadata endpoint was not blocked"

TOKENS=$(jq -r '.result.tokens_used' /tmp/m2-job.json)
CALLS=$(jq -r '.result.inference_calls' /tmp/m2-job.json)
EXHAUSTED=$(jq -r '.result.budget_exhausted' /tmp/m2-job.json)
PROVIDER_NAME=$(jq -r '.result.inference_provider' /tmp/m2-job.json)

[[ "$TOKENS" -gt 0 ]] || fail "no tokens recorded"
[[ "$CALLS" -gt 0 ]] || fail "no successful inference calls"
[[ "$EXHAUSTED" == "true" ]] || fail "budget never reported exhausted"
[[ "$PROVIDER_NAME" == "provider-1" ]] || fail "unexpected provider $PROVIDER_NAME"

# No provider error text leaked into the result, and the guest never reached
# the provider over IP (the proxy is host-only).
if jq -e '.result.detail? // empty' /tmp/m2-job.json >/dev/null 2>&1; then
    fail "unexpected provider error detail"
fi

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

echo "PASS M2 allowlist + inference"
jq -r '"  states: " + ([.events[].state] | join(" -> ")),
       "  target_ports: 9000,9001 (" + (.result.blocked_port_probed | tostring) + " blocked)",
       "  egress_blocked: " + (.result.egress_blocked | tostring),
       "  metadata_blocked: " + (.result.metadata_blocked | tostring),
       "  inference_provider: " + (.result.inference_provider // "none"),
       "  inference_calls: " + (.result.inference_calls | tostring),
       "  tokens_used: " + (.result.tokens_used | tostring),
       "  budget_exhausted: " + (.result.budget_exhausted | tostring)' /tmp/m2-job.json
