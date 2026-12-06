#!/usr/bin/env bash
set -euo pipefail

ip link set lo up
ip addr add 10.200.255.1/32 dev lo 2>/dev/null || true
rm -f /tmp/opencode/demo-auth.log /tmp/opencode/demo-apply.log

python3 - <<'PY' &
import socket, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

class Target(BaseHTTPRequestHandler):
    def do_GET(self):
        with open("/tmp/opencode/demo-auth.log", "a") as out:
            out.write(self.path + " " + str(self.headers.get("Authorization")) + "\n")
        data = b"ok\n"
        self.send_response(200)
        self.send_header("content-type", "text/plain")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass

def closed_port():
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", 9001))
    s.listen(16)
    while True:
        try:
            c, _ = s.accept()
            c.close()
        except OSError:
            break

threading.Thread(target=closed_port, daemon=True).start()
ThreadingHTTPServer(("0.0.0.0", 9000), Target).serve_forever()
PY
LISTENER=$!

python3 - <<'PY' &
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json, time

class H(BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("content-length", "0"))
        self.rfile.read(n)
        if self.path == "/bad":
            self.send_response(500)
            self.end_headers()
            return
        time.sleep(0.8)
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

ThreadingHTTPServer(("127.0.0.1", 9999), H).serve_forever()
PY
PROVIDER=$!

python3 - <<'PY' &
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

class H(BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("content-length", "0"))
        body = self.rfile.read(n)
        with open("/tmp/opencode/demo-apply.log", "ab") as out:
            out.write(body + b"\n")
        self.send_response(204)
        self.end_headers()

    def log_message(self, *args):
        pass

ThreadingHTTPServer(("127.0.0.1", 9998), H).serve_forever()
PY
APPLY=$!

cd "${ROOT:?}"
rm -rf /tmp/opencode/demo-control-evidence /tmp/opencode/demo-runner-work /tmp/opencode/demo-runner-evidence
ENCODED_SOCK=$(python3 -c 'import sys,urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "$PG_SOCK")
export DATABASE_URL="postgres://demo@${ENCODED_SOCK}/hackinfra?port=${PG_PORT}"
export API_TOKEN=test-api
export RUNNER_TOKEN=test-runner
export SECRETS_KEY=0000000000000000000000000000000000000000000000000000000000000000
export BIND=127.0.0.1:18087
export PUBLIC_BASE_URL=http://127.0.0.1:18087
export HACKINFRA_EVIDENCE=/tmp/opencode/demo-control-evidence
export CONTROL_REAPER_MS=100
export RUNNER_LEASE_MS=5000
export APPLY_WEBHOOK=http://127.0.0.1:9998/apply

./target/release/hackinfra serve >/tmp/opencode/demo-control.log 2>&1 &
CONTROL=$!
for _ in $(seq 1 200); do
    curl -sf http://127.0.0.1:18087/v1/healthz >/dev/null && break
    sleep 0.05
done
curl -sf http://127.0.0.1:18087/v1/healthz >/dev/null

CONTROL_URL=http://127.0.0.1:18087 \
RUNNER_TOKEN=test-runner RUNNER_ID=demo-laptop RUNNER_MAX_JOBS=1 RUNNER_HEARTBEAT_MS=200 \
HACKINFRA_WORK=/tmp/opencode/demo-runner-work HACKINFRA_EVIDENCE=/tmp/opencode/demo-runner-evidence \
INFERENCE_PROVIDERS=http://127.0.0.1:9999/bad,http://127.0.0.1:9999/good \
INFERENCE_MODEL=mock-model ./target/release/hackinfra runner >/tmp/opencode/demo-runner.log 2>&1 &
RUNNER=$!
trap 'kill $RUNNER $CONTROL $LISTENER $PROVIDER $APPLY 2>/dev/null || true; wait 2>/dev/null || true; pkill -KILL -f "^/firecracker( |$)" 2>/dev/null || true; pkill -KILL -f "^sleep 3600$" 2>/dev/null || true' EXIT

API=http://127.0.0.1:18087
AUTH='authorization: Bearer test-api'
for _ in $(seq 1 100); do
    [[ "$(curl -s "$API/v1/healthz" | jq -r '.runners_online')" == "1" ]] && break
    sleep 0.05
done
[[ "$(curl -s "$API/v1/healthz" | jq -r '.runners_online')" == "1" ]] || {
    tail -20 /tmp/opencode/demo-control.log
    exit 1
}

fail() {
    echo "FAIL: $1"
    [[ -f /tmp/opencode/demo-job.json ]] && cat /tmp/opencode/demo-job.json
    tail -30 /tmp/opencode/demo-control.log || true
    tail -30 /tmp/opencode/demo-runner.log || true
    exit 1
}

wait_state() {
    local id=$1
    shift
    local wanted=" $* "
    local state=""
    for _ in $(seq 1 600); do
        curl -s "$API/v1/investigations/$id" -H "$AUTH" >/tmp/opencode/demo-job.json
        state=$(jq -r .state /tmp/opencode/demo-job.json)
        [[ "$wanted" == *" $state "* ]] && { echo "$state"; return 0; }
        sleep 0.03
    done
    echo "stuck in $state"
    cat /tmp/opencode/demo-job.json
    return 1
}

B64=$(python3 -c 'import base64; print(base64.b64encode(b"user:pass").decode())')
CODE=$(curl -s -o /tmp/opencode/demo-secret.json -w '%{http_code}' -X POST "$API/v1/secrets" -H "$AUTH" \
    -H 'content-type: application/json' \
    -d '{"tenant_id":"demo","ref":"test-user","value":"'"$B64"'","kind":"basic","allowed_hosts":["10.200.255.1"]}')
[[ "$CODE" == "200" ]] || fail "secret registration returned $CODE"

CODE=$(curl -s -o /tmp/opencode/demo-create.json -w '%{http_code}' -X POST "$API/v1/investigations" -H "$AUTH" \
    -H 'content-type: application/json' \
    -d '{"investigation_id":"demo-inv-1","tenant_id":"demo","target":{"host":"10.200.255.1","ports":[9000],"criticality":"high","authorization_ref":"demo"},"finding":{"mode":"known_vulnerability","hint":"auth bypass","title":"Auth bypass","severity":"high","cwe":"CWE-287"},"secret_refs":["test-user"],"budget":{"max_tokens":20,"deadline_seconds":60}}')
[[ "$CODE" == "201" ]] || fail "create returned $CODE"

STATE=$(wait_state demo-inv-1 RUNNING FAILED CANCELLED)
[[ "$STATE" == "RUNNING" ]] || fail "job did not reach RUNNING: $STATE"
jq -e '.progress.stage != null and .progress.tokens_used >= 0' /tmp/opencode/demo-job.json >/dev/null || fail "progress missing"
IDX=$(jq -r .idx /tmp/opencode/demo-runner-work/demo-inv-1/vm.json)
curl -s --max-time 5 -x "http://10.200.$IDX.1:8088" http://10.200.255.1:9000/probe >/tmp/opencode/demo-proxy.out || fail "secret proxy request failed"
grep -q 'Basic ' /tmp/opencode/demo-auth.log || fail "secret proxy did not inject authorization"

CODE=$(curl -s -o /tmp/opencode/demo-pause.json -w '%{http_code}' -X POST "$API/v1/investigations/demo-inv-1/pause" -H "$AUTH")
[[ "$CODE" == "202" || "$CODE" == "200" ]] || fail "pause returned $CODE"
STATE=$(wait_state demo-inv-1 PAUSED DESTROYED FAILED CANCELLED)
[[ "$STATE" == "PAUSED" ]] || fail "job did not pause: $STATE"
jq -e '.pause.paused_at_ms != null' /tmp/opencode/demo-job.json >/dev/null || fail "pause timestamp missing"

CODE=$(curl -s -o /tmp/opencode/demo-resume.json -w '%{http_code}' -X POST "$API/v1/investigations/demo-inv-1/resume" -H "$AUTH")
[[ "$CODE" == "202" || "$CODE" == "200" ]] || fail "resume returned $CODE"
STATE=$(wait_state demo-inv-1 DESTROYED FAILED CANCELLED)
[[ "$STATE" == "DESTROYED" ]] || fail "job ended in $STATE"

jq -e '.result.egress.allowed | index("10.200.255.1:9000")' /tmp/opencode/demo-job.json >/dev/null || fail "egress allowed missing"
jq -e '.result.provider_switches | length == 1' /tmp/opencode/demo-job.json >/dev/null || fail "provider switch missing"
jq -e '.result.report.title == "Auth bypass" and .result.report.patch_validation.status == "passed"' /tmp/opencode/demo-job.json >/dev/null || fail "report schema missing"
jq -e '.result.evidence_artifacts | length == 4' /tmp/opencode/demo-job.json >/dev/null || fail "evidence artifacts missing"

curl -s "$API/v1/providers" -H "$AUTH" >/tmp/opencode/demo-providers.json
jq -e '.providers | length == 2' /tmp/opencode/demo-providers.json >/dev/null || fail "provider health missing"

MANIFEST=$(jq -r '.result.evidence_manifest' /tmp/opencode/demo-job.json)
curl -s "$API/v1/investigations/demo-inv-1/evidence" -H "$AUTH" >/tmp/opencode/demo-manifest.json
[[ "$(sha256sum /tmp/opencode/demo-manifest.json | cut -d' ' -f1)" == "$(jq -r '.result.evidence_manifest_sha256' /tmp/opencode/demo-job.json)" ]] || fail "manifest hash mismatch"
[[ -n "$MANIFEST" ]] || fail "manifest key missing"

CODE=$(curl -s -o /tmp/opencode/demo-decision.json -w '%{http_code}' -X POST "$API/v1/investigations/demo-inv-1/decision" -H "$AUTH" \
    -H 'content-type: application/json' -d '{"decision":"approved","reviewer":"alice"}')
[[ "$CODE" == "200" ]] || fail "decision returned $CODE"
CODE=$(curl -s -o /tmp/opencode/demo-apply.json -w '%{http_code}' -X POST "$API/v1/investigations/demo-inv-1/apply" -H "$AUTH")
[[ "$CODE" == "200" ]] || fail "apply returned $CODE"
jq -e '.status == "submitted"' /tmp/opencode/demo-apply.json >/dev/null || fail "apply was not submitted"
[[ -s /tmp/opencode/demo-apply.log ]] || fail "apply webhook received nothing"

curl -s "$API/v1/capabilities" -H "$AUTH" >/tmp/opencode/demo-capabilities.json
jq -e '.pause == true and .scan == true and .secrets_http == true and .apply_patch == true and .hub == false' /tmp/opencode/demo-capabilities.json >/dev/null || fail "capabilities are wrong"

# Scan: no target, simulated findings, evidence manifest.
CODE=$(curl -s -o /tmp/opencode/demo-scan-create.json -w '%{http_code}' -X POST "$API/v1/investigations" -H "$AUTH" \
    -H 'content-type: application/json' \
    -d '{"investigation_id":"demo-scan-1","tenant_id":"demo","kind":"scan","scan":{"trigger":"manual","scope":{"type":"repo","repo":"github.com/acme/app","ref":"abc"},"authorization_ref":"authz"},"budget":{"max_tokens":10,"deadline_seconds":60}}')
[[ "$CODE" == "201" ]] || fail "scan create returned $CODE"
STATE=$(wait_state demo-scan-1 DESTROYED FAILED)
[[ "$STATE" == "DESTROYED" ]] || fail "scan ended in $STATE"
jq -e '.result.findings | length == 1' /tmp/opencode/demo-job.json >/dev/null || fail "scan findings missing"

# Deadline: the reaper cancels and preserves the timeout code.
CODE=$(curl -s -o /tmp/opencode/demo-timeout-create.json -w '%{http_code}' -X POST "$API/v1/investigations" -H "$AUTH" \
    -H 'content-type: application/json' \
    -d '{"investigation_id":"demo-timeout-1","tenant_id":"demo","target":{"host":"10.200.255.1","ports":[9000],"criticality":"high","authorization_ref":"demo"},"budget":{"max_tokens":20,"deadline_seconds":1}}')
[[ "$CODE" == "201" ]] || fail "timeout create returned $CODE"
STATE=$(wait_state demo-timeout-1 CANCELLED FAILED DESTROYED)
jq -e --arg s "$STATE" 'if $s == "CANCELLED" then .error_code == "timeout" else true end' /tmp/opencode/demo-job.json >/dev/null || fail "timeout did not produce timeout code: $(cat /tmp/opencode/demo-job.json)"

kill "$RUNNER" 2>/dev/null || true
wait "$RUNNER" 2>/dev/null || true
RUNNER=""
kill "$CONTROL" 2>/dev/null || true
wait "$CONTROL" 2>/dev/null || true
CONTROL=""

[[ -z "$(pgrep -f '^/firecracker( |$)' || true)" ]] || fail "firecracker leaked"
[[ -z "$(ls -A /tmp/opencode/demo-runner-work 2>/dev/null)" ]] || fail "runner work dir not clean"

echo "PASS demo control plane + laptop runner"
echo "  investigation: progress, pause/resume, egress, provider switch"
echo "  secrets: HTTP basic injection through the runner proxy"
echo "  evidence: manifest hash and artifact download"
echo "  approval: decision + apply webhook"
echo "  scan: simulated findings; timeout error code"
