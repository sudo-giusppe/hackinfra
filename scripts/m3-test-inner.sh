#!/usr/bin/env bash
set -euo pipefail

ip link set lo up

EVIDENCE=/tmp/opencode/hackinfra-m3-evidence
export HACKINFRA_WORK=/tmp/opencode/hackinfra-m3
export HACKINFRA_EVIDENCE="$EVIDENCE"
export BIND=127.0.0.1:18083
export MAX_CONCURRENT=1
export INFERENCE_PROVIDERS=http://127.0.0.1:9999/v1/chat/completions
export INFERENCE_MODEL=mock-model
rm -rf "$HACKINFRA_WORK" "$EVIDENCE"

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
    curl -sf "http://127.0.0.1:18083/v1/healthz" >/dev/null && break
    sleep 0.05
done
curl -sf "http://127.0.0.1:18083/v1/healthz" >/dev/null

ID=m3-evidence-1
BODY='{"investigation_id":"'"$ID"'","tenant_id":"acme","target":{"host":"10.200.255.1","ports":[9000,9001],"criticality":"high","authorization_ref":"authz-m3"},"budget":{"max_tokens":20,"deadline_seconds":60}}'

CODE=$(curl -s -o /tmp/m3-create.json -w '%{http_code}' \
    -H 'content-type: application/json' -d "$BODY" \
    "http://127.0.0.1:18083/v1/investigations")
[[ "$CODE" == "201" ]] || { echo "expected 201, got $CODE"; cat /tmp/m3-create.json; exit 1; }

STATE=""
for _ in $(seq 1 400); do
    curl -s "http://127.0.0.1:18083/v1/investigations/$ID" -o /tmp/m3-job.json
    STATE=$(jq -r '.state' /tmp/m3-job.json)
    [[ "$STATE" == "DESTROYED" ]] && break
    [[ "$STATE" == "FAILED" || "$STATE" == "CANCELLED" ]] && { cat /tmp/m3-job.json; exit 1; }
    sleep 0.05
done
[[ "$STATE" == "DESTROYED" ]] || { echo "job ended in $STATE"; cat /tmp/m3-job.json; exit 1; }

fail() {
    echo "FAIL: $1"
    cat /tmp/m3-job.json
    exit 1
}

TASK_REPLY=$(jq -r '.result.task_reply' /tmp/m3-job.json)
[[ "$TASK_REPLY" == task-ok* ]] || fail "guest task did not complete: $TASK_REPLY"
[[ "$(jq -r '.result.report.confirmed' /tmp/m3-job.json)" == "true" ]] || fail "report not confirmed"
[[ "$(jq -r '.result.report.simulated' /tmp/m3-job.json)" == "true" ]] || fail "report is not the simulated task"

ARTIFACTS=$(jq -r '.result.evidence_artifacts | length' /tmp/m3-job.json)
[[ "$ARTIFACTS" == "4" ]] || fail "expected 4 evidence artifacts, got $ARTIFACTS"

MANIFEST=$(jq -r '.result.evidence_manifest' /tmp/m3-job.json)
MANIFEST_SHA=$(jq -r '.result.evidence_manifest_sha256' /tmp/m3-job.json)
[[ -f "$MANIFEST" ]] || fail "manifest not found at $MANIFEST"
[[ "$(sha256sum "$MANIFEST" | cut -d' ' -f1)" == "$MANIFEST_SHA" ]] || fail "manifest hash mismatch"
[[ "$(cut -d' ' -f1 "$(dirname "$MANIFEST")/manifest.sha256")" == "$MANIFEST_SHA" ]] || fail "manifest sidecar mismatch"

EVIDENCE_DIR="$(dirname "$MANIFEST")"
[[ ! -e "$EVIDENCE_DIR/evidence.img" ]] || fail "raw evidence image was not cleaned up"

# Every artifact must exist, match its recorded size and hash, and be listed
# in the manifest.
while read -r artifact; do
    NAME=$(jq -r '.name' <<<"$artifact")
    BYTES=$(jq -r '.bytes' <<<"$artifact")
    SHA=$(jq -r '.sha256' <<<"$artifact")
    FILE="$EVIDENCE_DIR/artifacts/$NAME"
    [[ -f "$FILE" ]] || { echo "missing artifact $NAME"; exit 1; }
    [[ "$(stat -c '%s' "$FILE")" == "$BYTES" ]] || { echo "size mismatch for $NAME"; exit 1; }
    [[ "$(sha256sum "$FILE" | cut -d' ' -f1)" == "$SHA" ]] || { echo "hash mismatch for $NAME"; exit 1; }
    jq -e --arg n "$NAME" --arg s "$SHA" \
        '.artifacts[] | select(.name == $n and .sha256 == $s)' "$MANIFEST" >/dev/null \
        || { echo "artifact $NAME absent from manifest"; exit 1; }
done < <(jq -c '.result.evidence_artifacts[]' /tmp/m3-job.json)

# Manifest invariants.
jq -e --arg id "$ID" '.investigation_id == $id' "$MANIFEST" >/dev/null || fail "manifest id mismatch"
jq -e '.network_policy.default_action == "drop"' "$MANIFEST" >/dev/null || fail "manifest policy is not default-deny"
jq -e '.network_policy.allowed | index("10.200.255.1:9000")' "$MANIFEST" >/dev/null || fail "allowed port missing"
jq -e '.network_policy.blocked | index("169.254.169.254:80")' "$MANIFEST" >/dev/null || fail "blocked metadata missing"
jq -e '.control_log_sha256 | length == 64' "$MANIFEST" >/dev/null || fail "control log hash missing"
CONTROL_SHA=$(jq -r '.control_log_sha256' "$MANIFEST")
[[ "$(sha256sum "$EVIDENCE_DIR/control.log" | cut -d' ' -f1)" == "$CONTROL_SHA" ]] || fail "control log hash mismatch"
[[ "$(jq -r '.tokens.used' "$MANIFEST")" -gt 0 ]] || fail "token usage missing from manifest"
ROOTFS_SHA=$(jq -r '.rootfs_sha256 // empty' "$MANIFEST")
[[ "$ROOTFS_SHA" == "$(jq -r '.rootfs_sha256' "$ROOT/.artifacts/rootfs.manifest.json")" ]] || fail "rootfs hash not pinned in manifest"

# API exposes the manifest and artifacts, with the hash on the artifact.
curl -sf "http://127.0.0.1:18083/v1/investigations/$ID/evidence" -o /tmp/m3-evidence.json
[[ "$(sha256sum /tmp/m3-evidence.json | cut -d' ' -f1)" == "$MANIFEST_SHA" ]] || fail "evidence endpoint does not return the manifest"

ART_SHA=$(jq -r '.result.evidence_artifacts[] | select(.name == "report.json") | .sha256' /tmp/m3-job.json)
curl -sf -D /tmp/m3-headers.txt "http://127.0.0.1:18083/v1/investigations/$ID/evidence/report.json" -o /tmp/m3-report.json
grep -qi "x-evidence-sha256: $ART_SHA" /tmp/m3-headers.txt || fail "artifact endpoint missing hash header"
cmp -s /tmp/m3-report.json "$EVIDENCE_DIR/artifacts/report.json" || fail "artifact endpoint content mismatch"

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

echo "PASS M3 reproducible image + control agent + evidence"
jq -r '"  rootfs_sha256: " + $rootfs,
       "  task_reply: " + .result.task_reply,
       "  artifacts: " + (.result.evidence_artifacts | length | tostring),
       "  manifest: " + .result.evidence_manifest,
       "  manifest_sha256: " + .result.evidence_manifest_sha256,
       "  control_log_sha256: " + $control,
       "  tokens_used: " + (.result.tokens_used | tostring)' \
    --arg rootfs "$ROOTFS_SHA" --arg control "$CONTROL_SHA" /tmp/m3-job.json
