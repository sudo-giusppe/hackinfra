#!/usr/bin/env bash
set -euo pipefail

ip link set lo up

# Leftovers from earlier failed runs share this user namespace.
pkill -KILL -f '^/firecracker( |$)' 2>/dev/null || true
pkill -KILL -f '^sleep 3600$' 2>/dev/null || true

BASE=http://127.0.0.1:18084
WORK=/tmp/opencode/hackinfra-m4
EVIDENCE=/tmp/opencode/hackinfra-m4-evidence
LOG=/tmp/opencode/hackinfra-m4-server.log
export HACKINFRA_WORK="$WORK"
export HACKINFRA_EVIDENCE="$EVIDENCE"
export BIND=127.0.0.1:18084
export MAX_CONCURRENT=1
export INFERENCE_PROVIDERS=http://127.0.0.1:9999/v1/chat/completions
export INFERENCE_MODEL=mock-model
export HACKINFRA_REAPER_MS=300
rm -rf "$WORK" "$EVIDENCE" "$LOG"

python3 - <<'PY' &
import json
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("content-length", "0"))
        self.rfile.read(length)
        # Keep the job in RUNNING long enough for the live jail inspection.
        time.sleep(0.4)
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

SERVER=""
STALE=""
cleanup() {
    [[ -n "$SERVER" ]] && kill "$SERVER" 2>/dev/null || true
    [[ -n "$STALE" ]] && kill "$STALE" 2>/dev/null || true
    kill "$LISTENER" "$PROVIDER" 2>/dev/null || true
    wait 2>/dev/null || true
    pkill -KILL -f '^/firecracker( |$)' 2>/dev/null || true
    pkill -KILL -f '^sleep 3600$' 2>/dev/null || true
}
trap cleanup EXIT

wait_health() {
    for _ in $(seq 1 400); do
        curl -sf "$BASE/v1/healthz" >/dev/null && return 0
        sleep 0.05
    done
    echo "server did not become healthy"
    tail -20 "$LOG" || true
    return 1
}

start_server() {
    "$ROOT/target/release/hackinfra" serve >>"$LOG" 2>&1 &
    SERVER=$!
    wait_health
}

stop_server() {
    [[ -n "$SERVER" ]] || return 0
    kill "$SERVER" 2>/dev/null || true
    wait "$SERVER" 2>/dev/null || true
    SERVER=""
}

create_job() {
    local id=$1 deadline=${2:-60}
    local body='{"investigation_id":"'"$id"'","tenant_id":"acme","target":{"host":"10.200.255.1","ports":[9000,9001],"criticality":"high","authorization_ref":"authz-m4"},"budget":{"max_tokens":20,"deadline_seconds":'"$deadline"'}}'
    local code
    code=$(curl -s -o "/tmp/m4-$id-create.json" -w '%{http_code}' \
        -H 'content-type: application/json' -d "$body" "$BASE/v1/investigations")
    [[ "$code" == "201" ]] || {
        echo "create $id failed: $code"
        cat "/tmp/m4-$id-create.json"
        exit 1
    }
}

job_json() {
    curl -s "$BASE/v1/investigations/$1" -o "/tmp/m4-$1.json"
}

wait_state() {
    local id=$1
    shift
    local wanted=" $* "
    local state=""
    for _ in $(seq 1 600); do
        job_json "$id"
        state=$(jq -r '.state' "/tmp/m4-$id.json")
        [[ "$wanted" == *" $state "* ]] && { echo "$state"; return 0; }
        sleep 0.02
    done
    echo "job $id stayed in $state"
    cat "/tmp/m4-$id.json"
    return 1
}

fail() {
    echo "FAIL: $1"
    [[ -f /tmp/m4-job.json ]] && cat /tmp/m4-job.json
    tail -40 "$LOG" || true
    exit 1
}

firecracker_pids() {
    pgrep -f '^/firecracker( |$)' || true
}

vm_pid() {
    jq -r .pid "$WORK/$1/vm.json"
}

start_server

# --- Abuse: ids and artifact names cannot escape the work/evidence roots.
for bad in '../escape' '..' 'has spaces'; do
    code=$(curl -s -o /dev/null -w '%{http_code}' \
        -H 'content-type: application/json' \
        -d '{"investigation_id":"'"$bad"'","tenant_id":"acme","target":{"host":"10.200.255.1","ports":[9000],"criticality":"high","authorization_ref":"x"},"budget":{"max_tokens":10,"deadline_seconds":30}}' \
        "$BASE/v1/investigations")
    [[ "$code" == "400" ]] || fail "id $bad was accepted with $code"
done

# --- Normal job with live jail inspection.
ID=jail-live-1
create_job "$ID"
STATE=$(wait_state "$ID" RUNNING DESTROYED FAILED CANCELLED)
if [[ "$STATE" == "RUNNING" ]]; then
    PID=$(vm_pid "$ID")
    [[ -n "$PID" ]] || fail "no firecracker process while RUNNING"

    ROOT_LINK="/proc/$PID/root"
    [[ "$(stat -Lc '%d:%i' "$ROOT_LINK")" == "$(stat -Lc '%d:%i' "$WORK/$ID/jail/root")" ]] || \
        fail "firecracker root is not the prepared jail root"
    [[ "$(stat -Lc '%d:%i' "$ROOT_LINK")" != "$(stat -Lc '%d:%i' /)" ]] || \
        fail "firecracker root is the host root filesystem"

    [[ "$(readlink "/proc/$PID/ns/mnt")" != "$(readlink /proc/self/ns/mnt)" ]] || \
        fail "firecracker shares the orchestrator mount namespace"
    [[ "$(readlink "/proc/$PID/ns/net")" != "$(readlink /proc/self/ns/net)" ]] || \
        fail "firecracker shares the orchestrator network namespace"

    limit() { awk -v key="$1" '$0 ~ key {print $(NF-2)}' "/proc/$PID/limits"; }
    [[ "$(limit 'Max open files')" == "1024" ]] || fail "RLIMIT_NOFILE was not applied"
    [[ "$(limit 'Max file size')" == "67108864" ]] || fail "RLIMIT_FSIZE was not applied"
    [[ "$(limit 'Max core file size')" == "0" ]] || fail "RLIMIT_CORE was not applied"

    CMDLINE=$(tr '\0' ' ' < "/proc/$PID/cmdline")
    [[ "$CMDLINE" == *"--api-sock /run/api.sock"* ]] || \
        fail "firecracker did not use the jailed API path: $CMDLINE"
    [[ "$CMDLINE" != *"$WORK"* ]] || \
        fail "firecracker command line leaks host paths: $CMDLINE"

    for entry in dev evidence.img firecracker kernel rootfs.ext4 run; do
        [[ -e "$ROOT_LINK/$entry" ]] || \
            fail "jail root is missing $entry: $(ls "$ROOT_LINK")"
    done
    [[ ! -e "$ROOT_LINK/etc/passwd" ]] || fail "jail exposes the host /etc"
    [[ ! -e "$ROOT_LINK/home" ]] || fail "jail exposes the host /home"
fi

STATE=$(wait_state "$ID" DESTROYED FAILED CANCELLED)
[[ "$STATE" == "DESTROYED" ]] || fail "live job ended in $STATE"

job_json "$ID"
[[ "$(jq -r '.result.sandbox.jail_root' "/tmp/m4-$ID.json")" == "$WORK/$ID/jail/root" ]] || \
    fail "result does not report the jail root"
[[ "$(jq -r '.result.sandbox.nofile' "/tmp/m4-$ID.json")" == "1024" ]] || \
    fail "result does not report RLIMIT_NOFILE"
[[ "$(jq -r '.result.sandbox.vcpus' "/tmp/m4-$ID.json")" == "1" ]] || \
    fail "result does not report the vCPU limit"
[[ "$(jq -r '.result.sandbox.mem_mib' "/tmp/m4-$ID.json")" == "128" ]] || \
    fail "result does not report the memory limit"
CGROUP=$(jq -r '.result.sandbox.cgroup' "/tmp/m4-$ID.json")
[[ "$CGROUP" == enforced:* || "$CGROUP" == unavailable:* ]] || \
    fail "unexpected cgroup status $CGROUP"

MANIFEST=$(jq -r '.result.evidence_manifest' "/tmp/m4-$ID.json")
jq -e '.sandbox.nofile == 1024 and .sandbox.mem_mib == 128' "$MANIFEST" >/dev/null || \
    fail "manifest does not carry sandbox limits"

# Artifact traversal and unknown artifacts are rejected.
code=$(curl -s -o /dev/null -w '%{http_code}' \
    "$BASE/v1/investigations/$ID/evidence/..%2F..%2Fetc%2Fpasswd")
[[ "$code" == "404" ]] || fail "artifact traversal returned $code"
code=$(curl -s -o /dev/null -w '%{http_code}' \
    "$BASE/v1/investigations/$ID/evidence/not-a-real-artifact")
[[ "$code" == "404" ]] || fail "unknown artifact returned $code"

# --- Deadline: the reaper cancels a job past its TTL and leaves no resources.
ID=deadline-1
create_job "$ID" 1
STATE=$(wait_state "$ID" CANCELLED FAILED DESTROYED)
[[ "$STATE" == "CANCELLED" ]] || fail "deadline job ended in $STATE"
jq -e '[.events[] | select(.detail == "deadline exceeded")] | length == 1' \
    "/tmp/m4-$ID.json" >/dev/null || fail "deadline event missing"
for _ in $(seq 1 500); do
    [[ -z "$(firecracker_pids)" && ! -e "$WORK/$ID" ]] && break
    sleep 0.02
done
[[ -z "$(firecracker_pids)" ]] || fail "deadline left a firecracker process"
[[ ! -e "$WORK/$ID" ]] || fail "deadline left the work dir"

# --- Chaos: kill the orchestrator, restart, reconcile the orphan.
ID=chaos-1
create_job "$ID"
STATE=$(wait_state "$ID" RUNNING)
[[ "$STATE" == "RUNNING" ]] || fail "chaos job did not reach RUNNING: $STATE"
ORPHAN=$(vm_pid "$ID")
[[ -n "$ORPHAN" ]] || fail "chaos job has no firecracker process"
HOLDER=$(cat "$WORK/$ID/vm.json" | jq -r .holder_pid)
kill -9 "$SERVER"
wait "$SERVER" 2>/dev/null || true
SERVER=""
sleep 0.2
[[ -d "/proc/$ORPHAN" ]] || fail "orphan firecracker died with the orchestrator"
[[ -d "/proc/$HOLDER" ]] || fail "orphan network holder died with the orchestrator"

start_server
grep -q 'reconciled: reaped 1 orphan microVMs, restored 1 interrupted jobs' "$LOG" || \
    fail "startup reconciliation did not report the orphan"
for _ in $(seq 1 200); do
    [[ ! -d "/proc/$ORPHAN" && ! -d "/proc/$HOLDER" ]] && break
    sleep 0.02
done
[[ ! -d "/proc/$ORPHAN" ]] || fail "reconciliation left the firecracker orphan"
[[ ! -d "/proc/$HOLDER" ]] || fail "reconciliation left the network holder"
[[ ! -e "$WORK/$ID" ]] || fail "reconciliation left the work dir"

job_json "$ID"
[[ "$(jq -r '.state' "/tmp/m4-$ID.json")" == "FAILED" ]] || \
    fail "interrupted job was not restored as FAILED"
[[ "$(jq -r '.error' "/tmp/m4-$ID.json")" == *"orchestrator restarted"* ]] || \
    fail "interrupted job has no restart error"

# --- Periodic reaper: a stale directory + live process disappears without a restart.
STALE_DIR="$WORK/reaper-stale"
mkdir -p "$STALE_DIR"
setsid --fork sleep 4000
for _ in $(seq 1 100); do
    STALE=$(pgrep -f '^sleep 4000$' | head -1 || true)
    [[ -n "$STALE" ]] && break
    sleep 0.02
done
[[ -n "$STALE" ]] || fail "could not start the stale process"
TICKS=$(awk '{print $22}' "/proc/$STALE/stat")
cat >"$STALE_DIR/vm.json" <<EOF
{"id":"reaper-stale","pid":$STALE,"start_ticks":$TICKS,"holder_pid":$STALE,"holder_start_ticks":$TICKS,"idx":249,"started_at_ms":0,"cgroup":null}
EOF
for _ in $(seq 1 200); do
    [[ ! -d "/proc/$STALE" && ! -e "$STALE_DIR" ]] && break
    sleep 0.02
done
[[ ! -d "/proc/$STALE" ]] || fail "periodic reaper did not kill the stale process"
[[ ! -e "$STALE_DIR" ]] || fail "periodic reaper did not remove the stale dir"
STALE=""

# --- Healthy again after chaos, and zero leftovers.
ID=after-chaos-1
create_job "$ID"
STATE=$(wait_state "$ID" DESTROYED)
[[ "$STATE" == "DESTROYED" ]] || fail "post-chaos job ended in $STATE"
[[ "$(jq -r '.result.evidence_artifacts | length' "/tmp/m4-$ID.json")" == "4" ]] || \
    fail "post-chaos job has no evidence"

stop_server

[[ -z "$(firecracker_pids)" ]] || fail "firecracker process leaked"
[[ -z "$(ls -A "$WORK" 2>/dev/null)" ]] || {
    echo "work dir not clean:"
    ls -la "$WORK"
    exit 1
}
if ip -br link | grep -qE '^(tap|veth|vpeer)[0-9]+'; then
    echo "network device leaked after jobs:"
    ip -br link
    exit 1
fi

echo "PASS M4 jail + limits + reaper + reconciliation"
echo "  jail: pivot_root, private mount/net namespaces, bind-mounted devices"
echo "  limits: vcpus=1 mem=128MiB nofile=1024 fsize=64MiB core=0"
echo "  cgroup: $CGROUP"
echo "  chaos: orchestrator killed mid-run, orphan reaped on restart"
echo "  deadline: TTL enforced by the reaper"
