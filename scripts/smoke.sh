#!/usr/bin/env bash
# Stage-0 end-to-end smoke test: start the daemon, then let the supervisor
# deliver a one-time credential to a minimal Buffer-only producer child.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

cargo build --workspace --quiet

work="$(mktemp -d)"
daemon_pid=""
cleanup() {
    if [[ -n "$daemon_pid" ]]; then
        kill "$daemon_pid" 2>/dev/null || true
        wait "$daemon_pid" 2>/dev/null || true
    fi
    rm -rf "$work"
}
trap cleanup EXIT

# Pin every environment-dependent selection: the smoke test is a
# deterministic protocol check, and a host with DRM master access or readable
# input devices must not change which backend or input path it exercises.
target/debug/seatloomd \
    --seat seat0 \
    --backend headless \
    --session none \
    --input none \
    --producer-socket "$work/producer.sock" \
    --control-socket "$work/control.sock" \
    --output primary=640x480 \
    --ready-file "$work/ready" \
    >"$work/daemon.log" 2>&1 &
daemon_pid=$!

for _ in $(seq 1 100); do
    [[ -f "$work/ready" ]] && break
    sleep 0.05
done
if [[ ! -f "$work/ready" ]]; then
    cat "$work/daemon.log"
    echo "seatloomd did not become ready" >&2
    exit 1
fi

target/debug/seatloom-example-producer \
    --control-socket "$work/control.sock" \
    --producer-socket "$work/producer.sock" \
    --login 1 \
    --domain 1 \
    --seat 1 \
    --output primary \
    --width 640 \
    --height 480 \
    | tee "$work/producer.log"

for expected in \
    "supervisor: credential delivered" \
    "producer: accepted frame=1" \
    "producer: presented frame=1" \
    "producer: reusable buffer" \
    "producer: buffer destroyed" \
    "producer: ok"; do
    if ! grep -qF "$expected" "$work/producer.log"; then
        echo "missing smoke evidence: $expected" >&2
        exit 1
    fi
done

echo "smoke: running the client compositor example"
target/debug/seatloom-example-compositor \
    --control-socket "$work/control.sock" \
    --producer-socket "$work/producer.sock" \
    --login 1 \
    --domain 1 \
    --seat 1 \
    --frames 2 \
    --refresh-hz 60 \
    | tee "$work/compositor.log"

for expected in \
    "compositor: activated producer=" \
    "compositor: output primary id=1 640x480" \
    "compositor: tier=scene decision=fallback_to_buffer reason=not_announced" \
    "compositor: tier=x11_dri3 decision=refused reason=not_representable" \
    "compositor: refresh refused output=primary hz=60 reason=unmeasured_refresh" \
    "compositor: tier=second_seat decision=refused reason=not_representable" \
    "tickets=1 complete=true usable=true" \
    "backend label=stand-in" \
    "no KMS/flip evidence" \
    "compositor: retired buffer=" \
    "compositor: ok"; do
    if ! grep -qF "$expected" "$work/compositor.log"; then
        echo "missing compositor evidence: $expected" >&2
        exit 1
    fi
done

bash scripts/kms-demo-tests.sh

echo "smoke: ok"
