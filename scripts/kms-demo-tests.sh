#!/usr/bin/env bash
# Failure-path tests for scripts/kms-demo.sh.
#
# Each fixture isolates one startup premise so removing the matching check
# fails the test: no ready file while the daemon is alive and already logs
# `backend=drm`, and a daemon that exits after both are observed but before
# the producer is released.
set -u

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
kms="$root/scripts/kms-demo.sh"

fail() {
    echo "kms-demo test failed: $*" >&2
    exit 1
}

cat >"$work/daemon-live-no-ready" <<'EOF'
#!/usr/bin/env bash
# Alive, reports the DRM backend, but never creates the ready file.
echo "seatloomd: listening backend=drm"
sleep 30
EOF

cat >"$work/daemon-ready" <<'EOF'
#!/usr/bin/env bash
# Writes the ready file and reports the selected backend, then stays alive.
ready=""
backend="${FAKE_BACKEND:-drm}"
while [[ $# -gt 0 ]]; do
    case "$1" in
        --ready-file) ready="$2"; shift 2 ;;
        *) shift ;;
    esac
done
[[ -n "$ready" ]] && printf 'ready\ninput=disabled\n' >"$ready"
echo "seatloomd: listening backend=$backend"
sleep 30
EOF

cat >"$work/producer-ok" <<'EOF'
#!/usr/bin/env bash
echo "fake producer ran"
exit 0
EOF

cat >"$work/producer-fail" <<'EOF'
#!/usr/bin/env bash
echo "fake producer ran and failed"
exit 7
EOF

cat >"$work/kill-daemon" <<'EOF'
#!/usr/bin/env bash
# Kill the daemon and wait until it is a zombie or gone, so the script's
# liveness check sees a dead process instead of racing the signal.
kill -9 "$KMS_DEMO_DAEMON_PID" 2>/dev/null || true
for _ in $(seq 1 200); do
    state="$(awk '{print $3}' "/proc/$KMS_DEMO_DAEMON_PID/stat" 2>/dev/null || true)"
    [[ -z "$state" || "$state" == "Z" ]] && exit 0
    sleep 0.01
done
exit 1
EOF

chmod +x "$work"/daemon-live-no-ready "$work"/daemon-ready \
    "$work"/producer-ok "$work"/producer-fail "$work"/kill-daemon

# 1. Alive daemon, DRM log, but no ready file: the ready check must reject.
if KMS_DEMO_WAIT_ITERATIONS=5 \
    SEATLOOMD_BIN="$work/daemon-live-no-ready" PRODUCER_BIN="$work/producer-ok" \
    bash "$kms" /dev/null full 64x48 >"$work/no-ready.log" 2>&1; then
    fail "a daemon without a ready file reported success"
fi
grep -q "not running the producer" "$work/no-ready.log" \
    || fail "missing startup-gate message for a missing ready file"
if grep -q "fake producer ran" "$work/no-ready.log"; then
    fail "the producer ran although the ready file was missing"
fi

# 2. Ready file and DRM log observed, then the daemon exits before the
#    producer is released: the pre-producer liveness check must reject.
if KMS_DEMO_WAIT_ITERATIONS=5 \
    KMS_DEMO_AFTER_GATE_HOOK="$work/kill-daemon" \
    SEATLOOMD_BIN="$work/daemon-ready" PRODUCER_BIN="$work/producer-ok" \
    bash "$kms" /dev/null full 64x48 >"$work/died-after-gate.log" 2>&1; then
    fail "a daemon that exited after the ready gate reported success"
fi
grep -q "daemon exited before the producer ran" "$work/died-after-gate.log" \
    || fail "missing liveness-gate message for a daemon that exited"
if grep -q "fake producer ran" "$work/died-after-gate.log"; then
    fail "the producer ran after the daemon exited"
fi

# 3. Ready file exists but the daemon did not select the DRM backend.
if KMS_DEMO_WAIT_ITERATIONS=5 FAKE_BACKEND=headless \
    SEATLOOMD_BIN="$work/daemon-ready" PRODUCER_BIN="$work/producer-ok" \
    bash "$kms" /dev/null full 64x48 >"$work/headless.log" 2>&1; then
    fail "a headless backend reported success"
fi
grep -q "not running the producer" "$work/headless.log" \
    || fail "missing startup-gate message for a headless backend"
if grep -q "fake producer ran" "$work/headless.log"; then
    fail "the producer ran on the headless fallback"
fi

# 4. A failed producer keeps its exit status and is not masked by teardown.
if KMS_DEMO_WAIT_ITERATIONS=5 FAKE_BACKEND=drm \
    SEATLOOMD_BIN="$work/daemon-ready" PRODUCER_BIN="$work/producer-fail" \
    bash "$kms" /dev/null full 64x48 >"$work/producer.log" 2>&1; then
    fail "a non-zero producer exit was reported as success"
else
    status=$?
fi
[[ "$status" -eq 7 ]] \
    || fail "producer exit $status was not propagated (expected 7)"
grep -q "fake producer ran and failed" "$work/producer.log" \
    || fail "the producer did not run in the success-path test"

echo "kms-demo: failure paths ok"
