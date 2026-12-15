#!/usr/bin/env bash
# Run the two-frame KMS demo with explicit startup gates.
#
# Usage: kms-demo.sh CARD [full|plane] [WIDTHxHEIGHT]
#
# The script owns its temporary sockets and ready file, refuses to run the
# producer unless this daemon is alive, its own ready file exists and the log
# says `backend=drm`, and returns the producer's exit status unchanged. These
# gates only prove that the DRM probe path was selected: master ownership and
# presentation are decided by the first atomic commit, so the producer's
# first-frame result is the real check.
#
# `KMS_DEMO_SESSION` (default `none`) selects the daemon's device session:
# `none` opens the node directly, so run it as root or an account able to open
# the card; the first atomic commit still needs the card's free DRM master.
# `libseat` runs the daemon inside a logind/seatd seat and opens DRM through
# libseat, which grants master through the seat. `KMS_DEMO_AFTER_GATE_HOOK` is
# a test seam: after the ready gate passes and before the producer's liveness
# re-check it runs a command with `KMS_DEMO_DAEMON_PID` exported.
set -u

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
card="${1:-}"
mode="${2:-full}"
size="${3:-1920x1080}"
session="${KMS_DEMO_SESSION:-none}"
wait_iterations="${KMS_DEMO_WAIT_ITERATIONS:-200}"

if [[ -z "$card" ]]; then
    echo "usage: $0 <card> [full|plane] [WIDTHxHEIGHT]" >&2
    exit 2
fi
if [[ "$mode" != "full" && "$mode" != "plane" ]]; then
    echo "kms-demo: composition mode must be full or plane for the demo producer" >&2
    exit 2
fi
if [[ ! "$size" =~ ^[0-9]+x[0-9]+$ ]]; then
    echo "kms-demo: geometry must be WIDTHxHEIGHT" >&2
    exit 2
fi
if [[ "$session" != "none" && "$session" != "libseat" ]]; then
    echo "kms-demo: session must be none or libseat" >&2
    exit 2
fi
width="${size%x*}"
height="${size#*x}"
seatloomd_bin="${SEATLOOMD_BIN:-$root/target/debug/seatloomd}"
producer_bin="${PRODUCER_BIN:-$root/target/debug/seatloom-example-producer}"

daemon_alive() {
    if ! kill -0 "$daemon" 2>/dev/null; then
        return 1
    fi
    # A killed-but-unreaped child is a zombie; `kill -0` still succeeds for it.
    if [[ -r "/proc/$daemon/stat" ]]; then
        case "$(awk '{print $3}' "/proc/$daemon/stat" 2>/dev/null)" in
            Z|X) return 1 ;;
        esac
    fi
    return 0
}

work="$(mktemp -d)"
daemon=""
cleanup() {
    if [[ -n "$daemon" ]]; then
        kill "$daemon" 2>/dev/null || true
        wait "$daemon" 2>/dev/null || true
    fi
    rm -rf "$work"
}
trap cleanup EXIT

ready="$work/ready"
log="$work/daemon.log"
"$seatloomd_bin" --backend drm --drm-device "$card" \
    --composition-mode "$mode" --session "$session" --input none \
    --producer-socket "$work/producer.sock" \
    --control-socket "$work/control.sock" \
    --output "primary=${width}x${height}" --ready-file "$ready" \
    >"$log" 2>&1 &
daemon=$!

ready_observed=0
for _ in $(seq 1 "$wait_iterations"); do
    if [[ -f "$ready" ]]; then
        ready_observed=1
    fi
    if [[ "$ready_observed" -eq 1 ]] && grep -q 'backend=drm' "$log" 2>/dev/null; then
        break
    fi
    if ! daemon_alive; then
        break
    fi
    sleep 0.05
done

if [[ "$ready_observed" -ne 1 ]] || ! grep -q 'backend=drm' "$log" 2>/dev/null; then
    cat "$log" 2>/dev/null || true
    echo "kms-demo: daemon did not reach a ready DRM backend; not running the producer" >&2
    exit 1
fi

# The ready file and log only show that startup reached this point; the daemon
# must still be running before the producer is allowed to connect.
if [[ -n "${KMS_DEMO_AFTER_GATE_HOOK:-}" ]]; then
    KMS_DEMO_DAEMON_PID="$daemon" bash -c "$KMS_DEMO_AFTER_GATE_HOOK"
fi
if ! daemon_alive; then
    cat "$log" 2>/dev/null || true
    echo "kms-demo: daemon exited before the producer ran; not running the producer" >&2
    exit 1
fi

"$producer_bin" \
    --control-socket "$work/control.sock" \
    --producer-socket "$work/producer.sock" \
    --width "$width" --height "$height" --frames 2
status=$?
exit "$status"
