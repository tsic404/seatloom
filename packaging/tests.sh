#!/usr/bin/env bash
# Release gate for packaging: prove that two clean builds are byte-identical,
# install the artifact, upgrade to a newer version and refuse a downgrade.
#
# This builds the workspace up to three times. It is a release check, not a
# per-commit unit test, and it is what `.github/workflows/ci.yml` runs.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

# Return the effective value of a systemd unit directive: comments are
# ignored, the last assignment in the section wins, and continuation lines
# are joined with a single space.
unit_effective() {
    local text="$1" section="$2" key="$3"
    awk -v section="$section" -v key="$key" '
        BEGIN { insection = 0; current = ""; value = "" }
        {
            raw = $0
            if (raw ~ /^[[:space:]]*[#;]/ || raw ~ /^[[:space:]]*$/) { next }
            if (raw ~ /^[[:space:]]*\[/) {
                trimmed = raw
                sub(/^[[:space:]]+/, "", trimmed)
                sub(/[[:space:]]+$/, "", trimmed)
                insection = (trimmed == "[" section "]")
                current = ""
                next
            }
            if (!insection) { next }
            line = raw
            sub(/^[[:space:]]+/, "", line)
            eq = index(line, "=")
            if (eq > 0) {
                k = substr(line, 1, eq - 1)
                sub(/[[:space:]]+$/, "", k)
                v = substr(line, eq + 1)
                sub(/^[[:space:]]+/, "", v)
                current = k
                if (k == key) { value = v }
            } else if (current == key) {
                value = value " " line
            }
        }
        END { print value }
    ' <<<"$text"
}

assert_effective() {
    local text="$1" section="$2" key="$3" expected="$4" got
    got="$(unit_effective "$text" "$section" "$key")"
    if [[ "$got" != "$expected" ]]; then
        echo "packaging-tests: [$section] $key is '$got', expected '$expected'" >&2
        exit 1
    fi
}

# Ask systemd's own offline loader/dependency resolver whether a unit can be
# loaded from the staged root. The ephemeral overlay adds the host's standard
# systemd units (targets and base services) so older systemd releases can
# resolve default dependencies such as sysinit.target without touching the
# staged root; package units remain exclusively those from the staged root.
run_unit_verify() {
    local root="$1" unit="$2" verify_root std_units status=0
    verify_root="$(mktemp -d "$work/systemd-verify.XXXXXX")"
    cp -al "$root/." "$verify_root/"
    std_units=""
    for candidate in /usr/lib/systemd/system /lib/systemd/system; do
        if [[ -d "$candidate" ]]; then
            std_units="$candidate"
            break
        fi
    done
    if [[ -n "$std_units" ]]; then
        mkdir -p "$verify_root/usr/lib/systemd/system"
        cp -a "$std_units/." "$verify_root/usr/lib/systemd/system/"
        rm -f "$verify_root"/usr/lib/systemd/system/seatloom*.service "$verify_root"/usr/lib/systemd/system/seatloom*.socket
        if [[ ! -e "$verify_root/lib" && ! -L "$verify_root/lib" ]]; then
            ln -s usr/lib "$verify_root/lib"
        fi
    fi
    systemd-analyze verify --root="$verify_root" "$unit" || status=$?
    rm -rf "$verify_root"
    return "$status"
}

assert_unit_loads() {
    local root="$1" unit="$2" output
    if ! output="$(run_unit_verify "$root" "$unit" 2>&1)"; then
        echo "packaging-tests: systemd could not load/resolve $unit under $root" >&2
        printf '%s\n' "$output" >&2
        exit 1
    fi
}

if [[ -n "$(git status --porcelain)" ]]; then
    echo "packaging-tests: working tree must be clean" >&2
    exit 1
fi

profile="${PROFILE:-release}"
export PROFILE="$profile"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
prefix="$work/prefix"
base_version="${SEATLOOM_RELEASE_VERSION:-$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n1)}"
next_version="${SEATLOOM_NEXT_VERSION:-$(printf '%s' "$base_version" | awk -F. '{printf "%s.%d.0", $1, $2 + 1}')}"

archive_a=""
archive_b=""
archive_next=""
# Cargo target trees are large; keep them inside the ignored repository target
# directory instead of a small temporary filesystem.
target_root="$root/target/packaging"
rm -rf "$target_root"
mkdir -p "$target_root"

build() {
    local out="$1" target="$2" version="$3"
    SEATLOOM_RELEASE_VERSION="$version" CARGO_TARGET_DIR="$target" OUT_DIR="$out" \
        bash packaging/build.sh >/dev/null
    printf '%s\n' "$out"/*.tar.gz
}

echo "== reproducible build ($base_version)"
archive_a="$(build "$work/a" "$target_root/t1" "$base_version")"
archive_b="$(build "$work/b" "$target_root/t2" "$base_version")"
sha_a="$(awk '{print $1}' "$archive_a.sha256")"
sha_b="$(awk '{print $1}' "$archive_b.sha256")"
if [[ "$sha_a" != "$sha_b" ]]; then
    echo "packaging-tests: builds are not reproducible" >&2
    echo "  $sha_a $archive_a" >&2
    echo "  $sha_b $archive_b" >&2
    exit 1
fi
echo "reproducible: $sha_a"

# Assert the archive itself, not only the installed copy: the installer repairs
# modes, so a post-install check would hide a packaging regression.
archive_root="$(tar -tvf "$archive_a" | awk '$NF == "./" {mode = $1} END {print mode}')"
if [[ "$archive_root" != "drwxr-xr-x" ]]; then
    echo "packaging-tests: archive root mode is $archive_root, expected drwxr-xr-x" >&2
    exit 1
fi
echo "archive root mode: $archive_root"

echo "== per-seat template and trusted record tmpfiles"
archive_listing="$(tar -tzf "$archive_a")"
grep -qx './share/seatloom/seatloom-session-anchor@.service' <<<"$archive_listing"
grep -qx './share/seatloom/tmpfiles.d/seatloom.conf' <<<"$archive_listing"
if grep -q '^RuntimeDirectory=seatloom$' packaging/seatloomd.service; then
    echo "packaging-tests: seatloomd.service must not use RuntimeDirectory=seatloom" >&2
    exit 1
fi
template="$(tar -xOzf "$archive_a" ./share/seatloom/seatloom-session-anchor@.service)"
for required in 'Requisite=seatloomd.service' 'After=seatloomd.service' 'StopPropagatedFrom=seatloomd.service' 'User=seatloom' 'Group=seatloom' 'InaccessiblePaths=/run/seatloom/managed-sessions'; do
    grep -qx "$required" <<<"$template"
done
for forbidden in 'BindsTo=' 'PartOf=' 'Restart=' 'WantedBy=' 'Wants='; do
    if grep -q "^${forbidden}" <<<"$template"; then
        echo "packaging-tests: template must not set ${forbidden}" >&2
        exit 1
    fi
done
tmpfiles="$(tar -xOzf "$archive_a" ./share/seatloom/tmpfiles.d/seatloom.conf)"
grep -qx 'd /run/seatloom 0755 root root -' <<<"$tmpfiles"
grep -qx 'd /run/seatloom/managed-sessions 0700 seatloom seatloom -' <<<"$tmpfiles"
grep -qx 'd /run/seatloom/runtime 0700 seatloom seatloom -' <<<"$tmpfiles"
echo "== seatloom-logind unit, socket and fixed executable"
grep -qx './share/seatloom/seatloom-logind.service' <<<"$archive_listing"
grep -qx './share/seatloom/seatloom-logind.socket' <<<"$archive_listing"
grep -qx './share/seatloom/seatloomd-logind.socket' <<<"$archive_listing"
grep -qx './libexec/seatloom/seatloom-logind' <<<"$archive_listing"
grep -qx './libexec/seatloom/seatloom-listener-proof' <<<"$archive_listing"
logind_service="$(tar -xOzf "$archive_a" ./share/seatloom/seatloom-logind.service)"
assert_effective "$logind_service" Service Type exec
assert_effective "$logind_service" Service Restart no
assert_effective "$logind_service" Service User seatloom
assert_effective "$logind_service" Service Group seatloom
assert_effective "$logind_service" Service ExecStart /usr/libexec/seatloom/seatloom-logind
assert_effective "$logind_service" Service InaccessiblePaths /run/seatloom/managed-sessions
assert_effective "$logind_service" Service AmbientCapabilities ""
assert_effective "$logind_service" Service CapabilityBoundingSet ""
if [[ -n "$(unit_effective "$logind_service" Service RuntimeDirectory)" ]]; then
    echo "packaging-tests: seatloom-logind.service must not create a runtime directory" >&2
    exit 1
fi
if unit_effective "$logind_service" Service AmbientCapabilities | grep -q 'CAP_' \
    || unit_effective "$logind_service" Service CapabilityBoundingSet | grep -q 'CAP_'; then
    echo "packaging-tests: seatloom-logind.service must not hold capabilities" >&2
    exit 1
fi
logind_socket="$(tar -xOzf "$archive_a" ./share/seatloom/seatloom-logind.socket)"
assert_effective "$logind_socket" Socket ListenSequentialPacket /run/seatloom/seatloom-logind.sock
assert_effective "$logind_socket" Socket SocketUser seatloom
assert_effective "$logind_socket" Socket SocketGroup seatloom
assert_effective "$logind_socket" Socket SocketMode 0600
assert_effective "$logind_socket" Socket RemoveOnStop yes
delegate_socket="$(tar -xOzf "$archive_a" ./share/seatloom/seatloomd-logind.socket)"
assert_effective "$delegate_socket" Socket ListenSequentialPacket /run/seatloom/seatloomd-logind.sock
assert_effective "$delegate_socket" Socket Accept no
assert_effective "$delegate_socket" Socket Service seatloomd.service
assert_effective "$delegate_socket" Socket SocketUser root
assert_effective "$delegate_socket" Socket SocketGroup seatloom
assert_effective "$delegate_socket" Socket SocketMode 0660
assert_effective "$delegate_socket" Socket FileDescriptorName logind-delegate
assert_effective "$delegate_socket" Socket FlushPending yes
assert_effective "$delegate_socket" Socket RemoveOnStop ""
assert_effective "$delegate_socket" Socket ExecStartPost \
    '/usr/libexec/seatloom/seatloom-listener-proof publish ${INVOCATION_ID}'
assert_effective "$delegate_socket" Socket ExecStopPost \
    '/usr/libexec/seatloom/seatloom-listener-proof revoke ${INVOCATION_ID}'
service="$(tar -xOzf "$archive_a" ./share/seatloom/seatloomd.service)"
assert_effective "$service" Service User seatloom
assert_effective "$service" Service Group seatloom
assert_effective "$service" Unit Requires seatloomd-logind.socket
assert_effective "$service" Unit After seatloomd-logind.socket
exec_start="$(unit_effective "$service" Service ExecStart)"
for required in \
    '--display-manager' \
    '--deployment-config "${SEATLOOM_DEPLOYMENT_CONFIG}"' \
    '--session-command "${SEATLOOM_SESSION_COMMAND}"'; do
    grep -qF -- "$required" <<<"$exec_start"
done
for endpoint in \
    '--producer-socket /run/seatloom/runtime/producer.sock' \
    '--control-socket /run/seatloom/runtime/control.sock' \
    '--ready-file /run/seatloom/runtime/ready'; do
    grep -qF -- "$endpoint" <<<"$exec_start"
done
for endpoint_path in $(grep -oE -- '--(producer-socket|control-socket|ready-file) [^ ]+' <<<"$exec_start" | awk '{print $2}'); do
    if [[ "$endpoint_path" != /run/seatloom/runtime/* ]]; then
        echo "packaging-tests: runtime endpoints must live under /run/seatloom/runtime" >&2
        exit 1
    fi
done
# The probe consumes the archived tmpfiles and units: paths, modes, owners and
# endpoints are read from the package, not duplicated here.
parent_line="$(awk '$1 == "d" && $2 == "/run/seatloom" { print; exit }' <<<"$tmpfiles")"
records_line="$(awk '$1 == "d" && $2 == "/run/seatloom/managed-sessions" { print; exit }' <<<"$tmpfiles")"
runtime_line="$(awk '$1 == "d" && $2 == "/run/seatloom/runtime" { print; exit }' <<<"$tmpfiles")"
if [[ -z "$parent_line" || -z "$records_line" || -z "$runtime_line" ]]; then
    echo "packaging-tests: tmpfiles must declare parent, records and runtime directories" >&2
    exit 1
fi
parent_path="$(awk '{print $2}' <<<"$parent_line")"
parent_mode="$(awk '{print $3}' <<<"$parent_line")"
parent_owner="$(awk '{print $4}' <<<"$parent_line")"
parent_group="$(awk '{print $5}' <<<"$parent_line")"
records_path="$(awk '{print $2}' <<<"$records_line")"
records_mode="$(awk '{print $3}' <<<"$records_line")"
records_owner="$(awk '{print $4}' <<<"$records_line")"
records_group="$(awk '{print $5}' <<<"$records_line")"
runtime_path="$(awk '{print $2}' <<<"$runtime_line")"
runtime_mode="$(awk '{print $3}' <<<"$runtime_line")"
runtime_owner="$(awk '{print $4}' <<<"$runtime_line")"
runtime_group="$(awk '{print $5}' <<<"$runtime_line")"
service_user="$(unit_effective "$service" Service User)"
service_group="$(unit_effective "$service" Service Group)"
if [[ "$parent_owner" != "root" || "$parent_group" != "root" || "$parent_mode" != "0755" ]]; then
    echo "packaging-tests: $parent_path must stay root:root 0755 (got $parent_owner:$parent_group $parent_mode)" >&2
    exit 1
fi
if [[ "$records_owner" != "$service_user" || "$records_group" != "$service_group" || "$records_mode" != "0700" ]]; then
    echo "packaging-tests: $records_path must stay $service_user:$service_group 0700 (got $records_owner:$records_group $records_mode)" >&2
    exit 1
fi
if [[ "$runtime_owner" != "$service_user" || "$runtime_group" != "$service_group" || "$runtime_mode" != "0700" ]]; then
    echo "packaging-tests: $runtime_path must stay $service_user:$service_group 0700 (got $runtime_owner:$runtime_group $runtime_mode)" >&2
    exit 1
fi
if ! grep -qx "InaccessiblePaths=$records_path" <<<"$template"; then
    echo "packaging-tests: the anchor template must isolate $records_path from its view" >&2
    exit 1
fi
runtime_rel="${runtime_path#/run/}"
parent_rel="${parent_path#/run/}"
records_rel="${records_path#/run/}"
endpoint_rel_paths=""
endpoint_kinds=""
while read -r flag endpoint; do
    [[ -n "$flag" ]] || continue
    if [[ "$endpoint" != "$runtime_path"/* ]]; then
        echo "packaging-tests: runtime endpoint $endpoint must live under $runtime_path" >&2
        exit 1
    fi
    kind="socket"
    [[ "$flag" == "--ready-file" ]] && kind="file"
    endpoint_rel_paths+="${endpoint#/run/} "
    endpoint_kinds+="$kind "
done < <(grep -oE -- '--(producer-socket|control-socket|ready-file) [^ ]+' <<<"$exec_start")
if [[ -z "$endpoint_rel_paths" ]]; then
    echo "packaging-tests: seatloomd.service declares no runtime endpoints" >&2
    exit 1
fi

# The non-root service account must be able to create its runtime endpoints
# from the same UID while the record directory stays invisible in the anchor
# view and the parent stays root-owned. Prefer an unprivileged user+mount
# namespace; when the runner forbids it, run the same probe as root with
# setpriv, and report BLOCKED when neither path is available.
# The probe directory lives directly in /tmp so the mapped probe UIDs can
# traverse its ancestors even when TMPDIR is a private 0700 directory.
probe_root="$(mktemp -d /tmp/seatloom-endpoint-probe.XXXXXX)"
probe_script="$probe_root/endpoint-probe.py"
cat > "$probe_script" <<'PROBE'
import os
import socket
import stat
import subprocess
import sys

root, empty_view = sys.argv[1], sys.argv[2]
args = dict(zip(
    [
        "parent_rel", "parent_mode", "parent_owner",
        "records_rel", "records_mode", "records_owner",
        "runtime_rel", "runtime_mode", "runtime_owner",
        "endpoint_rel_paths", "endpoint_kinds",
    ],
    sys.argv[3:],
))
service_uid = int(sys.argv[-2])
other_uid = int(sys.argv[-1])

parent = os.path.join(root, args["parent_rel"])
records = os.path.join(root, args["records_rel"])
runtime = os.path.join(root, args["runtime_rel"])
if args["parent_owner"] != "root" or args["parent_mode"] != "0755":
    raise SystemExit("parent must stay root 0755")
if args["records_owner"] != args["runtime_owner"] or args["runtime_owner"] == "root":
    raise SystemExit("records and runtime must belong to the non-root service account")

os.makedirs(parent, exist_ok=True)
os.makedirs(records, exist_ok=True)
os.makedirs(runtime, exist_ok=True)
os.chown(parent, 0, 0)
os.chmod(parent, int(args["parent_mode"], 8))
os.chown(records, service_uid, service_uid)
os.chmod(records, int(args["records_mode"], 8))
os.chown(runtime, service_uid, service_uid)
os.chmod(runtime, int(args["runtime_mode"], 8))
os.chown(empty_view, 0, 0)
os.chmod(empty_view, 0o000)

def as_uid(uid, code):
    return subprocess.run(
        [
            "setpriv",
            f"--reuid={uid}",
            f"--regid={uid}",
            "--clear-groups",
            "python3",
            "-c",
            code,
            root,
            args["parent_rel"],
            args["records_rel"],
            args["runtime_rel"],
            args["endpoint_rel_paths"],
            args["endpoint_kinds"],
            str(service_uid),
            str(other_uid),
        ],
        capture_output=True,
        text=True,
    )

daemon = r'''
import os, socket, stat, sys
root, parent_rel, records_rel, runtime_rel, endpoint_paths, endpoint_kinds, service_uid, other_uid = sys.argv[1:]
service_uid = int(service_uid)
other_uid = int(other_uid)
if os.geteuid() != service_uid:
    raise SystemExit("daemon view must run as the service UID")
parent = os.path.join(root, parent_rel)
records = os.path.join(root, records_rel)
runtime = os.path.join(root, runtime_rel)
for rel, kind in zip(endpoint_paths.split(), endpoint_kinds.split()):
    path = os.path.join(root, rel)
    if kind == "socket":
        sock = socket.socket(socket.AF_UNIX)
        sock.bind(path)
    else:
        with open(path, "wb") as handle:
            handle.write(b"ready\n")
sentinel = os.path.join(records, "seat0.record")
with open(sentinel, "w", encoding="utf-8") as handle:
    handle.write("daemon-view record\n")
os.chmod(sentinel, 0o600)
if open(sentinel, encoding="utf-8").read() != "daemon-view record\n":
    raise SystemExit("service UID cannot read back its own trusted record")
try:
    open(os.path.join(parent, "forbidden"), "w").close()
    raise SystemExit("service UID wrote the root-owned parent")
except PermissionError:
    pass
try:
    os.rename(records, os.path.join(parent, "relocated-records"))
    raise SystemExit("service UID replaced the record directory through the parent")
except PermissionError:
    pass
'''
result = as_uid(service_uid, daemon)
if result.returncode != 0:
    raise SystemExit(f"daemon-view probe failed: {result.stderr.strip()} {result.stdout.strip()}")

# Same service UID, anchor mount view: the packaged InaccessiblePaths overlay
# hides the record directory from the anchor while runtime sees an empty view.
subprocess.run(["mount", "--bind", empty_view, records], check=True)
anchor = r'''
import os, sys
root, parent_rel, records_rel, runtime_rel, endpoint_paths, endpoint_kinds, service_uid, other_uid = sys.argv[1:]
service_uid = int(service_uid)
other_uid = int(other_uid)
if os.geteuid() != service_uid:
    raise SystemExit("anchor view must run as the same service UID")
records = os.path.join(root, records_rel)
runtime = os.path.join(root, runtime_rel)
try:
    os.listdir(records)
    raise SystemExit("anchor view could list the trusted record directory")
except PermissionError:
    pass
try:
    open(os.path.join(records, "seat0.record"), encoding="utf-8").read()
    raise SystemExit("anchor view could read a trusted record")
except OSError:
    pass
try:
    import socket
    sock = socket.socket(socket.AF_UNIX)
    sock.bind(os.path.join(runtime, "anchor-view.sock"))
    sock.close()
    os.unlink(os.path.join(runtime, "anchor-view.sock"))
except OSError as exc:
    raise SystemExit(f"anchor view cannot use the runtime endpoints: {exc}")
'''
result = as_uid(service_uid, anchor)
if result.returncode != 0:
    raise SystemExit(f"anchor-view probe failed: {result.stderr.strip()} {result.stdout.strip()}")

other = r'''
import os, socket, sys
root, parent_rel, records_rel, runtime_rel, endpoint_paths, endpoint_kinds, service_uid, other_uid = sys.argv[1:]
service_uid = int(service_uid)
other_uid = int(other_uid)
if os.geteuid() != other_uid:
    raise SystemExit("other-UID probe failed to set identity")
try:
    os.listdir(os.path.join(root, records_rel))
    raise SystemExit("an unrelated UID listed the trusted record directory")
except PermissionError:
    pass
try:
    socket.socket(socket.AF_UNIX).bind(os.path.join(root, runtime_rel, "forbidden.sock"))
    raise SystemExit("an unrelated UID bound a runtime endpoint")
except (PermissionError, FileNotFoundError):
    pass
'''
result = as_uid(other_uid, other)
if result.returncode != 0:
    raise SystemExit(f"other-UID probe failed: {result.stderr.strip()} {result.stdout.strip()}")
print("ok")
PROBE
chmod 0755 "$probe_root" "$probe_script"
probe_args=(
    "$parent_rel" "$parent_mode" "$parent_owner"
    "$records_rel" "$records_mode" "$records_owner"
    "$runtime_rel" "$runtime_mode" "$runtime_owner"
    "$endpoint_rel_paths" "$endpoint_kinds"
)
probe_cleanup='
    set -eu
    root="$1"
    script="$2"
    shift 2
    records_rel="$4"
    cleanup() {
        umount "$root/$records_rel" 2>/dev/null || true
        chown -R 0:0 "$root" 2>/dev/null || true
        rm -rf "$root" 2>/dev/null || true
    }
    trap cleanup EXIT
    mkdir -p "$root/empty-anchor-view"
    python3 "$script" "$root" "$root/empty-anchor-view" "$@"
'
probe_mode=""
if unshare --user --mount \
    --map-users=0:$(id -u):1 --map-users=1:100000:1 --map-users=2:100001:1 \
    --map-groups=0:$(id -g):1 --map-groups=1:100000:1 --map-groups=2:100001:1 \
    true 2>/dev/null; then
    probe_mode="user namespace"
    unshare --user --mount \
        --map-users=0:$(id -u):1 --map-users=1:100000:1 --map-users=2:100001:1 \
        --map-groups=0:$(id -g):1 --map-groups=1:100000:1 --map-groups=2:100001:1 \
        sh -c "$probe_cleanup" sh "$probe_root" "$probe_script" \
        "${probe_args[@]}" 1 2
elif sudo -n true 2>/dev/null; then
    probe_mode="root setpriv"
    sudo -n sh -c '
        set -eu
        root="$1"
        script="$2"
        shift 2
        records_rel="$4"
        cleanup() {
            umount "$root/$records_rel" 2>/dev/null || true
            rm -rf "$root"
        }
        trap cleanup EXIT
        mkdir -p "$root/empty-anchor-view"
        python3 "$script" "$root" "$root/empty-anchor-view" "$@"
    ' sh "$probe_root" "$probe_script" "${probe_args[@]}" 60001 60002
else
    rm -rf "$probe_root" 2>/dev/null || true
    echo "packaging-tests: BLOCKED: neither unprivileged user+mount namespaces nor passwordless sudo are available; same-UID dual-view probe cannot run" >&2
    exit 1
fi
if [[ -e "$probe_root" ]]; then
    if [[ "$probe_mode" == "root setpriv" ]]; then
        sudo -n rm -rf "$probe_root" 2>/dev/null || true
    else
        unshare --user --mount \
            --map-users=0:$(id -u):1 --map-users=1:100000:1 \
            --map-groups=0:$(id -g):1 --map-groups=1:100000:1 \
            sh -c 'chown -R 0:0 "$1" 2>/dev/null || true; rm -rf "$1" 2>/dev/null || true' \
            sh "$probe_root" 2>/dev/null || true
    fi
fi
echo "runtime endpoint probe ($probe_mode): same service UID binds the packaged endpoints, keeps the root parent unwritable, and cannot see trusted records in the anchor view"

echo "== install $base_version"
bash packaging/install.sh "$archive_a" --root "$prefix"
logind_exec="$(unit_effective "$logind_service" Service ExecStart)"
proof_post="$(unit_effective "$delegate_socket" Socket ExecStartPost)"
proof_exec="${proof_post%% *}"
service_exec_start="$(unit_effective "$service" Service ExecStart)"
seatloomd_exec="${service_exec_start%% *}"
for helper in "$logind_exec" "$proof_exec"; do
    if [[ ! -L "$prefix$helper" ]]; then
        echo "packaging-tests: unit helper $helper is not installed at the fixed path" >&2
        exit 1
    fi
    target="$(readlink "$prefix$helper")"
    expected="/usr/local/lib/seatloom/current/libexec/seatloom/$(basename "$helper")"
    if [[ "$target" != "$expected" || ! -x "$prefix$target" ]]; then
        echo "packaging-tests: $helper points to $target, expected an executable $expected" >&2
        exit 1
    fi
done
if [[ ! -x "$prefix$seatloomd_exec" ]]; then
    echo "packaging-tests: seatloomd.service ExecStart $seatloomd_exec is not installed" >&2
    exit 1
fi
installed_share="$prefix/usr/local/share/seatloom"
for unit in seatloom-logind.service seatloom-logind.socket seatloomd-logind.socket; do
    if [[ ! -f "$installed_share/$unit" ]]; then
        echo "packaging-tests: installed share is missing $unit" >&2
        exit 1
    fi
done
for unit in seatloomd.service seatloom-session-anchor@.service \
    seatloom-logind.service seatloom-logind.socket seatloomd-logind.socket; do
    if [[ ! -f "$prefix/etc/systemd/system/$unit" ]]; then
        echo "packaging-tests: installer did not stage unit $unit" >&2
        exit 1
    fi
done
grep -qx 'seatloom-logind.service' "$installed_share/installed-units.list"
grep -qx "VERSION=$base_version" "$installed_share/installed.env"
version_tree="$prefix/usr/local/lib/seatloom/$base_version-$(rustc -vV | sed -n 's/^host: //p')"
mode="$(stat -c %a "$version_tree")"
if [[ "$mode" != "755" ]]; then
    echo "packaging-tests: version tree mode is $mode, expected 755" >&2
    exit 1
fi

echo "== upgrade $base_version -> $next_version"
archive_next="$(build "$work/c" "$target_root/t1" "$next_version")"
bash packaging/install.sh "$archive_next" --root "$prefix"
grep -qx "PREVIOUS_VERSION=$base_version" "$installed_share/installed.env"
grep -qx "VERSION=$next_version" "$installed_share/installed.env"

echo "== downgrade $next_version -> $base_version is refused"
set +e
bash packaging/install.sh "$archive_a" --root "$prefix" --no-check >"$work/downgrade.log" 2>&1
status=$?
set -e
if [[ "$status" -ne 3 ]]; then
    echo "packaging-tests: downgrade exited $status, expected 3" >&2
    cat "$work/downgrade.log" >&2
    exit 1
fi
echo "downgrade refused with exit 3"

echo "== legacy package rollback removes logind units and links"
legacy_stage="$work/legacy-stage"
legacy_dir="$work/legacy"
mkdir -p "$legacy_stage" "$legacy_dir"
tar -xzf "$archive_a" -C "$legacy_stage"
rm -rf "$legacy_stage/libexec/seatloom"
rm -f "$legacy_stage/share/seatloom/seatloom-logind.service" \
    "$legacy_stage/share/seatloom/seatloom-logind.socket" \
    "$legacy_stage/share/seatloom/seatloomd-logind.socket"
sed -i \
    '/^Requires=seatloomd-logind.socket$/d; /^After=seatloomd-logind.socket$/d' \
    "$legacy_stage/share/seatloom/seatloomd.service"
legacy_name="$(basename "$archive_a")"
tar --sort=name --mtime="@$(git show -s --format=%ct HEAD)" \
    --owner=0 --group=0 --numeric-owner --format=gnu \
    -C "$legacy_stage" -czf "$legacy_dir/$legacy_name" .
(cd "$legacy_dir" && sha256sum "$legacy_name" >"$legacy_name.sha256")
legacy_archive="$legacy_dir/$legacy_name"
rollback_root="$work/rollback"
units_root="$rollback_root/etc/systemd/system"
share_units_root="$rollback_root/usr/local/share/seatloom"

bash packaging/install.sh "$legacy_archive" --root "$rollback_root"
assert_unit_loads "$rollback_root" seatloomd.service
for unit in seatloom-logind.service seatloom-logind.socket seatloomd-logind.socket; do
    if [[ -e "$units_root/$unit" || -L "$units_root/$unit" || -e "$share_units_root/$unit" ]]; then
        echo "packaging-tests: legacy install left obsolete $unit" >&2
        exit 1
    fi
done
if [[ -e "$rollback_root/usr/libexec/seatloom" ]]; then
    echo "packaging-tests: legacy install left the logind helper directory" >&2
    exit 1
fi
if grep -q 'seatloomd-logind.socket' "$units_root/seatloomd.service"; then
    echo "packaging-tests: legacy seatloomd.service still requires the logind socket" >&2
    exit 1
fi

bash packaging/install.sh "$archive_next" --root "$rollback_root"
for unit in seatloomd.service seatloom-session-anchor@.service \
    seatloom-logind.service seatloom-logind.socket seatloomd-logind.socket; do
    if [[ ! -f "$units_root/$unit" ]]; then
        echo "packaging-tests: upgraded head release is missing unit $unit" >&2
        exit 1
    fi
done
head_seatloomd_unit="$(cat "$units_root/seatloomd.service")"
assert_effective "$head_seatloomd_unit" Unit Requires seatloomd-logind.socket
assert_effective "$head_seatloomd_unit" Unit After seatloomd-logind.socket
for helper in seatloom-logind seatloom-listener-proof; do
    link="$rollback_root/usr/libexec/seatloom/$helper"
    if [[ ! -L "$link" ]]; then
        echo "packaging-tests: head install did not create helper link $helper" >&2
        exit 1
    fi
    target="$(readlink "$link")"
    if [[ "$target" != "/usr/local/lib/seatloom/current/libexec/seatloom/$helper" \
        || ! -x "$rollback_root$target" ]]; then
        echo "packaging-tests: head helper $helper points to $target" >&2
        exit 1
    fi
done
# Emulate systemd enablement links and unknown residual endpoints in the
# staged root. The staged root has no live manager that can prove endpoint
# ownership, so the installer must preserve every object and refuse (exit 5)
# before changing units, helper links or the selected tree.
mkdir -p "$units_root/multi-user.target.wants" "$units_root/sockets.target.wants" \
    "$rollback_root/run/seatloom"
ln -s /etc/systemd/system/seatloom-logind.service \
    "$units_root/multi-user.target.wants/seatloom-logind.service"
ln -s /etc/systemd/system/seatloom-logind.socket \
    "$units_root/sockets.target.wants/seatloom-logind.socket"
ln -s /etc/systemd/system/seatloomd-logind.socket \
    "$units_root/sockets.target.wants/seatloomd-logind.socket"
printf 'regular replacement\n' >"$rollback_root/run/seatloom/seatloom-logind.sock"
printf 'symlink replacement target\n' >"$work/replacement-target"
ln -s "$work/replacement-target" "$rollback_root/run/seatloom/seatloomd-logind.sock"
mkdir "$rollback_root/run/seatloom/seatloomd-logind.listener"
# Also cover units installed before the manifest existed (or copied manually):
# the installer still retires the known logind unit set on rollback.
rm -f "$share_units_root/installed-units.list"

head_current="$(readlink "$rollback_root/usr/local/lib/seatloom/current")"
set +e
bash packaging/install.sh "$legacy_archive" --root "$rollback_root" --allow-downgrade \
    >"$work/staged-endpoint-refusal.log" 2>&1
status=$?
set -e
if [[ "$status" -ne 5 ]]; then
    echo "packaging-tests: staged rollback with unknown endpoints exited $status, expected 5" >&2
    cat "$work/staged-endpoint-refusal.log" >&2
    exit 1
fi
grep -q 'cannot be proven owned' "$work/staged-endpoint-refusal.log"
if [[ "$(cat "$rollback_root/run/seatloom/seatloom-logind.sock")" != 'regular replacement' \
    || ! -L "$rollback_root/run/seatloom/seatloomd-logind.sock" \
    || "$(readlink "$rollback_root/run/seatloom/seatloomd-logind.sock")" != "$work/replacement-target" \
    || ! -d "$rollback_root/run/seatloom/seatloomd-logind.listener" ]]; then
    echo "packaging-tests: staged rollback modified or removed an unknown endpoint" >&2
    exit 1
fi
grep -qx "VERSION=$next_version" "$share_units_root/installed.env"
if [[ "$(readlink "$rollback_root/usr/local/lib/seatloom/current")" != "$head_current" ]]; then
    echo "packaging-tests: refused staged rollback changed the selected tree" >&2
    exit 1
fi
for unit in seatloom-logind.service seatloom-logind.socket seatloomd-logind.socket; do
    if [[ ! -f "$units_root/$unit" ]]; then
        echo "packaging-tests: refused staged rollback removed $unit" >&2
        exit 1
    fi
done
grep -q '^Requires=seatloomd-logind.socket$' "$units_root/seatloomd.service"
for helper in seatloom-logind seatloom-listener-proof; do
    if [[ ! -L "$rollback_root/usr/libexec/seatloom/$helper" ]]; then
        echo "packaging-tests: refused staged rollback removed helper link $helper" >&2
        exit 1
    fi
done

# With the residual endpoints removed by the operator (or a live manager),
# rollback retires the unit surface and leaves a loadable legacy seatloomd.
rm -rf "$rollback_root/run/seatloom/seatloom-logind.sock" \
    "$rollback_root/run/seatloom/seatloomd-logind.sock" \
    "$rollback_root/run/seatloom/seatloomd-logind.listener"
bash packaging/install.sh "$legacy_archive" --root "$rollback_root" --allow-downgrade
grep -qx "VERSION=$base_version" "$share_units_root/installed.env"
grep -qx "PREVIOUS_VERSION=$next_version" "$share_units_root/installed.env"
for unit in seatloom-logind.service seatloom-logind.socket seatloomd-logind.socket; do
    for path in \
        "$units_root/$unit" \
        "$units_root/multi-user.target.wants/$unit" \
        "$units_root/sockets.target.wants/$unit" \
        "$share_units_root/$unit"; do
        if [[ -e "$path" || -L "$path" ]]; then
            echo "packaging-tests: rollback left obsolete $path" >&2
            exit 1
        fi
    done
done
if grep -q 'seatloomd-logind.socket' "$units_root/seatloomd.service"; then
    echo "packaging-tests: rollback kept the head seatloomd.service dependency" >&2
    exit 1
fi
assert_effective "$(cat "$units_root/seatloomd.service")" Unit Requires ""
assert_unit_loads "$rollback_root" seatloomd.service
if grep -q 'seatloom-logind' "$share_units_root/installed-units.list"; then
    echo "packaging-tests: rollback left logind units in installed-units.list" >&2
    exit 1
fi
for helper in seatloom-logind seatloom-listener-proof; do
    link="$rollback_root/usr/libexec/seatloom/$helper"
    if [[ -e "$link" || -L "$link" ]]; then
        echo "packaging-tests: rollback left dangling helper $link" >&2
        exit 1
    fi
done
if [[ -e "$rollback_root/usr/libexec/seatloom" ]]; then
    echo "packaging-tests: rollback left the empty logind helper directory" >&2
    exit 1
fi
for endpoint in seatloom-logind.sock seatloomd-logind.sock seatloomd-logind.listener; do
    if [[ -e "$rollback_root/run/seatloom/$endpoint" || -L "$rollback_root/run/seatloom/$endpoint" ]]; then
        echo "packaging-tests: rollback left obsolete logind endpoint $endpoint" >&2
        exit 1
    fi
done
echo "legacy rollback removed logind units and links; unknown staged endpoints were refused"

# Prove the loader assertion above is not vacuous: the same head seatloomd
# unit with its required logind socket missing must fail to resolve.
missing_root="$work/missing-dependency"
mkdir -p "$missing_root/etc/systemd/system" "$missing_root/usr/local/bin" "$missing_root/usr/local/share/doc/seatloom"
printf '%s\n' "$head_seatloomd_unit" >"$missing_root/etc/systemd/system/seatloomd.service"
printf '#!/bin/sh\nexit 0\n' >"$missing_root/usr/local/bin/seatloomd"
chmod 0755 "$missing_root/usr/local/bin/seatloomd"
set +e
missing_output="$(run_unit_verify "$missing_root" seatloomd.service 2>&1)"
status=$?
set -e
if [[ "$status" -eq 0 || "$missing_output" != *'seatloomd-logind.socket'* ]]; then
    echo "packaging-tests: dependency resolver did not reject a missing logind socket" >&2
    printf '%s\n' "$missing_output" >&2
    exit 1
fi

echo "== live systemd switch fails closed on stop failure and rollback loads the legacy daemon"
live="$work/live"
mkdir -p "$live/etc-systemd" "$live/usr-local" "$live/usr-libexec" "$live/fake-bin" "$live/state"
cat >"$live/fake-bin/systemctl" <<'FAKE_SYSTEMCTL'
#!/usr/bin/env bash
set -euo pipefail
state="${FAKE_SYSTEMCTL_STATE:?}"
command_name="${1:-}"
shift || true
unit_state() { cat "$state/$1.state" 2>/dev/null || echo inactive; }
unit_pid() { cat "$state/$1.pid" 2>/dev/null || echo 0; }
case "$command_name" in
    show)
        field=""
        unit=""
        while [[ $# -gt 0 ]]; do
            case "$1" in
                -p)
                    field="${2:-}"
                    shift 2
                    ;;
                --value)
                    shift
                    ;;
                *)
                    unit="${1##*/}"
                    shift
                    ;;
            esac
        done
        case "$field" in
            ActiveState) printf '%s\n' "$(unit_state "$unit")" ;;
            MainPID) printf '%s\n' "$(unit_pid "$unit")" ;;
            LoadState)
                if [[ -f "$state/$unit.state" ]]; then
                    echo loaded
                else
                    echo not-found
                fi
                ;;
            *) echo 0 ;;
        esac
        ;;
    stop)
        unit="${1##*/}"
        if [[ "${FAKE_SYSTEMCTL_FAIL_UNIT:-}" == "$unit" ]]; then
            echo "fake systemctl: injected stop failure for $unit" >&2
            exit 1
        fi
        if [[ "${FAKE_SYSTEMCTL_LIE_UNIT:-}" == "$unit" ]]; then
            exit 0
        fi
        if [[ "$(unit_state "$unit")" != "inactive" ]]; then
            pid="$(unit_pid "$unit")"
            if [[ "$pid" != "0" ]]; then
                kill "$pid" 2>/dev/null || true
                for _ in $(seq 1 100); do
                    if [[ ! -e "/proc/$pid/stat" ]]; then
                        break
                    fi
                    stat_line=""
                    IFS= read -r stat_line <"/proc/$pid/stat" || true
                    state_word="${stat_line##*) }"
                    state_word="${state_word%% *}"
                    if [[ "$state_word" == "Z" || "$state_word" == "X" ]]; then
                        break
                    fi
                    sleep 0.02
                done
            fi
            printf 'inactive\n' >"$state/$unit.state"
            printf '0\n' >"$state/$unit.pid"
        fi
        case "$unit" in
            seatloom-logind.socket)
                rm -f /run/seatloom/seatloom-logind.sock
                ;;
            seatloomd-logind.socket)
                rm -f /run/seatloom/seatloomd-logind.sock /run/seatloom/seatloomd-logind.listener
                ;;
        esac
        ;;
    disable | daemon-reload) ;;
    *)
        echo "fake systemctl: unsupported command $command_name" >&2
        exit 1
        ;;
esac
FAKE_SYSTEMCTL
chmod 0755 "$live/fake-bin/systemctl"

live_script="$work/live-systemd-check.sh"
cat >"$live_script" <<'LIVE_SYSTEMD_CHECK'
#!/usr/bin/env bash
set -euo pipefail
repo="$1"
archive_next="$2"
legacy_archive="$3"
base_version="$4"
next_version="$5"
live="$6"
mount --bind "$live/etc-systemd" /etc/systemd/system
mount --bind "$live/usr-local" /usr/local
mount --bind "$live/usr-libexec" /usr/libexec
mount -t tmpfs tmpfs /run
mkdir -p /run/systemd/system /run/seatloom
export FAKE_SYSTEMCTL_STATE="$live/state"
export PATH="$live/fake-bin:$PATH"
old_daemon_pid=""
old_logind_pid=""
process_running() {
    local pid="$1" stat_line state_word=""
    [[ -e "/proc/$pid/stat" ]] || return 1
    IFS= read -r stat_line <"/proc/$pid/stat" || return 1
    state_word="${stat_line##*) }"
    state_word="${state_word%% *}"
    [[ "$state_word" != "Z" && "$state_word" != "X" ]]
}
cleanup() {
    for pid in "$old_daemon_pid" "$old_logind_pid"; do
        [[ -n "$pid" ]] && kill "$pid" 2>/dev/null || true
    done
}
trap cleanup EXIT

bash "$repo/packaging/install.sh" "$archive_next" --no-check
head_current="$(readlink /usr/local/lib/seatloom/current)"
sleep 30 &
old_daemon_pid=$!
sleep 30 &
old_logind_pid=$!
printf 'active\n' >"$live/state/seatloomd.service.state"
printf '%s\n' "$old_daemon_pid" >"$live/state/seatloomd.service.pid"
printf 'active\n' >"$live/state/seatloom-logind.service.state"
printf '%s\n' "$old_logind_pid" >"$live/state/seatloom-logind.service.pid"
printf 'active\n' >"$live/state/seatloom-logind.socket.state"
printf '0\n' >"$live/state/seatloom-logind.socket.pid"
printf 'active\n' >"$live/state/seatloomd-logind.socket.state"
printf '0\n' >"$live/state/seatloomd-logind.socket.pid"
printf 'old proxy endpoint\n' >/run/seatloom/seatloom-logind.sock
printf 'old delegate endpoint\n' >/run/seatloom/seatloomd-logind.sock
printf 'old proof\n' >/run/seatloom/seatloomd-logind.listener

assert_head_untouched() {
    local label="$1"
    grep -qx "VERSION=$next_version" /usr/local/share/seatloom/installed.env
    [[ "$(readlink /usr/local/lib/seatloom/current)" == "$head_current" ]]
    [[ -f /etc/systemd/system/seatloom-logind.service ]]
    [[ -f /etc/systemd/system/seatloom-logind.socket ]]
    [[ -f /etc/systemd/system/seatloomd-logind.socket ]]
    grep -q '^Requires=seatloomd-logind.socket$' /etc/systemd/system/seatloomd.service
    [[ -L /usr/libexec/seatloom/seatloom-listener-proof ]]
    [[ -e /run/seatloom/seatloom-logind.sock ]]
    [[ -e /run/seatloom/seatloomd-logind.sock ]]
    [[ -e /run/seatloom/seatloomd-logind.listener ]]
    process_running "$old_daemon_pid"
    process_running "$old_logind_pid"
    echo "live install remained untouched after $label"
}

for mode in fail lie; do
    if [[ "$mode" == fail ]]; then
        export FAKE_SYSTEMCTL_FAIL_UNIT=seatloomd.service
        unset FAKE_SYSTEMCTL_LIE_UNIT
        expected_text='failed to stop seatloomd.service'
    else
        unset FAKE_SYSTEMCTL_FAIL_UNIT
        export FAKE_SYSTEMCTL_LIE_UNIT=seatloomd.service
        expected_text='not inactive after stop'
    fi
    set +e
    bash "$repo/packaging/install.sh" "$legacy_archive" --allow-downgrade --no-check \
        >"$live/rollback-$mode.log" 2>&1
    status=$?
    set -e
    if [[ "$status" -ne 6 ]]; then
        echo "live systemd test: $mode rollback exited $status, expected 6" >&2
        cat "$live/rollback-$mode.log" >&2
        exit 1
    fi
    if ! grep -q "$expected_text" "$live/rollback-$mode.log"; then
        echo "live systemd test: $mode rollback did not report $expected_text" >&2
        cat "$live/rollback-$mode.log" >&2
        exit 1
    fi
    assert_head_untouched "$mode stop"
done

unset FAKE_SYSTEMCTL_FAIL_UNIT FAKE_SYSTEMCTL_LIE_UNIT
bash "$repo/packaging/install.sh" "$legacy_archive" --allow-downgrade --no-check
grep -qx "VERSION=$base_version" /usr/local/share/seatloom/installed.env
grep -qx "PREVIOUS_VERSION=$next_version" /usr/local/share/seatloom/installed.env
for unit in seatloom-logind.service seatloom-logind.socket seatloomd-logind.socket; do
    if [[ -e "/etc/systemd/system/$unit" || -L "/etc/systemd/system/$unit" ]]; then
        echo "live systemd test: rollback left $unit" >&2
        exit 1
    fi
done
if [[ -e /usr/libexec/seatloom || -L /usr/libexec/seatloom ]]; then
    echo "live systemd test: rollback left the logind helper directory" >&2
    exit 1
fi
for endpoint in seatloom-logind.sock seatloomd-logind.sock seatloomd-logind.listener; do
    if [[ -e "/run/seatloom/$endpoint" || -L "/run/seatloom/$endpoint" ]]; then
        echo "live systemd test: rollback left endpoint $endpoint" >&2
        exit 1
    fi
done
if process_running "$old_daemon_pid" || process_running "$old_logind_pid"; then
    echo "live systemd test: old processes survived a successful rollback" >&2
    exit 1
fi
if grep -q 'seatloomd-logind.socket' /etc/systemd/system/seatloomd.service; then
    echo "live systemd test: legacy seatloomd.service still requires the logind socket" >&2
    exit 1
fi
if ! verify_output="$(systemd-analyze verify seatloomd.service 2>&1)"; then
    echo "live systemd test: legacy seatloomd.service does not load:" >&2
    printf '%s\n' "$verify_output" >&2
    exit 1
fi
echo "live systemd stop failure failed closed and rollback left a loadable legacy seatloomd.service"
LIVE_SYSTEMD_CHECK
chmod 0755 "$live_script"
if sudo -n true 2>/dev/null; then
    sudo -n unshare --mount --propagation private bash "$live_script" \
        "$root" "$archive_next" "$legacy_archive" "$base_version" "$next_version" "$live"
    sudo -n rm -rf "$live"
elif unshare --user --mount \
    --map-users=0:$(id -u):1 --map-groups=0:$(id -g):1 true 2>/dev/null; then
    unshare --user --mount \
        --map-users=0:$(id -u):1 --map-groups=0:$(id -g):1 \
        bash "$live_script" "$root" "$archive_next" "$legacy_archive" "$base_version" "$next_version" "$live"
else
    echo "packaging-tests: BLOCKED: neither mount namespace nor passwordless sudo is available for the live systemd switch test" >&2
    exit 1
fi

echo "== capability gate refuses a closed tier"
set +e
"$prefix$seatloomd_exec" --enable-tier refresh.120 >"$work/gate.log" 2>&1
status=$?
set -e
if [[ "$status" -ne 2 ]]; then
    echo "packaging-tests: --enable-tier refresh.120 exited $status, expected 2" >&2
    cat "$work/gate.log" >&2
    exit 1
fi
grep -q "refresh.120 refused" "$work/gate.log"
echo "closed tier refused with exit 2"
echo "packaging-tests: ok"
