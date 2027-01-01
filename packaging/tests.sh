#!/usr/bin/env bash
# Release gate for packaging: prove that two clean builds are byte-identical,
# install the artifact, upgrade to a newer version and refuse a downgrade.
#
# This builds the workspace up to three times. It is a release check, not a
# per-commit unit test, and it is what `.github/workflows/ci.yml` runs.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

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
listing="$(tar -tzf "$archive_a")"
grep -qx './share/seatloom/seatloom-session-anchor@.service' <<<"$listing"
grep -qx './bin/seatloom-anchor-start' <<<"$listing"
grep -qx './bin/seatloom-account-authority' <<<"$listing"
grep -qx './share/seatloom/seatloom-account-authority.service' <<<"$listing"
grep -qx './share/seatloom/seatloom-anchor-start.service' <<<"$listing"
grep -qx './share/seatloom/seatloom-anchor-start.socket' <<<"$listing"
grep -qx './share/seatloom/tmpfiles.d/seatloom.conf' <<<"$listing"
grep -qx './share/seatloom/deployment.json.example' <<<"$listing"
if grep -q '^RuntimeDirectory=seatloom$' packaging/seatloomd.service; then
    echo "packaging-tests: seatloomd.service must not use RuntimeDirectory=seatloom" >&2
    exit 1
fi
template="$(tar -xOzf "$archive_a" ./share/seatloom/seatloom-session-anchor@.service)"
for required in 'Requisite=seatloomd.service' 'After=seatloomd.service' 'StopPropagatedFrom=seatloomd.service' 'User=seatloom' 'Group=seatloom' 'AmbientCapabilities=CAP_SETUID' 'CapabilityBoundingSet=CAP_SETUID' 'InaccessiblePaths=/run/seatloom/managed-sessions /run/seatloom/rescue-consumed'; do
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
grep -qx 'd /run/seatloom/runtime 0755 seatloom seatloom -' <<<"$tmpfiles"
grep -qx 'd /run/seatloom/rescue 0755 root root -' <<<"$tmpfiles"
grep -qx 'd /run/seatloom/rescue-consumed 0700 seatloom seatloom -' <<<"$tmpfiles"
grep -qx 'd /var/lib/seatloom 0755 root root -' <<<"$tmpfiles"
grep -qx 'd /var/lib/seatloom/account-history 0700 seatloom seatloom -' <<<"$tmpfiles"
grep -qx 'd /var/lib/seatloom/config-records 0750 root seatloom -' <<<"$tmpfiles"
service="$(tar -xOzf "$archive_a" ./share/seatloom/seatloomd.service)"
grep -qx 'User=seatloom' <<<"$service"
grep -qx 'Group=seatloom' <<<"$service"
if ! grep -qx 'AmbientCapabilities=CAP_SETUID CAP_SETGID CAP_KILL' <<<"$service" \
    || ! grep -qx 'CapabilityBoundingSet=CAP_SETUID CAP_SETGID CAP_KILL' <<<"$service"; then
    echo "packaging-tests: seatloomd.service must grant CAP_SETUID CAP_SETGID CAP_KILL" >&2
    exit 1
fi
grep -qx 'Wants=seatloom-anchor-start.socket' <<<"$service"
grep -qx 'After=systemd-user-sessions.service seatloom-anchor-start.socket' <<<"$service"
anchor_start_service="$(tar -xOzf "$archive_a" ./share/seatloom/seatloom-anchor-start.service)"
grep -qx 'User=root' <<<"$anchor_start_service"
grep -qx 'Group=root' <<<"$anchor_start_service"
grep -qF -- 'seatloom-anchor-start --deployment-config /etc/seatloom/deployment.json' <<<"$anchor_start_service"
anchor_start_socket="$(tar -xOzf "$archive_a" ./share/seatloom/seatloom-anchor-start.socket)"
grep -qx 'ListenStream=/run/seatloom/runtime/anchor-start.sock' <<<"$anchor_start_socket"
grep -qx 'SocketMode=0660' <<<"$anchor_start_socket"
grep -qx 'SocketGroup=seatloom' <<<"$anchor_start_socket"
grep -qx 'Accept=no' <<<"$anchor_start_socket"
for required in \
    '--display-manager' \
    '--deployment-config "${SEATLOOM_DEPLOYMENT_CONFIG}"' \
    '--session-command "${SEATLOOM_SESSION_COMMAND}"'; do
    grep -qF -- "$required" <<<"$service"
done
for endpoint in \
    '--producer-socket /run/seatloom/runtime/producer.sock' \
    '--control-socket /run/seatloom/runtime/control.sock' \
    '--ready-file /run/seatloom/runtime/ready'; do
    grep -qF -- "$endpoint" <<<"$service"
done
for endpoint_path in $(grep -oE -- '--(producer-socket|control-socket|ready-file) [^ ]+' <<<"$service" | awk '{print $2}'); do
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
rescue_line="$(awk '$1 == "d" && $2 == "/run/seatloom/rescue-consumed" { print; exit }' <<<"$tmpfiles")"
if [[ -z "$parent_line" || -z "$records_line" || -z "$runtime_line" || -z "$rescue_line" ]]; then
    echo "packaging-tests: tmpfiles must declare parent, records, rescue and runtime directories" >&2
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
rescue_path="$(awk '{print $2}' <<<"$rescue_line")"
rescue_mode="$(awk '{print $3}' <<<"$rescue_line")"
rescue_owner="$(awk '{print $4}' <<<"$rescue_line")"
rescue_group="$(awk '{print $5}' <<<"$rescue_line")"
service_user="$(sed -n 's/^User=//p' <<<"$service" | head -n1)"
service_group="$(sed -n 's/^Group=//p' <<<"$service" | head -n1)"
if [[ "$parent_owner" != "root" || "$parent_group" != "root" || "$parent_mode" != "0755" ]]; then
    echo "packaging-tests: $parent_path must stay root:root 0755 (got $parent_owner:$parent_group $parent_mode)" >&2
    exit 1
fi
if [[ "$records_owner" != "$service_user" || "$records_group" != "$service_group" || "$records_mode" != "0700" ]]; then
    echo "packaging-tests: $records_path must stay $service_user:$service_group 0700 (got $records_owner:$records_group $records_mode)" >&2
    exit 1
fi
if [[ "$runtime_owner" != "$service_user" || "$runtime_group" != "$service_group" || "$runtime_mode" != "0755" ]]; then
    echo "packaging-tests: $runtime_path must stay $service_user:$service_group 0755 (got $runtime_owner:$runtime_group $runtime_mode)" >&2
    exit 1
fi
if [[ "$rescue_owner" != "$service_user" || "$rescue_group" != "$service_group" || "$rescue_mode" != "0700" ]]; then
    echo "packaging-tests: $rescue_path must stay $service_user:$service_group 0700 (got $rescue_owner:$rescue_group $rescue_mode)" >&2
    exit 1
fi
if ! grep -qx "InaccessiblePaths=$records_path $rescue_path" <<<"$template"; then
    echo "packaging-tests: the anchor template must isolate $records_path and $rescue_path from its view" >&2
    exit 1
fi
runtime_rel="${runtime_path#/run/}"
parent_rel="${parent_path#/run/}"
records_rel="${records_path#/run/}"
rescue_rel="${rescue_path#/run/}"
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
done < <(grep -oE -- '--(producer-socket|control-socket|ready-file) [^ ]+' <<<"$service")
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
        "rescue_rel", "rescue_mode", "rescue_owner",
        "endpoint_rel_paths", "endpoint_kinds",
    ],
    sys.argv[3:],
))
service_uid = int(sys.argv[-2])
other_uid = int(sys.argv[-1])

parent = os.path.join(root, args["parent_rel"])
records = os.path.join(root, args["records_rel"])
runtime = os.path.join(root, args["runtime_rel"])
rescue = os.path.join(root, args["rescue_rel"])
if args["parent_owner"] != "root" or args["parent_mode"] != "0755":
    raise SystemExit("parent must stay root 0755")
if args["records_owner"] != args["runtime_owner"] or args["runtime_owner"] == "root":
    raise SystemExit("records and runtime must belong to the non-root service account")
if args["rescue_owner"] != args["records_owner"] or args["rescue_mode"] != "0700":
    raise SystemExit("rescue consumption ledger must belong to the service account 0700")

os.makedirs(parent, exist_ok=True)
os.makedirs(records, exist_ok=True)
os.makedirs(runtime, exist_ok=True)
os.makedirs(rescue, exist_ok=True)
os.chown(parent, 0, 0)
os.chmod(parent, int(args["parent_mode"], 8))
os.chown(records, service_uid, service_uid)
os.chmod(records, int(args["records_mode"], 8))
os.chown(runtime, service_uid, service_uid)
os.chmod(runtime, int(args["runtime_mode"], 8))
os.chown(rescue, service_uid, service_uid)
os.chmod(rescue, int(args["rescue_mode"], 8))
marker = os.path.join(rescue, "consumed.marker")
with open(marker, "w", encoding="utf-8") as handle:
    handle.write("consumed\n")
os.chmod(marker, 0o600)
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
            args["rescue_rel"],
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
root, parent_rel, records_rel, runtime_rel, rescue_rel, endpoint_paths, endpoint_kinds, service_uid, other_uid = sys.argv[1:]
service_uid = int(service_uid)
other_uid = int(other_uid)
if os.geteuid() != service_uid:
    raise SystemExit("daemon view must run as the service UID")
parent = os.path.join(root, parent_rel)
records = os.path.join(root, records_rel)
runtime = os.path.join(root, runtime_rel)
rescue = os.path.join(root, rescue_rel)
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
ledger = os.path.join(rescue, "next.marker")
with open(ledger, "w", encoding="utf-8") as handle:
    handle.write("consumed once\n")
os.chmod(ledger, 0o600)
if open(ledger, encoding="utf-8").read() != "consumed once\n":
    raise SystemExit("service UID cannot read back its own rescue consumption marker")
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
subprocess.run(["mount", "--bind", empty_view, rescue], check=True)
anchor = r'''
import os, sys
root, parent_rel, records_rel, runtime_rel, rescue_rel, endpoint_paths, endpoint_kinds, service_uid, other_uid = sys.argv[1:]
service_uid = int(service_uid)
other_uid = int(other_uid)
if os.geteuid() != service_uid:
    raise SystemExit("anchor view must run as the same service UID")
records = os.path.join(root, records_rel)
runtime = os.path.join(root, runtime_rel)
rescue = os.path.join(root, rescue_rel)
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
    os.listdir(rescue)
    raise SystemExit("anchor view could list the rescue consumption ledger")
except PermissionError:
    pass
try:
    open(os.path.join(rescue, "consumed.marker"), encoding="utf-8").read()
    raise SystemExit("anchor view could read the rescue consumption ledger")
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
root, parent_rel, records_rel, runtime_rel, rescue_rel, endpoint_paths, endpoint_kinds, service_uid, other_uid = sys.argv[1:]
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
    os.listdir(os.path.join(root, rescue_rel))
    raise SystemExit("an unrelated UID listed the rescue consumption ledger")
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
    "$rescue_rel" "$rescue_mode" "$rescue_owner"
    "$endpoint_rel_paths" "$endpoint_kinds"
)
probe_cleanup='
    set -eu
    root="$1"
    script="$2"
    records_rel="$3"
    rescue_rel="$4"
    shift 4
    cleanup() {
        umount "$root/$records_rel" 2>/dev/null || true
        umount "$root/$rescue_rel" 2>/dev/null || true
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
        "$records_rel" "$rescue_rel" "${probe_args[@]}" 1 2
elif sudo -n true 2>/dev/null; then
    probe_mode="root setpriv"
    sudo -n sh -c '
        set -eu
        root="$1"
        script="$2"
        records_rel="$3"
        rescue_rel="$4"
        shift 4
        cleanup() {
            umount "$root/$records_rel" 2>/dev/null || true
            umount "$root/$rescue_rel" 2>/dev/null || true
            rm -rf "$root"
        }
        trap cleanup EXIT
        mkdir -p "$root/empty-anchor-view"
        python3 "$script" "$root" "$root/empty-anchor-view" "$@"
    ' sh "$probe_root" "$probe_script" "$records_rel" "$rescue_rel" "${probe_args[@]}" 60001 60002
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
session_command="$work/luwe-session"
cat >"$session_command" <<'EOF'
#!/bin/sh
exit 0
EOF
chmod 0755 "$session_command"
export SEATLOOM_SESSION_COMMAND="$session_command"
if [[ "$(id -u)" -eq 0 ]]; then
    export SEATLOOM_SERVICE_ACCOUNT="nobody"
    export SEATLOOM_SERVICE_UID="$(getent passwd nobody | awk -F: '{print $3}' | head -n1)"
else
    export SEATLOOM_SERVICE_ACCOUNT="$(id -un)"
    export SEATLOOM_SERVICE_UID="$(id -u)"
fi
service_gid="$(getent passwd "$SEATLOOM_SERVICE_ACCOUNT" | awk -F: '{print $4}' | head -n1)"
service_group="$(getent group "$service_gid" | awk -F: '{print $1}' | head -n1)"
if [[ -z "$service_group" ]]; then
    service_group="$SEATLOOM_SERVICE_ACCOUNT"
fi
echo "== no explicit deployment seat is refused"
set +e
bash packaging/install.sh "$archive_a" --prefix "$work/noseat" --no-check >"$work/noseat.log" 2>&1
noseat_status=$?
set -e
if [[ "$noseat_status" -eq 0 ]]; then
    echo "packaging-tests: install without an explicit seat unexpectedly succeeded" >&2
    exit 1
fi
grep -q -- "--deployment-seat" "$work/noseat.log"
if [[ -e "$work/noseat/etc/seatloom/deployment.json" ]]; then
    echo "packaging-tests: install without an explicit seat published a deployment config" >&2
    exit 1
fi

echo "== an unproven greeter PAM stack refuses before publication"
mkdir -p "$work/badpam/etc/pam.d"
cat >"$work/badpam/etc/pam.d/seatloom" <<'EOF'
auth required /bin/true
account required /bin/true
session required /bin/true
EOF
cat >"$work/badpam/etc/pam.d/seatloom-greeter" <<'EOF'
auth required /bin/true
account required /bin/true
session required /bin/true
EOF
set +e
bash packaging/install.sh "$archive_a" --prefix "$work/badpam" --no-check \
    --deployment-seat seat0=seat0=/dev/dri/card0 >"$work/badpam.log" 2>&1
badpam_status=$?
set -e
if [[ "$badpam_status" -eq 0 ]]; then
    echo "packaging-tests: install with an unproven greeter stack unexpectedly succeeded" >&2
    exit 1
fi
grep -q "greeter PAM stack" "$work/badpam.log" || {
    echo "packaging-tests: unexpected bad PAM diagnostic" >&2
    cat "$work/badpam.log" >&2
    exit 1
}
if [[ -e "$work/badpam/etc/seatloom/deployment.json" ]]; then
    echo "packaging-tests: unproven greeter PAM stack published a deployment config" >&2
    exit 1
fi

bash packaging/install.sh "$archive_a" --prefix "$prefix" \
    --deployment-seat seat0=seat0=/dev/dri/card0@2
grep -qx "VERSION=$base_version" "$prefix/share/seatloom/installed.env"
version_tree="$prefix/lib/seatloom/$base_version-$(rustc -vV | sed -n 's/^host: //p')"
mode="$(stat -c %a "$version_tree")"
if [[ "$mode" != "755" ]]; then
    echo "packaging-tests: version tree mode is $mode, expected 755" >&2
    exit 1
fi
deployment_config="$prefix/etc/seatloom/deployment.json"
if [[ ! -f "$deployment_config" ]]; then
    echo "packaging-tests: installer did not generate $deployment_config" >&2
    exit 1
fi
config_mode="$(stat -c %a "$deployment_config")"
if [[ "$(id -u)" -eq 0 ]]; then
    if [[ "$config_mode" != "640" || "$(stat -c %U "$deployment_config")" != "root" ]]; then
        echo "packaging-tests: deployment config mode $config_mode owner $(stat -c %U "$deployment_config"), expected root 640" >&2
        exit 1
    fi
else
    if [[ "$config_mode" != "400" || "$(stat -c %U "$deployment_config")" != "$SEATLOOM_SERVICE_ACCOUNT" ]]; then
        echo "packaging-tests: deployment config mode $config_mode owner $(stat -c %U "$deployment_config"), expected $SEATLOOM_SERVICE_ACCOUNT 400" >&2
        exit 1
    fi
fi
"$prefix/bin/seatloom-support" --verify-deployment-config "$deployment_config"
python3 - "$deployment_config" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as handle:
    config = json.load(handle)
assert config["seats"][0]["vt"] == 2, config["seats"]
PY
grep -qx "SEATLOOM_SESSION_COMMAND=$session_command" "$prefix/etc/seatloom/seatloomd.env"
test -f "$prefix/etc/pam.d/seatloom"
test -f "$prefix/etc/pam.d/seatloom-greeter"
test -f "$prefix/etc/systemd/system/seatloomd.service"
test -f "$prefix/etc/systemd/system/seatloom-session-anchor@.service"
grep -qx "User=$SEATLOOM_SERVICE_ACCOUNT" "$prefix/etc/systemd/system/seatloomd.service"
grep -qx "Group=$service_group" "$prefix/etc/systemd/system/seatloomd.service"
if ! grep -qx 'AmbientCapabilities=CAP_SETUID CAP_SETGID CAP_KILL' "$prefix/etc/systemd/system/seatloomd.service" \
    || ! grep -qx 'CapabilityBoundingSet=CAP_SETUID CAP_SETGID CAP_KILL' "$prefix/etc/systemd/system/seatloomd.service"; then
    echo "packaging-tests: installed seatloomd.service must grant CAP_SETUID CAP_SETGID CAP_KILL" >&2
    exit 1
fi
grep -qx "User=$SEATLOOM_SERVICE_ACCOUNT" "$prefix/etc/systemd/system/seatloom-session-anchor@.service"
grep -qx "Group=$service_group" "$prefix/etc/systemd/system/seatloom-session-anchor@.service"
grep -qF -- "--deployment-config $deployment_config" "$prefix/etc/systemd/system/seatloom-session-anchor@.service"
grep -qx 'AmbientCapabilities=CAP_SETUID' "$prefix/etc/systemd/system/seatloom-session-anchor@.service"
grep -qx 'CapabilityBoundingSet=CAP_SETUID' "$prefix/etc/systemd/system/seatloom-session-anchor@.service"
grep -qF -- '--deployment-config "${SEATLOOM_DEPLOYMENT_CONFIG}"' "$prefix/etc/systemd/system/seatloomd.service"
grep -qx 'Wants=seatloom-anchor-start.socket' "$prefix/etc/systemd/system/seatloomd.service"
grep -qx 'After=systemd-user-sessions.service seatloom-anchor-start.socket' "$prefix/etc/systemd/system/seatloomd.service"
test -x "$prefix/bin/seatloom-anchor-start"
test -x "$prefix/bin/seatloom-account-authority"
test -f "$prefix/etc/systemd/system/seatloom-account-authority.service"
grep -qx "User=root" "$prefix/etc/systemd/system/seatloom-account-authority.service"
grep -qF -- "seatloom-account-authority --deployment-config $deployment_config" "$prefix/etc/systemd/system/seatloom-account-authority.service"
test -f "$prefix/etc/systemd/system/seatloom-anchor-start.service"
test -f "$prefix/etc/systemd/system/seatloom-anchor-start.socket"
grep -qx "User=root" "$prefix/etc/systemd/system/seatloom-anchor-start.service"
grep -qx "Group=root" "$prefix/etc/systemd/system/seatloom-anchor-start.service"
grep -qF -- "seatloom-anchor-start --deployment-config $deployment_config" "$prefix/etc/systemd/system/seatloom-anchor-start.service"
grep -qx "SocketGroup=$service_group" "$prefix/etc/systemd/system/seatloom-anchor-start.socket"
grep -qx "ListenStream=/run/seatloom/runtime/anchor-start.sock" "$prefix/etc/systemd/system/seatloom-anchor-start.socket"
grep -qx "SEATLOOM_DEPLOYMENT_CONFIG=$deployment_config" "$prefix/etc/seatloom/seatloomd.env"
deployment_session="$("$prefix/bin/seatloom-support" --deployment-config "$deployment_config" \
    --print-deployment-field user_session_entry)"
if [[ "$deployment_session" != "$session_command" ]]; then
    echo "packaging-tests: deployment config session entry $deployment_session does not match unit env $session_command" >&2
    exit 1
fi

echo "== a legacy deployment config without a seat VT is migrated on install"
legacy_config_body="$(python3 - "$deployment_config" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as handle:
    config = json.load(handle)
for seat in config["seats"]:
    seat.pop("vt", None)
print(json.dumps(config))
PY
)"
chmod u+w "$deployment_config"
printf '%s\n' "$legacy_config_body" >"$deployment_config"
if [[ "$(id -u)" -eq 0 ]]; then
    chmod 0640 "$deployment_config"
else
    chmod 0400 "$deployment_config"
fi
bash packaging/install.sh "$archive_a" --prefix "$prefix" --no-check
python3 - "$deployment_config" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as handle:
    config = json.load(handle)
vt = config["seats"][0].get("vt")
assert isinstance(vt, int) and 1 <= vt <= 63, config["seats"]
PY
"$prefix/bin/seatloom-support" --verify-deployment-config "$deployment_config"
if [[ "$(id -u)" -eq 0 ]]; then
    if [[ "$(stat -c %a "$deployment_config")" != "640" || "$(stat -c %U "$deployment_config")" != "root" ]]; then
        echo "packaging-tests: migrated deployment config lost its protected root ownership or mode" >&2
        exit 1
    fi
elif [[ "$(stat -c %a "$deployment_config")" != "400" ]]; then
    echo "packaging-tests: migrated deployment config lost its protected mode" >&2
    exit 1
fi
config_digest_before="$(sha256sum "$deployment_config" | awk '{print $1}')"
current_before="$(readlink "$prefix/lib/seatloom/current")"
unit_digest_before="$(sha256sum "$prefix/etc/systemd/system/seatloomd.service" | awk '{print $1}')"
anchor_digest_before="$(sha256sum "$prefix/etc/systemd/system/seatloom-session-anchor@.service" | awk '{print $1}')"
broker_service_digest_before="$(sha256sum "$prefix/etc/systemd/system/seatloom-anchor-start.service" | awk '{print $1}')"
broker_socket_digest_before="$(sha256sum "$prefix/etc/systemd/system/seatloom-anchor-start.socket" | awk '{print $1}')"
installed_digest_before="$(sha256sum "$prefix/share/seatloom/installed.env" | awk '{print $1}')"

echo "== a refused upgrade leaves the active version and startup files unchanged"
cp "$deployment_config" "$work/deployment.valid.json"
chmod u+w "$deployment_config"
printf '{ not json\n' >"$deployment_config"
if [[ "$(id -u)" -eq 0 ]]; then
    chmod 0640 "$deployment_config"
else
    chmod 0400 "$deployment_config"
fi
archive_next="$(build "$work/c" "$target_root/t1" "$next_version")"
set +e
bash packaging/install.sh "$archive_next" --prefix "$prefix" --no-check \
    >"$work/invalid-config.log" 2>&1
invalid_status=$?
set -e
if [[ "$invalid_status" -eq 0 ]]; then
    echo "packaging-tests: invalid deployment config was accepted" >&2
    exit 1
fi
grep -q "$deployment_config" "$work/invalid-config.log"
if [[ "$(readlink "$prefix/lib/seatloom/current")" != "$current_before" ]]; then
    echo "packaging-tests: refused install switched the active version" >&2
    exit 1
fi
if [[ "$(sha256sum "$prefix/share/seatloom/installed.env" | awk '{print $1}')" != "$installed_digest_before" ]]; then
    echo "packaging-tests: refused install changed installed.env" >&2
    exit 1
fi
if [[ "$(sha256sum "$prefix/etc/systemd/system/seatloomd.service" | awk '{print $1}')" != "$unit_digest_before" ]] \
    || [[ "$(sha256sum "$prefix/etc/systemd/system/seatloom-session-anchor@.service" | awk '{print $1}')" != "$anchor_digest_before" ]] \
    || [[ "$(sha256sum "$prefix/etc/systemd/system/seatloom-anchor-start.service" | awk '{print $1}')" != "$broker_service_digest_before" ]] \
    || [[ "$(sha256sum "$prefix/etc/systemd/system/seatloom-anchor-start.socket" | awk '{print $1}')" != "$broker_socket_digest_before" ]]; then
    echo "packaging-tests: refused install changed installed unit files" >&2
    exit 1
fi
chmod u+w "$deployment_config"
cp "$work/deployment.valid.json" "$deployment_config"
if [[ "$(id -u)" -eq 0 ]]; then
    chmod 0640 "$deployment_config"
else
    chmod 0400 "$deployment_config"
fi

other_session="$work/other-session"
cat >"$other_session" <<'EOF'
#!/bin/sh
exit 0
EOF
chmod 0755 "$other_session"
echo "== an upgrade with a conflicting session command is refused"
set +e
bash packaging/install.sh "$archive_next" --prefix "$prefix" --no-check \
    --session-command "$other_session" >"$work/conflict-session.log" 2>&1
conflict_status=$?
set -e
if [[ "$conflict_status" -eq 0 ]]; then
    echo "packaging-tests: conflicting --session-command was accepted" >&2
    exit 1
fi
grep -q "conflicts with protected user_session_entry" "$work/conflict-session.log"
if [[ "$(readlink "$prefix/lib/seatloom/current")" != "$current_before" ]]; then
    echo "packaging-tests: conflicting session command switched the active version" >&2
    exit 1
fi

old_polkit_rule="$prefix/etc/polkit-1/rules.d/50-seatloom.rules"
mkdir -p "$(dirname "$old_polkit_rule")"
printf '// obsolete direct manage-units grant\n' >"$old_polkit_rule"

echo "== upgrade $base_version -> $next_version"
rm -f "$prefix/etc/seatloom/seatloomd.env"
env -u SEATLOOM_SESSION_COMMAND bash packaging/install.sh "$archive_next" --prefix "$prefix"
grep -qx "PREVIOUS_VERSION=$base_version" "$prefix/share/seatloom/installed.env"
grep -qx "VERSION=$next_version" "$prefix/share/seatloom/installed.env"
grep -qx "SEATLOOM_SESSION_COMMAND=$session_command" "$prefix/etc/seatloom/seatloomd.env"
grep -qx "SEATLOOM_DEPLOYMENT_CONFIG=$deployment_config" "$prefix/etc/seatloom/seatloomd.env"
config_digest_after="$(sha256sum "$deployment_config" | awk '{print $1}')"
if [[ "$config_digest_before" != "$config_digest_after" ]]; then
    echo "packaging-tests: upgrade rewrote the protected deployment config" >&2
    exit 1
fi
"$prefix/bin/seatloom-support" --verify-deployment-config "$deployment_config"
if [[ -e "$old_polkit_rule" ]]; then
    echo "packaging-tests: upgrade left the obsolete direct manage-units polkit grant" >&2
    exit 1
fi

echo "== downgrade $next_version -> $base_version is refused"
set +e
bash packaging/install.sh "$archive_a" --prefix "$prefix" --no-check >"$work/downgrade.log" 2>&1
status=$?
set -e
if [[ "$status" -ne 3 ]]; then
    echo "packaging-tests: downgrade exited $status, expected 3" >&2
    cat "$work/downgrade.log" >&2
    exit 1
fi
echo "downgrade refused with exit 3"

echo "== missing or unreadable deployment config is a locatable error"
set +e
"$prefix/bin/seatloomd" --display-manager \
    --deployment-config "$work/missing-deployment.json" \
    --session-command "$session_command" >"$work/missing-config.log" 2>&1
status=$?
set -e
if [[ "$status" -ne 2 ]]; then
    echo "packaging-tests: missing deployment config exited $status, expected 2" >&2
    cat "$work/missing-config.log" >&2
    exit 1
fi
grep -q "missing-deployment.json" "$work/missing-config.log"
set +e
"$prefix/bin/seatloom-support" --verify-deployment-config "$work/missing-deployment.json" \
    >"$work/verify-missing.log" 2>&1
status=$?
set -e
if [[ "$status" -eq 0 ]]; then
    echo "packaging-tests: missing deployment config verified unexpectedly" >&2
    exit 1
fi
grep -q "missing-deployment.json" "$work/verify-missing.log"
echo "missing deployment config diagnostics name the file"

echo "== privileged anchor-start broker replaces the direct polkit grant"
if [[ -e "$prefix/etc/polkit-1/rules.d/50-seatloom.rules" ]]; then
    echo "packaging-tests: installer left the obsolete direct manage-units polkit grant" >&2
    exit 1
fi
broker_socket="$prefix/etc/systemd/system/seatloom-anchor-start.socket"
broker_service="$prefix/etc/systemd/system/seatloom-anchor-start.service"
grep -qx "SocketGroup=$service_group" "$broker_socket"
grep -qx "ListenStream=/run/seatloom/runtime/anchor-start.sock" "$broker_socket"
grep -qx "User=root" "$broker_service"
grep -qF -- "seatloom-anchor-start --deployment-config $deployment_config" "$broker_service"
echo "anchor-start broker units present; obsolete direct StartUnit grant absent"

echo "packaging-tests: ok"
