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

echo "== headless readiness parser"
readiness="$(printf '%s' '{"announced":["buffer.v1"],"tiers":[{"wire":"buffer.v1","announced":true},{"wire":"render.v1","announced":false}]}' | bash packaging/check-headless-readiness.sh)"
if [[ "$readiness" != "readiness: ok (installed daemon announced buffer.v1)" ]]; then
    echo "packaging-tests: readiness output was $readiness" >&2
    exit 1
fi
set +e
printf '%s' '{"announced":[],"tiers":[{"wire":"buffer.v1","announced":false},{"wire":"render.v1","announced":false}]}' | bash packaging/check-headless-readiness.sh >/dev/null 2>&1
status=$?
set -e
if [[ "$status" -ne 4 ]]; then
    echo "packaging-tests: missing top-level buffer.v1 exited $status, expected 4" >&2
    exit 1
fi
set +e
printf '%s' '{"announced":["buffer.v1","render.v1"],"tiers":[]}' | bash packaging/check-headless-readiness.sh >/dev/null 2>&1
status=$?
set -e
if [[ "$status" -ne 4 ]]; then
    echo "packaging-tests: headless render.v1 exited $status, expected 4" >&2
    exit 1
fi
echo "readiness parser: ok"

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
tar -tzf "$archive_a" | grep -qx './share/seatloom/seatloom-session-anchor@.service'
tar -tzf "$archive_a" | grep -qx './share/seatloom/tmpfiles.d/seatloom.conf'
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
grep -qx 'd /run/seatloom/runtime 0711 seatloom seatloom -' <<<"$tmpfiles"
service="$(tar -xOzf "$archive_a" ./share/seatloom/seatloomd.service)"
grep -qx 'User=seatloom' <<<"$service"
grep -qx 'Group=seatloom' <<<"$service"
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
if [[ "$runtime_owner" != "$service_user" || "$runtime_group" != "$service_group" || "$runtime_mode" != "0711" ]]; then
    echo "packaging-tests: $runtime_path must stay $service_user:$service_group 0711 (got $runtime_owner:$runtime_group $runtime_mode)" >&2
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
os.chmod(root, 0o755)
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
        if os.path.basename(path) == "control.sock":
            os.chmod(path, 0o666)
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
control_path = os.path.join(root, runtime_rel, "control.sock")
if not os.access(control_path, os.W_OK):
    raise SystemExit("a declared operations role UID cannot write the control socket")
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
bash packaging/install.sh "$archive_a" --prefix "$prefix"
grep -qx "VERSION=$base_version" "$prefix/share/seatloom/installed.env"
version_tree="$prefix/lib/seatloom/$base_version-$(rustc -vV | sed -n 's/^host: //p')"
mode="$(stat -c %a "$version_tree")"
if [[ "$mode" != "755" ]]; then
    echo "packaging-tests: version tree mode is $mode, expected 755" >&2
    exit 1
fi

echo "== upgrade $base_version -> $next_version"
archive_next="$(build "$work/c" "$target_root/t1" "$next_version")"
bash packaging/install.sh "$archive_next" --prefix "$prefix"
grep -qx "PREVIOUS_VERSION=$base_version" "$prefix/share/seatloom/installed.env"
grep -qx "VERSION=$next_version" "$prefix/share/seatloom/installed.env"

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

echo "== capability gate refuses a closed tier"
set +e
"$prefix/bin/seatloomd" --enable-tier refresh.120 >"$work/gate.log" 2>&1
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
