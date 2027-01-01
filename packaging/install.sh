#!/usr/bin/env bash
# Install or upgrade an official Seatloom package.
#
# The archive is verified against its sidecar checksum, its manifest identity is
# checked against the binary that will run, and the previous version is kept
# on disk so a rollback is a symlink switch. Readiness is checked from the
# installed tree, not the build tree.
set -euo pipefail

usage() {
    cat >&2 <<'EOF'
usage: install.sh <archive.tar.gz> [--prefix DIR] [--root DIR] [--no-check] [--allow-downgrade]

  --prefix DIR        install root (default /usr/local)
  --root DIR          staging root prepended to every absolute install path
  --no-check          skip the post-install readiness probe
  --allow-downgrade   permit installing a version lower than the current one
EOF
}

archive=""
prefix="/usr/local"
stage_root=""
check=1
allow_downgrade=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --prefix)
            prefix="$2"
            shift 2
            ;;
        --root)
            stage_root="${2%/}"
            shift 2
            ;;
        --no-check)
            check=0
            shift
            ;;
        --allow-downgrade)
            allow_downgrade=1
            shift
            ;;
        -h | --help)
            usage
            exit 0
            ;;
        *)
            if [[ -n "$archive" ]]; then
                usage
                exit 2
            fi
            archive="$1"
            shift
            ;;
    esac
done
if [[ -z "$archive" || ! -f "$archive" ]]; then
    usage
    exit 2
fi
if [[ ! -f "$archive.sha256" ]]; then
    echo "install: missing $archive.sha256" >&2
    exit 2
fi
(cd "$(dirname "$archive")" && sha256sum -c "$(basename "$archive").sha256" >/dev/null)

tmp="$(mktemp -d)"
daemon_pid=""
cleanup() {
    if [[ -n "$daemon_pid" ]]; then
        kill "$daemon_pid" 2>/dev/null || true
        wait "$daemon_pid" 2>/dev/null || true
    fi
    rm -rf "$tmp"
}
trap cleanup EXIT

tar -xzf "$archive" -C "$tmp"
if [[ ! -f "$tmp/share/seatloom/package.env" ]]; then
    echo "install: archive has no package identity" >&2
    exit 2
fi
# shellcheck disable=SC1091
. "$tmp/share/seatloom/package.env"

identity="$("$tmp/bin/seatloomd" --package-identity)"
for field in "\"version\":\"$VERSION\"" "\"commit\":\"$COMMIT\""; do
    if [[ "$identity" != *"$field"* ]]; then
        echo "install: binary identity $identity does not match manifest ($field)" >&2
        exit 2
    fi
done

if [[ "$prefix" != /* ]]; then
    echo "install: --prefix must be an absolute path" >&2
    exit 2
fi
prefix="${prefix%/}"
prefix_root="$stage_root$prefix"
installed="$prefix_root/lib/seatloom"
previous_version=""
if [[ -f "$prefix_root/share/seatloom/installed.env" ]]; then
    previous_version="$(sed -n 's/^VERSION=//p' "$prefix_root/share/seatloom/installed.env" | head -n1)"
fi
if [[ -n "$previous_version" && "$previous_version" != "$VERSION" ]]; then
    # sort -V orders dotted versions; a suffix would need an explicit decision,
    # so refuse anything that does not compare as a plain upgrade.
    newer="$(printf '%s\n%s\n' "$previous_version" "$VERSION" | sort -V | tail -n1)"
    if [[ "$newer" == "$previous_version" && "$allow_downgrade" -eq 0 ]]; then
        echo "install: refusing downgrade $previous_version -> $VERSION (pass --allow-downgrade)" >&2
        exit 3
    fi
fi

known_units=(
    seatloomd.service
    seatloom-session-anchor@.service
    seatloom-logind.service
    seatloom-logind.socket
    seatloomd-logind.socket
)
known_helpers=(seatloom-logind seatloom-listener-proof)
units_dir="$stage_root/etc/systemd/system"
helper_dir="$stage_root/usr/libexec/seatloom"
unit_manifest="$prefix_root/share/seatloom/installed-units.list"

new_units=()
for unit_path in "$tmp"/share/seatloom/*.service "$tmp"/share/seatloom/*.socket; do
    [[ -f "$unit_path" ]] || continue
    new_units+=("$(basename "$unit_path")")
done
if [[ ${#new_units[@]} -gt 0 ]]; then
    sorted_units=()
    while IFS= read -r unit; do
        sorted_units+=("$unit")
    done < <(printf '%s\n' "${new_units[@]}" | LC_ALL=C sort)
    new_units=("${sorted_units[@]}")
fi

unit_is_new() {
    local unit="$1" candidate
    if [[ ${#new_units[@]} -gt 0 ]]; then
        for candidate in "${new_units[@]}"; do
            [[ "$candidate" == "$unit" ]] && return 0
        done
    fi
    return 1
}

stale_units=()
add_stale_unit() {
    local unit="$1" candidate
    [[ -n "$unit" ]] || return 0
    if [[ ${#stale_units[@]} -gt 0 ]]; then
        for candidate in "${stale_units[@]}"; do
            [[ "$candidate" == "$unit" ]] && return 0
        done
    fi
    if ! unit_is_new "$unit"; then
        stale_units+=("$unit")
    fi
}

for unit in "${known_units[@]}"; do
    add_stale_unit "$unit"
done
if [[ -f "$unit_manifest" ]]; then
    while IFS= read -r unit; do
        add_stale_unit "$unit"
    done <"$unit_manifest"
fi

had_logind_manifest=0
if [[ -f "$unit_manifest" ]]; then
    while IFS= read -r unit; do
        case "$unit" in
            seatloom-logind.service | seatloom-logind.socket | seatloomd-logind.socket)
                had_logind_manifest=1
                ;;
        esac
    done <"$unit_manifest"
fi

removed_logind=0
if [[ ${#stale_units[@]} -gt 0 ]]; then
    for unit in "${stale_units[@]}"; do
        case "$unit" in
            seatloom-logind.service | seatloom-logind.socket | seatloomd-logind.socket)
                removed_logind=1
                ;;
        esac
    done
fi
had_logind_units=0
for unit in seatloom-logind.service seatloom-logind.socket seatloomd-logind.socket; do
    if [[ -e "$units_dir/$unit" || -L "$units_dir/$unit" ]]; then
        had_logind_units=1
    fi
done
had_logind_surface=0
if [[ "$had_logind_units" -eq 1 || "$had_logind_manifest" -eq 1 ]]; then
    had_logind_surface=1
fi

systemctl_field() {
    local field="$1" unit="$2" value
    if ! value="$(systemctl show -p "$field" --value "$unit" 2>/dev/null)"; then
        return 1
    fi
    value="${value//$'\r'/}"
    value="${value//$'\n'/}"
    if [[ -z "$value" ]]; then
        value=0
    fi
    printf '%s' "$value"
}

process_is_running() {
    local pid="$1" stat state
    [[ -e "/proc/$pid/stat" ]] || return 1
    stat=""
    IFS= read -r stat <"/proc/$pid/stat" || return 1
    state="${stat##*) }"
    state="${state%% *}"
    if [[ "$state" == "Z" || "$state" == "X" ]]; then
        return 1
    fi
    return 0
}

stop_and_verify_unit() {
    local unit="$1" state pid old_pid state_after pid_after
    if ! state="$(systemctl_field ActiveState "$unit")" || ! pid="$(systemctl_field MainPID "$unit")"; then
        echo "install: cannot query $unit state before stopping it; refusing to change the installation surface" >&2
        exit 6
    fi
    if [[ "$state" == "inactive" && "$pid" == "0" ]]; then
        return 0
    fi
    old_pid="$pid"
    if ! systemctl stop "$unit" >/dev/null 2>&1; then
        if ! state_after="$(systemctl_field ActiveState "$unit")" || ! pid_after="$(systemctl_field MainPID "$unit")"; then
            echo "install: failed to stop $unit and cannot verify it is inactive; refusing to change the installation surface" >&2
            exit 6
        fi
        if [[ "$state_after" != "inactive" || "$pid_after" != "0" ]]; then
            echo "install: failed to stop $unit (state=$state_after, MainPID=$pid_after); refusing to change the installation surface" >&2
            exit 6
        fi
    else
        if ! state_after="$(systemctl_field ActiveState "$unit")" || ! pid_after="$(systemctl_field MainPID "$unit")"; then
            echo "install: cannot verify $unit is inactive after stopping it" >&2
            exit 6
        fi
    fi
    if [[ "$state_after" != "inactive" || "$pid_after" != "0" ]]; then
        echo "install: $unit is not inactive after stop (state=$state_after, MainPID=$pid_after); refusing to change the installation surface" >&2
        exit 6
    fi
    if [[ "$old_pid" != "0" ]] && process_is_running "$old_pid"; then
        echo "install: old process $old_pid of $unit is still present after stop; refusing to change the installation surface" >&2
        exit 6
    fi
}

live_systemd=0
if [[ -z "$stage_root" && -d /run/systemd/system ]] && command -v systemctl >/dev/null 2>&1; then
    live_systemd=1
fi
if [[ "$live_systemd" -eq 1 && -n "$previous_version" && "$previous_version" != "$VERSION" ]]; then
    # A version switch must not leave an old unit generation or listener
    # running against the newly selected tree. Stop before changing units or
    # helper links; the administrator enables/restarts the target generation.
    for unit in seatloomd.service seatloom-logind.service seatloom-logind.socket seatloomd-logind.socket; do
        stop_and_verify_unit "$unit"
    done
fi
if [[ "$live_systemd" -eq 1 && ${#stale_units[@]} -gt 0 ]]; then
    for unit in "${stale_units[@]}"; do
        if [[ -e "$units_dir/$unit" || -L "$units_dir/$unit" ]]; then
            stop_and_verify_unit "$unit"
            systemctl disable "$unit" >/dev/null 2>&1 || true
        fi
    done
    systemctl daemon-reload >/dev/null 2>&1 || true
fi
if [[ "$live_systemd" -eq 1 && "$removed_logind" -eq 1 && "$had_logind_surface" -eq 1 ]]; then
    for endpoint in \
        /run/seatloom/seatloom-logind.sock \
        /run/seatloom/seatloomd-logind.sock \
        /run/seatloom/seatloomd-logind.listener; do
        if [[ -e "$endpoint" || -L "$endpoint" ]]; then
            echo "install: obsolete logind endpoint $endpoint remains after stopping old logind units" >&2
            exit 5
        fi
    done
fi
if [[ -n "$stage_root" && "$removed_logind" -eq 1 && "$had_logind_surface" -eq 1 ]]; then
    for endpoint in \
        "$stage_root/run/seatloom/seatloom-logind.sock" \
        "$stage_root/run/seatloom/seatloomd-logind.sock" \
        "$stage_root/run/seatloom/seatloomd-logind.listener"; do
        if [[ -e "$endpoint" || -L "$endpoint" ]]; then
            echo "install: staged root contains logind endpoint $endpoint that cannot be proven owned without a live system manager; preserving it and refusing to change the installation surface" >&2
            exit 5
        fi
    done
fi

# Remove units, enablement links and packaged share copies that the target
# package no longer owns before installing its own unit set. This is what a
# rollback to a release without the logind surface needs to leave an old
# seatloomd.service usable instead of retaining a dangling Requires=.
if [[ ${#stale_units[@]} -gt 0 ]]; then
    for unit in "${stale_units[@]}"; do
        if [[ -e "$units_dir/$unit" || -L "$units_dir/$unit" ]]; then
            rm -f -- "$units_dir/$unit"
        fi
        for linkdir in "$units_dir"/*.wants "$units_dir"/*.requires; do
            [[ -d "$linkdir" ]] || continue
            rm -f -- "$linkdir/$unit"
        done
        if [[ -e "$prefix_root/share/seatloom/$unit" || -L "$prefix_root/share/seatloom/$unit" ]]; then
            rm -f -- "$prefix_root/share/seatloom/$unit"
        fi
    done
fi

target_dir="$installed/$VERSION-$TARGET"
rm -rf "$target_dir"
install -d -m 0755 "$installed" "$target_dir"
cp -a "$tmp/." "$target_dir/"
# An archive built before the mode fix carries 0700 for the tree root; correct
# the installed copy so every user can reach the entry points.
chmod -R a+rX "$target_dir"
chmod 0755 "$target_dir"
ln -sfn "$VERSION-$TARGET" "$installed/current"
install -d -m 0755 "$prefix_root/bin" "$prefix_root/share/seatloom" "$prefix_root/share/doc/seatloom"
cp -a "$tmp/share/seatloom/." "$prefix_root/share/seatloom/"
cp -a "$tmp/share/doc/seatloom/." "$prefix_root/share/doc/seatloom/"
for binary in seatloomd seatloom-domain-host seatloom-example-producer seatloom-support seatloom-renderer; do
    ln -sfn "../lib/seatloom/current/bin/$binary" "$prefix_root/bin/$binary"
done
if [[ ${#new_units[@]} -gt 0 ]]; then
    install -d -m 0755 "$units_dir"
    for unit in "${new_units[@]}"; do
        rm -f -- "$units_dir/$unit"
        install -m 0644 "$tmp/share/seatloom/$unit" "$units_dir/$unit"
    done
fi
# Units execute the fixed /usr/libexec/seatloom helper paths; keep the
# installer's helper entry points at that same fixed location only when the
# selected package actually ships them, and remove obsolete links on rollback.
for helper in "${known_helpers[@]}"; do
    helper_link="$helper_dir/$helper"
    if [[ -f "$tmp/libexec/seatloom/$helper" ]]; then
        install -d -m 0755 "$helper_dir"
        ln -sfn "$prefix/lib/seatloom/current/libexec/seatloom/$helper" "$helper_link"
    elif [[ -L "$helper_link" ]]; then
        rm -f -- "$helper_link"
    fi
done
if [[ -d "$helper_dir" ]]; then
    rmdir "$helper_dir" 2>/dev/null || true
fi
: >"$unit_manifest"
if [[ ${#new_units[@]} -gt 0 ]]; then
    for unit in "${new_units[@]}"; do
        printf '%s\n' "$unit" >>"$unit_manifest"
    done
fi
if [[ "$live_systemd" -eq 1 ]]; then
    systemctl daemon-reload >/dev/null 2>&1 || true
fi
cat >"$prefix_root/share/seatloom/installed.env" <<EOF
NAME=seatloom
VERSION=$VERSION
COMMIT=$COMMIT
TARGET=$TARGET
PREVIOUS_VERSION=$previous_version
EOF

echo "installed: seatloom $VERSION ($COMMIT) at $target_dir"
if [[ -n "$previous_version" && "$previous_version" != "$VERSION" ]]; then
    echo "upgraded: $previous_version -> $VERSION (previous tree kept for rollback)"
fi

if [[ "$check" -eq 1 ]]; then
    work="$(mktemp -d)"
    "$prefix_root/bin/seatloomd" --seat seat0 --backend headless --session none --input none \
        --producer-socket "$work/producer.sock" --control-socket "$work/control.sock" \
        --output primary=640x480 --ready-file "$work/ready" \
        >"$work/daemon.log" 2>&1 &
    daemon_pid=$!
    for _ in $(seq 1 100); do
        [[ -f "$work/ready" ]] && break
        sleep 0.05
    done
    if [[ ! -f "$work/ready" ]]; then
        echo "install: installed daemon did not become ready" >&2
        cat "$work/daemon.log" >&2
        exit 4
    fi
    report="$("$prefix_root/bin/seatloom-support" --control-socket "$work/control.sock" --json)"
    kill "$daemon_pid" 2>/dev/null || true
    wait "$daemon_pid" 2>/dev/null || true
    daemon_pid=""
    rm -rf "$work"
    if [[ "$report" != *'"buffer.v1"'* ]]; then
        echo "install: readiness report does not announce buffer.v1" >&2
        exit 4
    fi
    echo "readiness: ok (installed daemon announced buffer.v1)"
fi
