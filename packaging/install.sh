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
usage: install.sh <archive.tar.gz> [--prefix DIR] [--no-check] [--allow-downgrade]

  --prefix DIR        install root (default /usr/local)
  --no-check          skip the post-install readiness probe
  --allow-downgrade   permit installing a version lower than the current one
EOF
}

archive=""
prefix="/usr/local"
check=1
allow_downgrade=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --prefix)
            prefix="$2"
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

installed="$prefix/lib/seatloom"
previous_version=""
if [[ -f "$prefix/share/seatloom/installed.env" ]]; then
    previous_version="$(sed -n 's/^VERSION=//p' "$prefix/share/seatloom/installed.env" | head -n1)"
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

target_dir="$installed/$VERSION-$TARGET"
rm -rf "$target_dir"
install -d -m 0755 "$installed" "$target_dir"
cp -a "$tmp/." "$target_dir/"
# An archive built before the mode fix carries 0700 for the tree root; correct
# the installed copy so every user can reach the entry points.
chmod -R a+rX "$target_dir"
chmod 0755 "$target_dir"
ln -sfn "$VERSION-$TARGET" "$installed/current"
install -d -m 0755 "$prefix/bin" "$prefix/share/seatloom" "$prefix/share/doc/seatloom"
cp -a "$tmp/share/seatloom/." "$prefix/share/seatloom/"
cp -a "$tmp/share/doc/seatloom/." "$prefix/share/doc/seatloom/"
for binary in seatloomd seatloom-domain-host seatloom-example-producer seatloom-support seatloom-renderer; do
    ln -sfn "../lib/seatloom/current/bin/$binary" "$prefix/bin/$binary"
done
cat >"$prefix/share/seatloom/installed.env" <<EOF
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
    "$prefix/bin/seatloomd" --seat seat0 --backend headless --session none --input none \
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
    report="$("$prefix/bin/seatloom-support" --control-socket "$work/control.sock" --json)"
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
