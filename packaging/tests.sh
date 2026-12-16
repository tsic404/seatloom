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
