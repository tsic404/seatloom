#!/usr/bin/env bash
# Build a reproducible official Seatloom artifact.
#
# Reproducibility is a build-input property, not a build-time property: the
# release version and git commit are explicit inputs, build paths are remapped,
# and the tarball metadata is derived from the commit time. Two clean builds of
# the same commit and version must produce the same sha256.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

profile="${PROFILE:-release}"
if [[ "$profile" == "release" ]]; then
    cargo_flags=(--release)
    target_subdir=release
elif [[ "$profile" == "dev" ]]; then
    cargo_flags=(--profile dev)
    target_subdir=debug
else
    cargo_flags=(--profile "$profile")
    target_subdir="$profile"
fi

if ! git diff --quiet || ! git diff --cached --quiet; then
    echo "packaging: working tree is dirty; commit first so the identity is exact" >&2
    exit 1
fi
if [[ -n "$(git ls-files --others --exclude-standard)" ]]; then
    echo "packaging: untracked files present; commit or ignore them first" >&2
    exit 1
fi

commit="$(git rev-parse HEAD)"
version="${SEATLOOM_RELEASE_VERSION:-$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n1)}"
target="$(rustc -vV | sed -n 's/^host: //p')"
rustc_version="$(rustc --version)"
source_date_epoch="${SOURCE_DATE_EPOCH:-$(git show -s --format=%ct "$commit")}"

export SOURCE_DATE_EPOCH="$source_date_epoch"
export SEATLOOM_RELEASE_VERSION="$version"
export SEATLOOM_GIT_COMMIT="$commit"
# Remap the source root and strip symbols so host paths never leak into the
# artifact and identical sources hash identically.
export RUSTFLAGS="--remap-path-prefix=$root=/seatloom -C strip=symbols ${RUSTFLAGS:-}"

cargo build --workspace --locked "${cargo_flags[@]}"
target_dir="${CARGO_TARGET_DIR:-$root/target}"

out="${OUT_DIR:-$root/dist}"
mkdir -p "$out"
stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT
mkdir -p "$stage/bin" "$stage/share/doc/seatloom" "$stage/share/seatloom"

install -m 0755 "$target_dir/$target_subdir/seatloomd" "$stage/bin/seatloomd"
install -m 0755 "$target_dir/$target_subdir/seatloom-example-producer" \
    "$stage/bin/seatloom-example-producer"
install -m 0755 "$target_dir/$target_subdir/seatloom-domain-host" \
    "$stage/bin/seatloom-domain-host"
install -m 0755 "$target_dir/$target_subdir/seatloom-support" "$stage/bin/seatloom-support"
install -m 0755 "$target_dir/$target_subdir/seatloom-renderer" "$stage/bin/seatloom-renderer"
install -m 0755 "$target_dir/$target_subdir/seatloom-anchor-start" \
    "$stage/bin/seatloom-anchor-start"
install -m 0755 "$target_dir/$target_subdir/seatloom-account-authority" \
    "$stage/bin/seatloom-account-authority"

cp README.md "$stage/share/doc/seatloom/README.md"
cp docs/*.md "$stage/share/doc/seatloom/"
install -m 0644 packaging/seatloomd.service "$stage/share/seatloom/seatloomd.service"
install -m 0644 packaging/seatloom-session-anchor@.service \
    "$stage/share/seatloom/seatloom-session-anchor@.service"
install -m 0644 packaging/seatloom-anchor-start.service \
    "$stage/share/seatloom/seatloom-anchor-start.service"
install -m 0644 packaging/seatloom-anchor-start.socket \
    "$stage/share/seatloom/seatloom-anchor-start.socket"
install -m 0644 packaging/seatloom-account-authority.service \
    "$stage/share/seatloom/seatloom-account-authority.service"
install -D -m 0644 packaging/tmpfiles.d/seatloom.conf \
    "$stage/share/seatloom/tmpfiles.d/seatloom.conf"
install -D -m 0644 packaging/pam.d/seatloom "$stage/share/seatloom/pam.d/seatloom"
install -D -m 0644 packaging/pam.d/seatloom-greeter \
    "$stage/share/seatloom/pam.d/seatloom-greeter"
install -m 0644 packaging/seatloomd.env.example "$stage/share/seatloom/seatloomd.env.example"
install -m 0644 packaging/deployment.json.example \
    "$stage/share/seatloom/deployment.json.example"

"$stage/bin/seatloom-support" --json >"$stage/share/seatloom/support-matrix.json"

{
    echo "NAME=seatloom"
    echo "VERSION=$version"
    echo "COMMIT=$commit"
    echo "TARGET=$target"
    echo "PROFILE=$profile"
    printf 'RUSTC="%s"\n' "$rustc_version"
    echo "SOURCE_DATE_EPOCH=$source_date_epoch"
} >"$stage/share/seatloom/package.env"

python3 - "$stage/share/seatloom/package.json" "$version" "$commit" "$target" \
    "$profile" "$rustc_version" "$source_date_epoch" <<'PY'
import json
import sys

path, version, commit, target, profile, rustc, epoch = sys.argv[1:]
with open(path, "w", encoding="utf-8") as handle:
    json.dump(
        {
            "name": "seatloom",
            "version": version,
            "commit": commit,
            "target": target,
            "profile": profile,
            "rustc": rustc,
            "source_date_epoch": int(epoch),
        },
        handle,
        sort_keys=True,
        separators=(",", ":"),
    )
    handle.write("\n")
PY

(cd "$stage" && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum) \
    >"$stage/share/seatloom/MANIFEST.sha256"

# A mktemp staging root is 0700, and tar records that for the archive's "."
# entry; an installed tree with that mode is unreadable for other users. Fix
# modes explicitly so the package is traversable regardless of the umask.
chmod -R a+rX "$stage"

name="seatloom-$version-$target.tar.gz"
tar --sort=name --mtime="@$source_date_epoch" --owner=0 --group=0 --numeric-owner \
    --format=gnu -C "$stage" -cf - . | gzip -n -9 >"$out/$name"
(cd "$out" && sha256sum "$name" >"$name.sha256")

echo "package: $out/$name"
cat "$out/$name.sha256"
