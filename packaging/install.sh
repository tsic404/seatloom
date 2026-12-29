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
                    [--config-root DIR] [--session-command PATH]
                    [--service-account NAME] [--service-uid UID]
                    [--deployment-seat LOGICAL=SYSTEM=CARD[@VT]]

  --prefix DIR        install root (default /usr/local)
  --no-check          skip the post-install readiness probe
  --allow-downgrade   permit installing a version lower than the current one
  --config-root DIR   deployment system root; default / for /usr/local and
                      the prefix for other roots
  --session-command PATH
                      deployment session supervisor for the generated protected
                      deployment config; may also come from
                      SEATLOOM_SESSION_COMMAND
  --service-account NAME
                      non-root account for the protected deployment config
  --service-uid UID   numeric service UID for the protected deployment config
  --deployment-seat LOGICAL=SYSTEM=CARD[@VT]
                      deployment Seat entry for a generated config; optional
                      @VT declares the real VT association for that seat
EOF
}

archive=""
prefix="/usr/local"
config_root=""
check=1
allow_downgrade=0
session_command="${SEATLOOM_SESSION_COMMAND:-}"
service_account="${SEATLOOM_SERVICE_ACCOUNT:-seatloom}"
service_uid="${SEATLOOM_SERVICE_UID:-}"
deployment_seat=()
while [[ $# -gt 0 ]]; do
    case "$1" in
        --prefix)
            prefix="$2"
            shift 2
            ;;
        --config-root)
            config_root="$2"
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
        --session-command)
            session_command="$2"
            shift 2
            ;;
        --service-account)
            service_account="$2"
            shift 2
            ;;
        --service-uid)
            service_uid="$2"
            shift 2
            ;;
        --deployment-seat)
            deployment_seat+=("$2")
            shift 2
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
created_pam=()
committed=0
stage_tree=""
created_anchor_link=0
cleanup() {
    if [[ -n "$daemon_pid" ]]; then
        kill "$daemon_pid" 2>/dev/null || true
        wait "$daemon_pid" 2>/dev/null || true
    fi
    if [[ "$committed" -eq 0 && "${#created_pam[@]}" -gt 0 ]]; then
        rm -f "${created_pam[@]}" 2>/dev/null || true
    fi
    if [[ -n "${installed:-}" ]]; then
        rm -f "$installed/current.$$" 2>/dev/null || true
    fi
    if [[ -n "${stage_tree:-}" ]]; then
        rm -rf "$stage_tree" 2>/dev/null || true
    fi
    if [[ "$committed" -eq 0 && "$created_anchor_link" -eq 1 ]]; then
        rm -f "$prefix/bin/seatloomd" 2>/dev/null || true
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

# A default system install writes the protected deployment config and unit
# files under /etc; a custom-prefix install keeps them under that prefix so
# unprivileged verification never writes /etc.
if [[ -z "$config_root" ]]; then
    if [[ "$prefix" == "/usr/local" ]]; then
        config_root="/"
    else
        config_root="$prefix"
    fi
fi
config_prefix="${config_root%/}"
config_dir="$config_prefix/etc/seatloom"
pam_dir="$config_prefix/etc/pam.d"
config_path="$config_dir/deployment.json"
user_pam_service="${SEATLOOM_USER_PAM_SERVICE:-seatloom}"
greeter_pam_service="${SEATLOOM_GREETER_PAM_SERVICE:-seatloom-greeter}"
if [[ "$(id -u)" -eq 0 && "$config_root" == "/" ]] && ! getent passwd "$service_account" >/dev/null; then
    if ! command -v useradd >/dev/null; then
        echo "install: service account $service_account is missing and useradd is unavailable" >&2
        exit 2
    fi
    useradd --system --user-group --no-create-home --shell /usr/sbin/nologin "$service_account" || {
        echo "install: could not create service account $service_account" >&2
        exit 2
    }
fi
if [[ "$(id -u)" -ne 0 && -z "${SEATLOOM_SERVICE_ACCOUNT:-}" ]] && ! getent passwd "$service_account" >/dev/null; then
    service_account="$(id -un)"
fi
if ! getent passwd "$service_account" >/dev/null; then
    echo "install: service account $service_account does not exist" >&2
    exit 2
fi
if [[ -z "$service_uid" ]]; then
    service_uid="$(getent passwd "$service_account" | awk -F: '{print $3}' | head -n1)"
fi
account_uid="$(getent passwd "$service_account" | awk -F: '{print $3}' | head -n1)"
if [[ -n "$account_uid" && "$service_uid" != "$account_uid" ]]; then
    echo "install: service account $service_account has UID $account_uid, not $service_uid" >&2
    exit 2
fi
if [[ -z "$service_uid" || "$service_uid" == "0" ]]; then
    echo "install: service account $service_account must resolve to a non-root UID" >&2
    exit 2
fi
service_gid="$(getent passwd "$service_account" | awk -F: '{print $4}' | head -n1)"
service_group="$(getent group "$service_gid" | awk -F: '{print $1}' | head -n1)"
if [[ -z "$service_group" ]]; then
    service_group="$service_account"
fi

install -d -m 0755 "$config_dir" "$pam_dir" "$config_prefix/etc/systemd/system" \
    "$config_prefix/etc/tmpfiles.d"
install -m 0644 "$tmp/share/seatloom/deployment.json.example" "$config_dir/deployment.json.example"

# Stage the new version without publishing it, then validate the complete
# deployment before changing the active symlink, units or protected config.
target_dir="$installed/$VERSION-$TARGET"
stage_tree="$installed/.staging-$VERSION-$TARGET.$$"
rm -rf "$stage_tree"
install -d -m 0755 "$installed" "$stage_tree"
cp -a "$tmp/." "$stage_tree/"
chmod -R a+rX "$stage_tree"
chmod 0755 "$stage_tree"
stage="$tmp/stage"
mkdir -p "$stage/units" "$stage/system" "$stage/runtime"

# PAM policies are prerequisites for configuration discovery. Remember newly
# created files so a later refusal can roll them back with the other staged
# state; existing policies stay unchanged.
if [[ ! -e "$pam_dir/$user_pam_service" ]]; then
    "$stage_tree/bin/seatloom-support" \
        --render-pam-policy "$pam_dir/$user_pam_service" \
        --pam-policy-source "$tmp/share/seatloom/pam.d/seatloom" \
        --pam-dir "$pam_dir" >/dev/null
    created_pam+=("$pam_dir/$user_pam_service")
fi
if [[ ! -e "$pam_dir/$greeter_pam_service" ]]; then
    greeter_source="$tmp/share/seatloom/pam.d/seatloom-greeter"
    if [[ "$service_account" != "seatloom" ]]; then
        greeter_source="$stage/seatloom-greeter.pam"
        sed "s#user = seatloom#user = $service_account#g" \
            "$tmp/share/seatloom/pam.d/seatloom-greeter" >"$greeter_source"
    fi
    "$stage_tree/bin/seatloom-support" \
        --render-pam-policy "$pam_dir/$greeter_pam_service" \
        --pam-policy-source "$greeter_source" \
        --pam-dir "$pam_dir" >/dev/null
    created_pam+=("$pam_dir/$greeter_pam_service")
fi

support="$stage_tree/bin/seatloom-support"
if [[ ! -x "$prefix/bin/seatloomd" ]]; then
    install -d -m 0755 "$prefix/bin"
    ln -sfn "$stage_tree/bin/seatloomd" "$prefix/bin/seatloomd"
    created_anchor_link=1
fi
config_stage=""
resolved_session_command="$session_command"
config_template=""
config_account=""
config_uid=""
if [[ -e "$config_path" && -r "$config_path" ]]; then
    "$support" --verify-deployment-config "$config_path" >/dev/null || {
        echo "install: existing deployment config $config_path is invalid" >&2
        exit 2
    }
    config_account="$("$support" --deployment-config "$config_path" \
        --print-deployment-field service_account)"
    config_uid="$("$support" --deployment-config "$config_path" \
        --print-deployment-field service_uid)"
    config_session="$("$support" --deployment-config "$config_path" \
        --print-deployment-field user_session_entry)"
    config_template="$("$support" --deployment-config "$config_path" \
        --print-deployment-field seat_unit_template)"
    config_greeter_service="$("$support" --deployment-config "$config_path" \
        --print-deployment-field greeter_pam_service)"
    if [[ "$config_greeter_service" != "$greeter_pam_service" ]]; then
        echo "install: deployment config greeter PAM service $config_greeter_service conflicts with $greeter_pam_service" >&2
        exit 2
    fi
    if [[ -n "$session_command" && "$session_command" != "$config_session" ]]; then
        echo "install: --session-command $session_command conflicts with protected user_session_entry $config_session" >&2
        exit 2
    fi
    resolved_session_command="$config_session"
    migration_stage="$stage/deployment.json"
    cp -p "$config_path" "$migration_stage"
    migrate_args=(--migrate-deployment-config "$migration_stage")
    if [[ "${#deployment_seat[@]}" -gt 0 ]]; then
        for spec in "${deployment_seat[@]}"; do
            migrate_args+=(--deployment-seat "$spec")
        done
    fi
    "$support" "${migrate_args[@]}" >/dev/null
    if cmp -s "$config_path" "$migration_stage"; then
        rm -f "$migration_stage"
    else
        config_stage="$migration_stage"
    fi
elif [[ -e "$config_path" ]]; then
    echo "install: existing deployment config $config_path is unreadable" >&2
    exit 2
else
    if [[ -z "$session_command" ]]; then
        echo "install: SEATLOOM_SESSION_COMMAND or --session-command is required to generate $config_path" >&2
        exit 2
    fi
    if [[ ! -x "$session_command" ]]; then
        echo "install: session command $session_command is not an executable file" >&2
        exit 2
    fi
    if [[ "${#deployment_seat[@]}" -eq 0 ]]; then
        echo "install: --deployment-seat LOGICAL=SYSTEM=CARD[@VT] is required; Seatloom does not guess a card" >&2
        exit 2
    fi
    resolved_session_command="$session_command"
    config_stage="$stage/deployment.json"
    "$support" \
        --write-deployment-config "$config_stage" \
        --generation "seatloom-$COMMIT" \
        --anchor-executable "$prefix/bin/seatloomd" \
        --domain-host-executable "$prefix/bin/seatloom-domain-host" \
        --session-command "$session_command" \
        --service-account "$service_account" \
        --service-uid "$service_uid" \
        --user-pam-service "$user_pam_service" \
        --greeter-pam-service "$greeter_pam_service" \
        --pam-dir "$pam_dir" \
        --deployment-seat "${deployment_seat[@]}" >/dev/null
fi
if [[ -z "$resolved_session_command" || ! -x "$resolved_session_command" ]]; then
    echo "install: deployment session supervisor $resolved_session_command is missing or not executable" >&2
    exit 2
fi
if [[ -n "$config_stage" ]]; then
    config_path_for_verify="$config_stage"
else
    config_path_for_verify="$config_path"
fi
"$support" --verify-deployment-config "$config_path_for_verify" >/dev/null || {
    echo "install: generated or existing deployment config $config_path_for_verify is invalid" >&2
    exit 2
}
if [[ -n "$config_account" && "$config_account" != "$service_account" ]]; then
    echo "install: deployment config service account $config_account conflicts with $service_account" >&2
    exit 2
fi
if [[ -n "$config_uid" && "$config_uid" != "$service_uid" ]]; then
    echo "install: deployment config service UID $config_uid conflicts with $service_uid" >&2
    exit 2
fi
config_session="$("$support" --deployment-config "$config_path_for_verify" \
    --print-deployment-field user_session_entry)"
if [[ "$config_session" != "$resolved_session_command" ]]; then
    echo "install: deployment config user_session_entry $config_session conflicts with $resolved_session_command" >&2
    exit 2
fi
if [[ -z "$config_template" ]]; then
    config_template="$("$support" --deployment-config "$config_path_for_verify" \
        --print-deployment-field seat_unit_template)"
fi
expected_template="${config_template%@*}@.service"
if [[ "$expected_template" != "seatloom-session-anchor@.service" ]]; then
    echo "install: deployment template $config_template is not supported by this package" >&2
    exit 2
fi
channel_path="$("$support" --deployment-config "$config_path_for_verify" \
    --print-deployment-field channel_path)"
if [[ -z "$channel_path" || "$channel_path" != /* ]]; then
    echo "install: deployment channel path $channel_path is not absolute" >&2
    exit 2
fi
anchor_start_socket="$(dirname "$channel_path")/anchor-start.sock"

cp "$tmp/share/seatloom/seatloomd.service" "$stage/units/seatloomd.service"
cp "$tmp/share/seatloom/seatloom-session-anchor@.service" \
    "$stage/units/seatloom-session-anchor@.service"
cp "$tmp/share/seatloom/seatloom-anchor-start.service" \
    "$stage/units/seatloom-anchor-start.service"
cp "$tmp/share/seatloom/seatloom-anchor-start.socket" \
    "$stage/units/seatloom-anchor-start.socket"
cp "$tmp/share/seatloom/seatloom-account-authority.service" \
    "$stage/units/seatloom-account-authority.service"
sed -i \
    -e "s#/usr/local#$prefix#g" \
    -e "s#/etc/seatloom/deployment.json#$config_path#g" \
    -e "s#/etc/seatloom/seatloomd.env#$config_dir/seatloomd.env#g" \
    -e "s#/run/seatloom/runtime/anchor-start.sock#$anchor_start_socket#g" \
    -e "s#^User=seatloom\$#User=$service_account#" \
    -e "s#^Group=seatloom\$#Group=$service_group#" \
    -e "s#^SocketGroup=seatloom\$#SocketGroup=$service_group#" \
    "$stage/units/seatloomd.service" \
    "$stage/units/seatloom-session-anchor@.service" \
    "$stage/units/seatloom-anchor-start.service" \
    "$stage/units/seatloom-anchor-start.socket" \
    "$stage/units/seatloom-account-authority.service"
grep -qx "User=$service_account" "$stage/units/seatloomd.service"
grep -qx "Group=$service_group" "$stage/units/seatloomd.service"
grep -qx "User=$service_account" "$stage/units/seatloom-session-anchor@.service"
grep -qx "Group=$service_group" "$stage/units/seatloom-session-anchor@.service"
grep -qF -- "--deployment-config $config_path" "$stage/units/seatloom-session-anchor@.service"
grep -qF -- '--deployment-config "${SEATLOOM_DEPLOYMENT_CONFIG}"' "$stage/units/seatloomd.service"
grep -qF -- "EnvironmentFile=-$config_dir/seatloomd.env" "$stage/units/seatloomd.service"
grep -qx "InaccessiblePaths=/run/seatloom/managed-sessions /run/seatloom/rescue-consumed" \
    "$stage/units/seatloom-session-anchor@.service"
grep -qx "User=root" "$stage/units/seatloom-anchor-start.service"
grep -qx "Group=root" "$stage/units/seatloom-anchor-start.service"
grep -qF -- "/seatloom-anchor-start --deployment-config $config_path" "$stage/units/seatloom-anchor-start.service"
grep -qx "SocketGroup=$service_group" "$stage/units/seatloom-anchor-start.socket"
grep -qx "ListenStream=$anchor_start_socket" "$stage/units/seatloom-anchor-start.socket"

if [[ -e "$config_dir/seatloomd.env" ]]; then
    cp "$config_dir/seatloomd.env" "$stage/runtime/seatloomd.env"
else
    cp "$tmp/share/seatloom/seatloomd.env.example" "$stage/runtime/seatloomd.env"
fi
if grep -q '^SEATLOOM_DEPLOYMENT_CONFIG=' "$stage/runtime/seatloomd.env"; then
    sed -i "s#^SEATLOOM_DEPLOYMENT_CONFIG=.*#SEATLOOM_DEPLOYMENT_CONFIG=$config_path#" \
        "$stage/runtime/seatloomd.env"
else
    echo "SEATLOOM_DEPLOYMENT_CONFIG=$config_path" >>"$stage/runtime/seatloomd.env"
fi
if ! grep -qx "SEATLOOM_SESSION_COMMAND=$resolved_session_command" "$stage/runtime/seatloomd.env"; then
    if grep -qx "SEATLOOM_SESSION_COMMAND=.*" "$stage/runtime/seatloomd.env"; then
        sed -i "s#^SEATLOOM_SESSION_COMMAND=.*#SEATLOOM_SESSION_COMMAND=$resolved_session_command#" \
            "$stage/runtime/seatloomd.env"
    else
        echo "SEATLOOM_SESSION_COMMAND=$resolved_session_command" >>"$stage/runtime/seatloomd.env"
    fi
fi
grep -qx "SEATLOOM_DEPLOYMENT_CONFIG=$config_path" "$stage/runtime/seatloomd.env"
grep -qx "SEATLOOM_SESSION_COMMAND=$resolved_session_command" "$stage/runtime/seatloomd.env"

unit_session_command="$(sed -n 's/^SEATLOOM_SESSION_COMMAND=//p' "$stage/runtime/seatloomd.env" | head -n1)"
if [[ "$unit_session_command" != "$resolved_session_command" ]]; then
    echo "install: staged unit environment session command $unit_session_command conflicts with $resolved_session_command" >&2
    exit 2
fi

# Everything the install would publish is validated. Only now is any live
# state changed, and the active version symlink is switched last.
backup_dir=""
if [[ -e "$target_dir" ]]; then
    backup_dir="$installed/.backup-$VERSION-$TARGET.$$"
    rm -rf "$backup_dir"
    mv -T "$target_dir" "$backup_dir"
fi
if ! mv -T "$stage_tree" "$target_dir"; then
    if [[ -n "$backup_dir" ]]; then
        mv -T "$backup_dir" "$target_dir"
    fi
    echo "install: could not publish version tree $target_dir" >&2
    exit 1
fi
stage_tree=""
if [[ -n "$config_stage" ]]; then
    mv -f "$config_stage" "$config_path"
fi
install -m 0644 "$stage/units/seatloomd.service" \
    "$config_prefix/etc/systemd/system/seatloomd.service"
install -m 0644 "$stage/units/seatloom-session-anchor@.service" \
    "$config_prefix/etc/systemd/system/seatloom-session-anchor@.service"
install -m 0644 "$stage/units/seatloom-anchor-start.service" \
    "$config_prefix/etc/systemd/system/seatloom-anchor-start.service"
install -m 0644 "$stage/units/seatloom-anchor-start.socket" \
    "$config_prefix/etc/systemd/system/seatloom-anchor-start.socket"
install -m 0644 "$stage/units/seatloom-account-authority.service" \
    "$config_prefix/etc/systemd/system/seatloom-account-authority.service"
install -m 0644 "$stage/runtime/seatloomd.env" "$config_dir/seatloomd.env"
# Older packages granted the service account direct manage-units through a
# polkit rule that systemd cannot constrain to mode=fail. Remove that grant;
# the packaged broker socket is now the only authorized start path.
if [[ -e "$config_prefix/etc/polkit-1/rules.d/50-seatloom.rules" ]]; then
    rm -f "$config_prefix/etc/polkit-1/rules.d/50-seatloom.rules"
fi
install -m 0644 "$tmp/share/seatloom/tmpfiles.d/seatloom.conf" \
    "$config_prefix/etc/tmpfiles.d/seatloom.conf"
install -d -m 0755 "$prefix/bin" "$prefix/share/seatloom" "$prefix/share/doc/seatloom"
cp -a "$tmp/share/seatloom/." "$prefix/share/seatloom/"
cp -a "$tmp/share/doc/seatloom/." "$prefix/share/doc/seatloom/"
for binary in seatloomd seatloom-domain-host seatloom-example-producer seatloom-support seatloom-renderer seatloom-anchor-start seatloom-account-authority; do
    ln -sfn "../lib/seatloom/current/bin/$binary" "$prefix/bin/$binary"
done
cat >"$prefix/share/seatloom/installed.env" <<EOF
NAME=seatloom
VERSION=$VERSION
COMMIT=$COMMIT
TARGET=$TARGET
PREVIOUS_VERSION=$previous_version
EOF
ln -sfn "$VERSION-$TARGET" "$installed/current.$$"
mv -Tf "$installed/current.$$" "$installed/current"
if [[ -n "$backup_dir" ]]; then
    rm -rf "$backup_dir"
fi
committed=1
if [[ "$(id -u)" -eq 0 && "$config_root" == "/" && -e /run/systemd/system ]]; then
    systemd-tmpfiles --create /etc/tmpfiles.d/seatloom.conf
    systemctl daemon-reload
    systemctl enable seatloom-account-authority.service >/dev/null 2>&1 || true
    systemctl try-restart seatloom-account-authority.service >/dev/null 2>&1 || true
    systemctl enable seatloom-anchor-start.socket >/dev/null 2>&1 || true
    systemctl restart seatloom-anchor-start.socket >/dev/null 2>&1 || true
    systemctl try-restart seatloom-anchor-start.service >/dev/null 2>&1 || true
fi
echo "deployment: $config_path"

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
