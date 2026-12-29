//! Initial protected deployment configuration for packaged installs.
//!
//! The deployment config is release-owned and administrator-protected, not an
//! application ABI. The package installer uses this helper to write a valid
//! first configuration from local facts (installed binaries, PAM stack files
//! and their declared runtime view) so the packaged unit has a bootable config
//! without an embedded application default. Existing valid configs are never
//! overwritten.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use seatloom_core::{PamRuntimeView, RuntimeViewFile};
use sha2::{Digest, Sha256};

use crate::deployment::DeploymentConfig;

const MAX_PAM_VIEW_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct DeploymentSeatInit {
    pub logical_seat: String,
    pub system_seat: String,
    pub card: PathBuf,
    pub vt: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct DeploymentInitOptions {
    pub path: PathBuf,
    pub overwrite: bool,
    pub generation: String,
    pub anchor_executable: PathBuf,
    pub user_session_entry: PathBuf,
    pub domain_host_executable: PathBuf,
    pub domain_host_display_min: u32,
    pub domain_host_display_max: u32,
    pub domain_host_attach_timeout_ms: u64,
    pub domain_host_stop_timeout_ms: u64,
    pub seat_unit_template: String,
    pub service_account: String,
    pub service_uid: Option<u32>,
    pub greeter_pam_service: String,
    pub user_pam_service: String,
    pub pam_dir: PathBuf,
    pub channel_path: PathBuf,
    pub seats: Vec<DeploymentSeatInit>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeploymentInitOutcome {
    pub path: PathBuf,
    pub created: bool,
    pub migrated: bool,
    pub generation: String,
    pub seats: usize,
}

/// Read the real active console VT. A missing sysfs entry leaves the seat
/// without a VT; unreadable, malformed or out-of-range content fails closed.
fn read_active_seat_vt_from(path: &Path) -> Result<Option<u32>, String> {
    match std::fs::read_to_string(path) {
        Ok(text) => parse_active_seat_vt(&text)
            .map(Some)
            .map_err(|err| format!("active console VT {}: {err}", path.display())),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(format!("read active console VT {}: {err}", path.display())),
    }
}

fn parse_active_seat_vt(text: &str) -> Result<u32, String> {
    let trimmed = text.trim();
    let number = trimmed
        .strip_prefix("tty")
        .ok_or_else(|| format!("unexpected active console VT {trimmed:?}; expected tty1..tty63"))?;
    let vt = number
        .parse::<u32>()
        .map_err(|_| format!("invalid active console VT {trimmed:?}; expected tty1..tty63"))?;
    if !(1..=63).contains(&vt) {
        return Err(format!(
            "active console VT {trimmed:?} is outside tty1..tty63"
        ));
    }
    Ok(vt)
}

/// Release-declared default VT for the platform's physical console seat.
/// This reads the real active VT; it never invents VT 1 when sysfs is absent
/// or unusable. Other seats get no invented VT.
fn default_seat_vt(system_seat: &str) -> Result<Option<u32>, String> {
    if system_seat != "seat0" {
        return Ok(None);
    }
    read_active_seat_vt_from(Path::new("/sys/class/tty/tty0/active"))
}

fn validate_seat_vt(vt: u32) -> Result<(), String> {
    if !(1..=63).contains(&vt) {
        return Err("seat vt must be between 1 and 63".to_string());
    }
    Ok(())
}

fn seat_json(seat: &DeploymentSeatInit, vt: Option<u32>) -> serde_json::Value {
    let mut value = serde_json::json!({
        "logical_seat": seat.logical_seat,
        "system_seat": seat.system_seat,
        "card": seat.card,
    });
    if let Some(vt) = vt {
        value["vt"] = serde_json::json!(vt);
    }
    value
}

fn publish_deployment_file(
    path: &Path,
    body: &[u8],
    service_uid: u32,
    service_account: &str,
) -> Result<(), String> {
    write_atomic_file(path, body, 0o600)?;
    if nix::unistd::Uid::effective().as_raw() == 0 && service_uid != 0 {
        let group_uid = nix::unistd::User::from_name(service_account)
            .map_err(|err| format!("service account lookup failed: {err}"))?
            .map(|user| user.gid)
            .unwrap_or_else(|| nix::unistd::Gid::from_raw(service_uid));
        nix::unistd::chown(path, Some(nix::unistd::Uid::from_raw(0)), Some(group_uid)).map_err(
            |err| {
                format!(
                    "chown deployment config {} to root:{} : {err}",
                    path.display(),
                    group_uid
                )
            },
        )?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o640))
            .map_err(|err| format!("set deployment config {} mode: {err}", path.display()))?;
    } else {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o400))
            .map_err(|err| format!("set deployment config {} mode: {err}", path.display()))?;
    }
    verify_protected_file(path)
}

fn migrate_existing_deployment(
    path: &Path,
    config: &DeploymentConfig,
    requested_seats: &[DeploymentSeatInit],
) -> Result<bool, String> {
    migrate_existing_deployment_with_default(path, config, requested_seats, default_seat_vt)
}

fn migrate_existing_deployment_with_default(
    path: &Path,
    config: &DeploymentConfig,
    requested_seats: &[DeploymentSeatInit],
    discover_default_vt: impl Fn(&str) -> Result<Option<u32>, String>,
) -> Result<bool, String> {
    let body = std::fs::read_to_string(path)
        .map_err(|err| format!("read deployment config {}: {err}", path.display()))?;
    let mut value: serde_json::Value = serde_json::from_str(&body)
        .map_err(|err| format!("deployment config {} JSON: {err}", path.display()))?;
    let seats = value
        .get_mut("seats")
        .and_then(serde_json::Value::as_array_mut)
        .ok_or_else(|| {
            format!(
                "deployment config {} seats must be an array",
                path.display()
            )
        })?;
    let mut changed = false;
    for seat_value in seats.iter_mut() {
        let seat = seat_value.as_object_mut().ok_or_else(|| {
            format!(
                "deployment config {} seat assignment must be an object",
                path.display()
            )
        })?;
        let logical = seat
            .get("logical_seat")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_string();
        let system = seat
            .get("system_seat")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_string();
        let requested = requested_seats
            .iter()
            .find(|candidate| candidate.logical_seat == logical && candidate.system_seat == system)
            .or_else(|| {
                requested_seats
                    .iter()
                    .find(|candidate| candidate.system_seat == system)
            });
        if let Some(requested_vt) = requested.and_then(|candidate| candidate.vt) {
            validate_seat_vt(requested_vt)?;
            if let Some(existing_vt) = seat.get("vt").and_then(serde_json::Value::as_u64) {
                if existing_vt != u64::from(requested_vt) {
                    return Err(format!(
                        "deployment config {} seat {} already declares vt {} which conflicts with requested vt {}",
                        path.display(),
                        system,
                        existing_vt,
                        requested_vt
                    ));
                }
            }
        }
        if seat.contains_key("vt") && !seat["vt"].is_null() {
            continue;
        }
        let vt = match requested.and_then(|candidate| candidate.vt) {
            Some(vt) => Some(vt),
            None => discover_default_vt(&system)?,
        };
        if let Some(vt) = vt {
            validate_seat_vt(vt)?;
            seat.insert("vt".to_string(), serde_json::json!(vt));
            changed = true;
        }
    }
    if !changed {
        return Ok(false);
    }
    let body = serde_json::to_string_pretty(&value)
        .map_err(|err| format!("encode deployment config: {err}"))?
        + "\n";
    DeploymentConfig::parse(&body)
        .map_err(|err| format!("migrated deployment config is invalid: {err}"))?;
    publish_deployment_file(
        path,
        body.as_bytes(),
        config.service_uid,
        &config.service_account,
    )?;
    verify_deployment_config(path)?;
    Ok(true)
}

/// Add a release-declared VT association to an existing protected config
/// without changing any other field. Legacy configs without a VT are
/// migrated idempotently; configs that already declare a VT are preserved.
pub fn migrate_deployment_config(
    path: &Path,
    requested_seats: &[DeploymentSeatInit],
) -> Result<DeploymentInitOutcome, String> {
    let config = verify_deployment_config(path)?;
    let migrated = migrate_existing_deployment(path, &config, requested_seats)?;
    sync_trusted_records(path)?;
    Ok(DeploymentInitOutcome {
        path: path.to_path_buf(),
        created: false,
        migrated,
        generation: config.generation,
        seats: config.seats.len(),
    })
}

fn sync_trusted_records(path: &Path) -> Result<(), String> {
    let state_root = crate::config_records::state_root_for_config(path);
    crate::config_records::sync_config_records_for_path(path, &state_root)
        .map(|_| ())
        .map_err(|err| format!("sync trusted config records: {err}"))
}

pub fn verify_deployment_config(path: &Path) -> Result<DeploymentConfig, String> {
    let config =
        DeploymentConfig::load_for_root_verification(path).map_err(|err| err.to_string())?;
    if config.anchor_entry != "session-anchor" {
        return Err(format!(
            "deployment config {}: anchor_entry {:?} is not supported by this build",
            path.display(),
            config.anchor_entry
        ));
    }
    require_executable(&config.anchor_executable, "anchor_executable")?;
    require_executable(&config.user_session_entry, "user_session_entry")?;
    config
        .user_pam_runtime_view
        .verify_files(config.service_uid, &config.user_pam_service)
        .map_err(|err| {
            format!(
                "deployment config {}: PAM runtime view: {err}",
                path.display()
            )
        })?;
    verify_greeter_pam_stack(&config).map_err(|err| {
        format!(
            "deployment config {}: greeter PAM stack: {err}",
            path.display()
        )
    })?;
    Ok(config)
}

pub(crate) fn verify_greeter_pam_stack(config: &DeploymentConfig) -> Result<(), String> {
    if config.greeter_pam_service == config.user_pam_service {
        return Err("greeter and human-login PAM services must be separate".to_string());
    }
    let policy = config
        .greeter_pam_runtime_view
        .verify_files_with_service_policy(config.service_uid, &config.greeter_pam_service)?;
    validate_greeter_pam_policy(
        &config.service_account,
        &config.greeter_pam_runtime_view,
        &policy,
    )
}

fn pam_token_is_module(token: &str, module: &str) -> bool {
    Path::new(token).file_name().and_then(|name| name.to_str()) == Some(module)
}

fn validate_greeter_pam_policy(
    service_account: &str,
    view: &PamRuntimeView,
    policy: &str,
) -> Result<(), String> {
    if !view.included_policies.is_empty() {
        return Err("greeter PAM stack must not include other policies".to_string());
    }
    const ALLOWED_MODULES: [&str; 4] = [
        "pam_permit.so",
        "pam_succeed_if.so",
        "pam_unix.so",
        "pam_systemd.so",
    ];
    for module in &view.modules {
        let name = module
            .path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default();
        if !ALLOWED_MODULES.contains(&name) {
            return Err(format!(
                "greeter PAM stack uses disallowed module {name:?}; only the fixed passwordless pam_systemd session allowlist is permitted"
            ));
        }
    }
    let mut session_systemd = false;
    for raw in policy.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.first() == Some(&"@include") {
            return Err("greeter PAM stack must not include other policies".to_string());
        }
        if tokens.len() < 3 {
            return Err(format!("greeter PAM stack has an incomplete line {line:?}"));
        }
        let kind = tokens[0];
        let control = tokens[1];
        let module = tokens[2];
        let args = &tokens[3..];
        if !matches!(kind, "auth" | "account" | "session") {
            return Err(format!(
                "greeter PAM stack has disallowed directive {kind:?}"
            ));
        }
        if !matches!(control, "required" | "optional") {
            return Err(format!(
                "greeter PAM stack has disallowed control {control:?}"
            ));
        }
        if kind == "auth" && pam_token_is_module(module, "pam_unix.so") {
            return Err(
                "greeter PAM authentication stack must not prompt through pam_unix".to_string(),
            );
        }
        let allowed = if pam_token_is_module(module, "pam_permit.so") {
            kind == "auth" && control == "required" && args.is_empty()
        } else if pam_token_is_module(module, "pam_succeed_if.so") {
            matches!(kind, "auth" | "account")
                && control == "required"
                && args == ["user", "=", service_account]
        } else if pam_token_is_module(module, "pam_unix.so") {
            kind == "account" && control == "required" && args.is_empty()
        } else if pam_token_is_module(module, "pam_systemd.so") {
            if kind == "session" && control == "required" && args.is_empty() {
                session_systemd = true;
                true
            } else {
                false
            }
        } else {
            false
        };
        if !allowed {
            return Err(format!(
                "greeter PAM stack line {line:?} is outside the fixed passwordless pam_systemd allowlist"
            ));
        }
    }
    if !view.modules.iter().any(|module| {
        module.path.file_name().and_then(|name| name.to_str()) == Some("pam_systemd.so")
    }) {
        return Err(
            "greeter PAM stack does not declare the paired pam_systemd session module".to_string(),
        );
    }
    if !session_systemd {
        return Err(
            "greeter PAM stack lacks session pam_systemd registration and teardown".to_string(),
        );
    }
    Ok(())
}

pub fn render_pam_policy(source: &Path, output: &Path, pam_dir: &Path) -> Result<(), String> {
    if !output.is_absolute() || !pam_dir.is_absolute() {
        return Err("PAM policy output and policy directory must be absolute".to_string());
    }
    let text = std::fs::read_to_string(source)
        .map_err(|err| format!("read source PAM policy {}: {err}", source.display()))?;
    let mut rendered = String::new();
    rendered.push_str(&format!(
        "# Rendered by seatloom-support from {} with verified absolute module paths.\n",
        source.display()
    ));
    for raw in text.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('#') {
            rendered.push_str(trimmed);
            rendered.push('\n');
            continue;
        }
        let code = raw.split('#').next().unwrap_or("").trim();
        if code.is_empty() {
            continue;
        }
        let tokens: Vec<&str> = code.split_whitespace().collect();
        if tokens.first() == Some(&"@include") {
            let target = tokens
                .get(1)
                .ok_or_else(|| format!("PAM policy {source:?} has an empty @include"))?;
            let include_path = if Path::new(target).is_absolute() {
                PathBuf::from(target)
            } else {
                pam_dir.join(target)
            };
            rendered.push_str(&format!("@include {}\n", include_path.display()));
            continue;
        }
        if tokens.len() < 3 {
            return Err(format!(
                "PAM policy {} has an incomplete line: {trimmed}",
                source.display()
            ));
        }
        let mut module_index = 2;
        if tokens[1].starts_with('[') {
            while module_index < tokens.len() && !tokens[module_index - 1].ends_with(']') {
                module_index += 1;
            }
        }
        let module = tokens.get(module_index).ok_or_else(|| {
            format!(
                "PAM policy {} line has no module: {trimmed}",
                source.display()
            )
        })?;
        let resolved = resolve_module(module)?;
        let mut fields: Vec<String> = tokens.iter().map(|token| (*token).to_string()).collect();
        fields[module_index] = resolved.to_string_lossy().into_owned();
        rendered.push_str(&fields.join(" "));
        rendered.push('\n');
    }
    write_atomic_file(output, rendered.as_bytes(), 0o644)
}

pub fn write_initial_deployment(
    options: &DeploymentInitOptions,
) -> Result<DeploymentInitOutcome, String> {
    if options.path.exists() && !options.overwrite {
        let config = verify_deployment_config(&options.path).map_err(|err| {
            format!(
                "existing deployment config {} is invalid ({err}); fix it or pass --overwrite-deployment-config",
                options.path.display()
            )
        })?;
        if !options.user_session_entry.as_os_str().is_empty()
            && options.user_session_entry != config.user_session_entry
        {
            return Err(format!(
                "existing deployment config {} declares user_session_entry {} which conflicts with --session-command {}",
                options.path.display(),
                config.user_session_entry.display(),
                options.user_session_entry.display()
            ));
        }
        if let Some(requested_uid) = options.service_uid {
            if requested_uid != config.service_uid {
                return Err(format!(
                    "existing deployment config {} declares service_uid {} which conflicts with requested UID {}",
                    options.path.display(),
                    config.service_uid,
                    requested_uid
                ));
            }
        }
        let migrated = migrate_existing_deployment(&options.path, &config, &options.seats)?;
        sync_trusted_records(&options.path)?;
        return Ok(DeploymentInitOutcome {
            path: options.path.clone(),
            created: false,
            migrated,
            generation: config.generation,
            seats: config.seats.len(),
        });
    }
    if options.path.as_os_str().is_empty() || !options.path.is_absolute() {
        return Err("deployment config path must be absolute".to_string());
    }
    if options.generation.trim().is_empty() {
        return Err("deployment generation must not be empty".to_string());
    }
    if options.service_account.trim().is_empty() {
        return Err("service account must not be empty".to_string());
    }
    let service_uid = match options.service_uid {
        Some(uid) => uid,
        None => {
            let user = nix::unistd::User::from_name(&options.service_account)
                .map_err(|err| format!("service account lookup failed: {err}"))?
                .ok_or_else(|| {
                    format!(
                        "service account {} does not exist; create it before writing the deployment config",
                        options.service_account
                    )
                })?;
            user.uid.as_raw()
        }
    };
    if service_uid == 0 {
        return Err("service_uid must be a dedicated non-root account".to_string());
    }
    if options.greeter_pam_service == options.user_pam_service {
        return Err("greeter and user PAM services must be separate".to_string());
    }
    for service in [&options.greeter_pam_service, &options.user_pam_service] {
        if service.is_empty() || service.contains('/') || service.contains(char::is_whitespace) {
            return Err(format!("invalid PAM service name {service:?}"));
        }
    }
    require_executable(&options.anchor_executable, "anchor_executable")?;
    require_executable(&options.user_session_entry, "user_session_entry")?;
    if !options.channel_path.is_absolute() {
        return Err("channel_path must be absolute".to_string());
    }
    if options.seats.is_empty() {
        return Err("at least one deployment seat is required".to_string());
    }
    let mut seen_logical = BTreeSet::new();
    let mut seen_system = BTreeSet::new();
    for seat in &options.seats {
        if seat.logical_seat.is_empty() || seat.system_seat.is_empty() || !seat.card.is_absolute() {
            return Err(
                "each deployment seat needs a logical seat, system seat and absolute card"
                    .to_string(),
            );
        }
        if let Some(vt) = seat.vt {
            validate_seat_vt(vt)?;
        }
        if !seen_logical.insert(seat.logical_seat.clone()) {
            return Err(format!("duplicate logical seat {}", seat.logical_seat));
        }
        if !seen_system.insert(seat.system_seat.clone()) {
            return Err(format!("duplicate system seat {}", seat.system_seat));
        }
    }

    let runtime_view = discover_pam_runtime_view(&options.pam_dir, &options.user_pam_service)?;
    if options.greeter_pam_service == options.user_pam_service {
        return Err("greeter and user PAM services must be separate".to_string());
    }
    let greeter_runtime_view =
        discover_pam_runtime_view(&options.pam_dir, &options.greeter_pam_service)?;
    let greeter_policy = greeter_runtime_view
        .verify_files_with_service_policy(service_uid, &options.greeter_pam_service)
        .map_err(|err| format!("greeter PAM stack: {err}"))?;
    validate_greeter_pam_policy(
        &options.service_account,
        &greeter_runtime_view,
        &greeter_policy,
    )?;
    let seats_json = options
        .seats
        .iter()
        .map(|seat| -> Result<_, String> {
            let vt = match seat.vt {
                Some(vt) => Some(vt),
                None => default_seat_vt(&seat.system_seat)?,
            };
            Ok(seat_json(seat, vt))
        })
        .collect::<Result<Vec<_>, String>>()?;
    let value = serde_json::json!({
        "generation": options.generation,
        "anchor_executable": options.anchor_executable,
        "anchor_entry": "session-anchor",
        "user_session_entry": options.user_session_entry,
        "domain_host_executable": options.domain_host_executable,
        "domain_host_display_min": options.domain_host_display_min,
        "domain_host_display_max": options.domain_host_display_max,
        "domain_host_attach_timeout_ms": options.domain_host_attach_timeout_ms,
        "domain_host_stop_timeout_ms": options.domain_host_stop_timeout_ms,
        "seat_unit_template": options.seat_unit_template,
        "service_account": options.service_account,
        "service_uid": service_uid,
        "greeter_pam_service": options.greeter_pam_service,
        "user_pam_service": options.user_pam_service,
        "user_pam_runtime_view": serde_json::to_value(&runtime_view)
            .map_err(|err| format!("encode PAM runtime view: {err}"))?,
        "greeter_pam_runtime_view": serde_json::to_value(&greeter_runtime_view)
            .map_err(|err| format!("encode greeter PAM runtime view: {err}"))?,
        "greeter_pam_stack_verified": true,
        "channel_path": options.channel_path,
        "channel_mode": 0o600,
        "systemd_version_min": 255,
        "logind_version_min": 255,
        "session_start_timeout_ms": 5000,
        "login_accept_timeout_ms": 3000,
        "take_control_timeout_ms": 1000,
        "avatar_authority": "org.freedesktop.Accounts",
        "avatar_formats": ["png"],
        "avatar_max_bytes": 262144,
        "avatar_max_pixels": 512,
        "release_tier": "managed",
        "seats": seats_json,
    });
    let body = serde_json::to_string_pretty(&value)
        .map_err(|err| format!("encode deployment config: {err}"))?
        + "\n";
    DeploymentConfig::parse(&body)
        .map_err(|err| format!("generated deployment config is invalid: {err}"))?;
    publish_deployment_file(
        &options.path,
        body.as_bytes(),
        service_uid,
        &options.service_account,
    )?;
    let config = verify_deployment_config(&options.path)?;
    sync_trusted_records(&options.path)?;
    Ok(DeploymentInitOutcome {
        path: options.path.clone(),
        created: true,
        migrated: false,
        generation: config.generation,
        seats: config.seats.len(),
    })
}

fn require_executable(path: &Path, label: &str) -> Result<(), String> {
    if !path.is_absolute() {
        return Err(format!("{label} must be an absolute path"));
    }
    let metadata =
        std::fs::metadata(path).map_err(|err| format!("{label} {}: {err}", path.display()))?;
    if !metadata.is_file() || metadata.mode() & 0o111 == 0 {
        return Err(format!(
            "{label} {} is not an executable regular file",
            path.display()
        ));
    }
    Ok(())
}

fn write_atomic_file(path: &Path, body: &[u8], mode: u32) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| "file path has no parent".to_string())?;
    std::fs::create_dir_all(parent)
        .map_err(|err| format!("create directory {}: {err}", parent.display()))?;
    let temp = parent.join(format!(
        ".tmp-deployment-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0)
    ));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC)
        .open(&temp)
        .map_err(|err| format!("create temporary file {}: {err}", temp.display()))?;
    if let Err(err) = file
        .write_all(body)
        .and_then(|_| file.set_permissions(std::fs::Permissions::from_mode(mode)))
        .and_then(|_| file.sync_all())
    {
        let _ = std::fs::remove_file(&temp);
        return Err(format!("write temporary file {}: {err}", temp.display()));
    }
    drop(file);
    if let Err(err) = std::fs::rename(&temp, path) {
        let _ = std::fs::remove_file(&temp);
        return Err(format!("replace {}: {err}", path.display()));
    }
    Ok(())
}

fn verify_protected_file(path: &Path) -> Result<(), String> {
    let metadata = std::fs::metadata(path)
        .map_err(|err| format!("stat deployment config {}: {err}", path.display()))?;
    let mode = metadata.mode() & 0o7777;
    if mode & 0o022 != 0
        || mode & 0o007 != 0
        || mode & 0o400 == 0
        || (metadata.uid() != 0 && mode & 0o200 != 0)
        || (metadata.uid() == 0 && mode & 0o040 == 0)
    {
        return Err(format!(
            "deployment config {} owner {} mode {:04o} is not administrator-protected",
            path.display(),
            metadata.uid(),
            mode
        ));
    }
    Ok(())
}

fn discover_pam_runtime_view(pam_dir: &Path, service: &str) -> Result<PamRuntimeView, String> {
    if !pam_dir.is_absolute() {
        return Err("PAM policy directory must be absolute".to_string());
    }
    let library = locate_library("libpam.so.0")?;
    let service_policy = pam_dir.join(service);
    let mut modules = BTreeSet::new();
    let mut included = BTreeSet::new();
    let mut visited = BTreeSet::new();
    parse_pam_policy(
        &service_policy,
        pam_dir,
        &mut visited,
        &mut modules,
        &mut included,
    )?;
    let mut files = BTreeMap::new();
    files.insert(library.clone(), sha256_file(&library)?);
    files.insert(service_policy.clone(), sha256_file(&service_policy)?);
    let included: Vec<PathBuf> = included
        .into_iter()
        .filter(|path| *path != service_policy)
        .collect();
    for path in &included {
        files.insert(path.clone(), sha256_file(path)?);
    }
    let modules: Vec<PathBuf> = modules.into_iter().collect();
    for path in &modules {
        files.insert(path.clone(), sha256_file(path)?);
    }
    let view = PamRuntimeView {
        library: RuntimeViewFile::new(&library, files.get(&library).cloned().unwrap_or_default()),
        service_policy: RuntimeViewFile::new(
            &service_policy,
            files.get(&service_policy).cloned().unwrap_or_default(),
        ),
        included_policies: included
            .iter()
            .map(|path| RuntimeViewFile::new(path, files.get(path).cloned().unwrap_or_default()))
            .collect(),
        modules: modules
            .iter()
            .map(|path| RuntimeViewFile::new(path, files.get(path).cloned().unwrap_or_default()))
            .collect(),
    };
    view.validate_declaration(service)
        .map_err(|err| format!("PAM runtime view: {err}"))?;
    Ok(view)
}

fn parse_pam_policy(
    path: &Path,
    pam_dir: &Path,
    visited: &mut BTreeSet<PathBuf>,
    modules: &mut BTreeSet<PathBuf>,
    included: &mut BTreeSet<PathBuf>,
) -> Result<(), String> {
    let text = std::fs::read_to_string(path)
        .map_err(|err| format!("read PAM policy {}: {err}", path.display()))?;
    if !visited.insert(path.to_path_buf()) {
        return Ok(());
    }
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.first() == Some(&"@include") {
            let target = tokens
                .get(1)
                .ok_or_else(|| format!("PAM policy {} has an empty @include", path.display()))?;
            let include_path = if Path::new(target).is_absolute() {
                PathBuf::from(target)
            } else {
                pam_dir.join(target)
            };
            included.insert(include_path.clone());
            parse_pam_policy(&include_path, pam_dir, visited, modules, included)?;
            continue;
        }
        if tokens.len() < 3 {
            return Err(format!(
                "PAM policy {} has an incomplete line: {line}",
                path.display()
            ));
        }
        let mut index = 2;
        if tokens[1].starts_with('[') {
            while index < tokens.len() && !tokens[index - 1].ends_with(']') {
                index += 1;
            }
        }
        let module = tokens
            .get(index)
            .ok_or_else(|| format!("PAM policy {} line has no module: {line}", path.display()))?;
        modules.insert(resolve_module(module)?);
    }
    Ok(())
}

fn resolve_module(name: &str) -> Result<PathBuf, String> {
    let path = Path::new(name);
    if path.is_absolute() {
        if path.is_file() {
            return Ok(path.to_path_buf());
        }
        return Err(format!("PAM module {} does not exist", path.display()));
    }
    for directory in module_directories() {
        let candidate = directory.join(name);
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    Err(format!(
        "PAM module {name} was not found in the platform module directories"
    ))
}

fn locate_library(name: &str) -> Result<PathBuf, String> {
    for directory in library_directories() {
        let candidate = directory.join(name);
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    Err(format!(
        "PAM runtime library {name} was not found in the platform library directories"
    ))
}

fn library_directories() -> Vec<PathBuf> {
    [
        "/usr/lib",
        "/lib",
        "/usr/lib64",
        "/lib64",
        "/lib/x86_64-linux-gnu",
        "/usr/lib/x86_64-linux-gnu",
        "/lib/aarch64-linux-gnu",
        "/usr/lib/aarch64-linux-gnu",
    ]
    .into_iter()
    .map(PathBuf::from)
    .collect()
}

fn module_directories() -> Vec<PathBuf> {
    [
        "/usr/lib/security",
        "/lib/security",
        "/usr/lib64/security",
        "/lib64/security",
        "/lib/x86_64-linux-gnu/security",
        "/usr/lib/x86_64-linux-gnu/security",
        "/lib/aarch64-linux-gnu/security",
        "/usr/lib/aarch64-linux-gnu/security",
    ]
    .into_iter()
    .map(PathBuf::from)
    .collect()
}

fn sha256_file(path: &Path) -> Result<String, String> {
    let metadata = std::fs::metadata(path)
        .map_err(|err| format!("stat PAM runtime view file {}: {err}", path.display()))?;
    if !metadata.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    if metadata.len() > MAX_PAM_VIEW_BYTES {
        return Err(format!(
            "{} exceeds the PAM view size limit",
            path.display()
        ));
    }
    let bytes = std::fs::read(path)
        .map_err(|err| format!("read PAM runtime view file {}: {err}", path.display()))?;
    Ok(Sha256::digest(&bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn fixture(dir: &Path) -> DeploymentInitOptions {
        let pam_dir = dir.join("pam.d");
        fs::create_dir_all(&pam_dir).expect("pam dir");
        let module = dir.join("pam_permit.so");
        fs::write(&module, b"fixture module").expect("module");
        let unix_module = dir.join("pam_unix.so");
        fs::write(&unix_module, b"fixture unix module").expect("unix module");
        let systemd_module = dir.join("pam_systemd.so");
        fs::write(&systemd_module, b"fixture systemd module").expect("systemd module");
        let policy = format!(
            "auth required {}\naccount [success=ok ignore=ignore] {}\n",
            module.display(),
            module.display()
        );
        fs::write(pam_dir.join("seatloom"), policy).expect("policy");
        let greeter_policy = format!(
            "auth required {}\naccount required {}\nsession required {}\n",
            module.display(),
            unix_module.display(),
            systemd_module.display()
        );
        fs::write(pam_dir.join("seatloom-greeter"), greeter_policy).expect("greeter policy");
        let session = dir.join("luwe-session");
        fs::write(&session, b"#!/bin/sh\nexit 0\n").expect("session");
        fs::set_permissions(&session, fs::Permissions::from_mode(0o755)).expect("session mode");
        let anchor = dir.join("seatloomd");
        fs::write(&anchor, b"#!/bin/sh\nexit 0\n").expect("anchor");
        fs::set_permissions(&anchor, fs::Permissions::from_mode(0o755)).expect("anchor mode");
        DeploymentInitOptions {
            path: dir.join("etc/seatloom/deployment.json"),
            overwrite: false,
            generation: "gen-1".to_string(),
            anchor_executable: anchor,
            user_session_entry: session,
            domain_host_executable: dir.join("seatloom-domain-host"),
            domain_host_display_min: 100,
            domain_host_display_max: 999,
            domain_host_attach_timeout_ms: 5000,
            domain_host_stop_timeout_ms: 2000,
            seat_unit_template: "seatloom-session-anchor@%i.service".to_string(),
            service_account: "seatloom".to_string(),
            service_uid: Some(nix::unistd::Uid::effective().as_raw().max(1)),
            greeter_pam_service: "seatloom-greeter".to_string(),
            user_pam_service: "seatloom".to_string(),
            pam_dir,
            channel_path: PathBuf::from("/run/seatloom/runtime/anchor.sock"),
            seats: vec![DeploymentSeatInit {
                logical_seat: "seat0".to_string(),
                system_seat: "seat0".to_string(),
                card: PathBuf::from("/dev/dri/card0"),
                vt: Some(2),
            }],
        }
    }

    #[test]
    fn generated_deployment_config_is_protected_valid_and_preserved_on_repeat() {
        let dir = tempfile::tempdir().expect("tempdir");
        let options = fixture(dir.path());
        let outcome = write_initial_deployment(&options).expect("write");
        assert!(outcome.created);
        assert_eq!(outcome.seats, 1);
        let config = verify_deployment_config(&options.path).expect("verify");
        assert_eq!(config.generation, "gen-1");
        assert_eq!(config.user_pam_service, "seatloom");
        assert_eq!(config.seats[0].system_seat, "seat0");
        let mode = fs::metadata(&options.path)
            .expect("stat")
            .permissions()
            .mode()
            & 0o777;
        if nix::unistd::Uid::effective().as_raw() == 0 {
            assert_eq!(mode, 0o640);
            assert_eq!(fs::metadata(&options.path).expect("stat").uid(), 0);
        } else {
            assert_eq!(mode, 0o400);
        }
        let again = write_initial_deployment(&options).expect("preserve");
        assert!(!again.created);
        assert!(!again.migrated);
        assert_eq!(again.generation, "gen-1");
    }

    #[test]
    fn legacy_config_without_vt_is_migrated_with_release_default_and_preserves_fields() {
        let dir = tempfile::tempdir().expect("tempdir");
        let options = fixture(dir.path());
        let mut legacy_seats = options.seats.clone();
        legacy_seats[0].vt = None;
        let mut legacy = options.clone();
        legacy.seats = legacy_seats.clone();
        fs::create_dir_all(options.path.parent().unwrap()).expect("config dir");
        fs::write(
            &options.path,
            serde_json::json!({
                "generation": "legacy-1",
                "anchor_executable": options.anchor_executable,
                "anchor_entry": "session-anchor",
                "user_session_entry": options.user_session_entry,
                "domain_host_executable": options.domain_host_executable,
                "domain_host_display_min": options.domain_host_display_min,
                "domain_host_display_max": options.domain_host_display_max,
                "domain_host_attach_timeout_ms": options.domain_host_attach_timeout_ms,
                "domain_host_stop_timeout_ms": options.domain_host_stop_timeout_ms,
                "seat_unit_template": options.seat_unit_template,
                "service_account": options.service_account,
                "service_uid": options.service_uid.unwrap(),
                "greeter_pam_service": options.greeter_pam_service,
                "user_pam_service": options.user_pam_service,
                "user_pam_runtime_view": discover_pam_runtime_view(&options.pam_dir, "seatloom").expect("user view"),
                "greeter_pam_runtime_view": discover_pam_runtime_view(&options.pam_dir, "seatloom-greeter").expect("greeter view"),
                "greeter_pam_stack_verified": true,
                "channel_path": options.channel_path,
                "channel_mode": 384,
                "systemd_version_min": 255,
                "logind_version_min": 255,
                "session_start_timeout_ms": 5000,
                "login_accept_timeout_ms": 3000,
                "take_control_timeout_ms": 1000,
                "avatar_authority": "org.freedesktop.Accounts",
                "avatar_formats": ["png"],
                "avatar_max_bytes": 262144,
                "avatar_max_pixels": 512,
                "release_tier": "managed",
                "seats": [{
                    "logical_seat": "seat0",
                    "system_seat": "seat0",
                    "card": "/dev/dri/card0",
                }],
            })
            .to_string(),
        )
        .expect("legacy config");
        fs::set_permissions(&options.path, fs::Permissions::from_mode(0o400)).expect("mode");
        let outcome = migrate_deployment_config(&options.path, &legacy_seats).expect("migrate");
        assert!(outcome.migrated);
        let config = verify_deployment_config(&options.path).expect("verify");
        assert_eq!(config.generation, "legacy-1");
        let vt = config.seats[0].vt.expect("release VT");
        assert!((1..=63).contains(&vt));
        let mode = fs::metadata(&options.path)
            .expect("stat")
            .permissions()
            .mode()
            & 0o777;
        if nix::unistd::Uid::effective().as_raw() == 0 {
            assert_eq!(mode, 0o640);
        } else {
            assert_eq!(mode, 0o400);
        }
        let again = migrate_deployment_config(&options.path, &legacy_seats).expect("idempotent");
        assert!(!again.migrated);
    }

    #[test]
    fn existing_unreadable_or_invalid_config_is_refused_with_its_path() {
        let dir = tempfile::tempdir().expect("tempdir");
        let options = fixture(dir.path());
        fs::create_dir_all(options.path.parent().unwrap()).expect("config dir");
        fs::write(&options.path, "{ not json").expect("invalid config");
        fs::set_permissions(&options.path, fs::Permissions::from_mode(0o600)).expect("mode");
        let err = write_initial_deployment(&options).expect_err("invalid config must fail");
        assert!(err.contains(&options.path.display().to_string()));
        assert!(err.contains("existing deployment config"));
        let missing = dir.path().join("missing/deployment.json");
        let mut bad = options.clone();
        bad.path = missing;
        bad.overwrite = true;
        bad.user_session_entry = dir.path().join("does-not-exist");
        let err = write_initial_deployment(&bad).expect_err("missing entry must fail");
        assert!(err.contains("user_session_entry"));
    }

    #[test]
    fn active_console_vt_discovery_never_falls_back_to_vt_one() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("missing-active");
        assert_eq!(
            read_active_seat_vt_from(&missing).expect("missing is no VT"),
            None
        );

        let active = dir.path().join("active");
        fs::write(&active, "tty7\n").expect("active");
        assert_eq!(
            read_active_seat_vt_from(&active).expect("valid VT"),
            Some(7)
        );
        for invalid in ["\n", "tty0\n", "tty64\n", "ttyx\n", "tty\n", "not-a-vt\n"] {
            fs::write(&active, invalid).expect("invalid active");
            let err = read_active_seat_vt_from(&active).expect_err("invalid sysfs must fail");
            assert!(!err.is_empty());
        }
        let directory = dir.path().join("active-directory");
        fs::create_dir(&directory).expect("directory");
        let err = read_active_seat_vt_from(&directory).expect_err("unreadable sysfs must fail");
        assert!(err.contains("read active console VT"), "{err}");
    }

    #[test]
    fn legacy_vt_migration_keeps_no_vt_when_sysfs_is_absent_and_fails_closed_when_unusable() {
        let dir = tempfile::tempdir().expect("tempdir");
        let options = fixture(dir.path());
        let mut legacy_seats = options.seats.clone();
        legacy_seats[0].vt = None;
        fs::create_dir_all(options.path.parent().unwrap()).expect("config dir");
        let write_legacy = || {
            let _ = fs::remove_file(&options.path);
            fs::write(
                &options.path,
                serde_json::json!({
                    "generation": "legacy-no-vt",
                    "anchor_executable": options.anchor_executable,
                    "anchor_entry": "session-anchor",
                    "user_session_entry": options.user_session_entry,
                    "domain_host_executable": options.domain_host_executable,
                    "domain_host_display_min": options.domain_host_display_min,
                    "domain_host_display_max": options.domain_host_display_max,
                    "domain_host_attach_timeout_ms": options.domain_host_attach_timeout_ms,
                    "domain_host_stop_timeout_ms": options.domain_host_stop_timeout_ms,
                    "seat_unit_template": options.seat_unit_template,
                    "service_account": options.service_account,
                    "service_uid": options.service_uid.unwrap(),
                    "greeter_pam_service": options.greeter_pam_service,
                    "user_pam_service": options.user_pam_service,
                    "user_pam_runtime_view": discover_pam_runtime_view(&options.pam_dir, "seatloom").expect("user view"),
                    "greeter_pam_runtime_view": discover_pam_runtime_view(&options.pam_dir, "seatloom-greeter").expect("greeter view"),
                    "greeter_pam_stack_verified": true,
                    "channel_path": options.channel_path,
                    "channel_mode": 384,
                    "systemd_version_min": 255,
                    "logind_version_min": 255,
                    "session_start_timeout_ms": 5000,
                    "login_accept_timeout_ms": 3000,
                    "take_control_timeout_ms": 1000,
                    "avatar_authority": "org.freedesktop.Accounts",
                    "avatar_formats": ["png"],
                    "avatar_max_bytes": 262144,
                    "avatar_max_pixels": 512,
                    "release_tier": "managed",
                    "seats": [{
                        "logical_seat": "seat0",
                        "system_seat": "seat0",
                        "card": "/dev/dri/card0",
                    }],
                })
                .to_string(),
            )
            .expect("legacy config");
            fs::set_permissions(&options.path, fs::Permissions::from_mode(0o400)).expect("mode");
        };
        write_legacy();
        let config = DeploymentConfig::load_for_root_verification(&options.path)
            .or_else(|_| DeploymentConfig::load(&options.path))
            .expect("legacy config load");
        let unchanged =
            migrate_existing_deployment_with_default(&options.path, &config, &legacy_seats, |_| {
                Ok(None)
            })
            .expect("absent sysfs keeps no VT");
        assert!(!unchanged);
        let verified = verify_deployment_config(&options.path).expect("verify");
        assert_eq!(verified.seats[0].vt, None);

        write_legacy();
        let err =
            migrate_existing_deployment_with_default(&options.path, &config, &legacy_seats, |_| {
                Err("active console VT is unreadable".to_string())
            })
            .expect_err("unusable sysfs must fail migration closed");
        assert!(err.contains("unreadable"), "{err}");
        let preserved = verify_deployment_config(&options.path).expect("unchanged config");
        assert_eq!(preserved.seats[0].vt, None);

        let explicit = vec![DeploymentSeatInit {
            vt: Some(7),
            ..options.seats[0].clone()
        }];
        let migrated =
            migrate_existing_deployment_with_default(&options.path, &config, &explicit, |_| {
                Err("must not use auto discovery".to_string())
            })
            .expect("explicit VT wins");
        assert!(migrated);
        let verified = verify_deployment_config(&options.path).expect("verify");
        assert_eq!(verified.seats[0].vt, Some(7));
    }

    #[test]
    fn greeter_policy_rejects_modules_and_arguments_outside_the_allowlist() {
        let dir = tempfile::tempdir().expect("tempdir");
        let options = fixture(dir.path());
        let view =
            discover_pam_runtime_view(&options.pam_dir, "seatloom-greeter").expect("runtime view");
        let permit = dir.path().join("pam_permit.so");
        let unix = dir.path().join("pam_unix.so");
        let systemd = dir.path().join("pam_systemd.so");
        let valid = format!(
            "auth required {}\naccount required {}\nsession required {}\n",
            permit.display(),
            unix.display(),
            systemd.display()
        );
        validate_greeter_pam_policy("seatloom", &view, &valid).expect("valid policy");

        let session_unix = format!(
            "auth required {}\naccount required {}\nsession required {}\nsession optional {}\n",
            permit.display(),
            unix.display(),
            systemd.display(),
            unix.display()
        );
        let err = validate_greeter_pam_policy("seatloom", &view, &session_unix)
            .expect_err("elevated session may only run pam_systemd");
        assert!(err.contains("greeter PAM"), "{err}");

        let systemd_argument = format!(
            "auth required {}\naccount required {}\nsession required {} debug\n",
            permit.display(),
            unix.display(),
            systemd.display()
        );
        let err = validate_greeter_pam_policy("seatloom", &view, &systemd_argument)
            .expect_err("pam_systemd arguments must be fixed");
        assert!(err.contains("allowlist"), "{err}");

        let mut with_disallowed_module = view.clone();
        with_disallowed_module
            .modules
            .push(seatloom_core::RuntimeViewFile {
                path: PathBuf::from("/lib/security/pam_exec.so"),
                sha256: "0".repeat(64),
            });
        let err = validate_greeter_pam_policy("seatloom", &with_disallowed_module, &valid)
            .expect_err("unknown module must fail");
        assert!(err.contains("pam_systemd"), "{err}");

        let mut with_include = view;
        with_include
            .included_policies
            .push(seatloom_core::RuntimeViewFile {
                path: PathBuf::from("/etc/pam.d/other"),
                sha256: "0".repeat(64),
            });
        let err = validate_greeter_pam_policy("seatloom", &with_include, &valid)
            .expect_err("include must fail");
        assert!(err.contains("include"), "{err}");
    }

    #[test]
    fn greeter_pam_stack_requires_paired_systemd_and_no_password_prompt() {
        let dir = tempfile::tempdir().expect("tempdir");
        let options = fixture(dir.path());
        let greeter_policy = options.pam_dir.join("seatloom-greeter");
        std::fs::write(
            &greeter_policy,
            "auth required /bin/true\naccount required /bin/true\nsession required /bin/true\n",
        )
        .expect("greeter policy without pam_systemd");
        assert!(!options.path.exists());
        let err = write_initial_deployment(&options).expect_err("unproven greeter stack");
        assert!(err.contains("pam_systemd"), "{err}");
        assert!(!options.path.exists());

        let dir = tempfile::tempdir().expect("tempdir");
        let options = fixture(dir.path());
        let greeter_policy = options.pam_dir.join("seatloom-greeter");
        let module = options.pam_dir.parent().unwrap().join("pam_unix.so");
        std::fs::write(
            &greeter_policy,
            format!(
                "auth required {}\naccount required /bin/true\nsession required {}\n",
                module.display(),
                dir.path().join("pam_systemd.so").display()
            )
            .as_str(),
        )
        .expect("greeter password prompt");
        let err = write_initial_deployment(&options).expect_err("greeter auth prompt");
        assert!(err.contains("greeter PAM"), "{err}");
        assert!(!options.path.exists());
    }

    #[test]
    fn rendered_user_pam_policy_uses_verified_absolute_module_paths() {
        let dir = tempfile::tempdir().expect("tempdir");
        let pam_dir = dir.path().join("pam.d");
        fs::create_dir_all(&pam_dir).expect("pam dir");
        let source = pam_dir.join("source-seatloom");
        fs::write(
            &source,
            "auth required pam_unix.so\naccount required pam_unix.so\nsession required pam_systemd.so\n",
        )
        .expect("source");
        let rendered = pam_dir.join("seatloom");
        render_pam_policy(&source, &rendered, &pam_dir).expect("render");
        let body = fs::read_to_string(&rendered).expect("rendered body");
        assert!(!body.contains(" pam_unix.so\n"));
        assert!(body.contains("auth required /"));
        assert!(body.contains("pam_unix.so\n"));
        let view = discover_pam_runtime_view(&pam_dir, "seatloom").expect("runtime view");
        assert_eq!(view.modules.len(), 2);
    }
}
