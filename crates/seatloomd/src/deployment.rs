//! Release-supplied deployment configuration for managed device sessions.
//!
//! C-R6-P puts nine protected deployment values under the release maintainer:
//! anchor executable/entry, per-seat unit naming, service account and UID,
//! dedicated greeter PAM service and stack separation, protected local channel
//! path/mode, supported systemd/logind versions, and session timeouts.
//! They are not application ABI and never selectable by a runtime requester.
//! This module has no embedded defaults: missing or invalid values fail closed
//! as `unconfigured`, and the file itself must be protected from other users.

use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use serde_json::Value;

use seatloom_core::{PamRuntimeView, RuntimeViewFile};

const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeploymentError {
    Unconfigured(String),
    Invalid(String),
    Unreadable(String),
}

impl std::fmt::Display for DeploymentError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DeploymentError::Unconfigured(key) => {
                write!(formatter, "unconfigured: deployment value {key} is missing")
            }
            DeploymentError::Invalid(reason) => write!(formatter, "unconfigured: {reason}"),
            DeploymentError::Unreadable(reason) => {
                write!(formatter, "unconfigured: {reason}")
            }
        }
    }
}

impl std::error::Error for DeploymentError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeploymentSeat {
    pub logical_seat: String,
    pub system_seat: String,
    pub card: PathBuf,
    /// Real VT declared by the release for this seat. Seats without a VT
    /// must omit it instead of inventing a VT or falling back to seat0.
    pub vt: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeploymentConfig {
    pub generation: String,
    pub anchor_executable: PathBuf,
    pub anchor_entry: String,
    /// Fixed human session entry for the protected login path. It is a
    /// deployment value, not an application ABI, and is re-read at
    /// submission/PAM handoff instead of trusting the startup CLI.
    pub user_session_entry: PathBuf,
    /// Release-owned executable path for the managed LUWE domain host.
    pub domain_host_executable: PathBuf,
    /// Inclusive X11 display-number range allocated to managed domain hosts.
    pub domain_host_display_min: u32,
    pub domain_host_display_max: u32,
    pub domain_host_attach_timeout_ms: u64,
    pub domain_host_stop_timeout_ms: u64,
    /// Release-owned ordinary render Worker executable used for probe
    /// handshakes. Absent keeps render admission fail-closed.
    pub render_worker_executable: Option<PathBuf>,
    /// Protected device-authority capability profile rows for C-US2.
    pub render_worker_profiles: Option<PathBuf>,
    pub seat_unit_template: String,
    pub service_account: String,
    pub service_uid: u32,
    pub greeter_pam_service: String,
    pub user_pam_service: String,
    /// Immutable PAM runtime view for the human-login service, bound to the
    /// deployment config generation (C-71-B1).
    pub user_pam_runtime_view: PamRuntimeView,
    /// Immutable PAM runtime view for the device-session greeter service.
    /// Verification must prove this stack is separate and declares the
    /// paired pam_systemd registration/teardown, not merely trust a boolean.
    pub greeter_pam_runtime_view: PamRuntimeView,
    pub greeter_pam_stack_verified: bool,
    pub channel_path: PathBuf,
    pub channel_mode: u32,
    pub systemd_version_min: u32,
    pub logind_version_min: u32,
    pub session_start_timeout_ms: u64,
    pub login_accept_timeout_ms: u64,
    pub take_control_timeout_ms: u64,
    pub avatar_authority: String,
    pub avatar_formats: Vec<String>,
    pub avatar_max_bytes: u64,
    pub avatar_max_pixels: u64,
    pub release_tier: String,
    pub seats: Vec<DeploymentSeat>,
}

impl DeploymentConfig {
    /// Load the protected deployment file. Trusted owners come from outside
    /// the file: the administrator (root) or the running service UID. A
    /// service-owned file must be read-only to that UID; root-owned files may
    /// be group-readable for the service but never writable by group/other.
    pub fn load(path: &Path) -> Result<Self, DeploymentError> {
        let effective = nix::unistd::Uid::effective().as_raw();
        Self::load_with_owners(path, &[0, effective])
    }

    /// Root verification/rescue loader. It never trusts the `service_uid`
    /// declared inside the candidate to select the file owner: only the
    /// external trusted owner list is considered, and the file is verified
    /// before its body is read.
    pub fn load_for_root_verification(path: &Path) -> Result<Self, DeploymentError> {
        let effective = nix::unistd::Uid::effective().as_raw();
        Self::load_with_owners(path, &[0, effective])
    }

    pub fn load_with_owners(path: &Path, trusted_owners: &[u32]) -> Result<Self, DeploymentError> {
        Self::load_with_owners_after_verify(path, trusted_owners, || {})
    }

    fn load_with_owners_after_verify(
        path: &Path,
        trusted_owners: &[u32],
        after_verify: impl FnOnce(),
    ) -> Result<Self, DeploymentError> {
        // Open first with O_NOFOLLOW and verify the metadata on that same fd,
        // then read from it: a path swap between a metadata check and a later
        // reopen can never make the verified file differ from the parsed file.
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC | nix::libc::O_NONBLOCK)
            .open(path)
            .map_err(|err| {
                if err.kind() == std::io::ErrorKind::NotFound {
                    DeploymentError::Unconfigured(format!("deployment config {}", path.display()))
                } else {
                    DeploymentError::Unreadable(format!(
                        "deployment config {}: {err}",
                        path.display()
                    ))
                }
            })?;
        let stat = nix::sys::stat::fstat(file.as_raw_fd()).map_err(|err| {
            DeploymentError::Unreadable(format!("deployment config {}: {err}", path.display()))
        })?;
        if !nix::sys::stat::SFlag::from_bits_truncate(stat.st_mode)
            .contains(nix::sys::stat::SFlag::S_IFREG)
        {
            return Err(DeploymentError::Invalid(format!(
                "deployment config {} must be a regular protected file",
                path.display()
            )));
        }
        if stat.st_size as u64 > MAX_CONFIG_BYTES {
            return Err(DeploymentError::Invalid(format!(
                "deployment config {} is too large",
                path.display()
            )));
        }
        let mode = stat.st_mode & 0o7777;
        if (mode & 0o022) != 0 || (mode & 0o007) != 0 || (mode & 0o400) == 0 {
            return Err(DeploymentError::Invalid(format!(
                "deployment config {} mode {mode:04o} is not administrator-protected",
                path.display()
            )));
        }
        if stat.st_uid != 0 && (mode & 0o200) != 0 {
            return Err(DeploymentError::Invalid(format!(
                "deployment config {} is writable by its non-root owner {}",
                path.display(),
                stat.st_uid
            )));
        }
        if stat.st_uid == 0 && (mode & 0o040) == 0 {
            return Err(DeploymentError::Invalid(format!(
                "deployment config {} mode {mode:04o} is not readable by the service group",
                path.display()
            )));
        }
        if !trusted_owners.contains(&stat.st_uid) {
            return Err(DeploymentError::Invalid(format!(
                "deployment config {} owner {} is not a trusted owner",
                path.display(),
                stat.st_uid
            )));
        }
        after_verify();
        let mut body = String::new();
        file.read_to_string(&mut body).map_err(|err| {
            DeploymentError::Unreadable(format!("deployment config {}: {err}", path.display()))
        })?;
        Self::parse(&body)
    }

    pub fn parse(body: &str) -> Result<Self, DeploymentError> {
        let value: Value = serde_json::from_str(body)
            .map_err(|err| DeploymentError::Invalid(format!("deployment config JSON: {err}")))?;
        let object = value.as_object().ok_or_else(|| {
            DeploymentError::Invalid("deployment config must be a JSON object".to_string())
        })?;
        // Values that would select the VT, cooperative-pause or trusted-input
        // production paths removed from this build must fail closed rather
        // than be silently ignored: a deployment that declares them is not
        // ready for this entry.
        for removed in ["vt_allocation", "vt_timeout_ms", "pause_timeout_ms"] {
            if object.contains_key(removed) {
                return Err(DeploymentError::Invalid(format!(
                    "{removed} selects a VT or pause capability that this build does not enable"
                )));
            }
        }
        let require = |key: &str, unconfigured: &str| -> Result<&Value, DeploymentError> {
            match object.get(key) {
                Some(value) if !value.is_null() => Ok(value),
                _ => Err(DeploymentError::Unconfigured(unconfigured.to_string())),
            }
        };
        let string = |key: &str, unconfigured: &str| -> Result<String, DeploymentError> {
            let value = require(key, unconfigured)?;
            let text = value.as_str().ok_or_else(|| {
                DeploymentError::Invalid(format!("{unconfigured} must be a string"))
            })?;
            if text.is_empty() {
                return Err(DeploymentError::Unconfigured(unconfigured.to_string()));
            }
            Ok(text.to_string())
        };
        let path = |key: &str, unconfigured: &str| -> Result<PathBuf, DeploymentError> {
            let text = string(key, unconfigured)?;
            let path = PathBuf::from(&text);
            if !path.is_absolute() {
                return Err(DeploymentError::Invalid(format!(
                    "{unconfigured} must be an absolute path"
                )));
            }
            Ok(path)
        };
        let optional_path = |key: &str, label: &str| -> Result<Option<PathBuf>, DeploymentError> {
            match object.get(key) {
                None | Some(Value::Null) => Ok(None),
                Some(value) => {
                    let text = value
                        .as_str()
                        .filter(|text| !text.is_empty())
                        .ok_or_else(|| {
                            DeploymentError::Invalid(format!("{label} must be a non-empty string"))
                        })?;
                    let path = PathBuf::from(text);
                    if !path.is_absolute() {
                        return Err(DeploymentError::Invalid(format!(
                            "{label} must be an absolute path"
                        )));
                    }
                    Ok(Some(path))
                }
            }
        };
        let u64_value = |key: &str, unconfigured: &str| -> Result<u64, DeploymentError> {
            let value = require(key, unconfigured)?;
            value.as_u64().ok_or_else(|| {
                DeploymentError::Invalid(format!("{unconfigured} must be an unsigned integer"))
            })
        };
        let positive_u64 = |key: &str, unconfigured: &str| -> Result<u64, DeploymentError> {
            let number = u64_value(key, unconfigured)?;
            if number == 0 {
                return Err(DeploymentError::Invalid(format!(
                    "{unconfigured} must be positive"
                )));
            }
            Ok(number)
        };
        let u32_value = |key: &str, unconfigured: &str| -> Result<u32, DeploymentError> {
            let number = u64_value(key, unconfigured)?;
            u32::try_from(number)
                .map_err(|_| DeploymentError::Invalid(format!("{unconfigured} does not fit u32")))
        };
        let positive_u32 = |key: &str, unconfigured: &str| -> Result<u32, DeploymentError> {
            let number = u32_value(key, unconfigured)?;
            if number == 0 {
                return Err(DeploymentError::Invalid(format!(
                    "{unconfigured} must be positive"
                )));
            }
            Ok(number)
        };

        let generation = string("generation", "generation")?;
        let anchor_executable = path("anchor_executable", "session-anchor executable path")?;
        let anchor_entry = string("anchor_entry", "session-anchor fixed entry")?;
        if anchor_entry.contains(char::is_whitespace) {
            return Err(DeploymentError::Invalid(
                "anchor_entry must be a single fixed entry".to_string(),
            ));
        }
        let user_session_entry = path("user_session_entry", "human session fixed entry")?;
        if user_session_entry
            .to_string_lossy()
            .contains(char::is_whitespace)
        {
            return Err(DeploymentError::Invalid(
                "user_session_entry must be a single fixed entry".to_string(),
            ));
        }
        let domain_host_executable = path(
            "domain_host_executable",
            "managed LUWE domain host executable path",
        )?;
        let domain_host_display_min =
            positive_u32("domain_host_display_min", "domain host X11 display minimum")?;
        let domain_host_display_max =
            positive_u32("domain_host_display_max", "domain host X11 display maximum")?;
        if domain_host_display_max < domain_host_display_min || domain_host_display_max > 65_535 {
            return Err(DeploymentError::Invalid(
                "domain_host_display_max must be between domain_host_display_min and 65535"
                    .to_string(),
            ));
        }
        let domain_host_attach_timeout_ms = positive_u64(
            "domain_host_attach_timeout_ms",
            "domain host attach timeout",
        )?;
        let domain_host_stop_timeout_ms =
            positive_u64("domain_host_stop_timeout_ms", "domain host stop timeout")?;
        let render_worker_executable = optional_path(
            "render_worker_executable",
            "managed render Worker executable path",
        )?;
        let render_worker_profiles = optional_path(
            "render_worker_profiles",
            "managed render capability profile path",
        )?;
        let seat_unit_template = string("seat_unit_template", "per-seat unit naming")?;
        let _ = parse_unit_template(&seat_unit_template)?;
        let service_account = string("service_account", "service account name")?;
        let service_uid = u32_value("service_uid", "service numeric UID")?;
        if service_uid == 0 {
            return Err(DeploymentError::Invalid(
                "service_uid must be a dedicated non-root account".to_string(),
            ));
        }
        let greeter_pam_service =
            string("greeter_pam_service", "dedicated greeter PAM service name")?;
        let user_pam_service = string("user_pam_service", "human login PAM service name")?;
        if greeter_pam_service == user_pam_service {
            return Err(DeploymentError::Invalid(
                "greeter and user login PAM services must be separate".to_string(),
            ));
        }
        for pam in [&greeter_pam_service, &user_pam_service] {
            if pam.contains('/') || pam.contains(char::is_whitespace) {
                return Err(DeploymentError::Invalid(format!(
                    "PAM service name {pam:?} is not a literal service name"
                )));
            }
        }
        let runtime_view_value = require(
            "user_pam_runtime_view",
            "immutable human-login PAM runtime view",
        )?;
        let user_pam_runtime_view = parse_runtime_view(runtime_view_value)?;
        user_pam_runtime_view
            .validate_declaration(&user_pam_service)
            .map_err(DeploymentError::Invalid)?;
        let greeter_runtime_view_value = require(
            "greeter_pam_runtime_view",
            "immutable greeter PAM runtime view",
        )?;
        let greeter_pam_runtime_view = parse_runtime_view(greeter_runtime_view_value)?;
        greeter_pam_runtime_view
            .validate_declaration(&greeter_pam_service)
            .map_err(DeploymentError::Invalid)?;
        let greeter_pam_stack_verified = require(
            "greeter_pam_stack_verified",
            "greeter PAM stack with paired pam_systemd",
        )?
        .as_bool()
        .ok_or_else(|| {
            DeploymentError::Invalid("greeter_pam_stack_verified must be a boolean".to_string())
        })?;
        if !greeter_pam_stack_verified {
            return Err(DeploymentError::Invalid(
                "greeter PAM stack must include paired pam_systemd registration and teardown"
                    .to_string(),
            ));
        }
        let channel_path = path("channel_path", "protected local channel path")?;
        let channel_mode = u32_value("channel_mode", "protected local channel mode")?;
        if (channel_mode & 0o600) != 0o600 || (channel_mode & 0o007) != 0 {
            return Err(DeploymentError::Invalid(format!(
                "channel_mode {channel_mode:04o} must be owner rw and closed to other users"
            )));
        }
        let systemd_version_min = positive_u32("systemd_version_min", "supported systemd version")?;
        let logind_version_min = positive_u32("logind_version_min", "supported logind version")?;
        let session_start_timeout_ms =
            positive_u64("session_start_timeout_ms", "anchor registration timeout")?;
        let login_accept_timeout_ms =
            positive_u64("login_accept_timeout_ms", "login acceptance timeout")?;
        let take_control_timeout_ms =
            positive_u64("take_control_timeout_ms", "TakeControl timeout")?;
        let avatar_authority = string("avatar_authority", "avatar profile authority")?;
        let avatar_formats = require("avatar_formats", "accepted avatar formats")?
            .as_array()
            .ok_or_else(|| DeploymentError::Invalid("avatar_formats must be an array".to_string()))?
            .iter()
            .map(|item| {
                item.as_str()
                    .filter(|text| !text.is_empty())
                    .map(str::to_string)
                    .ok_or_else(|| {
                        DeploymentError::Invalid(
                            "avatar_formats entries must be non-empty strings".to_string(),
                        )
                    })
            })
            .collect::<Result<Vec<_>, _>>()?;
        if avatar_formats.is_empty() {
            return Err(DeploymentError::Unconfigured(
                "accepted avatar formats".to_string(),
            ));
        }
        let avatar_max_bytes = positive_u64("avatar_max_bytes", "avatar maximum bytes")?;
        let avatar_max_pixels = positive_u64("avatar_max_pixels", "avatar maximum pixels")?;
        let release_tier = string("release_tier", "release tier")?;

        let seats_value = require("seats", "deployment seat assignments")?;
        let seats_array = seats_value
            .as_array()
            .ok_or_else(|| DeploymentError::Invalid("seats must be an array".to_string()))?;
        if seats_array.is_empty() {
            return Err(DeploymentError::Unconfigured(
                "deployment seat assignments".to_string(),
            ));
        }
        let mut seats = Vec::with_capacity(seats_array.len());
        let mut logical_seen = std::collections::BTreeSet::new();
        let mut system_seen = std::collections::BTreeSet::new();
        for entry in seats_array {
            let seat = entry.as_object().ok_or_else(|| {
                DeploymentError::Invalid("seat assignment must be an object".to_string())
            })?;
            let field = |key: &str| -> Result<&str, DeploymentError> {
                seat.get(key)
                    .and_then(Value::as_str)
                    .filter(|value| !value.is_empty())
                    .ok_or_else(|| DeploymentError::Unconfigured(format!("seat {key}")))
            };
            let logical_seat = field("logical_seat")?.to_string();
            let system_seat = field("system_seat")?.to_string();
            let card_text = field("card")?;
            let card = PathBuf::from(card_text);
            if !card.is_absolute() {
                return Err(DeploymentError::Invalid(format!(
                    "seat card {card_text:?} must be an absolute path"
                )));
            }
            if !logical_seen.insert(logical_seat.clone()) {
                return Err(DeploymentError::Invalid(format!(
                    "duplicate logical_seat {logical_seat}"
                )));
            }
            if !system_seen.insert(system_seat.clone()) {
                return Err(DeploymentError::Invalid(format!(
                    "duplicate system_seat {system_seat}"
                )));
            }
            let vt = match seat.get("vt") {
                None | Some(Value::Null) => None,
                Some(value) => {
                    let vt = value.as_u64().ok_or_else(|| {
                        DeploymentError::Invalid("seat vt must be an integer VT number".to_string())
                    })?;
                    if !(1..=63).contains(&vt) {
                        return Err(DeploymentError::Invalid(
                            "seat vt must be between 1 and 63".to_string(),
                        ));
                    }
                    Some(vt as u32)
                }
            };
            seats.push(DeploymentSeat {
                logical_seat,
                system_seat,
                card,
                vt,
            });
        }

        Ok(DeploymentConfig {
            generation,
            anchor_executable,
            anchor_entry,
            user_session_entry,
            domain_host_executable,
            domain_host_display_min,
            domain_host_display_max,
            domain_host_attach_timeout_ms,
            domain_host_stop_timeout_ms,
            render_worker_executable,
            render_worker_profiles,
            seat_unit_template,
            service_account,
            service_uid,
            greeter_pam_service,
            user_pam_service,
            user_pam_runtime_view,
            greeter_pam_runtime_view,
            greeter_pam_stack_verified,
            channel_path,
            channel_mode,
            systemd_version_min,
            logind_version_min,
            session_start_timeout_ms,
            login_accept_timeout_ms,
            take_control_timeout_ms,
            avatar_authority,
            avatar_formats,
            avatar_max_bytes,
            avatar_max_pixels,
            release_tier,
            seats,
        })
    }

    /// Map a logind SystemSeat to the complete instance name of the installed
    /// static template. The template is the only mapping source; the seat is
    /// escaped with the systemd string rules and must round-trip uniquely.
    pub fn unit_for_system_seat(&self, system_seat: &str) -> Result<String, DeploymentError> {
        let prefix = parse_unit_template(&self.seat_unit_template)?;
        if system_seat.is_empty() || system_seat.contains('\0') {
            return Err(DeploymentError::Invalid(
                "SystemSeat must be a non-empty string without NUL".to_string(),
            ));
        }
        let escaped = systemd_escape_string(system_seat)?;
        if escaped.is_empty()
            || !escaped
                .bytes()
                .all(|byte| is_unit_instance_char(byte) && byte != b'@')
        {
            return Err(DeploymentError::Invalid(format!(
                "escaped SystemSeat {escaped:?} is not a valid unit instance"
            )));
        }
        if systemd_unescape_string(&escaped)? != system_seat {
            return Err(DeploymentError::Invalid(format!(
                "escaped SystemSeat {escaped:?} does not uniquely restore {system_seat:?}"
            )));
        }
        let unit = format!("{prefix}@{escaped}.service");
        if unit.len() > 256 {
            return Err(DeploymentError::Invalid(
                "per-seat unit instance name exceeds 256 bytes".to_string(),
            ));
        }
        Ok(unit)
    }

    /// Name of the installed static `.service` template for this deployment.
    pub fn template_unit_name(&self) -> Result<String, DeploymentError> {
        let prefix = parse_unit_template(&self.seat_unit_template)?;
        Ok(format!("{prefix}@.service"))
    }

    /// Canonicalize the `%N` expansion handed to the narrow bootstrap by the
    /// installed template. `%N` is the full unit name without its `.service`
    /// type suffix, so a bare instance spec is not the same entry contract.
    /// Only that exact expansion whose instance round-trips uniquely through
    /// systemd escaping is accepted and maps to the full unit name.
    pub fn canonical_unit_instance(&self, unit_instance: &str) -> Option<String> {
        let Ok(prefix) = parse_unit_template(&self.seat_unit_template) else {
            return None;
        };
        if unit_instance.ends_with(".service") || unit_instance.len() + ".service".len() > 256 {
            return None;
        }
        let rest = unit_instance.strip_prefix(&format!("{prefix}@"))?;
        if rest.is_empty()
            || !rest
                .bytes()
                .all(|byte| is_unit_instance_char(byte) && byte != b'@')
        {
            return None;
        }
        if systemd_unescape_string(rest).is_err() {
            return None;
        }
        Some(format!("{unit_instance}.service"))
    }

    /// Whether a `%N` expansion belongs to the configured static template and
    /// has a valid, uniquely unescapable instance.
    pub fn unit_instance_is_valid(&self, unit_instance: &str) -> bool {
        self.canonical_unit_instance(unit_instance).is_some()
    }

    pub fn seat_by_logical(&self, logical_seat: &str) -> Option<(u64, &DeploymentSeat)> {
        self.seats
            .iter()
            .enumerate()
            .find(|(_, seat)| seat.logical_seat == logical_seat)
            .map(|(index, seat)| (index as u64 + 1, seat))
    }
}

fn parse_runtime_view_file(value: &Value, label: &str) -> Result<RuntimeViewFile, DeploymentError> {
    let object = value
        .as_object()
        .ok_or_else(|| DeploymentError::Unconfigured(format!("PAM runtime view {label}")))?;
    let path = object
        .get("path")
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
        .ok_or_else(|| DeploymentError::Unconfigured(format!("PAM runtime view {label} path")))?;
    let sha256 = object
        .get("sha256")
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
        .ok_or_else(|| DeploymentError::Unconfigured(format!("PAM runtime view {label} digest")))?;
    let file = RuntimeViewFile::new(path, sha256);
    file.validate_declaration()
        .map_err(DeploymentError::Invalid)?;
    Ok(file)
}

fn parse_runtime_view_list(
    value: &Value,
    label: &str,
) -> Result<Vec<RuntimeViewFile>, DeploymentError> {
    let array = value.as_array().ok_or_else(|| {
        DeploymentError::Invalid(format!("PAM runtime view {label} must be an array"))
    })?;
    array
        .iter()
        .enumerate()
        .map(|(index, entry)| parse_runtime_view_file(entry, &format!("{label}[{index}]")))
        .collect()
}

fn parse_runtime_view(value: &Value) -> Result<PamRuntimeView, DeploymentError> {
    let object = value.as_object().ok_or_else(|| {
        DeploymentError::Invalid("user_pam_runtime_view must be an object".to_string())
    })?;
    let field = |key: &str| -> Result<&Value, DeploymentError> {
        object
            .get(key)
            .ok_or_else(|| DeploymentError::Unconfigured(format!("PAM runtime view {key}")))
    };
    Ok(PamRuntimeView {
        library: parse_runtime_view_file(field("library")?, "library")?,
        service_policy: parse_runtime_view_file(field("service_policy")?, "service_policy")?,
        included_policies: parse_runtime_view_list(
            field("included_policies")?,
            "included_policies",
        )?,
        modules: parse_runtime_view_list(field("modules")?, "modules")?,
    })
}

fn parse_unit_template(template: &str) -> Result<String, DeploymentError> {
    let Some((prefix, rest)) = template.split_once('@') else {
        return Err(DeploymentError::Invalid(
            "seat_unit_template must be a complete <prefix>@%i.service instance pattern"
                .to_string(),
        ));
    };
    if rest.contains('@') {
        return Err(DeploymentError::Invalid(
            "seat_unit_template must contain exactly one template separator".to_string(),
        ));
    }
    match rest {
        "%i.service" | "%s.service" => {}
        _ => {
            return Err(DeploymentError::Invalid(
                "seat_unit_template must end in @%i.service or @%s.service".to_string(),
            ))
        }
    }
    if prefix.is_empty()
        || !prefix
            .bytes()
            .all(|byte| is_unit_prefix_char(byte) && byte != b'@' && byte != b'%')
        || matches!(prefix.as_bytes().first(), Some(b'.' | b'-'))
    {
        return Err(DeploymentError::Invalid(
            "seat_unit_template prefix is not a literal unit prefix".to_string(),
        ));
    }
    Ok(prefix.to_string())
}

fn is_unit_prefix_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b':' | b'_' | b'.' | b'-')
}

fn is_unit_instance_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b':' | b'_' | b'.' | b'-' | b'\\')
}

/// Target-systemd `systemd-escape <string>` (default string mode, no
/// `--path`, `--mangle` or `--unescape`). Kept in one place so the packaged
/// template and the runtime instance mapping cannot drift apart.
pub fn systemd_escape_string(value: &str) -> Result<String, DeploymentError> {
    let mut escaped = String::with_capacity(value.len());
    for (index, byte) in value.as_bytes().iter().copied().enumerate() {
        if byte == b'/' {
            escaped.push('-');
        } else if byte.is_ascii_alphanumeric()
            || matches!(byte, b':' | b'_')
            || (byte == b'.' && index > 0)
        {
            escaped.push(byte as char);
        } else {
            escaped.push_str(&format!("\\x{byte:02x}"));
        }
    }
    Ok(escaped)
}

/// Inverse of [`systemd_escape_string`] matching `systemd-escape --unescape`
/// string mode. Invalid escapes fail instead of producing a guessed seat.
pub fn systemd_unescape_string(value: &str) -> Result<String, DeploymentError> {
    let bytes = value.as_bytes();
    let mut unescaped = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'-' => {
                unescaped.push(b'/');
                index += 1;
            }
            b'\\' => {
                if index + 3 >= bytes.len() || bytes[index + 1] != b'x' {
                    return Err(DeploymentError::Invalid(format!(
                        "invalid systemd escape in {value:?}"
                    )));
                }
                let high = hex_digit(bytes[index + 2]).ok_or_else(|| {
                    DeploymentError::Invalid(format!("invalid systemd escape in {value:?}"))
                })?;
                let low = hex_digit(bytes[index + 3]).ok_or_else(|| {
                    DeploymentError::Invalid(format!("invalid systemd escape in {value:?}"))
                })?;
                unescaped.push((high << 4) | low);
                index += 4;
            }
            byte => {
                unescaped.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8(unescaped).map_err(|_| {
        DeploymentError::Invalid(format!("systemd escape in {value:?} is not valid UTF-8"))
    })
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn valid_json() -> Value {
        let library_digest = "0".repeat(64);
        let policy_digest = "1".repeat(64);
        let module_digest = "2".repeat(64);
        serde_json::json!({
            "generation": "gen-1",
            "anchor_executable": "/usr/libexec/seatloom-session-anchor",
            "anchor_entry": "session-anchor",
            "user_session_entry": "/usr/libexec/luwe-session",
            "domain_host_executable": "/usr/libexec/seatloom-domain-host",
            "domain_host_display_min": 100,
            "domain_host_display_max": 999,
            "domain_host_attach_timeout_ms": 5000,
            "domain_host_stop_timeout_ms": 2000,
            "seat_unit_template": "seatloom-session-anchor@%i.service",
            "service_account": "seatloom",
            "service_uid": 984,
            "greeter_pam_service": "seatloom-greeter",
            "user_pam_service": "seatloom",
            "user_pam_runtime_view": {
                "library": {
                    "path": "/usr/lib/libpam.so.0",
                    "sha256": library_digest
                },
                "service_policy": {
                    "path": "/etc/pam.d/seatloom",
                    "sha256": policy_digest
                },
                "included_policies": [],
                "modules": [
                    {
                        "path": "/usr/lib/security/pam_unix.so",
                        "sha256": module_digest
                    }
                ]
            },
            "greeter_pam_runtime_view": {
                "library": {
                    "path": "/usr/lib/libpam.so.0",
                    "sha256": library_digest
                },
                "service_policy": {
                    "path": "/etc/pam.d/seatloom-greeter",
                    "sha256": policy_digest
                },
                "included_policies": [],
                "modules": [
                    {
                        "path": "/usr/lib/security/pam_systemd.so",
                        "sha256": module_digest
                    }
                ]
            },
            "greeter_pam_stack_verified": true,
            "channel_path": "/run/seatloom/runtime/anchor.sock",
            "channel_mode": 0o600,
            "systemd_version_min": 255,
            "logind_version_min": 255,
            "session_start_timeout_ms": 5000,
            "login_accept_timeout_ms": 1500,
            "take_control_timeout_ms": 1000,
            "avatar_authority": "org.freedesktop.Accounts",
            "avatar_formats": ["png"],
            "avatar_max_bytes": 262144,
            "avatar_max_pixels": 512,
            "release_tier": "managed",
            "seats": [
                {"logical_seat": "left", "system_seat": "seat-a", "card": "/dev/dri/card0"},
                {"logical_seat": "right", "system_seat": "seat-b", "card": "/dev/dri/card1"}
            ]
        })
    }

    fn write_protected(dir: &Path, name: &str, body: &str, mode: u32) -> PathBuf {
        let path = dir.join(name);
        fs::write(&path, body).expect("write config");
        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(mode))
            .expect("chmod");
        path
    }

    fn valid_json_with_generation(generation: &str) -> Value {
        let mut value = valid_json();
        value["generation"] = serde_json::json!(generation);
        value
    }

    #[test]
    fn removed_capability_values_fail_closed_and_are_never_silently_ignored() {
        for (key, bad) in [
            ("vt_allocation", serde_json::json!("exclusive")),
            ("vt_timeout_ms", serde_json::json!(1500)),
            ("pause_timeout_ms", serde_json::json!(1500)),
        ] {
            let mut value = valid_json();
            value[key] = bad;
            let error = DeploymentConfig::parse(&value.to_string())
                .expect_err("a removed capability value must fail closed");
            assert!(
                matches!(error, DeploymentError::Invalid(_)),
                "{key} must be refused as unsupported, got {error:?}"
            );
        }
        for vt in [
            serde_json::json!(0),
            serde_json::json!(64),
            serde_json::json!(-1),
            serde_json::json!("tty1"),
        ] {
            let mut seat_vt = valid_json();
            seat_vt["seats"][0]["vt"] = vt.clone();
            assert!(
                DeploymentConfig::parse(&seat_vt.to_string()).is_err(),
                "seat vt {vt:?} must be rejected"
            );
        }
        let mut seat_vt = valid_json();
        seat_vt["seats"][0]["vt"] = serde_json::json!(2);
        let parsed = DeploymentConfig::parse(&seat_vt.to_string()).expect("declared seat vt");
        assert_eq!(parsed.seats[0].vt, Some(2));
        assert_eq!(parsed.seats[1].vt, None);
        // The retained configuration without those values still loads.
        assert!(DeploymentConfig::parse(&valid_json().to_string()).is_ok());
    }

    #[test]
    fn canonical_instance_accepts_only_the_percent_n_expansion() {
        let config = DeploymentConfig::parse(&valid_json().to_string()).expect("config");
        let expanded = "seatloom-session-anchor@seat\\x2da";
        assert_eq!(
            config.canonical_unit_instance(expanded).as_deref(),
            Some("seatloom-session-anchor@seat\\x2da.service")
        );
        // A bare instance spec or the full `.service` name is not `%N`.
        assert_eq!(config.canonical_unit_instance("seat\\x2da"), None);
        assert_eq!(
            config.canonical_unit_instance("seatloom-session-anchor@seat\\x2da.service"),
            None
        );
    }

    #[test]
    fn valid_protected_config_loads_all_nine_deployment_values() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = write_protected(
            dir.path(),
            "deployment.json",
            &valid_json().to_string(),
            0o400,
        );
        let uid = nix::unistd::Uid::effective().as_raw();
        let config = DeploymentConfig::load_with_owners(&path, &[uid]).expect("config");
        assert_eq!(config.service_uid, 984);
        assert_eq!(config.greeter_pam_service, "seatloom-greeter");
        assert_eq!(
            config.user_session_entry,
            PathBuf::from("/usr/libexec/luwe-session")
        );
        assert_eq!(
            config
                .unit_for_system_seat("seat-a")
                .expect("system seat mapping"),
            "seatloom-session-anchor@seat\\x2da.service"
        );
        assert_eq!(config.seats.len(), 2);
    }

    #[test]
    fn missing_values_fail_closed_as_unconfigured_without_defaults() {
        let keys = [
            "generation",
            "anchor_executable",
            "anchor_entry",
            "user_session_entry",
            "domain_host_executable",
            "domain_host_display_min",
            "domain_host_display_max",
            "domain_host_attach_timeout_ms",
            "domain_host_stop_timeout_ms",
            "seat_unit_template",
            "service_account",
            "service_uid",
            "greeter_pam_service",
            "user_pam_service",
            "user_pam_runtime_view",
            "greeter_pam_runtime_view",
            "greeter_pam_stack_verified",
            "channel_path",
            "channel_mode",
            "systemd_version_min",
            "logind_version_min",
            "session_start_timeout_ms",
            "login_accept_timeout_ms",
            "take_control_timeout_ms",
            "avatar_authority",
            "avatar_formats",
            "avatar_max_bytes",
            "avatar_max_pixels",
            "release_tier",
            "seats",
        ];
        for key in keys {
            let mut value = valid_json();
            value.as_object_mut().unwrap().remove(key);
            let error = DeploymentConfig::parse(&value.to_string())
                .expect_err("missing value must fail closed");
            assert!(
                matches!(error, DeploymentError::Unconfigured(_)),
                "{key} must report unconfigured, got {error:?}"
            );
        }
    }

    #[test]
    fn invalid_or_unprotected_config_is_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let uid = nix::unistd::Uid::effective().as_raw();
        let body = valid_json().to_string();
        let world = write_protected(dir.path(), "world.json", &body, 0o644);
        assert!(DeploymentConfig::load_with_owners(&world, &[uid]).is_err());
        let writeable = write_protected(dir.path(), "group.json", &body, 0o660);
        assert!(DeploymentConfig::load_with_owners(&writeable, &[uid]).is_err());
        let group_read = write_protected(dir.path(), "group-read.json", &body, 0o640);
        assert!(matches!(
            DeploymentConfig::load_with_owners(&group_read, &[uid]),
            Err(DeploymentError::Invalid(_))
        ));
        let missing = dir.path().join("missing.json");
        assert!(matches!(
            DeploymentConfig::load_with_owners(&missing, &[uid]),
            Err(DeploymentError::Unconfigured(_))
        ));
        let link = dir.path().join("link.json");
        std::os::unix::fs::symlink(&world, &link).expect("symlink");
        assert!(DeploymentConfig::load_with_owners(&link, &[uid]).is_err());

        for (key, bad) in [
            ("service_uid", serde_json::json!(0)),
            ("user_session_entry", serde_json::json!("relative/entry")),
            (
                "user_session_entry",
                serde_json::json!("/usr/bin/two words"),
            ),
            (
                "domain_host_executable",
                serde_json::json!("relative/seatloom-domain-host"),
            ),
            ("domain_host_display_min", serde_json::json!(0)),
            ("domain_host_display_max", serde_json::json!(99)),
            ("domain_host_display_max", serde_json::json!(65536)),
            ("domain_host_attach_timeout_ms", serde_json::json!(0)),
            ("domain_host_stop_timeout_ms", serde_json::json!(0)),
            ("login_accept_timeout_ms", serde_json::json!(-1)),
            ("greeter_pam_stack_verified", serde_json::json!(false)),
            ("greeter_pam_service", serde_json::json!("seatloom")),
            (
                "user_pam_runtime_view",
                serde_json::json!({
                    "library": {"path": "relative", "sha256": "0000000000000000000000000000000000000000000000000000000000000000"}
                }),
            ),
            ("channel_mode", serde_json::json!(0o644)),
            (
                "seat_unit_template",
                serde_json::json!("seatloom-session-anchor.service"),
            ),
            (
                "seat_unit_template",
                serde_json::json!("seatloom-session-anchor@%i@%s.service"),
            ),
            (
                "seat_unit_template",
                serde_json::json!("seatloom-session-anchor@%i.socket"),
            ),
            (
                "seat_unit_template",
                serde_json::json!("/usr/lib/systemd/seatloom@%i.service"),
            ),
            (
                "seat_unit_template",
                serde_json::json!("seatloom-session-anchor@%i.service "),
            ),
        ] {
            let mut value = valid_json();
            value[key] = bad;
            assert!(
                DeploymentConfig::parse(&value.to_string()).is_err(),
                "{key} must reject invalid value"
            );
        }
        let mut no_seat_card = valid_json();
        no_seat_card["seats"][0]
            .as_object_mut()
            .unwrap()
            .remove("card");
        assert!(DeploymentConfig::parse(&no_seat_card.to_string()).is_err());
    }

    #[test]
    fn root_verification_trusts_external_owners_not_the_config_declaration() {
        let dir = tempfile::tempdir().expect("tempdir");
        let uid = nix::unistd::Uid::effective().as_raw();
        let mut value = valid_json();
        value["service_uid"] = serde_json::json!(uid);
        let writable = write_protected(dir.path(), "writable.json", &value.to_string(), 0o600);
        assert!(
            DeploymentConfig::load(&writable).is_err(),
            "a running-UID-owned writable config must not be trusted"
        );
        assert!(
            DeploymentConfig::load_for_root_verification(&writable).is_err(),
            "root verification must not adopt a self-declared UID to trust a writable file"
        );
        let read_only = write_protected(dir.path(), "read-only.json", &value.to_string(), 0o400);
        assert!(DeploymentConfig::load_for_root_verification(&read_only).is_ok());
        assert!(
            DeploymentConfig::load_with_owners(&read_only, &[0]).is_err(),
            "the declared service_uid must not expand the externally supplied owner list"
        );
    }

    #[test]
    fn verification_and_read_use_the_same_opened_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let uid = nix::unistd::Uid::effective().as_raw();
        let protected = write_protected(
            dir.path(),
            "deployment.json",
            &valid_json().to_string(),
            0o400,
        );
        assert!(DeploymentConfig::load_with_owners(&protected, &[uid]).is_ok());

        // Owner-read-only is still protected; group read is not.
        let read_only = write_protected(
            dir.path(),
            "read-only.json",
            &valid_json().to_string(),
            0o400,
        );
        assert!(DeploymentConfig::load_with_owners(&read_only, &[uid]).is_ok());

        // Replace the verified path with a symlink to another valid protected
        // file. Opening with O_NOFOLLOW refuses it instead of verifying one
        // file and parsing another.
        let other = write_protected(dir.path(), "other.json", &valid_json().to_string(), 0o400);
        let replaced = dir.path().join("replaced.json");
        std::fs::remove_file(&replaced).ok();
        std::os::unix::fs::symlink(&other, &replaced).expect("symlink");
        assert!(DeploymentConfig::load_with_owners(&replaced, &[uid]).is_err());

        // A swap after the verified fstat must not affect what is parsed:
        // the parser has to keep reading the already opened descriptor.
        let raced = write_protected(
            dir.path(),
            "raced.json",
            &valid_json_with_generation("gen-opened").to_string(),
            0o400,
        );
        let swapped = valid_json_with_generation("gen-reopened").to_string();
        let loaded = DeploymentConfig::load_with_owners_after_verify(&raced, &[uid], || {
            let backup = dir.path().join("raced.backup.json");
            std::fs::rename(&raced, &backup).expect("move verified file aside");
            write_protected(dir.path(), "raced.json", &swapped, 0o400);
        })
        .expect("verified descriptor must still be parsed");
        assert_eq!(
            loaded.generation, "gen-opened",
            "a path swap after fstat must not change the parsed configuration"
        );

        // A directory is refused rather than read.
        assert!(DeploymentConfig::load_with_owners(dir.path(), &[uid]).is_err());
    }

    #[test]
    fn seat_unit_template_maps_system_seat_with_unique_systemd_string_escape() {
        let mut value = valid_json();
        value["seat_unit_template"] = serde_json::json!("seatloom-session-anchor@%s.service");
        let config = DeploymentConfig::parse(&value.to_string()).expect("config");
        assert_eq!(
            config.template_unit_name().expect("template name"),
            "seatloom-session-anchor@.service"
        );
        assert_eq!(
            config.unit_for_system_seat("seat-a").expect("mapping"),
            "seatloom-session-anchor@seat\\x2da.service"
        );
        assert_eq!(
            config.unit_for_system_seat("seat a/b").expect("mapping"),
            "seatloom-session-anchor@seat\\x20a-b.service"
        );
        // A unit instance is always recoverable to the exact original seat;
        // the mapping is not a lossy sanitization.
        for seat in ["seat0", "seat-a", "seat a/b", "seat:a_b.c", "é"] {
            let unit = config.unit_for_system_seat(seat).expect("mapping");
            let instance = unit
                .strip_prefix("seatloom-session-anchor@")
                .and_then(|rest| rest.strip_suffix(".service"))
                .expect("template prefix and suffix");
            assert_eq!(
                systemd_unescape_string(instance).expect("unescape"),
                seat,
                "instance {unit} must uniquely restore {seat}"
            );
        }
        assert!(config.unit_for_system_seat("").is_err());
        assert!(config.unit_for_system_seat("bad\0seat").is_err());

        // The pure implementation must agree with the target systemd tool
        // when it is installed on the test host.
        if let Ok(output) = std::process::Command::new("systemd-escape")
            .arg("seat-a")
            .output()
        {
            if output.status.success() {
                assert_eq!(
                    String::from_utf8_lossy(&output.stdout).trim(),
                    systemd_escape_string("seat-a").expect("escape")
                );
            }
        }
    }
}
