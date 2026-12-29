//! Trusted local configuration records bound to each LogicalSeat (C-71-A2).
//!
//! The trusted configuration management boundary writes one protected record
//! per configured Seat. The record holds the unpredictable, non-reusable
//! `logical_seat_ref`, its own record reference and the two generations:
//! `config_generation` follows accepted configuration content changes, while
//! `binding_generation` follows identity creation, replacement, ownership and
//! permission/integrity metadata changes only. Every read re-verifies that the
//! record still exists, matches the configured Seat, keeps the recorded
//! ownership and permissions and passes its integrity check.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::account_store::{
    ensure_private_directory, random_hex, read_protected, sha256_hex, write_protected_atomic,
};
use crate::deployment::DeploymentConfig;

const RECORD_DOMAIN: &str = "seatloom-trusted-config-record-v1";
const TOMBSTONE_DOMAIN: &str = "seatloom-trusted-config-record-tombstones-v1";
const TOMBSTONE_FILE: &str = ".tombstones";
const MAX_RECORD_BYTES: usize = 64 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeatBinding {
    pub logical_seat: String,
    pub system_seat: String,
    pub record_ref: String,
    pub logical_seat_ref: String,
    pub config_generation: u64,
    pub binding_generation: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct RecordMetadata {
    owner_uid: u32,
    group_gid: u32,
    mode: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct TrustedRecord {
    metadata: RecordMetadata,
    binding: SeatBinding,
    config_digest: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecordTrust {
    pub owner_uid: u32,
    pub group_gid: u32,
    pub dir_mode: u32,
    pub file_mode: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecordSyncOutcome {
    pub created: usize,
    pub updated: usize,
    pub preserved: usize,
    pub removed: usize,
}

fn service_gid(config: &DeploymentConfig) -> u32 {
    nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(config.service_uid))
        .ok()
        .flatten()
        .map(|user| user.gid.as_raw())
        .unwrap_or(config.service_uid)
}

fn write_trust(config: &DeploymentConfig) -> RecordTrust {
    let group_gid = service_gid(config);
    if nix::unistd::Uid::effective().is_root() {
        RecordTrust {
            owner_uid: 0,
            group_gid,
            dir_mode: 0o750,
            file_mode: 0o640,
        }
    } else {
        RecordTrust {
            owner_uid: nix::unistd::Uid::effective().as_raw(),
            group_gid,
            dir_mode: 0o700,
            file_mode: 0o600,
        }
    }
}

/// Reading trust is derived from the records directory itself. A root-owned
/// directory can only have been prepared by the trusted management boundary;
/// a service-owned directory is the non-root install/test layout.
fn read_trust(records_dir: &Path, service_uid: u32) -> Result<RecordTrust, String> {
    let metadata = fs::symlink_metadata(records_dir)
        .map_err(|_| "trusted config records directory is unavailable".to_string())?;
    if !metadata.is_dir() {
        return Err("trusted config records path is not a directory".to_string());
    }
    let mode = metadata.mode() & 0o777;
    let owner = metadata.uid();
    let group = metadata.gid();
    let trust = if owner == 0 {
        RecordTrust {
            owner_uid: 0,
            group_gid: group,
            dir_mode: 0o750,
            file_mode: 0o640,
        }
    } else if owner == service_uid {
        RecordTrust {
            owner_uid: owner,
            group_gid: group,
            dir_mode: 0o700,
            file_mode: 0o600,
        }
    } else {
        return Err("trusted config records directory owner is not trusted".to_string());
    };
    if mode != trust.dir_mode {
        return Err("trusted config records directory permissions are invalid".to_string());
    }
    Ok(trust)
}

fn seat_binding_path(records_dir: &Path, logical_seat: &str, system_seat: &str) -> PathBuf {
    let key = format!("{logical_seat}\0{system_seat}");
    let digest = sha256_hex(key.as_bytes());
    records_dir.join(format!("seat-{}.json", &digest[..32]))
}

fn parse_record(payload: &[u8]) -> Result<TrustedRecord, String> {
    let record: TrustedRecord =
        serde_json::from_slice(payload).map_err(|err| format!("record parse: {err}"))?;
    if record.binding.record_ref.is_empty()
        || record.binding.logical_seat_ref.is_empty()
        || record.binding.logical_seat_ref.len() < 16
        || record.binding.record_ref.len() < 16
        || record.binding.logical_seat.is_empty()
        || record.binding.system_seat.is_empty()
        || record.binding.config_generation == 0
        || record.binding.binding_generation == 0
    {
        return Err("record binding fields are incomplete".to_string());
    }
    Ok(record)
}

fn read_record_file(
    path: &Path,
    trust: Option<RecordTrust>,
) -> Result<Option<TrustedRecord>, String> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.to_string()),
    };
    if !metadata.is_file() {
        return Err("record is not a regular file".to_string());
    }
    let actual = RecordMetadata {
        owner_uid: metadata.uid(),
        group_gid: metadata.gid(),
        mode: metadata.mode() & 0o777,
    };
    let payload = read_protected(path, RECORD_DOMAIN, None, false)?
        .ok_or_else(|| "record disappeared".to_string())?;
    if payload.len() > MAX_RECORD_BYTES {
        return Err("record is too large".to_string());
    }
    let record = parse_record(&payload)?;
    if let Some(trust) = trust {
        if actual
            != (RecordMetadata {
                owner_uid: trust.owner_uid,
                group_gid: trust.group_gid,
                mode: trust.file_mode,
            })
            || record.metadata != actual
        {
            return Err("record ownership or permissions are not trusted".to_string());
        }
    }
    Ok(Some(record))
}

fn load_tombstones(path: &Path) -> BTreeMap<String, u64> {
    let Ok(Some(payload)) = read_protected(path, TOMBSTONE_DOMAIN, None, false) else {
        return BTreeMap::new();
    };
    serde_json::from_slice(&payload).unwrap_or_default()
}

fn save_tombstones(
    records_dir: &Path,
    trust: RecordTrust,
    tombstones: &BTreeMap<String, u64>,
) -> Result<(), String> {
    let path = records_dir.join(TOMBSTONE_FILE);
    let payload = serde_json::to_vec(tombstones).map_err(|err| err.to_string())?;
    write_protected_atomic(&path, TOMBSTONE_DOMAIN, &payload, trust.file_mode)
        .map_err(|err| err.to_string())?;
    apply_trust(&path, trust).map_err(|err| err.to_string())
}

fn apply_trust(path: &Path, trust: RecordTrust) -> std::io::Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(trust.file_mode))?;
    if nix::unistd::Uid::effective().is_root() {
        let _ = nix::unistd::chown(
            path,
            Some(nix::unistd::Uid::from_raw(trust.owner_uid)),
            Some(nix::unistd::Gid::from_raw(trust.group_gid)),
        );
    }
    Ok(())
}

fn ensure_records_dir(records_dir: &Path, trust: RecordTrust) -> Result<(), String> {
    let parent = records_dir
        .parent()
        .ok_or_else(|| "records directory has no parent".to_string())?;
    ensure_private_directory(parent, 0o755)?;
    match fs::symlink_metadata(records_dir) {
        Ok(metadata) if metadata.is_dir() => {}
        Ok(_) => return Err("records path is not a directory".to_string()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir(records_dir).map_err(|err| err.to_string())?;
        }
        Err(err) => return Err(err.to_string()),
    }
    fs::set_permissions(records_dir, fs::Permissions::from_mode(trust.dir_mode))
        .map_err(|err| err.to_string())?;
    if nix::unistd::Uid::effective().is_root() {
        nix::unistd::chown(
            records_dir,
            Some(nix::unistd::Uid::from_raw(trust.owner_uid)),
            Some(nix::unistd::Gid::from_raw(trust.group_gid)),
        )
        .map_err(|err| err.to_string())?;
    }
    Ok(())
}

/// Apply one accepted deployment configuration to the trusted record store.
pub fn sync_config_records(
    config: &DeploymentConfig,
    config_digest: &str,
    state_root: &Path,
) -> Result<RecordSyncOutcome, String> {
    let trust = write_trust(config);
    let records_dir = state_root.join("config-records");
    ensure_records_dir(&records_dir, trust)?;
    let tombstone_path = records_dir.join(TOMBSTONE_FILE);
    let mut tombstones = load_tombstones(&tombstone_path);
    let mut outcome = RecordSyncOutcome::default();
    let configured: Vec<(String, String)> = config
        .seats
        .iter()
        .map(|seat| (seat.logical_seat.clone(), seat.system_seat.clone()))
        .collect();

    let mut existing_paths = Vec::new();
    for entry in fs::read_dir(&records_dir).map_err(|err| err.to_string())? {
        let entry = entry.map_err(|err| err.to_string())?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with('.') || !name.starts_with("seat-") || !name.ends_with(".json") {
            continue;
        }
        existing_paths.push(entry.path());
    }
    for path in &existing_paths {
        let record = read_record_file(path, None).ok().flatten();
        let keep = record.as_ref().is_some_and(|record| {
            configured.iter().any(|(logical, system)| {
                record.binding.logical_seat == *logical && record.binding.system_seat == *system
            })
        });
        if !keep {
            let _ = fs::remove_file(path);
            if let Some(record) = record {
                let slot = tombstones
                    .entry(record.binding.logical_seat.clone())
                    .or_insert(0);
                *slot = (*slot).max(record.binding.binding_generation);
            }
            outcome.removed += 1;
        }
    }

    for (logical_seat, system_seat) in &configured {
        let path = seat_binding_path(&records_dir, logical_seat, system_seat);
        let trusted = read_record_file(&path, Some(trust));
        let existing = match trusted {
            Ok(record) => record.filter(|record| {
                record.binding.logical_seat == *logical_seat
                    && record.binding.system_seat == *system_seat
            }),
            Err(_) => {
                // An untrusted ownership/permission or integrity change is a
                // record replacement: keep the binding identity but bump its
                // binding generation so older projections and clears go stale.
                let recovered = read_record_file(&path, None).ok().flatten();
                match recovered {
                    Some(mut record)
                        if record.binding.logical_seat == *logical_seat
                            && record.binding.system_seat == *system_seat =>
                    {
                        record.metadata = RecordMetadata {
                            owner_uid: trust.owner_uid,
                            group_gid: trust.group_gid,
                            mode: trust.file_mode,
                        };
                        if record.config_digest != config_digest {
                            record.config_digest = config_digest.to_string();
                            record.binding.config_generation =
                                record.binding.config_generation.saturating_add(1);
                        }
                        record.binding.binding_generation =
                            record.binding.binding_generation.saturating_add(1);
                        let payload = serde_json::to_vec(&record).map_err(|err| err.to_string())?;
                        write_protected_atomic(&path, RECORD_DOMAIN, &payload, trust.file_mode)
                            .map_err(|err| err.to_string())?;
                        apply_trust(&path, trust).map_err(|err| err.to_string())?;
                        outcome.updated += 1;
                        continue;
                    }
                    _ => {
                        let _ = fs::remove_file(&path);
                        let slot = tombstones.entry(logical_seat.clone()).or_insert(0);
                        *slot = (*slot).max(1);
                        None
                    }
                }
            }
        };
        let existed = existing.is_some();
        let metadata = RecordMetadata {
            owner_uid: trust.owner_uid,
            group_gid: trust.group_gid,
            mode: trust.file_mode,
        };
        let (record, changed) = match existing {
            Some(mut record) => {
                let mut changed = false;
                if record.config_digest != config_digest {
                    record.config_digest = config_digest.to_string();
                    record.binding.config_generation =
                        record.binding.config_generation.saturating_add(1);
                    changed = true;
                }
                if record.metadata != metadata {
                    record.metadata = metadata;
                    record.binding.binding_generation =
                        record.binding.binding_generation.saturating_add(1);
                    changed = true;
                }
                (record, changed)
            }
            None => {
                let previous = tombstones.get(logical_seat).copied().unwrap_or(0);
                let record = TrustedRecord {
                    metadata,
                    binding: SeatBinding {
                        logical_seat: logical_seat.clone(),
                        system_seat: system_seat.clone(),
                        record_ref: random_hex(16)?,
                        logical_seat_ref: random_hex(16)?,
                        config_generation: 1,
                        binding_generation: previous.saturating_add(1).max(1),
                    },
                    config_digest: config_digest.to_string(),
                };
                (record, true)
            }
        };
        if changed {
            let payload = serde_json::to_vec(&record).map_err(|err| err.to_string())?;
            write_protected_atomic(&path, RECORD_DOMAIN, &payload, trust.file_mode)
                .map_err(|err| err.to_string())?;
            apply_trust(&path, trust).map_err(|err| err.to_string())?;
            if existed {
                outcome.updated += 1;
            } else {
                outcome.created += 1;
            }
        } else {
            outcome.preserved += 1;
        }
    }
    save_tombstones(&records_dir, trust, &tombstones)?;
    Ok(outcome)
}

/// Read and verify the binding belonging to one configured Seat.
pub fn read_seat_binding(
    state_root: &Path,
    logical_seat: &str,
    system_seat: &str,
    service_uid: u32,
) -> Result<SeatBinding, String> {
    let records_dir = state_root.join("config-records");
    let trust = read_trust(&records_dir, service_uid)?;
    let path = seat_binding_path(&records_dir, logical_seat, system_seat);
    let record = read_record_file(&path, Some(trust))?
        .ok_or_else(|| "trusted config record is missing".to_string())?;
    if record.binding.logical_seat != logical_seat || record.binding.system_seat != system_seat {
        return Err("trusted config record belongs to another Seat".to_string());
    }
    Ok(record.binding)
}

/// Resolve the persistent state root for a protected deployment config.
pub fn state_root_for_config(config_path: &Path) -> PathBuf {
    if let Some(root) = std::env::var_os("SEATLOOM_STATE_ROOT") {
        return PathBuf::from(root);
    }
    if let Some(text) = config_path.to_str() {
        if text == "/etc/seatloom/deployment.json" {
            return PathBuf::from("/var/lib/seatloom");
        }
        if let Some(prefix) = text.strip_suffix("/etc/seatloom/deployment.json") {
            let prefix = if prefix.is_empty() { "/" } else { prefix };
            return PathBuf::from(prefix).join("var/lib/seatloom");
        }
    }
    config_path
        .parent()
        .unwrap_or_else(|| Path::new("/"))
        .join("seatloom-state")
}

/// Sync records for a deployment config file at `config_path`.
pub fn sync_config_records_for_path(
    config_path: &Path,
    state_root: &Path,
) -> Result<RecordSyncOutcome, String> {
    let body = fs::read(config_path).map_err(|err| format!("read config: {err}"))?;
    let digest = sha256_hex(&body);
    let config = DeploymentConfig::load(config_path).map_err(|err| err.to_string())?;
    sync_config_records(&config, &digest, state_root)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account_store::random_hex;
    use std::os::unix::fs::PermissionsExt;

    fn config(seats: &[(&str, &str)], service_uid: u32) -> DeploymentConfig {
        let value = serde_json::json!({
            "generation": "gen-1",
            "anchor_executable": "/usr/local/bin/seatloomd",
            "anchor_entry": "session-bootstrap",
            "user_session_entry": "/usr/libexec/luwe-session",
            "domain_host_executable": "/usr/libexec/seatloom-domain-host",
            "domain_host_display_min": 100,
            "domain_host_display_max": 999,
            "domain_host_attach_timeout_ms": 5000,
            "domain_host_stop_timeout_ms": 2000,
            "seat_unit_template": "seatloom-session-anchor@%i.service",
            "service_account": "seatloom",
            "service_uid": service_uid,
            "greeter_pam_service": "seatloom-greeter",
            "user_pam_service": "seatloom",
            "user_pam_runtime_view": {
                "library": {"path": "/usr/lib/libpam.so.0", "sha256": "0000000000000000000000000000000000000000000000000000000000000000"},
                "service_policy": {"path": "/etc/pam.d/seatloom", "sha256": "1111111111111111111111111111111111111111111111111111111111111111"},
                "included_policies": [],
                "modules": [
                    {"path": "/usr/lib/security/pam_unix.so", "sha256": "2222222222222222222222222222222222222222222222222222222222222222"}
                ]
            },
            "greeter_pam_runtime_view": {
                "library": {"path": "/usr/lib/libpam.so.0", "sha256": "0000000000000000000000000000000000000000000000000000000000000000"},
                "service_policy": {"path": "/etc/pam.d/seatloom-greeter", "sha256": "1111111111111111111111111111111111111111111111111111111111111111"},
                "included_policies": [],
                "modules": [
                    {"path": "/usr/lib/security/pam_systemd.so", "sha256": "2222222222222222222222222222222222222222222222222222222222222222"}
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
            "seats": seats.iter().map(|(logical, system)| serde_json::json!({
                "logical_seat": logical,
                "system_seat": system,
                "card": "/dev/dri/card0"
            })).collect::<Vec<_>>()
        });
        DeploymentConfig::parse(&value.to_string()).expect("deployment config")
    }

    fn temp_root(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "seatloom-config-records-{name}-{}",
            random_hex(6).expect("nonce")
        ));
        fs::create_dir_all(&root).expect("temp root");
        root
    }

    fn service_uid() -> u32 {
        nix::unistd::Uid::effective().as_raw()
    }

    #[test]
    fn trusted_records_preserve_identity_and_bump_only_matching_generation() {
        let root = temp_root("generations");
        let uid = service_uid();
        let two = config(&[("left", "seat0"), ("right", "seat1")], uid);
        let created = sync_config_records(&two, "digest-1", &root).expect("sync");
        assert_eq!(created.created, 2);
        let left = read_seat_binding(&root, "left", "seat0", uid).expect("left binding");
        let right = read_seat_binding(&root, "right", "seat1", uid).expect("right binding");
        assert_ne!(left.logical_seat_ref, right.logical_seat_ref);
        assert_ne!(left.record_ref, right.record_ref);
        assert_eq!((left.config_generation, left.binding_generation), (1, 1));

        let preserved = sync_config_records(&two, "digest-1", &root).expect("preserve");
        assert_eq!(preserved.preserved, 2);
        assert_eq!(
            read_seat_binding(&root, "left", "seat0", uid).expect("left"),
            left
        );

        let content_update = sync_config_records(&two, "digest-2", &root).expect("content");
        assert_eq!(content_update.updated, 2);
        let updated = read_seat_binding(&root, "left", "seat0", uid).expect("left");
        assert_eq!(updated.logical_seat_ref, left.logical_seat_ref);
        assert_eq!(updated.config_generation, 2);
        assert_eq!(updated.binding_generation, 1);

        let records_dir = root.join("config-records");
        for entry in fs::read_dir(&records_dir).expect("records") {
            let entry = entry.expect("entry");
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with("seat-") && name.ends_with(".json") {
                fs::set_permissions(entry.path(), fs::Permissions::from_mode(0o604))
                    .expect("tamper mode");
            }
        }
        assert!(read_seat_binding(&root, "left", "seat0", uid).is_err());
        let metadata_update = sync_config_records(&two, "digest-2", &root).expect("metadata");
        assert_eq!(metadata_update.updated, 2);
        let repaired = read_seat_binding(&root, "left", "seat0", uid).expect("repaired");
        assert_eq!(repaired.logical_seat_ref, left.logical_seat_ref);
        assert_eq!(repaired.config_generation, 2);
        assert_eq!(repaired.binding_generation, 2);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn deleting_and_recreating_a_seat_issues_a_new_non_reusable_identity() {
        let root = temp_root("recreate");
        let uid = service_uid();
        let two = config(&[("left", "seat0"), ("right", "seat1")], uid);
        sync_config_records(&two, "digest-1", &root).expect("sync");
        let original = read_seat_binding(&root, "right", "seat1", uid).expect("right");
        let one = config(&[("left", "seat0")], uid);
        let removed = sync_config_records(&one, "digest-2", &root).expect("remove");
        assert_eq!(removed.removed, 1);
        assert!(read_seat_binding(&root, "right", "seat1", uid).is_err());
        let recreated = sync_config_records(&two, "digest-3", &root).expect("recreate");
        assert_eq!(recreated.created, 1);
        let fresh = read_seat_binding(&root, "right", "seat1", uid).expect("fresh");
        assert_ne!(fresh.logical_seat_ref, original.logical_seat_ref);
        assert_ne!(fresh.record_ref, original.record_ref);
        assert!(fresh.binding_generation > original.binding_generation);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn binding_reads_reject_an_untrusted_service_uid() {
        let root = temp_root("untrusted");
        let uid = service_uid();
        let one = config(&[("left", "seat0")], uid);
        sync_config_records(&one, "digest-1", &root).expect("sync");
        assert!(read_seat_binding(&root, "left", "seat0", uid.wrapping_add(1234)).is_err());
        let _ = fs::remove_dir_all(root);
    }
}
