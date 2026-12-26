//! Release-designated empty-seat rescue proofs.
//!
//! C-R6-P only treats a unit instance with no final trusted record as an empty
//! initial state when the current authorities prove there is no old unit, job,
//! Session, control client, open device/copy or scanout. This module is the
//! independent rescue entry that reads those facts, writes the bounded proof
//! atomically and reads it back. `seatloomd` consumes the proof once for the
//! exact configured instance and never reuses it for a later start.

use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use nix::fcntl::{openat, renameat, OFlag};
use nix::sys::stat::{fstat, Mode, SFlag};
use nix::unistd::{fsync, unlinkat, UnlinkatFlags};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use seatloom_core::{probe_scanout_state, ScanoutObservation};

use crate::anchor::{
    read_kernel_boot_id, resolve_service_account, LiveUnitInstance, SystemdDbusClient,
    SystemdManager, TrustedStartupStore,
};
use crate::deployment::{DeploymentConfig, DeploymentSeat};
use crate::logind::LogindClient;
use crate::managed::collect_unit_live_state;
use crate::managed_session::DeviceNode;

pub const RESCUE_DIR: &str = "/run/seatloom/rescue";
pub const RESCUE_CONSUMED_DIR: &str = "/run/seatloom/rescue-consumed";
const RESCUE_PROOF_VERSION: u32 = 3;
const RESCUE_PROOF_MAGIC: &str = "seatloom-empty-initial-rescue-v3\n";
const RESCUE_CONSUMED_MAGIC: &str = "seatloom-empty-initial-rescue-consumed-v1\n";
const RESCUE_NONCE_HEX_LEN: usize = 32;
const MAX_RESCUE_PROOF_BYTES: usize = 64 * 1024;
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RescueError {
    #[error("rescue proof I/O: {0}")]
    Io(String),
    #[error("rescue proof invalid: {0}")]
    Invalid(String),
    #[error("rescue proof untrusted: {0}")]
    Untrusted(String),
}

fn io_error(context: &str, err: impl std::fmt::Display) -> RescueError {
    RescueError::Io(format!("{context}: {err}"))
}

/// Bound proof that one configured unit instance has no old startup
/// obligations on the current kernel boot.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EmptyInitialStateProof {
    pub version: u32,
    pub nonce: String,
    pub boot_id: String,
    pub unit_instance: String,
    pub template_unit: String,
    pub logical_seat: String,
    pub system_seat: String,
    pub service_uid: u32,
    pub config_generation: String,
    pub card: PathBuf,
    pub card_rdev: u64,
    pub systemd_owner: String,
    pub logind_owner: String,
    pub logind_bus_id: String,
    pub control_request_absent: bool,
    pub device_shares_settled: bool,
    pub copies_settled: bool,
    pub scanout_stopped: bool,
    pub readback: String,
}

impl EmptyInitialStateProof {
    pub fn validate(&self) -> Result<(), RescueError> {
        if self.version != RESCUE_PROOF_VERSION {
            return Err(RescueError::Invalid(format!(
                "unsupported rescue proof version {}",
                self.version
            )));
        }
        if self.nonce.len() != RESCUE_NONCE_HEX_LEN
            || !self.nonce.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(RescueError::Invalid(
                "rescue proof nonce must be 32 hexadecimal characters".to_string(),
            ));
        }
        if self.boot_id.is_empty()
            || self.unit_instance.is_empty()
            || self.template_unit.is_empty()
            || self.logical_seat.is_empty()
            || self.system_seat.is_empty()
            || self.service_uid == 0
            || self.config_generation.is_empty()
            || !self.card.is_absolute()
            || self.card_rdev == 0
            || self.systemd_owner.is_empty()
            || self.logind_owner.is_empty()
            || self.logind_bus_id.is_empty()
            || self.readback.trim().is_empty()
        {
            return Err(RescueError::Invalid(
                "rescue proof is missing required binding or readback".to_string(),
            ));
        }
        validate_unit_instance(&self.unit_instance)?;
        Ok(())
    }

    /// Only an all-true obligation set for a stopped scanout can fill the
    /// production obligations that have no other readback source.
    pub fn covers_missing_obligations(&self) -> bool {
        self.validate().is_ok()
            && self.control_request_absent
            && self.device_shares_settled
            && self.copies_settled
            && self.scanout_stopped
    }

    pub fn matches(&self, binding: &EmptyInitialStateBinding<'_>) -> bool {
        self.validate().is_ok()
            && self.covers_missing_obligations()
            && self.boot_id == binding.boot_id
            && self.unit_instance == binding.unit_instance
            && self.template_unit == binding.template_unit
            && self.logical_seat == binding.logical_seat
            && self.system_seat == binding.system_seat
            && self.service_uid == binding.service_uid
            && self.config_generation == binding.config_generation
            && self.card == binding.card
            && self.card_rdev == binding.card_rdev
            && self.systemd_owner == binding.systemd_owner
            && self.logind_owner == binding.logind_owner
            && self.logind_bus_id == binding.logind_bus_id
            && self.scanout_stopped
    }
}

#[derive(Debug, Clone, Copy)]
pub struct EmptyInitialStateBinding<'a> {
    pub boot_id: &'a str,
    pub unit_instance: &'a str,
    pub template_unit: &'a str,
    pub logical_seat: &'a str,
    pub system_seat: &'a str,
    pub service_uid: u32,
    pub config_generation: &'a str,
    pub card: &'a Path,
    pub card_rdev: u64,
    pub systemd_owner: &'a str,
    pub logind_owner: &'a str,
    pub logind_bus_id: &'a str,
}

fn validate_unit_instance(unit_instance: &str) -> Result<(), RescueError> {
    if unit_instance.is_empty()
        || unit_instance.starts_with('.')
        || unit_instance.contains('/')
        || unit_instance.contains('\0')
        || !unit_instance.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'@' | b'.' | b'-' | b'_' | b':' | b'\\')
        })
    {
        return Err(RescueError::Invalid(
            "rescue proof unit instance is not a safe file key".to_string(),
        ));
    }
    Ok(())
}

/// Verified root-owned rescue proof directory and atomic proof I/O.
pub struct EmptyInitialStateProofStore {
    dir: PathBuf,
    dir_fd: OwnedFd,
    dir_dev: u64,
    dir_ino: u64,
    owner: u32,
    boot_id: String,
}

impl EmptyInitialStateProofStore {
    pub fn open_production() -> Result<Self, RescueError> {
        let boot_id = read_kernel_boot_id().map_err(|err| RescueError::Io(err.to_string()))?;
        Self::open_verified(Path::new(RESCUE_DIR), 0, &boot_id)
    }

    pub fn open_verified(dir: &Path, owner: u32, boot_id: &str) -> Result<Self, RescueError> {
        if boot_id.is_empty() {
            return Err(RescueError::Invalid(
                "rescue proof boot ID must not be empty".to_string(),
            ));
        }
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_DIRECTORY | nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC)
            .open(dir)
            .map_err(|err| io_error("open rescue directory", err))?;
        let stat =
            fstat(file.as_raw_fd()).map_err(|err| io_error("fstat rescue directory", err))?;
        verify_dir_stat(&stat, owner)?;
        let lstat = std::fs::symlink_metadata(dir)
            .map_err(|err| io_error("lstat rescue directory", err))?;
        if lstat.file_type().is_symlink()
            || lstat.dev() != stat.st_dev
            || lstat.ino() != stat.st_ino
        {
            return Err(RescueError::Untrusted(
                "rescue directory path was replaced or is a symlink".to_string(),
            ));
        }
        let dir_fd = unsafe { OwnedFd::from_raw_fd(file.into_raw_fd()) };
        Ok(Self {
            dir: dir.to_path_buf(),
            dir_fd,
            dir_dev: stat.st_dev,
            dir_ino: stat.st_ino,
            owner,
            boot_id: boot_id.to_string(),
        })
    }

    pub fn directory(&self) -> &Path {
        &self.dir
    }

    pub fn boot_id(&self) -> &str {
        &self.boot_id
    }

    fn verify_directory(&self) -> Result<(), RescueError> {
        let stat = fstat(self.dir_fd.as_raw_fd())
            .map_err(|err| io_error("fstat rescue directory", err))?;
        verify_dir_stat(&stat, self.owner)?;
        let lstat = std::fs::symlink_metadata(&self.dir)
            .map_err(|err| io_error("lstat rescue directory", err))?;
        if lstat.file_type().is_symlink()
            || lstat.dev() != self.dir_dev
            || lstat.ino() != self.dir_ino
        {
            return Err(RescueError::Untrusted(
                "rescue directory path was replaced".to_string(),
            ));
        }
        Ok(())
    }

    fn proof_name(unit_instance: &str) -> Result<String, RescueError> {
        validate_unit_instance(unit_instance)?;
        Ok(format!("{unit_instance}.json"))
    }

    fn read_bytes(&self, name: &str) -> Result<Option<Vec<u8>>, RescueError> {
        let raw = match openat(
            Some(self.dir_fd.as_raw_fd()),
            name,
            OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::empty(),
        ) {
            Ok(raw) => raw,
            Err(nix::errno::Errno::ENOENT) => return Ok(None),
            Err(err) => return Err(io_error("open rescue proof", err)),
        };
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let stat = fstat(fd.as_raw_fd()).map_err(|err| io_error("fstat rescue proof", err))?;
        verify_proof_stat(&stat, self.owner)?;
        if stat.st_size as usize > MAX_RESCUE_PROOF_BYTES {
            return Err(RescueError::Untrusted(
                "rescue proof is larger than the allowed bound".to_string(),
            ));
        }
        let mut file = std::fs::File::from(fd);
        let mut body = Vec::new();
        file.read_to_end(&mut body)
            .map_err(|err| io_error("read rescue proof", err))?;
        if body.len() > MAX_RESCUE_PROOF_BYTES {
            return Err(RescueError::Untrusted(
                "rescue proof grew past the allowed bound".to_string(),
            ));
        }
        Ok(Some(body))
    }

    fn parse_proof(&self, body: &[u8]) -> Result<EmptyInitialStateProof, RescueError> {
        let Some(rest) = body.strip_prefix(RESCUE_PROOF_MAGIC.as_bytes()) else {
            return Err(RescueError::Untrusted(
                "rescue proof magic is unknown".to_string(),
            ));
        };
        let Some(newline) = rest.iter().position(|byte| *byte == b'\n') else {
            return Err(RescueError::Untrusted(
                "rescue proof digest header is truncated".to_string(),
            ));
        };
        let digest_text = std::str::from_utf8(&rest[..newline])
            .map_err(|_| RescueError::Untrusted("rescue proof digest is not UTF-8".to_string()))?;
        if digest_text.len() != 64 || !digest_text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(RescueError::Untrusted(
                "rescue proof digest is not SHA-256 hex".to_string(),
            ));
        }
        let payload = &rest[newline + 1..];
        let actual = hex_encode(&Sha256::digest(payload));
        if !actual.eq_ignore_ascii_case(digest_text) {
            return Err(RescueError::Untrusted(
                "rescue proof SHA-256 digest mismatch".to_string(),
            ));
        }
        let proof: EmptyInitialStateProof = serde_json::from_slice(payload)
            .map_err(|err| RescueError::Invalid(format!("parse rescue proof: {err}")))?;
        proof.validate()?;
        if proof.boot_id != self.boot_id {
            return Err(RescueError::Untrusted(
                "rescue proof boot ID does not match the current boot".to_string(),
            ));
        }
        Ok(proof)
    }

    pub fn read(&self, unit_instance: &str) -> Result<Option<EmptyInitialStateProof>, RescueError> {
        self.verify_directory()?;
        let name = Self::proof_name(unit_instance)?;
        let Some(body) = self.read_bytes(&name)? else {
            return Ok(None);
        };
        let proof = self.parse_proof(&body)?;
        if proof.unit_instance != unit_instance {
            return Err(RescueError::Untrusted(
                "rescue proof unit instance does not match its file".to_string(),
            ));
        }
        Ok(Some(proof))
    }

    pub fn write_and_read_back(
        &self,
        proof: &EmptyInitialStateProof,
    ) -> Result<EmptyInitialStateProof, RescueError> {
        self.verify_directory()?;
        proof.validate()?;
        if proof.boot_id != self.boot_id {
            return Err(RescueError::Invalid(
                "rescue proof boot ID does not match the current boot".to_string(),
            ));
        }
        let name = Self::proof_name(&proof.unit_instance)?;
        let payload = serde_json::to_vec(proof)
            .map_err(|err| RescueError::Invalid(format!("encode rescue proof: {err}")))?;
        let digest = hex_encode(&Sha256::digest(&payload));
        let mut body =
            Vec::with_capacity(RESCUE_PROOF_MAGIC.len() + digest.len() + 1 + payload.len());
        body.extend_from_slice(RESCUE_PROOF_MAGIC.as_bytes());
        body.extend_from_slice(digest.as_bytes());
        body.push(b'\n');
        body.extend_from_slice(&payload);
        if body.len() > MAX_RESCUE_PROOF_BYTES {
            return Err(RescueError::Invalid(
                "rescue proof exceeds the allowed size".to_string(),
            ));
        }

        let temp_name = format!(
            ".tmp-rescue-{}-{}-{}",
            std::process::id(),
            TEMP_COUNTER.fetch_add(1, Ordering::SeqCst),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        );
        let raw = openat(
            Some(self.dir_fd.as_raw_fd()),
            temp_name.as_str(),
            OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::from_bits_truncate(0o644),
        )
        .map_err(|err| io_error("create temporary rescue proof", err))?;
        let temp_fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let cleanup = |temp_fd: OwnedFd| {
            drop(temp_fd);
            let _ = unlinkat(
                Some(self.dir_fd.as_raw_fd()),
                temp_name.as_str(),
                UnlinkatFlags::NoRemoveDir,
            );
        };
        let stat = fstat(temp_fd.as_raw_fd())
            .map_err(|err| io_error("fstat temporary rescue proof", err))?;
        if let Err(err) = verify_proof_stat(&stat, self.owner) {
            cleanup(temp_fd);
            return Err(err);
        }
        let mut file = std::fs::File::from(temp_fd);
        if let Err(err) = file
            .write_all(&body)
            .and_then(|_| file.set_permissions(std::fs::Permissions::from_mode(0o644)))
            .and_then(|_| file.sync_all())
        {
            let fd = file.into();
            cleanup(fd);
            return Err(io_error("write temporary rescue proof", err));
        }
        drop(file);
        if let Err(err) = renameat(
            Some(self.dir_fd.as_raw_fd()),
            temp_name.as_str(),
            Some(self.dir_fd.as_raw_fd()),
            name.as_str(),
        ) {
            let _ = unlinkat(
                Some(self.dir_fd.as_raw_fd()),
                temp_name.as_str(),
                UnlinkatFlags::NoRemoveDir,
            );
            return Err(io_error("replace rescue proof", err));
        }
        fsync(self.dir_fd.as_raw_fd())
            .map_err(|err| io_error("sync rescue proof directory", err))?;
        let read_back = self
            .read(&proof.unit_instance)?
            .ok_or_else(|| RescueError::Untrusted("written rescue proof is missing".to_string()))?;
        if &read_back != proof {
            return Err(RescueError::Untrusted(
                "read-back rescue proof differs from the written proof".to_string(),
            ));
        }
        Ok(read_back)
    }

    pub fn remove(&self, unit_instance: &str) -> Result<bool, RescueError> {
        self.verify_directory()?;
        let name = Self::proof_name(unit_instance)?;
        match unlinkat(
            Some(self.dir_fd.as_raw_fd()),
            name.as_str(),
            UnlinkatFlags::NoRemoveDir,
        ) {
            Ok(()) => {
                fsync(self.dir_fd.as_raw_fd())
                    .map_err(|err| io_error("sync rescue proof directory", err))?;
                Ok(true)
            }
            Err(nix::errno::Errno::ENOENT) => Ok(false),
            Err(err) => Err(io_error("remove rescue proof", err)),
        }
    }

    pub fn read_matching(
        &self,
        binding: &EmptyInitialStateBinding<'_>,
    ) -> Result<Option<EmptyInitialStateProof>, RescueError> {
        let Some(proof) = self.read(binding.unit_instance)? else {
            return Ok(None);
        };
        if !proof.matches(binding) {
            return Err(RescueError::Invalid(
                "rescue proof does not bind to the current boot, unit instance, generation, seat, service UID and card".to_string(),
            ));
        }
        Ok(Some(proof))
    }

    /// Read a proof for the exact instance and record its one-time consumption
    /// in the service-owned ledger. The root proof file stays immutable; the
    /// ledger marker is bound to the proof nonce so a later start on the same
    /// boot cannot reuse it.
    pub fn take_matching(
        &self,
        consumption: &RescueConsumptionStore,
        binding: &EmptyInitialStateBinding<'_>,
    ) -> Result<Option<EmptyInitialStateProof>, RescueError> {
        let Some(proof) = self.read_matching(binding)? else {
            return Ok(None);
        };
        if !consumption.consume(&proof)? {
            return Ok(None);
        }
        Ok(Some(proof))
    }
}

/// Service-owned one-time consumption ledger for rescue proofs. The root
/// proof directory stays read-only to the daemon, so consumption is recorded
/// as an exclusive marker keyed by the proof nonce.
pub struct RescueConsumptionStore {
    dir: PathBuf,
    dir_fd: OwnedFd,
    dir_dev: u64,
    dir_ino: u64,
    owner: u32,
    boot_id: String,
}

impl RescueConsumptionStore {
    pub fn open_production(owner: u32) -> Result<Self, RescueError> {
        let boot_id = read_kernel_boot_id().map_err(|err| RescueError::Io(err.to_string()))?;
        Self::open_verified(Path::new(RESCUE_CONSUMED_DIR), owner, &boot_id)
    }

    pub fn open_verified(dir: &Path, owner: u32, boot_id: &str) -> Result<Self, RescueError> {
        if boot_id.is_empty() {
            return Err(RescueError::Invalid(
                "rescue consumption boot ID must not be empty".to_string(),
            ));
        }
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_DIRECTORY | nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC)
            .open(dir)
            .map_err(|err| io_error("open rescue consumption directory", err))?;
        let stat = fstat(file.as_raw_fd())
            .map_err(|err| io_error("fstat rescue consumption directory", err))?;
        verify_private_dir_stat(&stat, owner)?;
        let lstat = std::fs::symlink_metadata(dir)
            .map_err(|err| io_error("lstat rescue consumption directory", err))?;
        if lstat.file_type().is_symlink()
            || lstat.dev() != stat.st_dev
            || lstat.ino() != stat.st_ino
        {
            return Err(RescueError::Untrusted(
                "rescue consumption directory path was replaced or is a symlink".to_string(),
            ));
        }
        let dir_fd = unsafe { OwnedFd::from_raw_fd(file.into_raw_fd()) };
        Ok(Self {
            dir: dir.to_path_buf(),
            dir_fd,
            dir_dev: stat.st_dev,
            dir_ino: stat.st_ino,
            owner,
            boot_id: boot_id.to_string(),
        })
    }

    pub fn directory(&self) -> &Path {
        &self.dir
    }

    fn verify_directory(&self) -> Result<(), RescueError> {
        let stat = fstat(self.dir_fd.as_raw_fd())
            .map_err(|err| io_error("fstat rescue consumption directory", err))?;
        verify_private_dir_stat(&stat, self.owner)?;
        let lstat = std::fs::symlink_metadata(&self.dir)
            .map_err(|err| io_error("lstat rescue consumption directory", err))?;
        if lstat.file_type().is_symlink()
            || lstat.dev() != self.dir_dev
            || lstat.ino() != self.dir_ino
        {
            return Err(RescueError::Untrusted(
                "rescue consumption directory path was replaced".to_string(),
            ));
        }
        Ok(())
    }

    fn marker_name(nonce: &str) -> Result<String, RescueError> {
        if nonce.len() != RESCUE_NONCE_HEX_LEN
            || !nonce.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(RescueError::Invalid(
                "rescue proof nonce must be 32 hexadecimal characters".to_string(),
            ));
        }
        Ok(format!("{nonce}.consumed"))
    }

    fn parse_marker(body: &[u8]) -> Result<EmptyInitialStateProof, RescueError> {
        let Some(rest) = body.strip_prefix(RESCUE_CONSUMED_MAGIC.as_bytes()) else {
            return Err(RescueError::Untrusted(
                "rescue consumption marker magic is unknown".to_string(),
            ));
        };
        let Some(newline) = rest.iter().position(|byte| *byte == b'\n') else {
            return Err(RescueError::Untrusted(
                "rescue consumption marker digest header is truncated".to_string(),
            ));
        };
        let digest_text = std::str::from_utf8(&rest[..newline]).map_err(|_| {
            RescueError::Untrusted("rescue consumption marker digest is not UTF-8".to_string())
        })?;
        if digest_text.len() != 64 || !digest_text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(RescueError::Untrusted(
                "rescue consumption marker digest is not SHA-256 hex".to_string(),
            ));
        }
        let payload = &rest[newline + 1..];
        let actual = hex_encode(&Sha256::digest(payload));
        if !actual.eq_ignore_ascii_case(digest_text) {
            return Err(RescueError::Untrusted(
                "rescue consumption marker SHA-256 digest mismatch".to_string(),
            ));
        }
        let proof: EmptyInitialStateProof = serde_json::from_slice(payload).map_err(|err| {
            RescueError::Invalid(format!("parse rescue consumption marker: {err}"))
        })?;
        proof.validate()?;
        Ok(proof)
    }

    fn read_marker_fd(&self, fd: OwnedFd) -> Result<EmptyInitialStateProof, RescueError> {
        let stat = fstat(fd.as_raw_fd())
            .map_err(|err| io_error("fstat rescue consumption marker", err))?;
        verify_private_file_stat(&stat, self.owner)?;
        if stat.st_size as usize > MAX_RESCUE_PROOF_BYTES {
            return Err(RescueError::Untrusted(
                "rescue consumption marker is larger than the allowed bound".to_string(),
            ));
        }
        let mut file = std::fs::File::from(fd);
        let mut body = Vec::new();
        file.read_to_end(&mut body)
            .map_err(|err| io_error("read rescue consumption marker", err))?;
        if body.len() > MAX_RESCUE_PROOF_BYTES {
            return Err(RescueError::Untrusted(
                "rescue consumption marker grew past the allowed bound".to_string(),
            ));
        }
        let proof = Self::parse_marker(&body)?;
        if proof.boot_id != self.boot_id {
            return Err(RescueError::Untrusted(
                "rescue consumption marker boot ID does not match the current boot".to_string(),
            ));
        }
        Ok(proof)
    }

    fn read_existing(&self, name: &str) -> Result<Option<EmptyInitialStateProof>, RescueError> {
        let raw = match openat(
            Some(self.dir_fd.as_raw_fd()),
            name,
            OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::empty(),
        ) {
            Ok(raw) => raw,
            Err(nix::errno::Errno::ENOENT) => return Ok(None),
            Err(err) => return Err(io_error("open rescue consumption marker", err)),
        };
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        Ok(Some(self.read_marker_fd(fd)?))
    }

    /// Record the one-time consumption of `proof`. Returns `Ok(false)` when
    /// the proof was already consumed. A marker whose content or permissions
    /// do not match the proof is rejected rather than treated as empty.
    pub fn consume(&self, proof: &EmptyInitialStateProof) -> Result<bool, RescueError> {
        proof.validate()?;
        if proof.boot_id != self.boot_id {
            return Err(RescueError::Invalid(
                "rescue proof boot ID does not match the current boot".to_string(),
            ));
        }
        self.verify_directory()?;
        let name = Self::marker_name(&proof.nonce)?;
        if let Some(existing) = self.read_existing(&name)? {
            if &existing == proof {
                return Ok(false);
            }
            return Err(RescueError::Untrusted(
                "rescue consumption marker does not match the presented proof".to_string(),
            ));
        }
        let payload = serde_json::to_vec(proof)
            .map_err(|err| RescueError::Invalid(format!("encode rescue proof: {err}")))?;
        let digest = hex_encode(&Sha256::digest(&payload));
        let mut body =
            Vec::with_capacity(RESCUE_CONSUMED_MAGIC.len() + digest.len() + 1 + payload.len());
        body.extend_from_slice(RESCUE_CONSUMED_MAGIC.as_bytes());
        body.extend_from_slice(digest.as_bytes());
        body.push(b'\n');
        body.extend_from_slice(&payload);
        if body.len() > MAX_RESCUE_PROOF_BYTES {
            return Err(RescueError::Invalid(
                "rescue consumption marker exceeds the allowed size".to_string(),
            ));
        }
        let raw = match openat(
            Some(self.dir_fd.as_raw_fd()),
            name.as_str(),
            OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::from_bits_truncate(0o600),
        ) {
            Ok(raw) => raw,
            Err(nix::errno::Errno::EEXIST) => {
                let Some(existing) = self.read_existing(&name)? else {
                    return Err(RescueError::Untrusted(
                        "rescue consumption marker disappeared during consumption".to_string(),
                    ));
                };
                if &existing == proof {
                    return Ok(false);
                }
                return Err(RescueError::Untrusted(
                    "rescue consumption marker does not match the presented proof".to_string(),
                ));
            }
            Err(err) => return Err(io_error("create rescue consumption marker", err)),
        };
        let marker_fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let mut file = std::fs::File::from(marker_fd);
        if let Err(err) = file
            .write_all(&body)
            .and_then(|_| file.set_permissions(std::fs::Permissions::from_mode(0o600)))
            .and_then(|_| file.sync_all())
        {
            let _ = unlinkat(
                Some(self.dir_fd.as_raw_fd()),
                name.as_str(),
                UnlinkatFlags::NoRemoveDir,
            );
            return Err(io_error("write rescue consumption marker", err));
        }
        drop(file);
        fsync(self.dir_fd.as_raw_fd())
            .map_err(|err| io_error("sync rescue consumption directory", err))?;
        let read_back = self
            .read_existing(&name)?
            .ok_or_else(|| RescueError::Untrusted("consumed marker is missing".to_string()))?;
        if &read_back != proof {
            return Err(RescueError::Untrusted(
                "read-back rescue consumption marker differs from the proof".to_string(),
            ));
        }
        Ok(true)
    }
}

#[derive(Debug, Clone)]
pub struct CurrentRescueFacts {
    pub live_units: Vec<LiveUnitInstance>,
    pub start_job_quiescent: bool,
    pub old_session_present: bool,
    pub live_seatloom_processes: Vec<String>,
    pub card_holders: Vec<String>,
    pub scanout: Option<ScanoutObservation>,
    pub systemd_owner: Option<String>,
    pub logind_owner: Option<String>,
    pub logind_bus_id: Option<String>,
}

fn validate_current_facts(
    proof: &EmptyInitialStateProof,
    current: &CurrentRescueFacts,
) -> Result<(), RescueError> {
    if !current.live_units.is_empty() || !current.start_job_quiescent {
        return Err(RescueError::Invalid(
            "current systemd state is not empty; rescue proof is stale".to_string(),
        ));
    }
    if current.old_session_present {
        return Err(RescueError::Invalid(
            "current logind state has a residual Session; rescue proof is stale".to_string(),
        ));
    }
    if !current.live_seatloom_processes.is_empty() || !current.card_holders.is_empty() {
        return Err(RescueError::Invalid(
            format!(
                "current process or card holder state is not empty (live={:?}, holders={:?}); rescue proof is stale",
                current.live_seatloom_processes, current.card_holders
            ),
        ));
    }
    let Some(scanout) = current.scanout.as_ref() else {
        return Err(RescueError::Invalid(
            "current DRM scanout state is unknown; rescue proof cannot be consumed".to_string(),
        ));
    };
    if !scanout.is_stopped() || scanout.card_rdev != proof.card_rdev {
        return Err(RescueError::Invalid(format!(
            "current DRM scanout state does not match the rescue proof: {}",
            scanout.readback()
        )));
    }
    if current.systemd_owner.as_deref() != Some(proof.systemd_owner.as_str())
        || current.logind_owner.as_deref() != Some(proof.logind_owner.as_str())
        || current.logind_bus_id.as_deref() != Some(proof.logind_bus_id.as_str())
    {
        return Err(RescueError::Invalid(
            "current systemd/logind bus authority differs from the rescue proof".to_string(),
        ));
    }
    Ok(())
}

pub fn take_empty_initial_state_with_stores(
    store: &EmptyInitialStateProofStore,
    consumption: &RescueConsumptionStore,
    binding: &EmptyInitialStateBinding<'_>,
    current: &CurrentRescueFacts,
) -> Result<Option<EmptyInitialStateProof>, RescueError> {
    let Some(proof) = store.read_matching(binding)? else {
        return Ok(None);
    };
    validate_current_facts(&proof, current)?;
    if !consumption.consume(&proof)? {
        return Ok(None);
    }
    Ok(Some(proof))
}

/// Production first-start proof consumption: read the root proof for the
/// exact binding, revalidate current authority/device facts, and record its
/// one-time consumption only after every obligation still holds.
pub fn take_production_empty_initial_state(
    bound: ProductionRescueBinding<'_>,
    current: &CurrentRescueFacts,
) -> Result<Option<EmptyInitialStateProof>, RescueError> {
    let store = EmptyInitialStateProofStore::open_production()?;
    if store.read(bound.unit_instance)?.is_none() {
        return Ok(None);
    }
    let binding = EmptyInitialStateBinding {
        boot_id: store.boot_id(),
        unit_instance: bound.unit_instance,
        template_unit: bound.template_unit,
        logical_seat: bound.logical_seat,
        system_seat: bound.system_seat,
        service_uid: bound.service_uid,
        config_generation: bound.config_generation,
        card: bound.card,
        card_rdev: bound.card_rdev,
        systemd_owner: bound.systemd_owner,
        logind_owner: bound.logind_owner,
        logind_bus_id: bound.logind_bus_id,
    };
    let consumption = RescueConsumptionStore::open_production(binding.service_uid)?;
    take_empty_initial_state_with_stores(&store, &consumption, &binding, current)
}

#[derive(Debug, Clone, Copy)]
pub struct ProductionRescueBinding<'a> {
    pub unit_instance: &'a str,
    pub template_unit: &'a str,
    pub logical_seat: &'a str,
    pub system_seat: &'a str,
    pub service_uid: u32,
    pub config_generation: &'a str,
    pub card: &'a Path,
    pub card_rdev: u64,
    pub systemd_owner: &'a str,
    pub logind_owner: &'a str,
    pub logind_bus_id: &'a str,
}

fn verify_dir_stat(stat: &nix::libc::stat, owner: u32) -> Result<(), RescueError> {
    if !SFlag::from_bits_truncate(stat.st_mode).contains(SFlag::S_IFDIR) {
        return Err(RescueError::Untrusted(
            "rescue directory is not a directory".to_string(),
        ));
    }
    if stat.st_uid != owner {
        return Err(RescueError::Untrusted(format!(
            "rescue directory owner {} is not {owner}",
            stat.st_uid
        )));
    }
    let mode = stat.st_mode & 0o7777;
    if mode & 0o022 != 0 || mode & 0o005 != 0o005 {
        return Err(RescueError::Untrusted(format!(
            "rescue directory mode {mode:04o} must be root-owned and readable by the service UID"
        )));
    }
    Ok(())
}

fn verify_private_dir_stat(stat: &nix::libc::stat, owner: u32) -> Result<(), RescueError> {
    if !SFlag::from_bits_truncate(stat.st_mode).contains(SFlag::S_IFDIR) {
        return Err(RescueError::Untrusted(
            "rescue consumption directory is not a directory".to_string(),
        ));
    }
    if stat.st_uid != owner {
        return Err(RescueError::Untrusted(format!(
            "rescue consumption directory owner {} is not {owner}",
            stat.st_uid
        )));
    }
    let mode = stat.st_mode & 0o7777;
    if mode != 0o700 {
        return Err(RescueError::Untrusted(format!(
            "rescue consumption directory mode {mode:04o} must be 0700 for the service UID"
        )));
    }
    Ok(())
}

fn verify_private_file_stat(stat: &nix::libc::stat, owner: u32) -> Result<(), RescueError> {
    if !SFlag::from_bits_truncate(stat.st_mode).contains(SFlag::S_IFREG) {
        return Err(RescueError::Untrusted(
            "rescue consumption marker is not a regular file".to_string(),
        ));
    }
    if stat.st_uid != owner {
        return Err(RescueError::Untrusted(format!(
            "rescue consumption marker owner {} is not {owner}",
            stat.st_uid
        )));
    }
    let mode = stat.st_mode & 0o7777;
    if mode != 0o600 {
        return Err(RescueError::Untrusted(format!(
            "rescue consumption marker mode {mode:04o} must be 0600 for the service UID"
        )));
    }
    Ok(())
}

fn verify_proof_stat(stat: &nix::libc::stat, owner: u32) -> Result<(), RescueError> {
    if !SFlag::from_bits_truncate(stat.st_mode).contains(SFlag::S_IFREG) {
        return Err(RescueError::Untrusted(
            "rescue proof is not a regular file".to_string(),
        ));
    }
    if stat.st_uid != owner {
        return Err(RescueError::Untrusted(format!(
            "rescue proof owner {} is not {owner}",
            stat.st_uid
        )));
    }
    let mode = stat.st_mode & 0o7777;
    if mode & 0o022 != 0 || mode & 0o004 == 0 {
        return Err(RescueError::Untrusted(format!(
            "rescue proof mode {mode:04o} must be non-writable by group/other and readable"
        )));
    }
    Ok(())
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        text.push_str(&format!("{byte:02x}"));
    }
    text
}

/// Current-authority facts collected by the independent rescue entry.
#[derive(Debug, Clone)]
pub struct RescueFacts {
    pub live_units: Vec<LiveUnitInstance>,
    pub start_job_quiescent: bool,
    pub systemd_owner: String,
    pub logind_owner: String,
    pub logind_bus_id: String,
    pub residual_sessions: Vec<String>,
    pub live_seatloom_processes: Vec<String>,
    pub card_holders: Vec<String>,
    pub scanout: ScanoutObservation,
}

fn fresh_nonce() -> Result<String, String> {
    let mut bytes = [0u8; 16];
    // SAFETY: the filled buffer is a valid mutable slice for the length passed.
    let filled = unsafe {
        nix::libc::getrandom(
            bytes.as_mut_ptr().cast::<nix::libc::c_void>(),
            bytes.len(),
            0,
        )
    };
    if filled != bytes.len() as isize {
        return Err(format!(
            "rescue proof nonce generation failed: getrandom returned {filled}"
        ));
    }
    Ok(hex_encode(&bytes))
}

pub fn evaluate_empty_initial_state(
    config: &DeploymentConfig,
    seat: &DeploymentSeat,
    boot_id: &str,
    unit_instance: &str,
    template_unit: &str,
    card_rdev: u64,
    facts: &RescueFacts,
) -> Result<EmptyInitialStateProof, String> {
    if !facts.live_units.is_empty() {
        return Err(format!(
            "unit instance {unit_instance} still has a live or queued unit instance"
        ));
    }
    if !facts.start_job_quiescent {
        return Err(format!(
            "unit instance {unit_instance} has an active or pending start/stop job"
        ));
    }
    if facts.systemd_owner.is_empty() {
        return Err("systemd manager has no current owner".to_string());
    }
    if facts.logind_owner.is_empty() {
        return Err("logind has no current owner".to_string());
    }
    if facts.logind_bus_id.is_empty() {
        return Err("logind bus has no current ID".to_string());
    }
    if !facts.residual_sessions.is_empty() {
        return Err(format!(
            "logind still has Seatloom/residual Sessions on {}: {}",
            seat.system_seat,
            facts.residual_sessions.join(", ")
        ));
    }
    if !facts.live_seatloom_processes.is_empty() {
        return Err(format!(
            "live Seatloom processes remain: {}",
            facts.live_seatloom_processes.join(", ")
        ));
    }
    if !facts.card_holders.is_empty() {
        return Err(format!(
            "DRM card or its control domain is still open by other processes: {}",
            facts.card_holders.join(", ")
        ));
    }
    if !facts.scanout.is_stopped() {
        return Err(format!(
            "DRM scanout is not proven stopped: {}",
            facts.scanout.readback()
        ));
    }
    if facts.scanout.card_rdev != card_rdev {
        return Err(format!(
            "DRM scanout rdev {} does not match configured card rdev {card_rdev}",
            facts.scanout.card_rdev
        ));
    }
    let readback = format!(
        "systemd: no live unit instance or job for {unit_instance}; logind: owner {}, no Seatloom or greeter Session on {}; processes: no live Seatloom process; drm: no open card or control-domain fd; scanout: {}",
        facts.logind_owner,
        seat.system_seat,
        facts.scanout.readback()
    );
    let proof = EmptyInitialStateProof {
        version: RESCUE_PROOF_VERSION,
        nonce: fresh_nonce()?,
        boot_id: boot_id.to_string(),
        unit_instance: unit_instance.to_string(),
        template_unit: template_unit.to_string(),
        logical_seat: seat.logical_seat.clone(),
        system_seat: seat.system_seat.clone(),
        service_uid: config.service_uid,
        config_generation: config.generation.clone(),
        card: seat.card.clone(),
        card_rdev,
        systemd_owner: facts.systemd_owner.clone(),
        logind_owner: facts.logind_owner.clone(),
        logind_bus_id: facts.logind_bus_id.clone(),
        control_request_absent: true,
        device_shares_settled: true,
        copies_settled: true,
        scanout_stopped: true,
        readback,
    };
    proof.validate().map_err(|err| err.to_string())?;
    Ok(proof)
}

fn collect_logind_facts(
    client: &LogindClient,
    config: &DeploymentConfig,
    seat: &DeploymentSeat,
) -> Result<(String, Vec<String>), String> {
    let owner = client
        .current_owner()
        .map_err(|err| format!("logind owner: {err}"))?
        .ok_or_else(|| "logind has no current owner".to_string())?;
    let listed_seats = client
        .list_seats(&owner)
        .map_err(|err| format!("logind ListSeats: {err}"))?;
    if !listed_seats
        .iter()
        .any(|(name, _)| name == &seat.system_seat)
    {
        return Err(format!(
            "SystemSeat {} is not a current logind seat",
            seat.system_seat
        ));
    }
    let sessions = client
        .list_sessions(&owner)
        .map_err(|err| format!("logind ListSessions: {err}"))?;
    let mut residual = Vec::new();
    for summary in sessions {
        if summary.seat != seat.system_seat {
            continue;
        }
        if summary.uid == config.service_uid {
            residual.push(format!("session {} (service uid)", summary.id));
            continue;
        }
        let props = client
            .session_props(&owner, &summary.path)
            .map_err(|err| format!("logind session {} properties: {err}", summary.id))?;
        if props.class == "greeter" || props.uid == config.service_uid {
            residual.push(format!("session {} (class {})", summary.id, props.class));
        }
    }
    let seat_path = client
        .get_seat(&owner, &seat.system_seat)
        .map_err(|err| format!("logind GetSeat {}: {err}", seat.system_seat))?;
    let active = client
        .seat_active_session(&owner, &seat_path)
        .map_err(|err| format!("logind Seat.ActiveSession: {err}"))?;
    if !active.id.is_empty() {
        let props = client
            .session_props(&owner, &active.path)
            .map_err(|err| format!("logind active session {}: {err}", active.id))?;
        if props.class == "greeter" || props.uid == config.service_uid {
            residual.push(format!(
                "active session {} (class {})",
                active.id, props.class
            ));
        }
    }
    residual.sort();
    residual.dedup();
    Ok((owner, residual))
}

#[derive(Debug, Clone)]
struct ProcessCredentials {
    uids: [u32; 4],
    gids: [u32; 4],
}

fn read_process_credentials(pid: u32) -> Result<Option<ProcessCredentials>, String> {
    let path = format!("/proc/{pid}/status");
    let body = match std::fs::read_to_string(&path) {
        Ok(body) => body,
        Err(err)
            if matches!(
                err.raw_os_error(),
                Some(nix::libc::ENOENT) | Some(nix::libc::ESRCH)
            ) =>
        {
            return Ok(None)
        }
        Err(err) => return Err(format!("read {path}: {err}")),
    };
    let mut uids = None;
    let mut gids = None;
    for line in body.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        match key {
            "Uid" => {
                let values: Vec<u32> = value
                    .split_whitespace()
                    .filter_map(|token| token.parse().ok())
                    .collect();
                if values.len() != 4 {
                    return Err(format!("{path}: malformed Uid line"));
                }
                uids = Some([values[0], values[1], values[2], values[3]]);
            }
            "Gid" => {
                let values: Vec<u32> = value
                    .split_whitespace()
                    .filter_map(|token| token.parse().ok())
                    .collect();
                if values.len() != 4 {
                    return Err(format!("{path}: malformed Gid line"));
                }
                gids = Some([values[0], values[1], values[2], values[3]]);
            }
            _ => {}
        }
    }
    let (Some(uids), Some(gids)) = (uids, gids) else {
        return Err(format!("{path}: missing required process credentials"));
    };
    Ok(Some(ProcessCredentials { uids, gids }))
}

fn switch_fs_credentials(uid: u32, gid: u32) -> Result<(u32, u32), String> {
    // fsuid/fsgid are per-thread; use the raw syscall so other daemon threads
    // keep the service account credentials while this scan reads another UID.
    let previous_uid = unsafe { nix::libc::syscall(nix::libc::SYS_setfsuid, uid as i64) };
    if previous_uid < 0 {
        return Err(format!(
            "setfsuid {uid}: {}",
            std::io::Error::last_os_error()
        ));
    }
    let previous_gid = unsafe { nix::libc::syscall(nix::libc::SYS_setfsgid, gid as i64) };
    if previous_gid < 0 {
        let err = std::io::Error::last_os_error();
        unsafe {
            let _ = nix::libc::syscall(nix::libc::SYS_setfsuid, previous_uid as i64);
        }
        return Err(format!("setfsgid {gid}: {err}"));
    }
    Ok((previous_uid as u32, previous_gid as u32))
}

fn restore_fs_credentials(uid: u32, gid: u32) {
    unsafe {
        let _ = nix::libc::syscall(nix::libc::SYS_setfsgid, gid as i64);
        let _ = nix::libc::syscall(nix::libc::SYS_setfsuid, uid as i64);
    }
}

/// Read the card's KMS state from the service account. The service unit does
/// not join the card's device group, so this read-only probe temporarily
/// raises only the calling thread's fsuid/fsgid to the card owner and restores
/// it before returning; the effective identity and capabilities stay intact.
pub(crate) fn probe_scanout_state_for_service(
    card_path: &Path,
) -> Result<ScanoutObservation, String> {
    if nix::unistd::Uid::effective().as_raw() == 0 {
        return probe_scanout_state(card_path).map_err(|err| err.to_string());
    }
    let (previous_uid, previous_gid) = switch_fs_credentials(0, 0)?;
    let result = probe_scanout_state(card_path).map_err(|err| err.to_string());
    restore_fs_credentials(previous_uid, previous_gid);
    result
}

pub(crate) fn collect_process_facts(
    config: &DeploymentConfig,
    card_rdev: u64,
    control_domain: &str,
) -> Result<(Vec<String>, Vec<String>), String> {
    let self_pid = std::process::id();
    let anchor_meta = std::fs::metadata(&config.anchor_executable).map_err(|err| {
        format!(
            "anchor executable {}: {err}",
            config.anchor_executable.display()
        )
    })?;
    let self_uid = nix::unistd::Uid::effective().as_raw();
    let privileged_root = self_uid == 0;
    let mut live_seatloom = Vec::new();
    let mut card_holders = Vec::new();
    let entries = std::fs::read_dir("/proc").map_err(|err| format!("read /proc: {err}"))?;
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(err) => return Err(format!("read /proc entry: {err}")),
        };
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        if pid == self_pid {
            continue;
        }
        let proc_dir = entry.path();
        let Some(credentials) = read_process_credentials(pid)? else {
            continue;
        };
        let comm = std::fs::read_to_string(proc_dir.join("comm"))
            .unwrap_or_default()
            .trim()
            .to_string();
        let same_service_uid = credentials.uids[1] == self_uid;
        let restore = if !privileged_root {
            Some(switch_fs_credentials(
                credentials.uids[1],
                credentials.gids[1],
            )?)
        } else {
            None
        };
        let mut result = Ok(());
        {
            let exe = match std::fs::read_link(proc_dir.join("exe")) {
                Ok(exe) => Some(exe),
                Err(err)
                    if matches!(
                        err.raw_os_error(),
                        Some(nix::libc::ENOENT) | Some(nix::libc::ESRCH)
                    ) =>
                {
                    if let Some((uid, gid)) = restore {
                        restore_fs_credentials(uid, gid);
                    }
                    continue;
                }
                Err(err) if !privileged_root && err.raw_os_error() == Some(nix::libc::EACCES) => {
                    None
                }
                Err(err) => {
                    if let Some((uid, gid)) = restore {
                        restore_fs_credentials(uid, gid);
                    }
                    return Err(format!("read /proc/{pid}/exe: {err}"));
                }
            };
            let exe_text = exe
                .as_ref()
                .map(|path| {
                    path.to_string_lossy()
                        .trim_end_matches(" (deleted)")
                        .to_string()
                })
                .unwrap_or_else(|| comm.clone());
            let basename = exe
                .as_deref()
                .and_then(|path| path.file_name())
                .and_then(|name| name.to_str())
                .unwrap_or(comm.as_str());
            let same_anchor = exe
                .as_deref()
                .and_then(|path| std::fs::metadata(path).ok())
                .is_some_and(|meta| {
                    meta.dev() == anchor_meta.dev() && meta.ino() == anchor_meta.ino()
                });
            if (!privileged_root && same_service_uid)
                || same_anchor
                || matches!(
                    basename,
                    "seatloomd" | "seatloom-session-anchor" | "seatloomd (deleted)"
                )
                || matches!(comm.as_str(), "seatloomd" | "seatloom-session-anchor")
            {
                live_seatloom.push(format!("pid {pid} ({exe_text})"));
            }
            match std::fs::read_dir(proc_dir.join("fd")) {
                Ok(fds) => {
                    for fd in fds {
                        let fd = match fd {
                            Ok(fd) => fd,
                            Err(err)
                                if matches!(
                                    err.raw_os_error(),
                                    Some(nix::libc::ENOENT) | Some(nix::libc::ESRCH)
                                ) =>
                            {
                                continue
                            }
                            Err(err) => {
                                result = Err(format!("read /proc/{pid}/fd entry: {err}"));
                                break;
                            }
                        };
                        let meta = match std::fs::metadata(fd.path()) {
                            Ok(meta) => meta,
                            Err(err)
                                if matches!(
                                    err.raw_os_error(),
                                    Some(nix::libc::ENOENT) | Some(nix::libc::ESRCH)
                                ) =>
                            {
                                continue
                            }
                            Err(err)
                                if !privileged_root
                                    && matches!(
                                        err.raw_os_error(),
                                        Some(nix::libc::EACCES) | Some(nix::libc::EPERM)
                                    ) =>
                            {
                                continue
                            }
                            Err(err) => {
                                result = Err(format!("stat /proc/{pid}/fd: {err}"));
                                break;
                            }
                        };
                        if !meta.file_type().is_char_device() {
                            continue;
                        }
                        let rdev = meta.rdev();
                        let same_domain = rdev == card_rdev
                            || DeviceNode::from_rdev(rdev)
                                .map(|node| node.control_domain() == control_domain)
                                .unwrap_or(false);
                        if same_domain {
                            card_holders.push(format!(
                                "pid {pid} fd {} rdev {rdev}",
                                fd.file_name().to_string_lossy()
                            ));
                        }
                    }
                }
                Err(err)
                    if matches!(
                        err.raw_os_error(),
                        Some(nix::libc::ENOENT) | Some(nix::libc::ESRCH)
                    ) => {}
                Err(err)
                    if !privileged_root
                        && matches!(
                            err.raw_os_error(),
                            Some(nix::libc::EACCES) | Some(nix::libc::EPERM)
                        ) => {}
                Err(err) => {
                    result = Err(format!("read /proc/{pid}/fd: {err}"));
                }
            }
        }
        if let Some((uid, gid)) = restore {
            restore_fs_credentials(uid, gid);
        }
        result?;
    }
    live_seatloom.sort();
    card_holders.sort();
    Ok((live_seatloom, card_holders))
}

#[derive(Debug, Clone)]
pub struct RescueOutcome {
    pub proofs: Vec<EmptyInitialStateProof>,
}

pub fn run_rescue_empty_seat(
    config_path: &Path,
    seat_filter: &[String],
    systemd_address: Option<&str>,
    logind_address: Option<&str>,
) -> Result<RescueOutcome, String> {
    if nix::unistd::Uid::effective().as_raw() != 0 {
        return Err("unconfigured: the independent rescue entry must run as root".to_string());
    }
    let config =
        DeploymentConfig::load_for_root_verification(config_path).map_err(|err| err.to_string())?;
    let _ = resolve_service_account(&config.service_account, config.service_uid)?;
    let boot_id = read_kernel_boot_id().map_err(|err| err.to_string())?;
    let timeout = Duration::from_millis(config.take_control_timeout_ms);
    let systemd_client = match systemd_address {
        Some(address) => SystemdDbusClient::connect_address(address, timeout),
        None => SystemdDbusClient::connect_system(timeout),
    }
    .map_err(|err| format!("systemd manager unavailable: {err}"))?;
    let systemd_version = systemd_client
        .systemd_version(None)
        .map_err(|err| format!("systemd manager version unavailable: {err}"))?;
    if systemd_version < config.systemd_version_min {
        return Err(format!(
            "unconfigured: systemd {systemd_version} is below the declared supported minimum {}",
            config.systemd_version_min
        ));
    }
    let logind_client = match logind_address {
        Some(address) => LogindClient::connect_address(address, timeout),
        None => LogindClient::connect_system(timeout),
    }
    .map_err(|err| format!("logind manager unavailable: {err}"))?;
    let logind_version = logind_client
        .systemd_manager_version()
        .map_err(|err| format!("logind version source unavailable: {err}"))?;
    if logind_version < config.logind_version_min {
        return Err(format!(
            "unconfigured: logind {logind_version} is below the declared supported minimum {}",
            config.logind_version_min
        ));
    }
    let systemd_owner = systemd_client
        .manager_owner()
        .map_err(|err| format!("systemd manager owner unavailable: {err}"))?;
    let logind_bus_id = logind_client
        .bus_id()
        .map_err(|err| format!("logind bus ID unavailable: {err}"))?;
    let proof_store = EmptyInitialStateProofStore::open_production().map_err(|err| {
        format!(
            "rescue proof directory {RESCUE_DIR} is unavailable ({err}); create the packaged tmpfiles first"
        )
    })?;
    let record_store = TrustedStartupStore::open_production(config.service_uid)
        .map_err(|err| format!("trusted startup record store unavailable: {err}"))?;
    let template_unit = config.template_unit_name().map_err(|err| err.to_string())?;
    let seats: Vec<&DeploymentSeat> = if seat_filter.is_empty() {
        config.seats.iter().collect()
    } else {
        let mut selected = Vec::new();
        for requested in seat_filter {
            let seat = config
                .seats
                .iter()
                .find(|seat| seat.logical_seat == *requested || seat.system_seat == *requested)
                .ok_or_else(|| format!("configured seat {requested:?} was not found"))?;
            if !selected
                .iter()
                .any(|existing: &&DeploymentSeat| existing.logical_seat == seat.logical_seat)
            {
                selected.push(seat);
            }
        }
        selected
    };
    let mut proofs = Vec::with_capacity(seats.len());
    for seat in seats {
        let unit_instance = config
            .unit_for_system_seat(&seat.system_seat)
            .map_err(|err| err.to_string())?;
        if record_store
            .read(&unit_instance)
            .map_err(|err| format!("read trusted startup record: {err}"))?
            .is_some()
        {
            return Err(format!(
                "unit instance {unit_instance} already has a final trusted record; this rescue entry proves an empty initial state only"
            ));
        }
        let (live_units, start_job_quiescent) =
            collect_unit_live_state(&systemd_client, &unit_instance)?;
        let (logind_owner, residual_sessions) =
            collect_logind_facts(&logind_client, &config, seat)?;
        let card_node = DeviceNode::from_card_path(&seat.card)
            .map_err(|err| format!("configured card {}: {err}", seat.card.display()))?;
        let card_rdev = card_node.rdev;
        let (live_seatloom_processes, card_holders) =
            collect_process_facts(&config, card_rdev, &card_node.control_domain())?;
        let scanout = probe_scanout_state(&seat.card)
            .map_err(|err| format!("DRM scanout probe {}: {err}", seat.card.display()))?;
        if scanout.card_rdev != card_rdev {
            return Err(format!(
                "DRM scanout rdev {} does not match configured card rdev {card_rdev}",
                scanout.card_rdev
            ));
        }
        let facts = RescueFacts {
            live_units,
            start_job_quiescent,
            systemd_owner: systemd_owner.clone(),
            logind_owner,
            logind_bus_id: logind_bus_id.clone(),
            residual_sessions,
            live_seatloom_processes,
            card_holders,
            scanout,
        };
        let proof = evaluate_empty_initial_state(
            &config,
            seat,
            &boot_id,
            &unit_instance,
            &template_unit,
            card_rdev,
            &facts,
        )?;
        // Re-read the record store immediately before publishing the proof so
        // a concurrent start that already committed a record cannot receive a
        // proof for a non-empty state.
        if record_store
            .read(&unit_instance)
            .map_err(|err| format!("read trusted startup record: {err}"))?
            .is_some()
        {
            return Err(format!(
                "unit instance {unit_instance} gained a final trusted record while the rescue proof was being prepared"
            ));
        }
        let read_back = proof_store
            .write_and_read_back(&proof)
            .map_err(|err| format!("write and read back rescue proof: {err}"))?;
        proofs.push(read_back);
    }
    Ok(RescueOutcome { proofs })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deployment::DeploymentSeat;
    use seatloom_core::ScanoutObservation;
    use std::os::unix::fs::PermissionsExt;

    fn test_config() -> DeploymentConfig {
        let value = serde_json::json!({
            "generation": "gen-1",
            "anchor_executable": "/usr/local/bin/seatloomd",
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
                "library": {"path": "/usr/lib/libpam.so.0", "sha256": "0".repeat(64)},
                "service_policy": {"path": "/etc/pam.d/seatloom", "sha256": "1".repeat(64)},
                "included_policies": [],
                "modules": [{"path": "/usr/lib/security/pam_unix.so", "sha256": "2".repeat(64)}]
            },
            "greeter_pam_runtime_view": {
                "library": {"path": "/usr/lib/libpam.so.0", "sha256": "0".repeat(64)},
                "service_policy": {"path": "/etc/pam.d/seatloom-greeter", "sha256": "1".repeat(64)},
                "included_policies": [],
                "modules": [{"path": "/usr/lib/security/pam_systemd.so", "sha256": "2".repeat(64)}]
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
                {"logical_seat": "left", "system_seat": "seat0", "card": "/dev/dri/card0"}
            ]
        });
        DeploymentConfig::parse(&value.to_string()).expect("config")
    }

    fn clean_scanout(rdev: u64) -> ScanoutObservation {
        ScanoutObservation {
            card_rdev: rdev,
            crtc_ids: vec![40],
            active_crtcs: Vec::new(),
            plane_ids: vec![35],
            bound_planes: Vec::new(),
            connected_connectors: 1,
            bound_connectors: Vec::new(),
        }
    }

    #[test]
    fn current_process_credentials_parse_from_proc() {
        let credentials = read_process_credentials(std::process::id())
            .expect("read status")
            .expect("current process");
        assert_eq!(credentials.uids[1], nix::unistd::Uid::effective().as_raw());
        assert_eq!(credentials.gids[1], nix::unistd::Gid::effective().as_raw());
    }

    fn clean_facts(rdev: u64) -> RescueFacts {
        RescueFacts {
            live_units: Vec::new(),
            start_job_quiescent: true,
            systemd_owner: ":1.10".to_string(),
            logind_owner: ":1.5".to_string(),
            logind_bus_id: "bus-1".to_string(),
            residual_sessions: Vec::new(),
            live_seatloom_processes: Vec::new(),
            card_holders: Vec::new(),
            scanout: clean_scanout(rdev),
        }
    }

    fn proof_for(config: &DeploymentConfig, seat: &DeploymentSeat) -> EmptyInitialStateProof {
        evaluate_empty_initial_state(
            config,
            seat,
            "boot-1",
            "seatloom-session-anchor@seat0.service",
            "seatloom-session-anchor@.service",
            1234,
            &clean_facts(1234),
        )
        .expect("proof")
    }

    fn binding_for<'a>(
        seat: &'a DeploymentSeat,
        config: &'a DeploymentConfig,
    ) -> EmptyInitialStateBinding<'a> {
        EmptyInitialStateBinding {
            boot_id: "boot-1",
            unit_instance: "seatloom-session-anchor@seat0.service",
            template_unit: "seatloom-session-anchor@.service",
            logical_seat: &seat.logical_seat,
            system_seat: &seat.system_seat,
            service_uid: config.service_uid,
            config_generation: &config.generation,
            card: &seat.card,
            card_rdev: 1234,
            systemd_owner: ":1.10",
            logind_owner: ":1.5",
            logind_bus_id: "bus-1",
        }
    }

    #[test]
    fn empty_initial_state_rescue_requires_every_obligation() {
        let config = test_config();
        let seat = &config.seats[0];
        assert!(proof_for(&config, seat).covers_missing_obligations());
        let mut facts = clean_facts(1234);
        facts.start_job_quiescent = false;
        assert!(evaluate_empty_initial_state(
            &config,
            seat,
            "boot-1",
            "seatloom-session-anchor@seat0.service",
            "seatloom-session-anchor@.service",
            1234,
            &facts
        )
        .is_err());
        let mut facts = clean_facts(1234);
        facts
            .residual_sessions
            .push("session 1 (service uid)".to_string());
        assert!(evaluate_empty_initial_state(
            &config,
            seat,
            "boot-1",
            "seatloom-session-anchor@seat0.service",
            "seatloom-session-anchor@.service",
            1234,
            &facts
        )
        .is_err());
        let mut facts = clean_facts(1234);
        facts.live_seatloom_processes.push("pid 1".to_string());
        assert!(evaluate_empty_initial_state(
            &config,
            seat,
            "boot-1",
            "seatloom-session-anchor@seat0.service",
            "seatloom-session-anchor@.service",
            1234,
            &facts
        )
        .is_err());
        let mut facts = clean_facts(1234);
        facts.card_holders.push("pid 9 fd 3".to_string());
        assert!(evaluate_empty_initial_state(
            &config,
            seat,
            "boot-1",
            "seatloom-session-anchor@seat0.service",
            "seatloom-session-anchor@.service",
            1234,
            &facts
        )
        .is_err());
        let mut facts = clean_facts(1234);
        facts.scanout.active_crtcs.push(40);
        assert!(evaluate_empty_initial_state(
            &config,
            seat,
            "boot-1",
            "seatloom-session-anchor@seat0.service",
            "seatloom-session-anchor@.service",
            1234,
            &facts
        )
        .is_err());
    }

    #[test]
    fn rescue_proof_is_bound_to_boot_instance_generation_and_card() {
        let config = test_config();
        let seat = &config.seats[0];
        let proof = proof_for(&config, seat);
        let binding = binding_for(seat, &config);
        assert!(proof.matches(&binding));
        for mutate in [
            |p: &mut EmptyInitialStateProof| p.boot_id = "boot-2".to_string(),
            |p: &mut EmptyInitialStateProof| {
                p.unit_instance = "seatloom-session-anchor@seat1.service".to_string()
            },
            |p: &mut EmptyInitialStateProof| p.service_uid += 1,
            |p: &mut EmptyInitialStateProof| p.config_generation = "gen-2".to_string(),
            |p: &mut EmptyInitialStateProof| p.card_rdev += 1,
        ] {
            let mut wrong = proof.clone();
            mutate(&mut wrong);
            assert!(!wrong.matches(&binding));
        }
        for mutate in [
            |p: &mut EmptyInitialStateProof| p.nonce = "not-a-nonce".to_string(),
            |p: &mut EmptyInitialStateProof| p.readback = " ".to_string(),
            |p: &mut EmptyInitialStateProof| p.scanout_stopped = false,
            |p: &mut EmptyInitialStateProof| p.control_request_absent = false,
            |p: &mut EmptyInitialStateProof| p.device_shares_settled = false,
            |p: &mut EmptyInitialStateProof| p.copies_settled = false,
        ] {
            let mut wrong = proof.clone();
            mutate(&mut wrong);
            assert!(!wrong.matches(&binding));
            assert!(!wrong.covers_missing_obligations());
        }
    }

    #[test]
    fn rescue_store_writes_reads_back_and_rejects_tampering() {
        let dir = tempfile::tempdir().expect("tempdir");
        let uid = nix::unistd::Uid::effective().as_raw();
        let rescue_dir = dir.path().join("rescue");
        std::fs::create_dir(&rescue_dir).expect("rescue dir");
        std::fs::set_permissions(&rescue_dir, std::fs::Permissions::from_mode(0o755))
            .expect("dir mode");
        let store =
            EmptyInitialStateProofStore::open_verified(&rescue_dir, uid, "boot-1").expect("store");
        let config = test_config();
        let seat = &config.seats[0];
        let proof = proof_for(&config, seat);
        let read_back = store
            .write_and_read_back(&proof)
            .expect("write and read back");
        assert_eq!(read_back, proof);

        // A proof from another boot is untrusted, and a writable proof file
        // is rejected before its content is parsed.
        let path = rescue_dir.join("seatloom-session-anchor@seat0.service.json");
        let mut bytes = std::fs::read(&path).expect("proof bytes");
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        std::fs::write(&path, bytes).expect("tamper");
        assert!(matches!(
            store.read("seatloom-session-anchor@seat0.service"),
            Err(RescueError::Untrusted(_))
        ));
        let other_boot =
            EmptyInitialStateProofStore::open_verified(&rescue_dir, uid, "boot-2").expect("store");
        store.write_and_read_back(&proof).expect("rewrite");
        assert!(matches!(
            other_boot.read("seatloom-session-anchor@seat0.service"),
            Err(RescueError::Untrusted(_))
        ));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o664))
            .expect("writable mode");
        assert!(matches!(
            store.read("seatloom-session-anchor@seat0.service"),
            Err(RescueError::Untrusted(_))
        ));
    }

    #[test]
    fn rescue_proof_consumption_is_one_use_and_leaves_root_proof_immutable() {
        let dir = tempfile::tempdir().expect("tempdir");
        let uid = nix::unistd::Uid::effective().as_raw();
        let rescue_dir = dir.path().join("rescue");
        let consumed_dir = dir.path().join("rescue-consumed");
        std::fs::create_dir(&rescue_dir).expect("rescue dir");
        std::fs::create_dir(&consumed_dir).expect("consumed dir");
        std::fs::set_permissions(&rescue_dir, std::fs::Permissions::from_mode(0o755))
            .expect("rescue mode");
        std::fs::set_permissions(&consumed_dir, std::fs::Permissions::from_mode(0o700))
            .expect("consumed mode");
        let config = test_config();
        let seat = &config.seats[0];
        let binding = binding_for(seat, &config);
        let store =
            EmptyInitialStateProofStore::open_verified(&rescue_dir, uid, "boot-1").expect("store");
        let consumption = RescueConsumptionStore::open_verified(&consumed_dir, uid, "boot-1")
            .expect("consumption store");
        let proof = proof_for(&config, seat);
        store.write_and_read_back(&proof).expect("proof write");
        let proof_path = rescue_dir.join("seatloom-session-anchor@seat0.service.json");
        let proof_bytes_before = std::fs::read(&proof_path).expect("proof bytes");

        let mut wrong_binding = binding;
        wrong_binding.card_rdev += 1;
        assert!(store.read_matching(&wrong_binding).is_err());
        assert!(store.take_matching(&consumption, &wrong_binding).is_err());
        assert!(consumption
            .read_existing(&format!("{}.consumed", proof.nonce))
            .expect("marker lookup")
            .is_none());

        let first = store
            .take_matching(&consumption, &binding)
            .expect("first consumption")
            .expect("proof");
        assert_eq!(first, proof);
        let marker_path = consumed_dir.join(format!("{}.consumed", proof.nonce));
        assert!(marker_path.is_file());
        assert_eq!(
            std::fs::read(&proof_path).expect("proof bytes after"),
            proof_bytes_before,
            "the root proof must stay immutable after consumption"
        );
        assert!(store
            .take_matching(&consumption, &binding)
            .expect("second consumption")
            .is_none());

        // A reissued root proof carries a fresh nonce and is usable once more.
        let mut reissued = proof.clone();
        reissued.nonce = "f".repeat(RESCUE_NONCE_HEX_LEN);
        store.write_and_read_back(&reissued).expect("reissue");
        let second = store
            .take_matching(&consumption, &binding)
            .expect("reissued consumption")
            .expect("reissued proof");
        assert_eq!(second, reissued);
        assert!(store
            .take_matching(&consumption, &binding)
            .expect("reissued replay")
            .is_none());
    }

    #[test]
    fn rescue_consumption_rejects_state_changed_after_proof_issuance() {
        let dir = tempfile::tempdir().expect("tempdir");
        let uid = nix::unistd::Uid::effective().as_raw();
        let rescue_dir = dir.path().join("rescue");
        let consumed_dir = dir.path().join("rescue-consumed");
        std::fs::create_dir(&rescue_dir).expect("rescue dir");
        std::fs::create_dir(&consumed_dir).expect("consumed dir");
        std::fs::set_permissions(&rescue_dir, std::fs::Permissions::from_mode(0o755))
            .expect("rescue mode");
        std::fs::set_permissions(&consumed_dir, std::fs::Permissions::from_mode(0o700))
            .expect("consumed mode");
        let config = test_config();
        let seat = &config.seats[0];
        let binding = binding_for(seat, &config);
        let store =
            EmptyInitialStateProofStore::open_verified(&rescue_dir, uid, "boot-1").expect("store");
        let consumption = RescueConsumptionStore::open_verified(&consumed_dir, uid, "boot-1")
            .expect("consumption store");
        let proof = proof_for(&config, seat);
        store.write_and_read_back(&proof).expect("proof write");
        let marker_name = format!("{}.consumed", proof.nonce);

        let clean = CurrentRescueFacts {
            live_units: Vec::new(),
            start_job_quiescent: true,
            old_session_present: false,
            live_seatloom_processes: Vec::new(),
            card_holders: Vec::new(),
            scanout: Some(clean_scanout(1234)),
            systemd_owner: Some(":1.10".to_string()),
            logind_owner: Some(":1.5".to_string()),
            logind_bus_id: Some("bus-1".to_string()),
        };
        type Mutation = Box<dyn Fn(&mut CurrentRescueFacts)>;
        let mutations: Vec<Mutation> = vec![
            Box::new(|facts| {
                facts
                    .scanout
                    .as_mut()
                    .expect("scanout")
                    .active_crtcs
                    .push(40);
            }),
            Box::new(|facts| facts.scanout = None),
            Box::new(|facts| facts.scanout = Some(clean_scanout(1235))),
            Box::new(|facts| facts.old_session_present = true),
            Box::new(|facts| facts.card_holders.push("pid 9 fd 3".to_string())),
            Box::new(|facts| {
                facts.live_seatloom_processes.push("pid 1".to_string());
            }),
            Box::new(|facts| facts.systemd_owner = Some(":1.11".to_string())),
            Box::new(|facts| facts.logind_owner = Some(":1.6".to_string())),
            Box::new(|facts| facts.logind_bus_id = Some("bus-2".to_string())),
            Box::new(|facts| facts.start_job_quiescent = false),
            Box::new(|facts| {
                facts.live_units.push(LiveUnitInstance {
                    unit: "seatloom-session-anchor@seat0.service".to_string(),
                    invocation_id: Some("inv-1".to_string()),
                    main_pid: Some(9),
                    main_pid_start_time: Some(1),
                    active: true,
                    job_pending: false,
                });
            }),
        ];
        for mutate in &mutations {
            let mut stale = clean.clone();
            mutate(&mut stale);
            assert!(
                take_empty_initial_state_with_stores(&store, &consumption, &binding, &stale)
                    .is_err(),
                "changed current facts must invalidate the rescue proof"
            );
            assert!(
                consumption
                    .read_existing(&marker_name)
                    .expect("marker lookup")
                    .is_none(),
                "a stale proof must not be consumed"
            );
        }

        let accepted = take_empty_initial_state_with_stores(&store, &consumption, &binding, &clean)
            .expect("clean current state consumes")
            .expect("proof");
        assert_eq!(accepted, proof);
        assert!(consumption
            .read_existing(&marker_name)
            .expect("marker lookup")
            .is_some());
        assert!(
            take_empty_initial_state_with_stores(&store, &consumption, &binding, &clean)
                .expect("replay")
                .is_none(),
            "a consumed proof cannot admit a second start"
        );
    }

    #[test]
    fn rescue_consumption_ledger_rejects_tampering_and_wrong_directory() {
        let dir = tempfile::tempdir().expect("tempdir");
        let uid = nix::unistd::Uid::effective().as_raw();
        let rescue_dir = dir.path().join("rescue");
        let consumed_dir = dir.path().join("rescue-consumed");
        std::fs::create_dir(&rescue_dir).expect("rescue dir");
        std::fs::create_dir(&consumed_dir).expect("consumed dir");
        std::fs::set_permissions(&rescue_dir, std::fs::Permissions::from_mode(0o755))
            .expect("rescue mode");
        std::fs::set_permissions(&consumed_dir, std::fs::Permissions::from_mode(0o700))
            .expect("consumed mode");
        let config = test_config();
        let seat = &config.seats[0];
        let binding = binding_for(seat, &config);
        let store =
            EmptyInitialStateProofStore::open_verified(&rescue_dir, uid, "boot-1").expect("store");
        let consumption = RescueConsumptionStore::open_verified(&consumed_dir, uid, "boot-1")
            .expect("consumption store");
        let proof = proof_for(&config, seat);
        store.write_and_read_back(&proof).expect("proof write");
        assert!(store
            .take_matching(&consumption, &binding)
            .expect("first consumption")
            .is_some());

        let marker_path = consumed_dir.join(format!("{}.consumed", proof.nonce));
        let mut damaged = std::fs::read(&marker_path).expect("marker");
        let last = damaged.len() - 1;
        damaged[last] ^= 1;
        std::fs::write(&marker_path, damaged).expect("tamper marker");
        assert!(matches!(
            store.take_matching(&consumption, &binding),
            Err(RescueError::Untrusted(_))
        ));

        std::fs::set_permissions(&marker_path, std::fs::Permissions::from_mode(0o644))
            .expect("marker mode");
        store.write_and_read_back(&proof).expect("rewrite proof");
        assert!(matches!(
            store.take_matching(&consumption, &binding),
            Err(RescueError::Untrusted(_))
        ));

        std::fs::set_permissions(&consumed_dir, std::fs::Permissions::from_mode(0o755))
            .expect("consumed dir mode");
        assert!(matches!(
            RescueConsumptionStore::open_verified(&consumed_dir, uid, "boot-1"),
            Err(RescueError::Untrusted(_))
        ));
        assert!(matches!(
            RescueConsumptionStore::open_verified(&consumed_dir, uid + 1, "boot-1"),
            Err(RescueError::Untrusted(_))
        ));
    }
}
