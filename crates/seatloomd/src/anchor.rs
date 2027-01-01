//! Narrow `session-anchor` bootstrap and protected supervisor channel.
//!
//! C-R6-P requires one supervised anchor per approved physical candidate.
//! The supervisor records a one-time startup instance, target SystemSeat and
//! expected UID *before* PAM runs; the anchor opens only a dedicated greeter
//! PAM device session and registers the resulting Session ID together with a
//! non-reusable live-instance proof (a pidfd, checked against the process
//! start time and peer credentials). The anchor never holds a device fd,
//! user credential, graphics or controller role.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{self, Read};
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use nix::fcntl::{openat, renameat, OFlag};
use nix::sys::socket::{
    recvmsg, sendmsg, sockopt, ControlMessage, ControlMessageOwned, MsgFlags, UnixAddr,
};
use nix::sys::stat::{fstat, Mode};
use nix::unistd::{fsync, unlinkat, UnlinkatFlags};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zbus::zvariant::{OwnedObjectPath, OwnedValue};
use zbus::Connection;

use crate::deployment::{systemd_escape_string, DeploymentConfig};
use seatloom_core::GreeterSessionClose;

const MAX_ANCHOR_FRAME: usize = 16 * 1024;
const MAX_STARTUP_RECORD_BYTES: usize = 64 * 1024;
const STARTUP_RECORD_VERSION: u32 = 1;
const STARTUP_RECORD_MAGIC: &str = "seatloom-managed-startup-record-v1\n";
const RUN_DIR: &str = "/run/seatloom";
const MANAGED_SESSIONS_DIR: &str = "/run/seatloom/managed-sessions";
const RESCUE_CONSUMED_DIR: &str = "/run/seatloom/rescue-consumed";
/// CAP_SETUID is the only capability the anchor may hold, solely for the
/// design-authorized elevated PAM machine-session lifecycle.
const CAP_SETUID_MASK: u64 = 1 << 7;
const SYSTEMD_BUS_NAME: &str = "org.freedesktop.systemd1";
const SYSTEMD_MANAGER_PATH: &str = "/org/freedesktop/systemd1";
const SYSTEMD_MANAGER_IFACE: &str = "org.freedesktop.systemd1.Manager";
const SYSTEMD_UNIT_IFACE: &str = "org.freedesktop.systemd1.Unit";
const SYSTEMD_SERVICE_IFACE: &str = "org.freedesktop.systemd1.Service";
const DBUS_NAME: &str = "org.freedesktop.DBus";
const DBUS_PATH: &str = "/org/freedesktop/DBus";
const DBUS_IFACE: &str = "org.freedesktop.DBus";
const PROPERTIES_IFACE: &str = "org.freedesktop.DBus.Properties";

static TEMP_COUNTER: AtomicUsize = AtomicUsize::new(1);
static BOOTSTRAP_STOP: AtomicBool = AtomicBool::new(false);
static ANCHOR_STOP: AtomicBool = AtomicBool::new(false);

#[derive(Clone, PartialEq, Eq, Hash)]
struct StartupSlotKey {
    dir_dev: u64,
    dir_ino: u64,
    unit_instance: String,
}

static STARTUP_SLOTS: OnceLock<Mutex<HashMap<StartupSlotKey, Arc<Mutex<()>>>>> = OnceLock::new();

fn startup_slot(key: StartupSlotKey) -> Arc<Mutex<()>> {
    let slots = STARTUP_SLOTS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut slots = slots.lock().expect("startup slot table");
    slots
        .entry(key)
        .or_insert_with(|| Arc::new(Mutex::new(())))
        .clone()
}

struct HeldStartupSlot<'a> {
    key: StartupSlotKey,
    _guard: std::sync::MutexGuard<'a, ()>,
}

#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq)]
struct CommitProbeKey {
    unit_instance: String,
    boot_id: String,
    directory: PathBuf,
    dir_dev: u64,
    dir_ino: u64,
    final_name: String,
}

#[cfg(test)]
type CommitBoundaryProbe = (
    CommitProbeKey,
    std::sync::mpsc::Sender<()>,
    std::sync::mpsc::Receiver<()>,
);

#[cfg(test)]
static COMMIT_BOUNDARY_PROBE: Mutex<Option<CommitBoundaryProbe>> = Mutex::new(None);

#[cfg(test)]
static COMMIT_FAILURE_PROBE: Mutex<Option<CommitProbeKey>> = Mutex::new(None);

#[cfg(test)]
static COMMIT_REPLACE_FAILURE_PROBE: Mutex<Option<CommitProbeKey>> = Mutex::new(None);

#[cfg(test)]
fn notify_commit_before_replace(key: &CommitProbeKey) {
    let mut probe = COMMIT_BOUNDARY_PROBE.lock().expect("commit boundary probe");
    let matches = probe
        .as_ref()
        .is_some_and(|(expected, _, _)| expected == key);
    if matches {
        let (_, reached, release) = probe.take().expect("matching commit probe");
        drop(probe);
        let _ = reached.send(());
        let _ = release.recv_timeout(Duration::from_secs(5));
    }
}

extern "C" fn bootstrap_stop_handler(_signal: nix::libc::c_int) {
    BOOTSTRAP_STOP.store(true, Ordering::SeqCst);
}

extern "C" fn anchor_stop_handler(_signal: nix::libc::c_int) {
    ANCHOR_STOP.store(true, Ordering::SeqCst);
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordError {
    Untrusted(String),
    Invalid(String),
    Io(String),
    Busy(String),
}

impl std::fmt::Display for RecordError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RecordError::Untrusted(reason) => {
                write!(formatter, "untrusted startup record: {reason}")
            }
            RecordError::Invalid(reason) => write!(formatter, "invalid startup record: {reason}"),
            RecordError::Io(reason) => write!(formatter, "startup record I/O: {reason}"),
            RecordError::Busy(reason) => write!(formatter, "startup record busy: {reason}"),
        }
    }
}

impl std::error::Error for RecordError {}

fn io_record_error(context: &str, err: impl std::fmt::Display) -> RecordError {
    RecordError::Io(format!("{context}: {err}"))
}

pub fn read_kernel_boot_id() -> Result<String, RecordError> {
    let value = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map_err(|err| io_record_error("read kernel boot ID", err))?;
    let value = value.trim();
    if value.is_empty() {
        return Err(RecordError::Invalid("kernel boot ID is empty".to_string()));
    }
    Ok(value.to_string())
}

/// Stage at which the trusted startup record was committed. Each later stage
/// preserves every field of the previous one.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StartupStage {
    BeforeStartUnit,
    Started,
    Registered,
    ControlPending,
}

impl StartupStage {
    fn rank(self) -> u8 {
        match self {
            StartupStage::BeforeStartUnit => 0,
            StartupStage::Started => 1,
            StartupStage::Registered => 2,
            StartupStage::ControlPending => 3,
        }
    }
}

/// Canonical per-seat trusted startup record. It holds references and
/// evidence only: never credentials, device fds or reusable registration
/// capability.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrustedStartupRecord {
    pub version: u32,
    pub boot_id: String,
    pub stage: StartupStage,
    pub service_generation: u64,
    pub seat_probe_generation: u64,
    pub logical_seat_id: u64,
    pub system_seat: String,
    #[serde(default)]
    pub vt: Option<u32>,
    pub expected_uid: u32,
    pub unit_instance: String,
    pub template_unit: String,
    pub prior_unit_active: bool,
    pub prior_job_pending: bool,
    pub invocation_id: Option<String>,
    pub bootstrap_pid: Option<u32>,
    pub bootstrap_start_time: Option<u64>,
    pub anchor_pid: Option<u32>,
    pub anchor_start_time: Option<u64>,
    pub bus_id: Option<String>,
    pub logind_owner: Option<String>,
    pub bootstrap_invocation_verified: bool,
    pub pam_allowed: bool,
    pub session_id: Option<String>,
    pub session_path: Option<String>,
    pub session_user: Option<u32>,
    pub session_seat: Option<String>,
    pub session_class: Option<String>,
    pub session_leader: Option<u32>,
    pub session_scope: Option<String>,
    pub session_timestamp_monotonic: Option<u64>,
    pub control_client_unique_name: Option<String>,
    pub control_bus_id: Option<String>,
    pub take_control_pending: bool,
}

impl TrustedStartupRecord {
    pub fn validate(&self) -> Result<(), RecordError> {
        if self.version != STARTUP_RECORD_VERSION {
            return Err(RecordError::Invalid(format!(
                "unsupported record version {}",
                self.version
            )));
        }
        if self.boot_id.is_empty() || self.system_seat.is_empty() || self.expected_uid == 0 {
            return Err(RecordError::Invalid(
                "record is missing boot, seat or expected UID".to_string(),
            ));
        }
        if let Some(vt) = self.vt {
            if !(1..=63).contains(&vt) {
                return Err(RecordError::Invalid(
                    "record seat VT must be between 1 and 63".to_string(),
                ));
            }
        }
        if self.template_unit.is_empty()
            || !self.template_unit.ends_with("@.service")
            || self.unit_instance.contains('/')
            || self.unit_instance.contains('\0')
        {
            return Err(RecordError::Invalid(
                "record unit mapping is not a complete instance name".to_string(),
            ));
        }
        let prefix = self
            .template_unit
            .strip_suffix("@.service")
            .ok_or_else(|| RecordError::Invalid("template unit suffix".to_string()))?;
        if !self.unit_instance.starts_with(&format!("{prefix}@"))
            || !self.unit_instance.ends_with(".service")
        {
            return Err(RecordError::Invalid(
                "unit instance does not belong to the recorded template".to_string(),
            ));
        }
        let instance = self
            .unit_instance
            .strip_prefix(&format!("{prefix}@"))
            .and_then(|rest| rest.strip_suffix(".service"))
            .ok_or_else(|| RecordError::Invalid("unit instance syntax".to_string()))?;
        if instance.is_empty() || instance.contains('@') {
            return Err(RecordError::Invalid(
                "unit instance is empty or contains a template separator".to_string(),
            ));
        }
        if self.stage == StartupStage::BeforeStartUnit {
            if self.prior_unit_active || self.prior_job_pending {
                return Err(RecordError::Invalid(
                    "pre-start record does not prove an idle unit".to_string(),
                ));
            }
            if self.invocation_id.is_some()
                || self.bootstrap_pid.is_some()
                || self.bootstrap_start_time.is_some()
                || self.anchor_pid.is_some()
                || self.anchor_start_time.is_some()
                || self.bus_id.is_some()
                || self.logind_owner.is_some()
                || self.bootstrap_invocation_verified
                || self.pam_allowed
                || self.session_id.is_some()
                || self.control_client_unique_name.is_some()
                || self.take_control_pending
            {
                return Err(RecordError::Invalid(
                    "pre-start record contains fields that do not exist yet".to_string(),
                ));
            }
            return Ok(());
        }
        if self.prior_unit_active || self.prior_job_pending {
            return Err(RecordError::Invalid(
                "pre-start idle evidence must remain false after start".to_string(),
            ));
        }
        let invocation_id = self
            .invocation_id
            .as_deref()
            .filter(|value| !value.is_empty())
            .ok_or_else(|| RecordError::Invalid("started record lacks InvocationID".to_string()))?;
        let _ = invocation_id;
        if self.bootstrap_pid.is_none()
            || self.bootstrap_start_time.is_none()
            || self.anchor_pid.is_none()
            || self.anchor_start_time.is_none()
            || self.bus_id.as_deref().is_none_or(str::is_empty)
            || self.logind_owner.as_deref().is_none_or(str::is_empty)
        {
            return Err(RecordError::Invalid(
                "started record lacks two-group process or authority identity".to_string(),
            ));
        }
        if !self.bootstrap_invocation_verified {
            return Err(RecordError::Invalid(
                "started record lacks verified bootstrap InvocationID".to_string(),
            ));
        }
        if self.stage.rank() >= StartupStage::Registered.rank() {
            let session_id = self
                .session_id
                .as_deref()
                .filter(|value| !value.is_empty())
                .ok_or_else(|| {
                    RecordError::Invalid("registered record lacks Session ID".to_string())
                })?;
            let _ = session_id;
            if self.session_path.as_deref().is_none_or(str::is_empty)
                || self.session_user != Some(self.expected_uid)
                || self.session_seat.as_deref() != Some(self.system_seat.as_str())
                || self.session_class.as_deref() != Some("greeter")
                || self.session_leader != self.anchor_pid
                || self.session_scope.as_deref().is_none_or(str::is_empty)
                || self.session_timestamp_monotonic.is_none()
                || !self.pam_allowed
            {
                return Err(RecordError::Invalid(
                    "registered record session evidence does not match the recorded anchor"
                        .to_string(),
                ));
            }
            if self.stage == StartupStage::Registered
                && (self.take_control_pending
                    || self.control_client_unique_name.is_some()
                    || self.control_bus_id.is_some())
            {
                return Err(RecordError::Invalid(
                    "registered record contains a control intent not yet committed".to_string(),
                ));
            }
        } else if self.session_id.is_some()
            || self.session_path.is_some()
            || self.session_leader.is_some()
            || self.take_control_pending
            || self.control_client_unique_name.is_some()
        {
            return Err(RecordError::Invalid(
                "started record contains session or control fields out of order".to_string(),
            ));
        }
        if self.stage == StartupStage::ControlPending
            && (!self.take_control_pending
                || self
                    .control_client_unique_name
                    .as_deref()
                    .is_none_or(str::is_empty)
                || self.control_bus_id.as_deref().is_none_or(str::is_empty))
        {
            return Err(RecordError::Invalid(
                "control-pending record lacks the control client identity".to_string(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug)]
pub struct FinalRecordEntry {
    pub file_name: String,
    pub unit_instance: Option<String>,
    pub outcome: Result<TrustedStartupRecord, RecordError>,
}

#[derive(Debug)]
pub struct RecordListing {
    pub finals: Vec<FinalRecordEntry>,
    pub temporaries: Vec<String>,
}

/// Trusted startup record directory and atomic record I/O.
pub struct TrustedStartupStore {
    parent: PathBuf,
    dir: PathBuf,
    dir_fd: OwnedFd,
    dir_dev: u64,
    dir_ino: u64,
    parent_uid: u32,
    dir_uid: u32,
    file_uid: u32,
    boot_id: String,
}

impl TrustedStartupStore {
    pub fn open_production(service_uid: u32) -> Result<Self, RecordError> {
        let boot_id = read_kernel_boot_id()?;
        Self::open_verified(
            Path::new(RUN_DIR),
            Path::new(MANAGED_SESSIONS_DIR),
            0,
            service_uid,
            service_uid,
            &boot_id,
        )
    }

    pub fn open_verified(
        parent: &Path,
        dir: &Path,
        parent_uid: u32,
        dir_uid: u32,
        file_uid: u32,
        boot_id: &str,
    ) -> Result<Self, RecordError> {
        if boot_id.is_empty() {
            return Err(RecordError::Invalid(
                "boot ID must not be empty".to_string(),
            ));
        }
        verify_record_dir(parent, parent_uid, 0o755, "parent")?;
        verify_record_dir(dir, dir_uid, 0o700, "record directory")?;
        let raw = openat(
            None,
            dir,
            OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::empty(),
        )
        .map_err(|err| io_record_error("open record directory", err))?;
        // SAFETY: openat returned a new descriptor.
        let dir_fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let stat = fstat(dir_fd.as_raw_fd())
            .map_err(|err| io_record_error("fstat record directory", err))?;
        verify_record_stat(&stat, dir_uid, 0o700, true, "record directory")?;
        Ok(TrustedStartupStore {
            parent: parent.to_path_buf(),
            dir: dir.to_path_buf(),
            dir_fd,
            dir_dev: stat.st_dev,
            dir_ino: stat.st_ino,
            parent_uid,
            dir_uid,
            file_uid,
            boot_id: boot_id.to_string(),
        })
    }

    pub fn boot_id(&self) -> &str {
        &self.boot_id
    }

    pub fn directory(&self) -> &Path {
        &self.dir
    }

    fn slot_key(&self, unit_instance: &str) -> StartupSlotKey {
        StartupSlotKey {
            dir_dev: self.dir_dev,
            dir_ino: self.dir_ino,
            unit_instance: unit_instance.to_string(),
        }
    }

    fn hold_slot<'a>(
        &self,
        unit_instance: &str,
        slot: &'a Arc<Mutex<()>>,
    ) -> Result<HeldStartupSlot<'a>, RecordError> {
        let key = self.slot_key(unit_instance);
        let guard = slot
            .try_lock()
            .map_err(|_| RecordError::Busy("startup slot is busy".to_string()))?;
        Ok(HeldStartupSlot { key, _guard: guard })
    }

    #[cfg(test)]
    fn probe_key_for(&self, record: &TrustedStartupRecord) -> CommitProbeKey {
        CommitProbeKey {
            unit_instance: record.unit_instance.clone(),
            boot_id: record.boot_id.clone(),
            directory: self.dir.clone(),
            dir_dev: self.dir_dev,
            dir_ino: self.dir_ino,
            final_name: Self::final_name(&record.unit_instance).expect("record final name"),
        }
    }

    fn verify_directory(&self) -> Result<(), RecordError> {
        verify_record_dir(&self.parent, self.parent_uid, 0o755, "parent")?;
        verify_record_dir(&self.dir, self.dir_uid, 0o700, "record directory")?;
        let stat = fstat(self.dir_fd.as_raw_fd())
            .map_err(|err| io_record_error("fstat record directory", err))?;
        verify_record_stat(&stat, self.dir_uid, 0o700, true, "record directory")?;
        let path_stat = std::fs::symlink_metadata(&self.dir)
            .map_err(|err| io_record_error("lstat record directory", err))?;
        if path_stat.dev() != self.dir_dev || path_stat.ino() != self.dir_ino {
            return Err(RecordError::Untrusted(
                "record directory path was replaced".to_string(),
            ));
        }
        Ok(())
    }

    fn final_name(unit_instance: &str) -> Result<String, RecordError> {
        if unit_instance.is_empty()
            || unit_instance.starts_with('.')
            || unit_instance.contains('/')
            || unit_instance.contains('\0')
        {
            return Err(RecordError::Invalid(
                "unit instance cannot name a record file".to_string(),
            ));
        }
        Ok(format!("{unit_instance}.record"))
    }

    fn verify_existing_final(&self, name: &str) -> Result<bool, RecordError> {
        let stat = match nix::sys::stat::fstatat(
            Some(self.dir_fd.as_raw_fd()),
            name,
            nix::fcntl::AtFlags::AT_SYMLINK_NOFOLLOW,
        ) {
            Ok(stat) => stat,
            Err(nix::errno::Errno::ENOENT) => return Ok(false),
            Err(err) => return Err(io_record_error("fstat final record", err)),
        };
        verify_record_stat(&stat, self.file_uid, 0o600, false, "final record")?;
        Ok(true)
    }

    pub fn commit(&self, record: &TrustedStartupRecord) -> Result<(), RecordError> {
        let slot = startup_slot(self.slot_key(&record.unit_instance));
        let held = self.hold_slot(&record.unit_instance, &slot)?;
        self.commit_held(record, &held)
    }

    #[cfg(test)]
    fn commit_ignoring_slot(&self, record: &TrustedStartupRecord) -> Result<(), RecordError> {
        self.commit_body(record)
    }

    fn commit_held(
        &self,
        record: &TrustedStartupRecord,
        held: &HeldStartupSlot<'_>,
    ) -> Result<(), RecordError> {
        if held.key != self.slot_key(&record.unit_instance) {
            return Err(RecordError::Invalid(
                "startup slot key does not match the record".to_string(),
            ));
        }
        self.commit_body(record)
    }

    fn commit_body(&self, record: &TrustedStartupRecord) -> Result<(), RecordError> {
        self.verify_directory()?;
        record.validate()?;
        if record.boot_id != self.boot_id {
            return Err(RecordError::Untrusted(
                "record boot ID does not match the current boot".to_string(),
            ));
        }
        let name = Self::final_name(&record.unit_instance)?;
        let _ = self.verify_existing_final(&name)?;
        #[cfg(test)]
        let probe_key = self.probe_key_for(record);
        #[cfg(test)]
        {
            let mut probe = COMMIT_FAILURE_PROBE.lock().expect("commit failure probe");
            if probe.as_ref() == Some(&probe_key) {
                *probe = None;
                return Err(RecordError::Io("forced commit failure".to_string()));
            }
        }
        let payload = serde_json::to_vec(record)
            .map_err(|err| RecordError::Invalid(format!("encode startup record: {err}")))?;
        let digest = hex_encode(&Sha256::digest(&payload));
        let mut body =
            Vec::with_capacity(STARTUP_RECORD_MAGIC.len() + digest.len() + 1 + payload.len());
        body.extend_from_slice(STARTUP_RECORD_MAGIC.as_bytes());
        body.extend_from_slice(digest.as_bytes());
        body.push(b'\n');
        body.extend_from_slice(&payload);

        let temp_name = format!(
            ".tmp-{}-{}-{}",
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
            Mode::from_bits_truncate(0o600),
        )
        .map_err(|err| io_record_error("create temporary startup record", err))?;
        // SAFETY: openat returned a new descriptor.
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
            .map_err(|err| io_record_error("fstat temporary startup record", err))?;
        if let Err(err) = verify_record_stat(&stat, self.file_uid, 0o600, false, "temporary record")
        {
            cleanup(temp_fd);
            return Err(err);
        }
        let mut file = std::fs::File::from(temp_fd);
        use std::io::Write;
        if let Err(err) = file.write_all(&body).and_then(|_| file.sync_all()) {
            let fd = file.into();
            cleanup(fd);
            return Err(io_record_error("write temporary startup record", err));
        }
        drop(file);
        #[cfg(test)]
        {
            let mut probe = COMMIT_REPLACE_FAILURE_PROBE
                .lock()
                .expect("commit replace failure probe");
            if probe.as_ref() == Some(&probe_key) {
                *probe = None;
                let _ = unlinkat(
                    Some(self.dir_fd.as_raw_fd()),
                    temp_name.as_str(),
                    UnlinkatFlags::NoRemoveDir,
                );
                return Err(RecordError::Io("forced replace failure".to_string()));
            }
        }
        #[cfg(test)]
        notify_commit_before_replace(&probe_key);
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
            return Err(io_record_error("replace final startup record", err));
        }
        fsync(self.dir_fd.as_raw_fd())
            .map_err(|err| io_record_error("sync startup record directory", err))?;
        Ok(())
    }

    pub fn commit_and_read_back(
        &self,
        record: &TrustedStartupRecord,
    ) -> Result<TrustedStartupRecord, RecordError> {
        let slot = startup_slot(self.slot_key(&record.unit_instance));
        let held = self.hold_slot(&record.unit_instance, &slot)?;
        self.commit_and_read_back_held(record, &held)
    }

    fn commit_and_read_back_held(
        &self,
        record: &TrustedStartupRecord,
        held: &HeldStartupSlot<'_>,
    ) -> Result<TrustedStartupRecord, RecordError> {
        self.commit_held(record, held)?;
        self.read_back_committed(record)
    }

    #[cfg(test)]
    fn commit_and_read_back_ignoring_slot(
        &self,
        record: &TrustedStartupRecord,
    ) -> Result<TrustedStartupRecord, RecordError> {
        self.commit_ignoring_slot(record)?;
        self.read_back_committed(record)
    }

    fn read_back_committed(
        &self,
        record: &TrustedStartupRecord,
    ) -> Result<TrustedStartupRecord, RecordError> {
        let read_back = self
            .read(&record.unit_instance)?
            .ok_or_else(|| RecordError::Untrusted("committed record is missing".to_string()))?;
        if &read_back != record {
            return Err(RecordError::Untrusted(
                "read-back record differs from the committed record".to_string(),
            ));
        }
        Ok(read_back)
    }

    fn read_bytes(&self, name: &str) -> Result<Option<Vec<u8>>, RecordError> {
        let raw = match openat(
            Some(self.dir_fd.as_raw_fd()),
            name,
            OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::empty(),
        ) {
            Ok(raw) => raw,
            Err(nix::errno::Errno::ENOENT) => return Ok(None),
            Err(err) => return Err(io_record_error("open startup record", err)),
        };
        // SAFETY: openat returned a new descriptor.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let stat =
            fstat(fd.as_raw_fd()).map_err(|err| io_record_error("fstat startup record", err))?;
        verify_record_stat(&stat, self.file_uid, 0o600, false, "final record")?;
        if stat.st_size as usize > MAX_STARTUP_RECORD_BYTES {
            return Err(RecordError::Untrusted(
                "final record is larger than the allowed bound".to_string(),
            ));
        }
        let mut file = std::fs::File::from(fd);
        let mut body = Vec::new();
        file.read_to_end(&mut body)
            .map_err(|err| io_record_error("read startup record", err))?;
        if body.len() > MAX_STARTUP_RECORD_BYTES {
            return Err(RecordError::Untrusted(
                "final record grew past the allowed bound".to_string(),
            ));
        }
        Ok(Some(body))
    }

    fn parse_record_bytes(
        &self,
        body: &[u8],
        expected_unit: Option<&str>,
    ) -> Result<TrustedStartupRecord, RecordError> {
        let Some(rest) = body.strip_prefix(STARTUP_RECORD_MAGIC.as_bytes()) else {
            return Err(RecordError::Untrusted(
                "record magic or version is unknown".to_string(),
            ));
        };
        let Some(newline) = rest.iter().position(|byte| *byte == b'\n') else {
            return Err(RecordError::Untrusted(
                "record digest header is truncated".to_string(),
            ));
        };
        let digest_text = std::str::from_utf8(&rest[..newline])
            .map_err(|_| RecordError::Untrusted("record digest is not UTF-8".to_string()))?;
        if digest_text.len() != 64 || !digest_text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(RecordError::Untrusted(
                "record digest is not SHA-256 hex".to_string(),
            ));
        }
        let payload = &rest[newline + 1..];
        let actual = hex_encode(&Sha256::digest(payload));
        if !actual.eq_ignore_ascii_case(digest_text) {
            return Err(RecordError::Untrusted(
                "record SHA-256 digest mismatch".to_string(),
            ));
        }
        let record: TrustedStartupRecord = serde_json::from_slice(payload)
            .map_err(|err| RecordError::Invalid(format!("parse startup record: {err}")))?;
        record.validate()?;
        if record.boot_id != self.boot_id {
            return Err(RecordError::Untrusted(
                "record boot ID does not match the current boot".to_string(),
            ));
        }
        if let Some(expected) = expected_unit {
            if record.unit_instance != expected {
                return Err(RecordError::Untrusted(
                    "record unit instance does not match its file".to_string(),
                ));
            }
        }
        Ok(record)
    }

    pub fn read(&self, unit_instance: &str) -> Result<Option<TrustedStartupRecord>, RecordError> {
        self.verify_directory()?;
        let name = Self::final_name(unit_instance)?;
        let Some(body) = self.read_bytes(&name)? else {
            return Ok(None);
        };
        self.parse_record_bytes(&body, Some(unit_instance))
            .map(Some)
    }

    pub fn list(&self) -> Result<RecordListing, RecordError> {
        self.verify_directory()?;
        let entries = std::fs::read_dir(&self.dir)
            .map_err(|err| io_record_error("read record directory", err))?;
        let mut finals = Vec::new();
        let mut temporaries = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|err| io_record_error("read record entry", err))?;
            let file_name = entry.file_name().to_string_lossy().to_string();
            if file_name.starts_with(".tmp-") {
                temporaries.push(file_name);
                continue;
            }
            let unit_instance = file_name
                .strip_suffix(".record")
                .filter(|value| {
                    !value.is_empty()
                        && !value.starts_with('.')
                        && !value.contains('/')
                        && !value.contains('\0')
                })
                .map(str::to_string);
            let outcome = match self.read_bytes(&file_name) {
                Ok(Some(body)) => self.parse_record_bytes(&body, unit_instance.as_deref()),
                Ok(None) => Err(RecordError::Untrusted(
                    "final record disappeared during scan".to_string(),
                )),
                Err(err) => Err(err),
            };
            finals.push(FinalRecordEntry {
                file_name,
                unit_instance,
                outcome,
            });
        }
        finals.sort_by(|left, right| left.file_name.cmp(&right.file_name));
        temporaries.sort();
        Ok(RecordListing {
            finals,
            temporaries,
        })
    }

    /// Remove only crash-left temporary files, after the directory itself has
    /// been verified. Final records are never touched here.
    pub fn cleanup_temporaries(&self) -> Result<Vec<String>, RecordError> {
        self.verify_directory()?;
        let entries = std::fs::read_dir(&self.dir)
            .map_err(|err| io_record_error("read record directory", err))?;
        let mut removed = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|err| io_record_error("read record entry", err))?;
            let file_name = entry.file_name().to_string_lossy().to_string();
            if !file_name.starts_with(".tmp-") {
                continue;
            }
            let stat = match nix::sys::stat::fstatat(
                Some(self.dir_fd.as_raw_fd()),
                file_name.as_str(),
                nix::fcntl::AtFlags::AT_SYMLINK_NOFOLLOW,
            ) {
                Ok(stat) => stat,
                Err(nix::errno::Errno::ENOENT) => continue,
                Err(err) => return Err(io_record_error("fstat temporary record", err)),
            };
            if !nix::sys::stat::SFlag::from_bits_truncate(stat.st_mode)
                .contains(nix::sys::stat::SFlag::S_IFREG)
            {
                return Err(RecordError::Untrusted(
                    "temporary record path is not a regular file".to_string(),
                ));
            }
            unlinkat(
                Some(self.dir_fd.as_raw_fd()),
                file_name.as_str(),
                UnlinkatFlags::NoRemoveDir,
            )
            .map_err(|err| io_record_error("remove temporary record", err))?;
            removed.push(file_name);
        }
        if !removed.is_empty() {
            fsync(self.dir_fd.as_raw_fd())
                .map_err(|err| io_record_error("sync record directory", err))?;
        }
        Ok(removed)
    }

    pub fn delete(&self, unit_instance: &str) -> Result<bool, RecordError> {
        let slot = startup_slot(self.slot_key(unit_instance));
        let held = self.hold_slot(unit_instance, &slot)?;
        self.delete_held(unit_instance, &held)
    }

    #[cfg(test)]
    fn delete_ignoring_slot(&self, unit_instance: &str) -> Result<bool, RecordError> {
        self.delete_body(unit_instance)
    }

    fn delete_held(
        &self,
        unit_instance: &str,
        held: &HeldStartupSlot<'_>,
    ) -> Result<bool, RecordError> {
        if held.key != self.slot_key(unit_instance) {
            return Err(RecordError::Invalid(
                "startup slot key does not match the record".to_string(),
            ));
        }
        self.delete_body(unit_instance)
    }

    fn delete_body(&self, unit_instance: &str) -> Result<bool, RecordError> {
        self.verify_directory()?;
        let name = Self::final_name(unit_instance)?;
        if !self.verify_existing_final(&name)? {
            return Ok(false);
        }
        unlinkat(
            Some(self.dir_fd.as_raw_fd()),
            name.as_str(),
            UnlinkatFlags::NoRemoveDir,
        )
        .map_err(|err| io_record_error("delete final startup record", err))?;
        fsync(self.dir_fd.as_raw_fd())
            .map_err(|err| io_record_error("sync record directory", err))?;
        Ok(true)
    }
}

fn verify_record_dir(
    path: &Path,
    expected_uid: u32,
    expected_mode: u32,
    label: &str,
) -> Result<(), RecordError> {
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|err| io_record_error(&format!("lstat {label}"), err))?;
    if metadata.file_type().is_symlink() || !metadata.file_type().is_dir() {
        return Err(RecordError::Untrusted(format!(
            "{label} {} is not a real directory",
            path.display()
        )));
    }
    verify_stat_fields(
        metadata.uid(),
        metadata.mode() & 0o7777,
        expected_uid,
        expected_mode,
        label,
    )
}

fn verify_record_stat(
    stat: &nix::libc::stat,
    expected_uid: u32,
    expected_mode: u32,
    directory: bool,
    label: &str,
) -> Result<(), RecordError> {
    let flags = nix::sys::stat::SFlag::from_bits_truncate(stat.st_mode);
    let kind_ok = if directory {
        flags.contains(nix::sys::stat::SFlag::S_IFDIR)
    } else {
        flags.contains(nix::sys::stat::SFlag::S_IFREG)
    };
    if !kind_ok {
        return Err(RecordError::Untrusted(format!(
            "{label} has the wrong file type"
        )));
    }
    verify_stat_fields(
        stat.st_uid,
        stat.st_mode & 0o7777,
        expected_uid,
        expected_mode,
        label,
    )
}

fn verify_stat_fields(
    actual_uid: u32,
    actual_mode: u32,
    expected_uid: u32,
    expected_mode: u32,
    label: &str,
) -> Result<(), RecordError> {
    if actual_uid != expected_uid {
        return Err(RecordError::Untrusted(format!(
            "{label} owner {actual_uid} is not the expected UID {expected_uid}"
        )));
    }
    if actual_mode != expected_mode {
        return Err(RecordError::Untrusted(format!(
            "{label} mode {actual_mode:04o} is not {expected_mode:04o}"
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveUnitInstance {
    pub unit: String,
    pub invocation_id: Option<String>,
    pub main_pid: Option<u32>,
    pub main_pid_start_time: Option<u64>,
    pub active: bool,
    pub job_pending: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveProcess {
    pub pid: u32,
    pub start_time: u64,
    pub pidfd_alive: bool,
    pub pidfd_points_to_pid: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveSession {
    pub id: String,
    pub path: String,
    pub uid: u32,
    pub seat: String,
    pub class: String,
    pub leader: u32,
    pub scope: String,
    pub timestamp_monotonic: u64,
    pub newly_created_by_anchor: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionLookup {
    Missing,
    Present(LiveSession),
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanoutSettlement {
    Stopped,
    SafeReplacement,
    Unproven,
}

/// Proof from the independent rescue path that replaces the old scanout. It is
/// bound to the exact startup record/generation it confirms and is consumed
/// only for the old-scanout obligation, never for control, device shares,
/// copies, Sessions, units or processes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RescueConfirmation {
    pub boot_id: String,
    pub unit_instance: String,
    pub invocation_id: Option<String>,
    pub service_generation: u64,
    pub seat_probe_generation: u64,
    pub outcome: ScanoutSettlement,
    /// Non-empty readback produced by the independent rescue path.
    pub readback: String,
}

impl RescueConfirmation {
    pub fn matches(&self, record: &TrustedStartupRecord) -> bool {
        self.boot_id == record.boot_id
            && self.unit_instance == record.unit_instance
            && self.service_generation == record.service_generation
            && self.seat_probe_generation == record.seat_probe_generation
            && record.invocation_id == self.invocation_id
            && !self.readback.trim().is_empty()
            && matches!(
                self.outcome,
                ScanoutSettlement::Stopped | ScanoutSettlement::SafeReplacement
            )
    }
}

/// Independently read current-authority facts for a unit instance with no
/// final startup record. The empty initial state is only usable when every
/// old obligation is separately excluded; a clean systemd/logind directory
/// alone is not enough.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitialStateEvidence {
    pub live_units: Vec<LiveUnitInstance>,
    pub start_job_quiescent: bool,
    pub old_session: SessionLookup,
    pub control_request_absent: Option<bool>,
    pub device_shares_settled: bool,
    pub copies_settled: bool,
    pub scanout: ScanoutSettlement,
    /// Bound independent rescue proof for the obligations that have no other production
    /// readback source. It never replaces the live unit or Session facts.
    pub rescue: Option<crate::rescue::EmptyInitialStateProof>,
}

pub fn no_record_initial_state_proven(evidence: &InitialStateEvidence) -> bool {
    let live_clean = evidence.live_units.is_empty()
        && evidence.start_job_quiescent
        && matches!(evidence.old_session, SessionLookup::Missing);
    let direct = evidence.control_request_absent == Some(true)
        && evidence.device_shares_settled
        && evidence.copies_settled
        && evidence.scanout == ScanoutSettlement::Stopped;
    let rescue = evidence
        .rescue
        .as_ref()
        .is_some_and(crate::rescue::EmptyInitialStateProof::covers_missing_obligations)
        && evidence.control_request_absent != Some(false)
        && evidence.scanout != ScanoutSettlement::SafeReplacement;
    live_clean && (direct || rescue)
}

/// Independently supplied current-authority facts for one reconciliation
/// round. The classifier never infers authority from record contents alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconcileEvidence {
    pub manager_authority_matches: bool,
    pub logind_authority_matches: bool,
    pub logind_readable: bool,
    pub live_units: Vec<LiveUnitInstance>,
    pub start_job_quiescent: bool,
    pub live_bootstrap: Option<LiveProcess>,
    pub live_anchor: Option<LiveProcess>,
    pub old_session: SessionLookup,
    pub reverse_lookup_session: Option<LiveSession>,
    pub pam_handle_live: bool,
    pub control_client_disconnected: Option<bool>,
    pub device_shares_settled: bool,
    pub copies_settled: bool,
    pub scanout: ScanoutSettlement,
    pub rescue: Option<RescueConfirmation>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReconcileOutcome {
    Exited,
    Released,
    Quarantine,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconciliationDecision {
    pub outcome: ReconcileOutcome,
    pub may_signal_bootstrap: bool,
    pub may_signal_anchor: bool,
    pub may_close_session: Option<String>,
    pub delete_record: bool,
    pub retain_record: bool,
}

impl ReconciliationDecision {
    fn quarantine() -> Self {
        ReconciliationDecision {
            outcome: ReconcileOutcome::Quarantine,
            may_signal_bootstrap: false,
            may_signal_anchor: false,
            may_close_session: None,
            delete_record: false,
            retain_record: true,
        }
    }
}

fn single_live_unit_matches(record: &TrustedStartupRecord, evidence: &ReconcileEvidence) -> bool {
    if !evidence.manager_authority_matches || evidence.live_units.len() != 1 {
        return false;
    }
    let live = &evidence.live_units[0];
    let Some(invocation_id) = record.invocation_id.as_deref() else {
        return false;
    };
    live.unit == record.unit_instance
        && live.invocation_id.as_deref() == Some(invocation_id)
        && live.main_pid == record.bootstrap_pid
}

/// Narrow bootstrap identity: current InvocationID, manager MainPID, start
/// time and a pidfd that still points at that exact process instance.
pub fn bootstrap_identity_matches(
    record: &TrustedStartupRecord,
    evidence: &ReconcileEvidence,
) -> bool {
    if !single_live_unit_matches(record, evidence) {
        return false;
    }
    let (Some(pid), Some(start)) = (record.bootstrap_pid, record.bootstrap_start_time) else {
        return false;
    };
    let live_unit = &evidence.live_units[0];
    if live_unit.main_pid_start_time != Some(start) {
        return false;
    }
    let Some(live) = &evidence.live_bootstrap else {
        return false;
    };
    live.pid == pid && live.start_time == start && live.pidfd_alive && live.pidfd_points_to_pid
}

/// Anchor identity: same InvocationID, recorded anchor PID/start time/pidfd,
/// and the current logind Leader/Session association.
pub fn anchor_identity_matches(
    record: &TrustedStartupRecord,
    evidence: &ReconcileEvidence,
) -> bool {
    if !single_live_unit_matches(record, evidence)
        || !evidence.logind_authority_matches
        || !evidence.logind_readable
    {
        return false;
    }
    let (Some(pid), Some(start)) = (record.anchor_pid, record.anchor_start_time) else {
        return false;
    };
    let Some(live) = &evidence.live_anchor else {
        return false;
    };
    if live.pid != pid || live.start_time != start || !live.pidfd_alive || !live.pidfd_points_to_pid
    {
        return false;
    }
    let session_matches = |session: &LiveSession| {
        session.leader == pid
            && session.uid == record.expected_uid
            && session.seat == record.system_seat
            && session.class == "greeter"
    };
    if let Some(recorded_id) = record.session_id.as_deref() {
        match &evidence.old_session {
            SessionLookup::Present(session) => {
                return session.id == recorded_id
                    && session_record_matches(record, session)
                    && session_matches(session);
            }
            _ => {
                return evidence
                    .reverse_lookup_session
                    .as_ref()
                    .is_some_and(|session| session.id == recorded_id && session_matches(session));
            }
        }
    }
    evidence
        .reverse_lookup_session
        .as_ref()
        .is_some_and(|session| session.newly_created_by_anchor && session_matches(session))
}

fn session_record_matches(record: &TrustedStartupRecord, session: &LiveSession) -> bool {
    record.session_id.as_deref() == Some(session.id.as_str())
        && record.session_path.as_deref() == Some(session.path.as_str())
        && record.session_user == Some(session.uid)
        && record.session_seat.as_deref() == Some(session.seat.as_str())
        && record.session_class.as_deref() == Some(session.class.as_str())
        && record.session_leader == Some(session.leader)
        && record.session_scope.as_deref() == Some(session.scope.as_str())
        && record.session_timestamp_monotonic == Some(session.timestamp_monotonic)
}

fn original_anchor_identity_live(
    record: &TrustedStartupRecord,
    evidence: &ReconcileEvidence,
) -> bool {
    let (Some(pid), Some(start_time)) = (record.anchor_pid, record.anchor_start_time) else {
        return false;
    };
    let Some(live) = &evidence.live_anchor else {
        return false;
    };
    live.pid == pid && live.start_time == start_time && live.pidfd_alive && live.pidfd_points_to_pid
}

/// Classify one trusted startup record from current authority facts. Only
/// `Exited` and `Released` delete the record; every unproven or replaced
/// object is `Quarantine` and retains it.
pub fn reconcile_startup_record(
    record: &TrustedStartupRecord,
    evidence: &ReconcileEvidence,
) -> ReconciliationDecision {
    if record.validate().is_err()
        || !evidence.manager_authority_matches
        || !evidence.logind_authority_matches
        || !evidence.logind_readable
    {
        return ReconciliationDecision::quarantine();
    }
    // Two possible live instances, or an instance whose InvocationID/MainPID
    // does not match the record, is identity competition: never signal.
    if evidence.live_units.len() > 1 {
        return ReconciliationDecision::quarantine();
    }
    if let Some(live) = evidence.live_units.first() {
        if record.invocation_id.is_none()
            || live.unit != record.unit_instance
            || live.invocation_id != record.invocation_id
            || live.main_pid != record.bootstrap_pid
            || live.main_pid_start_time != record.bootstrap_start_time
        {
            return ReconciliationDecision::quarantine();
        }
    }

    let bootstrap_matches = bootstrap_identity_matches(record, evidence);
    let anchor_matches = anchor_identity_matches(record, evidence);
    let mut decision = ReconciliationDecision::quarantine();
    if evidence.manager_authority_matches
        && evidence.logind_authority_matches
        && evidence.logind_readable
    {
        // A verified group may be cleaned up while the Seat stays isolated;
        // a replaced PID/InvocationID never inherits that qualification.
        decision.may_signal_bootstrap = bootstrap_matches
            && evidence
                .live_bootstrap
                .as_ref()
                .is_some_and(|p| p.pidfd_alive);
        decision.may_signal_anchor =
            anchor_matches && evidence.live_anchor.as_ref().is_some_and(|p| p.pidfd_alive);
    }

    let unit_clean = evidence.live_units.is_empty() && evidence.start_job_quiescent;
    let bootstrap_absent = evidence.live_bootstrap.is_none();
    let anchor_absent = evidence.live_anchor.is_none();

    // PAM was never released: only an explicit logind "no old Session" and
    // no pending control/device/scanout may classify the record as exited.
    // Not having reached the TakeControl barrier is a stage proof that this
    // attempt never created a control request, device share, copy or scanout.
    if !record.pam_allowed {
        if record.take_control_pending {
            return decision;
        }
        // :116 requires logind to explicitly confirm no old Session. The
        // only exception is :120: an unknown StartUnit receipt left the
        // record at its pre-start stage with no InvocationID yet, so the
        // stage record itself proves PAM was never released. A record that
        // already carries an InvocationID is checked against logind's
        // explicit absence.
        let unknown_start_stage =
            record.stage == StartupStage::BeforeStartUnit && record.invocation_id.is_none();
        let session_absent = match &evidence.old_session {
            SessionLookup::Missing => evidence.reverse_lookup_session.is_none(),
            SessionLookup::Unknown => {
                unknown_start_stage && evidence.reverse_lookup_session.is_none()
            }
            SessionLookup::Present(_) => false,
        };
        if unit_clean && bootstrap_absent && anchor_absent && session_absent {
            return ReconciliationDecision {
                outcome: ReconcileOutcome::Exited,
                may_signal_bootstrap: false,
                may_signal_anchor: false,
                may_close_session: None,
                delete_record: true,
                retain_record: false,
            };
        }
        return decision;
    }

    // PAM was released. A live, verified original session may be closed only
    // through the still-live PAM handle/creator; it is not "released" until
    // the session is actually gone.
    let mut session_gone = false;
    match record.session_id.as_deref() {
        Some(_) => match &evidence.old_session {
            SessionLookup::Missing => {
                session_gone = evidence.reverse_lookup_session.is_none();
            }
            SessionLookup::Present(session) => {
                if session_record_matches(record, session)
                    && evidence.pam_handle_live
                    && original_anchor_identity_live(record, evidence)
                {
                    decision.may_close_session = Some(session.id.clone());
                }
            }
            SessionLookup::Unknown => {}
        },
        None => match &evidence.old_session {
            SessionLookup::Missing => {
                if let Some(session) = &evidence.reverse_lookup_session {
                    if session.newly_created_by_anchor
                        && session.leader == record.anchor_pid.unwrap_or(0)
                        && session.uid == record.expected_uid
                        && session.seat == record.system_seat
                        && session.class == "greeter"
                        && original_anchor_identity_live(record, evidence)
                    {
                        if evidence.pam_handle_live {
                            decision.may_close_session = Some(session.id.clone());
                        }
                    } else {
                        return decision;
                    }
                } else {
                    // Current logind confirms no Session remains; the creator
                    // need not be re-proved when there is nothing to clean.
                    session_gone = true;
                }
            }
            SessionLookup::Present(_) | SessionLookup::Unknown => {
                if let Some(session) = &evidence.reverse_lookup_session {
                    if session.newly_created_by_anchor
                        && session.leader == record.anchor_pid.unwrap_or(0)
                        && session.uid == record.expected_uid
                        && session.seat == record.system_seat
                        && session.class == "greeter"
                        && evidence.pam_handle_live
                        && original_anchor_identity_live(record, evidence)
                    {
                        decision.may_close_session = Some(session.id.clone());
                    }
                }
            }
        },
    }

    // If the record never reached the TakeControl barrier, the stage proof
    // establishes that there is no control request, device share, copy or
    // scanout for this attempt. Otherwise each obligation must be proven
    // independently by the authority that owns it.
    let control_clean = if record.take_control_pending {
        evidence.control_client_disconnected == Some(true)
            && evidence.device_shares_settled
            && evidence.copies_settled
    } else {
        true
    };
    let scanout_clean = if record.take_control_pending {
        match evidence.scanout {
            ScanoutSettlement::Stopped => true,
            ScanoutSettlement::SafeReplacement => evidence.rescue.as_ref().is_some_and(|rescue| {
                rescue.matches(record) && rescue.outcome == ScanoutSettlement::SafeReplacement
            }),
            ScanoutSettlement::Unproven => false,
        }
    } else {
        true
    };
    if unit_clean
        && bootstrap_absent
        && anchor_absent
        && session_gone
        && control_clean
        && scanout_clean
    {
        return ReconciliationDecision {
            outcome: ReconcileOutcome::Released,
            may_signal_bootstrap: false,
            may_signal_anchor: false,
            may_close_session: None,
            delete_record: true,
            retain_record: false,
        };
    }
    decision
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReconciliationReport {
    pub quarantined_seats: BTreeSet<String>,
    pub retained_records: Vec<String>,
    pub deleted_records: Vec<String>,
    pub cleaned_temporaries: Vec<String>,
    pub unlocated_untrusted: bool,
}

/// Old-generation obligations supplied to the start gate before a new unit
/// instance may be started. A prior record for this unit must have been
/// independently reconciled and deleted; if there was no prior record, the
/// empty initial state must be proven field by field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartPrerequisites {
    pub reconciliation: ReconciliationReport,
    pub initial_state: Option<InitialStateEvidence>,
}

impl StartPrerequisites {
    pub fn permits_start(&self, unit_instance: &str, seat: &str) -> bool {
        if self.reconciliation.unlocated_untrusted
            || self.reconciliation.quarantined_seats.contains(seat)
            || self
                .reconciliation
                .retained_records
                .iter()
                .any(|record| record == unit_instance)
        {
            return false;
        }
        if self
            .reconciliation
            .deleted_records
            .iter()
            .any(|record| record == unit_instance)
        {
            return true;
        }
        self.initial_state
            .as_ref()
            .is_some_and(no_record_initial_state_proven)
    }
}

/// Replay all final records in the trusted directory against independently
/// supplied current-authority facts. Untrusted records are never used for
/// cleanup; an unlocatable one blocks every unproven candidate.
pub fn reconcile_trusted_records(
    store: &TrustedStartupStore,
    configured: &[(String, String)],
    evidence_for: &mut dyn FnMut(&TrustedStartupRecord) -> ReconcileEvidence,
) -> Result<ReconciliationReport, RecordError> {
    reconcile_trusted_records_with_session_closer(
        store,
        configured,
        evidence_for,
        &mut |_record, _session_id| false,
    )
}

/// Replay final records with an optional closer for the `:121` branch: only
/// the proven original creator's same PAM handle may close a still-live
/// original session, and the record is deleted only after the closer reports
/// the old object gone and the authority facts are re-read.
pub fn reconcile_trusted_records_with_session_closer(
    store: &TrustedStartupStore,
    configured: &[(String, String)],
    evidence_for: &mut dyn FnMut(&TrustedStartupRecord) -> ReconcileEvidence,
    close_session: &mut dyn FnMut(&TrustedStartupRecord, &str) -> bool,
) -> Result<ReconciliationReport, RecordError> {
    let listing = store.list()?;
    let cleaned_temporaries = store.cleanup_temporaries()?;
    let mut report = ReconciliationReport {
        cleaned_temporaries,
        ..ReconciliationReport::default()
    };
    let seat_for_unit = |unit_instance: &str| -> Option<String> {
        configured
            .iter()
            .find(|(unit, _)| unit == unit_instance)
            .map(|(_, seat)| seat.clone())
    };
    for entry in listing.finals {
        match entry.outcome {
            Ok(record) => {
                let Some(seat) = seat_for_unit(&record.unit_instance) else {
                    report.unlocated_untrusted = true;
                    report.retained_records.push(record.unit_instance);
                    continue;
                };
                let evidence = evidence_for(&record);
                let mut decision = reconcile_startup_record(&record, &evidence);
                if let Some(session_id) = decision.may_close_session.clone() {
                    if close_session(&record, &session_id) {
                        let after_close = evidence_for(&record);
                        decision = reconcile_startup_record(&record, &after_close);
                    } else {
                        decision.delete_record = false;
                        decision.retain_record = true;
                    }
                    // A second round may never ask to close another session
                    // from the same record; one original creator closes once.
                    decision.may_close_session = None;
                }
                if decision.delete_record {
                    let deleted = store.delete(&record.unit_instance)?;
                    let readback = if deleted {
                        store.read(&record.unit_instance)
                    } else {
                        Ok(Some(record.clone()))
                    };
                    if deleted && matches!(readback, Ok(None)) {
                        report.deleted_records.push(record.unit_instance);
                    } else {
                        report.quarantined_seats.insert(seat);
                        report.retained_records.push(record.unit_instance);
                    }
                } else {
                    report.quarantined_seats.insert(seat);
                    report.retained_records.push(record.unit_instance);
                }
            }
            Err(_) => {
                let unit_instance = entry.unit_instance.unwrap_or_default();
                if let Some(seat) = seat_for_unit(&unit_instance) {
                    report.quarantined_seats.insert(seat);
                    report.retained_records.push(entry.file_name);
                } else {
                    report.unlocated_untrusted = true;
                    report.retained_records.push(entry.file_name);
                }
            }
        }
    }
    Ok(report)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartUnitUnknownOutcome {
    ContinueWithInstance {
        invocation_id: String,
        bootstrap_pid: u32,
        bootstrap_start_time: u64,
    },
    Exited,
    Quarantine,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownStartEvidence {
    pub old_session: SessionLookup,
    pub live_anchor: Option<LiveProcess>,
    pub anchor_liveness_readable: bool,
    pub control_client_disconnected: Option<bool>,
    pub device_shares_settled: bool,
    pub copies_settled: bool,
    pub scanout: ScanoutSettlement,
    pub rescue: Option<RescueConfirmation>,
}

/// Classify an unknown `StartUnit` receipt for a pre-start record. Only a
/// unique live instance with a matching manager InvocationID/MainPID and
/// pidfd may continue; only a manager-confirmed idle unit with no residual
/// Session/control/device/scanout may be treated as exited.
pub fn classify_unknown_start_unit(
    pre_record: &TrustedStartupRecord,
    live_units: &[LiveUnitInstance],
    start_job_quiescent: bool,
    bootstrap_pidfd_matches: Option<bool>,
    evidence: &UnknownStartEvidence,
) -> StartUnitUnknownOutcome {
    if pre_record.validate().is_err()
        || pre_record.stage != StartupStage::BeforeStartUnit
        || pre_record.invocation_id.is_some()
    {
        return StartUnitUnknownOutcome::Quarantine;
    }
    if live_units.len() > 1 {
        return StartUnitUnknownOutcome::Quarantine;
    }
    if let Some(live) = live_units.first() {
        let Some(invocation_id) = live
            .invocation_id
            .as_deref()
            .filter(|value| !value.is_empty())
        else {
            return StartUnitUnknownOutcome::Quarantine;
        };
        let (Some(pid), Some(start_time)) = (live.main_pid, live.main_pid_start_time) else {
            return StartUnitUnknownOutcome::Quarantine;
        };
        if live.unit != pre_record.unit_instance
            || !live.active
            || bootstrap_pidfd_matches != Some(true)
        {
            return StartUnitUnknownOutcome::Quarantine;
        }
        return StartUnitUnknownOutcome::ContinueWithInstance {
            invocation_id: invocation_id.to_string(),
            bootstrap_pid: pid,
            bootstrap_start_time: start_time,
        };
    }
    // Only the exit path needs independent exclusion of residual anchor
    // evidence; a unique matched live instance already returned above and
    // carries no PAM release.
    if !evidence.anchor_liveness_readable || evidence.live_anchor.is_some() {
        return StartUnitUnknownOutcome::Quarantine;
    }
    if !start_job_quiescent {
        return StartUnitUnknownOutcome::Quarantine;
    }
    let session_clean = match evidence.old_session {
        SessionLookup::Missing => true,
        // :120: when the record proves PAM was never released, the Session
        // obligation is already absent for this attempt; a live Session is
        // still refused rather than overwritten.
        SessionLookup::Unknown => !pre_record.pam_allowed,
        SessionLookup::Present(_) => false,
    };
    if !session_clean {
        return StartUnitUnknownOutcome::Quarantine;
    }
    let stage_proves_no_control = !pre_record.take_control_pending && !pre_record.pam_allowed;
    let control_clean = if stage_proves_no_control {
        true
    } else {
        evidence.control_client_disconnected == Some(true)
            && evidence.device_shares_settled
            && evidence.copies_settled
    };
    let scanout_clean = if stage_proves_no_control {
        true
    } else {
        match evidence.scanout {
            ScanoutSettlement::Stopped => true,
            ScanoutSettlement::SafeReplacement => evidence.rescue.as_ref().is_some_and(|rescue| {
                rescue.matches(pre_record) && rescue.outcome == ScanoutSettlement::SafeReplacement
            }),
            ScanoutSettlement::Unproven => false,
        }
    };
    if !control_clean || !scanout_clean {
        return StartUnitUnknownOutcome::Quarantine;
    }
    StartUnitUnknownOutcome::Exited
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecStartEntry {
    pub path: String,
    pub argv: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputTarget {
    Journal,
    JournalConsole,
    Kmsg,
    KmsgConsole,
    Other,
}

fn parse_output_target(value: &str) -> Result<OutputTarget, String> {
    match value {
        "journal" => Ok(OutputTarget::Journal),
        "journal+console" => Ok(OutputTarget::JournalConsole),
        "kmsg" => Ok(OutputTarget::Kmsg),
        "kmsg+console" => Ok(OutputTarget::KmsgConsole),
        "inherit" | "null" | "tty" | "socket" => Ok(OutputTarget::Other),
        _ => {
            for prefix in ["fd:", "file:", "append:", "truncate:"] {
                if let Some(argument) = value.strip_prefix(prefix) {
                    if !argument.is_empty() {
                        return Ok(OutputTarget::Other);
                    }
                    return Err(format!("empty {prefix} output argument in {value:?}"));
                }
            }
            Err(format!(
                "unsupported StandardOutput/StandardError value {value:?}"
            ))
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveServiceSettings {
    pub user: String,
    pub group: String,
    pub dynamic_user: bool,
    pub supplementary_groups: Vec<String>,
    pub ambient_capabilities: u64,
    pub capability_bounding_set: u64,
    pub restart: String,
    pub kill_mode: String,
    pub collect_mode: String,
    pub inaccessible_paths: Vec<String>,
    pub slice: String,
    pub standard_output: OutputTarget,
    pub standard_error: OutputTarget,
    pub log_namespace: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveUnitDependencies {
    pub default_dependencies: bool,
    pub requisite: Vec<String>,
    pub after: Vec<String>,
    pub stop_propagated_from: Vec<String>,
    pub binds_to: Vec<String>,
    pub part_of: Vec<String>,
    pub wants: Vec<String>,
    pub requires: Vec<String>,
    pub wanted_by: Vec<String>,
    pub required_by: Vec<String>,
    pub bound_by: Vec<String>,
    pub consists_of: Vec<String>,
    pub requisite_of: Vec<String>,
    pub upheld_by: Vec<String>,
    pub triggered_by: Vec<String>,
    pub on_success_of: Vec<String>,
    pub on_failure_of: Vec<String>,
    pub reload_propagated_from: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitSnapshot {
    pub unit: String,
    pub load_state: String,
    pub active_state: String,
    pub sub_state: String,
    pub invocation_id: Option<String>,
    pub main_pid: Option<u32>,
    pub main_pid_start_time: Option<u64>,
    pub job_id: Option<u32>,
    pub job_type: Option<String>,
    pub job_path: Option<String>,
    /// Effective unit file the manager resolved for this name, plus any
    /// drop-in fragments. A protected per-seat template must resolve to its
    /// packaged unit file with no conflicting drop-ins.
    pub fragment_path: Option<String>,
    pub drop_in_paths: Vec<String>,
    /// Effective `Service.ExecStart` read from the manager. A per-seat unit
    /// must resolve to exactly the protected narrow bootstrap entry, so an
    /// absent property is missing evidence rather than an empty command.
    pub exec_start: Option<Vec<ExecStartEntry>>,
    /// Effective identity, restart and isolation settings read from the
    /// manager's Service interface. `None` means the property was not proven.
    pub services: Option<EffectiveServiceSettings>,
    /// Effective dependency properties read from the manager's Unit
    /// interface. `None` means the properties were not proven.
    pub dependencies: Option<EffectiveUnitDependencies>,
}

impl UnitSnapshot {
    pub fn is_active_or_queued(&self) -> bool {
        matches!(
            self.active_state.as_str(),
            "active" | "activating" | "reloading" | "deactivating"
        ) || self.job_id.is_some()
            || self.job_type.is_some()
    }

    pub fn to_live_instance(&self) -> LiveUnitInstance {
        LiveUnitInstance {
            unit: self.unit.clone(),
            invocation_id: self.invocation_id.clone(),
            main_pid: self.main_pid,
            main_pid_start_time: self.main_pid_start_time,
            active: self.is_active_or_queued(),
            job_pending: self.job_id.is_some() || self.job_type.is_some(),
        }
    }
}

fn declared_template_slice(text: &str) -> Result<Option<String>, String> {
    let parsed = parse_unit_text(text);
    let mut declared = parsed
        .iter()
        .filter(|(key, _)| key == "Service.Slice")
        .map(|(_, value)| value.trim().to_string());
    let Some(value) = declared.next() else {
        return Ok(None);
    };
    if declared.next().is_some() {
        return Err("anchor template declares Service.Slice more than once".to_string());
    }
    if value.is_empty() || value.split_whitespace().count() != 1 {
        return Err("anchor template Service.Slice must be one non-empty slice unit".to_string());
    }
    Ok(Some(value))
}

pub fn expected_template_slice(template_unit: &str, template_text: &str) -> Result<String, String> {
    if let Some(declared) = declared_template_slice(template_text)? {
        return Ok(declared);
    }
    let prefix = template_unit.strip_suffix("@.service").ok_or_else(|| {
        format!("template unit {template_unit} is not an instantiated service template")
    })?;
    let escaped = systemd_escape_string(prefix).map_err(|err| err.to_string())?;
    Ok(format!("system-{escaped}.slice"))
}

fn journal_ordering_required(standard_output: OutputTarget, standard_error: OutputTarget) -> bool {
    let journal = |value: OutputTarget| {
        matches!(
            value,
            OutputTarget::Journal
                | OutputTarget::JournalConsole
                | OutputTarget::Kmsg
                | OutputTarget::KmsgConsole
        )
    };
    journal(standard_output) || journal(standard_error)
}

fn require_edge_set(
    unit: &str,
    name: &str,
    values: &[String],
    expected: &BTreeSet<String>,
) -> Result<(), String> {
    if let Some(unexpected) = values.iter().find(|value| !expected.contains(*value)) {
        return Err(format!(
            "effective unit {unit} has unexpected {name}={unexpected}"
        ));
    }
    if let Some(missing) = expected.iter().find(|value| !values.contains(value)) {
        return Err(format!("effective unit {unit} lacks {name}={missing}"));
    }
    Ok(())
}

/// Validate that the manager resolved the expected effective unit file and
/// has no conflicting drop-ins for it. An absent or mismatched fragment is
/// missing evidence, never treated as the packaged template.
#[allow(clippy::too_many_arguments)]
pub fn validate_effective_unit(
    snapshot: &UnitSnapshot,
    unit: &str,
    template_unit: &str,
    expected_fragment_path: &str,
    expected_slice: &str,
    expected_executable: &Path,
    config_path: &Path,
    service_account: &str,
) -> Result<(), String> {
    if snapshot.unit != unit {
        return Err(format!(
            "effective unit snapshot is for {} instead of {unit}",
            snapshot.unit
        ));
    }
    if snapshot.load_state != "loaded" {
        return Err(format!(
            "effective unit {unit} is not loaded (state {})",
            snapshot.load_state
        ));
    }
    let fragment = snapshot
        .fragment_path
        .as_deref()
        .ok_or_else(|| format!("effective unit {unit} has no resolved fragment path"))?;
    if fragment != expected_fragment_path {
        return Err(format!(
            "effective unit {unit} resolved to fragment {fragment}, expected the installed template {expected_fragment_path}"
        ));
    }
    let file_name = Path::new(fragment)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("");
    let template_file = template_unit.replace("%i", "").replace("%s", "");
    if file_name != unit && file_name != template_unit && file_name != template_file {
        return Err(format!(
            "effective unit {unit} resolved to unexpected fragment {fragment}"
        ));
    }
    if !snapshot.drop_in_paths.is_empty() {
        return Err(format!(
            "effective unit {unit} has conflicting drop-ins: {:?}",
            snapshot.drop_in_paths
        ));
    }
    let exec_start = snapshot
        .exec_start
        .as_ref()
        .ok_or_else(|| format!("effective unit {unit} has no readable ExecStart"))?;
    if exec_start.len() != 1 {
        return Err(format!(
            "effective unit {unit} must have exactly one ExecStart, found {}",
            exec_start.len()
        ));
    }
    let entry = &exec_start[0];
    let expected_path = expected_executable.to_string_lossy();
    if entry.path != expected_path {
        return Err(format!(
            "effective unit {unit} ExecStart path {} does not match the protected anchor executable {expected_path}",
            entry.path
        ));
    }
    let config = config_path.to_string_lossy();
    let expected_tail = [
        "--session-bootstrap",
        "--deployment-config",
        config.as_ref(),
        "--unit-instance",
    ];
    let argv = &entry.argv;
    // systemd's `%N` expands to the full unit name without its type suffix;
    // the template passes `%N` to the narrow bootstrap. A bare instance spec
    // (`%i`) is not the same entry contract and is refused here.
    let n_form = unit.strip_suffix(".service").unwrap_or(unit);
    let shape_ok = argv.len() == 6
        && argv[0] == entry.path
        && argv[1] == expected_tail[0]
        && argv[2] == expected_tail[1]
        && argv[3] == expected_tail[2]
        && argv[4] == expected_tail[3]
        && argv[5] == n_form;
    if !shape_ok {
        return Err(format!(
            "effective unit {unit} ExecStart argv {:?} does not match the protected narrow bootstrap entry",
            entry.argv
        ));
    }
    let services = snapshot.services.as_ref().ok_or_else(|| {
        format!("effective unit {unit} has no readable Service identity or isolation properties")
    })?;
    if services.user != service_account || services.group != service_account {
        return Err(format!(
            "effective unit {unit} runs as {}/{} instead of the protected service account {service_account}",
            services.user, services.group
        ));
    }
    if services.dynamic_user {
        return Err(format!(
            "effective unit {unit} must not use DynamicUser for the protected service account"
        ));
    }
    if !services.supplementary_groups.is_empty() {
        return Err(format!(
            "effective unit {unit} has unexpected supplementary groups {:?}",
            services.supplementary_groups
        ));
    }
    if services.ambient_capabilities != CAP_SETUID_MASK {
        return Err(format!(
            "effective unit {unit} AmbientCapabilities={:#x} must grant only CAP_SETUID ({CAP_SETUID_MASK:#x}) for the anchor PAM lifecycle",
            services.ambient_capabilities
        ));
    }
    if services.capability_bounding_set != CAP_SETUID_MASK {
        return Err(format!(
            "effective unit {unit} CapabilityBoundingSet={:#x} must be limited to CAP_SETUID ({CAP_SETUID_MASK:#x})",
            services.capability_bounding_set
        ));
    }
    if services.restart != "no" {
        return Err(format!(
            "effective unit {unit} has Restart={} instead of no",
            services.restart
        ));
    }
    if services.kill_mode != "control-group" {
        return Err(format!(
            "effective unit {unit} has KillMode={} instead of the packaged control-group mode",
            services.kill_mode
        ));
    }
    if services.collect_mode != "inactive-or-failed" {
        return Err(format!(
            "effective unit {unit} has CollectMode={} instead of inactive-or-failed",
            services.collect_mode
        ));
    }
    for hidden in [MANAGED_SESSIONS_DIR, RESCUE_CONSUMED_DIR] {
        if !services
            .inaccessible_paths
            .iter()
            .any(|path| path == hidden)
        {
            return Err(format!(
                "effective unit {unit} does not hide {hidden} from the anchor view"
            ));
        }
    }
    if services.slice.is_empty() {
        return Err(format!("effective unit {unit} has no readable Slice"));
    }
    if services.slice != expected_slice {
        return Err(format!(
            "effective unit {unit} Slice={} does not match the verified template slice {expected_slice}",
            services.slice
        ));
    }
    if !services.log_namespace.is_empty() {
        return Err(format!(
            "effective unit {unit} declares LogNamespace={}, which is not supported",
            services.log_namespace
        ));
    }
    let dependencies = snapshot
        .dependencies
        .as_ref()
        .ok_or_else(|| format!("effective unit {unit} has no readable dependency properties"))?;
    for (name, values) in [
        ("Requisite", &dependencies.requisite),
        ("StopPropagatedFrom", &dependencies.stop_propagated_from),
    ] {
        if values.len() != 1 || values[0] != "seatloomd.service" {
            return Err(format!(
                "effective unit {unit} must have exactly {name}=seatloomd.service"
            ));
        }
    }
    let mut expected_after: BTreeSet<String> =
        BTreeSet::from(["seatloomd.service".to_string(), services.slice.clone()]);
    let mut expected_requires: BTreeSet<String> = BTreeSet::from([services.slice.clone()]);
    if dependencies.default_dependencies {
        expected_after.insert("sysinit.target".to_string());
        expected_after.insert("basic.target".to_string());
        expected_requires.insert("sysinit.target".to_string());
    }
    if journal_ordering_required(services.standard_output, services.standard_error) {
        expected_after.insert("systemd-journald.socket".to_string());
    }
    require_edge_set(unit, "After", &dependencies.after, &expected_after)?;
    require_edge_set(unit, "Requires", &dependencies.requires, &expected_requires)?;
    for (name, values) in [
        ("BindsTo", &dependencies.binds_to),
        ("PartOf", &dependencies.part_of),
        ("Wants", &dependencies.wants),
    ] {
        if !values.is_empty() {
            return Err(format!(
                "effective unit {unit} must not set {name}: {values:?}"
            ));
        }
    }
    for (name, values) in [
        ("WantedBy", &dependencies.wanted_by),
        ("RequiredBy", &dependencies.required_by),
        ("BoundBy", &dependencies.bound_by),
        ("ConsistsOf", &dependencies.consists_of),
        ("RequisiteOf", &dependencies.requisite_of),
        ("UpheldBy", &dependencies.upheld_by),
        ("TriggeredBy", &dependencies.triggered_by),
        ("OnSuccessOf", &dependencies.on_success_of),
        ("OnFailureOf", &dependencies.on_failure_of),
        ("ReloadPropagatedFrom", &dependencies.reload_propagated_from),
    ] {
        if !values.is_empty() {
            return Err(format!(
                "effective unit {unit} must not be pulled by {name}: {values:?}"
            ));
        }
    }
    Ok(())
}

/// Verified installation of the static per-seat template: the manager's
/// unit-file state, the resolved fragment path and the same opened fragment
/// whose owner, mode and text were validated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledTemplate {
    pub path: String,
    pub unit_file_state: String,
    pub fragment_owner: u32,
    pub fragment_mode: u32,
    pub fragment_text: String,
}

/// Validate the installed template fragment as the protected supervision
/// contract: static installation, root/service-owned non-group/other-writable
/// file, and the full unit text that carries the fixed entry and isolation.
pub fn validate_installed_template(
    installed: &InstalledTemplate,
    service_uid: u32,
    service_account: &str,
    expected_executable: &Path,
    config_path: &Path,
) -> Result<(), String> {
    if installed.unit_file_state != "static" {
        return Err(format!(
            "per-seat template state is {:?}, expected static",
            installed.unit_file_state
        ));
    }
    let path = Path::new(&installed.path);
    if !path.is_absolute() {
        return Err(format!(
            "per-seat template fragment path {:?} is not absolute",
            installed.path
        ));
    }
    if installed.fragment_owner != 0 && installed.fragment_owner != service_uid {
        return Err(format!(
            "per-seat template fragment {} is owned by untrusted UID {}",
            installed.path, installed.fragment_owner
        ));
    }
    if installed.fragment_mode & 0o022 != 0 {
        return Err(format!(
            "per-seat template fragment {} mode {:04o} is writable by group or other",
            installed.path, installed.fragment_mode
        ));
    }
    validate_anchor_unit_template_text(&installed.fragment_text)?;
    let parsed = parse_unit_text(&installed.fragment_text);
    let values = |name: &str| -> Vec<String> {
        parsed
            .iter()
            .filter(|(key, _)| key == name)
            .map(|(_, value)| value.clone())
            .collect()
    };
    for required in ["Service.User", "Service.Group"] {
        let declared = values(required);
        if declared.is_empty() || declared.iter().any(|value| value != service_account) {
            return Err(format!(
                "per-seat template {required} must match the configured service account {service_account}"
            ));
        }
    }
    let exec_start = values("Service.ExecStart");
    if exec_start.len() != 1 {
        return Err("per-seat template lacks Service.ExecStart".to_string());
    }
    let tokens: Vec<&str> = exec_start[0].split_whitespace().collect();
    let expected_path = expected_executable.to_string_lossy();
    let config = config_path.to_string_lossy();
    let expected = [
        expected_path.as_ref(),
        "--session-bootstrap",
        "--deployment-config",
        config.as_ref(),
        "--unit-instance",
    ];
    if tokens.len() != 6 {
        return Err(
            "per-seat template ExecStart must be the single fixed narrow bootstrap entry"
                .to_string(),
        );
    }
    if tokens[0] != expected[0] {
        return Err(format!(
            "per-seat template ExecStart path {} does not match the protected anchor executable {}",
            tokens[0], expected[0]
        ));
    }
    for (index, required) in expected.iter().enumerate().skip(1) {
        if tokens[index] != *required {
            return Err(format!(
                "per-seat template ExecStart lacks the fixed {required} entry"
            ));
        }
    }
    if tokens[5] != "%N" {
        return Err("per-seat template ExecStart must pass the unit instance as %N".to_string());
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartUnitError {
    Refused(String),
    Rejected(String),
    Unknown(String),
}

impl std::fmt::Display for StartUnitError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StartUnitError::Refused(reason) => write!(formatter, "refused: {reason}"),
            StartUnitError::Rejected(reason) => write!(formatter, "rejected: {reason}"),
            StartUnitError::Unknown(reason) => write!(formatter, "unknown: {reason}"),
        }
    }
}

pub trait SystemdManager: Send + Sync {
    fn manager_owner(&self) -> Result<String, String>;
    fn systemd_version(&self, owner: Option<&str>) -> Result<u32, String>;
    fn start_unit_fail(&self, owner: Option<&str>, unit: &str) -> Result<String, StartUnitError>;
    fn unit_snapshot(
        &self,
        owner: Option<&str>,
        unit: &str,
    ) -> Result<Option<UnitSnapshot>, String>;
    fn list_units(&self, owner: Option<&str>) -> Result<Vec<UnitSnapshot>, String>;
    fn template_installation(
        &self,
        owner: Option<&str>,
        template: &str,
    ) -> Result<Option<InstalledTemplate>, String>;
}

/// Check the release-declared systemd floor before any unit action.
pub fn ensure_systemd_version(config: &DeploymentConfig, version: u32) -> Result<(), String> {
    if version < config.systemd_version_min {
        return Err(format!(
            "unconfigured: systemd {version} is below the declared supported minimum {}",
            config.systemd_version_min
        ));
    }
    Ok(())
}

/// Check the release-declared logind floor. The caller supplies the version
/// from a source it has already bound to the current authority.
pub fn ensure_logind_version(config: &DeploymentConfig, version: u32) -> Result<(), String> {
    if version < config.logind_version_min {
        return Err(format!(
            "unconfigured: logind {version} is below the declared supported minimum {}",
            config.logind_version_min
        ));
    }
    Ok(())
}

/// Validate the installed static template and the exact per-seat unit the
/// configured template resolves to. Every extra isolation or dependency
/// constraint is refused before the caller may issue StartUnit.
pub fn verify_anchor_unit_supervision(
    manager: &dyn SystemdManager,
    config: &DeploymentConfig,
    config_path: &Path,
    unit_instance: &str,
) -> Result<InstalledTemplate, String> {
    let owner = manager.manager_owner()?;
    verify_anchor_unit_supervision_on(manager, &owner, config, config_path, unit_instance)
}

/// Bound variant used by the start gate: every manager call uses the same
/// unique owner and the caller rechecks that owner before issuing StartUnit.
pub fn verify_anchor_unit_supervision_on(
    manager: &dyn SystemdManager,
    owner: &str,
    config: &DeploymentConfig,
    config_path: &Path,
    unit_instance: &str,
) -> Result<InstalledTemplate, String> {
    let version = manager.systemd_version(Some(owner))?;
    ensure_systemd_version(config, version)?;
    let template_unit = config.template_unit_name().map_err(|err| err.to_string())?;
    let installed = manager
        .template_installation(Some(owner), &template_unit)?
        .ok_or_else(|| format!("per-seat unit template {template_unit} is not installed"))?;
    validate_installed_template(
        &installed,
        config.service_uid,
        &config.service_account,
        &config.anchor_executable,
        config_path,
    )?;
    let expected_slice = expected_template_slice(&template_unit, &installed.fragment_text)?;
    let snapshot = manager
        .unit_snapshot(Some(owner), unit_instance)?
        .ok_or_else(|| {
            format!(
                "per-seat unit instance {unit_instance} is not loadable from the installed template {template_unit}"
            )
        })?;
    validate_effective_unit(
        &snapshot,
        unit_instance,
        &template_unit,
        &installed.path,
        &expected_slice,
        &config.anchor_executable,
        config_path,
        &config.service_account,
    )?;
    if snapshot.is_active_or_queued() {
        return Err(format!(
            "unit instance {unit_instance} already has an active or queued instance"
        ));
    }
    Ok(installed)
}

/// Start one configured per-seat template instance. The configured template,
/// version floor and effective dependency set are checked first; a refusal
/// makes zero StartUnit calls. After StartUnit returns, the final record is
/// read back and must still equal the pre-start record exactly; an advanced
/// record belongs only to the protected bootstrap handoff, not this return
/// path.
pub fn start_anchor_unit(
    manager: &dyn SystemdManager,
    store: &TrustedStartupStore,
    config: &DeploymentConfig,
    config_path: &Path,
    system_seat: &str,
    prerequisites: &StartPrerequisites,
) -> Result<String, StartUnitError> {
    let unit_instance = config
        .unit_for_system_seat(system_seat)
        .map_err(|err| StartUnitError::Refused(err.to_string()))?;
    let slot = startup_slot(store.slot_key(&unit_instance));
    let held = store
        .hold_slot(&unit_instance, &slot)
        .map_err(|err| match err {
            RecordError::Busy(_) => StartUnitError::Refused("startup slot busy".to_string()),
            other => StartUnitError::Refused(format!("startup slot: {other}")),
        })?;
    let pre_record = store
        .read(&unit_instance)
        .map_err(|err| StartUnitError::Refused(format!("startup record store: {err}")))?
        .ok_or_else(|| StartUnitError::Refused("missing pre-start record".to_string()))?;
    pre_record
        .validate()
        .map_err(|err| StartUnitError::Refused(format!("invalid pre-start record: {err}")))?;
    let template_unit = config
        .template_unit_name()
        .map_err(|err| StartUnitError::Refused(format!("configured template unit: {err}")))?;
    if pre_record.stage != StartupStage::BeforeStartUnit
        || pre_record.invocation_id.is_some()
        || pre_record.system_seat != system_seat
        || pre_record.expected_uid != config.service_uid
        || pre_record.unit_instance != unit_instance
        || pre_record.template_unit != template_unit
        || pre_record.boot_id != store.boot_id()
    {
        return Err(StartUnitError::Refused(
            "pre-start record does not match this configured start".to_string(),
        ));
    }
    if !prerequisites.permits_start(&unit_instance, system_seat) {
        return Err(StartUnitError::Refused(
            "prior startup obligations are not settled".to_string(),
        ));
    }
    let owner = manager
        .manager_owner()
        .map_err(|err| StartUnitError::Refused(format!("systemd authority: {err}")))?;
    verify_anchor_unit_supervision_on(manager, &owner, config, config_path, &unit_instance)
        .map_err(StartUnitError::Refused)?;
    let persisted = store
        .commit_and_read_back_held(&pre_record, &held)
        .map_err(|err| StartUnitError::Refused(format!("pre-start record write failed: {err}")))?;
    if persisted != pre_record {
        return Err(StartUnitError::Refused(
            "pre-start record readback differs".to_string(),
        ));
    }
    let current_owner = manager
        .manager_owner()
        .map_err(|err| StartUnitError::Refused(format!("systemd authority recheck: {err}")))?;
    if current_owner != owner {
        return Err(StartUnitError::Refused(
            "systemd authority changed before StartUnit".to_string(),
        ));
    }
    let rechecked = store
        .read(&unit_instance)
        .map_err(|err| StartUnitError::Refused(format!("startup record recheck: {err}")))?
        .ok_or_else(|| {
            StartUnitError::Refused("pre-start record disappeared before StartUnit".to_string())
        })?;
    if rechecked != pre_record {
        return Err(StartUnitError::Refused(
            "pre-start record changed before StartUnit".to_string(),
        ));
    }
    let job = manager.start_unit_fail(Some(&owner), &unit_instance)?;
    let final_record = store
        .read(&unit_instance)
        .map_err(|err| {
            StartUnitError::Unknown(format!("startup record readback after StartUnit: {err}"))
        })?
        .ok_or_else(|| {
            StartUnitError::Unknown("startup record missing after StartUnit".to_string())
        })?;
    if final_record != pre_record {
        return Err(StartUnitError::Unknown(
            "startup record changed after StartUnit".to_string(),
        ));
    }
    Ok(job)
}

fn parse_unit_text(text: &str) -> Vec<(String, String)> {
    let mut parsed = Vec::new();
    let mut section = String::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_string();
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        parsed.push((
            format!("{section}.{}", key.trim()),
            value.trim().to_string(),
        ));
    }
    parsed
}

/// Validate the packaged static template text. The template must require and
/// follow seatloomd, propagate stop only, and contain no automatic start,
/// restart or binding dependency.
pub fn validate_anchor_unit_template_text(text: &str) -> Result<(), String> {
    let keys = parse_unit_text(text);
    let values = |name: &str| -> Vec<String> {
        keys.iter()
            .filter(|(key, _)| key == name)
            .flat_map(|(_, value)| {
                value
                    .split_whitespace()
                    .map(str::to_string)
                    .collect::<Vec<_>>()
            })
            .collect()
    };
    for required in ["Unit.Requisite", "Unit.After", "Unit.StopPropagatedFrom"] {
        let entries = values(required);
        if entries.len() != 1 || entries[0] != "seatloomd.service" {
            return Err(format!(
                "anchor template must have exactly {required}=seatloomd.service"
            ));
        }
    }
    declared_template_slice(text)?;
    for forbidden in [
        "Unit.BindsTo",
        "Unit.PartOf",
        "Unit.Wants",
        "Unit.Requires",
        "Unit.WantedBy",
        "Unit.RequiredBy",
        "Unit.BoundBy",
        "Unit.ConsistsOf",
        "Unit.RequisiteOf",
        "Unit.UpheldBy",
        "Unit.TriggeredBy",
        "Unit.OnSuccessOf",
        "Unit.OnFailureOf",
        "Unit.ReloadPropagatedFrom",
        "Unit.Install.WantedBy",
        "Unit.Install.RequiredBy",
        "Install.WantedBy",
        "Install.RequiredBy",
        "Service.Restart",
        "Service.Alias",
        "Install.Alias",
    ] {
        if !values(forbidden).is_empty() {
            return Err(format!("anchor template must not set {forbidden}"));
        }
    }
    for required in ["Service.User", "Service.Group"] {
        if values(required).is_empty() {
            return Err(format!("anchor template lacks {required}"));
        }
    }
    if values("Service.User")
        .iter()
        .any(|user| user == "root" || user == "0")
    {
        return Err(
            "anchor template must run under the dedicated non-root service account".to_string(),
        );
    }
    for hidden in [MANAGED_SESSIONS_DIR, RESCUE_CONSUMED_DIR] {
        if !values("Service.InaccessiblePaths")
            .iter()
            .any(|path| path == hidden)
        {
            return Err(format!(
                "anchor template must hide {hidden} from the anchor mount view"
            ));
        }
    }
    if values("Service.KillMode")
        .iter()
        .any(|mode| mode != "control-group")
        || values("Service.KillMode").is_empty()
    {
        return Err("anchor template must set KillMode=control-group".to_string());
    }
    if values("Unit.CollectMode")
        .iter()
        .any(|mode| mode != "inactive-or-failed")
        || values("Unit.CollectMode").is_empty()
    {
        return Err("anchor template must set Unit CollectMode=inactive-or-failed".to_string());
    }
    if !values("Service.CollectMode").is_empty() || !values("Unit.KillMode").is_empty() {
        return Err("anchor template places KillMode/CollectMode in the wrong section".to_string());
    }
    if !values("Service.DynamicUser").is_empty() {
        return Err("anchor template must not set DynamicUser".to_string());
    }
    if !values("Service.SupplementaryGroups").is_empty() {
        return Err("anchor template must not add SupplementaryGroups".to_string());
    }
    for capability in [
        "Service.AmbientCapabilities",
        "Service.CapabilityBoundingSet",
    ] {
        let entries = values(capability);
        if entries.len() != 1 || entries[0] != "CAP_SETUID" {
            return Err(format!(
                "anchor template must set {capability}=CAP_SETUID for its limited PAM lifecycle elevation"
            ));
        }
    }
    Ok(())
}

pub struct SystemdDbusClient {
    connection: Connection,
    runtime: tokio::runtime::Runtime,
    call_timeout: Duration,
}

impl SystemdDbusClient {
    pub fn connect_system(call_timeout: Duration) -> Result<Self, String> {
        Self::connect(None, call_timeout)
    }

    pub fn connect_address(address: &str, call_timeout: Duration) -> Result<Self, String> {
        Self::connect(Some(address.to_string()), call_timeout)
    }

    fn connect(address: Option<String>, call_timeout: Duration) -> Result<Self, String> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .map_err(|err| format!("systemd runtime: {err}"))?;
        let connection = runtime.block_on(async {
            let builder = match &address {
                Some(address) => zbus::connection::Builder::address(address.as_str())
                    .map_err(|err| format!("systemd bus address: {err}"))?,
                None => zbus::connection::Builder::system()
                    .map_err(|err| format!("systemd system bus: {err}"))?,
            };
            builder
                .build()
                .await
                .map_err(|err| format!("systemd bus connect: {err}"))
        })?;
        Ok(SystemdDbusClient {
            connection,
            runtime,
            call_timeout,
        })
    }

    fn block_on<F, T>(&self, future: F) -> Result<T, String>
    where
        F: std::future::Future<Output = Result<T, String>>,
    {
        self.runtime.block_on(async {
            match tokio::time::timeout(self.call_timeout, future).await {
                Ok(result) => result,
                Err(_) => Err("systemd call timed out".to_string()),
            }
        })
    }

    fn resolve_manager_owner(&self) -> Result<String, String> {
        self.block_on(async {
            let message = self
                .connection
                .call_method(
                    Some(DBUS_NAME),
                    DBUS_PATH,
                    Some(DBUS_IFACE),
                    "GetNameOwner",
                    &(SYSTEMD_BUS_NAME,),
                )
                .await
                .map_err(|err| err.to_string())?;
            if message
                .header()
                .sender()
                .is_some_and(|sender| sender.as_str() != DBUS_NAME)
            {
                return Err("GetNameOwner reply came from another sender".to_string());
            }
            message
                .body()
                .deserialize::<String>()
                .map_err(|err| err.to_string())
        })
    }

    fn call_on_owner(
        &self,
        owner: &str,
        path: &str,
        interface: &str,
        method: &str,
        body: &(impl Serialize + zbus::zvariant::DynamicType),
    ) -> Result<zbus::Message, zbus::Error> {
        let message = self.runtime.block_on(async {
            match tokio::time::timeout(
                self.call_timeout,
                self.connection
                    .call_method(Some(owner), path, Some(interface), method, body),
            )
            .await
            {
                Ok(result) => result,
                Err(_) => Err(zbus::Error::Failure("systemd call timed out".to_string())),
            }
        })?;
        if message
            .header()
            .sender()
            .is_some_and(|sender| sender.as_str() != owner)
        {
            return Err(zbus::Error::Failure(format!(
                "systemd reply sender does not match owner {owner}"
            )));
        }
        Ok(message)
    }

    fn properties_get_all(
        &self,
        owner: &str,
        path: &str,
        interface: &str,
    ) -> Result<HashMap<String, OwnedValue>, String> {
        let message = self
            .call_on_owner(owner, path, PROPERTIES_IFACE, "GetAll", &(interface,))
            .map_err(|err| err.to_string())?;
        message
            .body()
            .deserialize::<HashMap<String, OwnedValue>>()
            .map_err(|err| format!("systemd properties {interface}: {err}"))
    }
}

impl SystemdManager for SystemdDbusClient {
    fn manager_owner(&self) -> Result<String, String> {
        self.resolve_manager_owner()
    }

    fn systemd_version(&self, owner: Option<&str>) -> Result<u32, String> {
        let owner = match owner {
            Some(owner) => owner.to_string(),
            None => self.resolve_manager_owner()?,
        };
        self.block_on(async {
            let message = self
                .connection
                .call_method(
                    Some(owner.as_str()),
                    SYSTEMD_MANAGER_PATH,
                    Some(PROPERTIES_IFACE),
                    "Get",
                    &(SYSTEMD_MANAGER_IFACE, "Version"),
                )
                .await
                .map_err(|err| err.to_string())?;
            if message
                .header()
                .sender()
                .is_some_and(|sender| sender.as_str() != owner)
            {
                return Err("systemd Version reply came from another sender".to_string());
            }
            let value: OwnedValue = message
                .body()
                .deserialize()
                .map_err(|err| err.to_string())?;
            let text = String::try_from(value).map_err(|err| err.to_string())?;
            let digits: String = text.chars().take_while(|ch| ch.is_ascii_digit()).collect();
            digits
                .parse::<u32>()
                .map_err(|_| format!("invalid systemd version {text:?}"))
        })
    }

    fn start_unit_fail(&self, owner: Option<&str>, unit: &str) -> Result<String, StartUnitError> {
        let owner = match owner {
            Some(owner) => owner.to_string(),
            None => self
                .resolve_manager_owner()
                .map_err(StartUnitError::Unknown)?,
        };
        match self.call_on_owner(
            &owner,
            SYSTEMD_MANAGER_PATH,
            SYSTEMD_MANAGER_IFACE,
            "StartUnit",
            &(unit, "fail"),
        ) {
            Ok(message) => {
                if let Some(sender) = message.header().sender() {
                    if sender.as_str() != owner {
                        return Err(StartUnitError::Unknown(
                            "StartUnit reply came from another sender".to_string(),
                        ));
                    }
                }
                let job: OwnedObjectPath = message
                    .body()
                    .deserialize()
                    .map_err(|err| StartUnitError::Unknown(err.to_string()))?;
                Ok(job.to_string())
            }
            Err(zbus::Error::MethodError(name, detail, _)) => {
                if detail
                    .as_deref()
                    .is_some_and(|text| text.contains("timed out"))
                    || name.as_str().contains("Timeout")
                {
                    Err(StartUnitError::Unknown(format!("{name}: {detail:?}")))
                } else {
                    Err(StartUnitError::Rejected(format!("{name}: {detail:?}")))
                }
            }
            Err(err) => Err(StartUnitError::Unknown(err.to_string())),
        }
    }

    fn template_installation(
        &self,
        owner: Option<&str>,
        template: &str,
    ) -> Result<Option<InstalledTemplate>, String> {
        let owner = match owner {
            Some(owner) => owner.to_string(),
            None => self.resolve_manager_owner()?,
        };
        let state = match self.call_on_owner(
            &owner,
            SYSTEMD_MANAGER_PATH,
            SYSTEMD_MANAGER_IFACE,
            "GetUnitFileState",
            &(template,),
        ) {
            Ok(message) => message
                .body()
                .deserialize::<String>()
                .map_err(|err| format!("GetUnitFileState({template}): {err}"))?,
            Err(zbus::Error::MethodError(name, detail, _))
                if name.as_str().contains("NoSuchUnit")
                    || detail.as_deref().is_some_and(|text| {
                        text.contains("not-found")
                            || text.contains("not found")
                            || text.contains("No such")
                    }) =>
            {
                return Ok(None);
            }
            Err(err) => return Err(format!("GetUnitFileState({template}): {err}")),
        };
        if state != "static" {
            return Err(format!(
                "per-seat template {template} state is {state:?}, expected static"
            ));
        }
        let message = self
            .call_on_owner(
                &owner,
                SYSTEMD_MANAGER_PATH,
                SYSTEMD_MANAGER_IFACE,
                "ListUnitFiles",
                &(),
            )
            .map_err(|err| format!("ListUnitFiles: {err}"))?;
        let files: Vec<(String, String)> = message
            .body()
            .deserialize()
            .map_err(|err| format!("ListUnitFiles: {err}"))?;
        let (path, listed_state) = files
            .into_iter()
            .find(|(path, _)| {
                Path::new(path).file_name().and_then(|name| name.to_str()) == Some(template)
            })
            .ok_or_else(|| {
                format!("per-seat template {template} is not present in ListUnitFiles")
            })?;
        if listed_state != "static" {
            return Err(format!(
                "per-seat template {template} ListUnitFiles state is {listed_state:?}, expected static"
            ));
        }
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC | nix::libc::O_NONBLOCK)
            .open(&path)
            .map_err(|err| format!("template fragment {path}: {err}"))?;
        let stat =
            fstat(file.as_raw_fd()).map_err(|err| format!("template fragment {path}: {err}"))?;
        if !nix::sys::stat::SFlag::from_bits_truncate(stat.st_mode)
            .contains(nix::sys::stat::SFlag::S_IFREG)
        {
            return Err(format!("template fragment {path} is not a regular file"));
        }
        if stat.st_size as u64 > 1024 * 1024 {
            return Err(format!("template fragment {path} is too large"));
        }
        let mut fragment_text = String::new();
        file.read_to_string(&mut fragment_text)
            .map_err(|err| format!("template fragment {path}: {err}"))?;
        Ok(Some(InstalledTemplate {
            path,
            unit_file_state: state,
            fragment_owner: stat.st_uid,
            fragment_mode: stat.st_mode & 0o7777,
            fragment_text,
        }))
    }

    fn unit_snapshot(
        &self,
        owner: Option<&str>,
        unit: &str,
    ) -> Result<Option<UnitSnapshot>, String> {
        let owner = match owner {
            Some(owner) => owner.to_string(),
            None => self.resolve_manager_owner()?,
        };
        // LoadUnit only loads an installed unit definition; it never starts a
        // unit or changes its properties.
        let loaded = self.call_on_owner(
            &owner,
            SYSTEMD_MANAGER_PATH,
            SYSTEMD_MANAGER_IFACE,
            "LoadUnit",
            &(unit,),
        );
        let unit_path = match loaded {
            Ok(message) => message
                .body()
                .deserialize::<OwnedObjectPath>()
                .map_err(|err| err.to_string())?
                .to_string(),
            Err(zbus::Error::MethodError(name, detail, _))
                if name.as_str().contains("NoSuchUnit")
                    || detail.as_deref().is_some_and(|text| {
                        text.contains("not loaded") || text.contains("No such")
                    }) =>
            {
                return Ok(None);
            }
            Err(err) => return Err(err.to_string()),
        };
        let unit_props = self.properties_get_all(&owner, &unit_path, SYSTEMD_UNIT_IFACE)?;
        // Missing or unreadable service properties are an authority failure,
        // not an empty service snapshot: never fall back to defaults.
        let service_props = self.properties_get_all(&owner, &unit_path, SYSTEMD_SERVICE_IFACE)?;
        let required_string =
            |props: &HashMap<String, OwnedValue>, key: &str| -> Result<String, String> {
                let value = props.get(key).ok_or_else(|| {
                    format!("systemd unit {unit} is missing required property {key}")
                })?;
                String::try_from(
                    value
                        .try_clone()
                        .map_err(|err| format!("systemd unit {unit} property {key}: {err}"))?,
                )
                .map_err(|err| format!("systemd unit {unit} property {key} is not a string: {err}"))
            };
        let required_bool = |props: &HashMap<String, OwnedValue>,
                             key: &str|
         -> Result<bool, String> {
            let value = props
                .get(key)
                .ok_or_else(|| format!("systemd unit {unit} is missing required property {key}"))?;
            bool::try_from(
                value
                    .try_clone()
                    .map_err(|err| format!("systemd unit {unit} property {key}: {err}"))?,
            )
            .map_err(|err| format!("systemd unit {unit} property {key} is not a boolean: {err}"))
        };
        let required_strings =
            |props: &HashMap<String, OwnedValue>, key: &str| -> Result<Vec<String>, String> {
                let value = props.get(key).ok_or_else(|| {
                    format!("systemd unit {unit} is missing required property {key}")
                })?;
                Vec::<String>::try_from(
                    value
                        .try_clone()
                        .map_err(|err| format!("systemd unit {unit} property {key}: {err}"))?,
                )
                .map_err(|err| {
                    format!("systemd unit {unit} property {key} is not a string array: {err}")
                })
            };
        let required_u64 =
            |props: &HashMap<String, OwnedValue>, key: &str| -> Result<u64, String> {
                let value = props.get(key).ok_or_else(|| {
                    format!("systemd unit {unit} is missing required property {key}")
                })?;
                u64::try_from(
                    value
                        .try_clone()
                        .map_err(|err| format!("systemd unit {unit} property {key}: {err}"))?,
                )
                .map_err(|err| format!("systemd unit {unit} property {key} is not a uint64: {err}"))
            };
        // Missing manager properties are authority failures, never an
        // implicit empty value: every field used to prove identity or job
        // state must be present with its real D-Bus type.
        let invocation_value = unit_props.get("InvocationID").ok_or_else(|| {
            format!("systemd unit {unit} is missing required property InvocationID")
        })?;
        let bytes: Vec<u8> = invocation_value
            .try_clone()
            .map_err(|err| format!("systemd unit {unit} property InvocationID: {err}"))?
            .try_into()
            .map_err(|err| {
                format!("systemd unit {unit} property InvocationID must be ay: {err}")
            })?;
        let invocation_id = (!bytes.is_empty()).then(|| hex_encode(&bytes));
        let main_pid_value = service_props
            .get("MainPID")
            .ok_or_else(|| format!("systemd unit {unit} is missing required property MainPID"))?;
        let main_pid = u32::try_from(
            main_pid_value
                .try_clone()
                .map_err(|err| format!("systemd unit {unit} property MainPID: {err}"))?,
        )
        .map_err(|err| format!("systemd unit {unit} property MainPID is not u32: {err}"))?;
        let drop_in_value = unit_props.get("DropInPaths").ok_or_else(|| {
            format!("systemd unit {unit} is missing required property DropInPaths")
        })?;
        let drop_in_paths = Vec::<String>::try_from(
            drop_in_value
                .try_clone()
                .map_err(|err| format!("systemd unit {unit} property DropInPaths: {err}"))?,
        )
        .map_err(|err| {
            format!("systemd unit {unit} property DropInPaths is not a string array: {err}")
        })?;
        let fragment_value = unit_props.get("FragmentPath").ok_or_else(|| {
            format!("systemd unit {unit} is missing required property FragmentPath")
        })?;
        let fragment_path = String::try_from(
            fragment_value
                .try_clone()
                .map_err(|err| format!("systemd unit {unit} property FragmentPath: {err}"))?,
        )
        .map_err(|err| {
            format!("systemd unit {unit} property FragmentPath is not a string: {err}")
        })?;
        let load_state = required_string(&unit_props, "LoadState")?;
        let active_state = required_string(&unit_props, "ActiveState")?;
        let sub_state = required_string(&unit_props, "SubState")?;
        let exec_value = service_props
            .get("ExecStart")
            .ok_or_else(|| format!("systemd unit {unit} is missing required property ExecStart"))?;
        type RawExecStart = (String, Vec<String>, bool, u64, u64, u64, u64, u32, i32, i32);
        let raw_exec: Vec<RawExecStart> = exec_value
            .try_clone()
            .map_err(|err| format!("systemd unit {unit} property ExecStart: {err}"))?
            .try_into()
            .map_err(|err| {
                format!("systemd unit {unit} property ExecStart is not a(sasbttttuii): {err}")
            })?;
        let exec_start = raw_exec
            .into_iter()
            .map(
                |(
                    path,
                    argv,
                    _ignore_failure,
                    _start_timeout,
                    _stop_timeout,
                    _restart_timeout,
                    _watchdog_timeout,
                    _watchdog_use,
                    _restart_usec,
                    _exit_type,
                )| ExecStartEntry { path, argv },
            )
            .collect::<Vec<_>>();
        // Identity, restart, isolation and dependency properties are read
        // with their real D-Bus types. A missing or mistyped property is an
        // authority failure, never an implicit default.
        let services = EffectiveServiceSettings {
            user: required_string(&service_props, "User")?,
            group: required_string(&service_props, "Group")?,
            dynamic_user: required_bool(&service_props, "DynamicUser")?,
            supplementary_groups: required_strings(&service_props, "SupplementaryGroups")?,
            ambient_capabilities: required_u64(&service_props, "AmbientCapabilities")?,
            capability_bounding_set: required_u64(&service_props, "CapabilityBoundingSet")?,
            restart: required_string(&service_props, "Restart")?,
            kill_mode: required_string(&service_props, "KillMode")?,
            collect_mode: required_string(&unit_props, "CollectMode")?,
            inaccessible_paths: required_strings(&service_props, "InaccessiblePaths")?,
            slice: required_string(&service_props, "Slice")?,
            standard_output: parse_output_target(&required_string(
                &service_props,
                "StandardOutput",
            )?)
            .map_err(|err| {
                format!("systemd unit {unit} property StandardOutput is invalid: {err}")
            })?,
            standard_error: parse_output_target(&required_string(&service_props, "StandardError")?)
                .map_err(|err| {
                    format!("systemd unit {unit} property StandardError is invalid: {err}")
                })?,
            log_namespace: required_string(&service_props, "LogNamespace")?,
        };
        if services.slice.is_empty() {
            return Err(format!("systemd unit {unit} has an empty Slice property"));
        }
        let services = Some(services);
        let dependencies = Some(EffectiveUnitDependencies {
            default_dependencies: required_bool(&unit_props, "DefaultDependencies")?,
            requisite: required_strings(&unit_props, "Requisite")?,
            after: required_strings(&unit_props, "After")?,
            stop_propagated_from: required_strings(&unit_props, "StopPropagatedFrom")?,
            binds_to: required_strings(&unit_props, "BindsTo")?,
            part_of: required_strings(&unit_props, "PartOf")?,
            wants: required_strings(&unit_props, "Wants")?,
            requires: required_strings(&unit_props, "Requires")?,
            wanted_by: required_strings(&unit_props, "WantedBy")?,
            required_by: required_strings(&unit_props, "RequiredBy")?,
            bound_by: required_strings(&unit_props, "BoundBy")?,
            consists_of: required_strings(&unit_props, "ConsistsOf")?,
            requisite_of: required_strings(&unit_props, "RequisiteOf")?,
            upheld_by: required_strings(&unit_props, "UpheldBy")?,
            triggered_by: required_strings(&unit_props, "TriggeredBy")?,
            on_success_of: required_strings(&unit_props, "OnSuccessOf")?,
            on_failure_of: required_strings(&unit_props, "OnFailureOf")?,
            reload_propagated_from: required_strings(&unit_props, "ReloadPropagatedFrom")?,
        });
        let mut snapshot = UnitSnapshot {
            unit: unit.to_string(),
            load_state,
            active_state,
            sub_state,
            invocation_id,
            main_pid: (main_pid != 0).then_some(main_pid),
            main_pid_start_time: None,
            job_id: None,
            job_type: None,
            job_path: None,
            fragment_path: (!fragment_path.is_empty()).then_some(fragment_path),
            drop_in_paths,
            exec_start: Some(exec_start),
            services,
            dependencies,
        };
        if let Some(pid) = snapshot.main_pid {
            snapshot.main_pid_start_time = crate::proc::process_start_time(pid);
        }
        // ListUnits supplies job state only when the unit has a loaded row:
        // systemd omits inactive template instances from ListUnits, while the
        // unit properties still report LoadState=loaded/ActiveState=inactive
        // and an empty Job. A state disagreement with an existing row is
        // refused rather than silently replaced.
        let units = self.list_units(Some(&owner))?;
        if let Some(unit_state) = units.into_iter().find(|state| state.unit == unit) {
            if unit_state.load_state != snapshot.load_state
                || unit_state.active_state != snapshot.active_state
                || unit_state.sub_state != snapshot.sub_state
            {
                return Err(format!(
                    "systemd ListUnits disagrees with properties for {unit}: {} / {} / {}",
                    unit_state.load_state, unit_state.active_state, unit_state.sub_state
                ));
            }
            snapshot.job_id = unit_state.job_id;
            snapshot.job_type = unit_state.job_type;
            snapshot.job_path = unit_state.job_path;
        }
        Ok(Some(snapshot))
    }

    fn list_units(&self, owner: Option<&str>) -> Result<Vec<UnitSnapshot>, String> {
        let owner = match owner {
            Some(owner) => owner.to_string(),
            None => self.resolve_manager_owner()?,
        };
        let message = self
            .call_on_owner(
                &owner,
                SYSTEMD_MANAGER_PATH,
                SYSTEMD_MANAGER_IFACE,
                "ListUnits",
                &(),
            )
            .map_err(|err| err.to_string())?;
        type RawUnit = (
            String,
            String,
            String,
            String,
            String,
            String,
            OwnedObjectPath,
            u32,
            String,
            OwnedObjectPath,
        );
        let raw: Vec<RawUnit> = message
            .body()
            .deserialize()
            .map_err(|err| format!("ListUnits: {err}"))?;
        Ok(raw
            .into_iter()
            .map(
                |(
                    unit,
                    _description,
                    load_state,
                    active_state,
                    sub_state,
                    _following,
                    _unit_path,
                    job_id,
                    job_type,
                    job_path,
                )| UnitSnapshot {
                    unit,
                    load_state,
                    active_state,
                    sub_state,
                    invocation_id: None,
                    main_pid: None,
                    main_pid_start_time: None,
                    job_id: (job_id != 0).then_some(job_id),
                    job_type: (!job_type.is_empty()).then_some(job_type),
                    job_path: (job_id != 0).then(|| job_path.to_string()),
                    fragment_path: None,
                    drop_in_paths: Vec::new(),
                    exec_start: None,
                    services: None,
                    dependencies: None,
                },
            )
            .collect())
    }
}

#[derive(Debug, Clone)]
pub struct StartupRecord {
    pub startup_instance: String,
    pub service_generation: u64,
    pub seat_probe_generation: u64,
    pub logical_seat_id: u64,
    pub system_seat: String,
    pub expected_uid: u32,
    pub service_account: String,
    pub vt: Option<u32>,
    pub known_session_id: Option<String>,
    pub unit_instance: Option<String>,
    pub bootstrap_pid: Option<u32>,
    pub bootstrap_start_time: Option<u64>,
    pub bootstrap_pidfd: Option<Arc<OwnedFd>>,
    pub anchor_pid: Option<u32>,
    pub anchor_start_time: Option<u64>,
    pub created_at: Instant,
}

impl StartupRecord {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        startup_instance: String,
        service_generation: u64,
        seat_probe_generation: u64,
        logical_seat_id: u64,
        system_seat: String,
        expected_uid: u32,
        service_account: String,
        vt: Option<u32>,
    ) -> Self {
        StartupRecord {
            startup_instance,
            service_generation,
            seat_probe_generation,
            logical_seat_id,
            system_seat,
            expected_uid,
            service_account,
            vt,
            known_session_id: None,
            unit_instance: None,
            bootstrap_pid: None,
            bootstrap_start_time: None,
            bootstrap_pidfd: None,
            anchor_pid: None,
            anchor_start_time: None,
            created_at: Instant::now(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn with_bootstrap(
        mut self,
        unit_instance: String,
        bootstrap_pid: u32,
        bootstrap_start_time: u64,
        bootstrap_pidfd: OwnedFd,
        anchor_pid: u32,
        anchor_start_time: u64,
    ) -> Self {
        self.unit_instance = Some(unit_instance);
        self.bootstrap_pid = Some(bootstrap_pid);
        self.bootstrap_start_time = Some(bootstrap_start_time);
        self.bootstrap_pidfd = Some(Arc::new(bootstrap_pidfd));
        self.anchor_pid = Some(anchor_pid);
        self.anchor_start_time = Some(anchor_start_time);
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerCredentials {
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
}

pub fn peer_credentials(stream: &UnixStream) -> io::Result<PeerCredentials> {
    let credentials = nix::sys::socket::getsockopt(stream, sockopt::PeerCredentials)
        .map_err(|err| io::Error::other(err.to_string()))?;
    Ok(PeerCredentials {
        pid: credentials.pid() as u32,
        uid: credentials.uid(),
        gid: credentials.gid(),
    })
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum AnchorRequest {
    Bootstrap {
        unit_instance: String,
        invocation_id: String,
        anchor_pid: u32,
        anchor_start_time: u64,
    },
    Identify {
        startup_instance: String,
    },
    CreatedSession {
        startup_instance: String,
        session_id: String,
    },
    Register {
        startup_instance: String,
        service_generation: u64,
        seat_probe_generation: u64,
        system_seat: String,
        uid: u32,
        session_id: String,
        anchor_pid: u32,
        anchor_start_time: u64,
    },
    SessionClosed {
        startup_instance: String,
        close_session: i32,
        setcred: i32,
        end: i32,
    },
    Shutdown,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum AnchorResponse {
    PamAllowed,
    Assignment {
        system_seat: String,
        service_account: String,
        expected_uid: u32,
        vt: Option<u32>,
        service_generation: u64,
        seat_probe_generation: u64,
    },
    Registered {
        service_generation: u64,
        seat_probe_generation: u64,
    },
    SessionClosed,
    Shutdown,
    Rejected {
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnchorReject {
    UnknownInstance,
    AlreadyAccepted,
    Timeout,
    FieldMismatch(&'static str),
    ForeignPeer,
    ReusedSession,
    MissingLiveProof,
    DeadInstance,
    ForeignExecutable,
}

impl std::fmt::Display for AnchorReject {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{self:?}")
    }
}

#[derive(Debug)]
pub struct AcceptedAnchor {
    pub startup_instance: String,
    pub logical_seat_id: u64,
    pub system_seat: String,
    pub session_id: String,
    pub anchor_pid: u32,
    pub anchor_start_time: u64,
    pub pidfd: OwnedFd,
    pub unit_instance: Option<String>,
    pub bootstrap_pid: Option<u32>,
    pub bootstrap_start_time: Option<u64>,
    pub bootstrap_pidfd: Option<Arc<OwnedFd>>,
}

impl AcceptedAnchor {
    pub fn is_alive(&self) -> bool {
        pidfd_is_alive(self.pidfd.as_raw_fd())
            && crate::proc::process_start_time(self.anchor_pid) == Some(self.anchor_start_time)
    }
}

impl Clone for AcceptedAnchor {
    fn clone(&self) -> Self {
        let pidfd = self.pidfd.try_clone().expect("duplicate anchor pidfd");
        AcceptedAnchor {
            startup_instance: self.startup_instance.clone(),
            logical_seat_id: self.logical_seat_id,
            system_seat: self.system_seat.clone(),
            session_id: self.session_id.clone(),
            anchor_pid: self.anchor_pid,
            anchor_start_time: self.anchor_start_time,
            pidfd,
            unit_instance: self.unit_instance.clone(),
            bootstrap_pid: self.bootstrap_pid,
            bootstrap_start_time: self.bootstrap_start_time,
            bootstrap_pidfd: self.bootstrap_pidfd.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorExit {
    pub startup_instance: String,
    pub logical_seat_id: u64,
    pub session_id: Option<String>,
}

struct RecordState {
    record: StartupRecord,
    accepted: Option<AcceptedAnchor>,
    accepted_at: Option<Instant>,
    exited: bool,
    trusted_record: Option<TrustedStartupRecord>,
    session_verified: bool,
    session_close: Option<(u32, seatloom_core::GreeterSessionClose)>,
}

struct PendingBootstrap {
    pre_record: TrustedStartupRecord,
    invocation_id: String,
    service_account: String,
    bootstrap_pid: u32,
    bootstrap_start_time: u64,
    bootstrap_pidfd: Arc<OwnedFd>,
    bus_id: String,
    logind_owner: String,
}

pub type SessionCommitHook = Arc<
    dyn Fn(&str, &str, u32, u64, &mut TrustedStartupRecord) -> Result<(), String> + Send + Sync,
>;

pub struct StartupRegistry {
    records: BTreeMap<String, RecordState>,
    pending_bootstrap: BTreeMap<String, PendingBootstrap>,
    accepted_sessions: BTreeSet<String>,
    exits: Vec<AnchorExit>,
    expected_anchor_executable: Option<PathBuf>,
    registration_timeout: Duration,
    store: Option<Arc<TrustedStartupStore>>,
    session_hook: Option<SessionCommitHook>,
    bootstrap_verifier: Option<BootstrapVerifier>,
    require_bootstrap: bool,
}

pub type BootstrapVerifier = Arc<dyn Fn(&str, &str, u32, u64) -> bool + Send + Sync>;

impl StartupRegistry {
    pub fn new(
        expected_anchor_executable: Option<PathBuf>,
        registration_timeout: Duration,
    ) -> Self {
        StartupRegistry {
            records: BTreeMap::new(),
            pending_bootstrap: BTreeMap::new(),
            accepted_sessions: BTreeSet::new(),
            exits: Vec::new(),
            expected_anchor_executable,
            registration_timeout,
            store: None,
            session_hook: None,
            bootstrap_verifier: None,
            require_bootstrap: false,
        }
    }

    pub fn record(&mut self, record: StartupRecord) {
        self.records.insert(
            record.startup_instance.clone(),
            RecordState {
                record,
                accepted: None,
                accepted_at: None,
                exited: false,
                trusted_record: None,
                session_verified: true,
                session_close: None,
            },
        );
    }

    pub fn set_store(&mut self, store: Arc<TrustedStartupStore>) {
        self.store = Some(store);
    }

    pub fn set_session_hook(&mut self, hook: SessionCommitHook) {
        self.session_hook = Some(hook);
    }

    /// Check the manager's current unit instance at the protected handoff
    /// point, immediately before the record permits PAM release.
    pub fn set_bootstrap_verifier(&mut self, verifier: BootstrapVerifier) {
        self.bootstrap_verifier = Some(verifier);
    }

    pub fn require_supervised_bootstrap(&mut self) {
        self.require_bootstrap = true;
    }

    #[allow(clippy::too_many_arguments)]
    pub fn prepare_bootstrap(
        &mut self,
        pre_record: TrustedStartupRecord,
        invocation_id: String,
        service_account: String,
        bootstrap_pid: u32,
        bootstrap_start_time: u64,
        bootstrap_pidfd: OwnedFd,
        bus_id: String,
        logind_owner: String,
    ) -> Result<(), String> {
        pre_record.validate().map_err(|err| err.to_string())?;
        if pre_record.stage != StartupStage::BeforeStartUnit || pre_record.invocation_id.is_some() {
            return Err("bootstrap can only start from a pre-start record".to_string());
        }
        if invocation_id.is_empty()
            || bootstrap_pid == 0
            || bus_id.is_empty()
            || logind_owner.is_empty()
        {
            return Err("bootstrap identity is incomplete".to_string());
        }
        if crate::proc::process_start_time(bootstrap_pid) != Some(bootstrap_start_time)
            || !pidfd_is_alive(bootstrap_pidfd.as_raw_fd())
            || pidfd_process(bootstrap_pidfd.as_raw_fd()).ok() != Some(bootstrap_pid)
        {
            return Err("bootstrap process identity does not match the manager".to_string());
        }
        if let Some(store) = &self.store {
            if store.boot_id() != pre_record.boot_id {
                return Err("pre-start record belongs to another boot".to_string());
            }
        }
        self.pending_bootstrap.insert(
            invocation_id.clone(),
            PendingBootstrap {
                pre_record,
                invocation_id,
                service_account,
                bootstrap_pid,
                bootstrap_start_time,
                bootstrap_pidfd: Arc::new(bootstrap_pidfd),
                bus_id,
                logind_owner,
            },
        );
        Ok(())
    }

    pub fn accept_bootstrap(
        &mut self,
        unit_instance: &str,
        invocation_id: &str,
        anchor_pid: u32,
        anchor_start_time: u64,
        peer: &PeerCredentials,
        anchor_pidfd: Option<OwnedFd>,
    ) -> Result<TrustedStartupRecord, String> {
        let Some(pending) = self.pending_bootstrap.get(invocation_id) else {
            return Err("unknown startup invocation".to_string());
        };
        if pending.pre_record.unit_instance != unit_instance {
            return Err("bootstrap unit does not match the pending record".to_string());
        }
        if peer.uid != pending.pre_record.expected_uid {
            return Err("bootstrap peer UID does not match the deployment UID".to_string());
        }
        if peer.pid != pending.bootstrap_pid
            || crate::proc::process_start_time(peer.pid) != Some(pending.bootstrap_start_time)
            || !pidfd_is_alive(pending.bootstrap_pidfd.as_raw_fd())
            || pidfd_process(pending.bootstrap_pidfd.as_raw_fd()).ok()
                != Some(pending.bootstrap_pid)
        {
            return Err("bootstrap process identity competition".to_string());
        }
        let Some(anchor_pidfd) = anchor_pidfd else {
            return Err("bootstrap handoff lacks the anchor pidfd".to_string());
        };
        if pidfd_process(anchor_pidfd.as_raw_fd()).ok() != Some(anchor_pid)
            || !pidfd_is_alive(anchor_pidfd.as_raw_fd())
            || crate::proc::process_start_time(anchor_pid) != Some(anchor_start_time)
            || crate::proc::process_uid(anchor_pid) != Some(pending.pre_record.expected_uid)
            || crate::proc::process_parent_pid(anchor_pid) != Some(peer.pid)
        {
            return Err("anchor process identity does not match the narrow bootstrap".to_string());
        }
        match &self.bootstrap_verifier {
            Some(verify) => {
                if !verify(
                    unit_instance,
                    invocation_id,
                    pending.bootstrap_pid,
                    pending.bootstrap_start_time,
                ) {
                    return Err(
                        "current unit instance no longer matches the startup identity".to_string(),
                    );
                }
            }
            None if self.store.is_some() => {
                return Err("bootstrap unit identity verification is not configured".to_string())
            }
            None => {}
        }
        let mut record = pending.pre_record.clone();
        record.stage = StartupStage::Started;
        record.invocation_id = Some(pending.invocation_id.clone());
        record.bootstrap_pid = Some(pending.bootstrap_pid);
        record.bootstrap_start_time = Some(pending.bootstrap_start_time);
        record.anchor_pid = Some(anchor_pid);
        record.anchor_start_time = Some(anchor_start_time);
        record.bus_id = Some(pending.bus_id.clone());
        record.logind_owner = Some(pending.logind_owner.clone());
        record.bootstrap_invocation_verified = true;
        record.pam_allowed = false;
        record.validate().map_err(|err| err.to_string())?;
        if let Some(store) = &self.store {
            store
                .commit_and_read_back(&record)
                .map_err(|err| err.to_string())?;
            // Only after the started record was read back may PAM run; mark
            // that release in the record before returning the allow reply.
            record.pam_allowed = true;
            store
                .commit_and_read_back(&record)
                .map_err(|err| err.to_string())?;
        } else {
            record.pam_allowed = true;
        }
        let pending = self
            .pending_bootstrap
            .remove(invocation_id)
            .expect("checked pending bootstrap");
        let bootstrap_pidfd =
            unsafe { OwnedFd::from_raw_fd(nix::libc::dup(pending.bootstrap_pidfd.as_raw_fd())) };
        let startup_record = StartupRecord::new(
            invocation_id.to_string(),
            record.service_generation,
            record.seat_probe_generation,
            record.logical_seat_id,
            record.system_seat.clone(),
            record.expected_uid,
            pending.service_account.clone(),
            record.vt,
        )
        .with_bootstrap(
            unit_instance.to_string(),
            pending.bootstrap_pid,
            pending.bootstrap_start_time,
            bootstrap_pidfd,
            anchor_pid,
            anchor_start_time,
        );
        self.records.insert(
            invocation_id.to_string(),
            RecordState {
                record: startup_record,
                accepted: None,
                accepted_at: None,
                exited: false,
                trusted_record: Some(record.clone()),
                session_verified: self.session_hook.is_none(),
                session_close: None,
            },
        );
        Ok(record)
    }

    pub fn has_record(&self, startup_instance: &str) -> bool {
        self.records.contains_key(startup_instance)
    }

    pub fn trusted_record(&self, startup_instance: &str) -> Option<TrustedStartupRecord> {
        self.records
            .get(startup_instance)
            .and_then(|state| state.trusted_record.clone())
    }

    pub fn assignment(&self, startup_instance: &str) -> Option<AnchorResponse> {
        let state = self.records.get(startup_instance)?;
        if state.accepted.is_some() || state.exited {
            return None;
        }
        Some(AnchorResponse::Assignment {
            system_seat: state.record.system_seat.clone(),
            service_account: state.record.service_account.clone(),
            expected_uid: state.record.expected_uid,
            vt: state.record.vt,
            service_generation: state.record.service_generation,
            seat_probe_generation: state.record.seat_probe_generation,
        })
    }

    pub fn note_created_session(&mut self, startup_instance: &str, session_id: &str) -> bool {
        let Some(state) = self.records.get_mut(startup_instance) else {
            return false;
        };
        if state.accepted.is_some() || state.exited || session_id.is_empty() {
            return false;
        }
        state.record.known_session_id = Some(session_id.to_string());
        state.session_verified = true;
        true
    }

    pub fn created_session_with_hook(
        &mut self,
        startup_instance: &str,
        session_id: &str,
        anchor_pid: u32,
        anchor_start_time: u64,
    ) -> Result<bool, String> {
        if session_id.is_empty() {
            return Err("empty Session ID".to_string());
        }
        let Some(state) = self.records.get_mut(startup_instance) else {
            return Err("unknown startup instance".to_string());
        };
        if state.accepted.is_some() || state.exited {
            return Err("startup instance is already finished".to_string());
        }
        if let Some(known) = &state.record.known_session_id {
            if known != session_id {
                return Err("session ID does not match the startup instance".to_string());
            }
        }
        if let Some(hook) = self.session_hook.clone() {
            let Some(trusted) = state.trusted_record.as_mut() else {
                return Err("startup record is not trusted".to_string());
            };
            hook(
                startup_instance,
                session_id,
                anchor_pid,
                anchor_start_time,
                trusted,
            )?;
        }
        state.record.known_session_id = Some(session_id.to_string());
        state.session_verified = true;
        Ok(true)
    }

    pub fn generations(&self, startup_instance: &str) -> Option<(u64, u64)> {
        self.records.get(startup_instance).map(|state| {
            (
                state.record.service_generation,
                state.record.seat_probe_generation,
            )
        })
    }

    pub fn accept(
        &mut self,
        registration: &AnchorRequest,
        peer: &PeerCredentials,
        pidfd: Option<OwnedFd>,
    ) -> Result<AcceptedAnchor, AnchorReject> {
        let AnchorRequest::Register {
            startup_instance,
            service_generation,
            seat_probe_generation,
            system_seat,
            uid,
            session_id,
            anchor_pid,
            anchor_start_time,
        } = registration
        else {
            return Err(AnchorReject::FieldMismatch("request"));
        };
        let now = Instant::now();
        let Some(state) = self.records.get(startup_instance) else {
            return Err(AnchorReject::UnknownInstance);
        };
        if state.accepted.is_some() || self.accepted_sessions.contains(session_id) {
            return Err(AnchorReject::AlreadyAccepted);
        }
        if state.exited {
            return Err(AnchorReject::DeadInstance);
        }
        if self.require_bootstrap {
            let Some(bootstrap_pid) = state.record.bootstrap_pid else {
                return Err(AnchorReject::MissingLiveProof);
            };
            let Some(bootstrap_start) = state.record.bootstrap_start_time else {
                return Err(AnchorReject::MissingLiveProof);
            };
            let Some(bootstrap_pidfd) = &state.record.bootstrap_pidfd else {
                return Err(AnchorReject::MissingLiveProof);
            };
            if !pidfd_is_alive(bootstrap_pidfd.as_raw_fd())
                || pidfd_process(bootstrap_pidfd.as_raw_fd()).ok() != Some(bootstrap_pid)
                || crate::proc::process_start_time(bootstrap_pid) != Some(bootstrap_start)
            {
                return Err(AnchorReject::DeadInstance);
            }
            if state.record.anchor_pid != Some(*anchor_pid)
                || state.record.anchor_start_time != Some(*anchor_start_time)
            {
                return Err(AnchorReject::FieldMismatch("anchor_identity"));
            }
            if !state.session_verified {
                return Err(AnchorReject::FieldMismatch("session_verified"));
            }
            if let Some(trusted) = &state.trusted_record {
                if trusted.session_id.as_deref() != Some(session_id.as_str())
                    || trusted.anchor_pid != Some(*anchor_pid)
                    || trusted.anchor_start_time != Some(*anchor_start_time)
                {
                    return Err(AnchorReject::FieldMismatch("trusted_record"));
                }
            }
        }
        if now.saturating_duration_since(state.record.created_at) >= self.registration_timeout {
            return Err(AnchorReject::Timeout);
        }
        if *service_generation != state.record.service_generation {
            return Err(AnchorReject::FieldMismatch("service_generation"));
        }
        if *seat_probe_generation != state.record.seat_probe_generation {
            return Err(AnchorReject::FieldMismatch("seat_probe_generation"));
        }
        if system_seat != &state.record.system_seat {
            return Err(AnchorReject::FieldMismatch("system_seat"));
        }
        if *uid != state.record.expected_uid || peer.uid != state.record.expected_uid {
            return Err(AnchorReject::ForeignPeer);
        }
        if peer.pid != *anchor_pid {
            return Err(AnchorReject::FieldMismatch("anchor_pid"));
        }
        if session_id.is_empty() {
            return Err(AnchorReject::FieldMismatch("session_id"));
        }
        if let Some(known) = &state.record.known_session_id {
            if known != session_id {
                return Err(AnchorReject::FieldMismatch("session_id"));
            }
        }
        let Some(pidfd) = pidfd else {
            return Err(AnchorReject::MissingLiveProof);
        };
        if pidfd_process(pidfd.as_raw_fd()).ok() != Some(*anchor_pid)
            || !pidfd_is_alive(pidfd.as_raw_fd())
        {
            return Err(AnchorReject::MissingLiveProof);
        }
        if crate::proc::process_start_time(*anchor_pid) != Some(*anchor_start_time) {
            return Err(AnchorReject::DeadInstance);
        }
        if let Some(expected) = &self.expected_anchor_executable {
            let executable = std::fs::read_link(format!("/proc/{anchor_pid}/exe"))
                .map_err(|_| AnchorReject::ForeignExecutable)?;
            let expected = std::fs::canonicalize(expected).unwrap_or_else(|_| expected.clone());
            let executable = std::fs::canonicalize(&executable).unwrap_or(executable);
            if executable != expected {
                return Err(AnchorReject::ForeignExecutable);
            }
        }

        let accepted = AcceptedAnchor {
            startup_instance: startup_instance.clone(),
            logical_seat_id: state.record.logical_seat_id,
            system_seat: state.record.system_seat.clone(),
            session_id: session_id.clone(),
            anchor_pid: *anchor_pid,
            anchor_start_time: *anchor_start_time,
            pidfd,
            unit_instance: state.record.unit_instance.clone(),
            bootstrap_pid: state.record.bootstrap_pid,
            bootstrap_start_time: state.record.bootstrap_start_time,
            bootstrap_pidfd: state.record.bootstrap_pidfd.clone(),
        };
        let state = self
            .records
            .get_mut(startup_instance)
            .expect("checked record");
        state.accepted = Some(AcceptedAnchor {
            startup_instance: accepted.startup_instance.clone(),
            logical_seat_id: accepted.logical_seat_id,
            system_seat: accepted.system_seat.clone(),
            session_id: accepted.session_id.clone(),
            anchor_pid: accepted.anchor_pid,
            anchor_start_time: accepted.anchor_start_time,
            pidfd: unsafe { OwnedFd::from_raw_fd(nix::libc::dup(accepted.pidfd.as_raw_fd())) },
            unit_instance: accepted.unit_instance.clone(),
            bootstrap_pid: accepted.bootstrap_pid,
            bootstrap_start_time: accepted.bootstrap_start_time,
            bootstrap_pidfd: accepted.bootstrap_pidfd.clone(),
        });
        state.accepted_at = Some(now);
        state.session_close = None;
        self.accepted_sessions.insert(session_id.clone());
        Ok(accepted)
    }

    pub fn note_session_close(
        &mut self,
        startup_instance: &str,
        anchor_pid: u32,
        close: seatloom_core::GreeterSessionClose,
    ) -> bool {
        let Some(state) = self.records.get_mut(startup_instance) else {
            return false;
        };
        let Some(accepted) = &state.accepted else {
            return false;
        };
        if accepted.anchor_pid != anchor_pid {
            return false;
        }
        state.session_close = Some((anchor_pid, close));
        true
    }

    pub fn session_close(
        &self,
        startup_instance: &str,
        anchor_pid: u32,
    ) -> Option<seatloom_core::GreeterSessionClose> {
        let state = self.records.get(startup_instance)?;
        state.accepted.as_ref()?;
        match state.session_close {
            Some((pid, close)) if pid == anchor_pid => Some(close),
            _ => None,
        }
    }

    pub fn mark_exited(&mut self, startup_instance: &str) {
        if let Some(state) = self.records.get_mut(startup_instance) {
            if !state.exited {
                state.exited = true;
                self.exits.push(AnchorExit {
                    startup_instance: startup_instance.to_string(),
                    logical_seat_id: state.record.logical_seat_id,
                    session_id: state
                        .accepted
                        .as_ref()
                        .map(|anchor| anchor.session_id.clone())
                        .or_else(|| state.record.known_session_id.clone()),
                });
            }
        }
    }

    pub fn drain_exits(&mut self) -> Vec<AnchorExit> {
        std::mem::take(&mut self.exits)
    }

    pub fn accepted(&self, startup_instance: &str) -> Option<&AcceptedAnchor> {
        self.records
            .get(startup_instance)
            .and_then(|state| state.accepted.as_ref())
    }

    pub fn is_alive(&self, startup_instance: &str) -> bool {
        self.records
            .get(startup_instance)
            .and_then(|state| state.accepted.as_ref())
            .is_some_and(AcceptedAnchor::is_alive)
    }

    pub fn records(&self) -> impl Iterator<Item = &StartupRecord> {
        self.records.values().map(|state| &state.record)
    }
}

pub struct AnchorChannel {
    path: PathBuf,
    shutdown: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl AnchorChannel {
    pub fn bind(
        path: &Path,
        mode: u32,
        allowed_uid: u32,
        registry: Arc<Mutex<StartupRegistry>>,
    ) -> io::Result<Self> {
        if let Ok(metadata) = std::fs::symlink_metadata(path) {
            if !metadata.file_type().is_socket()
                || metadata.uid() != nix::unistd::Uid::effective().as_raw()
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "refusing to replace a non-socket or foreign channel path",
                ));
            }
            std::fs::remove_file(path)?;
        }
        let listener = UnixListener::bind(path)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
        listener.set_nonblocking(true)?;
        let shutdown = Arc::new(AtomicBool::new(false));
        let worker_shutdown = shutdown.clone();
        let channel_path = path.to_path_buf();
        let thread = thread::Builder::new()
            .name("seatloom-anchor-channel".to_string())
            .spawn(move || {
                while !worker_shutdown.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let registry = registry.clone();
                            let _ = thread::Builder::new()
                                .name("seatloom-anchor-connection".to_string())
                                .spawn(move || {
                                    let _ = serve_anchor(stream, allowed_uid, registry);
                                });
                        }
                        Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(10));
                        }
                        Err(_) => break,
                    }
                }
            })?;
        Ok(AnchorChannel {
            path: channel_path,
            shutdown,
            thread: Some(thread),
        })
    }

    pub fn stop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        let _ = std::fs::remove_file(&self.path);
    }
}

impl Drop for AnchorChannel {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
    }
}

fn serve_anchor(
    mut stream: UnixStream,
    allowed_uid: u32,
    registry: Arc<Mutex<StartupRegistry>>,
) -> io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    let peer = peer_credentials(&stream)?;
    let reject = |stream: &mut UnixStream, reason: String| {
        let _ = write_anchor_response(stream, &AnchorResponse::Rejected { reason }, None);
    };
    if peer.uid != allowed_uid {
        reject(&mut stream, "foreign peer uid".to_string());
        return Ok(());
    }
    let mut accepted_instance: Option<String> = None;
    let mut accepted_pidfd: Option<OwnedFd> = None;
    loop {
        let (body, pidfd) = match read_anchor_request(&mut stream) {
            Ok(Some(frame)) => frame,
            Ok(None) => break,
            Err(err) => {
                reject(&mut stream, format!("invalid frame: {err}"));
                break;
            }
        };
        let request: AnchorRequest = match serde_json::from_slice(&body) {
            Ok(request) => request,
            Err(err) => {
                reject(&mut stream, format!("invalid request: {err}"));
                break;
            }
        };
        match request {
            AnchorRequest::Bootstrap {
                unit_instance,
                invocation_id,
                anchor_pid,
                anchor_start_time,
            } => {
                let result = registry.lock().expect("anchor registry").accept_bootstrap(
                    &unit_instance,
                    &invocation_id,
                    anchor_pid,
                    anchor_start_time,
                    &peer,
                    pidfd,
                );
                match result {
                    Ok(_) => {
                        write_anchor_response(&mut stream, &AnchorResponse::PamAllowed, None)?;
                    }
                    Err(reason) => {
                        reject(&mut stream, reason);
                    }
                }
            }
            AnchorRequest::Identify { startup_instance } => {
                let response = registry
                    .lock()
                    .expect("anchor registry")
                    .assignment(&startup_instance)
                    .unwrap_or(AnchorResponse::Rejected {
                        reason: "unknown or finished startup instance".to_string(),
                    });
                write_anchor_response(&mut stream, &response, None)?;
            }
            AnchorRequest::CreatedSession {
                startup_instance,
                session_id,
            } => {
                let mut guard = registry.lock().expect("anchor registry");
                let anchor_start_time = crate::proc::process_start_time(peer.pid).unwrap_or(0);
                let recorded = guard
                    .created_session_with_hook(
                        &startup_instance,
                        &session_id,
                        peer.pid,
                        anchor_start_time,
                    )
                    .unwrap_or(false);
                let generations = guard.generations(&startup_instance).unwrap_or((0, 0));
                drop(guard);
                let response = if recorded {
                    AnchorResponse::Registered {
                        service_generation: generations.0,
                        seat_probe_generation: generations.1,
                    }
                } else {
                    AnchorResponse::Rejected {
                        reason: "created session is not bound to this startup".to_string(),
                    }
                };
                write_anchor_response(&mut stream, &response, None)?;
                if !recorded {
                    break;
                }
            }
            AnchorRequest::Register { .. } => {
                let result = registry
                    .lock()
                    .expect("anchor registry")
                    .accept(&request, &peer, pidfd);
                match result {
                    Ok(anchor) => {
                        accepted_instance = Some(anchor.startup_instance.clone());
                        accepted_pidfd = Some(anchor.pidfd);
                        let generations = registry
                            .lock()
                            .expect("anchor registry")
                            .generations(&anchor.startup_instance)
                            .unwrap_or((0, 0));
                        write_anchor_response(
                            &mut stream,
                            &AnchorResponse::Registered {
                                service_generation: generations.0,
                                seat_probe_generation: generations.1,
                            },
                            None,
                        )?;
                        break;
                    }
                    Err(reject_reason) => {
                        reject(&mut stream, reject_reason.to_string());
                        break;
                    }
                }
            }
            AnchorRequest::SessionClosed { .. } => {
                reject(
                    &mut stream,
                    "session close requires a registered anchor".to_string(),
                );
                break;
            }
            AnchorRequest::Shutdown => {
                let _ = write_anchor_response(&mut stream, &AnchorResponse::Shutdown, None);
                break;
            }
        }
    }
    if let Some(instance) = accepted_instance {
        // Hold the connection while the live pidfd remains alive. A closed
        // channel or a dead anchor both end this run; the registry only
        // records an exit, never reclaims unknown sessions.
        if let Some(pidfd) = accepted_pidfd {
            loop {
                if !pidfd_is_alive(pidfd.as_raw_fd()) {
                    break;
                }
                let borrowed = unsafe { BorrowedFd::borrow_raw(stream.as_raw_fd()) };
                let mut poll_fds = [nix::poll::PollFd::new(
                    borrowed,
                    nix::poll::PollFlags::POLLIN,
                )];
                let ready = nix::poll::poll(&mut poll_fds, nix::poll::PollTimeout::from(20u16));
                let revents = poll_fds[0]
                    .revents()
                    .unwrap_or(nix::poll::PollFlags::empty());
                if ready.is_ok()
                    && revents.intersects(
                        nix::poll::PollFlags::POLLIN
                            | nix::poll::PollFlags::POLLHUP
                            | nix::poll::PollFlags::POLLERR
                            | nix::poll::PollFlags::POLLNVAL,
                    )
                {
                    match read_frame(&mut stream) {
                        Ok(Some(body)) => match serde_json::from_slice::<AnchorRequest>(&body) {
                            Ok(AnchorRequest::SessionClosed {
                                startup_instance,
                                close_session,
                                setcred,
                                end,
                            }) => {
                                let recorded = registry
                                    .lock()
                                    .expect("anchor registry")
                                    .note_session_close(
                                        &startup_instance,
                                        peer.pid,
                                        GreeterSessionClose {
                                            close_session,
                                            setcred,
                                            end,
                                        },
                                    );
                                let response = if recorded {
                                    AnchorResponse::SessionClosed
                                } else {
                                    AnchorResponse::Rejected {
                                        reason: "session close does not match this anchor"
                                            .to_string(),
                                    }
                                };
                                let _ = write_anchor_response(&mut stream, &response, None);
                            }
                            Ok(AnchorRequest::Shutdown) => {
                                let _ = write_anchor_response(
                                    &mut stream,
                                    &AnchorResponse::Shutdown,
                                    None,
                                );
                                break;
                            }
                            _ => {}
                        },
                        Ok(None) | Err(_) => break,
                    }
                    thread::sleep(Duration::from_millis(20));
                }
            }
        }
        registry
            .lock()
            .expect("anchor registry")
            .mark_exited(&instance);
    }
    Ok(())
}

/// Supervisor-side client used by tests and the anchor process.
pub struct AnchorConnection {
    stream: UnixStream,
}

impl AnchorConnection {
    pub fn connect(path: &Path) -> io::Result<Self> {
        let stream = UnixStream::connect(path)?;
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        Ok(AnchorConnection { stream })
    }

    pub fn identify(&mut self, startup_instance: &str) -> io::Result<AnchorResponse> {
        write_anchor_request(
            &mut self.stream,
            &AnchorRequest::Identify {
                startup_instance: startup_instance.to_string(),
            },
            None,
        )?;
        read_anchor_response(&mut self.stream)
    }

    pub fn bootstrap(
        &mut self,
        unit_instance: &str,
        invocation_id: &str,
        anchor_pid: u32,
        anchor_start_time: u64,
        anchor_pidfd: RawFd,
    ) -> io::Result<AnchorResponse> {
        write_anchor_request(
            &mut self.stream,
            &AnchorRequest::Bootstrap {
                unit_instance: unit_instance.to_string(),
                invocation_id: invocation_id.to_string(),
                anchor_pid,
                anchor_start_time,
            },
            Some(anchor_pidfd),
        )?;
        read_anchor_response(&mut self.stream)
    }

    pub fn created_session(
        &mut self,
        startup_instance: &str,
        session_id: &str,
    ) -> io::Result<AnchorResponse> {
        write_anchor_request(
            &mut self.stream,
            &AnchorRequest::CreatedSession {
                startup_instance: startup_instance.to_string(),
                session_id: session_id.to_string(),
            },
            None,
        )?;
        read_anchor_response(&mut self.stream)
    }

    pub fn register(
        &mut self,
        registration: &AnchorRequest,
        pidfd: Option<RawFd>,
    ) -> io::Result<AnchorResponse> {
        write_anchor_request(&mut self.stream, registration, pidfd)?;
        read_anchor_response(&mut self.stream)
    }

    pub fn shutdown(&mut self) -> io::Result<AnchorResponse> {
        write_anchor_request(&mut self.stream, &AnchorRequest::Shutdown, None)?;
        read_anchor_response(&mut self.stream)
    }

    pub fn session_closed(
        &mut self,
        startup_instance: &str,
        close: GreeterSessionClose,
    ) -> io::Result<AnchorResponse> {
        write_anchor_request(
            &mut self.stream,
            &AnchorRequest::SessionClosed {
                startup_instance: startup_instance.to_string(),
                close_session: close.close_session,
                setcred: close.setcred,
                end: close.end,
            },
            None,
        )?;
        read_anchor_response(&mut self.stream)
    }
}

fn write_anchor_request(
    stream: &mut UnixStream,
    request: &AnchorRequest,
    pidfd: Option<RawFd>,
) -> io::Result<()> {
    let body = serde_json::to_vec(request)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&(body.len() as u32).to_le_bytes());
    frame.extend_from_slice(&body);
    send_frame_with_fd(stream, &frame, pidfd)
}

fn write_anchor_response(
    stream: &mut UnixStream,
    response: &AnchorResponse,
    pidfd: Option<RawFd>,
) -> io::Result<()> {
    let body = serde_json::to_vec(response)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&(body.len() as u32).to_le_bytes());
    frame.extend_from_slice(&body);
    send_frame_with_fd(stream, &frame, pidfd)
}

fn read_anchor_request(stream: &mut UnixStream) -> io::Result<Option<(Vec<u8>, Option<OwnedFd>)>> {
    let Some((body, fd)) = read_frame_with_fd(stream)? else {
        return Ok(None);
    };
    Ok(Some((body, fd)))
}

fn read_anchor_response(stream: &mut UnixStream) -> io::Result<AnchorResponse> {
    let Some((body, _)) = read_frame_with_fd(stream)? else {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "anchor channel closed",
        ));
    };
    serde_json::from_slice(&body)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))
}

fn send_frame_with_fd(stream: &UnixStream, frame: &[u8], fd: Option<RawFd>) -> io::Result<()> {
    let raw = stream.as_raw_fd();
    let mut offset = 0;
    while offset < frame.len() {
        let iov = [io::IoSlice::new(&frame[offset..])];
        let sent = if offset == 0 {
            if let Some(fd) = fd {
                let rights = [fd];
                let cmsgs = [ControlMessage::ScmRights(&rights)];
                sendmsg::<UnixAddr>(raw, &iov, &cmsgs, MsgFlags::empty(), None)
            } else {
                sendmsg::<UnixAddr>(raw, &iov, &[], MsgFlags::empty(), None)
            }
        } else {
            sendmsg::<UnixAddr>(raw, &iov, &[], MsgFlags::empty(), None)
        };
        match sent {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "anchor frame write returned zero",
                ))
            }
            Ok(count) => offset += count,
            Err(nix::errno::Errno::EINTR) => continue,
            Err(err) => return Err(io::Error::other(err.to_string())),
        }
    }
    Ok(())
}

fn read_frame(stream: &mut UnixStream) -> io::Result<Option<Vec<u8>>> {
    Ok(read_frame_with_fd(stream)?.map(|(body, _)| body))
}

fn read_frame_with_fd(stream: &mut UnixStream) -> io::Result<Option<(Vec<u8>, Option<OwnedFd>)>> {
    let raw = stream.as_raw_fd();
    let mut received_fd = None;
    let mut length_bytes = [0u8; 4];
    if !recv_exact(raw, &mut length_bytes, &mut received_fd)? {
        return Ok(None);
    }
    let length = u32::from_le_bytes(length_bytes) as usize;
    if length > MAX_ANCHOR_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "anchor frame too large",
        ));
    }
    let mut body = vec![0u8; length];
    if length > 0 && !recv_exact(raw, &mut body, &mut received_fd)? {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated anchor frame",
        ));
    }
    Ok(Some((body, received_fd)))
}

fn recv_exact(
    raw: RawFd,
    buffer: &mut [u8],
    received_fd: &mut Option<OwnedFd>,
) -> io::Result<bool> {
    let mut offset = 0;
    while offset < buffer.len() {
        let mut iov = [io::IoSliceMut::new(&mut buffer[offset..])];
        let mut cmsg_space = nix::cmsg_space!([RawFd; 1]);
        let message =
            match recvmsg::<UnixAddr>(raw, &mut iov, Some(&mut cmsg_space), MsgFlags::empty()) {
                Ok(message) => message,
                Err(nix::errno::Errno::EINTR) => continue,
                Err(err) => return Err(io::Error::other(err.to_string())),
            };
        let cmsgs = message
            .cmsgs()
            .map_err(|err| io::Error::other(err.to_string()))?;
        for cmsg in cmsgs {
            if let ControlMessageOwned::ScmRights(fds) = cmsg {
                if let Some(fd) = fds.first().copied() {
                    if received_fd.is_none() {
                        // SAFETY: the kernel just transferred this fd to us.
                        *received_fd = Some(unsafe { OwnedFd::from_raw_fd(fd) });
                    } else {
                        unsafe {
                            nix::libc::close(fd);
                        }
                    }
                }
            }
        }
        let count = message.bytes;
        if count == 0 {
            if offset == 0 {
                return Ok(false);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated anchor frame",
            ));
        }
        offset += count;
    }
    Ok(true)
}

pub fn pidfd_open(pid: u32) -> io::Result<OwnedFd> {
    let fd =
        unsafe { nix::libc::syscall(nix::libc::SYS_pidfd_open, pid as nix::libc::pid_t, 0u32) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: syscall returned a new owned fd.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

pub fn pidfd_is_alive(pidfd: RawFd) -> bool {
    matches!(
        crate::proc::pidfd_observe(pidfd),
        crate::proc::PidfdObservation::Alive
    )
}

pub fn pidfd_process(pidfd: RawFd) -> io::Result<u32> {
    let text = std::fs::read_to_string(format!("/proc/self/fdinfo/{pidfd}"))?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("Pid:") {
            return rest
                .trim()
                .parse()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid pidfd Pid"));
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "fd is not a pidfd",
    ))
}

/// Signal the exact process instance referenced by a pidfd, never a reused
/// numeric PID.
pub fn pidfd_signal(pidfd: RawFd, signal: nix::sys::signal::Signal) -> bool {
    let result = unsafe {
        nix::libc::syscall(
            nix::libc::SYS_pidfd_send_signal,
            pidfd,
            signal as nix::libc::c_int,
            std::ptr::null::<nix::libc::siginfo_t>(),
            0u32,
        )
    };
    result == 0
}

pub fn random_startup_instance() -> io::Result<String> {
    let mut bytes = [0u8; 16];
    let mut file = std::fs::File::open("/dev/urandom")?;
    file.read_exact(&mut bytes)?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// Verify the deployment-declared service account resolves to the declared
/// numeric UID on this machine. No fallback UID is ever used.
pub fn resolve_service_account(
    account: &str,
    expected_uid: u32,
) -> Result<nix::unistd::User, String> {
    let user = nix::unistd::User::from_name(account)
        .map_err(|err| format!("service account lookup failed: {err}"))?
        .ok_or_else(|| format!("service account {account} does not exist"))?;
    if user.uid.as_raw() != expected_uid {
        return Err(format!(
            "service account {account} has UID {} but deployment config declares {expected_uid}",
            user.uid.as_raw()
        ));
    }
    Ok(user)
}

/// Spawn the narrow anchor for one startup instance with a clean environment.
/// The target seat, UID and startup instance come from the supervisor's
/// trusted startup record over the protected channel, never from caller
/// environment.
pub fn spawn_anchor(
    config: &DeploymentConfig,
    deployment_config_path: &Path,
    startup_instance: &str,
) -> io::Result<Child> {
    Command::new(&config.anchor_executable)
        .arg("--session-anchor")
        .arg("--deployment-config")
        .arg(deployment_config_path)
        .env_clear()
        .env("SEATLOOM_STARTUP_INSTANCE", startup_instance)
        .stdin(Stdio::null())
        .spawn()
}

/// Narrow bootstrap entry launched by the static per-seat systemd template.
/// It stays in the template control group, spawns the actual anchor, holds
/// the anchor pidfd and reports both identities over the protected channel.
/// PAM is released only after the supervisor has committed and read back the
/// trusted started record.
pub fn run_bootstrap(deployment_config_path: &Path, unit_instance: String) -> Result<(), String> {
    let config = DeploymentConfig::load(deployment_config_path).map_err(|err| err.to_string())?;
    let _ = resolve_service_account(&config.service_account, config.service_uid)?;
    let unit_instance = config
        .canonical_unit_instance(&unit_instance)
        .ok_or_else(|| "configured unit instance does not match seat_unit_template".to_string())?;
    let invocation_id = std::env::var("INVOCATION_ID")
        .ok()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "bootstrap requires systemd INVOCATION_ID".to_string())?;
    BOOTSTRAP_STOP.store(false, Ordering::SeqCst);
    for sig in [nix::libc::SIGTERM, nix::libc::SIGINT] {
        // SAFETY: the handler only stores an atomic flag.
        unsafe {
            let _ = nix::libc::signal(
                sig,
                bootstrap_stop_handler as *const () as nix::libc::sighandler_t,
            );
        }
    }
    let mut connection = AnchorConnection::connect(&config.channel_path)
        .map_err(|err| format!("bootstrap anchor channel unavailable: {err}"))?;
    let mut child = Command::new(&config.anchor_executable)
        .arg("--session-anchor")
        .arg("--deployment-config")
        .arg(deployment_config_path)
        .env_clear()
        .env("INVOCATION_ID", &invocation_id)
        .env("SEATLOOM_WAIT_PAM_RELEASE", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|err| format!("spawn anchor child: {err}"))?;
    let anchor_pid = child.id();
    let anchor_start_time = crate::proc::process_start_time(anchor_pid)
        .ok_or_else(|| "cannot read anchor start time".to_string())?;
    let anchor_pidfd =
        pidfd_open(anchor_pid).map_err(|err| format!("anchor pidfd_open failed: {err}"))?;
    let self_pid = std::process::id();
    let self_start_time = crate::proc::process_start_time(self_pid)
        .ok_or_else(|| "cannot read bootstrap start time".to_string())?;
    let mut pam_released = false;
    let deadline = Instant::now() + Duration::from_millis(config.session_start_timeout_ms);
    loop {
        if BOOTSTRAP_STOP.load(Ordering::SeqCst) {
            return narrow_bootstrap_drain_anchor(
                &config,
                &mut child,
                &unit_instance,
                &invocation_id,
                self_pid,
                self_start_time,
                anchor_pid,
                anchor_start_time,
                &anchor_pidfd,
                false,
            );
        }
        match connection
            .bootstrap(
                &unit_instance,
                &invocation_id,
                anchor_pid,
                anchor_start_time,
                anchor_pidfd.as_raw_fd(),
            )
            .map_err(|err| format!("bootstrap handoff failed: {err}"))?
        {
            AnchorResponse::PamAllowed => break,
            AnchorResponse::Rejected { reason }
                if reason.contains("unknown startup invocation") =>
            {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("bootstrap handoff timed out waiting for supervisor".to_string());
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            AnchorResponse::Rejected { reason } => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("bootstrap rejected: {reason}"));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("unexpected bootstrap response".to_string());
            }
        }
    }
    if let Some(mut stdin) = child.stdin.take() {
        use std::io::Write;
        stdin
            .write_all(b"1")
            .map_err(|err| format!("release anchor PAM: {err}"))?;
        pam_released = true;
    }
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return Ok(()),
            Ok(None) => {}
            Err(err) => return Err(format!("wait anchor: {err}")),
        }
        if BOOTSTRAP_STOP.load(Ordering::SeqCst) {
            return narrow_bootstrap_drain_anchor(
                &config,
                &mut child,
                &unit_instance,
                &invocation_id,
                self_pid,
                self_start_time,
                anchor_pid,
                anchor_start_time,
                &anchor_pidfd,
                pam_released,
            );
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// On a stop request, ask the exact anchor to close its paired PAM session,
/// then wait up to the configured session-start timeout. Only after that deadline, and
/// only if the two identity groups still match, send SIGKILL through the
/// held pidfd and verify the process exits. A changed or unprovable identity
/// receives zero signals and leaves the trusted record for reconciliation.
#[allow(clippy::too_many_arguments)]
fn narrow_bootstrap_drain_anchor(
    config: &DeploymentConfig,
    child: &mut Child,
    unit_instance: &str,
    invocation_id: &str,
    self_pid: u32,
    self_start_time: u64,
    anchor_pid: u32,
    anchor_start_time: u64,
    anchor_pidfd: &OwnedFd,
    pam_released: bool,
) -> Result<(), String> {
    let identity_matches = || {
        bootstrap_stop_identity_matches(
            config,
            unit_instance,
            invocation_id,
            self_pid,
            self_start_time,
            anchor_pid,
            anchor_start_time,
            anchor_pidfd,
            pam_released,
        )
    };
    let anchor_live = || {
        pidfd_is_alive(anchor_pidfd.as_raw_fd())
            && pidfd_process(anchor_pidfd.as_raw_fd()).ok() == Some(anchor_pid)
            && crate::proc::process_start_time(anchor_pid) == Some(anchor_start_time)
            && !crate::proc::process_has_exited(anchor_pid)
    };
    if !identity_matches() {
        return Err(
            "bootstrap stop identities are no longer provable; zero signal to anchor".to_string(),
        );
    }
    // Closing the release pipe before PAM or SIGTERM after PAM requests the
    // anchor's paired close; the pidfd binds both to this exact instance.
    drop(child.stdin.take());
    if anchor_live() {
        let _ = pidfd_signal(anchor_pidfd.as_raw_fd(), nix::sys::signal::Signal::SIGTERM);
    }
    let deadline = Instant::now() + Duration::from_millis(config.session_start_timeout_ms);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return Ok(()),
            Ok(None) => {}
            Err(err) => return Err(format!("wait anchor: {err}")),
        }
        if Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    if !identity_matches() {
        return Err(
            "bootstrap stop identities changed before termination; zero signal to anchor"
                .to_string(),
        );
    }
    if anchor_live() {
        let _ = pidfd_signal(anchor_pidfd.as_raw_fd(), nix::sys::signal::Signal::SIGKILL);
    }
    let kill_deadline = Instant::now() + Duration::from_millis(500);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return Ok(()),
            Ok(None) => {}
            Err(err) => return Err(format!("wait anchor: {err}")),
        }
        if Instant::now() >= kill_deadline {
            return Err("verified anchor did not exit after SIGKILL".to_string());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// The narrow bootstrap's bounded stop hook may only signal the anchor when
/// its own current unit instance (InvocationID + MainPID + start time) and
/// the anchor's pidfd/start-time identity still match. After PAM was
/// released, the anchor's current logind Leader/Session association must
/// also match its declared Seat and service UID.
#[allow(clippy::too_many_arguments)]
fn bootstrap_stop_identity_matches(
    config: &DeploymentConfig,
    unit_instance: &str,
    invocation_id: &str,
    self_pid: u32,
    self_start_time: u64,
    anchor_pid: u32,
    anchor_start_time: u64,
    anchor_pidfd: &OwnedFd,
    pam_released: bool,
) -> bool {
    let timeout = Duration::from_millis(config.take_control_timeout_ms);
    let systemd = match SystemdDbusClient::connect_system(timeout) {
        Ok(client) => client,
        Err(_) => return false,
    };
    let snapshot = match systemd.unit_snapshot(None, unit_instance) {
        Ok(Some(snapshot)) if snapshot.is_active_or_queued() => snapshot,
        _ => return false,
    };
    if snapshot.invocation_id.as_deref() != Some(invocation_id)
        || snapshot.main_pid != Some(self_pid)
        || snapshot.main_pid_start_time != Some(self_start_time)
        || crate::proc::process_start_time(self_pid) != Some(self_start_time)
        || crate::proc::process_has_exited(self_pid)
    {
        return false;
    }
    if !pidfd_is_alive(anchor_pidfd.as_raw_fd())
        || pidfd_process(anchor_pidfd.as_raw_fd()).ok() != Some(anchor_pid)
        || crate::proc::process_start_time(anchor_pid) != Some(anchor_start_time)
        || crate::proc::process_has_exited(anchor_pid)
    {
        return false;
    }
    if !pam_released {
        return true;
    }
    let Some(seat) = config.seats.iter().find(|seat| {
        config
            .unit_for_system_seat(&seat.system_seat)
            .ok()
            .as_deref()
            == Some(unit_instance)
    }) else {
        return false;
    };
    let client = match crate::logind::LogindClient::connect_system(timeout) {
        Ok(client) => client,
        Err(_) => return false,
    };
    let owner = match client.current_owner() {
        Ok(Some(owner)) => owner,
        _ => return false,
    };
    let path = match client.get_session_by_pid(&owner, anchor_pid) {
        Ok(path) => path,
        Err(_) => return false,
    };
    match client.session_props(&owner, &path) {
        Ok(props) => {
            props.leader == anchor_pid
                && props.uid == config.service_uid
                && props.class == "greeter"
                && props.seat == seat.system_seat
        }
        Err(_) => false,
    }
}

/// Reclaim one concrete anchor instance during restart cleanup. The recorded
/// start time is the proof of instance identity: a reused PID or an unrelated
/// same-UID process is never signalled.
pub fn reap_anchor_instance(pid: u32, start_time: u64) -> io::Result<bool> {
    if crate::proc::process_start_time(pid) != Some(start_time) {
        return Ok(false);
    }
    nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(pid as i32),
        nix::sys::signal::Signal::SIGKILL,
    )
    .map_err(|err| io::Error::other(format!("reap anchor {pid}: {err}")))?;
    Ok(true)
}

/// Narrow anchor entry point. It identifies its supervised startup, opens the
/// dedicated greeter PAM device session, reports the created Session ID,
/// registers with a pidfd proof and holds only that session until shutdown.
pub fn run_anchor(deployment_config_path: &Path, startup_instance: String) -> Result<(), String> {
    let config = DeploymentConfig::load(deployment_config_path).map_err(|err| err.to_string())?;
    let user = resolve_service_account(&config.service_account, config.service_uid)?;
    ANCHOR_STOP.store(false, Ordering::SeqCst);
    for sig in [nix::libc::SIGTERM, nix::libc::SIGINT] {
        // SAFETY: the handler only stores an atomic flag.
        unsafe {
            let _ = nix::libc::signal(
                sig,
                anchor_stop_handler as *const () as nix::libc::sighandler_t,
            );
        }
    }
    if std::env::var("SEATLOOM_WAIT_PAM_RELEASE").as_deref() == Ok("1") {
        let mut release = [0u8; 1];
        std::io::stdin()
            .read_exact(&mut release)
            .map_err(|err| format!("PAM release was not granted: {err}"))?;
    }
    let mut connection = AnchorConnection::connect(&config.channel_path)
        .map_err(|err| format!("anchor channel unavailable: {err}"))?;
    let assignment = match connection
        .identify(&startup_instance)
        .map_err(|err| format!("anchor identify failed: {err}"))?
    {
        AnchorResponse::Assignment {
            system_seat,
            service_account,
            expected_uid,
            vt,
            service_generation,
            seat_probe_generation,
        } => {
            if service_account != config.service_account || expected_uid != config.service_uid {
                return Err("startup assignment does not match deployment config".to_string());
            }
            (system_seat, vt, service_generation, seat_probe_generation)
        }
        AnchorResponse::Rejected { reason } => {
            return Err(format!("startup instance rejected: {reason}"))
        }
        _ => return Err("unexpected anchor assignment response".to_string()),
    };
    let (system_seat, vt, service_generation, seat_probe_generation) = assignment;
    if vt == Some(0) {
        return Err("seat VT assignment is not permitted by deployment config".to_string());
    }
    crate::install_config::verify_greeter_pam_stack(&config)
        .map_err(|err| format!("greeter PAM stack: {err}"))?;
    let verified_view = config
        .greeter_pam_runtime_view
        .verify_and_open(config.service_uid, &config.greeter_pam_service)
        .map_err(|err| format!("greeter PAM runtime view: {err}"))?;
    let policy_view = verified_view
        .policy_view()
        .ok_or_else(|| "greeter PAM runtime view has no sealed policy".to_string())?;
    seatloom_core::apply_greeter_session_environment(&system_seat, vt)?;
    let mut session = open_greeter_session_with_elevation(
        verified_view.library(),
        &config.greeter_pam_service,
        policy_view,
        &config.service_account,
    )?;
    let session_id = session.session_id().to_string();
    match connection
        .created_session(&startup_instance, &session_id)
        .map_err(|err| format!("created-session handoff failed: {err}"))?
    {
        AnchorResponse::Registered { .. } => {}
        AnchorResponse::Rejected { reason } => return Err(format!("session rejected: {reason}")),
        _ => return Err("unexpected created-session response".to_string()),
    }
    let pid = std::process::id();
    let start_time = crate::proc::process_start_time(pid)
        .ok_or_else(|| "cannot read anchor start time".to_string())?;
    let pidfd = pidfd_open(pid).map_err(|err| format!("pidfd_open failed: {err}"))?;
    let registration = AnchorRequest::Register {
        startup_instance: startup_instance.clone(),
        service_generation,
        seat_probe_generation,
        system_seat,
        uid: user.uid.as_raw(),
        session_id,
        anchor_pid: pid,
        anchor_start_time: start_time,
    };
    match connection
        .register(&registration, Some(pidfd.as_raw_fd()))
        .map_err(|err| format!("anchor registration failed: {err}"))?
    {
        AnchorResponse::Registered { .. } => {}
        AnchorResponse::Rejected { reason } => return Err(format!("anchor rejected: {reason}")),
        _ => return Err("unexpected anchor registration response".to_string()),
    }
    wait_for_anchor_shutdown(&mut connection, &startup_instance, &mut session);
    Ok(())
}

/// The anchor unit carries only CAP_SETUID. The design authorizes elevated
/// PAM only for the machine-session lifecycle (`managed-device-sessions.md`
/// :33,:35). `pam_start_confdir` runs at the service UID; only the single
/// `pam_open_session` dispatch runs under euid 0 and is immediately restored.
/// The real UID stays the configured non-root account throughout.
///
/// Exiting euid 0 to the service UID clears the kernel dumpable flag, after
/// which a sibling supervisor at the same UID cannot read
/// `/proc/<anchor>/exe` for the registration executable check and rejects the
/// anchor as ForeignExecutable. The original dumpable value is captured before
/// elevation and restored after the effective UID returns.
fn open_greeter_session_with_elevation(
    library: std::sync::Arc<seatloom_core::dl::DynLib>,
    service: &str,
    policy_view: (&std::path::Path, &str),
    account: &str,
) -> Result<seatloom_core::GreeterDeviceSession, String> {
    let original = nix::unistd::geteuid();
    let dumpable = capture_dumpable();
    let elevate = || {
        if original.is_root() {
            Ok(())
        } else {
            nix::unistd::seteuid(nix::unistd::Uid::from_raw(0))
                .map_err(|err| format!("anchor PAM elevation failed: {err}"))
        }
    };
    let restore = greeter_privilege_restore(original, dumpable);
    seatloom_core::GreeterDeviceSession::open_verified_with_elevation(
        library,
        service,
        policy_view,
        account,
        elevate,
        restore,
    )
    .map_err(|err| format!("greeter device session failed: {err}"))
}

fn capture_dumpable() -> i32 {
    // SAFETY: PR_GET_DUMPABLE takes no pointer arguments.
    unsafe { nix::libc::prctl(nix::libc::PR_GET_DUMPABLE, 0, 0, 0, 0) }
}

fn restore_dumpable(dumpable: i32) -> Result<(), String> {
    // SAFETY: PR_SET_DUMPABLE takes no pointer arguments.
    if unsafe { nix::libc::prctl(nix::libc::PR_SET_DUMPABLE, dumpable, 0, 0, 0) } != 0 {
        return Err(format!(
            "anchor dumpable restore failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

fn greeter_privilege_restore(
    original: nix::unistd::Uid,
    dumpable: i32,
) -> impl Fn() -> Result<(), String> {
    move || {
        if original.is_root() {
            Ok(())
        } else {
            nix::unistd::seteuid(original)
                .map_err(|err| format!("anchor PAM privilege restore failed: {err}"))?;
            restore_dumpable(dumpable)
        }
    }
}

fn wait_for_anchor_shutdown(
    connection: &mut AnchorConnection,
    startup_instance: &str,
    session: &mut seatloom_core::GreeterDeviceSession,
) {
    // A shutdown request or a closed supervisor channel ends the held session.
    let _ = connection
        .stream
        .set_read_timeout(Some(Duration::from_millis(50)));
    let mut buffer = [0u8; 64];
    loop {
        if ANCHOR_STOP.load(Ordering::SeqCst) {
            break;
        }
        match connection.stream.read(&mut buffer) {
            Ok(0) => break,
            Ok(_) => {}
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(_) => break,
        }
    }
    let close = session.close();
    let _ = connection
        .stream
        .set_read_timeout(Some(Duration::from_secs(10)));
    let _ = connection.session_closed(startup_instance, close);
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Sleeper {
        child: Child,
        pid: u32,
        start_time: u64,
        pidfd: OwnedFd,
    }

    impl Sleeper {
        fn spawn() -> Self {
            let child = Command::new("sleep").arg("30").spawn().expect("sleep");
            let pid = child.id();
            let start_time = crate::proc::process_start_time(pid).expect("start time");
            let pidfd = pidfd_open(pid).expect("pidfd");
            Sleeper {
                child,
                pid,
                start_time,
                pidfd,
            }
        }
    }

    impl Drop for Sleeper {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    fn registration(
        sleeper: &Sleeper,
        instance: &str,
        system_seat: &str,
        uid: u32,
        session_id: &str,
        service_generation: u64,
    ) -> AnchorRequest {
        AnchorRequest::Register {
            startup_instance: instance.to_string(),
            service_generation,
            seat_probe_generation: 7,
            system_seat: system_seat.to_string(),
            uid,
            session_id: session_id.to_string(),
            anchor_pid: sleeper.pid,
            anchor_start_time: sleeper.start_time,
        }
    }

    #[test]
    fn registry_accepts_only_matching_live_instance_and_never_reuses_a_session() {
        let sleeper = Sleeper::spawn();
        let other = Sleeper::spawn();
        let uid = nix::unistd::Uid::effective().as_raw();
        let mut registry = StartupRegistry::new(None, Duration::from_secs(5));
        registry.record(StartupRecord::new(
            "one".to_string(),
            3,
            7,
            1,
            "seat-a".to_string(),
            uid,
            "seatloom".to_string(),
            Some(1),
        ));
        let peer = PeerCredentials {
            pid: sleeper.pid,
            uid,
            gid: 0,
        };
        let duplicate_pidfd =
            || unsafe { OwnedFd::from_raw_fd(nix::libc::dup(sleeper.pidfd.as_raw_fd())) };

        for bad in [
            registration(&sleeper, "missing", "seat-a", uid, "s1", 3),
            registration(&sleeper, "one", "seat-b", uid, "s1", 3),
            registration(&sleeper, "one", "seat-a", uid + 1, "s1", 3),
            registration(&sleeper, "one", "seat-a", uid, "", 3),
            registration(&sleeper, "one", "seat-a", uid, "s1", 4),
            registration(&other, "one", "seat-a", uid, "s1", 3),
        ] {
            assert!(registry
                .accept(&bad, &peer, Some(duplicate_pidfd()))
                .is_err());
        }
        // Missing pidfd is not a live instance proof.
        assert_eq!(
            registry
                .accept(
                    &registration(&sleeper, "one", "seat-a", uid, "s1", 3),
                    &peer,
                    None
                )
                .unwrap_err(),
            AnchorReject::MissingLiveProof
        );
        let accepted = registry
            .accept(
                &registration(&sleeper, "one", "seat-a", uid, "s1", 3),
                &peer,
                Some(duplicate_pidfd()),
            )
            .expect("matching live registration");
        assert!(accepted.is_alive());
        // Duplicate delivery is rejected and cannot take control again.
        assert_eq!(
            registry
                .accept(
                    &registration(&sleeper, "one", "seat-a", uid, "s1", 3),
                    &peer,
                    Some(duplicate_pidfd())
                )
                .unwrap_err(),
            AnchorReject::AlreadyAccepted
        );
        // Even another startup cannot reuse the same Session ID.
        registry.record(StartupRecord::new(
            "two".to_string(),
            3,
            7,
            2,
            "seat-a".to_string(),
            uid,
            "seatloom".to_string(),
            None,
        ));
        assert_eq!(
            registry
                .accept(
                    &registration(&sleeper, "two", "seat-a", uid, "s1", 3),
                    &peer,
                    Some(duplicate_pidfd())
                )
                .unwrap_err(),
            AnchorReject::AlreadyAccepted
        );
    }

    #[test]
    fn protected_channel_rejects_foreign_peer_and_duplicate_delivery() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sleeper = Sleeper::spawn();
        let uid = nix::unistd::Uid::effective().as_raw();
        let own_pid = std::process::id();
        let own_start_time = crate::proc::process_start_time(own_pid).expect("own start time");
        let registry = Arc::new(Mutex::new(StartupRegistry::new(
            None,
            Duration::from_secs(5),
        )));
        registry.lock().unwrap().record(StartupRecord::new(
            "instance".to_string(),
            5,
            7,
            2,
            "seat-b".to_string(),
            uid,
            "seatloom".to_string(),
            None,
        ));
        let foreign = PeerCredentials {
            pid: sleeper.pid,
            uid,
            gid: 0,
        };
        let own_pidfd = pidfd_open(own_pid).expect("own pidfd");
        let foreign_registration = AnchorRequest::Register {
            startup_instance: "instance".to_string(),
            service_generation: 5,
            seat_probe_generation: 7,
            system_seat: "seat-b".to_string(),
            uid,
            session_id: "session-1".to_string(),
            anchor_pid: own_pid,
            anchor_start_time: own_start_time,
        };
        let own_pidfd_dup = unsafe { OwnedFd::from_raw_fd(nix::libc::dup(own_pidfd.as_raw_fd())) };
        assert_eq!(
            registry
                .lock()
                .unwrap()
                .accept(&foreign_registration, &foreign, Some(own_pidfd_dup))
                .unwrap_err(),
            AnchorReject::FieldMismatch("anchor_pid")
        );
        let path = dir.path().join("anchor.sock");
        let mut channel =
            AnchorChannel::bind(&path, 0o600, uid, registry.clone()).expect("bind channel");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let unregistered_close = GreeterSessionClose {
            close_session: 0,
            setcred: 0,
            end: 0,
        };
        let mut unregistered =
            AnchorConnection::connect(&path).expect("connect unregistered close");
        match unregistered
            .session_closed("instance", unregistered_close)
            .expect("unregistered close response")
        {
            AnchorResponse::Rejected { .. } => {}
            other => panic!("unregistered close must be rejected, got {other:?}"),
        }
        assert!(registry
            .lock()
            .unwrap()
            .session_close("instance", own_pid)
            .is_none());

        let mut client = AnchorConnection::connect(&path).expect("connect");
        match client.identify("instance").expect("identify") {
            AnchorResponse::Assignment {
                system_seat,
                expected_uid,
                ..
            } => {
                assert_eq!(system_seat, "seat-b");
                assert_eq!(expected_uid, uid);
            }
            other => panic!("unexpected response {other:?}"),
        }
        assert!(matches!(
            client.created_session("instance", "session-2").unwrap(),
            AnchorResponse::Registered { .. }
        ));
        let register = AnchorRequest::Register {
            startup_instance: "instance".to_string(),
            service_generation: 5,
            seat_probe_generation: 7,
            system_seat: "seat-b".to_string(),
            uid,
            session_id: "session-2".to_string(),
            anchor_pid: own_pid,
            anchor_start_time: own_start_time,
        };
        match client
            .register(&register, Some(own_pidfd.as_raw_fd()))
            .expect("register")
        {
            AnchorResponse::Registered { .. } => {}
            other => panic!("expected registered, got {other:?}"),
        }
        assert!(registry.lock().unwrap().accepted("instance").is_some());
        let reported_close = GreeterSessionClose {
            close_session: 0,
            setcred: 25,
            end: 0,
        };
        match client
            .session_closed("other", reported_close)
            .expect("mismatched close response")
        {
            AnchorResponse::Rejected { .. } => {}
            other => panic!("mismatched close must be rejected, got {other:?}"),
        }
        assert!(registry
            .lock()
            .unwrap()
            .session_close("instance", own_pid)
            .is_none());
        match client
            .session_closed("instance", reported_close)
            .expect("session closed response")
        {
            AnchorResponse::SessionClosed => {}
            other => panic!("expected session closed, got {other:?}"),
        }
        assert_eq!(
            registry.lock().unwrap().session_close("instance", own_pid),
            Some(reported_close)
        );
        // A second connection cannot deliver the same startup instance again.
        let mut replay = AnchorConnection::connect(&path).expect("connect replay");
        match replay
            .register(&register, Some(own_pidfd.as_raw_fd()))
            .expect("replay")
        {
            AnchorResponse::Rejected { .. } => {}
            other => panic!("replay must be rejected, got {other:?}"),
        }
        registry.lock().unwrap().mark_exited("instance");
        channel.stop();
    }

    #[test]
    fn greeter_environment_never_inherits_caller_seat_or_vt() {
        let environment =
            seatloom_core::greeter_session_environment("seat-a", Some(2)).expect("environment");
        assert_eq!(
            environment,
            vec![
                ("XDG_SEAT".to_string(), "seat-a".to_string()),
                ("XDG_SESSION_CLASS".to_string(), "greeter".to_string()),
                ("XDG_VTNR".to_string(), "2".to_string()),
                ("XDG_TTY".to_string(), "/dev/tty2".to_string()),
            ]
        );
        let no_vt = seatloom_core::greeter_session_environment("seat-b", None).expect("no vt");
        assert!(no_vt
            .iter()
            .all(|(key, _)| key != "XDG_VTNR" && key != "XDG_TTY"));
        assert!(seatloom_core::greeter_session_environment("seat-a", Some(0)).is_err());
    }

    #[test]
    fn reaping_requires_the_recorded_process_instance() {
        let mut sleeper = Sleeper::spawn();
        // A reused PID with another start time is a different instance and
        // must not be signalled.
        assert!(!reap_anchor_instance(sleeper.pid, sleeper.start_time + 1).expect("mismatch"));
        assert!(sleeper.child.try_wait().expect("wait").is_none());
        // The recorded live instance is reaped.
        assert!(reap_anchor_instance(sleeper.pid, sleeper.start_time).expect("matching"));
        let status = sleeper.child.wait().expect("wait reaped anchor");
        assert!(!status.success());
    }

    const TEMPLATE_UNIT: &str = "seatloom-session-anchor@.service";
    const UNIT_INSTANCE: &str = "seatloom-session-anchor@seat\\x2da.service";

    fn test_uid() -> u32 {
        nix::unistd::Uid::effective().as_raw()
    }

    fn record_store() -> (tempfile::TempDir, TrustedStartupStore) {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755))
            .expect("parent mode");
        let records = dir.path().join("managed-sessions");
        std::fs::create_dir(&records).expect("records dir");
        std::fs::set_permissions(&records, std::fs::Permissions::from_mode(0o700))
            .expect("records mode");
        let boot_id = read_kernel_boot_id().expect("boot id");
        let uid = test_uid();
        let store =
            TrustedStartupStore::open_verified(dir.path(), &records, uid, uid, uid, &boot_id)
                .expect("verified store");
        (dir, store)
    }

    fn before_start_record(unit: &str, seat: &str, uid: u32) -> TrustedStartupRecord {
        TrustedStartupRecord {
            version: 1,
            boot_id: read_kernel_boot_id().expect("boot id"),
            stage: StartupStage::BeforeStartUnit,
            service_generation: 1,
            seat_probe_generation: 1,
            logical_seat_id: 1,
            system_seat: seat.to_string(),
            vt: None,
            expected_uid: uid,
            unit_instance: unit.to_string(),
            template_unit: TEMPLATE_UNIT.to_string(),
            prior_unit_active: false,
            prior_job_pending: false,
            invocation_id: None,
            bootstrap_pid: None,
            bootstrap_start_time: None,
            anchor_pid: None,
            anchor_start_time: None,
            bus_id: None,
            logind_owner: None,
            bootstrap_invocation_verified: false,
            pam_allowed: false,
            session_id: None,
            session_path: None,
            session_user: None,
            session_seat: None,
            session_class: None,
            session_leader: None,
            session_scope: None,
            session_timestamp_monotonic: None,
            control_client_unique_name: None,
            control_bus_id: None,
            take_control_pending: false,
        }
    }

    fn started_record(unit: &str, seat: &str, uid: u32, pam_allowed: bool) -> TrustedStartupRecord {
        let mut record = before_start_record(unit, seat, uid);
        record.stage = StartupStage::Started;
        record.invocation_id = Some("inv-1".to_string());
        record.bootstrap_pid = Some(100);
        record.bootstrap_start_time = Some(1000);
        record.anchor_pid = Some(200);
        record.anchor_start_time = Some(2000);
        record.bus_id = Some("bus-1".to_string());
        record.logind_owner = Some(":1.42".to_string());
        record.bootstrap_invocation_verified = true;
        record.pam_allowed = pam_allowed;
        record
    }

    fn registered_record(unit: &str, seat: &str, uid: u32) -> TrustedStartupRecord {
        let mut record = started_record(unit, seat, uid, true);
        record.stage = StartupStage::Registered;
        record.session_id = Some("c1".to_string());
        record.session_path = Some("/org/freedesktop/login1/session/c1".to_string());
        record.session_user = Some(uid);
        record.session_seat = Some(seat.to_string());
        record.session_class = Some("greeter".to_string());
        record.session_leader = Some(200);
        record.session_scope = Some("session-c1.scope".to_string());
        record.session_timestamp_monotonic = Some(3000);
        record
    }

    fn control_pending_record(unit: &str, seat: &str, uid: u32) -> TrustedStartupRecord {
        let mut record = registered_record(unit, seat, uid);
        record.stage = StartupStage::ControlPending;
        record.take_control_pending = true;
        record.control_client_unique_name = Some(":1.100".to_string());
        record.control_bus_id = Some("bus-1".to_string());
        record
    }

    fn live_session(record: &TrustedStartupRecord, newly_created: bool) -> LiveSession {
        LiveSession {
            id: record
                .session_id
                .clone()
                .unwrap_or_else(|| "c1".to_string()),
            path: record
                .session_path
                .clone()
                .unwrap_or_else(|| "/org/freedesktop/login1/session/c1".to_string()),
            uid: record.expected_uid,
            seat: record.system_seat.clone(),
            class: "greeter".to_string(),
            leader: record.anchor_pid.unwrap_or(200),
            scope: record
                .session_scope
                .clone()
                .unwrap_or_else(|| "session-c1.scope".to_string()),
            timestamp_monotonic: record.session_timestamp_monotonic.unwrap_or(3000),
            newly_created_by_anchor: newly_created,
        }
    }

    fn live_unit_for(record: &TrustedStartupRecord) -> LiveUnitInstance {
        LiveUnitInstance {
            unit: record.unit_instance.clone(),
            invocation_id: record.invocation_id.clone(),
            main_pid: record.bootstrap_pid,
            main_pid_start_time: record.bootstrap_start_time,
            active: true,
            job_pending: false,
        }
    }

    fn live_process(pid: u32, start_time: u64) -> LiveProcess {
        LiveProcess {
            pid,
            start_time,
            pidfd_alive: true,
            pidfd_points_to_pid: true,
        }
    }

    fn clean_evidence() -> ReconcileEvidence {
        ReconcileEvidence {
            manager_authority_matches: true,
            logind_authority_matches: true,
            logind_readable: true,
            live_units: Vec::new(),
            start_job_quiescent: true,
            live_bootstrap: None,
            live_anchor: None,
            old_session: SessionLookup::Missing,
            reverse_lookup_session: None,
            pam_handle_live: false,
            control_client_disconnected: Some(true),
            device_shares_settled: true,
            copies_settled: true,
            scanout: ScanoutSettlement::Stopped,
            rescue: None,
        }
    }

    fn live_evidence(record: &TrustedStartupRecord) -> ReconcileEvidence {
        let mut evidence = clean_evidence();
        evidence.live_units = vec![live_unit_for(record)];
        evidence.start_job_quiescent = false;
        evidence.live_bootstrap = record
            .bootstrap_pid
            .zip(record.bootstrap_start_time)
            .map(|(pid, start)| live_process(pid, start));
        evidence.live_anchor = record
            .anchor_pid
            .zip(record.anchor_start_time)
            .map(|(pid, start)| live_process(pid, start));
        evidence.old_session = SessionLookup::Present(live_session(record, false));
        evidence
    }

    fn start_config(service_uid: u32) -> DeploymentConfig {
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
            "seats": [
                {"logical_seat": "left", "system_seat": "seat0", "card": "/dev/dri/card0"}
            ]
        });
        DeploymentConfig::parse(&value.to_string()).expect("deployment config")
    }

    fn clean_start_prerequisites() -> StartPrerequisites {
        StartPrerequisites {
            reconciliation: ReconciliationReport::default(),
            initial_state: Some(InitialStateEvidence {
                live_units: Vec::new(),
                start_job_quiescent: true,
                old_session: SessionLookup::Missing,
                control_request_absent: Some(true),
                device_shares_settled: true,
                copies_settled: true,
                scanout: ScanoutSettlement::Stopped,
                rescue: None,
            }),
        }
    }

    fn valid_anchor_template_text() -> String {
        "\
[Unit]
Description=Seatloom managed session anchor
Requisite=seatloomd.service
After=seatloomd.service
StopPropagatedFrom=seatloomd.service
CollectMode=inactive-or-failed

[Service]
ExecStart=/usr/local/bin/seatloomd --session-bootstrap --deployment-config /etc/seatloom/deployment.json --unit-instance %N
User=seatloom
Group=seatloom
AmbientCapabilities=CAP_SETUID
CapabilityBoundingSet=CAP_SETUID
KillMode=control-group
InaccessiblePaths=/run/seatloom/managed-sessions /run/seatloom/rescue-consumed
"
        .to_string()
    }

    fn valid_installed_template() -> InstalledTemplate {
        InstalledTemplate {
            path: "/etc/systemd/system/seatloom-session-anchor@.service".to_string(),
            unit_file_state: "static".to_string(),
            fragment_owner: 0,
            fragment_mode: 0o644,
            fragment_text: valid_anchor_template_text(),
        }
    }

    fn valid_idle_snapshot(unit: &str) -> UnitSnapshot {
        UnitSnapshot {
            unit: unit.to_string(),
            load_state: "loaded".to_string(),
            active_state: "inactive".to_string(),
            sub_state: "dead".to_string(),
            invocation_id: None,
            main_pid: None,
            main_pid_start_time: None,
            job_id: None,
            job_type: None,
            job_path: None,
            fragment_path: Some("/etc/systemd/system/seatloom-session-anchor@.service".to_string()),
            drop_in_paths: Vec::new(),
            exec_start: Some(vec![ExecStartEntry {
                path: "/usr/local/bin/seatloomd".to_string(),
                argv: vec![
                    "/usr/local/bin/seatloomd".to_string(),
                    "--session-bootstrap".to_string(),
                    "--deployment-config".to_string(),
                    "/etc/seatloom/deployment.json".to_string(),
                    "--unit-instance".to_string(),
                    unit.strip_suffix(".service").unwrap_or(unit).to_string(),
                ],
            }]),
            services: Some(EffectiveServiceSettings {
                user: "seatloom".to_string(),
                group: "seatloom".to_string(),
                dynamic_user: false,
                supplementary_groups: Vec::new(),
                ambient_capabilities: CAP_SETUID_MASK,
                capability_bounding_set: CAP_SETUID_MASK,
                restart: "no".to_string(),
                kill_mode: "control-group".to_string(),
                collect_mode: "inactive-or-failed".to_string(),
                inaccessible_paths: vec![
                    "/run/seatloom/managed-sessions".to_string(),
                    "/run/seatloom/rescue-consumed".to_string(),
                ],
                slice: "system-seatloom\\x2dsession\\x2danchor.slice".to_string(),
                standard_output: OutputTarget::Journal,
                standard_error: OutputTarget::Other,
                log_namespace: String::new(),
            }),
            dependencies: Some(EffectiveUnitDependencies {
                default_dependencies: true,
                requisite: vec!["seatloomd.service".to_string()],
                after: vec![
                    "seatloomd.service".to_string(),
                    "system-seatloom\\x2dsession\\x2danchor.slice".to_string(),
                    "sysinit.target".to_string(),
                    "basic.target".to_string(),
                    "systemd-journald.socket".to_string(),
                ],
                stop_propagated_from: vec!["seatloomd.service".to_string()],
                binds_to: Vec::new(),
                part_of: Vec::new(),
                wants: Vec::new(),
                requires: vec![
                    "system-seatloom\\x2dsession\\x2danchor.slice".to_string(),
                    "sysinit.target".to_string(),
                ],
                wanted_by: Vec::new(),
                required_by: Vec::new(),
                bound_by: Vec::new(),
                consists_of: Vec::new(),
                requisite_of: Vec::new(),
                upheld_by: Vec::new(),
                triggered_by: Vec::new(),
                on_success_of: Vec::new(),
                on_failure_of: Vec::new(),
                reload_propagated_from: Vec::new(),
            }),
        }
    }

    struct ValidStartManager {
        start_calls: AtomicUsize,
        final_store: TrustedStartupStore,
        final_record: Mutex<Option<TrustedStartupRecord>>,
        delete_on_start: AtomicBool,
    }

    impl SystemdManager for ValidStartManager {
        fn manager_owner(&self) -> Result<String, String> {
            Ok(":1.42".to_string())
        }

        fn systemd_version(&self, _owner: Option<&str>) -> Result<u32, String> {
            Ok(255)
        }

        fn start_unit_fail(
            &self,
            _owner: Option<&str>,
            unit: &str,
        ) -> Result<String, StartUnitError> {
            self.start_calls.fetch_add(1, Ordering::SeqCst);
            if self.delete_on_start.load(Ordering::SeqCst) {
                self.final_store
                    .delete_ignoring_slot(unit)
                    .map_err(|err| StartUnitError::Unknown(err.to_string()))?;
            }
            if let Some(record) = self.final_record.lock().expect("final record").take() {
                self.final_store
                    .commit_and_read_back_ignoring_slot(&record)
                    .map_err(|err| StartUnitError::Unknown(err.to_string()))?;
            }
            Ok("/org/freedesktop/systemd1/job/42".to_string())
        }

        fn unit_snapshot(
            &self,
            _owner: Option<&str>,
            unit: &str,
        ) -> Result<Option<UnitSnapshot>, String> {
            Ok(Some(valid_idle_snapshot(unit)))
        }

        fn list_units(&self, _owner: Option<&str>) -> Result<Vec<UnitSnapshot>, String> {
            Ok(Vec::new())
        }

        fn template_installation(
            &self,
            _owner: Option<&str>,
            _template: &str,
        ) -> Result<Option<InstalledTemplate>, String> {
            Ok(Some(valid_installed_template()))
        }
    }

    struct ClearCommitBoundaryProbe;

    impl Drop for ClearCommitBoundaryProbe {
        fn drop(&mut self) {
            COMMIT_BOUNDARY_PROBE
                .lock()
                .expect("commit boundary probe")
                .take();
        }
    }

    struct ClearCommitFailureProbe;

    impl Drop for ClearCommitFailureProbe {
        fn drop(&mut self) {
            COMMIT_FAILURE_PROBE
                .lock()
                .expect("commit failure probe")
                .take();
        }
    }

    struct ClearCommitReplaceFailureProbe;

    impl Drop for ClearCommitReplaceFailureProbe {
        fn drop(&mut self) {
            COMMIT_REPLACE_FAILURE_PROBE
                .lock()
                .expect("commit replace failure probe")
                .take();
        }
    }

    #[test]
    fn trusted_record_store_commits_atomically_and_rejects_untrusted_inputs() {
        let (dir, store) = record_store();
        let uid = test_uid();
        let record = before_start_record(UNIT_INSTANCE, "seat-a", uid);
        let stored = store.commit_and_read_back(&record).expect("commit");
        assert_eq!(stored, record);
        let listing = store.list().expect("list");
        assert_eq!(listing.finals.len(), 1);
        assert!(listing.temporaries.is_empty());
        assert!(listing.finals[0].outcome.as_ref().is_ok());

        // A second commit replaces the final record atomically and leaves no
        // temporary file behind.
        let mut second = record.clone();
        second.seat_probe_generation = 2;
        assert_eq!(
            store.commit_and_read_back(&second).expect("replace"),
            second
        );
        let listing = store.list().expect("list");
        assert_eq!(listing.finals.len(), 1);
        assert!(listing.temporaries.is_empty());

        // Wrong authority expectations are refused before any read is
        // trusted: parent UID, directory UID, then final file UID.
        let records = dir.path().join("managed-sessions");
        let boot_id = store.boot_id();
        assert!(TrustedStartupStore::open_verified(
            dir.path(),
            &records,
            uid + 1,
            uid,
            uid,
            boot_id
        )
        .is_err());
        assert!(TrustedStartupStore::open_verified(
            dir.path(),
            &records,
            uid,
            uid + 1,
            uid,
            boot_id
        )
        .is_err());
        let wrong_file_uid =
            TrustedStartupStore::open_verified(dir.path(), &records, uid, uid, uid + 1, boot_id)
                .expect("directory is valid");
        assert!(wrong_file_uid.read(UNIT_INSTANCE).is_err());

        // Wrong record version, boot ID and a corrupted digest are refused.
        let mut wrong_version = second.clone();
        wrong_version.version = 2;
        assert!(store.commit(&wrong_version).is_err());
        let mut wrong_boot = second.clone();
        wrong_boot.boot_id = "another-boot".to_string();
        assert!(store.commit(&wrong_boot).is_err());
        let final_path = records.join(format!("{UNIT_INSTANCE}.record"));
        let original = std::fs::read(&final_path).expect("read final");
        let mut corrupted = original.clone();
        let last = corrupted.len() - 1;
        corrupted[last] ^= 0x01;
        std::fs::write(&final_path, &corrupted).expect("corrupt");
        assert!(store.read(UNIT_INSTANCE).is_err());
        std::fs::write(&final_path, &original).expect("restore");

        // File and directory permission drift is refused.
        std::fs::set_permissions(&final_path, std::fs::Permissions::from_mode(0o644))
            .expect("mode");
        assert!(store.read(UNIT_INSTANCE).is_err());
        std::fs::set_permissions(&final_path, std::fs::Permissions::from_mode(0o600))
            .expect("mode");
        assert!(store.read(UNIT_INSTANCE).is_ok());
        std::fs::set_permissions(&records, std::fs::Permissions::from_mode(0o755))
            .expect("dir mode");
        assert!(store.read(UNIT_INSTANCE).is_err());
        std::fs::set_permissions(&records, std::fs::Permissions::from_mode(0o700))
            .expect("dir mode");

        // A symlink final record is never followed.
        std::fs::remove_file(&final_path).expect("remove final");
        std::os::unix::fs::symlink(&final_path, &final_path).expect("self symlink");
        assert!(store.read(UNIT_INSTANCE).is_err());
        assert!(store
            .list()
            .expect("list")
            .finals
            .iter()
            .any(|entry| entry.outcome.is_err()));
        std::fs::remove_file(&final_path).expect("remove link");

        // Crash-left temporaries are ignored by replay and removed only
        // after the directory is verified; the final record is untouched.
        let mut restored = second.clone();
        restored.seat_probe_generation = 3;
        store
            .commit_and_read_back(&restored)
            .expect("restore final");
        let temp = records.join(".tmp-crash-1");
        std::fs::write(&temp, b"partial").expect("temp");
        std::fs::set_permissions(&temp, std::fs::Permissions::from_mode(0o600)).expect("temp mode");
        assert_eq!(
            store.cleanup_temporaries().expect("cleanup"),
            vec![".tmp-crash-1".to_string()]
        );
        assert!(!temp.exists());
        assert_eq!(store.read(UNIT_INSTANCE).expect("read"), Some(restored));

        // Replacing the directory at the recorded path invalidates it even
        // if the replacement has the same mode and owner.
        let moved = dir.path().join("moved-records");
        std::fs::rename(&records, &moved).expect("move dir");
        std::fs::create_dir(&records).expect("new dir");
        std::fs::set_permissions(&records, std::fs::Permissions::from_mode(0o700))
            .expect("new dir mode");
        assert!(store.commit(&record).is_err());
    }

    #[test]
    fn atomic_replace_keeps_the_old_record_readable_until_rename() {
        let (dir, writer) = record_store();
        let uid = test_uid();
        let old = before_start_record(UNIT_INSTANCE, "seat-a", uid);
        writer.commit_and_read_back(&old).expect("old record");
        let boot_id = read_kernel_boot_id().expect("boot id");
        let reader = TrustedStartupStore::open_verified(
            dir.path(),
            &dir.path().join("managed-sessions"),
            uid,
            uid,
            uid,
            &boot_id,
        )
        .expect("reader store");
        let mut replacement = old.clone();
        replacement.seat_probe_generation = 2;
        let (reached_tx, reached_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let probe_key = writer.probe_key_for(&replacement);
        *COMMIT_BOUNDARY_PROBE.lock().expect("commit boundary probe") =
            Some((probe_key, reached_tx, release_rx));
        let _clear_boundary = ClearCommitBoundaryProbe;
        let handle = thread::spawn(move || writer.commit_and_read_back(&replacement));
        reached_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("commit reached the replace boundary");
        assert_eq!(
            reader.read(UNIT_INSTANCE).ok().flatten(),
            Some(old.clone()),
            "an independent reader at the replace boundary must still see the complete old record"
        );
        release_tx.send(()).expect("release replacement");
        let committed = handle
            .join()
            .expect("commit thread")
            .expect("replacement commit");
        assert_eq!(committed.seat_probe_generation, 2);
        assert_eq!(
            reader.read(UNIT_INSTANCE).expect("read after replace"),
            Some(committed)
        );
    }

    #[test]
    fn failed_replace_keeps_the_old_record_readable() {
        let (dir, writer) = record_store();
        let uid = test_uid();
        let old = before_start_record(UNIT_INSTANCE, "seat-a", uid);
        writer.commit_and_read_back(&old).expect("old record");
        let boot_id = read_kernel_boot_id().expect("boot id");
        let reader = TrustedStartupStore::open_verified(
            dir.path(),
            &dir.path().join("managed-sessions"),
            uid,
            uid,
            uid,
            &boot_id,
        )
        .expect("reader store");
        let mut replacement = old.clone();
        replacement.seat_probe_generation = 2;
        *COMMIT_REPLACE_FAILURE_PROBE
            .lock()
            .expect("commit replace failure probe") = Some(writer.probe_key_for(&replacement));
        let _clear_failure = ClearCommitReplaceFailureProbe;
        let error = writer
            .commit(&replacement)
            .expect_err("forced replace failure must be reported");
        assert!(
            error.to_string().contains("forced replace failure"),
            "{error}"
        );
        assert_eq!(
            reader.read(UNIT_INSTANCE).ok().flatten(),
            Some(old.clone()),
            "an independent reader after a failed replace must still see the complete old record"
        );
        assert_eq!(writer.read(UNIT_INSTANCE).expect("read old"), Some(old));
        assert!(writer.list().expect("list").temporaries.is_empty());
    }

    #[test]
    fn start_anchor_unit_refuses_pre_record_write_failure_before_start_unit() {
        let (dir, store) = record_store();
        let uid = test_uid();
        let config = start_config(uid);
        let unit_instance = config.unit_for_system_seat("seat0").expect("unit instance");
        let record = before_start_record(&unit_instance, "seat0", uid);
        store.commit_and_read_back(&record).expect("pre-record");
        let boot_id = read_kernel_boot_id().expect("boot id");
        let reader = TrustedStartupStore::open_verified(
            dir.path(),
            &dir.path().join("managed-sessions"),
            uid,
            uid,
            uid,
            &boot_id,
        )
        .expect("reader store");
        *COMMIT_FAILURE_PROBE.lock().expect("commit failure probe") =
            Some(store.probe_key_for(&record));
        let _clear_failure = ClearCommitFailureProbe;
        let final_store = TrustedStartupStore::open_verified(
            dir.path(),
            &dir.path().join("managed-sessions"),
            uid,
            uid,
            uid,
            &boot_id,
        )
        .expect("final store");
        let manager = ValidStartManager {
            start_calls: AtomicUsize::new(0),
            final_store,
            final_record: Mutex::new(None),
            delete_on_start: AtomicBool::new(false),
        };
        let result = start_anchor_unit(
            &manager,
            &store,
            &config,
            Path::new("/etc/seatloom/deployment.json"),
            "seat0",
            &clean_start_prerequisites(),
        );
        assert_eq!(
            manager.start_calls.load(Ordering::SeqCst),
            0,
            "a failed pre-record write must issue no StartUnit"
        );
        let error = result.expect_err("a failed pre-record write must refuse the start");
        assert!(matches!(error, StartUnitError::Refused(_)), "{error:?}");
        assert!(error.to_string().contains("pre-start record write failed"));
        assert_eq!(
            reader.read(&unit_instance).expect("read original record"),
            Some(record)
        );
    }

    #[test]
    fn start_anchor_unit_reads_back_the_final_record_after_start_unit() {
        let (dir, store) = record_store();
        let uid = test_uid();
        let config = start_config(uid);
        let unit_instance = config.unit_for_system_seat("seat0").expect("unit instance");
        let pre_record = before_start_record(&unit_instance, "seat0", uid);
        store.commit_and_read_back(&pre_record).expect("pre-record");
        let boot_id = read_kernel_boot_id().expect("boot id");
        let final_store = TrustedStartupStore::open_verified(
            dir.path(),
            &dir.path().join("managed-sessions"),
            uid,
            uid,
            uid,
            &boot_id,
        )
        .expect("final store");

        // The unchanged pre-start record returns the job receipt.
        let manager = ValidStartManager {
            start_calls: AtomicUsize::new(0),
            final_store: TrustedStartupStore::open_verified(
                dir.path(),
                &dir.path().join("managed-sessions"),
                uid,
                uid,
                uid,
                &boot_id,
            )
            .expect("final store"),
            final_record: Mutex::new(None),
            delete_on_start: AtomicBool::new(false),
        };
        let job = start_anchor_unit(
            &manager,
            &store,
            &config,
            Path::new("/etc/seatloom/deployment.json"),
            "seat0",
            &clean_start_prerequisites(),
        )
        .expect("unchanged pre-start record must return the job receipt");
        assert_eq!(job, "/org/freedesktop/systemd1/job/42");
        assert_eq!(manager.start_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            store.read(&unit_instance).expect("read final"),
            Some(pre_record.clone())
        );

        // A same-context progressed record with a non-empty InvocationID is
        // still rejected on the StartUnit return path; only the protected
        // bootstrap handoff may advance a record.
        store
            .commit_and_read_back(&pre_record)
            .expect("restore pre");
        let advanced = started_record(&unit_instance, "seat0", uid, false);
        let manager = ValidStartManager {
            start_calls: AtomicUsize::new(0),
            final_store: TrustedStartupStore::open_verified(
                dir.path(),
                &dir.path().join("managed-sessions"),
                uid,
                uid,
                uid,
                &boot_id,
            )
            .expect("final store"),
            final_record: Mutex::new(Some(advanced)),
            delete_on_start: AtomicBool::new(false),
        };
        let result = start_anchor_unit(
            &manager,
            &store,
            &config,
            Path::new("/etc/seatloom/deployment.json"),
            "seat0",
            &clean_start_prerequisites(),
        );
        assert!(
            matches!(&result, Err(StartUnitError::Unknown(_))),
            "a progressed record after StartUnit must be Unknown, got {result:?}"
        );
        let error = result.expect_err("progressed final record error");
        assert!(error
            .to_string()
            .contains("startup record changed after StartUnit"));
        assert_eq!(manager.start_calls.load(Ordering::SeqCst), 1);

        // A final record that disappeared during StartUnit is Unknown too.
        store
            .commit_and_read_back(&pre_record)
            .expect("restore pre");
        let manager = ValidStartManager {
            start_calls: AtomicUsize::new(0),
            final_store,
            final_record: Mutex::new(None),
            delete_on_start: AtomicBool::new(true),
        };
        let result = start_anchor_unit(
            &manager,
            &store,
            &config,
            Path::new("/etc/seatloom/deployment.json"),
            "seat0",
            &clean_start_prerequisites(),
        );
        assert!(
            matches!(&result, Err(StartUnitError::Unknown(_))),
            "a missing final record after StartUnit must be Unknown, got {result:?}"
        );
        let error = result.expect_err("missing final record error");
        assert!(matches!(error, StartUnitError::Unknown(_)), "{error:?}");
        assert!(error.to_string().contains("missing after StartUnit"));
        assert_eq!(manager.start_calls.load(Ordering::SeqCst), 1);
    }

    struct SlotContendingManager {
        inner: ValidStartManager,
        store: TrustedStartupStore,
        commit_error: Mutex<Option<String>>,
        delete_error: Mutex<Option<String>>,
    }

    impl SystemdManager for SlotContendingManager {
        fn manager_owner(&self) -> Result<String, String> {
            self.inner.manager_owner()
        }

        fn systemd_version(&self, owner: Option<&str>) -> Result<u32, String> {
            self.inner.systemd_version(owner)
        }

        fn start_unit_fail(
            &self,
            owner: Option<&str>,
            unit: &str,
        ) -> Result<String, StartUnitError> {
            let record = self
                .store
                .read(unit)
                .map_err(|err| StartUnitError::Unknown(err.to_string()))?
                .ok_or_else(|| StartUnitError::Unknown("pre-record missing".to_string()))?;
            let commit_error = self
                .store
                .commit(&record)
                .err()
                .map(|err| err.to_string())
                .unwrap_or_else(|| "commit unexpectedly succeeded".to_string());
            *self.commit_error.lock().expect("commit error") = Some(commit_error);
            let delete_error = self
                .store
                .delete(unit)
                .err()
                .map(|err| err.to_string())
                .unwrap_or_else(|| "delete unexpectedly succeeded".to_string());
            *self.delete_error.lock().expect("delete error") = Some(delete_error);
            self.inner.start_unit_fail(owner, unit)
        }

        fn unit_snapshot(
            &self,
            owner: Option<&str>,
            unit: &str,
        ) -> Result<Option<UnitSnapshot>, String> {
            self.inner.unit_snapshot(owner, unit)
        }

        fn list_units(&self, owner: Option<&str>) -> Result<Vec<UnitSnapshot>, String> {
            self.inner.list_units(owner)
        }

        fn template_installation(
            &self,
            owner: Option<&str>,
            template: &str,
        ) -> Result<Option<InstalledTemplate>, String> {
            self.inner.template_installation(owner, template)
        }
    }

    #[test]
    fn startup_slot_serializes_start_and_blocks_other_record_writes() {
        let (dir, store) = record_store();
        let uid = test_uid();
        let config = start_config(uid);
        let unit_instance = config.unit_for_system_seat("seat0").expect("unit instance");
        let pre_record = before_start_record(&unit_instance, "seat0", uid);
        store.commit_and_read_back(&pre_record).expect("pre-record");
        let boot_id = read_kernel_boot_id().expect("boot id");
        let open_store = || {
            TrustedStartupStore::open_verified(
                dir.path(),
                &dir.path().join("managed-sessions"),
                uid,
                uid,
                uid,
                &boot_id,
            )
            .expect("store")
        };
        let manager = SlotContendingManager {
            inner: ValidStartManager {
                start_calls: AtomicUsize::new(0),
                final_store: open_store(),
                final_record: Mutex::new(None),
                delete_on_start: AtomicBool::new(false),
            },
            store: open_store(),
            commit_error: Mutex::new(None),
            delete_error: Mutex::new(None),
        };
        let job = start_anchor_unit(
            &manager,
            &store,
            &config,
            Path::new("/etc/seatloom/deployment.json"),
            "seat0",
            &clean_start_prerequisites(),
        )
        .expect("start with unchanged record");
        assert_eq!(job, "/org/freedesktop/systemd1/job/42");
        let commit_error = manager
            .commit_error
            .lock()
            .expect("commit error")
            .take()
            .expect("commit attempt");
        assert!(
            commit_error.contains("startup slot is busy"),
            "{commit_error}"
        );
        let delete_error = manager
            .delete_error
            .lock()
            .expect("delete error")
            .take()
            .expect("delete attempt");
        assert!(
            delete_error.contains("startup slot is busy"),
            "{delete_error}"
        );
        assert_eq!(store.read(&unit_instance).expect("read"), Some(pre_record));
        assert_eq!(manager.inner.start_calls.load(Ordering::SeqCst), 1);

        let slot = startup_slot(store.slot_key(&unit_instance));
        let _held = slot.lock().expect("hold startup slot");
        let contending = ValidStartManager {
            start_calls: AtomicUsize::new(0),
            final_store: open_store(),
            final_record: Mutex::new(None),
            delete_on_start: AtomicBool::new(false),
        };
        let error = start_anchor_unit(
            &contending,
            &store,
            &config,
            Path::new("/etc/seatloom/deployment.json"),
            "seat0",
            &clean_start_prerequisites(),
        )
        .expect_err("a held start slot must refuse another start");
        assert!(matches!(error, StartUnitError::Refused(_)), "{error:?}");
        assert!(error.to_string().contains("startup slot busy"));
        assert_eq!(contending.start_calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn unknown_start_unit_branches_follow_the_reconciliation_table() {
        let uid = test_uid();
        let pre = before_start_record(UNIT_INSTANCE, "seat-a", uid);
        let evidence = |old_session: SessionLookup| UnknownStartEvidence {
            old_session,
            live_anchor: None,
            anchor_liveness_readable: true,
            control_client_disconnected: Some(true),
            device_shares_settled: true,
            copies_settled: true,
            scanout: ScanoutSettlement::Stopped,
            rescue: None,
        };
        let mut live = LiveUnitInstance {
            unit: UNIT_INSTANCE.to_string(),
            invocation_id: Some("inv-7".to_string()),
            main_pid: Some(700),
            main_pid_start_time: Some(7000),
            active: true,
            job_pending: false,
        };
        assert_eq!(
            classify_unknown_start_unit(
                &pre,
                std::slice::from_ref(&live),
                false,
                Some(true),
                &evidence(SessionLookup::Missing),
            ),
            StartUnitUnknownOutcome::ContinueWithInstance {
                invocation_id: "inv-7".to_string(),
                bootstrap_pid: 700,
                bootstrap_start_time: 7000,
            }
        );
        // A unique live narrow-bootstrap instance that already produced a
        // waiting child still keeps its registration path; the old live
        // anchor evidence does not override the unique match. The outcome
        // carries no PAM release, and the pre-start record proves PAM was
        // never released.
        assert!(!pre.pam_allowed);
        let mut waiting_child = evidence(SessionLookup::Missing);
        waiting_child.live_anchor = Some(live_process(900, 9000));
        assert_eq!(
            classify_unknown_start_unit(
                &pre,
                std::slice::from_ref(&live),
                false,
                Some(true),
                &waiting_child,
            ),
            StartUnitUnknownOutcome::ContinueWithInstance {
                invocation_id: "inv-7".to_string(),
                bootstrap_pid: 700,
                bootstrap_start_time: 7000,
            }
        );
        let mut unreadable_live = evidence(SessionLookup::Missing);
        unreadable_live.anchor_liveness_readable = false;
        assert_eq!(
            classify_unknown_start_unit(
                &pre,
                std::slice::from_ref(&live),
                false,
                Some(true),
                &unreadable_live,
            ),
            StartUnitUnknownOutcome::ContinueWithInstance {
                invocation_id: "inv-7".to_string(),
                bootstrap_pid: 700,
                bootstrap_start_time: 7000,
            }
        );

        // Competing calls or an unproven main-PID instance are isolation.
        assert_eq!(
            classify_unknown_start_unit(
                &pre,
                &[live.clone(), live.clone()],
                false,
                Some(true),
                &evidence(SessionLookup::Missing),
            ),
            StartUnitUnknownOutcome::Quarantine
        );
        for pidfd_match in [Some(false), None] {
            assert_eq!(
                classify_unknown_start_unit(
                    &pre,
                    std::slice::from_ref(&live),
                    false,
                    pidfd_match,
                    &evidence(SessionLookup::Missing),
                ),
                StartUnitUnknownOutcome::Quarantine
            );
        }
        let mut mismatched_anchor = evidence(SessionLookup::Missing);
        mismatched_anchor.live_anchor = Some(live_process(900, 9000));
        assert_eq!(
            classify_unknown_start_unit(
                &pre,
                std::slice::from_ref(&live),
                false,
                Some(false),
                &mismatched_anchor,
            ),
            StartUnitUnknownOutcome::Quarantine
        );

        // No live instance without proof that the start job ended is not an
        // "exited" conclusion.
        assert_eq!(
            classify_unknown_start_unit(&pre, &[], false, None, &evidence(SessionLookup::Missing),),
            StartUnitUnknownOutcome::Quarantine
        );
        assert_eq!(
            classify_unknown_start_unit(
                &pre,
                &[],
                true,
                None,
                &evidence(SessionLookup::Present(live_session(
                    &registered_record(UNIT_INSTANCE, "seat-a", uid),
                    false,
                ))),
            ),
            StartUnitUnknownOutcome::Quarantine
        );
        // The pre-start stage record itself proves this attempt never issued a
        // control request, device share or scanout; a Session lookup that is
        // only `Unknown` is also covered because the record proves PAM was
        // never released.
        assert_eq!(
            classify_unknown_start_unit(&pre, &[], true, None, &evidence(SessionLookup::Unknown),),
            StartUnitUnknownOutcome::Exited
        );
        assert_eq!(
            classify_unknown_start_unit(&pre, &[], true, None, &evidence(SessionLookup::Missing),),
            StartUnitUnknownOutcome::Exited
        );

        // A record that is no longer at the pre-start stage is never
        // classified from an unknown StartUnit receipt.
        let started = started_record(UNIT_INSTANCE, "seat-a", uid, false);
        assert_eq!(
            classify_unknown_start_unit(
                &started,
                &[],
                true,
                None,
                &evidence(SessionLookup::Missing),
            ),
            StartUnitUnknownOutcome::Quarantine
        );
        live.active = false;
    }

    #[test]
    fn two_process_identity_groups_require_current_instance_and_logind_leader() {
        let uid = test_uid();
        let record = registered_record(UNIT_INSTANCE, "seat-a", uid);
        let evidence = live_evidence(&record);
        assert!(bootstrap_identity_matches(&record, &evidence));
        assert!(anchor_identity_matches(&record, &evidence));
        let decision = reconcile_startup_record(&record, &evidence);
        assert_eq!(decision.outcome, ReconcileOutcome::Quarantine);
        assert!(decision.may_signal_bootstrap && decision.may_signal_anchor);

        // A replaced MainPID / InvocationID / start time / pidfd is a
        // different instance: zero signals for that group.
        let mut replaced = evidence.clone();
        replaced.live_units[0].main_pid = Some(101);
        replaced.live_bootstrap = Some(live_process(101, 1000));
        assert!(!bootstrap_identity_matches(&record, &replaced));
        let mut replaced_inv = evidence.clone();
        replaced_inv.live_units[0].invocation_id = Some("inv-2".to_string());
        assert!(!bootstrap_identity_matches(&record, &replaced_inv));
        assert!(!anchor_identity_matches(&record, &replaced_inv));
        let mut wrong_start = evidence.clone();
        wrong_start.live_units[0].main_pid_start_time = Some(1001);
        assert!(!bootstrap_identity_matches(&record, &wrong_start));
        let mut dead_pidfd = evidence.clone();
        dead_pidfd
            .live_bootstrap
            .as_mut()
            .expect("bootstrap")
            .pidfd_points_to_pid = false;
        assert!(!bootstrap_identity_matches(&record, &dead_pidfd));

        // The anchor group also requires the current logind Leader/Session
        // association, not just the recorded PID and pidfd.
        let mut wrong_leader = evidence.clone();
        wrong_leader.old_session = SessionLookup::Present(LiveSession {
            leader: 201,
            ..live_session(&record, false)
        });
        assert!(!anchor_identity_matches(&record, &wrong_leader));
        let mut wrong_seat = evidence.clone();
        wrong_seat.old_session = SessionLookup::Present(LiveSession {
            seat: "seat-b".to_string(),
            ..live_session(&record, false)
        });
        assert!(!anchor_identity_matches(&record, &wrong_seat));
        let mut wrong_uid = evidence.clone();
        wrong_uid.old_session = SessionLookup::Present(LiveSession {
            uid: uid + 1,
            ..live_session(&record, false)
        });
        assert!(!anchor_identity_matches(&record, &wrong_uid));
        let mut wrong_class = evidence.clone();
        wrong_class.old_session = SessionLookup::Present(LiveSession {
            class: "user".to_string(),
            ..live_session(&record, false)
        });
        assert!(!anchor_identity_matches(&record, &wrong_class));
        let mut dead_anchor = evidence.clone();
        dead_anchor
            .live_anchor
            .as_mut()
            .expect("anchor")
            .pidfd_alive = false;
        assert!(!anchor_identity_matches(&record, &dead_anchor));

        // With multiple live instances nothing may be signalled.
        let mut competing = evidence.clone();
        competing.live_units.push(live_unit_for(&record));
        let decision = reconcile_startup_record(&record, &competing);
        assert_eq!(decision.outcome, ReconcileOutcome::Quarantine);
        assert!(!decision.may_signal_bootstrap && !decision.may_signal_anchor);
        assert!(decision.retain_record && !decision.delete_record);
    }

    #[test]
    fn live_original_session_is_released_only_after_proven_handle_close() {
        let (dir, store) = record_store();
        let uid = test_uid();
        let record = registered_record(UNIT_INSTANCE, "seat-a", uid);
        store.commit_and_read_back(&record).expect("commit");
        let configured = vec![(UNIT_INSTANCE.to_string(), "seat-a".to_string())];

        let closed = std::sync::Arc::new(AtomicBool::new(false));
        let close_calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let evidence_reads = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let evidence_closed = closed.clone();
        let evidence_reads_counter = evidence_reads.clone();
        let evidence_for = move |evidence_record: &TrustedStartupRecord| {
            evidence_reads_counter.fetch_add(1, Ordering::SeqCst);
            let mut evidence = clean_evidence();
            if !evidence_closed.load(Ordering::SeqCst) {
                // The original session is still live until the proven PAM
                // handle closes it; only then does logind report it gone.
                evidence.old_session = SessionLookup::Present(live_session(evidence_record, false));
                evidence.pam_handle_live = true;
                evidence.live_anchor = evidence_record
                    .anchor_pid
                    .zip(evidence_record.anchor_start_time)
                    .map(|(pid, start)| live_process(pid, start));
            }
            evidence
        };
        let closer_calls = close_calls.clone();
        let closer_closed = closed.clone();
        let boot_id = read_kernel_boot_id().expect("boot id");
        let close_readback = TrustedStartupStore::open_verified(
            dir.path(),
            &dir.path().join("managed-sessions"),
            uid,
            uid,
            uid,
            &boot_id,
        )
        .expect("readback store");
        let report = reconcile_trusted_records_with_session_closer(
            &store,
            &configured,
            &mut { evidence_for },
            &mut |closing_record, session_id| {
                closer_calls.fetch_add(1, Ordering::SeqCst);
                assert_eq!(closing_record, &record);
                assert_eq!(session_id, "c1");
                // The final record is still present while the original PAM
                // handle closes the old session; deletion happens afterwards.
                assert!(close_readback
                    .read(UNIT_INSTANCE)
                    .expect("read before close")
                    .is_some());
                closer_closed.store(true, Ordering::SeqCst);
                true
            },
        )
        .expect("reconcile with closer");
        assert_eq!(close_calls.load(Ordering::SeqCst), 1);
        assert_eq!(evidence_reads.load(Ordering::SeqCst), 2);
        assert_eq!(report.deleted_records, vec![UNIT_INSTANCE.to_string()]);
        assert!(report.quarantined_seats.is_empty());
        assert!(store.read(UNIT_INSTANCE).expect("read").is_none());
        assert!(!dir
            .path()
            .join("managed-sessions")
            .join(format!("{UNIT_INSTANCE}.record"))
            .exists());
    }

    #[test]
    fn live_original_session_stays_retained_when_the_handle_close_fails() {
        let (_dir, store) = record_store();
        let uid = test_uid();
        let record = registered_record(UNIT_INSTANCE, "seat-a", uid);
        store.commit_and_read_back(&record).expect("commit");
        let configured = vec![(UNIT_INSTANCE.to_string(), "seat-a".to_string())];

        let evidence_for = |_record: &TrustedStartupRecord| {
            let mut evidence = clean_evidence();
            evidence.old_session = SessionLookup::Present(live_session(&record, false));
            evidence.pam_handle_live = true;
            evidence.live_anchor = record
                .anchor_pid
                .zip(record.anchor_start_time)
                .map(|(pid, start)| live_process(pid, start));
            evidence
        };
        let report = reconcile_trusted_records_with_session_closer(
            &store,
            &configured,
            &mut { evidence_for },
            &mut |_record, _session_id| false,
        )
        .expect("reconcile with failed closer");
        assert!(report.deleted_records.is_empty());
        assert!(report.quarantined_seats.contains("seat-a"));
        assert_eq!(report.retained_records, vec![UNIT_INSTANCE.to_string()]);
        assert!(store.read(UNIT_INSTANCE).expect("read").is_some());
    }

    #[test]
    fn reconciliation_classifies_exited_released_and_quarantine() {
        let uid = test_uid();
        let pre = before_start_record(UNIT_INSTANCE, "seat-a", uid);

        // BeforeStartUnit: only a fully clean, authority-confirmed exit is
        // "exited".
        let decision = reconcile_startup_record(&pre, &clean_evidence());
        assert_eq!(decision.outcome, ReconcileOutcome::Exited);
        assert!(decision.delete_record && !decision.may_signal_bootstrap);
        let mut active = clean_evidence();
        active.live_units = vec![live_unit_for(&pre)];
        assert_eq!(
            reconcile_startup_record(&pre, &active).outcome,
            ReconcileOutcome::Quarantine
        );
        let mut with_session = clean_evidence();
        with_session.old_session = SessionLookup::Present(live_session(
            &registered_record(UNIT_INSTANCE, "seat-a", uid),
            false,
        ));
        assert_eq!(
            reconcile_startup_record(&pre, &with_session).outcome,
            ReconcileOutcome::Quarantine
        );
        // :120: an unknown StartUnit left the record at BeforeStartUnit
        // without an InvocationID; the stage record proves PAM was never
        // released, so logind "unknown" is accepted for that stage only.
        let mut unknown_session = clean_evidence();
        unknown_session.old_session = SessionLookup::Unknown;
        assert_eq!(
            reconcile_startup_record(&pre, &unknown_session).outcome,
            ReconcileOutcome::Exited
        );
        // :116: a started record already carries an InvocationID, so logind
        // must explicitly confirm no old Session; "unknown" stays isolated.
        let started_before_pam = started_record(UNIT_INSTANCE, "seat-a", uid, false);
        assert!(started_before_pam.invocation_id.is_some());
        assert_eq!(
            reconcile_startup_record(&started_before_pam, &unknown_session).outcome,
            ReconcileOutcome::Quarantine
        );
        assert_eq!(
            reconcile_startup_record(&started_before_pam, &clean_evidence()).outcome,
            ReconcileOutcome::Exited
        );
        let mut old_unsettled = clean_evidence();
        old_unsettled.device_shares_settled = false;
        // The pre-start stage record proves this attempt never issued a
        // control request, device share, copy or scanout on its own.
        assert_eq!(
            reconcile_startup_record(&pre, &old_unsettled).outcome,
            ReconcileOutcome::Exited
        );
        let control_pending = control_pending_record(UNIT_INSTANCE, "seat-a", uid);
        assert_eq!(
            reconcile_startup_record(&control_pending, &old_unsettled).outcome,
            ReconcileOutcome::Quarantine
        );

        // Registered record with the old Session confirmed gone and the
        // engine/control objects settled is "released".
        let registered = registered_record(UNIT_INSTANCE, "seat-a", uid);
        let decision = reconcile_startup_record(&registered, &clean_evidence());
        assert_eq!(decision.outcome, ReconcileOutcome::Released);
        assert!(decision.delete_record && decision.may_close_session.is_none());
        let mut session_present = clean_evidence();
        session_present.old_session = SessionLookup::Present(live_session(&registered, false));
        let decision = reconcile_startup_record(&registered, &session_present);
        assert_eq!(decision.outcome, ReconcileOutcome::Quarantine);
        assert!(decision.retain_record && decision.may_close_session.is_none());

        // Created-but-not-delivered: a still-live original anchor may close
        // only the Session reverse-looked-up for that same instance.
        let created = started_record(UNIT_INSTANCE, "seat-a", uid, true);
        let mut created_live = live_evidence(&created);
        created_live.reverse_lookup_session = Some(live_session(&created, true));
        created_live.pam_handle_live = true;
        created_live.old_session = SessionLookup::Unknown;
        let decision = reconcile_startup_record(&created, &created_live);
        assert_eq!(decision.may_close_session.as_deref(), Some("c1"));
        assert_eq!(decision.outcome, ReconcileOutcome::Quarantine);
        assert!(!decision.delete_record);

        let mut no_handle = created_live.clone();
        no_handle.pam_handle_live = false;
        assert!(reconcile_startup_record(&created, &no_handle)
            .may_close_session
            .is_none());

        let mut not_ours = created_live.clone();
        not_ours.reverse_lookup_session = Some(LiveSession {
            newly_created_by_anchor: false,
            ..live_session(&created, true)
        });
        let decision = reconcile_startup_record(&created, &not_ours);
        assert!(decision.may_close_session.is_none());
        assert!(!decision.may_signal_anchor);
        assert_eq!(decision.outcome, ReconcileOutcome::Quarantine);

        let mut replaced_leader = created_live;
        replaced_leader.reverse_lookup_session = Some(LiveSession {
            leader: 201,
            ..live_session(&created, true)
        });
        let decision = reconcile_startup_record(&created, &replaced_leader);
        assert!(decision.may_close_session.is_none());
        assert_eq!(decision.outcome, ReconcileOutcome::Quarantine);

        // Once that Session is gone and no old object remains, it is released.
        let mut created_gone = live_evidence(&created);
        created_gone.live_units.clear();
        created_gone.start_job_quiescent = true;
        created_gone.live_bootstrap = None;
        created_gone.live_anchor = None;
        created_gone.old_session = SessionLookup::Missing;
        created_gone.reverse_lookup_session = None;
        assert_eq!(
            reconcile_startup_record(&created, &created_gone).outcome,
            ReconcileOutcome::Released
        );
    }

    #[test]
    fn control_pending_release_needs_disconnect_settlement_and_scanout_proof() {
        let uid = test_uid();
        let record = control_pending_record(UNIT_INSTANCE, "seat-a", uid);
        let decision = reconcile_startup_record(&record, &clean_evidence());
        assert_eq!(decision.outcome, ReconcileOutcome::Released);
        assert!(decision.delete_record);

        let mut unproven_scanout = clean_evidence();
        unproven_scanout.scanout = ScanoutSettlement::Unproven;
        let decision = reconcile_startup_record(&record, &unproven_scanout);
        assert_eq!(decision.outcome, ReconcileOutcome::Quarantine);
        assert!(decision.retain_record && !decision.may_signal_bootstrap);

        // A safe replacement only counts when the independent rescue path
        // supplied that evidence.
        let mut rescue = clean_evidence();
        rescue.scanout = ScanoutSettlement::SafeReplacement;
        let decision = reconcile_startup_record(&record, &rescue);
        assert_eq!(decision.outcome, ReconcileOutcome::Quarantine);
        rescue.rescue = Some(RescueConfirmation {
            boot_id: record.boot_id.clone(),
            unit_instance: record.unit_instance.clone(),
            invocation_id: record.invocation_id.clone(),
            service_generation: record.service_generation,
            seat_probe_generation: record.seat_probe_generation,
            outcome: ScanoutSettlement::SafeReplacement,
            readback: "independent rescue confirmed safe replacement".to_string(),
        });
        let decision = reconcile_startup_record(&record, &rescue);
        assert_eq!(decision.outcome, ReconcileOutcome::Released);
        assert!(decision.delete_record);

        // A rescue confirmation for another record/generation must not be
        // consumed for this one.
        let mut wrong = rescue.clone();
        wrong.rescue.as_mut().expect("rescue").unit_instance =
            "seatloom-session-anchor@other.service".to_string();
        let decision = reconcile_startup_record(&record, &wrong);
        assert_eq!(decision.outcome, ReconcileOutcome::Quarantine);

        // Closed fd/connection alone is not proof of the control client
        // disconnecting, and unsettled device shares block release.
        for disconnected in [None, Some(false)] {
            let mut evidence = clean_evidence();
            evidence.control_client_disconnected = disconnected;
            let decision = reconcile_startup_record(&record, &evidence);
            assert_eq!(decision.outcome, ReconcileOutcome::Quarantine);
            assert!(decision.retain_record);
        }
        let mut unsettled_device = clean_evidence();
        unsettled_device.device_shares_settled = false;
        assert_eq!(
            reconcile_startup_record(&record, &unsettled_device).outcome,
            ReconcileOutcome::Quarantine
        );
        let mut unsettled_copies = clean_evidence();
        unsettled_copies.copies_settled = false;
        assert_eq!(
            reconcile_startup_record(&record, &unsettled_copies).outcome,
            ReconcileOutcome::Quarantine
        );

        // Any authority mismatch means nothing is trusted for cleanup.
        for mutate in [
            |e: &mut ReconcileEvidence| e.manager_authority_matches = false,
            |e: &mut ReconcileEvidence| e.logind_authority_matches = false,
            |e: &mut ReconcileEvidence| e.logind_readable = false,
        ] {
            let mut evidence = clean_evidence();
            mutate(&mut evidence);
            assert_eq!(
                reconcile_startup_record(&record, &evidence).outcome,
                ReconcileOutcome::Quarantine
            );
        }
    }

    #[test]
    fn formal_reconciliation_entry_releases_proven_scanout_and_quarantines_unproven() {
        let uid = test_uid();
        let record = control_pending_record(UNIT_INSTANCE, "seat-a", uid);
        let configured = vec![(UNIT_INSTANCE.to_string(), "seat-a".to_string())];
        let run = |evidence: &ReconcileEvidence| {
            let (_dir, store) = record_store();
            store.commit_and_read_back(&record).expect("commit");
            let supplied = evidence.clone();
            let report = reconcile_trusted_records(&store, &configured, &mut |_| supplied.clone())
                .expect("replay");
            (report, store.read(UNIT_INSTANCE).expect("read"))
        };

        // Endpoint scanout authority proves the old scanout stopped.
        let (report, remaining) = run(&clean_evidence());
        assert!(report.deleted_records.contains(&UNIT_INSTANCE.to_string()));
        assert!(report.quarantined_seats.is_empty());
        assert!(remaining.is_none());

        // Independent rescue readback can replace the old scanout only when
        // it is bound to this exact record and generation.
        let mut rescue = clean_evidence();
        rescue.scanout = ScanoutSettlement::SafeReplacement;
        rescue.rescue = Some(RescueConfirmation {
            boot_id: record.boot_id.clone(),
            unit_instance: record.unit_instance.clone(),
            invocation_id: record.invocation_id.clone(),
            service_generation: record.service_generation,
            seat_probe_generation: record.seat_probe_generation,
            outcome: ScanoutSettlement::SafeReplacement,
            readback: "rescue path readback: safe surface presented".to_string(),
        });
        let (report, remaining) = run(&rescue);
        assert!(report.deleted_records.contains(&UNIT_INSTANCE.to_string()));
        assert!(report.quarantined_seats.is_empty());
        assert!(remaining.is_none());

        let mut wrong_generation = rescue.clone();
        wrong_generation
            .rescue
            .as_mut()
            .expect("rescue")
            .service_generation += 1;
        let (report, remaining) = run(&wrong_generation);
        assert!(report.quarantined_seats.contains("seat-a"));
        assert!(remaining.is_some());

        let mut empty_readback = rescue.clone();
        empty_readback.rescue.as_mut().expect("rescue").readback = "   ".to_string();
        let (report, remaining) = run(&empty_readback);
        assert!(report.quarantined_seats.contains("seat-a"));
        assert!(remaining.is_some());

        // Rescue fills only the old-scanout obligation; unsettled control,
        // device shares or copies still keep the record quarantined.
        let mut unsettled_shares = rescue.clone();
        unsettled_shares.device_shares_settled = false;
        let (report, remaining) = run(&unsettled_shares);
        assert!(report.quarantined_seats.contains("seat-a"));
        assert!(remaining.is_some());

        let mut unproven = clean_evidence();
        unproven.scanout = ScanoutSettlement::Unproven;
        let (report, remaining) = run(&unproven);
        assert!(report.quarantined_seats.contains("seat-a"));
        assert!(report.retained_records.contains(&UNIT_INSTANCE.to_string()));
        assert!(remaining.is_some());
    }

    #[test]
    fn empty_initial_state_requires_every_obligation_to_be_independently_proven() {
        let mut evidence = InitialStateEvidence {
            live_units: Vec::new(),
            start_job_quiescent: true,
            old_session: SessionLookup::Missing,
            control_request_absent: Some(true),
            device_shares_settled: true,
            copies_settled: true,
            scanout: ScanoutSettlement::Stopped,
            rescue: None,
        };
        assert!(no_record_initial_state_proven(&evidence));
        for mutate in [
            |e: &mut InitialStateEvidence| e.start_job_quiescent = false,
            |e: &mut InitialStateEvidence| e.old_session = SessionLookup::Unknown,
            |e: &mut InitialStateEvidence| {
                e.old_session = SessionLookup::Present(live_session(
                    &registered_record(UNIT_INSTANCE, "seat-a", test_uid()),
                    false,
                ))
            },
            |e: &mut InitialStateEvidence| e.control_request_absent = None,
            |e: &mut InitialStateEvidence| e.control_request_absent = Some(false),
            |e: &mut InitialStateEvidence| e.device_shares_settled = false,
            |e: &mut InitialStateEvidence| e.copies_settled = false,
            |e: &mut InitialStateEvidence| e.scanout = ScanoutSettlement::Unproven,
            |e: &mut InitialStateEvidence| e.scanout = ScanoutSettlement::SafeReplacement,
        ] {
            let mut mutated = evidence.clone();
            mutate(&mut mutated);
            assert!(
                !no_record_initial_state_proven(&mutated),
                "every unproven initial-state obligation must fail closed: {mutated:?}"
            );
        }
        evidence.live_units.push(live_unit_for(&before_start_record(
            UNIT_INSTANCE,
            "seat-a",
            test_uid(),
        )));
        assert!(!no_record_initial_state_proven(&evidence));
    }

    #[test]
    fn empty_initial_state_rescue_fills_only_missing_obligations() {
        let proof = crate::rescue::EmptyInitialStateProof {
            version: 3,
            nonce: "0123456789abcdef0123456789abcdef".to_string(),
            boot_id: "boot-1".to_string(),
            unit_instance: UNIT_INSTANCE.to_string(),
            template_unit: "seatloom-session-anchor@.service".to_string(),
            logical_seat: "seat-a".to_string(),
            system_seat: "seat-a".to_string(),
            service_uid: test_uid(),
            config_generation: "gen-1".to_string(),
            card: PathBuf::from("/dev/dri/card0"),
            card_rdev: 1,
            systemd_owner: ":1.10".to_string(),
            logind_owner: ":1.5".to_string(),
            logind_bus_id: "bus-1".to_string(),
            control_request_absent: true,
            device_shares_settled: true,
            copies_settled: true,
            scanout_stopped: true,
            readback: "systemd/logind/drm rescue readback".to_string(),
        };
        let evidence = InitialStateEvidence {
            live_units: Vec::new(),
            start_job_quiescent: true,
            old_session: SessionLookup::Missing,
            control_request_absent: None,
            device_shares_settled: false,
            copies_settled: false,
            scanout: ScanoutSettlement::Unproven,
            rescue: Some(proof),
        };
        assert!(no_record_initial_state_proven(&evidence));

        let mut live = evidence.clone();
        live.live_units.push(live_unit_for(&before_start_record(
            UNIT_INSTANCE,
            "seat-a",
            test_uid(),
        )));
        assert!(!no_record_initial_state_proven(&live));
        let mut unknown = evidence.clone();
        unknown.old_session = SessionLookup::Unknown;
        assert!(!no_record_initial_state_proven(&unknown));
        let mut no_proof = evidence.clone();
        no_proof.rescue = None;
        assert!(!no_record_initial_state_proven(&no_proof));
        let mut bad_proof = evidence.clone();
        bad_proof.rescue.as_mut().expect("rescue").readback.clear();
        assert!(!no_record_initial_state_proven(&bad_proof));
    }

    #[test]
    fn trusted_record_replay_cleans_temporaries_and_blocks_unlocated_untrusted() {
        let (dir, store) = record_store();
        let uid = test_uid();
        let other_uid = uid + 1;
        let record = before_start_record(UNIT_INSTANCE, "seat-a", uid);
        store.commit_and_read_back(&record).expect("commit");
        let records = dir.path().join("managed-sessions");
        let temp = records.join(".tmp-left-behind");
        std::fs::write(&temp, b"partial").expect("temp");
        std::fs::set_permissions(&temp, std::fs::Permissions::from_mode(0o600)).expect("mode");

        // A corrupt file for a configured unit quarantines that seat.
        let bad_name = "seatloom-session-anchor@seat\\x2db.service.record";
        std::fs::write(records.join(bad_name), b"not a record").expect("bad");
        let configured = vec![
            (UNIT_INSTANCE.to_string(), "seat-a".to_string()),
            (
                "seatloom-session-anchor@seat\\x2db.service".to_string(),
                "seat-b".to_string(),
            ),
        ];
        let mut evidence_calls = 0;
        let mut evidence_for = |_record: &TrustedStartupRecord| {
            evidence_calls += 1;
            clean_evidence()
        };
        let report =
            reconcile_trusted_records(&store, &configured, &mut evidence_for).expect("replay");
        assert_eq!(evidence_calls, 1);
        assert_eq!(
            report.cleaned_temporaries,
            vec![".tmp-left-behind".to_string()]
        );
        assert_eq!(report.deleted_records, vec![UNIT_INSTANCE.to_string()]);
        assert!(report.quarantined_seats.contains("seat-b"));
        assert!(!report.unlocated_untrusted);
        assert!(store.read(UNIT_INSTANCE).expect("read").is_none());
        assert!(!temp.exists());

        // A valid record whose unit belongs to no configured seat blocks all
        // candidates rather than being cleaned or silently ignored.
        let stray = before_start_record(
            "seatloom-session-anchor@seat\\x2dz.service",
            "seat-z",
            other_uid,
        );
        store.commit_and_read_back(&stray).expect("stray record");
        let report = reconcile_trusted_records(
            &store,
            &[(UNIT_INSTANCE.to_string(), "seat-a".to_string())],
            &mut |_| clean_evidence(),
        )
        .expect("replay");
        assert!(report.unlocated_untrusted);
        assert!(report.retained_records.contains(&stray.unit_instance));
    }

    #[test]
    fn bootstrap_handoff_commits_both_identity_groups_before_pam_release() {
        use std::io::{BufRead, BufReader};
        use std::process::Stdio;

        let (temp, store) = record_store();
        let _ = temp;
        let uid = test_uid();
        let gid = nix::unistd::Gid::effective().as_raw();
        let record = before_start_record(UNIT_INSTANCE, "seat-a", uid);
        store.commit_and_read_back(&record).expect("pre-record");
        let mut registry = StartupRegistry::new(None, Duration::from_secs(5));
        registry.set_store(Arc::new(store));
        registry.require_supervised_bootstrap();

        let mut parent = Command::new("sh")
            .arg("-c")
            .arg("sleep 30 & echo $!; wait")
            .stdout(Stdio::piped())
            .spawn()
            .expect("parent shell");
        let parent_pid = parent.id();
        let parent_start = crate::proc::process_start_time(parent_pid).expect("parent start");
        let parent_pidfd = pidfd_open(parent_pid).expect("parent pidfd");
        let stdout = parent.stdout.take().expect("child pid stdout");
        let mut line = String::new();
        BufReader::new(stdout)
            .read_line(&mut line)
            .expect("read anchor pid");
        let anchor_pid: u32 = line.trim().parse().expect("anchor pid");
        let anchor_start = crate::proc::process_start_time(anchor_pid).expect("anchor start");
        let anchor_pidfd = pidfd_open(anchor_pid).expect("anchor pidfd");

        // A stale manager readback at handoff time blocks PAM before any
        // Started record or PamAllowed reply exists.
        registry.set_bootstrap_verifier(Arc::new(|_unit, _invocation, _pid, _start| false));
        registry
            .prepare_bootstrap(
                record.clone(),
                "inv-1".to_string(),
                "seatloom".to_string(),
                parent_pid,
                parent_start,
                unsafe { OwnedFd::from_raw_fd(nix::libc::dup(parent_pidfd.as_raw_fd())) },
                "bus-1".to_string(),
                ":1.42".to_string(),
            )
            .expect("prepare bootstrap");
        let peer = PeerCredentials {
            pid: parent_pid,
            uid,
            gid,
        };
        let dup_anchor =
            || unsafe { OwnedFd::from_raw_fd(nix::libc::dup(anchor_pidfd.as_raw_fd())) };
        assert!(registry
            .accept_bootstrap(
                UNIT_INSTANCE,
                "inv-1",
                anchor_pid,
                anchor_start,
                &peer,
                Some(dup_anchor()),
            )
            .is_err());
        let store = registry_store(&registry);
        assert_eq!(
            store.read(UNIT_INSTANCE).expect("read").map(|r| r.stage),
            Some(StartupStage::BeforeStartUnit)
        );

        // Restore a verifier that checks the same managed instance the
        // handoff names before the real acceptance below.
        registry.set_bootstrap_verifier(Arc::new({
            let expected_pid = parent_pid;
            let expected_start = parent_start;
            move |unit, invocation, pid, start| {
                unit == UNIT_INSTANCE
                    && invocation == "inv-1"
                    && pid == expected_pid
                    && start == expected_start
            }
        }));
        registry
            .prepare_bootstrap(
                record.clone(),
                "inv-1".to_string(),
                "seatloom".to_string(),
                parent_pid,
                parent_start,
                parent_pidfd,
                "bus-1".to_string(),
                ":1.42".to_string(),
            )
            .expect("prepare bootstrap");

        // A foreign peer or an anchor that is not this bootstrap's child is
        // refused without touching the committed pre-start record.
        let foreign = PeerCredentials {
            pid: parent_pid,
            uid: uid + 1,
            gid,
        };
        let dup_anchor =
            || unsafe { OwnedFd::from_raw_fd(nix::libc::dup(anchor_pidfd.as_raw_fd())) };
        assert!(registry
            .accept_bootstrap(
                UNIT_INSTANCE,
                "inv-1",
                anchor_pid,
                anchor_start,
                &foreign,
                Some(dup_anchor()),
            )
            .is_err());
        let wrong_child = Sleeper::spawn();
        let wrong_start = wrong_child.start_time;
        let wrong_pidfd =
            unsafe { OwnedFd::from_raw_fd(nix::libc::dup(wrong_child.pidfd.as_raw_fd())) };
        let peer = PeerCredentials {
            pid: parent_pid,
            uid,
            gid,
        };
        assert!(registry
            .accept_bootstrap(
                UNIT_INSTANCE,
                "inv-1",
                wrong_child.pid,
                wrong_start,
                &peer,
                Some(wrong_pidfd),
            )
            .is_err());
        let store = registry_store(&registry);
        assert_eq!(
            store.read(UNIT_INSTANCE).expect("read").map(|r| r.stage),
            Some(StartupStage::BeforeStartUnit)
        );

        let accepted = registry
            .accept_bootstrap(
                UNIT_INSTANCE,
                "inv-1",
                anchor_pid,
                anchor_start,
                &peer,
                Some(dup_anchor()),
            )
            .expect("matching identity groups");
        assert_eq!(accepted.stage, StartupStage::Started);
        assert_eq!(accepted.invocation_id.as_deref(), Some("inv-1"));
        assert_eq!(accepted.bootstrap_pid, Some(parent_pid));
        assert_eq!(accepted.bootstrap_start_time, Some(parent_start));
        assert_eq!(accepted.anchor_pid, Some(anchor_pid));
        assert_eq!(accepted.anchor_start_time, Some(anchor_start));
        assert_eq!(accepted.bus_id.as_deref(), Some("bus-1"));
        assert_eq!(accepted.logind_owner.as_deref(), Some(":1.42"));
        assert!(accepted.bootstrap_invocation_verified);
        assert!(accepted.pam_allowed);
        // The same both-group record was read back from the store before
        // `PamAllowed` could be sent.
        assert_eq!(
            store.read(UNIT_INSTANCE).expect("read"),
            Some(accepted.clone())
        );

        let _ = nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(anchor_pid as i32),
            nix::sys::signal::Signal::SIGKILL,
        );
        let _ = nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(parent_pid as i32),
            nix::sys::signal::Signal::SIGKILL,
        );
        let _ = parent.wait();
    }

    fn registry_store(registry: &StartupRegistry) -> Arc<TrustedStartupStore> {
        registry
            .store
            .clone()
            .expect("registry store in bootstrap test")
    }

    #[test]
    fn packaged_anchor_template_obeys_the_static_unit_dependency_contract() {
        let template = "\
[Unit]
Description=Seatloom managed session anchor
Requisite=seatloomd.service
After=seatloomd.service
StopPropagatedFrom=seatloomd.service
CollectMode=inactive-or-failed

[Service]
ExecStart=/usr/local/bin/seatloomd --session-bootstrap --deployment-config /etc/seatloom/deployment.json --unit-instance %N
User=seatloom
Group=seatloom
AmbientCapabilities=CAP_SETUID
CapabilityBoundingSet=CAP_SETUID
KillMode=control-group
InaccessiblePaths=/run/seatloom/managed-sessions /run/seatloom/rescue-consumed
"
        .to_string();
        validate_anchor_unit_template_text(&template).expect("valid template");
        let installed = InstalledTemplate {
            path: "/etc/systemd/system/seatloom-session-anchor@.service".to_string(),
            unit_file_state: "static".to_string(),
            fragment_owner: 0,
            fragment_mode: 0o644,
            fragment_text: template.clone(),
        };
        validate_installed_template(
            &installed,
            984,
            "seatloom",
            Path::new("/usr/local/bin/seatloomd"),
            Path::new("/etc/seatloom/deployment.json"),
        )
        .expect("valid installed template");
        assert_eq!(
            expected_template_slice("seatloom-session-anchor@.service", &template)
                .expect("derived slice"),
            "system-seatloom\\x2dsession\\x2danchor.slice"
        );
        let explicit_slice = template.replace("[Service]", "[Service]\nSlice=system.slice");
        validate_anchor_unit_template_text(&explicit_slice).expect("explicit slice template");
        assert_eq!(
            expected_template_slice("seatloom-session-anchor@.service", &explicit_slice)
                .expect("explicit slice"),
            "system.slice"
        );
        assert!(validate_anchor_unit_template_text(&template.replace(
            "[Service]",
            "[Service]\nSlice=system.slice\nSlice=system-other.slice"
        ))
        .is_err());
        for (mutate, expected) in [
            (
                Box::new(|t: &mut InstalledTemplate| t.unit_file_state = "enabled".to_string())
                    as Box<dyn Fn(&mut InstalledTemplate)>,
                "expected static",
            ),
            (
                Box::new(|t: &mut InstalledTemplate| t.fragment_mode = 0o664),
                "writable by group or other",
            ),
            (
                Box::new(|t: &mut InstalledTemplate| t.fragment_owner = 1234),
                "untrusted UID",
            ),
            (
                Box::new(|t: &mut InstalledTemplate| {
                    t.fragment_text = t
                        .fragment_text
                        .replace("--session-bootstrap", "--other-entry")
                }),
                "fixed --session-bootstrap entry",
            ),
        ] {
            let mut mutated = installed.clone();
            mutate(&mut mutated);
            let error = validate_installed_template(
                &mutated,
                984,
                "seatloom",
                Path::new("/usr/local/bin/seatloomd"),
                Path::new("/etc/seatloom/deployment.json"),
            )
            .expect_err("mutated installed template must be refused");
            assert!(error.contains(expected), "{error}");
        }
        for (section, forbidden) in [
            ("Unit", "BindsTo=seatloomd.service"),
            ("Unit", "PartOf=seatloomd.service"),
            ("Service", "Restart=always"),
            ("Install", "WantedBy=graphical.target"),
            ("Install", "RequiredBy=graphical.target"),
            ("Unit", "Wants=seatloomd.service"),
            ("Unit", "Requires=seatloomd.service"),
        ] {
            let mutated = if template.contains(&format!("[{section}]")) {
                template.replace(
                    &format!("[{section}]"),
                    &format!("[{section}]\n{forbidden}"),
                )
            } else {
                format!("{template}\n[{section}]\n{forbidden}\n")
            };
            assert!(
                validate_anchor_unit_template_text(&mutated).is_err(),
                "template must reject {forbidden}"
            );
        }
        for required in [
            "Requisite=seatloomd.service",
            "After=seatloomd.service",
            "StopPropagatedFrom=seatloomd.service",
            "User=seatloom",
            "Group=seatloom",
            "AmbientCapabilities=CAP_SETUID",
            "CapabilityBoundingSet=CAP_SETUID",
            "InaccessiblePaths=/run/seatloom/managed-sessions /run/seatloom/rescue-consumed",
        ] {
            let mutated = template.replace(required, "# removed");
            assert!(
                validate_anchor_unit_template_text(&mutated).is_err(),
                "template must require {required}"
            );
        }
        let missing_rescue_ledger = template.replace(" /run/seatloom/rescue-consumed", "");
        let error = validate_anchor_unit_template_text(&missing_rescue_ledger)
            .expect_err("template must require the rescue consumption ledger isolation");
        assert!(error.contains("/run/seatloom/rescue-consumed"), "{error}");
        let root_user = template.replace("User=seatloom", "User=root");
        assert!(
            validate_anchor_unit_template_text(&root_user).is_err(),
            "template must reject the root service identity"
        );
    }

    #[test]
    fn greeter_privilege_restore_restores_dumpable_flag() {
        let original = nix::unistd::geteuid();
        if original.is_root() {
            return;
        }
        let saved = capture_dumpable();
        restore_dumpable(1).expect("set dumpable");
        restore_dumpable(0).expect("clear dumpable");
        assert_eq!(capture_dumpable(), 0);
        let restore = greeter_privilege_restore(original, 1);
        let result = restore();
        let observed = capture_dumpable();
        let _ = restore_dumpable(saved);
        result.expect("privilege restore");
        assert_eq!(observed, 1);
    }
}
