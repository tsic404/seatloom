//! Per-Seat managed device session (C-R6, C-R6-P).
//!
//! The narrow session anchor only holds a logind Session for one Seat. The
//! daemon uses an independent logind connection per Seat to prove that the
//! Session belongs to the registered anchor, is active on the configured
//! SystemSeat, and is the Seat's active session before taking non-forced
//! control and opening the configured DRM device. Every later PauseDevice,
//! ResumeDevice, activity change or owner change is bound to that same
//! connection and device generation.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::fs::FileTypeExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nix::sys::stat::{fstat, major, minor, SFlag};

use crate::anchor::AcceptedAnchor;
use crate::logind::{
    ActiveSession, LogindClient, LogindError, LogindEvent, LogindSession, PauseKind, TakeDevice,
};
use crate::server::InputAdmission;

pub type ControlBarrier<'a> = &'a mut dyn FnMut(&str, Option<&str>) -> Result<(), String>;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ManagedError {
    #[error("logind has no current owner")]
    NoOwner,
    #[error("logind authority error: {0}")]
    Authority(String),
    #[error("anchor is not alive")]
    AnchorDead,
    #[error("session lookup mismatch for anchor pid")]
    AnchorSessionMismatch,
    #[error("session {field} does not match the registered anchor: {detail}")]
    SessionFieldMismatch { field: &'static str, detail: String },
    #[error("session is controlled by {controller}")]
    ControlledElsewhere { controller: String },
    #[error("configured card {path} is not a character device: {reason}")]
    InvalidDevice { path: PathBuf, reason: String },
    #[error("TakeDevice returned a different device than the configured card")]
    DeviceMismatch,
    #[error("TakeDevice fd does not hold DRM master")]
    NotMaster,
    #[error("device session is not active")]
    InactiveDevice,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeatDevicePlan {
    pub service_uid: u32,
    pub card: PathBuf,
    pub vt: Option<u32>,
    pub pause_timeout_ms: u64,
}

/// Verified device identity: actual `st_rdev`, GPU parent domain and the
/// connectors that belong to the same card. Aliases of one node collapse to
/// the same identity; a different card or parent GPU never does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceNode {
    pub major: u32,
    pub minor: u32,
    pub rdev: u64,
    pub gpu_parent: Option<PathBuf>,
    pub connectors: Vec<String>,
}

impl DeviceNode {
    pub fn from_card_path(path: &Path) -> Result<Self, ManagedError> {
        let metadata = std::fs::metadata(path).map_err(|err| ManagedError::InvalidDevice {
            path: path.to_path_buf(),
            reason: err.to_string(),
        })?;
        use std::os::unix::fs::MetadataExt;
        if !metadata.file_type().is_char_device() {
            return Err(ManagedError::InvalidDevice {
                path: path.to_path_buf(),
                reason: "not a character device".to_string(),
            });
        }
        Self::from_rdev(metadata.rdev())
    }

    pub fn from_rdev(rdev: u64) -> Result<Self, ManagedError> {
        let major = u32::try_from(major(rdev)).map_err(|_| ManagedError::InvalidDevice {
            path: PathBuf::from(format!("/dev/char/{rdev}")),
            reason: "major out of range".to_string(),
        })?;
        let minor = u32::try_from(minor(rdev)).map_err(|_| ManagedError::InvalidDevice {
            path: PathBuf::from(format!("/dev/char/{rdev}")),
            reason: "minor out of range".to_string(),
        })?;
        let (gpu_parent, connectors) = read_device_topology(major, minor);
        Ok(DeviceNode {
            major,
            minor,
            rdev,
            gpu_parent,
            connectors,
        })
    }

    pub fn matches_fd(&self, fd: RawFd) -> bool {
        let Ok(stat) = fstat(fd) else {
            return false;
        };
        if !SFlag::from_bits_truncate(stat.st_mode).contains(SFlag::S_IFCHR) {
            return false;
        }
        if stat.st_rdev != self.rdev {
            return false;
        }
        match DeviceNode::from_rdev(stat.st_rdev) {
            Ok(actual) => actual == *self,
            Err(_) => false,
        }
    }

    /// Control domain used to group Seats that share real write/scanout
    /// hardware. Aliases collapse through the GPU parent; connectors belong to
    /// that same card, so a different connector list must not split one GPU
    /// into separate domains. Without sysfs metadata the verified `rdev` is the
    /// fallback.
    pub fn control_domain(&self) -> String {
        match &self.gpu_parent {
            Some(parent) => format!("gpu:{}", parent.display()),
            None => format!("rdev:{}", self.rdev),
        }
    }
}

fn read_device_topology(major: u32, minor: u32) -> (Option<PathBuf>, Vec<String>) {
    let sys = PathBuf::from(format!("/sys/dev/char/{major}:{minor}"));
    let gpu_parent = std::fs::canonicalize(sys.join("device"))
        .ok()
        .or_else(|| std::fs::canonicalize(&sys).ok());
    let mut connectors = Vec::new();
    if let Ok(real) = std::fs::canonicalize(&sys) {
        if let Some(name) = real.file_name().and_then(|name| name.to_str()) {
            if let Some(number) = name.strip_prefix("card") {
                if !number.is_empty() && number.chars().all(|ch| ch.is_ascii_digit()) {
                    if let Ok(entries) = std::fs::read_dir("/sys/class/drm") {
                        let prefix = format!("{name}-");
                        for entry in entries.flatten() {
                            let name = entry.file_name().to_string_lossy().into_owned();
                            if name.starts_with(&prefix) {
                                connectors.push(name);
                            }
                        }
                    }
                }
            }
        }
    }
    connectors.sort();
    (gpu_parent, connectors)
}

/// The logind operations the session state machine needs. Production uses the
/// independent D-Bus connection of [`LogindClient`]; tests inject the
/// controlled authority directly.
pub trait LogindAuthority: Send + Sync {
    fn current_owner(&self) -> Result<Option<String>, LogindError>;
    fn get_session_by_pid(&self, owner: &str, pid: u32) -> Result<String, LogindError>;
    fn get_session(&self, owner: &str, session_id: &str) -> Result<String, LogindError>;
    fn get_seat(&self, owner: &str, seat_name: &str) -> Result<String, LogindError>;
    fn list_seats(&self, owner: &str) -> Result<Vec<(String, String)>, LogindError>;
    fn unique_name(&self) -> Option<String>;
    fn bus_id(&self) -> Option<String> {
        None
    }
    fn session_props(&self, owner: &str, session_path: &str) -> Result<LogindSession, LogindError>;
    fn seat_active_session(
        &self,
        owner: &str,
        seat_path: &str,
    ) -> Result<ActiveSession, LogindError>;
    fn take_control(&self, owner: &str, session_path: &str, force: bool)
        -> Result<(), LogindError>;
    fn release_control(&self, owner: &str, session_path: &str) -> Result<(), LogindError>;
    fn take_device(
        &self,
        owner: &str,
        session_path: &str,
        major: u32,
        minor: u32,
    ) -> Result<TakeDevice, LogindError>;
    fn release_device(
        &self,
        owner: &str,
        session_path: &str,
        major: u32,
        minor: u32,
    ) -> Result<(), LogindError>;
    fn pause_device_complete(
        &self,
        owner: &str,
        session_path: &str,
        major: u32,
        minor: u32,
        deadline: Instant,
    ) -> Result<(), LogindError>;
}

impl LogindAuthority for LogindClient {
    fn current_owner(&self) -> Result<Option<String>, LogindError> {
        LogindClient::current_owner(self)
    }

    fn get_session_by_pid(&self, owner: &str, pid: u32) -> Result<String, LogindError> {
        LogindClient::get_session_by_pid(self, owner, pid)
    }

    fn get_session(&self, owner: &str, session_id: &str) -> Result<String, LogindError> {
        LogindClient::get_session(self, owner, session_id)
    }

    fn get_seat(&self, owner: &str, seat_name: &str) -> Result<String, LogindError> {
        LogindClient::get_seat(self, owner, seat_name)
    }

    fn list_seats(&self, owner: &str) -> Result<Vec<(String, String)>, LogindError> {
        LogindClient::list_seats(self, owner)
    }

    fn unique_name(&self) -> Option<String> {
        LogindClient::unique_name(self)
    }

    fn bus_id(&self) -> Option<String> {
        LogindClient::bus_id(self).ok()
    }

    fn session_props(&self, owner: &str, session_path: &str) -> Result<LogindSession, LogindError> {
        LogindClient::session_props(self, owner, session_path)
    }

    fn seat_active_session(
        &self,
        owner: &str,
        seat_path: &str,
    ) -> Result<ActiveSession, LogindError> {
        LogindClient::seat_active_session(self, owner, seat_path)
    }

    fn take_control(
        &self,
        owner: &str,
        session_path: &str,
        force: bool,
    ) -> Result<(), LogindError> {
        LogindClient::take_control(self, owner, session_path, force)
    }

    fn release_control(&self, owner: &str, session_path: &str) -> Result<(), LogindError> {
        LogindClient::release_control(self, owner, session_path)
    }

    fn take_device(
        &self,
        owner: &str,
        session_path: &str,
        major: u32,
        minor: u32,
    ) -> Result<TakeDevice, LogindError> {
        LogindClient::take_device(self, owner, session_path, major, minor)
    }

    fn release_device(
        &self,
        owner: &str,
        session_path: &str,
        major: u32,
        minor: u32,
    ) -> Result<(), LogindError> {
        LogindClient::release_device(self, owner, session_path, major, minor)
    }

    fn pause_device_complete(
        &self,
        owner: &str,
        session_path: &str,
        major: u32,
        minor: u32,
        deadline: Instant,
    ) -> Result<(), LogindError> {
        LogindClient::pause_device_complete(self, owner, session_path, major, minor, deadline)
    }
}

fn authority_error(err: LogindError) -> ManagedError {
    match err {
        LogindError::NoOwner => ManagedError::NoOwner,
        other => ManagedError::Authority(other.to_string()),
    }
}

fn expect_field<T: PartialEq + std::fmt::Debug>(
    field: &'static str,
    actual: T,
    expected: T,
) -> Result<(), ManagedError> {
    if actual == expected {
        Ok(())
    } else {
        Err(ManagedError::SessionFieldMismatch {
            field,
            detail: format!("got {actual:?}, expected {expected:?}"),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StaleReason {
    ForeignSender,
    ForeignSession,
    ForeignDevice,
    Duplicate,
    Isolated,
    Closed,
    NotPending,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PauseCompletion {
    Completed,
    Isolated,
    AlreadyAnswered,
    NotPending,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManagedEvent {
    Ignored(StaleReason),
    CooperativePause {
        major: u32,
        minor: u32,
        generation: u64,
        timeout_ms: u64,
    },
    ForcedPause {
        major: u32,
        minor: u32,
        generation: u64,
        kind: PauseKind,
    },
    SessionRevoked(&'static str),
    OwnerChanged {
        new_owner: Option<String>,
    },
    ResumeCandidate {
        major: u32,
        minor: u32,
        generation: u64,
    },
    InputCooperativePause {
        major: u32,
        minor: u32,
        generation: u64,
        timeout_ms: u64,
        received_at: Instant,
    },
    InputRevoked {
        major: u32,
        minor: u32,
        generation: u64,
        kind: PauseKind,
    },
    InputResumed {
        major: u32,
        minor: u32,
        generation: u64,
    },
}

struct PendingPause {
    major: u32,
    minor: u32,
    generation: u64,
    deadline: Instant,
    completed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct InputShare {
    device_generation: u64,
    /// Unique open-instance token for this share. Zero while no instance may
    /// deliver input (paused, detached for a managed suspend or revoked).
    source_share: u64,
    paused: bool,
    detached: bool,
}

/// Lock-free input admission shared by a managed Session and its input worker.
/// `bindings` ties each libinput `device_id` to the open share that produced
/// it; `live_sources` is the set of currently eligible open instances. Both are
/// updated under the Session mutex, while the admission checks read them under
/// the Engine lock without taking the Session mutex.
#[derive(Default)]
pub struct ManagedInputState {
    bindings: Mutex<BTreeMap<u64, (u32, u32, u64)>>,
    live_sources: Mutex<BTreeMap<(u32, u32), u64>>,
    ready: Arc<AtomicBool>,
    suspend_requested: AtomicBool,
    resume_requested: AtomicBool,
    suspended: AtomicBool,
    force_lost: AtomicBool,
}

impl ManagedInputState {
    fn new() -> Self {
        Self::default()
    }

    pub fn bind_device(&self, device_id: u64, major: u32, minor: u32, source: u64) {
        self.bindings
            .lock()
            .expect("input bindings")
            .insert(device_id, (major, minor, source));
    }

    pub fn unbind_device(&self, device_id: u64) {
        self.bindings
            .lock()
            .expect("input bindings")
            .remove(&device_id);
    }

    pub fn device_binding(&self, device_id: u64) -> Option<(u32, u32, u64)> {
        self.bindings
            .lock()
            .expect("input bindings")
            .get(&device_id)
            .copied()
    }

    pub fn ready_flag(&self) -> Arc<AtomicBool> {
        self.ready.clone()
    }

    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::SeqCst)
    }

    pub fn request_suspend(&self) {
        self.suspend_requested.store(true, Ordering::SeqCst);
    }

    pub fn take_suspend_request(&self) -> bool {
        self.suspend_requested.swap(false, Ordering::SeqCst)
    }

    pub fn request_resume(&self) {
        self.resume_requested.store(true, Ordering::SeqCst);
    }

    pub fn take_resume_request(&self) -> bool {
        self.resume_requested.swap(false, Ordering::SeqCst)
    }

    pub fn mark_suspended(&self, suspended: bool) {
        self.suspended.store(suspended, Ordering::SeqCst);
    }

    pub fn is_suspended(&self) -> bool {
        self.suspended.load(Ordering::SeqCst)
    }

    pub fn note_force_lost(&self) {
        self.force_lost.store(true, Ordering::SeqCst);
    }

    pub fn clear_force_lost(&self) {
        self.force_lost.store(false, Ordering::SeqCst);
    }

    fn is_force_lost(&self) -> bool {
        self.force_lost.load(Ordering::SeqCst)
    }

    fn set_live_sources(&self, live: BTreeMap<(u32, u32), u64>, ready: bool) {
        *self.live_sources.lock().expect("input live sources") = live;
        self.ready.store(ready, Ordering::SeqCst);
    }

    fn source_for_device(&self, device_id: u64) -> Option<u64> {
        let (major, minor, source) = *self.bindings.lock().ok()?.get(&device_id)?;
        if source == 0 {
            return None;
        }
        let live = self.live_sources.lock().ok()?.get(&(major, minor)).copied();
        (live == Some(source)).then_some(source)
    }

    fn source_snapshot(&self) -> BTreeMap<u64, u64> {
        let bindings = self.bindings.lock().expect("input bindings");
        let live = self.live_sources.lock().expect("input live sources");
        bindings
            .iter()
            .filter_map(|(device_id, (major, minor, source))| {
                (*source != 0 && live.get(&(*major, *minor)) == Some(source))
                    .then_some((*device_id, *source))
            })
            .collect()
    }

    fn delivery_allowed(&self, device_id: u64, source: u64) -> bool {
        self.source_for_device(device_id) == Some(source)
    }

    fn readiness_allowed(&self, devices: usize, sources: &BTreeMap<u64, u64>) -> bool {
        if devices == 0 || sources.is_empty() || !self.is_ready() {
            return false;
        }
        let bindings = self.bindings.lock().expect("input bindings");
        let live = self.live_sources.lock().expect("input live sources");
        sources.iter().all(|(device_id, source)| {
            let Some((major, minor, current)) = bindings.get(device_id) else {
                return false;
            };
            current == source && live.get(&(*major, *minor)) == Some(source)
        })
    }
}

struct ManagedInputAdmission {
    state: Arc<ManagedInputState>,
}

impl InputAdmission for ManagedInputAdmission {
    fn source_for_device(&self, device_id: u64) -> Option<u64> {
        self.state.source_for_device(device_id)
    }

    fn source_snapshot(&self) -> BTreeMap<u64, u64> {
        self.state.source_snapshot()
    }

    fn delivery_allowed(&self, device_id: u64, source: u64) -> bool {
        self.state.delivery_allowed(device_id, source)
    }

    fn readiness_allowed(&self, devices: usize, sources: &BTreeMap<u64, u64>) -> bool {
        self.state.readiness_allowed(devices, sources)
    }
}

/// Lock-free observer for the cooperative input-pause proof so a waiting
/// authority handler never contends on the Session mutex the input worker
/// needs in order to suspend the old open instance.
#[derive(Clone)]
pub struct InputWaitHandle {
    state: Arc<ManagedInputState>,
}

impl InputWaitHandle {
    pub fn is_suspended(&self) -> bool {
        self.state.is_suspended()
    }
}

#[derive(Clone)]
pub struct InputPauseAnswerHandle {
    authority: Arc<dyn LogindAuthority>,
    owner: String,
    session_path: String,
    answered: Arc<Mutex<BTreeSet<(u64, u32, u32)>>>,
}

impl InputPauseAnswerHandle {
    pub fn answer_once(
        &self,
        generation: u64,
        major: u32,
        minor: u32,
        deadline: Instant,
    ) -> PauseCompletion {
        let key = (generation, major, minor);
        if !self.answered.lock().expect("answered pauses").insert(key) {
            return PauseCompletion::AlreadyAnswered;
        }
        match self.authority.pause_device_complete(
            &self.owner,
            &self.session_path,
            major,
            minor,
            deadline,
        ) {
            Ok(()) => PauseCompletion::Completed,
            Err(_) => PauseCompletion::Isolated,
        }
    }
}

/// Escape hatch for the bounded platform-answer path when the session mutex
/// is itself contended past the deadline. The shared answered set still
/// guarantees one cooperative pause is answered at most once.
#[derive(Clone)]
pub struct PauseAnswerHandle {
    authority: Arc<dyn LogindAuthority>,
    owner: String,
    session_path: String,
    answered: Arc<Mutex<BTreeSet<(u64, u32, u32)>>>,
}

impl PauseAnswerHandle {
    pub fn answer_once(
        &self,
        generation: u64,
        major: u32,
        minor: u32,
        deadline: Instant,
    ) -> PauseCompletion {
        let key = (generation, major, minor);
        if !self.answered.lock().expect("answered pauses").insert(key) {
            return PauseCompletion::AlreadyAnswered;
        }
        match self.authority.pause_device_complete(
            &self.owner,
            &self.session_path,
            major,
            minor,
            deadline,
        ) {
            Ok(()) => PauseCompletion::Completed,
            Err(_) => PauseCompletion::Isolated,
        }
    }
}

/// Immutable identity of one proven managed Session. Used to decide, without
/// taking the session mutex, whether an arriving logind event can affect this
/// Seat's authority and therefore must seal the lock-free terminal latch
/// before any lock wait.
#[derive(Clone)]
pub struct ManagedSeatIdentity {
    pub owner: String,
    pub session_id: String,
    pub session_path: String,
    pub seat_path: String,
    pub system_seat: String,
    pub device_major: u32,
    pub device_minor: u32,
    pause_timeout_ms: u64,
    pause_generation: Arc<AtomicU64>,
    pause_answer: PauseAnswerHandle,
}

/// One cooperative pause binding derived without taking the Session mutex:
/// the original signal deadline, current device generation and the device
/// major/minor to answer for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CooperativePauseBinding {
    pub deadline: Instant,
    pub generation: u64,
    pub major: u32,
    pub minor: u32,
    pub timeout_ms: u64,
}

impl ManagedSeatIdentity {
    /// Bind a cooperative pause from the immutable identity and the signal's
    /// arrival clock. This never waits on the Session mutex, so a contended
    /// Session can still answer the platform within the original deadline.
    pub fn cooperative_pause(&self, event: &LogindEvent) -> Option<CooperativePauseBinding> {
        match event {
            LogindEvent::PauseDevice {
                sender,
                session_path,
                major,
                minor,
                kind: PauseKind::Pause,
                received_at,
                ..
            } if sender.as_deref() == Some(self.owner.as_str())
                && session_path == &self.session_path
                && *major == self.device_major
                && *minor == self.device_minor =>
            {
                Some(CooperativePauseBinding {
                    deadline: *received_at + Duration::from_millis(self.pause_timeout_ms),
                    generation: self.pause_generation.load(Ordering::SeqCst),
                    major: *major,
                    minor: *minor,
                    timeout_ms: self.pause_timeout_ms,
                })
            }
            _ => None,
        }
    }

    pub fn pause_answer(&self) -> PauseAnswerHandle {
        self.pause_answer.clone()
    }

    /// True when the event can pause, revoke or replace this Seat's authority.
    /// Benign property updates and events from a foreign sender are excluded so
    /// they do not prematurely seal a healthy Seat.
    pub fn is_authority_loss(&self, event: &LogindEvent) -> bool {
        match event {
            LogindEvent::OwnerChanged {
                new_owner,
                old_owner,
            } => {
                !(old_owner.as_deref() != Some(self.owner.as_str())
                    && new_owner.as_deref() == Some(self.owner.as_str()))
            }
            LogindEvent::PauseDevice {
                sender,
                session_path,
                major,
                minor,
                ..
            } => {
                sender.as_deref() == Some(self.owner.as_str())
                    && session_path == &self.session_path
                    && *major == self.device_major
                    && *minor == self.device_minor
            }
            LogindEvent::SessionChanged {
                sender,
                session_path,
                active,
                seat,
            } => {
                if sender.as_deref() != Some(self.owner.as_str())
                    || session_path != &self.session_path
                {
                    return false;
                }
                *active == Some(false)
                    || seat.as_ref().is_some_and(|(name, path)| {
                        name != &self.system_seat || path != &self.seat_path
                    })
            }
            LogindEvent::SeatChanged {
                sender,
                seat_path,
                active_session,
            } => {
                if sender.as_deref() != Some(self.owner.as_str()) || seat_path != &self.seat_path {
                    return false;
                }
                !active_session.as_ref().is_some_and(|active| {
                    active.id == self.session_id && active.path == self.session_path
                })
            }
            LogindEvent::SeatRemoved { seat_name, .. } => seat_name == &self.system_seat,
            LogindEvent::StreamEnded => true,
            LogindEvent::ResumeDevice { .. } | LogindEvent::SeatNew { .. } => false,
        }
    }
}

struct ActiveDevice {
    fd: OwnedFd,
    active: bool,
    master: bool,
}

const DRM_IOCTL_AUTH_MAGIC: nix::libc::c_ulong = 0x40046411;
const DRM_MAJOR: u32 = 226;

#[repr(C)]
struct DrmAuth {
    magic: u32,
}

// logind opens the card and calls SET_MASTER before handing the fd to the
// controller, and the kernel only permits SET_MASTER from the opening task or
// CAP_SYS_ADMIN. A non-root seatloomd therefore proves the handed fd is the
// current master instead of claiming it: AUTH_MAGIC is master-only, and the
// reserved magic 0 is never allocated, so a master fails the lookup with
// EINVAL while a non-master is refused with EACCES.
fn verify_drm_master(fd: RawFd, device_major: u32) -> Result<bool, ManagedError> {
    probe_drm_master(device_major, |request| {
        let auth = DrmAuth { magic: 0 };
        // SAFETY: the fd belongs to the verified TakeDevice result and the
        // ioctl reads one caller-provided drm_auth value.
        if unsafe { nix::libc::ioctl(fd, request, &auth) } == 0 {
            Ok(())
        } else {
            Err(nix::errno::Errno::last())
        }
    })
}

fn probe_drm_master(
    device_major: u32,
    ioctl: impl FnOnce(nix::libc::c_ulong) -> Result<(), nix::errno::Errno>,
) -> Result<bool, ManagedError> {
    if device_major != DRM_MAJOR {
        return Ok(false);
    }
    match ioctl(DRM_IOCTL_AUTH_MAGIC) {
        Ok(()) => Ok(true),
        Err(errno) => classify_drm_master_errno(errno),
    }
}

fn classify_drm_master_errno(errno: nix::errno::Errno) -> Result<bool, ManagedError> {
    match errno {
        nix::errno::Errno::EINVAL => Ok(true),
        _ => Err(ManagedError::NotMaster),
    }
}

pub struct ManagedSeatSession {
    authority: Arc<dyn LogindAuthority>,
    owner: String,
    startup_instance: String,
    logical_seat_id: u64,
    system_seat: String,
    session_id: String,
    session_path: String,
    seat_path: String,
    anchor_pid: u32,
    service_uid: u32,
    device: DeviceNode,
    vt: Option<u32>,
    pause_timeout_ms: u64,
    session: LogindSession,
    seat_active: ActiveSession,
    control_held: bool,
    device_state: Option<ActiveDevice>,
    pending_pause: Option<PendingPause>,
    answered_pauses: Arc<Mutex<BTreeSet<(u64, u32, u32)>>>,
    input_shares: BTreeMap<(u32, u32), InputShare>,
    pending_input_pauses: BTreeMap<(u32, u32), Instant>,
    answered_input_pauses: Arc<Mutex<BTreeSet<(u64, u32, u32)>>>,
    resumed_input_fds: BTreeMap<(u32, u32), VecDeque<OwnedFd>>,
    input_state: Arc<ManagedInputState>,
    next_source_share: u64,
    device_generation: u64,
    shared_generation: Arc<AtomicU64>,
    isolated: bool,
    revoked: bool,
    closed: bool,
    release_settled: bool,
    current_owner_verified: bool,
}

impl ManagedSeatSession {
    /// Prove the registered anchor's Session through an independent logind
    /// connection, then take non-forced control and open the configured card.
    pub fn open(
        authority: Arc<dyn LogindAuthority>,
        anchor: &AcceptedAnchor,
        plan: &SeatDevicePlan,
    ) -> Result<Self, ManagedError> {
        Self::open_with_control_barrier(authority, anchor, plan, None)
    }

    pub fn open_with_control_barrier(
        authority: Arc<dyn LogindAuthority>,
        anchor: &AcceptedAnchor,
        plan: &SeatDevicePlan,
        control_barrier: Option<ControlBarrier<'_>>,
    ) -> Result<Self, ManagedError> {
        if !anchor.is_alive() {
            return Err(ManagedError::AnchorDead);
        }
        let device = DeviceNode::from_card_path(&plan.card)?;
        let owner = authority
            .current_owner()
            .map_err(authority_error)?
            .ok_or(ManagedError::NoOwner)?;
        let by_pid = authority
            .get_session_by_pid(&owner, anchor.anchor_pid)
            .map_err(authority_error)?;
        let by_id = authority
            .get_session(&owner, &anchor.session_id)
            .map_err(authority_error)?;
        if by_pid != by_id {
            return Err(ManagedError::AnchorSessionMismatch);
        }
        let session_path = by_id;
        // The configured SystemSeat must actually be listed by the current
        // logind authority; a static path is never a substitute for the
        // deployment-selected candidate set.
        let seats = authority.list_seats(&owner).map_err(authority_error)?;
        let Some(seat_path) = seats
            .iter()
            .find(|(name, _)| name == &anchor.system_seat)
            .map(|(_, path)| path.clone())
        else {
            return Err(ManagedError::SessionFieldMismatch {
                field: "ListSeats",
                detail: format!(
                    "SystemSeat {} is not a current logind seat",
                    anchor.system_seat
                ),
            });
        };
        if authority
            .get_seat(&owner, &anchor.system_seat)
            .map_err(authority_error)?
            != seat_path
        {
            return Err(ManagedError::SessionFieldMismatch {
                field: "GetSeat",
                detail: format!(
                    "SystemSeat {} path disagrees with ListSeats",
                    anchor.system_seat
                ),
            });
        }
        let _ = prove_registration(
            authority.as_ref(),
            &owner,
            &session_path,
            &seat_path,
            anchor,
            plan,
            None,
        )?;

        if let Some(barrier) = control_barrier {
            let unique_name = authority.unique_name().ok_or_else(|| {
                ManagedError::Authority("control client unique name unavailable".to_string())
            })?;
            let bus_id = authority.bus_id();
            barrier(&unique_name, bus_id.as_deref()).map_err(ManagedError::Authority)?;
        }

        authority
            .take_control(&owner, &session_path, false)
            .map_err(authority_error)?;
        // The TakeControl receipt proves nothing about the current state:
        // re-prove the current owner, Session and active Seat before taking the
        // device; any mismatch releases control and never opens the card.
        let (session, seat_active) = match prove_registration(
            authority.as_ref(),
            &owner,
            &session_path,
            &seat_path,
            anchor,
            plan,
            authority.unique_name().as_deref(),
        ) {
            Ok(proved) => proved,
            Err(err) => {
                let _ = authority.release_control(&owner, &session_path);
                return Err(err);
            }
        };
        let current_owner = match authority.current_owner() {
            Ok(owner) => owner,
            Err(err) => {
                let _ = authority.release_control(&owner, &session_path);
                return Err(authority_error(err));
            }
        };
        if let Some(current_owner) = current_owner {
            if current_owner != owner {
                let _ = authority.release_control(&owner, &session_path);
                return Err(ManagedError::Authority(
                    "logind owner changed before TakeDevice".to_string(),
                ));
            }
        } else {
            let _ = authority.release_control(&owner, &session_path);
            return Err(ManagedError::NoOwner);
        }
        let taken = match authority.take_device(&owner, &session_path, device.major, device.minor) {
            Ok(taken) => taken,
            Err(err) => {
                let _ = authority.release_control(&owner, &session_path);
                return Err(authority_error(err));
            }
        };
        if !device.matches_fd(taken.fd.as_raw_fd()) {
            let _ = authority.release_device(&owner, &session_path, device.major, device.minor);
            let _ = authority.release_control(&owner, &session_path);
            return Err(ManagedError::DeviceMismatch);
        }
        if taken.paused {
            let _ = authority.release_device(&owner, &session_path, device.major, device.minor);
            let _ = authority.release_control(&owner, &session_path);
            return Err(ManagedError::InactiveDevice);
        }
        let master = match verify_drm_master(taken.fd.as_raw_fd(), device.major) {
            Ok(master) => master,
            Err(err) => {
                let _ = authority.release_device(&owner, &session_path, device.major, device.minor);
                let _ = authority.release_control(&owner, &session_path);
                return Err(err);
            }
        };
        Ok(ManagedSeatSession {
            authority,
            owner,
            startup_instance: anchor.startup_instance.clone(),
            logical_seat_id: anchor.logical_seat_id,
            system_seat: anchor.system_seat.clone(),
            session_id: session.id.clone(),
            session_path,
            seat_path,
            anchor_pid: anchor.anchor_pid,
            service_uid: plan.service_uid,
            device,
            vt: plan.vt,
            pause_timeout_ms: plan.pause_timeout_ms,
            session,
            seat_active,
            control_held: true,
            device_state: Some(ActiveDevice {
                fd: taken.fd,
                active: true,
                master,
            }),
            pending_pause: None,
            answered_pauses: Arc::new(Mutex::new(BTreeSet::new())),
            input_shares: BTreeMap::new(),
            pending_input_pauses: BTreeMap::new(),
            answered_input_pauses: Arc::new(Mutex::new(BTreeSet::new())),
            resumed_input_fds: BTreeMap::new(),
            input_state: Arc::new(ManagedInputState::new()),
            next_source_share: 1,
            device_generation: 1,
            shared_generation: Arc::new(AtomicU64::new(1)),
            isolated: false,
            revoked: false,
            closed: false,
            release_settled: false,
            current_owner_verified: true,
        })
    }

    pub fn startup_instance(&self) -> &str {
        &self.startup_instance
    }

    pub fn logical_seat_id(&self) -> u64 {
        self.logical_seat_id
    }

    pub fn system_seat(&self) -> &str {
        &self.system_seat
    }

    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    pub fn owner(&self) -> &str {
        &self.owner
    }

    pub fn device_generation(&self) -> u64 {
        self.device_generation
    }

    pub fn is_isolated(&self) -> bool {
        self.isolated
    }

    pub fn is_revoked(&self) -> bool {
        self.revoked
    }

    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// True only after the session, non-forced control and the active device
    /// fd are all proven for the current generation.
    pub fn is_device_active(&self) -> bool {
        !self.closed
            && !self.isolated
            && !self.revoked
            && self.control_held
            && self.current_owner_verified
            && self
                .device_state
                .as_ref()
                .is_some_and(|device| device.active)
            && self.pending_pause.is_none()
    }

    pub fn device_fd(&self) -> Option<RawFd> {
        self.is_device_active()
            .then(|| {
                self.device_state
                    .as_ref()
                    .map(|device| device.fd.as_raw_fd())
            })
            .flatten()
    }

    /// A duplicate of the proven device fd for the DRM backend. The session
    /// keeps its own copy so it can still release the device on authority
    /// loss even if the backend drops its handle.
    pub fn duplicate_device_fd(&self) -> Option<OwnedFd> {
        if !self.is_device_active() {
            return None;
        }
        self.device_state
            .as_ref()
            .and_then(|device| device.fd.try_clone().ok())
    }

    pub fn device_node(&self) -> &DeviceNode {
        &self.device
    }

    pub fn seat_path(&self) -> &str {
        &self.seat_path
    }

    /// True only when the device/control release for this generation is
    /// proven, either because control was never taken or because both
    /// release calls succeeded. A failed or unperformed release keeps the
    /// old ledger unsettled instead of reporting the resources settled.
    pub fn release_settled(&self) -> bool {
        self.release_settled
    }

    pub fn identity(&self) -> ManagedSeatIdentity {
        ManagedSeatIdentity {
            owner: self.owner.clone(),
            session_id: self.session_id.clone(),
            session_path: self.session_path.clone(),
            seat_path: self.seat_path.clone(),
            system_seat: self.system_seat.clone(),
            device_major: self.device.major,
            device_minor: self.device.minor,
            pause_timeout_ms: self.pause_timeout_ms,
            pause_generation: self.shared_generation.clone(),
            pause_answer: self.pause_answer_handle(),
        }
    }

    pub fn pending_pause_deadline(&self) -> Option<Instant> {
        self.pending_pause.as_ref().map(|pending| pending.deadline)
    }

    pub fn pause_answer_handle(&self) -> PauseAnswerHandle {
        PauseAnswerHandle {
            authority: self.authority.clone(),
            owner: self.owner.clone(),
            session_path: self.session_path.clone(),
            answered: self.answered_pauses.clone(),
        }
    }

    pub fn pause_timeout_ms(&self) -> u64 {
        self.pause_timeout_ms
    }

    /// Shared lock-free readiness flag read by the display manager's input
    /// probe and by the input worker's admission checks.
    pub fn input_ready_flag(&self) -> Arc<AtomicBool> {
        self.input_state.ready_flag()
    }

    pub fn input_admission(&self) -> Arc<dyn InputAdmission> {
        Arc::new(ManagedInputAdmission {
            state: self.input_state.clone(),
        })
    }

    pub fn input_state(&self) -> Arc<ManagedInputState> {
        self.input_state.clone()
    }

    pub fn take_input_suspend_request(&self) -> bool {
        self.input_state.take_suspend_request()
    }

    pub fn take_input_resume_request(&self) -> bool {
        self.input_state.take_resume_request()
    }

    pub fn pending_input_pause_deadline(&self, major: u32, minor: u32) -> Option<Instant> {
        self.pending_input_pauses.get(&(major, minor)).copied()
    }

    pub fn input_pause_answer_handle(&self) -> InputPauseAnswerHandle {
        InputPauseAnswerHandle {
            authority: self.authority.clone(),
            owner: self.owner.clone(),
            session_path: self.session_path.clone(),
            answered: self.answered_input_pauses.clone(),
        }
    }

    /// True only while every taken input share is active for the current
    /// device generation and no share is paused, detached or revoked.
    pub fn input_shares_live(&self) -> bool {
        self.input_state.is_ready()
    }

    pub fn input_suspended(&self) -> bool {
        self.input_state.is_suspended()
    }

    pub fn input_wait_handle(&self) -> InputWaitHandle {
        InputWaitHandle {
            state: self.input_state.clone(),
        }
    }

    pub fn mark_input_suspended(&self, suspended: bool) {
        self.input_state.mark_suspended(suspended);
    }

    pub fn input_share_binding(&self, device_id: u64) -> Option<(u32, u32, u64)> {
        self.input_state.device_binding(device_id)
    }

    /// Publish the currently eligible open instances and the seat-level
    /// readiness derived from all shares. Called under the Session mutex, so
    /// admission readers never need the Session lock.
    fn publish_input_state(&mut self) {
        let mut live = BTreeMap::new();
        let mut all_live = !self.input_shares.is_empty();
        for ((major, minor), share) in &self.input_shares {
            let eligible = share.device_generation == self.device_generation
                && !share.paused
                && !share.detached
                && share.source_share != 0;
            if eligible {
                live.insert((*major, *minor), share.source_share);
            } else {
                all_live = false;
            }
        }
        let ready = all_live
            && !self.closed
            && !self.isolated
            && !self.revoked
            && !self.input_state.is_force_lost();
        self.input_state.set_live_sources(live, ready);
    }

    /// Rotate every active share token when the Seat's device generation
    /// advances so an event captured before the resume cannot be re-signed as
    /// current. Paused shares stay paused awaiting their own ResumeDevice.
    fn rebase_input_shares(&mut self) {
        let generation = self.device_generation;
        let mut next = self.next_source_share;
        for share in self.input_shares.values_mut() {
            share.device_generation = generation;
            if !share.paused && !share.detached && share.source_share != 0 {
                share.source_share = next;
                next += 1;
            }
        }
        self.next_source_share = next;
        self.publish_input_state();
    }

    fn clear_input_shares(&mut self, release: bool) {
        let shares: Vec<(u32, u32)> = self.input_shares.keys().copied().collect();
        self.input_shares.clear();
        self.pending_input_pauses.clear();
        self.resumed_input_fds.clear();
        for (major, minor) in &shares {
            if release {
                let _ =
                    self.authority
                        .release_device(&self.owner, &self.session_path, *major, *minor);
            }
        }
        self.publish_input_state();
        if !shares.is_empty() {
            self.input_state.request_suspend();
        }
    }

    /// Take one input device through this Seat's controlled logind Session.
    /// A queued ResumeDevice fd is consumed only after its actual device
    /// identity and the live authority are re-proved; a still-held share can
    /// never be silently re-opened to bypass a pause.
    pub fn take_input_device(
        &mut self,
        path: &Path,
    ) -> Result<(OwnedFd, u32, u32, u64), ManagedError> {
        if self.isolated || self.revoked || self.closed {
            return Err(ManagedError::InactiveDevice);
        }
        self.revalidate()?;
        let metadata = std::fs::metadata(path).map_err(|err| ManagedError::InvalidDevice {
            path: path.to_path_buf(),
            reason: err.to_string(),
        })?;
        use std::os::unix::fs::MetadataExt;
        if !metadata.file_type().is_char_device() {
            return Err(ManagedError::InvalidDevice {
                path: path.to_path_buf(),
                reason: "not a character device".to_string(),
            });
        }
        let rdev = metadata.rdev();
        let major = u32::try_from(nix::sys::stat::major(rdev)).map_err(|_| {
            ManagedError::InvalidDevice {
                path: path.to_path_buf(),
                reason: "major out of range".to_string(),
            }
        })?;
        let minor = u32::try_from(nix::sys::stat::minor(rdev)).map_err(|_| {
            ManagedError::InvalidDevice {
                path: path.to_path_buf(),
                reason: "minor out of range".to_string(),
            }
        })?;
        let key = (major, minor);

        // 1. A pending ResumeDevice receipt supplies the replacement open
        // instance; the share stays paused until this consumption proves it.
        if let Some(raw) = self
            .resumed_input_fds
            .get(&key)
            .and_then(|queue| queue.front())
            .map(|fd| fd.as_raw_fd())
        {
            if !input_fd_matches(major, minor, raw) {
                return Err(ManagedError::DeviceMismatch);
            }
            let Some(share) = self.input_shares.get(&key).copied() else {
                return Err(ManagedError::InactiveDevice);
            };
            if share.device_generation != self.device_generation
                || !share.paused
                || self.pending_input_pauses.contains_key(&key)
            {
                return Err(ManagedError::InactiveDevice);
            }
            self.revalidate()?;
            let fd = self
                .resumed_input_fds
                .get_mut(&key)
                .and_then(|queue| queue.pop_front())
                .expect("queued resume fd");
            let source = self.next_source_share;
            self.next_source_share += 1;
            if let Some(entry) = self.input_shares.get_mut(&key) {
                entry.paused = false;
                entry.detached = false;
                entry.source_share = source;
            }
            self.publish_input_state();
            return Ok((fd, major, minor, source));
        }

        // 2. An existing share may only be re-opened when an internal managed
        // suspend detached its fd; a paused share needs its ResumeDevice fd.
        if let Some(share) = self.input_shares.get(&key).copied() {
            if share.device_generation != self.device_generation || share.paused {
                return Err(ManagedError::InactiveDevice);
            }
            if !share.detached {
                return Err(ManagedError::InactiveDevice);
            }
            self.revalidate()?;
            let taken = self
                .authority
                .take_device(&self.owner, &self.session_path, major, minor)
                .map_err(authority_error)?;
            if taken.paused || !input_fd_matches(major, minor, taken.fd.as_raw_fd()) {
                let _ =
                    self.authority
                        .release_device(&self.owner, &self.session_path, major, minor);
                return Err(ManagedError::InactiveDevice);
            }
            if let Err(err) = self.revalidate() {
                let _ =
                    self.authority
                        .release_device(&self.owner, &self.session_path, major, minor);
                return Err(err);
            }
            let source = self.next_source_share;
            self.next_source_share += 1;
            if let Some(entry) = self.input_shares.get_mut(&key) {
                entry.detached = false;
                entry.source_share = source;
            }
            self.publish_input_state();
            return Ok((taken.fd, major, minor, source));
        }

        // 3. A fresh input device is taken only after authority proof and is
        // accepted only when the returned fd is the requested device.
        let taken = self
            .authority
            .take_device(&self.owner, &self.session_path, major, minor)
            .map_err(authority_error)?;
        if taken.paused {
            let _ = self
                .authority
                .release_device(&self.owner, &self.session_path, major, minor);
            return Err(ManagedError::InactiveDevice);
        }
        if !input_fd_matches(major, minor, taken.fd.as_raw_fd()) {
            let _ = self
                .authority
                .release_device(&self.owner, &self.session_path, major, minor);
            return Err(ManagedError::DeviceMismatch);
        }
        if let Err(err) = self.revalidate() {
            let _ = self
                .authority
                .release_device(&self.owner, &self.session_path, major, minor);
            return Err(err);
        }
        let source = self.next_source_share;
        self.next_source_share += 1;
        self.input_state.clear_force_lost();
        self.input_shares.insert(
            key,
            InputShare {
                device_generation: self.device_generation,
                source_share: source,
                paused: false,
                detached: false,
            },
        );
        self.publish_input_state();
        Ok((taken.fd, major, minor, source))
    }

    /// Mark one share detached by an internal libinput suspend. The authority
    /// share is retained so a later resume can install the new open instance.
    pub fn detach_input_device(&mut self, major: u32, minor: u32) {
        if let Some(share) = self.input_shares.get_mut(&(major, minor)) {
            share.detached = true;
            share.source_share = 0;
            self.publish_input_state();
        }
    }

    pub fn release_input_device(&mut self, major: u32, minor: u32) {
        if self.closed {
            return;
        }
        let existed = self.input_shares.remove(&(major, minor)).is_some();
        self.pending_input_pauses.remove(&(major, minor));
        self.resumed_input_fds.remove(&(major, minor));
        self.publish_input_state();
        if existed {
            let _ = self
                .authority
                .release_device(&self.owner, &self.session_path, major, minor);
        }
    }

    /// Answer one cooperative input pause at most once within its original
    /// signal deadline. Callers pass `proved` only after the input worker has
    /// suspended the old open instance; without that proof the Seat is
    /// isolated first and the platform answer is still returned on time.
    pub fn complete_input_pause(
        &mut self,
        major: u32,
        minor: u32,
        deadline: Instant,
        proved: bool,
    ) -> PauseCompletion {
        let Some(_pending_deadline) = self.pending_input_pauses.remove(&(major, minor)) else {
            return PauseCompletion::NotPending;
        };
        let generation = self.device_generation;
        let proved = proved && Instant::now() < deadline;
        if !proved {
            self.isolate("input pause could not be proven in time");
        }
        let key = (generation, major, minor);
        if !self
            .answered_input_pauses
            .lock()
            .expect("answered input pauses")
            .insert(key)
        {
            return PauseCompletion::AlreadyAnswered;
        }
        let result = self.authority.pause_device_complete(
            &self.owner,
            &self.session_path,
            major,
            minor,
            deadline,
        );
        if result.is_err() {
            self.isolate("input PauseDeviceComplete failed");
            return PauseCompletion::Isolated;
        }
        if !proved {
            return PauseCompletion::Isolated;
        }
        self.publish_input_state();
        PauseCompletion::Completed
    }

    pub fn has_drm_master(&self) -> bool {
        self.is_device_active()
            && self
                .device_state
                .as_ref()
                .is_some_and(|device| device.master)
    }

    /// Commit-point master/lease evidence: the active device generation must
    /// still be the same verified device node and hold master now. Unlike the
    /// cached flag alone this re-checks the live fd, so a stale or replaced fd
    /// cannot carry a VT grant forward.
    pub fn has_live_master(&self) -> bool {
        self.is_device_active()
            && self.device_state.as_ref().is_some_and(|device| {
                device.master
                    && self.device.matches_fd(device.fd.as_raw_fd())
                    && verify_drm_master(device.fd.as_raw_fd(), self.device.major).unwrap_or(false)
            })
    }

    /// Consume one logind event. Only signals from the current unique owner
    /// and the current Session/device can affect state.
    pub fn ingest(&mut self, event: LogindEvent) -> ManagedEvent {
        if self.closed {
            return ManagedEvent::Ignored(StaleReason::Closed);
        }
        match event {
            LogindEvent::OwnerChanged {
                new_owner,
                old_owner,
            } => {
                if old_owner.as_deref() != Some(self.owner.as_str())
                    && new_owner.as_deref() == Some(self.owner.as_str())
                {
                    return ManagedEvent::Ignored(StaleReason::ForeignSender);
                }
                self.revoke("logind owner changed");
                ManagedEvent::OwnerChanged { new_owner }
            }
            LogindEvent::PauseDevice {
                sender,
                session_path,
                major,
                minor,
                kind,
                received_at,
                ..
            } => {
                if sender.as_deref() != Some(self.owner.as_str()) {
                    return ManagedEvent::Ignored(StaleReason::ForeignSender);
                }
                if session_path != self.session_path {
                    return ManagedEvent::Ignored(StaleReason::ForeignSession);
                }
                if major != self.device.major || minor != self.device.minor {
                    return self.ingest_input_pause(major, minor, kind, received_at);
                }
                if self.isolated || self.revoked {
                    return ManagedEvent::Ignored(StaleReason::Isolated);
                }
                let generation = self.device_generation;
                match kind {
                    PauseKind::Pause => {
                        if self.pending_pause.is_some() {
                            return ManagedEvent::Ignored(StaleReason::Duplicate);
                        }
                        let key = (generation, major, minor);
                        if self
                            .answered_pauses
                            .lock()
                            .expect("answered pauses")
                            .contains(&key)
                        {
                            return ManagedEvent::Ignored(StaleReason::Duplicate);
                        }
                        self.pending_pause = Some(PendingPause {
                            major,
                            minor,
                            generation,
                            deadline: received_at + Duration::from_millis(self.pause_timeout_ms),
                            completed: false,
                        });
                        ManagedEvent::CooperativePause {
                            major,
                            minor,
                            generation,
                            timeout_ms: self.pause_timeout_ms,
                        }
                    }
                    PauseKind::Force | PauseKind::Gone => {
                        self.isolate("logind revoked the device");
                        ManagedEvent::ForcedPause {
                            major,
                            minor,
                            generation,
                            kind,
                        }
                    }
                }
            }
            LogindEvent::ResumeDevice {
                sender,
                session_path,
                major,
                minor,
                fd,
                ..
            } => {
                if sender.as_deref() != Some(self.owner.as_str()) {
                    return ManagedEvent::Ignored(StaleReason::ForeignSender);
                }
                if session_path != self.session_path {
                    return ManagedEvent::Ignored(StaleReason::ForeignSession);
                }
                if major != self.device.major || minor != self.device.minor {
                    return self.ingest_input_resume(major, minor, fd);
                }
                if self.isolated || self.revoked {
                    return ManagedEvent::Ignored(StaleReason::Isolated);
                }
                let (pending_generation, pending_completed) = match self.pending_pause.as_ref() {
                    Some(pending) => (pending.generation, pending.completed),
                    None => return ManagedEvent::Ignored(StaleReason::NotPending),
                };
                if pending_generation != self.device_generation {
                    return ManagedEvent::Ignored(StaleReason::Duplicate);
                }
                if !pending_completed {
                    return ManagedEvent::Ignored(StaleReason::NotPending);
                }
                let Some(fd) = fd else {
                    self.isolate("resume without a device fd");
                    return ManagedEvent::Ignored(StaleReason::ForeignDevice);
                };
                if !self.device.matches_fd(fd.as_raw_fd()) {
                    self.isolate("resumed device identity changed");
                    return ManagedEvent::Ignored(StaleReason::ForeignDevice);
                }
                let master = match verify_drm_master(fd.as_raw_fd(), self.device.major) {
                    Ok(master) => master,
                    Err(_) => {
                        self.isolate("resumed device does not hold DRM master");
                        return ManagedEvent::Ignored(StaleReason::ForeignDevice);
                    }
                };
                if let Err(err) = self.revalidate() {
                    self.isolate(&format!("resume revalidation failed: {err}"));
                    return ManagedEvent::Ignored(StaleReason::Isolated);
                }
                self.device_generation += 1;
                self.shared_generation
                    .store(self.device_generation, Ordering::SeqCst);
                let generation = self.device_generation;
                self.rebase_input_shares();
                self.device_state = Some(ActiveDevice {
                    fd,
                    active: true,
                    master,
                });
                self.pending_pause = None;
                ManagedEvent::ResumeCandidate {
                    major,
                    minor,
                    generation,
                }
            }
            LogindEvent::SessionChanged {
                sender,
                session_path,
                active,
                seat,
            } => {
                if sender.as_deref() != Some(self.owner.as_str()) {
                    return ManagedEvent::Ignored(StaleReason::ForeignSender);
                }
                if session_path != self.session_path {
                    return ManagedEvent::Ignored(StaleReason::ForeignSession);
                }
                if active == Some(false) {
                    self.revoke("session is no longer active");
                    return ManagedEvent::SessionRevoked("inactive");
                }
                if let Some((seat_name, seat_path)) = seat {
                    if seat_name != self.system_seat || seat_path != self.seat_path {
                        self.revoke("session moved to another seat");
                        return ManagedEvent::SessionRevoked("seat_changed");
                    }
                }
                ManagedEvent::Ignored(StaleReason::NotPending)
            }
            LogindEvent::SeatChanged {
                sender,
                seat_path,
                active_session,
            } => {
                if sender.as_deref() != Some(self.owner.as_str()) {
                    return ManagedEvent::Ignored(StaleReason::ForeignSender);
                }
                if seat_path != self.seat_path {
                    return ManagedEvent::Ignored(StaleReason::ForeignSession);
                }
                match active_session {
                    Some(active)
                        if active.id == self.session.id && active.path == self.session_path =>
                    {
                        ManagedEvent::Ignored(StaleReason::NotPending)
                    }
                    _ => {
                        self.revoke("seat active session changed");
                        ManagedEvent::SessionRevoked("seat_active_changed")
                    }
                }
            }
            LogindEvent::SeatRemoved {
                seat_path: _,
                seat_name,
                ..
            } => {
                if seat_name == self.system_seat {
                    self.revoke("seat was removed");
                    ManagedEvent::SessionRevoked("seat_removed")
                } else {
                    ManagedEvent::Ignored(StaleReason::ForeignSession)
                }
            }
            LogindEvent::SeatNew { seat_name, .. } => {
                // A newly added logind Seat is only a candidate; it gains a
                // managed session after its own supervised registration.
                let _ = seat_name;
                ManagedEvent::Ignored(StaleReason::NotPending)
            }
            LogindEvent::StreamEnded => {
                self.revoke("logind event stream ended");
                ManagedEvent::SessionRevoked("stream_ended")
            }
        }
    }

    fn ingest_input_pause(
        &mut self,
        major: u32,
        minor: u32,
        kind: PauseKind,
        received_at: Instant,
    ) -> ManagedEvent {
        if self.isolated || self.revoked {
            return ManagedEvent::Ignored(StaleReason::Isolated);
        }
        let Some(share) = self.input_shares.get(&(major, minor)).copied() else {
            return ManagedEvent::Ignored(StaleReason::ForeignDevice);
        };
        if share.device_generation != self.device_generation {
            return ManagedEvent::Ignored(StaleReason::Duplicate);
        }
        let generation = self.device_generation;
        match kind {
            PauseKind::Force | PauseKind::Gone => {
                self.input_shares.remove(&(major, minor));
                self.pending_input_pauses.remove(&(major, minor));
                self.resumed_input_fds.remove(&(major, minor));
                self.input_state.note_force_lost();
                self.publish_input_state();
                self.input_state.request_suspend();
                ManagedEvent::InputRevoked {
                    major,
                    minor,
                    generation,
                    kind,
                }
            }
            PauseKind::Pause => {
                if share.paused || self.pending_input_pauses.contains_key(&(major, minor)) {
                    return ManagedEvent::Ignored(StaleReason::Duplicate);
                }
                if let Some(entry) = self.input_shares.get_mut(&(major, minor)) {
                    entry.paused = true;
                    entry.source_share = 0;
                }
                self.pending_input_pauses.insert(
                    (major, minor),
                    received_at + Duration::from_millis(self.pause_timeout_ms),
                );
                self.publish_input_state();
                self.input_state.request_suspend();
                ManagedEvent::InputCooperativePause {
                    major,
                    minor,
                    generation,
                    timeout_ms: self.pause_timeout_ms,
                    received_at,
                }
            }
        }
    }

    fn ingest_input_resume(&mut self, major: u32, minor: u32, fd: Option<OwnedFd>) -> ManagedEvent {
        if self.isolated || self.revoked {
            return ManagedEvent::Ignored(StaleReason::Isolated);
        }
        let Some(share) = self.input_shares.get(&(major, minor)).copied() else {
            return ManagedEvent::Ignored(StaleReason::ForeignDevice);
        };
        if share.device_generation != self.device_generation {
            return ManagedEvent::Ignored(StaleReason::Duplicate);
        }
        // A cooperative pause must be answered before its replacement open
        // instance may be queued; only the opener consuming that exact fd
        // activates the share again.
        if !share.paused || self.pending_input_pauses.contains_key(&(major, minor)) {
            return ManagedEvent::Ignored(StaleReason::NotPending);
        }
        let Some(fd) = fd else {
            return ManagedEvent::Ignored(StaleReason::ForeignDevice);
        };
        if !input_fd_matches(major, minor, fd.as_raw_fd()) {
            return ManagedEvent::Ignored(StaleReason::ForeignDevice);
        }
        let generation = self.device_generation;
        if let Some(entry) = self.input_shares.get_mut(&(major, minor)) {
            entry.source_share = 0;
        }
        self.resumed_input_fds
            .entry((major, minor))
            .or_default()
            .push_back(fd);
        self.publish_input_state();
        self.input_state.request_resume();
        ManagedEvent::InputResumed {
            major,
            minor,
            generation,
        }
    }

    /// Answer one cooperative pause only after the caller has sealed routes,
    /// completed a safe replacement or stop-scan proof. The answer is bounded
    /// by the signal's single absolute deadline. Without a proof that landed
    /// before that deadline the device is isolated first and the one platform
    /// acknowledgement is still attempted within the original budget: C-R6
    /// requires the device to be returned on time even though that answer is
    /// not stop-scan evidence.
    pub fn complete_cooperative_pause(&mut self, proved: bool) -> PauseCompletion {
        let Some(pending) = self.pending_pause.as_ref() else {
            return PauseCompletion::NotPending;
        };
        if pending.completed {
            return PauseCompletion::AlreadyAnswered;
        }
        let generation = pending.generation;
        let major = pending.major;
        let minor = pending.minor;
        let deadline = pending.deadline;
        let proved = proved && Instant::now() < deadline;
        if !proved {
            // Mark the logical isolation first so no effect can claim this
            // Seat while the platform answer is in flight. Device and control
            // release runs after the answer so the platform obligation still
            // returns on time.
            self.isolated = true;
            self.revoked = true;
            self.current_owner_verified = false;
            self.pending_pause = None;
            if let Some(device) = self.device_state.as_mut() {
                device.active = false;
                device.master = false;
            }
        }
        let key = (generation, major, minor);
        if !self
            .answered_pauses
            .lock()
            .expect("answered pauses")
            .insert(key)
        {
            if !proved {
                self.finish_pause_isolation();
            }
            return PauseCompletion::AlreadyAnswered;
        }
        let result = self.authority.pause_device_complete(
            &self.owner,
            &self.session_path,
            major,
            minor,
            deadline,
        );
        if !proved {
            self.finish_pause_isolation();
        }
        if let Err(_err) = result {
            self.isolate("PauseDeviceComplete failed");
            return PauseCompletion::Isolated;
        }
        if !proved {
            return PauseCompletion::Isolated;
        }
        if let Some(pending) = self.pending_pause.as_mut() {
            pending.completed = true;
        }
        if let Some(device) = self.device_state.as_mut() {
            device.active = false;
            device.master = false;
        }
        PauseCompletion::Completed
    }

    fn finish_pause_isolation(&mut self) {
        self.release_device_and_control();
        self.device_state = None;
    }

    /// Mark this Seat permanently isolated outside a cooperative pause (for
    /// example when the authority event stream disconnected).
    pub fn force_isolate(&mut self) {
        self.isolate("authority lost");
    }

    /// Re-prove the live logind view of this session and its Seat before a
    /// resume, commit or VT grant.
    pub fn revalidate(&mut self) -> Result<(), ManagedError> {
        if self.closed || self.isolated || self.revoked {
            return Err(ManagedError::Authority("session is not live".to_string()));
        }
        let owner = self
            .authority
            .current_owner()
            .map_err(authority_error)?
            .ok_or(ManagedError::NoOwner)?;
        if owner != self.owner {
            self.revoke("logind owner changed");
            return Err(ManagedError::Authority("logind owner changed".to_string()));
        }
        let session = self
            .authority
            .session_props(&self.owner, &self.session_path)
            .map_err(authority_error)?;
        if session.id != self.session_id
            || session.path != self.session_path
            || session.uid != self.service_uid
            || session.seat != self.system_seat
            || session.seat_path != self.seat_path
            || session.class != "greeter"
            || session.leader != self.anchor_pid
            || !session.active
        {
            self.revoke("session no longer matches its registration");
            return Err(ManagedError::SessionFieldMismatch {
                field: "live session",
                detail: "session no longer matches the registered anchor".to_string(),
            });
        }
        if let Some(controller) = &session.controller {
            if controller.as_str() != self.owner.as_str() {
                self.revoke("another controller took the session");
                return Err(ManagedError::ControlledElsewhere {
                    controller: controller.clone(),
                });
            }
        }
        let active = self
            .authority
            .seat_active_session(&self.owner, &self.seat_path)
            .map_err(authority_error)?;
        if active.id != self.session_id || active.path != self.session_path {
            self.revoke("seat active session changed");
            return Err(ManagedError::SessionFieldMismatch {
                field: "Seat.ActiveSession",
                detail: format!("active session {} / {}", active.id, active.path),
            });
        }
        self.session = session;
        self.seat_active = active;
        Ok(())
    }

    /// Evidence required to allow VT switching for this Seat.
    pub fn vt_evidence(
        &self,
        console: &dyn ConsoleVt,
        live_master_or_lease: bool,
    ) -> Result<u32, VtReject> {
        vt_evidence(
            &self.session,
            &self.seat_active,
            self.vt,
            console,
            live_master_or_lease,
        )
    }

    /// Release the device, then control, keeping the Session itself for the
    /// anchor to close. Safe to call from Drop as well.
    pub fn close(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        self.clear_input_shares(true);
        self.release_device_and_control();
        self.publish_input_state();
    }

    fn release_device_and_control(&mut self) {
        if self.control_held {
            let device_ok = self
                .authority
                .release_device(
                    &self.owner,
                    &self.session_path,
                    self.device.major,
                    self.device.minor,
                )
                .is_ok();
            let control_ok = self
                .authority
                .release_control(&self.owner, &self.session_path)
                .is_ok();
            self.control_held = false;
            if device_ok && control_ok {
                self.release_settled = true;
            }
        } else {
            self.release_settled = true;
        }
        if let Some(device) = self.device_state.as_mut() {
            device.active = false;
        }
    }

    fn revoke(&mut self, _reason: &str) {
        if self.revoked || self.closed {
            return;
        }
        self.revoked = true;
        self.current_owner_verified = false;
        self.pending_pause = None;
        self.clear_input_shares(true);
        self.release_device_and_control();
    }

    fn isolate(&mut self, _reason: &str) {
        if self.isolated || self.closed {
            return;
        }
        self.isolated = true;
        self.revoked = true;
        self.current_owner_verified = false;
        self.pending_pause = None;
        self.clear_input_shares(true);
        self.release_device_and_control();
        self.device_state = None;
    }
}

fn input_fd_matches(device_major: u32, device_minor: u32, fd: RawFd) -> bool {
    let Ok(stat) = fstat(fd) else {
        return false;
    };
    if !SFlag::from_bits_truncate(stat.st_mode).contains(SFlag::S_IFCHR) {
        return false;
    }
    u32::try_from(nix::sys::stat::major(stat.st_rdev)).ok() == Some(device_major)
        && u32::try_from(nix::sys::stat::minor(stat.st_rdev)).ok() == Some(device_minor)
}

/// Re-read the live logind view of one Session and its Seat. Before control is
/// taken no controller is expected, so `None` leaves the controller unchecked;
/// after TakeControl `allowed_controller` is the caller's own D-Bus unique
/// name, and any other non-absent controller means a new generation must
/// restart from the current authority.
fn prove_registration(
    authority: &dyn LogindAuthority,
    owner: &str,
    session_path: &str,
    seat_path: &str,
    anchor: &AcceptedAnchor,
    plan: &SeatDevicePlan,
    allowed_controller: Option<&str>,
) -> Result<(LogindSession, ActiveSession), ManagedError> {
    let session = authority
        .session_props(owner, session_path)
        .map_err(authority_error)?;
    validate_session(
        &session,
        session_path,
        seat_path,
        anchor,
        plan,
        allowed_controller,
    )?;
    let seat_active = authority
        .seat_active_session(owner, seat_path)
        .map_err(authority_error)?;
    if seat_active.id != session.id || seat_active.path != session.path {
        return Err(ManagedError::SessionFieldMismatch {
            field: "Seat.ActiveSession",
            detail: format!(
                "active session {} / {} is not {} / {}",
                seat_active.id, seat_active.path, session.id, session.path
            ),
        });
    }
    Ok((session, seat_active))
}

impl Drop for ManagedSeatSession {
    fn drop(&mut self) {
        self.close();
    }
}

fn validate_session(
    session: &LogindSession,
    session_path: &str,
    seat_path: &str,
    anchor: &AcceptedAnchor,
    plan: &SeatDevicePlan,
    allowed_controller: Option<&str>,
) -> Result<(), ManagedError> {
    expect_field("Id", session.id.clone(), anchor.session_id.clone())?;
    expect_field("path", session.path.clone(), session_path.to_string())?;
    expect_field("User", session.uid, plan.service_uid)?;
    expect_field("Seat", session.seat.clone(), anchor.system_seat.clone())?;
    expect_field(
        "Seat path",
        session.seat_path.clone(),
        seat_path.to_string(),
    )?;
    expect_field("Class", session.class.clone(), "greeter".to_string())?;
    expect_field("Leader", session.leader, anchor.anchor_pid)?;
    expect_field("Active", session.active, true)?;
    expect_field("VTNr", session.vtnr, plan.vt.unwrap_or(0))?;
    if let (Some(allowed), Some(controller)) = (allowed_controller, &session.controller) {
        if allowed != controller.as_str() {
            return Err(ManagedError::ControlledElsewhere {
                controller: controller.clone(),
            });
        }
    }
    Ok(())
}

/// Console VT evidence source. Production reads `VT_GETSTATE` from the
/// authorized console; tests inject a controlled state.
pub trait ConsoleVt {
    fn active_vt(&self) -> Option<u32>;
}

pub struct LinuxConsoleVt {
    path: PathBuf,
}

impl LinuxConsoleVt {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        LinuxConsoleVt { path: path.into() }
    }
}

#[repr(C)]
struct VtStat {
    v_active: u16,
    v_signal: u16,
    v_state: u16,
}

const VT_GETSTATE: nix::libc::c_ulong = 0x5603;

impl ConsoleVt for LinuxConsoleVt {
    fn active_vt(&self) -> Option<u32> {
        use std::os::unix::fs::OpenOptionsExt;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_NOCTTY | nix::libc::O_CLOEXEC)
            .open(&self.path)
            .ok()?;
        let mut state = VtStat {
            v_active: 0,
            v_signal: 0,
            v_state: 0,
        };
        let result =
            unsafe { nix::libc::ioctl(file.as_raw_fd(), VT_GETSTATE, &mut state as *mut VtStat) };
        if result != 0 {
            return None;
        }
        Some(u32::from(state.v_active))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VtReject {
    NoVtAllocated,
    InvalidVt,
    InactiveSession,
    SessionVtMismatch,
    SeatActiveSessionMismatch,
    ConsoleVtMismatch,
    MissingMasterOrLease,
}

pub fn vt_evidence(
    session: &LogindSession,
    seat_active: &ActiveSession,
    allocated_vt: Option<u32>,
    console: &dyn ConsoleVt,
    live_master_or_lease: bool,
) -> Result<u32, VtReject> {
    let Some(vt) = allocated_vt else {
        return Err(VtReject::NoVtAllocated);
    };
    if vt == 0 {
        return Err(VtReject::InvalidVt);
    }
    if !session.active {
        return Err(VtReject::InactiveSession);
    }
    if session.vtnr != vt {
        return Err(VtReject::SessionVtMismatch);
    }
    if seat_active.id != session.id || seat_active.path != session.path {
        return Err(VtReject::SeatActiveSessionMismatch);
    }
    if console.active_vt() != Some(vt) {
        return Err(VtReject::ConsoleVtMismatch);
    }
    if !live_master_or_lease {
        return Err(VtReject::MissingMasterOrLease);
    }
    Ok(vt)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::anchor::{
        pidfd_open, AnchorRequest, PeerCredentials, StartupRecord, StartupRegistry,
    };
    use crate::logind::TakeDevice;
    use std::collections::HashMap;
    use std::sync::Mutex;
    use std::time::Duration;

    fn device_fd() -> OwnedFd {
        let file = std::fs::File::open("/dev/null").expect("open /dev/null");
        file.into()
    }

    #[derive(Default)]
    struct FakeLogindState {
        owner: Option<String>,
        sessions: HashMap<String, LogindSession>,
        seats: HashMap<String, String>,
        active_sessions: HashMap<String, ActiveSession>,
        calls: Vec<String>,
        force_take_device: Option<OwnedFd>,
        paused_take_device: bool,
        wrong_device_fd: bool,
        lose_control_on_take: bool,
        session_by_pid: Option<String>,
        pause_deadline: Option<Instant>,
        fail_owner_after_take_control: bool,
        device_paths: HashMap<(u32, u32), PathBuf>,
    }

    #[derive(Clone)]
    pub(crate) struct FakeLogind {
        state: Arc<Mutex<FakeLogindState>>,
    }

    impl FakeLogind {
        pub(crate) fn new(owner: &str, session: LogindSession, seat_path: &str) -> Self {
            let mut state = FakeLogindState {
                owner: Some(owner.to_string()),
                ..FakeLogindState::default()
            };
            state
                .seats
                .insert(session.seat.clone(), seat_path.to_string());
            state.active_sessions.insert(
                session.seat.clone(),
                ActiveSession {
                    id: session.id.clone(),
                    path: session.path.clone(),
                },
            );
            state.sessions.insert(session.id.clone(), session);
            FakeLogind {
                state: Arc::new(Mutex::new(state)),
            }
        }

        pub(crate) fn calls(&self) -> Vec<String> {
            self.state.lock().unwrap().calls.clone()
        }

        pub(crate) fn set_device_path(&self, major: u32, minor: u32, path: &str) {
            self.state
                .lock()
                .unwrap()
                .device_paths
                .insert((major, minor), PathBuf::from(path));
        }
    }

    fn logind_err(message: &str) -> LogindError {
        LogindError::Remote(message.to_string())
    }

    impl LogindAuthority for FakeLogind {
        fn current_owner(&self) -> Result<Option<String>, LogindError> {
            let state = self.state.lock().unwrap();
            if state.fail_owner_after_take_control
                && state.calls.iter().any(|call| call == "TakeControl(false)")
            {
                return Err(logind_err("owner lookup failed"));
            }
            Ok(state.owner.clone())
        }

        fn get_session_by_pid(&self, _owner: &str, _pid: u32) -> Result<String, LogindError> {
            let state = self.state.lock().unwrap();
            if let Some(path) = &state.session_by_pid {
                return Ok(path.clone());
            }
            state
                .sessions
                .values()
                .next()
                .map(|session| session.path.clone())
                .ok_or_else(|| logind_err("no session"))
        }

        fn get_session(&self, _owner: &str, session_id: &str) -> Result<String, LogindError> {
            self.state
                .lock()
                .unwrap()
                .sessions
                .get(session_id)
                .map(|session| session.path.clone())
                .ok_or_else(|| logind_err("no session"))
        }

        fn get_seat(&self, _owner: &str, seat_name: &str) -> Result<String, LogindError> {
            self.state
                .lock()
                .unwrap()
                .seats
                .get(seat_name)
                .cloned()
                .ok_or_else(|| logind_err("no seat"))
        }

        fn list_seats(&self, _owner: &str) -> Result<Vec<(String, String)>, LogindError> {
            Ok(self
                .state
                .lock()
                .unwrap()
                .seats
                .iter()
                .map(|(name, path)| (name.clone(), path.clone()))
                .collect())
        }

        fn unique_name(&self) -> Option<String> {
            Some(":1.100".to_string())
        }

        fn session_props(
            &self,
            _owner: &str,
            _session_path: &str,
        ) -> Result<LogindSession, LogindError> {
            self.state
                .lock()
                .unwrap()
                .sessions
                .values()
                .next()
                .cloned()
                .ok_or_else(|| logind_err("no session"))
        }

        fn seat_active_session(
            &self,
            _owner: &str,
            seat_path: &str,
        ) -> Result<ActiveSession, LogindError> {
            let state = self.state.lock().unwrap();
            let seat_name = state
                .seats
                .iter()
                .find(|(_, path)| path.as_str() == seat_path)
                .map(|(name, _)| name.clone())
                .ok_or_else(|| logind_err("no seat"))?;
            state
                .active_sessions
                .get(&seat_name)
                .cloned()
                .ok_or_else(|| logind_err("no active session"))
        }

        fn take_control(
            &self,
            _owner: &str,
            _session_path: &str,
            force: bool,
        ) -> Result<(), LogindError> {
            let mut state = self.state.lock().unwrap();
            state.calls.push(format!("TakeControl({force})"));
            if force {
                return Err(logind_err("forced control refused"));
            }
            if state.lose_control_on_take {
                state.owner = Some(":1.99".to_string());
            }
            Ok(())
        }

        fn release_control(&self, _owner: &str, _session_path: &str) -> Result<(), LogindError> {
            self.state
                .lock()
                .unwrap()
                .calls
                .push("ReleaseControl()".to_string());
            Ok(())
        }

        fn take_device(
            &self,
            _owner: &str,
            _session_path: &str,
            major: u32,
            minor: u32,
        ) -> Result<TakeDevice, LogindError> {
            let mut state = self.state.lock().unwrap();
            state.calls.push(format!("TakeDevice({major},{minor})"));
            let paused = state.paused_take_device;
            let path = state.device_paths.get(&(major, minor)).cloned();
            let fd = if let Some(fd) = state.force_take_device.take() {
                fd
            } else if state.wrong_device_fd {
                let file = std::fs::File::open("/dev/zero").expect("open /dev/zero");
                file.into()
            } else if let Some(path) = path {
                let file = std::fs::File::open(path).expect("open fake device");
                file.into()
            } else {
                device_fd()
            };
            Ok(TakeDevice { fd, paused })
        }

        fn release_device(
            &self,
            _owner: &str,
            _session_path: &str,
            major: u32,
            minor: u32,
        ) -> Result<(), LogindError> {
            self.state
                .lock()
                .unwrap()
                .calls
                .push(format!("ReleaseDevice({major},{minor})"));
            Ok(())
        }

        fn pause_device_complete(
            &self,
            _owner: &str,
            _session_path: &str,
            major: u32,
            minor: u32,
            deadline: Instant,
        ) -> Result<(), LogindError> {
            let mut state = self.state.lock().unwrap();
            state
                .calls
                .push(format!("PauseDeviceComplete({major},{minor})"));
            state.pause_deadline = Some(deadline);
            Ok(())
        }
    }

    struct FixedConsole(Option<u32>);

    impl ConsoleVt for FixedConsole {
        fn active_vt(&self) -> Option<u32> {
            self.0
        }
    }

    pub(crate) fn accepted_anchor(session_id: &str, system_seat: &str, uid: u32) -> AcceptedAnchor {
        let own_pid = std::process::id();
        let mut registry = StartupRegistry::new(None, Duration::from_secs(5));
        registry.record(StartupRecord::new(
            "instance-1".to_string(),
            1,
            1,
            1,
            system_seat.to_string(),
            uid,
            "seatloom".to_string(),
            Some(1),
        ));
        let own_uid = nix::unistd::Uid::effective().as_raw();
        let registration = AnchorRequest::Register {
            startup_instance: "instance-1".to_string(),
            service_generation: 1,
            seat_probe_generation: 1,
            system_seat: system_seat.to_string(),
            uid,
            session_id: session_id.to_string(),
            anchor_pid: own_pid,
            anchor_start_time: crate::proc::process_start_time(own_pid).expect("start time"),
        };
        let peer = PeerCredentials {
            pid: own_pid,
            uid: own_uid,
            gid: 0,
        };
        registry
            .accept(
                &registration,
                &peer,
                Some(pidfd_open(own_pid).expect("pidfd")),
            )
            .expect("accepted anchor")
    }

    pub(crate) fn session_fixture(
        session_id: &str,
        seat: &str,
        seat_path: &str,
        uid: u32,
    ) -> LogindSession {
        LogindSession {
            id: session_id.to_string(),
            path: format!("/org/freedesktop/login1/session/{session_id}"),
            uid,
            seat: seat.to_string(),
            seat_path: seat_path.to_string(),
            class: "greeter".to_string(),
            leader: std::process::id(),
            active: true,
            vtnr: 1,
            state: "active".to_string(),
            session_type: "unspecified".to_string(),
            controller: None,
            scope: format!("session-{session_id}.scope"),
            timestamp_monotonic: 0,
        }
    }

    pub(crate) fn plan() -> SeatDevicePlan {
        SeatDevicePlan {
            service_uid: nix::unistd::Uid::effective().as_raw(),
            card: PathBuf::from("/dev/null"),
            vt: Some(1),
            pause_timeout_ms: 500,
        }
    }

    fn open_session(
        authority: &FakeLogind,
        session_id: &str,
        seat: &str,
        _seat_path: &str,
    ) -> ManagedSeatSession {
        let uid = nix::unistd::Uid::effective().as_raw();
        let anchor = accepted_anchor(session_id, seat, uid);
        ManagedSeatSession::open(Arc::new(authority.clone()), &anchor, &plan())
            .expect("open managed session")
    }

    #[test]
    fn open_requires_proof_then_non_forced_control_before_take_device() {
        let uid = nix::unistd::Uid::effective().as_raw();
        let session = session_fixture("c1", "seat0", "/org/freedesktop/login1/seat/seat0", uid);
        let authority = FakeLogind::new(
            ":1.7",
            session.clone(),
            "/org/freedesktop/login1/seat/seat0",
        );
        let anchor = accepted_anchor("c1", "seat0", uid);
        let opened =
            ManagedSeatSession::open(Arc::new(authority.clone()), &anchor, &plan()).expect("open");
        assert!(opened.is_device_active());
        assert_eq!(opened.device_generation(), 1);
        assert_eq!(
            opened.device_fd(),
            Some(opened.device_state.as_ref().unwrap().fd.as_raw_fd())
        );
        let calls = authority.calls();
        let control = calls
            .iter()
            .position(|c| c == "TakeControl(false)")
            .unwrap();
        let device = calls.iter().position(|c| c == "TakeDevice(1,3)").unwrap();
        assert!(
            control < device,
            "TakeControl(false) must precede TakeDevice: {calls:?}"
        );
        assert!(!calls.iter().any(|c| c == "TakeControl(true)"));

        // A foreign controller is refused after the TakeControl receipt: the
        // post-TakeControl re-proof catches it and TakeDevice is never reached.
        let mut controller = session.clone();
        controller.controller = Some(":1.99".to_string());
        let authority = FakeLogind::new(":1.7", controller, "/org/freedesktop/login1/seat/seat0");
        assert!(matches!(
            ManagedSeatSession::open(Arc::new(authority.clone()), &anchor, &plan()),
            Err(ManagedError::ControlledElsewhere { .. })
        ));
        assert!(!authority
            .calls()
            .iter()
            .any(|c| c.starts_with("TakeDevice")));

        // Inactive session, uid mismatch and seat mismatch are all refused
        // before any TakeControl call.
        let mut inactive = session.clone();
        inactive.active = false;
        let authority = FakeLogind::new(":1.7", inactive, "/org/freedesktop/login1/seat/seat0");
        assert!(ManagedSeatSession::open(Arc::new(authority.clone()), &anchor, &plan()).is_err());
        assert!(!authority
            .calls()
            .iter()
            .any(|c| c.starts_with("TakeControl")));

        let mut wrong_uid = session.clone();
        wrong_uid.uid = 1234;
        let authority = FakeLogind::new(":1.7", wrong_uid, "/org/freedesktop/login1/seat/seat0");
        assert!(ManagedSeatSession::open(Arc::new(authority.clone()), &anchor, &plan()).is_err());
        assert!(!authority
            .calls()
            .iter()
            .any(|c| c.starts_with("TakeControl")));

        let mut wrong_seat = session.clone();
        wrong_seat.seat = "seat9".to_string();
        let authority = FakeLogind::new(":1.7", wrong_seat, "/org/freedesktop/login1/seat/seat0");
        assert!(ManagedSeatSession::open(Arc::new(authority.clone()), &anchor, &plan()).is_err());
        assert!(!authority
            .calls()
            .iter()
            .any(|c| c.starts_with("TakeControl")));
    }

    #[test]
    fn configured_seat_must_be_listed_by_the_current_authority() {
        let uid = nix::unistd::Uid::effective().as_raw();
        let session = session_fixture("c1", "seat0", "/org/freedesktop/login1/seat/seat0", uid);
        let authority = FakeLogind::new(":1.7", session, "/org/freedesktop/login1/seat/seat0");
        authority.state.lock().unwrap().seats.remove("seat0");
        let anchor = accepted_anchor("c1", "seat0", uid);
        assert!(matches!(
            ManagedSeatSession::open(Arc::new(authority.clone()), &anchor, &plan()),
            Err(ManagedError::SessionFieldMismatch {
                field: "ListSeats",
                ..
            })
        ));
        assert!(!authority
            .calls()
            .iter()
            .any(|c| c.starts_with("TakeControl")));
    }

    #[test]
    fn authority_loss_after_take_control_never_takes_the_device() {
        let uid = nix::unistd::Uid::effective().as_raw();
        let session = session_fixture("c1", "seat0", "/org/freedesktop/login1/seat/seat0", uid);
        let authority = FakeLogind::new(":1.7", session, "/org/freedesktop/login1/seat/seat0");
        authority.state.lock().unwrap().lose_control_on_take = true;
        let anchor = accepted_anchor("c1", "seat0", uid);
        assert!(ManagedSeatSession::open(Arc::new(authority.clone()), &anchor, &plan()).is_err());
        let calls = authority.calls();
        assert!(calls.iter().any(|c| c == "TakeControl(false)"), "{calls:?}");
        assert!(
            !calls.iter().any(|c| c.starts_with("TakeDevice")),
            "{calls:?}"
        );
    }

    #[test]
    fn foreign_controller_after_take_control_never_takes_the_device() {
        let uid = nix::unistd::Uid::effective().as_raw();
        let mut session = session_fixture("c1", "seat0", "/org/freedesktop/login1/seat/seat0", uid);
        session.controller = Some(":1.99".to_string());
        let authority = FakeLogind::new(":1.7", session, "/org/freedesktop/login1/seat/seat0");
        let anchor = accepted_anchor("c1", "seat0", uid);
        assert!(matches!(
            ManagedSeatSession::open(Arc::new(authority.clone()), &anchor, &plan()),
            Err(ManagedError::ControlledElsewhere { .. })
        ));
        let calls = authority.calls();
        assert!(calls.iter().any(|c| c == "TakeControl(false)"), "{calls:?}");
        assert!(
            !calls.iter().any(|c| c.starts_with("TakeDevice")),
            "{calls:?}"
        );
    }

    #[test]
    fn our_own_controller_after_take_control_still_allows_the_device() {
        let uid = nix::unistd::Uid::effective().as_raw();
        let mut session = session_fixture("c1", "seat0", "/org/freedesktop/login1/seat/seat0", uid);
        session.controller = Some(":1.100".to_string());
        let authority = FakeLogind::new(":1.7", session, "/org/freedesktop/login1/seat/seat0");
        let anchor = accepted_anchor("c1", "seat0", uid);
        assert!(ManagedSeatSession::open(Arc::new(authority.clone()), &anchor, &plan()).is_ok());
        assert!(authority
            .calls()
            .iter()
            .any(|c| c.starts_with("TakeDevice")));
    }

    #[test]
    fn seat_active_session_must_match_and_another_controller_is_refused() {
        let uid = nix::unistd::Uid::effective().as_raw();
        let session = session_fixture("c1", "seat0", "/org/freedesktop/login1/seat/seat0", uid);
        let authority = FakeLogind::new(":1.7", session, "/org/freedesktop/login1/seat/seat0");
        authority.state.lock().unwrap().active_sessions.insert(
            "seat0".to_string(),
            ActiveSession {
                id: "other".to_string(),
                path: "/org/freedesktop/login1/session/other".to_string(),
            },
        );
        let anchor = accepted_anchor("c1", "seat0", uid);
        assert!(matches!(
            ManagedSeatSession::open(Arc::new(authority.clone()), &anchor, &plan()),
            Err(ManagedError::SessionFieldMismatch {
                field: "Seat.ActiveSession",
                ..
            })
        ));
        assert!(authority.calls().is_empty());
    }

    #[test]
    fn wrong_take_device_fd_is_refused_and_control_released() {
        let uid = nix::unistd::Uid::effective().as_raw();
        let session = session_fixture("c1", "seat0", "/org/freedesktop/login1/seat/seat0", uid);
        let authority = FakeLogind::new(":1.7", session, "/org/freedesktop/login1/seat/seat0");
        authority.state.lock().unwrap().wrong_device_fd = true;
        let anchor = accepted_anchor("c1", "seat0", uid);
        assert!(matches!(
            ManagedSeatSession::open(Arc::new(authority.clone()), &anchor, &plan()),
            Err(ManagedError::DeviceMismatch)
        ));
        let calls = authority.calls();
        assert!(calls.iter().any(|c| c == "ReleaseDevice(1,3)"), "{calls:?}");
        assert!(calls.iter().any(|c| c == "ReleaseControl()"), "{calls:?}");
    }

    #[test]
    fn cooperative_pause_requires_a_single_proved_completion() {
        let uid = nix::unistd::Uid::effective().as_raw();
        let session = session_fixture("c1", "seat0", "/org/freedesktop/login1/seat/seat0", uid);
        let authority = FakeLogind::new(":1.7", session, "/org/freedesktop/login1/seat/seat0");
        let mut opened = open_session(
            &authority,
            "c1",
            "seat0",
            "/org/freedesktop/login1/seat/seat0",
        );

        // Foreign sender, foreign session and foreign device are ignored.
        for event in [
            LogindEvent::PauseDevice {
                sender: Some(":1.99".to_string()),
                session_id: "c1".to_string(),
                session_path: "/org/freedesktop/login1/session/c1".to_string(),
                major: 1,
                minor: 3,
                kind: PauseKind::Pause,
                received_at: Instant::now(),
            },
            LogindEvent::PauseDevice {
                sender: Some(":1.7".to_string()),
                session_id: "other".to_string(),
                session_path: "/org/freedesktop/login1/session/other".to_string(),
                major: 1,
                minor: 3,
                kind: PauseKind::Pause,
                received_at: Instant::now(),
            },
            LogindEvent::PauseDevice {
                sender: Some(":1.7".to_string()),
                session_id: "c1".to_string(),
                session_path: "/org/freedesktop/login1/session/c1".to_string(),
                major: 226,
                minor: 0,
                kind: PauseKind::Pause,
                received_at: Instant::now(),
            },
        ] {
            assert!(matches!(opened.ingest(event), ManagedEvent::Ignored(_)));
        }
        assert!(opened.is_device_active());

        let pause = LogindEvent::PauseDevice {
            sender: Some(":1.7".to_string()),
            session_id: "c1".to_string(),
            session_path: "/org/freedesktop/login1/session/c1".to_string(),
            major: 1,
            minor: 3,
            kind: PauseKind::Pause,
            received_at: Instant::now(),
        };
        assert!(matches!(
            opened.ingest(LogindEvent::PauseDevice {
                sender: Some(":1.7".to_string()),
                session_id: "c1".to_string(),
                session_path: "/org/freedesktop/login1/session/c1".to_string(),
                major: 1,
                minor: 3,
                kind: PauseKind::Pause,
                received_at: Instant::now(),
            }),
            ManagedEvent::CooperativePause {
                major: 1,
                minor: 3,
                generation: 1,
                ..
            }
        ));
        assert!(
            !opened.is_device_active(),
            "pause must close the gate immediately"
        );
        // Duplicate pause before completion never produces a second obligation.
        assert_eq!(
            opened.ingest(pause),
            ManagedEvent::Ignored(StaleReason::Duplicate)
        );
        assert_eq!(
            opened.complete_cooperative_pause(true),
            PauseCompletion::Completed
        );
        assert_eq!(
            opened.complete_cooperative_pause(true),
            PauseCompletion::AlreadyAnswered
        );
        assert_eq!(
            authority
                .calls()
                .iter()
                .filter(|call| *call == "PauseDeviceComplete(1,3)")
                .count(),
            1
        );
        // The first resume completes the pending pause and advances the
        // generation; a duplicate late resume is rejected.
        let file = std::fs::File::open("/dev/null").unwrap();
        let fd: OwnedFd = file.into();
        assert!(matches!(
            opened.ingest(LogindEvent::ResumeDevice {
                sender: Some(":1.7".to_string()),
                session_id: "c1".to_string(),
                session_path: "/org/freedesktop/login1/session/c1".to_string(),
                major: 1,
                minor: 3,
                fd: Some(fd),
                paused: false,
            }),
            ManagedEvent::ResumeCandidate { generation: 2, .. }
        ));
        let file = std::fs::File::open("/dev/null").unwrap();
        let fd: OwnedFd = file.into();
        assert_eq!(
            opened.ingest(LogindEvent::ResumeDevice {
                sender: Some(":1.7".to_string()),
                session_id: "c1".to_string(),
                session_path: "/org/freedesktop/login1/session/c1".to_string(),
                major: 1,
                minor: 3,
                fd: Some(fd),
                paused: false,
            }),
            ManagedEvent::Ignored(StaleReason::NotPending)
        );
    }

    #[test]
    fn unproven_cooperative_pause_isolates_and_answers_the_platform_once() {
        let uid = nix::unistd::Uid::effective().as_raw();
        let session = session_fixture("c1", "seat0", "/org/freedesktop/login1/seat/seat0", uid);
        let authority = FakeLogind::new(":1.7", session, "/org/freedesktop/login1/seat/seat0");
        let mut opened = open_session(
            &authority,
            "c1",
            "seat0",
            "/org/freedesktop/login1/seat/seat0",
        );
        let pause = LogindEvent::PauseDevice {
            sender: Some(":1.7".to_string()),
            session_id: "c1".to_string(),
            session_path: "/org/freedesktop/login1/session/c1".to_string(),
            major: 1,
            minor: 3,
            kind: PauseKind::Pause,
            received_at: Instant::now(),
        };
        assert!(matches!(
            opened.ingest(pause),
            ManagedEvent::CooperativePause { .. }
        ));
        assert_eq!(
            opened.complete_cooperative_pause(false),
            PauseCompletion::Isolated
        );
        assert!(opened.is_isolated());
        // C-R6: an unproven pause is isolated first and the device is still
        // returned to the platform exactly once within the original deadline.
        assert_eq!(
            authority
                .calls()
                .iter()
                .filter(|call| *call == "PauseDeviceComplete(1,3)")
                .count(),
            1
        );
        assert!(authority
            .calls()
            .iter()
            .any(|call| call == "ReleaseDevice(1,3)"));
        // Isolated old generation cannot be reopened by a late ResumeDevice.
        let file = std::fs::File::open("/dev/null").unwrap();
        let fd: OwnedFd = file.into();
        assert_eq!(
            opened.ingest(LogindEvent::ResumeDevice {
                sender: Some(":1.7".to_string()),
                session_id: "c1".to_string(),
                session_path: "/org/freedesktop/login1/session/c1".to_string(),
                major: 1,
                minor: 3,
                fd: Some(fd),
                paused: false,
            }),
            ManagedEvent::Ignored(StaleReason::Isolated)
        );
        assert!(!opened.is_device_active());
    }

    #[test]
    fn proof_after_the_original_deadline_is_not_reported_as_a_stop() {
        let uid = nix::unistd::Uid::effective().as_raw();
        let session = session_fixture("c1", "seat0", "/org/freedesktop/login1/seat/seat0", uid);
        let authority = FakeLogind::new(":1.7", session, "/org/freedesktop/login1/seat/seat0");
        let mut opened = open_session(
            &authority,
            "c1",
            "seat0",
            "/org/freedesktop/login1/seat/seat0",
        );
        let pause = LogindEvent::PauseDevice {
            sender: Some(":1.7".to_string()),
            session_id: "c1".to_string(),
            session_path: "/org/freedesktop/login1/session/c1".to_string(),
            major: 1,
            minor: 3,
            kind: PauseKind::Pause,
            received_at: Instant::now() - Duration::from_millis(600),
        };
        assert!(matches!(
            opened.ingest(pause),
            ManagedEvent::CooperativePause { .. }
        ));
        // The signal's 500 ms budget has already elapsed at the boundary, so
        // a late proof must not be reported as a timely stop-scan proof.
        assert_eq!(
            opened.complete_cooperative_pause(true),
            PauseCompletion::Isolated
        );
        assert!(opened.is_isolated());
        assert_eq!(
            authority
                .calls()
                .iter()
                .filter(|call| *call == "PauseDeviceComplete(1,3)")
                .count(),
            1
        );
    }

    #[test]
    fn proven_pause_then_resume_advances_the_device_generation() {
        let uid = nix::unistd::Uid::effective().as_raw();
        let session = session_fixture("c1", "seat0", "/org/freedesktop/login1/seat/seat0", uid);
        let authority = FakeLogind::new(":1.7", session, "/org/freedesktop/login1/seat/seat0");
        let mut opened = open_session(
            &authority,
            "c1",
            "seat0",
            "/org/freedesktop/login1/seat/seat0",
        );
        let pause = LogindEvent::PauseDevice {
            sender: Some(":1.7".to_string()),
            session_id: "c1".to_string(),
            session_path: "/org/freedesktop/login1/session/c1".to_string(),
            major: 1,
            minor: 3,
            kind: PauseKind::Pause,
            received_at: Instant::now(),
        };
        assert!(matches!(
            opened.ingest(pause),
            ManagedEvent::CooperativePause { .. }
        ));
        assert_eq!(
            opened.complete_cooperative_pause(true),
            PauseCompletion::Completed
        );
        let file = std::fs::File::open("/dev/null").unwrap();
        let fd: OwnedFd = file.into();
        let resumed = opened.ingest(LogindEvent::ResumeDevice {
            sender: Some(":1.7".to_string()),
            session_id: "c1".to_string(),
            session_path: "/org/freedesktop/login1/session/c1".to_string(),
            major: 1,
            minor: 3,
            fd: Some(fd),
            paused: false,
        });
        assert_eq!(
            resumed,
            ManagedEvent::ResumeCandidate {
                major: 1,
                minor: 3,
                generation: 2
            }
        );
        assert_eq!(opened.device_generation(), 2);
        assert!(opened.is_device_active());
        // An old-generation duplicate pause is still answered at most once per
        // generation, and the new generation starts clean.
        let pause2 = LogindEvent::PauseDevice {
            sender: Some(":1.7".to_string()),
            session_id: "c1".to_string(),
            session_path: "/org/freedesktop/login1/session/c1".to_string(),
            major: 1,
            minor: 3,
            kind: PauseKind::Pause,
            received_at: Instant::now(),
        };
        assert!(matches!(
            opened.ingest(pause2),
            ManagedEvent::CooperativePause { generation: 2, .. }
        ));
        assert_eq!(
            opened.complete_cooperative_pause(true),
            PauseCompletion::Completed
        );
        assert_eq!(
            authority
                .calls()
                .iter()
                .filter(|call| *call == "PauseDeviceComplete(1,3)")
                .count(),
            2
        );
    }

    #[test]
    fn forced_pause_gone_and_revocation_seal_and_release() {
        let uid = nix::unistd::Uid::effective().as_raw();
        let session = session_fixture("c1", "seat0", "/org/freedesktop/login1/seat/seat0", uid);
        let authority = FakeLogind::new(
            ":1.7",
            session.clone(),
            "/org/freedesktop/login1/seat/seat0",
        );
        let mut opened = open_session(
            &authority,
            "c1",
            "seat0",
            "/org/freedesktop/login1/seat/seat0",
        );
        assert!(matches!(
            opened.ingest(LogindEvent::PauseDevice {
                sender: Some(":1.7".to_string()),
                session_id: "c1".to_string(),
                session_path: "/org/freedesktop/login1/session/c1".to_string(),
                major: 1,
                minor: 3,
                kind: PauseKind::Force,
                received_at: Instant::now(),
            }),
            ManagedEvent::ForcedPause {
                kind: PauseKind::Force,
                ..
            }
        ));
        assert!(opened.is_isolated());
        assert!(!opened.is_device_active());
        assert!(authority
            .calls()
            .iter()
            .any(|call| call == "ReleaseDevice(1,3)"));
        assert!(!authority
            .calls()
            .iter()
            .any(|call| call.starts_with("PauseDeviceComplete")));

        let authority = FakeLogind::new(
            ":1.7",
            session.clone(),
            "/org/freedesktop/login1/seat/seat0",
        );
        let mut opened = open_session(
            &authority,
            "c1",
            "seat0",
            "/org/freedesktop/login1/seat/seat0",
        );
        assert!(matches!(
            opened.ingest(LogindEvent::SessionChanged {
                sender: Some(":1.7".to_string()),
                session_path: "/org/freedesktop/login1/session/c1".to_string(),
                active: Some(false),
                seat: None,
            }),
            ManagedEvent::SessionRevoked("inactive")
        ));
        assert!(opened.is_revoked());
        assert!(!opened.is_device_active());
        assert!(authority
            .calls()
            .iter()
            .any(|call| call == "ReleaseControl()"));

        let authority = FakeLogind::new(
            ":1.7",
            session.clone(),
            "/org/freedesktop/login1/seat/seat0",
        );
        let mut opened = open_session(
            &authority,
            "c1",
            "seat0",
            "/org/freedesktop/login1/seat/seat0",
        );
        assert!(matches!(
            opened.ingest(LogindEvent::SeatChanged {
                sender: Some(":1.7".to_string()),
                seat_path: "/org/freedesktop/login1/seat/seat0".to_string(),
                active_session: Some(ActiveSession {
                    id: "other".to_string(),
                    path: "/org/freedesktop/login1/session/other".to_string(),
                }),
            }),
            ManagedEvent::SessionRevoked("seat_active_changed")
        ));
        assert!(opened.is_revoked());

        let authority = FakeLogind::new(":1.7", session, "/org/freedesktop/login1/seat/seat0");
        let mut opened = open_session(
            &authority,
            "c1",
            "seat0",
            "/org/freedesktop/login1/seat/seat0",
        );
        assert!(matches!(
            opened.ingest(LogindEvent::OwnerChanged {
                new_owner: Some(":1.8".to_string()),
                old_owner: Some(":1.7".to_string()),
            }),
            ManagedEvent::OwnerChanged { new_owner: Some(ref owner) } if owner == ":1.8"
        ));
        assert!(opened.is_revoked());
        assert!(!opened.is_device_active());
    }

    #[test]
    fn vt_requires_every_live_evidence_item() {
        let session = session_fixture("c1", "seat0", "/org/freedesktop/login1/seat/seat0", 984);
        let active = ActiveSession {
            id: session.id.clone(),
            path: session.path.clone(),
        };
        let console = FixedConsole(Some(1));
        assert_eq!(
            vt_evidence(&session, &active, None, &console, true),
            Err(VtReject::NoVtAllocated)
        );
        assert_eq!(
            vt_evidence(&session, &active, Some(0), &console, true),
            Err(VtReject::InvalidVt)
        );
        let mut inactive = session.clone();
        inactive.active = false;
        assert_eq!(
            vt_evidence(&inactive, &active, Some(1), &console, true),
            Err(VtReject::InactiveSession)
        );
        let mut wrong_vt = session.clone();
        wrong_vt.vtnr = 2;
        assert_eq!(
            vt_evidence(&wrong_vt, &active, Some(1), &console, true),
            Err(VtReject::SessionVtMismatch)
        );
        let other_active = ActiveSession {
            id: "other".to_string(),
            path: "/org/freedesktop/login1/session/other".to_string(),
        };
        assert_eq!(
            vt_evidence(&session, &other_active, Some(1), &console, true),
            Err(VtReject::SeatActiveSessionMismatch)
        );
        assert_eq!(
            vt_evidence(&session, &active, Some(1), &FixedConsole(Some(2)), true),
            Err(VtReject::ConsoleVtMismatch)
        );
        assert_eq!(
            vt_evidence(&session, &active, Some(1), &console, false),
            Err(VtReject::MissingMasterOrLease)
        );
        assert_eq!(
            vt_evidence(&session, &active, Some(1), &console, true),
            Ok(1)
        );
    }

    #[test]
    fn two_seats_keep_independent_sessions_and_one_failure_never_touches_the_other() {
        let uid = nix::unistd::Uid::effective().as_raw();
        let session_a = session_fixture("c1", "seat0", "/org/freedesktop/login1/seat/seat0", uid);
        let session_b = session_fixture("c2", "seat1", "/org/freedesktop/login1/seat/seat1", uid);
        let authority_a = FakeLogind::new(":1.7", session_a, "/org/freedesktop/login1/seat/seat0");
        let authority_b = FakeLogind::new(":1.8", session_b, "/org/freedesktop/login1/seat/seat1");
        let mut a = open_session(
            &authority_a,
            "c1",
            "seat0",
            "/org/freedesktop/login1/seat/seat0",
        );
        let mut b = open_session(
            &authority_b,
            "c2",
            "seat1",
            "/org/freedesktop/login1/seat/seat1",
        );
        assert!(a.is_device_active());
        assert!(b.is_device_active());
        authority_a.set_device_path(1, 5, "/dev/zero");
        authority_b.set_device_path(1, 5, "/dev/zero");
        let _ = a
            .take_input_device(Path::new("/dev/zero"))
            .expect("seat A input share");
        let _ = b
            .take_input_device(Path::new("/dev/zero"))
            .expect("seat B input share");
        assert!(a.input_shares_live());
        assert!(b.input_shares_live());
        assert!(matches!(
            a.ingest(LogindEvent::PauseDevice {
                sender: Some(":1.7".to_string()),
                session_id: "c1".to_string(),
                session_path: "/org/freedesktop/login1/session/c1".to_string(),
                major: 1,
                minor: 3,
                kind: PauseKind::Force,
                received_at: Instant::now(),
            }),
            ManagedEvent::ForcedPause { .. }
        ));
        assert!(a.is_isolated());
        assert!(!a.input_shares_live());
        assert!(
            b.input_shares_live(),
            "seat B input share must stay live when seat A is revoked"
        );
        assert!(
            b.is_device_active(),
            "seat B must stay active when seat A is revoked"
        );
        assert!(!authority_b.calls().iter().any(|c| c == "ReleaseControl()"));
        assert!(!authority_b
            .calls()
            .iter()
            .any(|c| c == "ReleaseDevice(1,5)" || c == "PauseDeviceComplete(1,5)"));
    }

    #[test]
    fn same_gpu_with_different_connector_lists_stays_one_control_domain() {
        let one = DeviceNode {
            major: 226,
            minor: 0,
            rdev: 1,
            gpu_parent: Some(PathBuf::from("/sys/devices/pci0000:00/0000:00:02.0")),
            connectors: vec!["card0-HDMI-A-1".to_string()],
        };
        let two = DeviceNode {
            major: 226,
            minor: 1,
            rdev: 2,
            gpu_parent: Some(PathBuf::from("/sys/devices/pci0000:00/0000:00:02.0")),
            connectors: vec!["card0-DP-1".to_string(), "card0-eDP-1".to_string()],
        };
        assert_eq!(one.control_domain(), two.control_domain());
        let other_gpu = DeviceNode {
            major: 226,
            minor: 2,
            rdev: 3,
            gpu_parent: Some(PathBuf::from("/sys/devices/pci0000:00/0000:00:03.0")),
            connectors: vec!["card1-HDMI-A-1".to_string()],
        };
        assert_ne!(one.control_domain(), other_gpu.control_domain());
        let unknown_one = DeviceNode {
            gpu_parent: None,
            rdev: 7,
            ..one.clone()
        };
        let unknown_two = DeviceNode {
            gpu_parent: None,
            rdev: 8,
            ..one
        };
        assert_ne!(unknown_one.control_domain(), unknown_two.control_domain());
    }

    #[test]
    fn seat_removed_and_stream_end_revoke_the_session() {
        let uid = nix::unistd::Uid::effective().as_raw();
        let session = session_fixture("c1", "seat0", "/org/freedesktop/login1/seat/seat0", uid);
        let authority = FakeLogind::new(":1.7", session, "/org/freedesktop/login1/seat/seat0");
        let mut opened = open_session(
            &authority,
            "c1",
            "seat0",
            "/org/freedesktop/login1/seat/seat0",
        );
        assert!(matches!(
            opened.ingest(LogindEvent::SeatRemoved {
                sender: Some(":1.7".to_string()),
                manager_path: "/org/freedesktop/login1".to_string(),
                seat_path: "/org/freedesktop/login1/seat/seat0".to_string(),
                seat_name: "seat9".to_string(),
            }),
            ManagedEvent::Ignored(StaleReason::ForeignSession)
        ));
        assert!(opened.is_device_active());
        assert!(matches!(
            opened.ingest(LogindEvent::SeatRemoved {
                sender: Some(":1.7".to_string()),
                manager_path: "/org/freedesktop/login1".to_string(),
                seat_path: "/org/freedesktop/login1/seat/seat0".to_string(),
                seat_name: "seat0".to_string(),
            }),
            ManagedEvent::SessionRevoked("seat_removed")
        ));
        assert!(!opened.is_device_active());
        assert!(authority.calls().iter().any(|c| c == "ReleaseControl()"));

        let authority = FakeLogind::new(
            ":1.7",
            session_fixture("c2", "seat0", "/org/freedesktop/login1/seat/seat0", uid),
            "/org/freedesktop/login1/seat/seat0",
        );
        let mut opened = open_session(
            &authority,
            "c2",
            "seat0",
            "/org/freedesktop/login1/seat/seat0",
        );
        assert!(matches!(
            opened.ingest(LogindEvent::StreamEnded),
            ManagedEvent::SessionRevoked("stream_ended")
        ));
        assert!(!opened.is_device_active());
    }

    #[test]
    fn live_master_check_requires_the_current_verified_fd() {
        let uid = nix::unistd::Uid::effective().as_raw();
        let session = session_fixture("c1", "seat0", "/org/freedesktop/login1/seat/seat0", uid);
        let authority = FakeLogind::new(":1.7", session, "/org/freedesktop/login1/seat/seat0");
        let opened = open_session(
            &authority,
            "c1",
            "seat0",
            "/org/freedesktop/login1/seat/seat0",
        );
        // /dev/null is not a DRM device, so master was never claimed: VT must
        // stay refused until the live fd actually holds master.
        assert!(!opened.has_live_master());
    }

    #[test]
    fn open_reports_each_refusal_before_taking_control() {
        let uid = nix::unistd::Uid::effective().as_raw();
        let session = session_fixture("c1", "seat0", "/org/freedesktop/login1/seat/seat0", uid);

        let authority = FakeLogind::new(
            ":1.7",
            session.clone(),
            "/org/freedesktop/login1/seat/seat0",
        );
        let mut dead = accepted_anchor("c1", "seat0", uid);
        dead.anchor_start_time = dead.anchor_start_time.wrapping_add(1);
        let error = ManagedSeatSession::open(Arc::new(authority.clone()), &dead, &plan())
            .err()
            .expect("a dead anchor must be refused");
        assert_eq!(error, ManagedError::AnchorDead);
        assert!(authority.calls().is_empty());

        let authority = FakeLogind::new(
            ":1.7",
            session.clone(),
            "/org/freedesktop/login1/seat/seat0",
        );
        authority.state.lock().unwrap().owner = None;
        let anchor = accepted_anchor("c1", "seat0", uid);
        let error = ManagedSeatSession::open(Arc::new(authority.clone()), &anchor, &plan())
            .err()
            .expect("a missing logind owner must be refused");
        assert_eq!(error, ManagedError::NoOwner);
        assert!(!authority
            .calls()
            .iter()
            .any(|call| call.starts_with("TakeControl")));

        let authority = FakeLogind::new(":1.7", session, "/org/freedesktop/login1/seat/seat0");
        authority.state.lock().unwrap().session_by_pid =
            Some("/org/freedesktop/login1/session/other".to_string());
        let error = ManagedSeatSession::open(Arc::new(authority.clone()), &anchor, &plan())
            .err()
            .expect("a pid/session mismatch must be refused");
        assert_eq!(error, ManagedError::AnchorSessionMismatch);
        assert!(!authority
            .calls()
            .iter()
            .any(|call| call.starts_with("TakeControl")));

        let authority = FakeLogind::new(
            ":1.7",
            session_fixture("c1", "seat0", "/org/freedesktop/login1/seat/seat0", uid),
            "/org/freedesktop/login1/seat/seat0",
        );
        let bad_plan = SeatDevicePlan {
            card: PathBuf::from("/proc/self/exe"),
            ..plan()
        };
        let error = ManagedSeatSession::open(Arc::new(authority.clone()), &anchor, &bad_plan)
            .err()
            .expect("a non-character card must be refused");
        assert!(
            matches!(error, ManagedError::InvalidDevice { .. }),
            "{error:?}"
        );
        assert!(authority.calls().is_empty());
    }

    #[test]
    fn device_node_identifies_the_real_fd_and_refuses_non_devices() {
        let null = DeviceNode::from_card_path(Path::new("/dev/null")).expect("null node");
        assert_eq!(null.major, 1);
        assert_eq!(null.minor, 3);
        assert_eq!(null.rdev, nix::sys::stat::makedev(1, 3));
        assert_eq!(
            DeviceNode::from_rdev(nix::sys::stat::makedev(1, 3)).expect("rdev node"),
            null
        );
        let null_file = std::fs::File::open("/dev/null").expect("open null");
        assert!(null.matches_fd(null_file.as_raw_fd()));
        let zero_file = std::fs::File::open("/dev/zero").expect("open zero");
        assert!(!null.matches_fd(zero_file.as_raw_fd()));
        assert!(matches!(
            DeviceNode::from_card_path(Path::new("/proc/self/exe")),
            Err(ManagedError::InvalidDevice { .. })
        ));
        assert!(matches!(
            DeviceNode::from_card_path(Path::new("/dev/seatloom-missing-device")),
            Err(ManagedError::InvalidDevice { .. })
        ));
    }

    #[test]
    fn paused_take_device_lease_is_refused_and_control_released() {
        let uid = nix::unistd::Uid::effective().as_raw();
        let session = session_fixture("c1", "seat0", "/org/freedesktop/login1/seat/seat0", uid);
        let authority = FakeLogind::new(":1.7", session, "/org/freedesktop/login1/seat/seat0");
        authority.state.lock().unwrap().paused_take_device = true;
        let anchor = accepted_anchor("c1", "seat0", uid);
        let error = ManagedSeatSession::open(Arc::new(authority.clone()), &anchor, &plan())
            .err()
            .expect("a paused device lease must be refused");
        assert_eq!(error, ManagedError::InactiveDevice);
        let calls = authority.calls();
        assert!(
            calls.iter().any(|call| call == "ReleaseDevice(1,3)"),
            "{calls:?}"
        );
        assert!(
            calls.iter().any(|call| call == "ReleaseControl()"),
            "{calls:?}"
        );
        assert!(
            !calls
                .iter()
                .any(|call| call.starts_with("PauseDeviceComplete")),
            "{calls:?}"
        );
    }

    #[test]
    fn post_control_owner_failure_releases_control_without_take_device() {
        let uid = nix::unistd::Uid::effective().as_raw();
        let session = session_fixture("c1", "seat0", "/org/freedesktop/login1/seat/seat0", uid);
        let authority = FakeLogind::new(":1.7", session, "/org/freedesktop/login1/seat/seat0");
        authority
            .state
            .lock()
            .unwrap()
            .fail_owner_after_take_control = true;
        let anchor = accepted_anchor("c1", "seat0", uid);
        let error = ManagedSeatSession::open(Arc::new(authority.clone()), &anchor, &plan())
            .err()
            .expect("a post-control owner lookup failure must refuse the session");
        assert!(matches!(error, ManagedError::Authority(_)), "{error:?}");
        let calls = authority.calls();
        assert!(
            calls.iter().any(|call| call == "TakeControl(false)"),
            "{calls:?}"
        );
        assert!(
            calls.iter().any(|call| call == "ReleaseControl()"),
            "{calls:?}"
        );
        assert!(
            !calls.iter().any(|call| call.starts_with("TakeDevice")),
            "{calls:?}"
        );
    }

    #[test]
    fn drm_master_verification_refuses_fds_without_master() {
        let file = std::fs::File::open("/dev/null").expect("open null");
        assert_eq!(verify_drm_master(file.as_raw_fd(), 1), Ok(false));
        assert_eq!(
            verify_drm_master(file.as_raw_fd(), DRM_MAJOR),
            Err(ManagedError::NotMaster)
        );
    }

    #[test]
    fn drm_master_probe_sends_auth_magic_and_accepts_only_the_master_errno() {
        let mut requests = Vec::new();
        let master = probe_drm_master(DRM_MAJOR, |request| {
            requests.push(request);
            Err(nix::errno::Errno::EINVAL)
        });
        assert_eq!(requests, vec![0x40046411]);
        assert_eq!(master, Ok(true));

        assert_eq!(
            probe_drm_master(DRM_MAJOR, |_| Err(nix::errno::Errno::EACCES)),
            Err(ManagedError::NotMaster)
        );
        for errno in [
            nix::errno::Errno::EBADF,
            nix::errno::Errno::ENOTTY,
            nix::errno::Errno::EINTR,
        ] {
            assert_eq!(
                probe_drm_master(DRM_MAJOR, |_| Err(errno)),
                Err(ManagedError::NotMaster),
                "{errno:?}"
            );
        }
        assert_eq!(
            probe_drm_master(1, |_| panic!("non-DRM devices must not be probed")),
            Ok(false)
        );
    }

    #[test]
    fn gone_pause_never_completes_and_absent_pause_reports_not_pending() {
        let uid = nix::unistd::Uid::effective().as_raw();
        let session = session_fixture("c1", "seat0", "/org/freedesktop/login1/seat/seat0", uid);
        let authority = FakeLogind::new(":1.7", session, "/org/freedesktop/login1/seat/seat0");
        let mut opened = open_session(
            &authority,
            "c1",
            "seat0",
            "/org/freedesktop/login1/seat/seat0",
        );
        assert_eq!(
            opened.complete_cooperative_pause(true),
            PauseCompletion::NotPending
        );
        assert!(matches!(
            opened.ingest(LogindEvent::PauseDevice {
                sender: Some(":1.7".to_string()),
                session_id: "c1".to_string(),
                session_path: "/org/freedesktop/login1/session/c1".to_string(),
                major: 1,
                minor: 3,
                kind: PauseKind::Gone,
                received_at: Instant::now(),
            }),
            ManagedEvent::ForcedPause {
                kind: PauseKind::Gone,
                ..
            }
        ));
        assert!(opened.is_isolated());
        assert!(opened.is_revoked());
        assert!(!opened.is_device_active());
        assert!(!authority
            .calls()
            .iter()
            .any(|call| call.starts_with("PauseDeviceComplete")));
    }

    #[test]
    fn cooperative_pause_completion_keeps_the_received_deadline() {
        let uid = nix::unistd::Uid::effective().as_raw();
        let session = session_fixture("c1", "seat0", "/org/freedesktop/login1/seat/seat0", uid);
        let authority = FakeLogind::new(":1.7", session, "/org/freedesktop/login1/seat/seat0");
        let mut opened = open_session(
            &authority,
            "c1",
            "seat0",
            "/org/freedesktop/login1/seat/seat0",
        );
        let received_at = Instant::now();
        assert!(matches!(
            opened.ingest(LogindEvent::PauseDevice {
                sender: Some(":1.7".to_string()),
                session_id: "c1".to_string(),
                session_path: "/org/freedesktop/login1/session/c1".to_string(),
                major: 1,
                minor: 3,
                kind: PauseKind::Pause,
                received_at,
            }),
            ManagedEvent::CooperativePause { .. }
        ));
        assert_eq!(
            opened.complete_cooperative_pause(true),
            PauseCompletion::Completed
        );
        assert_eq!(
            authority.state.lock().unwrap().pause_deadline,
            Some(received_at + Duration::from_millis(plan().pause_timeout_ms))
        );
    }

    #[test]
    fn input_share_requires_the_verified_open_and_cannot_bypass_a_pause() {
        let uid = nix::unistd::Uid::effective().as_raw();
        let session = session_fixture("c1", "seat0", "/org/freedesktop/login1/seat/seat0", uid);
        let authority = FakeLogind::new(":1.7", session, "/org/freedesktop/login1/seat/seat0");
        authority.set_device_path(1, 5, "/dev/zero");
        let mut opened = open_session(
            &authority,
            "c1",
            "seat0",
            "/org/freedesktop/login1/seat/seat0",
        );
        let (_fd, major, minor, source) = opened
            .take_input_device(Path::new("/dev/zero"))
            .expect("take input through the controlled session");
        assert_eq!((major, minor), (1, 5));
        assert!(opened.input_shares_live());
        opened.input_state().bind_device(42, major, minor, source);
        let admission = opened.input_admission();
        assert!(admission.delivery_allowed(42, source));
        assert_eq!(admission.source_snapshot().get(&42), Some(&source));
        // A still-held share cannot be re-opened to bypass its pause.
        assert!(matches!(
            opened.take_input_device(Path::new("/dev/zero")),
            Err(ManagedError::InactiveDevice)
        ));

        let received_at = Instant::now();
        assert!(matches!(
            opened.ingest(LogindEvent::PauseDevice {
                sender: Some(":1.7".to_string()),
                session_id: "c1".to_string(),
                session_path: "/org/freedesktop/login1/session/c1".to_string(),
                major: 1,
                minor: 5,
                kind: PauseKind::Pause,
                received_at,
            }),
            ManagedEvent::InputCooperativePause {
                major: 1,
                minor: 5,
                ..
            }
        ));
        assert!(!opened.input_shares_live());
        assert!(admission.source_snapshot().is_empty());
        assert!(!admission.delivery_allowed(42, source));
        let deadline = opened
            .pending_input_pause_deadline(1, 5)
            .expect("input pause deadline");
        assert_eq!(
            opened.complete_input_pause(1, 5, deadline, true),
            PauseCompletion::Completed
        );
        assert_eq!(
            authority
                .calls()
                .iter()
                .filter(|call| *call == "PauseDeviceComplete(1,5)")
                .count(),
            1
        );

        // A replacement fd for the wrong device is refused and not queued.
        let wrong: OwnedFd = std::fs::File::open("/dev/null")
            .expect("open /dev/null")
            .into();
        assert!(matches!(
            opened.ingest(LogindEvent::ResumeDevice {
                sender: Some(":1.7".to_string()),
                session_id: "c1".to_string(),
                session_path: "/org/freedesktop/login1/session/c1".to_string(),
                major: 1,
                minor: 5,
                fd: Some(wrong),
                paused: true,
            }),
            ManagedEvent::Ignored(StaleReason::ForeignDevice)
        ));
        assert!(!opened.input_shares_live());

        let replacement = std::fs::File::open("/dev/zero").expect("open /dev/zero");
        let replacement_raw = replacement.as_raw_fd();
        assert!(matches!(
            opened.ingest(LogindEvent::ResumeDevice {
                sender: Some(":1.7".to_string()),
                session_id: "c1".to_string(),
                session_path: "/org/freedesktop/login1/session/c1".to_string(),
                major: 1,
                minor: 5,
                fd: Some(replacement.into()),
                paused: true,
            }),
            ManagedEvent::InputResumed {
                major: 1,
                minor: 5,
                ..
            }
        ));
        assert!(
            !opened.input_shares_live(),
            "a ResumeDevice receipt alone must not reopen the share"
        );
        let (resumed, _, _, new_source) = opened
            .take_input_device(Path::new("/dev/zero"))
            .expect("consume the queued resume fd");
        assert_eq!(resumed.as_raw_fd(), replacement_raw);
        assert_ne!(new_source, source);
        assert!(opened.input_shares_live());
        opened.input_state().bind_device(42, 1, 5, new_source);
        assert!(admission.delivery_allowed(42, new_source));
        assert!(
            !admission.delivery_allowed(42, source),
            "events captured under the old open instance must stay rejected"
        );
    }

    #[test]
    fn input_force_and_gone_revoke_without_a_cooperative_answer() {
        for kind in [PauseKind::Force, PauseKind::Gone] {
            let uid = nix::unistd::Uid::effective().as_raw();
            let session = session_fixture("c1", "seat0", "/org/freedesktop/login1/seat/seat0", uid);
            let authority = FakeLogind::new(":1.7", session, "/org/freedesktop/login1/seat/seat0");
            authority.set_device_path(1, 5, "/dev/zero");
            let mut opened = open_session(
                &authority,
                "c1",
                "seat0",
                "/org/freedesktop/login1/seat/seat0",
            );
            let _ = opened
                .take_input_device(Path::new("/dev/zero"))
                .expect("take input");
            assert!(matches!(
                opened.ingest(LogindEvent::PauseDevice {
                    sender: Some(":1.7".to_string()),
                    session_id: "c1".to_string(),
                    session_path: "/org/freedesktop/login1/session/c1".to_string(),
                    major: 1,
                    minor: 5,
                    kind,
                    received_at: Instant::now(),
                }),
                ManagedEvent::InputRevoked {
                    major: 1,
                    minor: 5,
                    ..
                }
            ));
            assert!(!opened.input_shares_live());
            assert!(
                !authority
                    .calls()
                    .iter()
                    .any(|call| call.starts_with("PauseDeviceComplete")),
                "force/gone must never answer a cooperative pause: {:?}",
                authority.calls()
            );
            let replacement: OwnedFd = std::fs::File::open("/dev/zero")
                .expect("open /dev/zero")
                .into();
            assert!(matches!(
                opened.ingest(LogindEvent::ResumeDevice {
                    sender: Some(":1.7".to_string()),
                    session_id: "c1".to_string(),
                    session_path: "/org/freedesktop/login1/session/c1".to_string(),
                    major: 1,
                    minor: 5,
                    fd: Some(replacement),
                    paused: true,
                }),
                ManagedEvent::Ignored(StaleReason::ForeignDevice)
            ));
        }
    }

    #[test]
    fn input_pause_without_worker_proof_isolates_and_answers_once() {
        let uid = nix::unistd::Uid::effective().as_raw();
        let session = session_fixture("c1", "seat0", "/org/freedesktop/login1/seat/seat0", uid);
        let authority = FakeLogind::new(":1.7", session, "/org/freedesktop/login1/seat/seat0");
        authority.set_device_path(1, 5, "/dev/zero");
        let mut opened = open_session(
            &authority,
            "c1",
            "seat0",
            "/org/freedesktop/login1/seat/seat0",
        );
        let _ = opened
            .take_input_device(Path::new("/dev/zero"))
            .expect("take input");
        assert!(matches!(
            opened.ingest(LogindEvent::PauseDevice {
                sender: Some(":1.7".to_string()),
                session_id: "c1".to_string(),
                session_path: "/org/freedesktop/login1/session/c1".to_string(),
                major: 1,
                minor: 5,
                kind: PauseKind::Pause,
                received_at: Instant::now(),
            }),
            ManagedEvent::InputCooperativePause { .. }
        ));
        let deadline = opened
            .pending_input_pause_deadline(1, 5)
            .expect("input pause deadline");
        assert_eq!(
            opened.complete_input_pause(1, 5, deadline, false),
            PauseCompletion::Isolated
        );
        assert!(opened.is_isolated());
        assert_eq!(
            authority
                .calls()
                .iter()
                .filter(|call| *call == "PauseDeviceComplete(1,5)")
                .count(),
            1
        );
    }

    #[test]
    fn input_take_refuses_a_foreign_fd_and_releases_the_requested_device() {
        let uid = nix::unistd::Uid::effective().as_raw();
        let session = session_fixture("c1", "seat0", "/org/freedesktop/login1/seat/seat0", uid);
        let authority = FakeLogind::new(":1.7", session, "/org/freedesktop/login1/seat/seat0");
        authority.set_device_path(1, 5, "/dev/zero");
        let mut opened = open_session(
            &authority,
            "c1",
            "seat0",
            "/org/freedesktop/login1/seat/seat0",
        );
        authority.state.lock().unwrap().force_take_device = Some(
            std::fs::File::open("/dev/null")
                .expect("open /dev/null")
                .into(),
        );
        assert!(matches!(
            opened.take_input_device(Path::new("/dev/zero")),
            Err(ManagedError::DeviceMismatch)
        ));
        assert!(!opened.input_shares_live());
        assert!(authority
            .calls()
            .iter()
            .any(|call| call == "ReleaseDevice(1,5)"));
    }
}
