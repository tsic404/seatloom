//! C-R6 / C-R6-P managed device-session lifecycle.
//!
//! The formal entry records one protected startup per deployment Seat, spawns
//! the narrow anchor, accepts its registration, and then proves the anchor's
//! logind Session through an independent per-Seat logind connection. The DRM
//! backend receives the proven `TakeDevice` fd; there is no direct-open or
//! libseat fallback on the managed path. This narrowed entry covers startup
//! admission, effective-unit binding and restart reconciliation; cooperative
//! pause, resume, per-Seat input shares and retirement isolation are not
//! enabled here and remain separate work.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::process::Child;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use seatloom_core::{
    Authenticator, DrmKmsBackend, DrmKmsDevice, GreeterSessionClose, HeadlessBackend, OutputConfig,
    SeatConfig, SeatDevice, SessionLauncher, SystemClock,
};

use crate::anchor::{
    anchor_identity_matches, bootstrap_identity_matches, classify_unknown_start_unit,
    no_record_initial_state_proven, pidfd_is_alive, pidfd_open, pidfd_process, pidfd_signal,
    reconcile_startup_record, reconcile_trusted_records_with_session_closer,
    validate_effective_unit, validate_installed_template, AcceptedAnchor, AnchorChannel,
    InitialStateEvidence, LiveProcess, LiveSession, LiveUnitInstance, PeerCredentials,
    ReconcileEvidence, ReconcileOutcome, ScanoutSettlement, SessionCommitHook, SessionLookup,
    StartUnitError, StartUnitUnknownOutcome, StartupRegistry, StartupStage, SystemdDbusClient,
    SystemdManager, TrustedStartupRecord, TrustedStartupStore, UnknownStartEvidence,
};
use crate::deployment::DeploymentConfig;
use crate::deployment::DeploymentSeat;
use crate::display_manager::{
    AcceptanceProbeResult, DisplayManagerConfig, DisplayOutput, SubmissionConfig,
};
use crate::logind::{LogindClient, LogindError, LogindSession};
use crate::managed_session::{ManagedSeatSession, SeatDevicePlan};
use crate::multi_seat::{SeatRuntime, SeatSpec, SeatSupervisor};
use crate::ready::{
    prepare_ready_file, remove_leftover_temporaries, CommittedReadyFile, PreparedReadyFile,
    ReadyGreeter, ReadyInput, ReadyState,
};
use crate::rescue::{
    expected_control_ref, expected_scan_ref, RescueAuthority, RescueChannel, RescueConfirmation,
    RescueConsumeOutcome, RescueGate, RescueTarget,
};

pub struct AnchorGuard {
    child: Option<Child>,
    spawn_pid: u32,
    spawn_start_time: Option<u64>,
    instance: String,
    registry: Arc<Mutex<StartupRegistry>>,
    supervised: Option<SupervisedUnitAnchor>,
}

struct SupervisedUnitAnchor {
    unit_instance: String,
    invocation_id: String,
    bootstrap_pid: u32,
    bootstrap_start_time: u64,
    bootstrap_pidfd: Arc<OwnedFd>,
    anchor_pid: u32,
    anchor_start_time: u64,
    anchor_pidfd: OwnedFd,
    systemd: Arc<dyn SystemdManager>,
    logind_address: Option<String>,
    record: Arc<Mutex<TrustedStartupRecord>>,
}

impl AnchorGuard {
    #[cfg(test)]
    fn new(child: Child, instance: String, registry: Arc<Mutex<StartupRegistry>>) -> Self {
        let spawn_pid = child.id();
        let spawn_start_time = crate::proc::process_start_time(spawn_pid);
        Self {
            child: Some(child),
            spawn_pid,
            spawn_start_time,
            instance,
            registry,
            supervised: None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn from_systemd_unit(
        unit_instance: String,
        invocation_id: String,
        bootstrap_pid: u32,
        bootstrap_start_time: u64,
        bootstrap_pidfd: Arc<OwnedFd>,
        anchor_pid: u32,
        anchor_start_time: u64,
        anchor_pidfd: OwnedFd,
        registry: Arc<Mutex<StartupRegistry>>,
        systemd: Arc<dyn SystemdManager>,
        logind_address: Option<String>,
        record: Arc<Mutex<TrustedStartupRecord>>,
    ) -> Self {
        Self {
            child: None,
            spawn_pid: anchor_pid,
            spawn_start_time: Some(anchor_start_time),
            instance: invocation_id.clone(),
            registry,
            supervised: Some(SupervisedUnitAnchor {
                unit_instance,
                invocation_id,
                bootstrap_pid,
                bootstrap_start_time,
                bootstrap_pidfd,
                anchor_pid,
                anchor_start_time,
                anchor_pidfd,
                systemd,
                logind_address,
                record,
            }),
        }
    }

    fn wait_for_registration(&mut self, timeout: Duration) -> io::Result<AcceptedAnchor> {
        let deadline = Instant::now() + timeout;
        if let Some(unit) = &self.supervised {
            loop {
                let registered = self
                    .registry
                    .lock()
                    .expect("anchor registry")
                    .accepted(&unit.invocation_id)
                    .cloned();
                if let Some(accepted) = registered {
                    let bootstrap_ok = accepted.bootstrap_pid == Some(unit.bootstrap_pid)
                        && accepted.bootstrap_start_time == Some(unit.bootstrap_start_time)
                        && accepted.unit_instance.as_deref() == Some(unit.unit_instance.as_str())
                        && pidfd_is_alive(unit.bootstrap_pidfd.as_raw_fd())
                        && pidfd_process(unit.bootstrap_pidfd.as_raw_fd()).ok()
                            == Some(unit.bootstrap_pid)
                        && crate::proc::process_start_time(unit.bootstrap_pid)
                            == Some(unit.bootstrap_start_time);
                    if accepted.anchor_pid != unit.anchor_pid
                        || accepted.anchor_start_time != unit.anchor_start_time
                        || !bootstrap_ok
                    {
                        self.registry
                            .lock()
                            .expect("anchor registry")
                            .mark_exited(&unit.invocation_id);
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "anchor registration does not match the supervised unit identities",
                        ));
                    }
                    return Ok(accepted);
                }
                if !pidfd_is_alive(unit.anchor_pidfd.as_raw_fd())
                    || crate::proc::process_start_time(unit.anchor_pid)
                        != Some(unit.anchor_start_time)
                {
                    self.registry
                        .lock()
                        .expect("anchor registry")
                        .mark_exited(&unit.invocation_id);
                    return Err(io::Error::other("anchor exited before registration"));
                }
                if Instant::now() >= deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "anchor did not register within the deployment timeout",
                    ));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        loop {
            let registered = self
                .registry
                .lock()
                .expect("anchor registry")
                .accepted(&self.instance)
                .cloned();
            if let Some(accepted) = registered {
                // The registration must name the concrete child this supervisor
                // spawned, not just a live PID supplied by the peer.
                if accepted.anchor_pid != self.spawn_pid
                    || Some(accepted.anchor_start_time) != self.spawn_start_time
                {
                    self.registry
                        .lock()
                        .expect("anchor registry")
                        .mark_exited(&self.instance);
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "anchor registration does not match the supervised child instance",
                    ));
                }
                return Ok(accepted);
            }
            let exited = match self.child.as_mut().expect("anchor child").try_wait() {
                Ok(Some(status)) => Some(status),
                Ok(None) => None,
                Err(err) => return Err(io::Error::other(format!("anchor wait: {err}"))),
            };
            if let Some(status) = exited {
                self.registry
                    .lock()
                    .expect("anchor registry")
                    .mark_exited(&self.instance);
                return Err(io::Error::other(format!(
                    "anchor exited before registration: {status}"
                )));
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "anchor did not register within the deployment timeout",
                ));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Bounded, identity-checked shutdown for a supervised unit instance.
    /// The narrow bootstrap and anchor are verified separately against the
    /// current manager InvocationID, their recorded PID/start time/pidfd and
    /// the anchor's current logind Leader/Session association. A group whose
    /// identity cannot be proven receives zero signals; the record is left
    /// for reconciliation instead of being overwritten or deleted here.
    fn stop_supervised(&mut self) {
        let Some(unit) = &self.supervised else {
            return;
        };
        let record = unit.record.lock().expect("trusted record").clone();
        let snapshot = match unit.systemd.unit_snapshot(None, &unit.unit_instance) {
            Ok(Some(snapshot)) if snapshot.is_active_or_queued() => snapshot,
            _ => return,
        };
        let live_units = vec![snapshot.to_live_instance()];
        let live_bootstrap =
            live_process_from_record(Some(unit.bootstrap_pid), Some(unit.bootstrap_start_time));
        let live_anchor =
            live_process_from_record(Some(unit.anchor_pid), Some(unit.anchor_start_time));
        let (logind_readable, logind_authority_matches, old_session, reverse_lookup_session) =
            match connect_managed_logind(unit.logind_address.as_deref(), Duration::from_millis(500))
            {
                Ok(client) => match client.current_owner() {
                    Ok(Some(owner)) => {
                        let bus_matches = record.bus_id.as_deref().is_none_or(|expected| {
                            client.bus_id().ok().as_deref() == Some(expected)
                        });
                        let authority_matches = record
                            .logind_owner
                            .as_deref()
                            .is_none_or(|expected| expected == owner)
                            && bus_matches;
                        let mut old = SessionLookup::Unknown;
                        if authority_matches {
                            if let Some(session_id) = record.session_id.as_deref() {
                                if let Ok(path) = client.get_session(&owner, session_id) {
                                    if let Ok(props) = client.session_props(&owner, &path) {
                                        old = SessionLookup::Present(live_session_from_logind(
                                            &props, false,
                                        ));
                                    }
                                }
                            }
                        }
                        let reverse = if authority_matches {
                            client
                                .get_session_by_pid(&owner, unit.anchor_pid)
                                .ok()
                                .and_then(|path| client.session_props(&owner, &path).ok())
                                .map(|props| live_session_from_logind(&props, true))
                        } else {
                            None
                        };
                        (true, authority_matches, old, reverse)
                    }
                    _ => (false, false, SessionLookup::Unknown, None),
                },
                Err(_) => (false, false, SessionLookup::Unknown, None),
            };
        let evidence = ReconcileEvidence {
            manager_authority_matches: true,
            logind_authority_matches,
            logind_readable,
            live_units,
            start_job_quiescent: false,
            live_bootstrap,
            live_anchor,
            old_session,
            reverse_lookup_session,
            pam_handle_live: false,
            control_client_disconnected: None,
            device_shares_settled: false,
            copies_settled: false,
            scanout: ScanoutSettlement::Unproven,
            rescue: None,
            rescue_evidence_key: None,
        };
        let _ = signal_verified_supervised_groups(
            &record,
            &evidence,
            (
                unit.anchor_pid,
                unit.anchor_start_time,
                unit.anchor_pidfd.as_raw_fd(),
            ),
            (
                unit.bootstrap_pid,
                unit.bootstrap_start_time,
                unit.bootstrap_pidfd.as_raw_fd(),
            ),
        );
    }
}

fn signal_verified_supervised_groups(
    record: &TrustedStartupRecord,
    evidence: &ReconcileEvidence,
    anchor: (u32, u64, RawFd),
    bootstrap: (u32, u64, RawFd),
) -> (bool, bool) {
    let anchor_signaled = anchor_identity_matches(record, evidence)
        && terminate_verified_instance(anchor.0, anchor.1, anchor.2);
    let bootstrap_signaled = bootstrap_identity_matches(record, evidence)
        && terminate_verified_instance(bootstrap.0, bootstrap.1, bootstrap.2);
    (anchor_signaled, bootstrap_signaled)
}

fn terminate_verified_instance(pid: u32, start_time: u64, pidfd: RawFd) -> bool {
    let still_matches = || {
        pidfd_is_alive(pidfd)
            && pidfd_process(pidfd).ok() == Some(pid)
            && crate::proc::process_start_time(pid) == Some(start_time)
            && !crate::proc::process_has_exited(pid)
    };
    if !still_matches() {
        return !pidfd_is_alive(pidfd) || crate::proc::process_has_exited(pid);
    }
    let _ = pidfd_signal(pidfd, nix::sys::signal::Signal::SIGTERM);
    let deadline = Instant::now() + Duration::from_millis(500);
    while Instant::now() < deadline {
        if !still_matches() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    if still_matches() {
        let _ = pidfd_signal(pidfd, nix::sys::signal::Signal::SIGKILL);
        let deadline = Instant::now() + Duration::from_millis(200);
        while Instant::now() < deadline && still_matches() {
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    !still_matches()
}

impl Drop for AnchorGuard {
    fn drop(&mut self) {
        if self.supervised.is_some() {
            self.stop_supervised();
        } else {
            if let Some(mut child) = self.child.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
        self.registry
            .lock()
            .expect("anchor registry")
            .mark_exited(&self.instance);
    }
}

struct OpenedSeat {
    deployment_index: usize,
    seat_id: u64,
    session: Arc<Mutex<ManagedSeatSession>>,
    anchor: Option<AnchorGuard>,
    duplicate_fd: Option<OwnedFd>,
    domain: String,
    record: Arc<Mutex<TrustedStartupRecord>>,
}

fn live_process_from_record(pid: Option<u32>, start_time: Option<u64>) -> Option<LiveProcess> {
    let (pid, start_time) = (pid?, start_time?);
    if crate::proc::process_start_time(pid) != Some(start_time)
        || crate::proc::process_has_exited(pid)
    {
        return None;
    }
    let pidfd = pidfd_open(pid).ok()?;
    let pidfd_alive = pidfd_is_alive(pidfd.as_raw_fd());
    let pidfd_points_to_pid = pidfd_process(pidfd.as_raw_fd()).ok() == Some(pid);
    (pidfd_alive && pidfd_points_to_pid).then_some(LiveProcess {
        pid,
        start_time,
        pidfd_alive,
        pidfd_points_to_pid,
    })
}

fn live_session_from_logind(
    props: &crate::logind::LogindSession,
    newly_created_by_anchor: bool,
) -> LiveSession {
    LiveSession {
        id: props.id.clone(),
        path: props.path.clone(),
        uid: props.uid,
        seat: props.seat.clone(),
        class: props.class.clone(),
        leader: props.leader,
        scope: props.scope.clone(),
        timestamp_monotonic: props.timestamp_monotonic,
        newly_created_by_anchor,
    }
}

fn production_session_hook(
    store: Arc<TrustedStartupStore>,
    logind_address: Option<String>,
    timeout: Duration,
) -> SessionCommitHook {
    Arc::new(
        move |invocation_id,
              session_id,
              anchor_pid,
              anchor_start_time,
              record: &mut TrustedStartupRecord|
              -> Result<(), String> {
            if record.invocation_id.as_deref() != Some(invocation_id) {
                return Err("created session belongs to another invocation".to_string());
            }
            if record.anchor_pid != Some(anchor_pid)
                || record.anchor_start_time != Some(anchor_start_time)
                || crate::proc::process_start_time(anchor_pid) != Some(anchor_start_time)
            {
                return Err("created session anchor identity does not match".to_string());
            }
            let client = connect_managed_logind(logind_address.as_deref(), timeout)?;
            let owner = client
                .current_owner()
                .map_err(|err| err.to_string())?
                .ok_or_else(|| "logind has no current owner".to_string())?;
            if record.logind_owner.as_deref() != Some(owner.as_str()) {
                return Err("logind owner changed before registration".to_string());
            }
            if record
                .bus_id
                .as_deref()
                .is_some_and(|expected| client.bus_id().ok().as_deref() != Some(expected))
            {
                return Err("system bus changed before registration".to_string());
            }
            let by_pid = client
                .get_session_by_pid(&owner, anchor_pid)
                .map_err(|err| err.to_string())?;
            let by_id = client
                .get_session(&owner, session_id)
                .map_err(|err| err.to_string())?;
            if by_pid != by_id {
                return Err("live anchor reverse lookup disagrees with created Session".to_string());
            }
            let props = client
                .session_props(&owner, &by_id)
                .map_err(|err| err.to_string())?;
            if props.id != session_id
                || props.path != by_id
                || props.uid != record.expected_uid
                || props.seat != record.system_seat
                || props.class != "greeter"
                || props.leader != anchor_pid
                || props.scope.is_empty()
                || props.timestamp_monotonic == 0
            {
                return Err("created Session does not match the trusted anchor".to_string());
            }
            let seat_path = client
                .get_seat(&owner, &record.system_seat)
                .map_err(|err| err.to_string())?;
            let active = client
                .seat_active_session(&owner, &seat_path)
                .map_err(|err| err.to_string())?;
            if active.id != session_id || active.path != by_id {
                return Err("created Session is not the active Seat session".to_string());
            }
            let mut next = record.clone();
            next.stage = StartupStage::Registered;
            next.pam_allowed = true;
            next.session_id = Some(session_id.to_string());
            next.session_path = Some(by_id);
            next.session_user = Some(props.uid);
            next.session_seat = Some(props.seat);
            next.session_class = Some(props.class);
            next.session_leader = Some(props.leader);
            next.session_scope = Some(props.scope);
            next.session_timestamp_monotonic = Some(props.timestamp_monotonic);
            next.validate().map_err(|err| err.to_string())?;
            store
                .commit_and_read_back(&next)
                .map_err(|err| err.to_string())?;
            *record = next;
            Ok(())
        },
    )
}

fn collect_unit_live_state(
    systemd: &dyn SystemdManager,
    unit: &str,
) -> Result<(Vec<LiveUnitInstance>, bool), String> {
    let listed = systemd.list_units(None)?;
    let snapshot = systemd.unit_snapshot(None, unit)?;
    let mut live = Vec::new();
    let snapshot_active = snapshot
        .as_ref()
        .is_some_and(|state| state.is_active_or_queued());
    if let Some(snapshot) = snapshot.as_ref() {
        if snapshot_active {
            live.push(snapshot.to_live_instance());
        }
    }
    // `ListUnits` rows carry no InvocationID/MainPID, so a row that agrees
    // with the detailed snapshot is the same unit instance, not a second
    // live object. A second row, or a row whose lifecycle/job state disagrees
    // with the snapshot, is a real competing observation and stays counted.
    let unit_rows: Vec<&crate::anchor::UnitSnapshot> =
        listed.iter().filter(|state| state.unit == unit).collect();
    for state in &unit_rows {
        if !state.is_active_or_queued() {
            continue;
        }
        let same_snapshot = snapshot.as_ref().is_some_and(|snapshot| {
            snapshot.load_state == state.load_state
                && snapshot.active_state == state.active_state
                && snapshot.sub_state == state.sub_state
                && snapshot.job_id == state.job_id
                && snapshot.job_type == state.job_type
        });
        if !same_snapshot {
            let observed = state.to_live_instance();
            if !live.contains(&observed) {
                live.push(observed);
            }
        }
    }
    let quiescent = live.is_empty()
        && snapshot
            .as_ref()
            .is_none_or(|state| !state.is_active_or_queued());
    Ok((live, quiescent))
}

/// Monotonic clock in nanoseconds since boot. Used for the service
/// generation and for seatloomd-recorded rescue authentication times, so both
/// use the same clock as the rescue entry issued_at_monotonic_ns.
fn monotonic_ns() -> u64 {
    let mut time = nix::libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: clock_gettime only writes the provided timespec.
    let result = unsafe { nix::libc::clock_gettime(nix::libc::CLOCK_MONOTONIC, &mut time) };
    if result != 0 || time.tv_sec < 0 || time.tv_nsec < 0 {
        return 0;
    }
    (time.tv_sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(time.tv_nsec as u64)
}

/// A fresh service generation for each managed daemon start. It is an opaque
/// equal-match reference: restarting the daemon invalidates old rescue
/// confirmations bound to the previous generation.
fn current_service_generation() -> u64 {
    monotonic_ns().max(1)
}

/// Kernel device/DRM endpoint observations for the empty-initial-state
/// readback. T tests inject residual obligations; production reads the real
/// /proc fd table and DRM endpoint and fails closed when unreadable.
pub trait KernelDeviceReadback: Send + Sync {
    fn device_shares_settled(&self, card: &Path, service_uid: u32) -> bool;
    fn copies_settled(&self, card: &Path, service_uid: u32) -> bool;
    fn scanout(&self, card: &Path) -> ScanoutSettlement;
}

struct ProductionKernelReadback;

impl KernelDeviceReadback for ProductionKernelReadback {
    fn device_shares_settled(&self, card: &Path, service_uid: u32) -> bool {
        service_device_fds_settled(card, service_uid)
    }

    fn copies_settled(&self, card: &Path, service_uid: u32) -> bool {
        service_device_fds_settled(card, service_uid)
    }

    fn scanout(&self, card: &Path) -> ScanoutSettlement {
        probe_drm_scanout(card)
    }
}

/// A DRM device fd opened by any process of the service account is an
/// unsettled device share or copy at the pre-start barrier. Unreadable
/// authority fails closed.
fn service_device_fds_settled(card: &Path, service_uid: u32) -> bool {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let Ok(card_meta) = std::fs::metadata(card) else {
        return false;
    };
    if !card_meta.file_type().is_char_device() {
        return false;
    }
    let rdev = card_meta.rdev();
    let Ok(processes) = std::fs::read_dir("/proc") else {
        return false;
    };
    for process in processes {
        let Ok(process) = process else {
            return false;
        };
        let name = process.file_name();
        let Some(pid_text) = name.to_str() else {
            continue;
        };
        if pid_text.parse::<u32>().is_err() {
            continue;
        }
        let process_meta = match std::fs::metadata(process.path()) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return false,
        };
        if process_meta.uid() != service_uid {
            continue;
        }
        let fds = match std::fs::read_dir(process.path().join("fd")) {
            Ok(fds) => fds,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return false,
        };
        for fd in fds {
            let Ok(fd) = fd else {
                return false;
            };
            match std::fs::metadata(fd.path()) {
                Ok(meta) if meta.file_type().is_char_device() && meta.rdev() == rdev => {
                    return false;
                }
                Ok(_) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return false,
            }
        }
    }
    true
}

/// Reference layout of the Linux UAPI `struct drm_mode_crtc`. The managed
/// seatloom service runs without direct DRM device access, so production reads
/// the kernel-authored connector state through sysfs; this layout is kept and
/// tested so a future logind-granted ioctl path cannot reintroduce the old
/// field-order mistake (crtc_id is not at offset 0).
#[cfg(test)]
#[repr(C)]
#[allow(dead_code)]
struct DrmModeCrtc {
    set_connectors_ptr: u64,
    count_connectors: u32,
    crtc_id: u32,
    fb_id: u32,
    x: u32,
    y: u32,
    gamma_size: u32,
    mode_valid: u32,
    mode: DrmModeModeInfo,
}

#[cfg(test)]
#[repr(C)]
#[allow(dead_code)]
struct DrmModeModeInfo {
    clock: u32,
    hdisplay: u16,
    hsync_start: u16,
    hsync_end: u16,
    htotal: u16,
    hskew: u16,
    vdisplay: u16,
    vsync_start: u16,
    vsync_end: u16,
    vtotal: u16,
    vscan: u16,
    vrefresh: u32,
    flags: u32,
    mode_type: u32,
    name: [nix::libc::c_char; 32],
}

/// Read the current scanout obligation through the kernel-authored sysfs DRM
/// endpoint. The non-root seatloom service cannot open `/dev/dri/*`, and before
/// a seat is admitted there is no logind TakeDevice grant; sysfs is readable
/// within the service's real permission boundary. Any enabled connector,
/// missing/malformed connector state, or unreadable endpoint leaves scanout
/// unproven and therefore keeps the seat closed.
fn probe_scanout_from_sysfs(card_dir: &Path, card_name: &str) -> ScanoutSettlement {
    let entries = match std::fs::read_dir(card_dir) {
        Ok(entries) => entries,
        Err(_) => return ScanoutSettlement::Unproven,
    };
    let prefix = format!("{card_name}-");
    let mut connectors = 0usize;
    for entry in entries {
        let Ok(entry) = entry else {
            return ScanoutSettlement::Unproven;
        };
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            return ScanoutSettlement::Unproven;
        };
        if !name.starts_with(&prefix) {
            continue;
        }
        let Ok(enabled) = std::fs::read_to_string(entry.path().join("enabled")) else {
            return ScanoutSettlement::Unproven;
        };
        connectors += 1;
        if enabled.trim() != "disabled" {
            return ScanoutSettlement::Unproven;
        }
    }
    if connectors == 0 {
        ScanoutSettlement::Unproven
    } else {
        ScanoutSettlement::Stopped
    }
}

fn probe_drm_scanout(card: &Path) -> ScanoutSettlement {
    probe_scanout_for_card_path(
        card,
        Path::new("/sys/dev/char"),
        Path::new("/sys/class/drm"),
    )
}

/// Resolve the kernel's DRM card name from the actual character-device
/// identity (`major:minor` -> `/sys/dev/char`), never from the configured
/// path's basename. A `/dev/dri/by-path` or renamed symlink can therefore
/// never make the readback inspect a different card.
fn kernel_card_name_for_identity(
    device: &crate::managed_session::DeviceNode,
    sys_dev_char_root: &Path,
) -> Option<String> {
    let link = sys_dev_char_root.join(format!("{}:{}", device.major, device.minor));
    let real = std::fs::canonicalize(link).ok()?;
    let name = real.file_name()?.to_str()?;
    let digits = name.strip_prefix("card")?;
    if digits.is_empty() || !digits.chars().all(|ch| ch.is_ascii_digit()) {
        return None;
    }
    Some(name.to_string())
}

fn probe_scanout_for_card_path(
    card: &Path,
    sys_dev_char_root: &Path,
    sys_class_drm_root: &Path,
) -> ScanoutSettlement {
    let Ok(device) = crate::managed_session::DeviceNode::from_card_path(card) else {
        return ScanoutSettlement::Unproven;
    };
    let Some(card_name) = kernel_card_name_for_identity(&device, sys_dev_char_root) else {
        return ScanoutSettlement::Unproven;
    };
    probe_scanout_from_sysfs(sys_class_drm_root, &card_name)
}

/// Any session on the target SystemSeat carrying a logind Controller is an
/// unsettled control client. Read failure stays unknown.
fn production_control_request_absent(
    config: &DeploymentConfig,
    logind_address: Option<&str>,
    owner: &str,
    system_seat: &str,
) -> Option<bool> {
    let timeout = Duration::from_millis(config.take_control_timeout_ms);
    let client = connect_managed_logind(logind_address, timeout).ok()?;
    let current_owner = client.current_owner().ok()??;
    if current_owner != owner {
        return None;
    }
    let sessions = client.list_sessions(&current_owner).ok()?;
    let mut absent = true;
    for summary in sessions {
        if summary.seat != system_seat {
            continue;
        }
        let props = client.session_props(&current_owner, &summary.path).ok()?;
        if props.controller.is_some() {
            absent = false;
        }
    }
    Some(absent)
}

fn record_directory_reconciled_empty(
    config: &DeploymentConfig,
    store: &TrustedStartupStore,
    target_unit: &str,
    service_generation: u64,
) -> bool {
    let target_domain = config
        .seats
        .iter()
        .find(|seat| {
            config
                .unit_for_system_seat(&seat.system_seat)
                .ok()
                .as_deref()
                == Some(target_unit)
        })
        .and_then(|seat| crate::managed_session::DeviceNode::from_card_path(&seat.card).ok())
        .map(|node| node.control_domain());
    record_directory_reconciled_empty_with_domain(
        config,
        store,
        target_unit,
        service_generation,
        target_domain.as_deref(),
        &|card| {
            crate::managed_session::DeviceNode::from_card_path(card)
                .ok()
                .map(|node| node.control_domain())
        },
    )
}

fn record_directory_reconciled_empty_with_domain(
    config: &DeploymentConfig,
    store: &TrustedStartupStore,
    target_unit: &str,
    _service_generation: u64,
    target_domain: Option<&str>,
    resolve_domain: &dyn Fn(&Path) -> Option<String>,
) -> bool {
    let Ok(listing) = store.list() else {
        return false;
    };
    if !listing.temporaries.is_empty() {
        return false;
    }
    for entry in &listing.finals {
        let Some(unit_instance) = entry.unit_instance.as_deref() else {
            return false;
        };
        if unit_instance == target_unit {
            return false;
        }
        let Ok(record) = &entry.outcome else {
            return false;
        };
        if record.unit_instance != unit_instance {
            return false;
        }
        let Some(seat) = config
            .seats
            .iter()
            .find(|seat| seat.system_seat == record.system_seat)
        else {
            return false;
        };
        if config
            .unit_for_system_seat(&seat.system_seat)
            .ok()
            .as_deref()
            != Some(unit_instance)
        {
            return false;
        }
        // A record owned by another configured Seat is attributed to that
        // Seat's own isolation (reconciliation retains it, and that Seat is
        // skipped by quarantined_seats). It must not spread isolation to an
        // independently proven candidate, whether it is a fresh peer record
        // or an older located residue. Same-domain, unknown-owner or
        // unresolvable-domain records still keep the candidate closed.
        let Some(target_domain) = target_domain else {
            return false;
        };
        let Some(domain) = resolve_domain(&seat.card) else {
            return false;
        };
        if domain == target_domain {
            return false;
        }
    }
    true
}

/// Independently read the current-authority facts for a unit instance with no
/// final startup record (C-R6-E empty initial state). Every obligation comes
/// from its authority: systemd manager, logind owner/session directory,
/// kernel device/DRM endpoint and the reconciled record directory. Missing or
/// unreadable authority keeps the obligation unproven.
#[allow(clippy::too_many_arguments)]
fn production_initial_state(
    config: &DeploymentConfig,
    systemd: &dyn SystemdManager,
    logind_address: Option<&str>,
    owner: &str,
    deployment_seat: &DeploymentSeat,
    unit_instance: &str,
    service_generation: u64,
    store: &TrustedStartupStore,
    kernel: &dyn KernelDeviceReadback,
) -> InitialStateEvidence {
    let mut start_job_quiescent = false;
    let mut live_units = Vec::new();
    if systemd.systemd_version(None).is_ok() {
        if let Ok((units, quiescent)) = collect_unit_live_state(systemd, unit_instance) {
            live_units = units;
            start_job_quiescent = quiescent;
        }
    }
    let old_session = pre_start_residual_lookup(
        config,
        logind_address,
        owner,
        config.service_uid,
        &deployment_seat.system_seat,
    );
    let control_request_absent = production_control_request_absent(
        config,
        logind_address,
        owner,
        &deployment_seat.system_seat,
    );
    InitialStateEvidence {
        live_units,
        start_job_quiescent,
        old_session,
        control_request_absent,
        device_shares_settled: kernel
            .device_shares_settled(&deployment_seat.card, config.service_uid),
        copies_settled: kernel.copies_settled(&deployment_seat.card, config.service_uid),
        scanout: kernel.scanout(&deployment_seat.card),
        records_reconciled_empty: record_directory_reconciled_empty(
            config,
            store,
            unit_instance,
            service_generation,
        ),
    }
}

/// Production rescue authority bound to the current service generation: the
/// release-declared rescue entry (peer UID, executable and live maintainer
/// service instance), the current old-scan record, and one-shot consumption
/// through the existing reconciliation classifier.
struct ProductionRescueAuthority {
    config: Arc<DeploymentConfig>,
    systemd: Arc<dyn SystemdManager>,
    store: Arc<TrustedStartupStore>,
    logind_address: Option<String>,
    service_generation: u64,
}

impl RescueAuthority for ProductionRescueAuthority {
    fn authenticate_peer(&self, peer: &PeerCredentials) -> bool {
        if peer.uid != self.config.rescue_signer_uid || peer.pid == 0 {
            return false;
        }
        let Ok(Some(snapshot)) = self
            .systemd
            .unit_snapshot(None, &self.config.rescue_service_unit)
        else {
            return false;
        };
        if snapshot.load_state != "loaded"
            || snapshot.active_state != "active"
            || snapshot.main_pid != Some(peer.pid)
        {
            return false;
        }
        let Some(exec_start) = snapshot.exec_start.as_ref() else {
            return false;
        };
        if exec_start.len() != 1
            || exec_start[0].path != self.config.rescue_entry_executable.to_string_lossy()
        {
            return false;
        }
        if snapshot.main_pid_start_time.is_none()
            || snapshot.main_pid_start_time != crate::proc::process_start_time(peer.pid)
        {
            return false;
        }
        true
    }

    fn declared_signer(&self) -> &str {
        &self.config.rescue_signer
    }

    fn target(&self, unit_instance: &str) -> Option<RescueTarget> {
        let record = self.store.read(unit_instance).ok()??;
        Some(RescueTarget {
            boot_id: record.boot_id.clone(),
            system_seat: record.system_seat.clone(),
            unit_instance: record.unit_instance.clone(),
            invocation_id: record.invocation_id.clone(),
            service_generation: self.service_generation,
            seat_probe_generation: record.seat_probe_generation,
            expected_scan_ref: expected_scan_ref(&record),
            expected_control_ref: expected_control_ref(&record),
            evidence_key: self.config.rescue_evidence_key,
        })
    }

    fn consume(
        &self,
        confirmation: &RescueConfirmation,
        target: &RescueTarget,
    ) -> RescueConsumeOutcome {
        let Ok(Some(record)) = self.store.read(&target.unit_instance) else {
            return RescueConsumeOutcome::Quarantined;
        };
        if record.boot_id != target.boot_id
            || record.system_seat != target.system_seat
            || record.unit_instance != target.unit_instance
            || record.invocation_id != target.invocation_id
            || record.seat_probe_generation != target.seat_probe_generation
            || !confirmation.matches_old_scan_with_key(&record, &self.config.rescue_evidence_key)
        {
            return RescueConsumeOutcome::Quarantined;
        }
        let mut evidence = production_reconcile_evidence(
            &record,
            &self.config,
            self.systemd.as_ref(),
            self.logind_address.as_deref(),
            &self.store,
            LocalReconcileFacts::default(),
        );
        evidence.rescue = Some(confirmation.clone());
        let decision = reconcile_startup_record(&record, &evidence);
        if decision.delete_record
            && matches!(self.store.delete(&record.unit_instance), Ok(true))
            && matches!(self.store.read(&record.unit_instance), Ok(None))
        {
            RescueConsumeOutcome::Released
        } else {
            RescueConsumeOutcome::Quarantined
        }
    }
}

/// Verify at protected handoff time that the current systemd manager still
/// reports this exact unit instance, InvocationID, MainPID and start time.
fn current_bootstrap_unit_matches(
    systemd: &dyn SystemdManager,
    config: &DeploymentConfig,
    config_path: &Path,
    unit_instance: &str,
    invocation_id: &str,
    bootstrap_pid: u32,
    bootstrap_start_time: u64,
) -> bool {
    if systemd.systemd_version(None).is_err()
        || crate::proc::process_start_time(bootstrap_pid) != Some(bootstrap_start_time)
        || crate::proc::process_has_exited(bootstrap_pid)
    {
        return false;
    }
    let Ok(template_unit) = config.template_unit_name() else {
        return false;
    };
    let Ok(Some(installed)) = systemd.template_installation(None, &template_unit) else {
        return false;
    };
    if validate_installed_template(
        &installed,
        config.service_uid,
        &config.service_account,
        &config.anchor_executable,
        config_path,
    )
    .is_err()
    {
        return false;
    }
    let Ok(expected_slice) =
        crate::anchor::expected_template_slice(&template_unit, &installed.fragment_text)
    else {
        return false;
    };
    match systemd.unit_snapshot(None, unit_instance) {
        Ok(Some(snapshot)) if snapshot.is_active_or_queued() => {
            validate_effective_unit(
                &snapshot,
                unit_instance,
                &template_unit,
                &installed.path,
                &expected_slice,
                &config.anchor_executable,
                config_path,
                &config.service_account,
            )
            .is_ok()
                && snapshot.invocation_id.as_deref() == Some(invocation_id)
                && snapshot.main_pid == Some(bootstrap_pid)
                && snapshot.main_pid_start_time == Some(bootstrap_start_time)
        }
        _ => false,
    }
}

/// Local observations available only to the same seatloomd process that
/// released the session (never across a restart).
#[derive(Debug, Clone, Copy, Default)]
struct LocalReconcileFacts {
    device_shares_settled: Option<bool>,
    copies_settled: Option<bool>,
    scanout: Option<ScanoutSettlement>,
}

fn is_missing_session_error(err: &crate::logind::LogindError) -> bool {
    let text = err.to_string().to_ascii_lowercase();
    text.contains("nosession")
        || text.contains("no session")
        || text.contains("no such session")
        || text.contains("session not found")
        || (text.contains("session") && text.contains("does not exist"))
        || text.contains("does not belong to any session")
}

/// Independently enumerate the current logind session directory and report
/// only a greeter Session matching the expected UID, SystemSeat and (when
/// known) anchor leader. A list or property read failure is `Unknown`, never
/// `Missing`.
fn logind_residual_session(
    client: &LogindClient,
    owner: &str,
    expected_uid: u32,
    system_seat: &str,
    anchor_pid: Option<u32>,
) -> SessionLookup {
    let Ok(sessions) = client.list_sessions(owner) else {
        return SessionLookup::Unknown;
    };
    for summary in sessions {
        if summary.uid != expected_uid || summary.seat != system_seat {
            continue;
        }
        let Ok(props) = client.session_props(owner, &summary.path) else {
            return SessionLookup::Unknown;
        };
        let session = live_session_from_logind(&props, false);
        if session.class != "greeter" {
            continue;
        }
        if anchor_pid.is_some_and(|pid| session.leader != pid) {
            continue;
        }
        return SessionLookup::Present(session);
    }
    SessionLookup::Missing
}

/// Prove that a new generation may start without inheriting an old Session,
/// control client, device share, copy or scanout obligation. At the pre-start
/// barrier no control was taken and no local Engine exists, so the remaining
/// current-authority obligation is the logind session directory.
fn residual_clear_from_lookup(lookup: SessionLookup) -> Result<(), String> {
    match lookup {
        SessionLookup::Missing => Ok(()),
        SessionLookup::Present(session) => Err(format!(
            "residual session {} on {} blocks a new generation",
            session.id, session.seat
        )),
        SessionLookup::Unknown => Err("residual session state could not be proven".to_string()),
    }
}

/// Authority lookup for a residual greeter Session on a SystemSeat. Injected
/// so tests can drive the start path without a live logind bus while the
/// production caller always supplies `pre_start_residual_lookup`.
type ResidualLookup<'a> =
    dyn Fn(&DeploymentConfig, Option<&str>, &str, u32, &str) -> SessionLookup + 'a;

fn pre_start_residual_lookup(
    config: &DeploymentConfig,
    logind_address: Option<&str>,
    expected_owner: &str,
    expected_uid: u32,
    system_seat: &str,
) -> SessionLookup {
    let timeout = Duration::from_millis(config.take_control_timeout_ms);
    let Ok(client) = connect_managed_logind(logind_address, timeout) else {
        return SessionLookup::Unknown;
    };
    let Ok(Some(owner)) = client.current_owner() else {
        return SessionLookup::Unknown;
    };
    if owner != expected_owner {
        return SessionLookup::Unknown;
    }
    logind_residual_session(&client, &owner, expected_uid, system_seat, None)
}

fn production_reconcile_evidence(
    record: &TrustedStartupRecord,
    config: &DeploymentConfig,
    systemd: &dyn SystemdManager,
    logind_address: Option<&str>,
    _store: &TrustedStartupStore,
    local: LocalReconcileFacts,
) -> ReconcileEvidence {
    let timeout = Duration::from_millis(config.take_control_timeout_ms);
    let mut manager_authority_matches = systemd.systemd_version(None).is_ok();
    let mut live_units = Vec::new();
    let mut start_job_quiescent = false;
    if manager_authority_matches {
        match collect_unit_live_state(systemd, &record.unit_instance) {
            Ok((units, quiescent)) => {
                live_units = units;
                start_job_quiescent = quiescent;
            }
            Err(_) => manager_authority_matches = false,
        }
    }
    let mut logind_readable = false;
    let mut logind_authority_matches = false;
    let mut old_session = SessionLookup::Unknown;
    let mut reverse_lookup_session = None;
    let mut control_client_disconnected = None;
    let live_anchor = live_process_from_record(record.anchor_pid, record.anchor_start_time);
    if let Ok(client) = connect_managed_logind(logind_address, timeout) {
        let current_bus_id = client.bus_id().ok();
        if let Ok(Some(owner)) = client.current_owner() {
            logind_readable = true;
            let bus_matches = record
                .bus_id
                .as_deref()
                .is_none_or(|expected| current_bus_id.as_deref() == Some(expected));
            logind_authority_matches = bus_matches
                && record
                    .logind_owner
                    .as_deref()
                    .is_none_or(|expected| expected == owner);
            if logind_authority_matches {
                if let Some(session_id) = record.session_id.as_deref() {
                    match client.get_session(&owner, session_id) {
                        Ok(path) => match client.session_props(&owner, &path) {
                            Ok(props) => {
                                old_session =
                                    SessionLookup::Present(live_session_from_logind(&props, false));
                            }
                            Err(_) => old_session = SessionLookup::Unknown,
                        },
                        Err(err) if is_missing_session_error(&err) => {
                            old_session = SessionLookup::Missing;
                            if let (Some(anchor_pid), Some(_)) =
                                (record.anchor_pid, live_anchor.as_ref())
                            {
                                if let Ok(path) = client.get_session_by_pid(&owner, anchor_pid) {
                                    if let Ok(props) = client.session_props(&owner, &path) {
                                        let session = live_session_from_logind(&props, true);
                                        if session.leader == anchor_pid
                                            && session.uid == record.expected_uid
                                            && session.seat == record.system_seat
                                            && session.class == "greeter"
                                        {
                                            reverse_lookup_session = Some(session);
                                        }
                                    }
                                }
                            }
                        }
                        Err(_) => {}
                    }
                } else if !record.pam_allowed {
                    old_session = logind_residual_session(
                        &client,
                        &owner,
                        record.expected_uid,
                        &record.system_seat,
                        None,
                    );
                } else if let (Some(anchor_pid), Some(_)) =
                    (record.anchor_pid, live_anchor.as_ref())
                {
                    // Only a still-live, recorded creator can prove no
                    // Session was created (or reverse-look-up its own).
                    match client.get_session_by_pid(&owner, anchor_pid) {
                        Ok(path) => {
                            if let Ok(props) = client.session_props(&owner, &path) {
                                let session = live_session_from_logind(&props, true);
                                if session.leader == anchor_pid
                                    && session.uid == record.expected_uid
                                    && session.seat == record.system_seat
                                    && session.class == "greeter"
                                {
                                    reverse_lookup_session = Some(session);
                                }
                            }
                        }
                        Err(err) if is_missing_session_error(&err) => {
                            old_session = logind_residual_session(
                                &client,
                                &owner,
                                record.expected_uid,
                                &record.system_seat,
                                None,
                            );
                        }
                        Err(_) => {}
                    }
                } else {
                    old_session = logind_residual_session(
                        &client,
                        &owner,
                        record.expected_uid,
                        &record.system_seat,
                        record.anchor_pid,
                    );
                }
            }
            if let (Some(unique), Some(bus)) = (
                record.control_client_unique_name.as_deref(),
                record.control_bus_id.as_deref(),
            ) {
                if current_bus_id.as_deref() == Some(bus) {
                    if let Ok(has_owner) = client.name_has_owner(unique) {
                        control_client_disconnected = Some(!has_owner);
                    }
                }
            }
        }
    }
    let device_shares_settled = if record.take_control_pending {
        local.device_shares_settled.unwrap_or(false)
    } else {
        true
    };
    let copies_settled = if record.take_control_pending {
        local.copies_settled.unwrap_or(false)
    } else {
        true
    };
    let scanout = if record.take_control_pending {
        local.scanout.unwrap_or(ScanoutSettlement::Unproven)
    } else {
        ScanoutSettlement::Stopped
    };
    // A still-live original creator is the only production holder of the
    // same PAM handle that can close a created-but-not-delivered Session.
    // Require the live unit's InvocationID, the recorded anchor PID/start
    // time and a pidfd that still points at that exact process.
    let anchor_unit_matches = live_units.len() == 1
        && record.invocation_id.is_some()
        && live_units[0].unit == record.unit_instance
        && live_units[0].invocation_id == record.invocation_id;
    let pam_handle_live = record.pam_allowed
        && anchor_unit_matches
        && live_anchor
            .as_ref()
            .is_some_and(|anchor| anchor.pidfd_alive && anchor.pidfd_points_to_pid);
    ReconcileEvidence {
        manager_authority_matches,
        logind_authority_matches,
        logind_readable,
        live_units,
        start_job_quiescent,
        live_bootstrap: live_process_from_record(record.bootstrap_pid, record.bootstrap_start_time),
        live_anchor,
        old_session,
        reverse_lookup_session,
        pam_handle_live,
        control_client_disconnected,
        device_shares_settled,
        copies_settled,
        scanout,
        rescue: None,
        rescue_evidence_key: Some(config.rescue_evidence_key),
    }
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn start_supervised_unit_anchor(
    config: &DeploymentConfig,
    config_path: &Path,
    systemd: &Arc<dyn SystemdManager>,
    store: Option<&Arc<TrustedStartupStore>>,
    logind_address: Option<&str>,
    registry: &Arc<Mutex<StartupRegistry>>,
    deployment_seat: &DeploymentSeat,
    seat_id: u64,
    service_generation: u64,
    seat_probe_generation: u64,
    logind_owner: &str,
    bus_id: &str,
    residual: &ResidualLookup<'_>,
    initial_state: &dyn Fn() -> InitialStateEvidence,
) -> Result<(AnchorGuard, Arc<Mutex<TrustedStartupRecord>>), String> {
    let reconcile_evidence = |record: &TrustedStartupRecord| {
        production_reconcile_evidence(
            record,
            config,
            systemd.as_ref(),
            logind_address,
            store
                .expect("test wrapper requires a trusted startup store")
                .as_ref(),
            LocalReconcileFacts::default(),
        )
    };
    start_supervised_unit_anchor_inner(
        config,
        config_path,
        systemd,
        store,
        logind_address,
        registry,
        deployment_seat,
        seat_id,
        service_generation,
        seat_probe_generation,
        logind_owner,
        bus_id,
        residual,
        initial_state,
        &reconcile_evidence,
        None,
    )
}

/// The one-shot admission right produced by this startup reconciliation for
/// one exact unit instance. It can only be created by consuming a
/// [`ReconcilePermits`] entry and is consumed again by the admission itself,
/// so a settled old record never becomes a reusable empty-state permit.
struct ReconcilePermit {
    unit_instance: String,
}

/// Permits created from records proven exited/released by this pass.
struct ReconcilePermits {
    remaining: Mutex<BTreeSet<String>>,
}

impl ReconcilePermits {
    fn from_report(report: &crate::anchor::ReconciliationReport) -> Self {
        Self {
            remaining: Mutex::new(report.deleted_records.iter().cloned().collect()),
        }
    }

    fn consume(&self, unit_instance: &str) -> Option<ReconcilePermit> {
        let mut remaining = self.remaining.lock().expect("reconcile permits");
        remaining.remove(unit_instance).then_some(ReconcilePermit {
            unit_instance: unit_instance.to_string(),
        })
    }
}

/// Close a created-but-not-delivered Session only through the still-live,
/// exactly proven original creator. The anchor owns the same PAM handle that
/// created the Session; signalling that exact process makes it run its paired
/// PAM close. The current manager, anchor identity, logind authority and
/// Session object are all re-proved immediately before the signal, and the
/// close is only settled when the current logind authority confirms the old
/// Session object is gone. A replaced PID, start time, unit invocation or
/// pidfd receives zero signals and zero process exit is treated as close
/// evidence.
fn production_close_original_session(
    record: &TrustedStartupRecord,
    session_id: &str,
    config: &DeploymentConfig,
    config_path: &Path,
    systemd: &dyn SystemdManager,
    logind_address: Option<&str>,
    registry: Option<&Arc<Mutex<StartupRegistry>>>,
) -> bool {
    let timeout = Duration::from_millis(config.take_control_timeout_ms);
    let Ok(client) = connect_managed_logind(logind_address, timeout) else {
        return false;
    };
    let mut session_close = || registry.and_then(|registry| paired_session_close(registry, record));
    close_original_session_with_authority(
        record,
        session_id,
        config,
        config_path,
        systemd,
        &client,
        &mut session_close,
    )
}

fn paired_session_close(
    registry: &Arc<Mutex<StartupRegistry>>,
    record: &TrustedStartupRecord,
) -> Option<GreeterSessionClose> {
    let invocation_id = record.invocation_id.as_deref()?;
    let anchor_pid = record.anchor_pid?;
    registry
        .lock()
        .expect("anchor registry")
        .session_close(invocation_id, anchor_pid)
}

fn wait_for_paired_close(
    registry: &Arc<Mutex<StartupRegistry>>,
    record: &TrustedStartupRecord,
    timeout: Duration,
) -> bool {
    if !record.pam_allowed {
        return true;
    }
    let deadline = Instant::now() + timeout;
    loop {
        match paired_session_close(registry, record) {
            Some(close) => return close.closed(),
            None => {
                // Without an accepted anchor this registry can never receive a
                // paired close report, so waiting would not add evidence.
                let evidence_possible = record.invocation_id.as_deref().is_some_and(|id| {
                    registry
                        .lock()
                        .expect("anchor registry")
                        .accepted(id)
                        .is_some()
                });
                if !evidence_possible || Instant::now() >= deadline {
                    return false;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }
}

trait CloseSessionAuthority {
    fn current_owner(&self) -> Result<Option<String>, LogindError>;
    fn bus_id(&self) -> Result<String, LogindError>;
    fn get_session(&self, owner: &str, session_id: &str) -> Result<String, LogindError>;
    fn session_props(&self, owner: &str, path: &str) -> Result<LogindSession, LogindError>;
    fn get_session_by_pid(&self, owner: &str, pid: u32) -> Result<String, LogindError>;
}

impl CloseSessionAuthority for LogindClient {
    fn current_owner(&self) -> Result<Option<String>, LogindError> {
        LogindClient::current_owner(self)
    }

    fn bus_id(&self) -> Result<String, LogindError> {
        LogindClient::bus_id(self)
    }

    fn get_session(&self, owner: &str, session_id: &str) -> Result<String, LogindError> {
        LogindClient::get_session(self, owner, session_id)
    }

    fn session_props(&self, owner: &str, path: &str) -> Result<LogindSession, LogindError> {
        LogindClient::session_props(self, owner, path)
    }

    fn get_session_by_pid(&self, owner: &str, pid: u32) -> Result<String, LogindError> {
        LogindClient::get_session_by_pid(self, owner, pid)
    }
}

fn close_original_session_with_authority(
    record: &TrustedStartupRecord,
    session_id: &str,
    config: &DeploymentConfig,
    config_path: &Path,
    systemd: &dyn SystemdManager,
    client: &dyn CloseSessionAuthority,
    session_close: &mut dyn FnMut() -> Option<GreeterSessionClose>,
) -> bool {
    if !record.pam_allowed || record.session_id.as_deref() != Some(session_id) {
        return false;
    }
    let (Some(pid), Some(start_time)) = (record.anchor_pid, record.anchor_start_time) else {
        return false;
    };
    let (Some(invocation_id), Some(bootstrap_pid), Some(bootstrap_start_time)) = (
        record.invocation_id.as_deref(),
        record.bootstrap_pid,
        record.bootstrap_start_time,
    ) else {
        return false;
    };
    if record.stage == StartupStage::BeforeStartUnit {
        return false;
    }
    // The created Session belongs to the currently supervised unit instance.
    // A replaced unit invocation, MainPID or start time has no close right.
    if !current_bootstrap_unit_matches(
        systemd,
        config,
        config_path,
        &record.unit_instance,
        invocation_id,
        bootstrap_pid,
        bootstrap_start_time,
    ) {
        return false;
    }
    let Some(anchor) = live_process_from_record(Some(pid), Some(start_time)) else {
        return false;
    };
    if anchor.pid != pid || !anchor.pidfd_alive || !anchor.pidfd_points_to_pid {
        return false;
    }
    let Ok(pidfd) = pidfd_open(pid) else {
        return false;
    };
    if !pidfd_is_alive(pidfd.as_raw_fd())
        || pidfd_process(pidfd.as_raw_fd()).ok() != Some(pid)
        || crate::proc::process_has_exited(pid)
        || crate::proc::process_start_time(pid) != Some(start_time)
    {
        return false;
    }
    let Ok(Some(owner)) = client.current_owner() else {
        return false;
    };
    if record
        .logind_owner
        .as_deref()
        .is_some_and(|expected| expected != owner)
    {
        return false;
    }
    if record
        .bus_id
        .as_deref()
        .is_some_and(|expected| client.bus_id().ok().as_deref() != Some(expected))
    {
        return false;
    }
    let Ok(path) = client.get_session(&owner, session_id) else {
        return false;
    };
    let Ok(props) = client.session_props(&owner, &path) else {
        return false;
    };
    if props.id != session_id
        || props.leader != pid
        || props.uid != record.expected_uid
        || props.seat != record.system_seat
        || props.class != "greeter"
        || record
            .session_path
            .as_deref()
            .is_some_and(|expected| expected != props.path)
        || record
            .session_scope
            .as_deref()
            .is_some_and(|expected| expected != props.scope)
        || record
            .session_timestamp_monotonic
            .is_some_and(|expected| expected != props.timestamp_monotonic)
    {
        return false;
    }
    // Both current logind lookups must resolve the same still-created object.
    if client.get_session_by_pid(&owner, pid).ok().as_deref() != Some(path.as_str()) {
        return false;
    }
    if client.current_owner().ok().flatten().as_deref() != Some(owner.as_str()) {
        return false;
    }
    // Only after the exact original creator identity and its current Session
    // association are proven may its paired PAM close be requested.
    if !pidfd_signal(pidfd.as_raw_fd(), nix::sys::signal::Signal::SIGTERM) {
        return false;
    }
    let deadline = Instant::now() + Duration::from_millis(config.session_start_timeout_ms);
    let mut session_absent = false;
    loop {
        if client.current_owner().ok().flatten().as_deref() != Some(owner.as_str()) {
            return false;
        }
        // The same anchor that opened the greeter PAM handle must report its
        // paired close statuses. A removed logind Session only proves the
        // object is gone; without that close evidence the record stays
        // isolated so a failed `pam_close_session`/`pam_end` cannot be
        // mistaken for a settled session.
        let close = session_close();
        if let Some(close) = close {
            if !close.closed() {
                return false;
            }
        }
        match client.get_session(&owner, session_id) {
            Err(err) if is_missing_session_error(&err) => session_absent = true,
            Ok(_) => {}
            Err(_) => {}
        }
        if session_absent && close.is_some_and(|close| close.closed()) {
            return client.current_owner().ok().flatten().as_deref() == Some(owner.as_str());
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[allow(clippy::too_many_arguments)]
fn start_supervised_unit_anchor_inner(
    config: &DeploymentConfig,
    config_path: &Path,
    systemd: &Arc<dyn SystemdManager>,
    store: Option<&Arc<TrustedStartupStore>>,
    logind_address: Option<&str>,
    registry: &Arc<Mutex<StartupRegistry>>,
    deployment_seat: &DeploymentSeat,
    seat_id: u64,
    service_generation: u64,
    seat_probe_generation: u64,
    logind_owner: &str,
    bus_id: &str,
    residual: &ResidualLookup<'_>,
    initial_state: &dyn Fn() -> InitialStateEvidence,
    reconcile_evidence: &dyn Fn(&TrustedStartupRecord) -> ReconcileEvidence,
    permit: Option<&ReconcilePermit>,
) -> Result<(AnchorGuard, Arc<Mutex<TrustedStartupRecord>>), String> {
    let unit_instance = config
        .unit_for_system_seat(&deployment_seat.system_seat)
        .map_err(|err| err.to_string())?;
    let template_unit = config.template_unit_name().map_err(|err| err.to_string())?;
    if let Some(store) = store {
        if let Some(existing) = store.read(&unit_instance).map_err(|err| err.to_string())? {
            let evidence = reconcile_evidence(&existing);
            let mut decision = reconcile_startup_record(&existing, &evidence);
            if let Some(session_id) = decision.may_close_session.clone() {
                if production_close_original_session(
                    &existing,
                    &session_id,
                    config,
                    config_path,
                    systemd.as_ref(),
                    logind_address,
                    Some(registry),
                ) {
                    let after_close = reconcile_evidence(&existing);
                    decision = reconcile_startup_record(&existing, &after_close);
                } else {
                    decision.delete_record = false;
                    decision.retain_record = true;
                }
                decision.may_close_session = None;
            }
            if decision.delete_record {
                store
                    .delete(&unit_instance)
                    .map_err(|err| format!("delete reconciled record: {err}"))?;
                if store
                    .read(&unit_instance)
                    .map_err(|err| format!("verify reconciled record deletion: {err}"))?
                    .is_some()
                {
                    return Err(format!(
                        "unit instance {unit_instance} record remained after reconciliation"
                    ));
                }
            } else {
                return Err(format!(
                    "unit instance {unit_instance} still has an unsettled trusted record; keep it isolated"
                ));
            }
        }
    }
    if let Some(permit) = permit {
        if permit.unit_instance != unit_instance {
            return Err(format!(
                "reconciliation permit is for {} instead of {unit_instance}",
                permit.unit_instance
            ));
        }
        if store.is_some_and(|store| !matches!(store.read(&unit_instance), Ok(None))) {
            return Err(format!(
                "reconciliation permit for {unit_instance} is no longer backed by an absent final record"
            ));
        }
    }
    let evidence = initial_state();
    if !no_record_initial_state_proven(&evidence) {
        return Err(format!(
            "unit instance {unit_instance} has no final record and the empty initial state is not independently proven; keep isolated"
        ));
    }
    let installed = match systemd.template_installation(None, &template_unit) {
        Ok(Some(installed)) => installed,
        Ok(None) => {
            return Err(format!(
                "per-seat unit template {template_unit} is not installed"
            ))
        }
        Err(err) => return Err(format!("per-seat unit template {template_unit}: {err}")),
    };
    validate_installed_template(
        &installed,
        config.service_uid,
        &config.service_account,
        &config.anchor_executable,
        config_path,
    )?;
    let template_fragment = installed.path.clone();
    let expected_slice =
        crate::anchor::expected_template_slice(&template_unit, &installed.fragment_text)?;
    match systemd.unit_snapshot(None, &unit_instance) {
        Ok(Some(snapshot)) => {
            validate_effective_unit(
                &snapshot,
                &unit_instance,
                &template_unit,
                &template_fragment,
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
        }
        Ok(None) => {
            return Err(format!(
                "per-seat unit instance {unit_instance} is not loadable from the installed template {template_unit}"
            ))
        }
        Err(err) => return Err(format!("unit instance {unit_instance}: {err}")),
    }
    let boot_id = match store {
        Some(store) => store.boot_id().to_string(),
        None => crate::anchor::read_kernel_boot_id().map_err(|err| err.to_string())?,
    };
    let pre_record = TrustedStartupRecord {
        version: 1,
        boot_id,
        stage: StartupStage::BeforeStartUnit,
        service_generation,
        seat_probe_generation,
        logical_seat_id: seat_id,
        system_seat: deployment_seat.system_seat.clone(),
        expected_uid: config.service_uid,
        unit_instance: unit_instance.clone(),
        template_unit: template_unit.clone(),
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
    };
    pre_record.validate().map_err(|err| err.to_string())?;
    // A new generation must prove there is no residual old Session before the
    // pre-start record is committed or StartUnit is issued.
    residual_clear_from_lookup(residual(
        config,
        logind_address,
        logind_owner,
        pre_record.expected_uid,
        &pre_record.system_seat,
    ))
    .map_err(|err| format!("new generation blocked for {unit_instance}: {err}"))?;
    if let Some(store) = store {
        store
            .commit_and_read_back(&pre_record)
            .map_err(|err| format!("pre-StartUnit record: {err}"))?;
    }
    let start_result = systemd.start_unit_fail(None, &unit_instance);
    let deadline = Instant::now() + Duration::from_millis(config.session_start_timeout_ms);
    let mut identity: Option<(String, u32, u64)> = None;
    let mut failure_reason: Option<String> = None;
    let mut timed_out = false;
    let mut effective_unit_failed = false;
    let mut start_rejected = false;
    match start_result {
        Ok(_) => loop {
            match systemd.unit_snapshot(None, &unit_instance) {
                Ok(Some(snapshot)) => {
                    if let Err(err) = validate_effective_unit(
                        &snapshot,
                        &unit_instance,
                        &template_unit,
                        &template_fragment,
                        &expected_slice,
                        &config.anchor_executable,
                        config_path,
                        &config.service_account,
                    ) {
                        effective_unit_failed = true;
                        failure_reason =
                            Some(format!("effective unit invalid after StartUnit: {err}"));
                        break;
                    }
                    if snapshot.is_active_or_queued() {
                        if let (Some(invocation), Some(pid), Some(start)) = (
                            snapshot.invocation_id.clone(),
                            snapshot.main_pid,
                            snapshot.main_pid_start_time,
                        ) {
                            identity = Some((invocation, pid, start));
                            break;
                        }
                    }
                }
                Ok(None) => {
                    failure_reason = Some("unit instance disappeared after StartUnit".to_string());
                    break;
                }
                Err(err) => {
                    failure_reason = Some(format!("unit query failed after StartUnit: {err}"));
                    break;
                }
            }
            if Instant::now() >= deadline {
                timed_out = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        },
        Err(StartUnitError::Rejected(reason)) => {
            start_rejected = true;
            failure_reason = Some(format!(
                "StartUnit({unit_instance}, fail) rejected: {reason}"
            ));
        }
        Err(StartUnitError::Refused(reason)) => {
            start_rejected = true;
            failure_reason = Some(format!(
                "StartUnit({unit_instance}, fail) refused: {reason}"
            ));
        }
        Err(StartUnitError::Unknown(reason)) => {
            failure_reason = Some(format!("StartUnit receipt unknown: {reason}"));
        }
    }
    if identity.is_none() && effective_unit_failed {
        // An instance was observed but its effective unit is not the packaged
        // template / has conflicting drop-ins. Never adopt or delete it here;
        // the pre-start record is retained for isolation.
        return Err(format!(
            "unit {unit_instance} needs isolation after StartUnit: {}",
            failure_reason.unwrap_or_else(|| "effective unit invalid".to_string())
        ));
    }
    if identity.is_none() && timed_out {
        // A late instance must not be adopted after the observation window:
        // only a manager-confirmed idle unit may drop the pre-start record.
        let residual_clear = residual(
            config,
            logind_address,
            logind_owner,
            pre_record.expected_uid,
            &pre_record.system_seat,
        ) == SessionLookup::Missing;
        match collect_unit_live_state(systemd.as_ref(), &unit_instance) {
            Ok((live_units, quiescent))
                if residual_clear && live_units.is_empty() && quiescent =>
            {
                if let Some(store) = store {
                    store
                        .delete(&unit_instance)
                        .map_err(|err| format!("delete timed-out pre-start record: {err}"))?;
                    if store
                        .read(&unit_instance)
                        .map_err(|err| format!("verify timed-out pre-start record: {err}"))?
                        .is_some()
                    {
                        return Err(format!(
                            "unit {unit_instance} timed-out pre-start record remained after reconciliation"
                        ));
                    }
                }
                return Err(format!(
                    "StartUnit({unit_instance}, fail) timed out before an instance was proven"
                ));
            }
            _ => {
                return Err(format!(
                    "StartUnit({unit_instance}, fail) timed out with an unproven live instance; record retained for isolation"
                ))
            }
        }
    }
    if identity.is_none() {
        let (live_units, quiescent) = collect_unit_live_state(systemd.as_ref(), &unit_instance)
            .map_err(|err| {
                format!(
                    "unit {unit_instance} live state could not be read for unknown StartUnit: {err}"
                )
            })?;
        let bootstrap_pidfd_matches = if start_rejected {
            // A manager-rejected StartUnit never authorises adopting an
            // instance that happens to carry this name.
            live_units.first().map(|_| false)
        } else {
            live_units.first().and_then(|unit| {
                let pid = unit.main_pid?;
                let start = unit.main_pid_start_time?;
                let pidfd = pidfd_open(pid).ok()?;
                Some(
                    pidfd_is_alive(pidfd.as_raw_fd())
                        && pidfd_process(pidfd.as_raw_fd()).ok() == Some(pid)
                        && crate::proc::process_start_time(pid) == Some(start),
                )
            })
        };
        let old_session = residual(
            config,
            logind_address,
            logind_owner,
            pre_record.expected_uid,
            &pre_record.system_seat,
        );
        // Each obligation is passed independently. A pre-start record proves
        // this attempt never released control/device/scanout, so those
        // values stay unproven here rather than being copied from the Session
        // lookup; only the record stage itself can establish their absence.
        let unknown_evidence = UnknownStartEvidence {
            old_session,
            live_anchor: None,
            anchor_liveness_readable: true,
            control_client_disconnected: None,
            device_shares_settled: false,
            copies_settled: false,
            scanout: ScanoutSettlement::Unproven,
            rescue: None,
            rescue_evidence_key: None,
        };
        match classify_unknown_start_unit(
            &pre_record,
            &live_units,
            quiescent,
            bootstrap_pidfd_matches,
            &unknown_evidence,
        ) {
            StartUnitUnknownOutcome::ContinueWithInstance {
                invocation_id,
                bootstrap_pid,
                bootstrap_start_time,
            } => {
                match systemd.unit_snapshot(None, &unit_instance) {
                    Ok(Some(snapshot)) => validate_effective_unit(
                        &snapshot,
                        &unit_instance,
                        &template_unit,
                        &template_fragment,
                        &expected_slice,
                        &config.anchor_executable,
                        config_path,
                        &config.service_account,
                    )
                    .map_err(|err| {
                        format!(
                            "unit {unit_instance} needs isolation after unknown StartUnit: {err}"
                        )
                    })?,
                    Ok(None) => {
                        return Err(format!(
                            "unit {unit_instance} needs isolation after unknown StartUnit: instance disappeared"
                        ))
                    }
                    Err(err) => {
                        return Err(format!(
                            "unit {unit_instance} needs isolation after unknown StartUnit: {err}"
                        ))
                    }
                }
                identity = Some((invocation_id, bootstrap_pid, bootstrap_start_time));
            }
            StartUnitUnknownOutcome::Exited => {
                if let Some(store) = store {
                    store
                        .delete(&unit_instance)
                        .map_err(|err| format!("delete reconciled pre-start record: {err}"))?;
                    if store
                        .read(&unit_instance)
                        .map_err(|err| format!("verify reconciled pre-start record: {err}"))?
                        .is_some()
                    {
                        return Err(format!(
                            "unit {unit_instance} pre-start record remained after reconciliation"
                        ));
                    }
                }
                return Err(failure_reason.unwrap_or_else(|| {
                    format!("unit {unit_instance} did not produce a live instance")
                }));
            }
            StartUnitUnknownOutcome::Quarantine => {
                return Err(format!(
                    "unit {unit_instance} needs isolation after unknown StartUnit: {}",
                    failure_reason.unwrap_or_else(|| "readback mismatch".to_string())
                ))
            }
        }
    }
    let (invocation_id, bootstrap_pid, bootstrap_start_time) =
        identity.expect("identity resolved above");
    let bootstrap_pidfd = pidfd_open(bootstrap_pid)
        .map_err(|err| format!("bootstrap pidfd for {bootstrap_pid}: {err}"))?;
    if !pidfd_is_alive(bootstrap_pidfd.as_raw_fd())
        || pidfd_process(bootstrap_pidfd.as_raw_fd()).ok() != Some(bootstrap_pid)
        || crate::proc::process_start_time(bootstrap_pid) != Some(bootstrap_start_time)
    {
        return Err("bootstrap process identity did not match the manager readback".to_string());
    }
    registry
        .lock()
        .expect("anchor registry")
        .prepare_bootstrap(
            pre_record,
            invocation_id.clone(),
            config.service_account.clone(),
            bootstrap_pid,
            bootstrap_start_time,
            bootstrap_pidfd,
            bus_id.to_string(),
            logind_owner.to_string(),
        )?;
    let wait_deadline = Instant::now() + Duration::from_millis(config.session_start_timeout_ms);
    let trusted = loop {
        if let Some(record) = registry
            .lock()
            .expect("anchor registry")
            .trusted_record(&invocation_id)
        {
            break record;
        }
        if Instant::now() >= wait_deadline {
            return Err("narrow bootstrap did not complete its protected handoff".to_string());
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let Some(anchor_pid) = trusted.anchor_pid else {
        return Err("trusted record lacks the anchor PID".to_string());
    };
    let Some(anchor_start_time) = trusted.anchor_start_time else {
        return Err("trusted record lacks the anchor start time".to_string());
    };
    let anchor_pidfd =
        pidfd_open(anchor_pid).map_err(|err| format!("anchor pidfd for {anchor_pid}: {err}"))?;
    if !pidfd_is_alive(anchor_pidfd.as_raw_fd())
        || pidfd_process(anchor_pidfd.as_raw_fd()).ok() != Some(anchor_pid)
        || crate::proc::process_start_time(anchor_pid) != Some(anchor_start_time)
    {
        return Err("anchor process identity did not match the recorded handoff".to_string());
    }
    let bootstrap_pidfd = pidfd_open(bootstrap_pid)
        .map_err(|err| format!("bootstrap guard pidfd for {bootstrap_pid}: {err}"))?;
    let record = Arc::new(Mutex::new(trusted.clone()));
    let guard = AnchorGuard::from_systemd_unit(
        unit_instance,
        invocation_id,
        bootstrap_pid,
        bootstrap_start_time,
        Arc::new(bootstrap_pidfd),
        anchor_pid,
        anchor_start_time,
        anchor_pidfd,
        registry.clone(),
        systemd.clone(),
        logind_address.map(str::to_string),
        record.clone(),
    );
    Ok((guard, record))
}

/// Publishes the current generation's ready document at the per-Seat
/// admission boundary.
struct ReadyPublisher {
    path: PathBuf,
    service_generation: u64,
    #[cfg(test)]
    simulate_final_sync_failure: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    simulate_restore_failure: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    simulate_invalidation_failure: std::sync::atomic::AtomicBool,
}

impl ReadyPublisher {
    fn prepare(&self, seats: &[String]) -> Result<PreparedReadyFile, String> {
        let state = ReadyState::new(
            self.service_generation,
            ReadyInput::Disabled,
            ReadyGreeter::Unavailable,
            seats.to_vec(),
            seats.len() as u64,
        )
        .map_err(|err| err.to_string())?;
        prepare_ready_file(&self.path, &state).map_err(|err| err.to_string())
    }

    fn prepare_for_admission(&self, seats: &[String]) -> Result<PreparedReadyFile, String> {
        let prepared = self.prepare(seats)?;
        if let Err(err) = prepared.preflight_final_directory_sync() {
            prepared.abort();
            return Err(err.to_string());
        }
        Ok(prepared)
    }

    fn commit_prepared(&self, prepared: PreparedReadyFile) -> Result<CommittedReadyFile, String> {
        #[cfg(test)]
        if self
            .simulate_final_sync_failure
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            let result = if self
                .simulate_restore_failure
                .load(std::sync::atomic::Ordering::SeqCst)
            {
                if self
                    .simulate_invalidation_failure
                    .load(std::sync::atomic::Ordering::SeqCst)
                {
                    prepared.commit_simulating_dir_sync_restore_and_invalidation_failure()
                } else {
                    prepared.commit_simulating_dir_sync_and_restore_failure()
                }
            } else {
                prepared.commit_simulating_dir_sync_failure()
            };
            return result.map_err(|err| err.to_string());
        }
        prepared.commit_transaction().map_err(|err| err.to_string())
    }

    fn publish(&self, seats: &[String]) -> Result<(), String> {
        self.prepare_for_admission(seats)
            .and_then(|prepared| self.commit_prepared(prepared))
            .and_then(|committed| committed.confirm().map_err(|err| err.to_string()))
    }
}

#[derive(Debug)]
struct SeatAdmissionError {
    name: String,
    message: String,
    ready_publication: bool,
}

/// Commit the candidate-ready document BEFORE admission while a provisional
/// marker keeps formal readback on the previous healthy document. A real
/// final-write failure therefore happens before any record registration,
/// StartUnit, or login exists for the candidate; a later activation failure
/// or recovery failure restores or masks the candidate through that marker.
fn admit_with_ready_publication<G, R>(
    publisher: Option<&ReadyPublisher>,
    active_seats: &mut Vec<String>,
    candidate: &str,
    admit: impl FnOnce() -> Result<G, (String, String)>,
    seat_active: impl Fn(&G) -> bool,
    activate: impl FnOnce(&mut G) -> Result<R, (String, String)>,
    rollback: impl FnOnce(G),
) -> Result<(R, bool), SeatAdmissionError> {
    let committed = match publisher {
        Some(publisher) => {
            let mut seats = active_seats.clone();
            seats.push(candidate.to_string());
            let prepared = match publisher.prepare_for_admission(&seats) {
                Ok(prepared) => prepared,
                Err(err) => {
                    return Err(SeatAdmissionError {
                        name: candidate.to_string(),
                        message: format!("ready file refused before admission: {err}"),
                        ready_publication: true,
                    });
                }
            };
            match publisher.commit_prepared(prepared) {
                Ok(committed) => Some(committed),
                Err(err) => {
                    return Err(SeatAdmissionError {
                        name: candidate.to_string(),
                        message: format!("ready file refused before admission: {err}"),
                        ready_publication: true,
                    });
                }
            }
        }
        None => None,
    };
    let mut guard = match admit() {
        Ok(guard) => guard,
        Err((name, err)) => {
            if let Some(committed) = committed {
                if let Err(rollback_err) = committed.rollback() {
                    return Err(SeatAdmissionError {
                        name,
                        message: format!(
                            "{err}; ready file rollback after admission failure: {rollback_err}"
                        ),
                        ready_publication: true,
                    });
                }
                return Err(SeatAdmissionError {
                    name,
                    message: err,
                    ready_publication: false,
                });
            }
            return Err(SeatAdmissionError {
                name,
                message: err,
                ready_publication: false,
            });
        }
    };
    let active = seat_active(&guard);
    let mut committed = committed;
    if let (Some(publisher), false) = (publisher, active) {
        if let Some(file) = committed.take() {
            if let Err(err) = file.rollback() {
                rollback(guard);
                return Err(SeatAdmissionError {
                    name: candidate.to_string(),
                    message: format!("ready file rollback for inactive Seat: {err}"),
                    ready_publication: true,
                });
            }
        }
        if let Err(err) = publisher.publish(active_seats) {
            rollback(guard);
            return Err(SeatAdmissionError {
                name: candidate.to_string(),
                message: format!("ready file refused for inactive Seat: {err}"),
                ready_publication: true,
            });
        }
    }
    let result = match activate(&mut guard) {
        Ok(result) => result,
        Err((name, err)) => {
            if let Some(committed) = committed {
                if let Err(rollback_err) = committed.rollback() {
                    rollback(guard);
                    return Err(SeatAdmissionError {
                        name,
                        message: format!(
                            "{err}; ready file rollback after activation failure: {rollback_err}"
                        ),
                        ready_publication: true,
                    });
                }
            }
            rollback(guard);
            return Err(SeatAdmissionError {
                name,
                message: err,
                ready_publication: false,
            });
        }
    };
    let mut pending = false;
    if let Some(committed) = committed {
        if committed.confirm().is_err() {
            pending = true;
        }
    }
    if active {
        active_seats.push(candidate.to_string());
    }
    Ok((result, pending))
}

fn retry_pending_ready_publication(
    publisher: Option<&ReadyPublisher>,
    active_seats: &[String],
    pending: &mut bool,
) {
    if !*pending {
        return;
    }
    let Some(publisher) = publisher else {
        *pending = false;
        return;
    };
    if publisher.publish(active_seats).is_ok() {
        *pending = false;
    }
}

/// A legal startup with no admitted Seat still publishes the current
/// generation's empty ready document. It does not clear startup residue or
/// prove login readiness; a real write failure keeps readiness pending.
fn publish_empty_ready_if_no_active_seats(
    publisher: Option<&ReadyPublisher>,
    active_seats: &[String],
    pending: &mut bool,
) {
    if !active_seats.is_empty() {
        return;
    }
    let Some(publisher) = publisher else {
        return;
    };
    if let Err(err) = publisher.publish(active_seats) {
        eprintln!("seatloomd: ready file unavailable for the current empty seat set: {err}");
        *pending = true;
    } else {
        *pending = false;
    }
}

/// Run the formal managed deployment. Missing or invalid release values fail
/// closed before any Seat is exposed; a single Seat failure never prevents an
/// independently proven Seat from starting.
#[allow(clippy::too_many_arguments)]
pub fn run_managed_daemon(
    config_path: &Path,
    outputs: Vec<OutputConfig>,
    producer_socket: PathBuf,
    control_socket: PathBuf,
    authority_uid: u32,
    auth: Option<Arc<dyn Authenticator>>,
    session_launcher: Option<Arc<dyn SessionLauncher>>,
    session_command: PathBuf,
    session_args: Vec<String>,
    ready_file: Option<PathBuf>,
    logind_address: Option<String>,
    input_authority_socket: Option<PathBuf>,
) -> Result<(), String> {
    let config = DeploymentConfig::load(config_path).map_err(|err| err.to_string())?;
    crate::anchor::resolve_service_account(&config.service_account, config.service_uid)?;
    if nix::unistd::Uid::effective().as_raw() != config.service_uid {
        return Err(format!(
            "seatloomd must run as the deployment service account {} (UID {}); no UID fallback",
            config.service_account, config.service_uid
        ));
    }
    if config.anchor_entry != "session-anchor" {
        return Err(
            "unconfigured: the configured fixed anchor entry is not supported by this build"
                .to_string(),
        );
    }
    if session_command != config.user_session_entry {
        return Err(
            "unconfigured: --session-command does not match the protected user_session_entry"
                .to_string(),
        );
    }
    let channel_parent = config
        .channel_path
        .parent()
        .ok_or_else(|| "unconfigured: protected channel path has no parent".to_string())?;
    if !channel_parent.exists() {
        return Err(format!(
            "unconfigured: protected channel directory {} is missing",
            channel_parent.display()
        ));
    }
    let rescue_channel_parent = config
        .rescue_channel_path
        .parent()
        .ok_or_else(|| "unconfigured: protected rescue channel path has no parent".to_string())?;
    if !rescue_channel_parent.exists() {
        return Err(format!(
            "unconfigured: protected rescue channel directory {} is missing",
            rescue_channel_parent.display()
        ));
    }
    let service_generation = current_service_generation();
    let call_timeout = Duration::from_millis(config.take_control_timeout_ms);
    let store = Arc::new(
        TrustedStartupStore::open_production(config.service_uid)
            .map_err(|err| format!("trusted startup records unavailable: {err}"))?,
    );
    let systemd_client = SystemdDbusClient::connect_system(call_timeout)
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
    let logind_version = connect_managed_logind(logind_address.as_deref(), call_timeout)
        .map_err(|err| format!("logind manager unavailable: {err}"))?
        .systemd_manager_version()
        .map_err(|err| format!("logind version source unavailable: {err}"))?;
    if logind_version < config.logind_version_min {
        return Err(format!(
            "unconfigured: logind {logind_version} is below the declared supported minimum {}",
            config.logind_version_min
        ));
    }
    let systemd: Arc<dyn SystemdManager> = Arc::new(systemd_client);
    let mut configured_units = Vec::new();
    for seat in &config.seats {
        configured_units.push((
            config
                .unit_for_system_seat(&seat.system_seat)
                .map_err(|err| err.to_string())?,
            seat.system_seat.clone(),
        ));
    }
    let mut reconcile_evidence = |record: &TrustedStartupRecord| {
        production_reconcile_evidence(
            record,
            &config,
            systemd.as_ref(),
            logind_address.as_deref(),
            &store,
            LocalReconcileFacts::default(),
        )
    };
    let mut close_session = |record: &TrustedStartupRecord, session_id: &str| {
        production_close_original_session(
            record,
            session_id,
            &config,
            config_path,
            systemd.as_ref(),
            logind_address.as_deref(),
            None,
        )
    };
    let reconciliation = reconcile_trusted_records_with_session_closer(
        &store,
        &configured_units,
        &mut reconcile_evidence,
        &mut close_session,
    )
    .map_err(|err| format!("startup record reconciliation failed: {err}"))?;
    if reconciliation.unlocated_untrusted {
        return Err(
            "untrusted startup record cannot be located to a deployment seat; refusing all candidates"
                .to_string(),
        );
    }
    for retained in &reconciliation.retained_records {
        eprintln!("seatloomd: retained trusted startup record {retained} (isolated)");
    }
    for deleted in &reconciliation.deleted_records {
        eprintln!("seatloomd: reconciled and removed startup record {deleted}");
    }
    // Only records proven exited/released by this reconciliation pass may
    // admit one activation of the same configured instance.
    let permits = ReconcilePermits::from_report(&reconciliation);
    let quarantined_seats = reconciliation.quarantined_seats;
    let mut startup_registry = StartupRegistry::new(
        Some(config.anchor_executable.clone()),
        Duration::from_millis(config.session_start_timeout_ms),
    );
    startup_registry.set_store(store.clone());
    {
        let verifier_systemd = systemd.clone();
        let verifier_config = config.clone();
        let verifier_config_path = config_path.to_path_buf();
        startup_registry.set_bootstrap_verifier(Arc::new(
            move |unit_instance, invocation_id, bootstrap_pid, bootstrap_start_time| {
                current_bootstrap_unit_matches(
                    verifier_systemd.as_ref(),
                    &verifier_config,
                    &verifier_config_path,
                    unit_instance,
                    invocation_id,
                    bootstrap_pid,
                    bootstrap_start_time,
                )
            },
        ));
    }
    startup_registry.require_supervised_bootstrap();
    startup_registry.set_session_hook(production_session_hook(
        store.clone(),
        logind_address.clone(),
        call_timeout,
    ));
    let registry = Arc::new(Mutex::new(startup_registry));
    let channel = AnchorChannel::bind(
        &config.channel_path,
        config.channel_mode,
        config.service_uid,
        registry.clone(),
    )
    .map_err(|err| format!("protected anchor channel unavailable: {err}"))?;
    let rescue_gate = Arc::new(Mutex::new(
        RescueGate::new(config.rescue_replay_window_ms)
            .map_err(|err| format!("unconfigured: {err}"))?,
    ));
    let rescue_authority: Arc<dyn RescueAuthority> = Arc::new(ProductionRescueAuthority {
        config: Arc::new(config.clone()),
        systemd: systemd.clone(),
        store: store.clone(),
        logind_address: logind_address.clone(),
        service_generation,
    });
    let rescue_clock: Arc<dyn Fn() -> u64 + Send + Sync> = Arc::new(monotonic_ns);
    let mut rescue_channel = RescueChannel::bind(
        &config.rescue_channel_path,
        config.rescue_channel_mode,
        rescue_gate,
        rescue_authority,
        rescue_clock,
    )
    .map_err(|err| format!("protected rescue channel unavailable: {err}"))?;

    let clock = Arc::new(SystemClock);
    let total_seats = config.seats.len();
    let mut supervisor = SeatSupervisor::new(control_socket.clone(), authority_uid);
    if let Err(err) = supervisor.start_public_control() {
        drop(channel);
        rescue_channel.stop();
        supervisor.stop();
        return Err(format!("public control endpoint failed: {err}"));
    }
    if let Some(socket) = input_authority_socket.as_deref() {
        if let Err(err) = supervisor.start_input_authority(socket) {
            drop(channel);
            rescue_channel.stop();
            supervisor.stop();
            return Err(format!("input authority endpoint failed: {err}"));
        }
    }
    let ready_publisher = ready_file.as_ref().map(|path| ReadyPublisher {
        path: path.clone(),
        service_generation,
        #[cfg(test)]
        simulate_final_sync_failure: std::sync::atomic::AtomicBool::new(false),
        #[cfg(test)]
        simulate_restore_failure: std::sync::atomic::AtomicBool::new(false),
        #[cfg(test)]
        simulate_invalidation_failure: std::sync::atomic::AtomicBool::new(false),
    });
    if let Some(path) = ready_file.as_deref() {
        let _ = remove_leftover_temporaries(path);
    }
    let mut shared_inputs = Vec::new();
    for (index, seat) in config.seats.iter().enumerate() {
        if let Ok(node) = crate::managed_session::DeviceNode::from_card_path(&seat.card) {
            shared_inputs.push((index as u64 + 1, node.control_domain()));
        }
    }
    let shared = shared_control_domains(&shared_inputs);
    let context = ManagedRuntimeContext {
        config: &config,
        config_path,
        total_seats,
        outputs: &outputs,
        producer_socket: &producer_socket,
        control_socket: &control_socket,
        authority_uid,
        auth: &auth,
        session_launcher: &session_launcher,
        session_args: &session_args,
        clock: &clock,
    };
    let mut running: Vec<RunningSeat> = Vec::new();
    let mut active_ready_seats: Vec<String> = Vec::new();
    let mut ready_publication_pending = false;
    // The configured seats are candidates only: the current logind authority
    // must list the SystemSeat and the ready document must be preparable
    // before an anchor is spawned or a unit is started for the Seat.
    for (index, deployment_seat) in config.seats.iter().enumerate() {
        let seat_id = index as u64 + 1;
        if quarantined_seats.contains(&deployment_seat.system_seat) {
            eprintln!(
                "seatloomd: seat {} is isolated by an unsettled trusted startup record",
                deployment_seat.logical_seat
            );
            continue;
        }
        let quarantined = shared.contains(&seat_id);
        let candidate = deployment_seat.logical_seat.clone();
        let outcome = admit_with_ready_publication(
            ready_publisher.as_ref(),
            &mut active_ready_seats,
            &candidate,
            || {
                open_managed_seat(
                    &config,
                    config_path,
                    &registry,
                    &store,
                    &systemd,
                    logind_address.as_deref(),
                    index,
                    deployment_seat,
                    seat_id,
                    service_generation,
                    Some(&permits),
                )
            },
            |seat| {
                seat.session
                    .lock()
                    .expect("managed session")
                    .is_device_active()
            },
            |opened| {
                let runtime = start_managed_seat(&context, opened, quarantined)?;
                let anchor = opened.anchor.take().ok_or_else(|| {
                    (candidate.clone(), "opened seat lost its anchor".to_string())
                })?;
                let session = opened.session.clone();
                supervisor.add(runtime);
                Ok(RunningSeat {
                    session,
                    anchor: Some(anchor),
                })
            },
            |opened| {
                abort_opened_seat(
                    &config,
                    &store,
                    systemd.as_ref(),
                    logind_address.as_deref(),
                    &registry,
                    opened,
                )
            },
        );
        match outcome {
            Ok((running_seat, pending)) => {
                if pending {
                    ready_publication_pending = true;
                }
                running.push(running_seat);
            }
            Err(err) => {
                if err.ready_publication {
                    ready_publication_pending = true;
                }
                eprintln!("seatloomd: seat {}: {}", err.name, err.message);
            }
        }
    }
    publish_empty_ready_if_no_active_seats(
        ready_publisher.as_ref(),
        &active_ready_seats,
        &mut ready_publication_pending,
    );
    println!(
        "seatloomd: managed deployment ready seats={}",
        supervisor.seats().count()
    );
    STOPPING.store(false, std::sync::atomic::Ordering::SeqCst);
    for sig in [nix::libc::SIGTERM, nix::libc::SIGINT] {
        // SAFETY: the handler only writes an atomic boolean.
        unsafe {
            let _ = nix::libc::signal(sig, stop_handler as *const () as nix::libc::sighandler_t);
        }
    }
    while !STOPPING.load(std::sync::atomic::Ordering::SeqCst) {
        retry_pending_ready_publication(
            ready_publisher.as_ref(),
            &active_ready_seats,
            &mut ready_publication_pending,
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    drop(channel);
    rescue_channel.stop();
    for seat in &mut running {
        seat.close();
    }
    supervisor.stop();
    Ok(())
}

/// Shared context for the formal managed entry's per-Seat helpers.
struct ManagedRuntimeContext<'a> {
    config: &'a DeploymentConfig,
    config_path: &'a Path,
    total_seats: usize,
    outputs: &'a [OutputConfig],
    producer_socket: &'a Path,
    control_socket: &'a Path,
    authority_uid: u32,
    auth: &'a Option<Arc<dyn Authenticator>>,
    session_launcher: &'a Option<Arc<dyn SessionLauncher>>,
    session_args: &'a [String],
    clock: &'a Arc<SystemClock>,
}

/// One managed Seat that has passed the proof chain and has a live runtime.
struct RunningSeat {
    session: Arc<Mutex<ManagedSeatSession>>,
    anchor: Option<AnchorGuard>,
}

impl RunningSeat {
    /// Close the proven device/control session and then let the anchor guard
    /// shut down its exact supervised unit instance. No worker is joined here.
    fn close(&mut self) {
        self.session.lock().expect("managed session").close();
        self.anchor.take();
    }
}

fn finalize_trusted_record(
    config: &DeploymentConfig,
    store: &TrustedStartupStore,
    systemd: &dyn SystemdManager,
    logind_address: Option<&str>,
    registry: &Arc<Mutex<StartupRegistry>>,
    record: &TrustedStartupRecord,
    local: LocalReconcileFacts,
) -> ReconcileOutcome {
    let evidence =
        production_reconcile_evidence(record, config, systemd, logind_address, store, local);
    let mut decision = reconcile_startup_record(record, &evidence);
    // PAM release is only settled by the same anchor's paired close result.
    // If that result is missing or reports a failed close, keep the record
    // isolated instead of deleting it on logind's Session absence alone.
    if decision.delete_record
        && !wait_for_paired_close(
            registry,
            record,
            Duration::from_millis(config.session_start_timeout_ms),
        )
    {
        decision.outcome = ReconcileOutcome::Quarantine;
        decision.delete_record = false;
        decision.retain_record = true;
    }
    if decision.delete_record {
        match store.delete(&record.unit_instance) {
            Ok(_) => match store.read(&record.unit_instance) {
                Ok(None) => {}
                Ok(Some(_)) => {
                    eprintln!(
                        "seatloomd: reconciled record {} remained after deletion",
                        record.unit_instance
                    );
                    return ReconcileOutcome::Quarantine;
                }
                Err(err) => {
                    eprintln!(
                        "seatloomd: failed to verify deletion of reconciled record {}: {err}",
                        record.unit_instance
                    );
                    return ReconcileOutcome::Quarantine;
                }
            },
            Err(err) => {
                eprintln!(
                    "seatloomd: failed to delete reconciled record {}: {err}",
                    record.unit_instance
                );
                return ReconcileOutcome::Quarantine;
            }
        }
    } else {
        eprintln!(
            "seatloomd: trusted startup record {} retained (isolated)",
            record.unit_instance
        );
    }
    decision.outcome
}

fn cleanup_failed_attempt(
    config: &DeploymentConfig,
    store: &TrustedStartupStore,
    systemd: &dyn SystemdManager,
    logind_address: Option<&str>,
    registry: &Arc<Mutex<StartupRegistry>>,
    record: &TrustedStartupRecord,
    anchor: AnchorGuard,
) {
    // Dropping the guard runs the bounded, identity-checked stop hook.
    drop(anchor);
    // This attempt never handed an fd to a DRM backend, so no scanout ran and
    // no duplicate device copies exist. Once a control request was possible,
    // its device-share settlement is left to the authority check.
    let before_control = !record.take_control_pending;
    let _ = finalize_trusted_record(
        config,
        store,
        systemd,
        logind_address,
        registry,
        record,
        LocalReconcileFacts {
            device_shares_settled: before_control.then_some(true),
            copies_settled: before_control.then_some(true),
            scanout: before_control.then_some(ScanoutSettlement::Stopped),
        },
    );
}

/// Roll back an opened but not yet activated Seat after a final ready commit
/// failure. The Session is closed, the anchor is stopped and its paired PAM
/// close is waited for, then the new startup record is reconciled and deleted
/// under the current authority before the admission is refused.
#[allow(clippy::too_many_arguments)]
fn abort_opened_seat(
    config: &DeploymentConfig,
    store: &TrustedStartupStore,
    systemd: &dyn SystemdManager,
    logind_address: Option<&str>,
    registry: &Arc<Mutex<StartupRegistry>>,
    seat: OpenedSeat,
) {
    let OpenedSeat {
        session,
        anchor,
        duplicate_fd,
        record,
        ..
    } = seat;
    let last = record.lock().expect("trusted record").clone();
    session.lock().expect("managed session").close();
    drop(duplicate_fd);
    drop(session);
    drop(anchor);
    let local = LocalReconcileFacts {
        device_shares_settled: Some(true),
        copies_settled: Some(true),
        scanout: Some(ScanoutSettlement::Stopped),
    };
    let deadline = Instant::now() + Duration::from_millis(config.session_start_timeout_ms.max(100));
    loop {
        let evidence =
            production_reconcile_evidence(&last, config, systemd, logind_address, store, local);
        if reconcile_startup_record(&last, &evidence).delete_record
            && wait_for_paired_close(registry, &last, Duration::from_millis(20))
        {
            let _ = finalize_trusted_record(
                config,
                store,
                systemd,
                logind_address,
                registry,
                &last,
                local,
            );
            if matches!(store.read(&last.unit_instance), Ok(None)) {
                return;
            }
        }
        if Instant::now() >= deadline {
            eprintln!(
                "seatloomd: aborted admission record {} could not be reconciled and remains isolated",
                last.unit_instance
            );
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Resolve the configured candidates against the current logind `ListSeats`,
/// start the static per-seat unit instance, and prove one managed device
/// session for one deployment Seat.
#[allow(clippy::too_many_arguments)]
fn open_managed_seat(
    config: &DeploymentConfig,
    config_path: &Path,
    registry: &Arc<Mutex<StartupRegistry>>,
    store: &Arc<TrustedStartupStore>,
    systemd: &Arc<dyn SystemdManager>,
    logind_address: Option<&str>,
    index: usize,
    deployment_seat: &DeploymentSeat,
    seat_id: u64,
    service_generation: u64,
    permits: Option<&ReconcilePermits>,
) -> Result<OpenedSeat, (String, String)> {
    let name = deployment_seat.logical_seat.clone();
    let fail = |err: String| (name.clone(), err);
    let client = connect_managed_logind(
        logind_address,
        Duration::from_millis(config.take_control_timeout_ms),
    )
    .map_err(|err| fail(format!("logind connection failed: {err}")))?;
    let owner = client
        .current_owner()
        .map_err(|err| fail(format!("logind owner: {err}")))?
        .ok_or_else(|| fail("logind has no current owner".to_string()))?;
    let listed = client
        .list_seats(&owner)
        .map_err(|err| fail(format!("logind ListSeats: {err}")))?;
    if !listed
        .iter()
        .any(|(seat_name, _)| seat_name == &deployment_seat.system_seat)
    {
        return Err(fail(format!(
            "SystemSeat {} is not a current logind seat",
            deployment_seat.system_seat
        )));
    }
    let bus_id = client
        .bus_id()
        .map_err(|err| fail(format!("logind bus ID: {err}")))?;
    let initial_unit = config
        .unit_for_system_seat(&deployment_seat.system_seat)
        .map_err(|err| fail(err.to_string()))?;
    let permit = permits.and_then(|permits| permits.consume(&initial_unit));
    let (mut anchor, record) = start_supervised_unit_anchor_inner(
        config,
        config_path,
        systemd,
        Some(store),
        logind_address,
        registry,
        deployment_seat,
        seat_id,
        service_generation,
        1,
        &owner,
        &bus_id,
        &|config, address, owner, uid, seat| {
            pre_start_residual_lookup(config, address, owner, uid, seat)
        },
        &|| {
            production_initial_state(
                config,
                systemd.as_ref(),
                logind_address,
                &owner,
                deployment_seat,
                &initial_unit,
                service_generation,
                store,
                &ProductionKernelReadback,
            )
        },
        &|record| {
            production_reconcile_evidence(
                record,
                config,
                systemd.as_ref(),
                logind_address,
                store.as_ref(),
                LocalReconcileFacts::default(),
            )
        },
        permit.as_ref(),
    )
    .map_err(|err| fail(format!("supervised unit anchor failed: {err}")))?;
    let accepted = match anchor
        .wait_for_registration(Duration::from_millis(config.session_start_timeout_ms))
    {
        Ok(accepted) => accepted,
        Err(err) => {
            let last = record.lock().expect("trusted record").clone();
            cleanup_failed_attempt(
                config,
                store,
                systemd.as_ref(),
                logind_address,
                registry,
                &last,
                anchor,
            );
            return Err(fail(format!("anchor registration failed: {err}")));
        }
    };
    let registered = match registry
        .lock()
        .expect("anchor registry")
        .trusted_record(&accepted.startup_instance)
    {
        Some(record) if record.stage == StartupStage::Registered => record,
        _ => {
            let last = record.lock().expect("trusted record").clone();
            cleanup_failed_attempt(
                config,
                store,
                systemd.as_ref(),
                logind_address,
                registry,
                &last,
                anchor,
            );
            return Err(fail(
                "trusted record was not committed before registration".to_string(),
            ));
        }
    };
    *record.lock().expect("trusted record") = registered.clone();
    let plan = SeatDevicePlan {
        service_uid: config.service_uid,
        card: deployment_seat.card.clone(),
        vt: None,
        pause_timeout_ms: config.take_control_timeout_ms,
    };
    let mut committed = registered.clone();
    let control_record = record.clone();
    let mut barrier = |unique_name: &str, control_bus_id: Option<&str>| -> Result<(), String> {
        let control_bus_id =
            control_bus_id.ok_or_else(|| "control connection bus ID unavailable".to_string())?;
        let mut next = committed.clone();
        next.stage = StartupStage::ControlPending;
        next.take_control_pending = true;
        next.control_client_unique_name = Some(unique_name.to_string());
        next.control_bus_id = Some(control_bus_id.to_string());
        next.validate().map_err(|err| err.to_string())?;
        store
            .commit_and_read_back(&next)
            .map_err(|err| err.to_string())?;
        committed = next.clone();
        *control_record.lock().expect("trusted record") = next;
        Ok(())
    };
    let session = match ManagedSeatSession::open_with_control_barrier(
        Arc::new(client),
        &accepted,
        &plan,
        Some(&mut barrier),
    ) {
        Ok(session) => Arc::new(Mutex::new(session)),
        Err(err) => {
            let last = record.lock().expect("trusted record").clone();
            cleanup_failed_attempt(
                config,
                store,
                systemd.as_ref(),
                logind_address,
                registry,
                &last,
                anchor,
            );
            return Err(fail(format!("managed device session failed: {err}")));
        }
    };
    let (duplicate_fd, domain) = {
        let guard = session.lock().expect("managed session");
        (
            guard.duplicate_device_fd(),
            guard.device_node().control_domain(),
        )
    };
    let Some(duplicate_fd) = duplicate_fd else {
        let last = record.lock().expect("trusted record").clone();
        drop(session);
        cleanup_failed_attempt(
            config,
            store,
            systemd.as_ref(),
            logind_address,
            registry,
            &last,
            anchor,
        );
        return Err(fail("proven TakeDevice fd is not active".to_string()));
    };
    Ok(OpenedSeat {
        deployment_index: index,
        seat_id,
        session,
        anchor: Some(anchor),
        duplicate_fd: Some(duplicate_fd),
        domain,
        record: record.clone(),
    })
}

/// Seats whose verified device evidence points at the same verified control
/// domain share one write/scanout scope and must be isolated together.
fn shared_control_domains(domains: &[(u64, String)]) -> BTreeSet<u64> {
    let mut by_domain: BTreeMap<&str, Vec<u64>> = BTreeMap::new();
    for (seat_id, domain) in domains {
        by_domain.entry(domain.as_str()).or_default().push(*seat_id);
    }
    by_domain
        .values()
        .filter(|members| members.len() > 1)
        .flatten()
        .copied()
        .collect()
}

/// Build one managed Seat runtime from a proven `OpenedSeat` without
/// registering it in the supervisor yet. The caller adds it only after the
/// ready commit succeeds, so a commit failure cannot open its login surface.
#[allow(clippy::too_many_arguments)]
fn start_managed_seat(
    ctx: &ManagedRuntimeContext,
    seat: &mut OpenedSeat,
    quarantined: bool,
) -> Result<SeatRuntime, (String, String)> {
    let deployment_seat = &ctx.config.seats[seat.deployment_index];
    if quarantined {
        eprintln!(
            "seatloomd: seat {}: shared DRM control domain {} has no proven independent write/scanout scope; isolating the affected group",
            deployment_seat.logical_seat, seat.domain
        );
        seat.session.lock().expect("managed session").close();
    }
    let seat_outputs = ctx.outputs.to_vec();
    let backend: Box<dyn seatloom_core::PresentationBackend> = if quarantined {
        Box::new(HeadlessBackend::new(ctx.clock.clone()))
    } else {
        let duplicate_fd = seat.duplicate_fd.take().expect("proven fd");
        let device = match DrmKmsDevice::open_with_device(
            SeatDevice::owned(duplicate_fd),
            deployment_seat.card.clone(),
            &seat_outputs,
            ctx.clock.clone(),
            None,
        ) {
            Ok(device) => device,
            Err(err) => {
                let name = deployment_seat.logical_seat.clone();
                seat.session.lock().expect("managed session").close();
                return Err((
                    name,
                    format!("DRM backend from the proven device fd failed: {err}"),
                ));
            }
        };
        Box::new(DrmKmsBackend::new(Box::new(device), ctx.clock.clone()))
    };
    let display_outputs = seat_outputs
        .iter()
        .enumerate()
        .map(|(output_index, output)| DisplayOutput {
            output_id: output_index as u64 + 1,
            width: output.width,
            height: output.height,
        })
        .collect::<Vec<_>>();
    let producer_path = seat_path(ctx.producer_socket, seat.seat_id, ctx.total_seats);
    let control_path = internal_control_path(ctx.control_socket, seat.seat_id);
    let display_config = DisplayManagerConfig {
        host_label: String::new(),
        seat_name: deployment_seat.logical_seat.clone(),
        pam_service: ctx.config.user_pam_service.clone(),
        session_command: Some(ctx.config.user_session_entry.clone()),
        session_args: ctx.session_args.to_vec(),
        // This narrowed entry has no trusted input production path, so the
        // Greeter form stays closed rather than claiming a reachable surface.
        input_available: false,
        rescue_available: false,
        osk_available: false,
        preparation_timeout: Duration::from_secs(15),
        auth_timeout: Duration::from_millis(ctx.config.login_accept_timeout_ms),
        login_accept_timeout: Duration::from_millis(ctx.config.login_accept_timeout_ms),
        config_generation: ctx.config.generation.clone(),
    };
    let spec = SeatSpec {
        seat_id: seat.seat_id,
        name: deployment_seat.logical_seat.clone(),
    };
    let runtime = match SeatRuntime::start_managed(
        spec.clone(),
        SeatConfig {
            seat_id: seat.seat_id,
            outputs: seat_outputs.clone(),
        },
        display_outputs,
        backend,
        producer_path,
        control_path,
        ctx.authority_uid,
        true,
        Some((
            display_config,
            (*ctx.auth).clone(),
            (*ctx.session_launcher).clone(),
            !quarantined,
        )),
        quarantined,
        None,
        Some(seat.domain.clone()),
        Some(crate::domain::self_binding()),
        Some(crate::domain_supervision::DomainHostLaunch::from_deployment(ctx.config)),
        Arc::new(crate::render_workers::ManagedRenderDeviceProvider::from_deployment(ctx.config)),
    ) {
        Ok(runtime) => runtime,
        Err(err) => {
            let name = deployment_seat.logical_seat.clone();
            seat.session.lock().expect("managed session").close();
            return Err((name, format!("runtime start failed: {err}")));
        }
    };
    let node = seat
        .session
        .lock()
        .expect("managed session")
        .device_node()
        .clone();
    let output_ids = (1..=seat_outputs.len() as u64).collect::<Vec<_>>();
    let _ = runtime.configure_managed_render_device(&node, &output_ids);
    if let Some(display) = runtime.display() {
        let mut manager = display.lock().expect("display manager");
        // Submission acceptance binds the whole current protected deployment
        // snapshot (generation, acceptance timeout, human login PAM service
        // and fixed entry) instead of trusting the startup snapshot.
        let path = ctx.config_path.to_path_buf();
        manager.set_submission_config_source(Arc::new(move || {
            crate::deployment::DeploymentConfig::load(&path)
                .ok()
                .map(|config| SubmissionConfig {
                    generation: config.generation,
                    login_accept_timeout: Duration::from_millis(config.login_accept_timeout_ms),
                    pam_service: config.user_pam_service,
                    user_session_entry: config.user_session_entry.to_string_lossy().into_owned(),
                    fixed_entry: config.user_session_entry.to_string_lossy().into_owned(),
                })
        }));
        manager.set_input_probe(Arc::new(|| false));
        // Submission acceptance probes the current human login authority and
        // its fixed session entry, not the device anchor or a cached device
        // active flag: the anchor Session is never a user desktop entry.
        manager.set_acceptance_probe(managed_acceptance_probe(
            ctx.config_path.to_path_buf(),
            ctx.config.user_session_entry.clone(),
            (*ctx.auth).clone(),
            deployment_seat.logical_seat.clone(),
            deployment_seat.system_seat.clone(),
        ));
    }
    Ok(runtime)
}

/// Verify the protected human-login entry as an executable file owned by root
/// or the service account and not writable by group/other. Evaluated only
/// after a user submission, never as a startup preflight.
fn fixed_session_entry_ready(path: &Path, service_uid: u32) -> bool {
    use nix::fcntl::{openat, OFlag};
    use nix::sys::stat::{fstat, SFlag};
    use std::os::unix::ffi::OsStrExt;

    let Ok(c_path) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    // Open the exact path without following a final symlink and inspect the
    // descriptor that is actually opened, so a replacement between the check
    // and the exec can never inherit the earlier verification.
    let Ok(raw) = openat(
        None,
        c_path.as_c_str(),
        OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC | OFlag::O_NONBLOCK,
        nix::sys::stat::Mode::empty(),
    ) else {
        return false;
    };
    // SAFETY: openat returned a new descriptor owned by this function.
    let fd = unsafe { <std::os::fd::OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(raw) };
    let Ok(stat) = fstat(fd.as_raw_fd()) else {
        return false;
    };
    SFlag::from_bits_truncate(stat.st_mode).contains(SFlag::S_IFREG)
        && (stat.st_uid == 0 || stat.st_uid == service_uid)
        && stat.st_mode & 0o022 == 0
        && stat.st_mode & 0o111 != 0
}

/// Submission acceptance probe for the formal managed entry. It checks the
/// current human login authority and the configured fixed session entry for
/// this Seat, re-reading the protected deployment configuration; the device
/// anchor entry and cached device-session flags are never login evidence.
fn managed_acceptance_probe(
    config_path: PathBuf,
    session_command: PathBuf,
    auth: Option<Arc<dyn Authenticator>>,
    logical_seat: String,
    system_seat: String,
) -> Arc<dyn Fn() -> AcceptanceProbeResult + Send + Sync> {
    Arc::new(move || {
        if session_command.as_os_str().is_empty() || !session_command.is_absolute() {
            return AcceptanceProbeResult::Rejected(
                "configured fixed session entry is unavailable",
            );
        }
        let Ok(config) = DeploymentConfig::load(&config_path) else {
            return AcceptanceProbeResult::Rejected(
                "protected deployment configuration is unreadable",
            );
        };
        if config.user_session_entry != session_command {
            return AcceptanceProbeResult::Rejected(
                "fixed session entry changed in the protected configuration",
            );
        }
        if !fixed_session_entry_ready(&config.user_session_entry, config.service_uid) {
            return AcceptanceProbeResult::Rejected(
                "configured fixed session entry is not executable or not protected",
            );
        }
        let service_ok = !config.user_pam_service.trim().is_empty()
            && config.user_pam_service != config.greeter_pam_service
            && !config.user_pam_service.contains('/')
            && !config.user_pam_service.contains(char::is_whitespace);
        if !config.greeter_pam_stack_verified || !service_ok {
            return AcceptanceProbeResult::Rejected(
                "human login authority is not eligible for this deployment",
            );
        }
        let Some(auth) = auth.as_ref() else {
            return AcceptanceProbeResult::Rejected("human login authority is unavailable");
        };
        if auth.service_name() != Some(config.user_pam_service.as_str()) {
            return AcceptanceProbeResult::Rejected(
                "human login authority does not match the protected PAM service",
            );
        }
        if !auth.authority_available() {
            return AcceptanceProbeResult::Rejected(
                "human login authority is not currently available",
            );
        }
        if !config
            .seats
            .iter()
            .any(|seat| seat.logical_seat == logical_seat && seat.system_seat == system_seat)
        {
            return AcceptanceProbeResult::Rejected(
                "configured fixed entry does not cover this Seat",
            );
        }
        AcceptanceProbeResult::Accepted
    })
}

fn connect_managed_logind(
    logind_address: Option<&str>,
    timeout: Duration,
) -> Result<LogindClient, String> {
    if let Some(address) = logind_address {
        LogindClient::connect_address(address, timeout)
    } else {
        LogindClient::connect_system(timeout)
    }
    .map_err(|err| err.to_string())
}

fn seat_path(base: &Path, seat_id: u64, total: usize) -> PathBuf {
    if total <= 1 {
        base.to_path_buf()
    } else {
        let mut path = base.as_os_str().to_os_string();
        path.push(format!(".seat-{seat_id}"));
        PathBuf::from(path)
    }
}

fn internal_control_path(base: &Path, seat_id: u64) -> PathBuf {
    let mut path = base.as_os_str().to_os_string();
    path.push(format!(".seat-{seat_id}.internal"));
    PathBuf::from(path)
}

static STOPPING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

extern "C" fn stop_handler(_signal: nix::libc::c_int) {
    STOPPING.store(true, std::sync::atomic::Ordering::SeqCst);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::anchor::{
        EffectiveServiceSettings, EffectiveUnitDependencies, ExecStartEntry, OutputTarget,
        StartupRecord, UnitSnapshot,
    };
    use std::collections::HashMap;
    use std::collections::VecDeque;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;

    struct FakeSystemd {
        snapshots: Mutex<HashMap<String, Option<UnitSnapshot>>>,
        after_start: Mutex<HashMap<String, Option<UnitSnapshot>>>,
        start_results: Mutex<VecDeque<Result<String, StartUnitError>>>,
        starts: Mutex<Vec<String>>,
        installed_template: Mutex<Option<Result<Option<crate::anchor::InstalledTemplate>, String>>>,
        list_units_error: AtomicBool,
        omit_listed_rows: AtomicBool,
    }

    impl FakeSystemd {
        fn new() -> Self {
            FakeSystemd {
                snapshots: Mutex::new(HashMap::new()),
                after_start: Mutex::new(HashMap::new()),
                start_results: Mutex::new(VecDeque::new()),
                starts: Mutex::new(Vec::new()),
                installed_template: Mutex::new(None),
                list_units_error: AtomicBool::new(false),
                omit_listed_rows: AtomicBool::new(false),
            }
        }

        fn set_installed_template(&self, template: Option<crate::anchor::InstalledTemplate>) {
            *self.installed_template.lock().expect("installed template") = Some(Ok(template));
        }

        fn set_installed_template_error(&self, error: &str) {
            *self.installed_template.lock().expect("installed template") =
                Some(Err(error.to_string()));
        }

        fn set_snapshot(&self, unit: &str, snapshot: Option<UnitSnapshot>) {
            self.snapshots
                .lock()
                .expect("snapshots")
                .insert(unit.to_string(), snapshot);
        }

        fn set_after_start_snapshot(&self, unit: &str, snapshot: Option<UnitSnapshot>) {
            self.after_start
                .lock()
                .expect("after-start snapshots")
                .insert(unit.to_string(), snapshot);
        }

        fn push_start(&self, result: Result<String, StartUnitError>) {
            self.start_results
                .lock()
                .expect("start results")
                .push_back(result);
        }

        fn starts(&self) -> Vec<String> {
            self.starts.lock().expect("starts").clone()
        }

        fn set_list_units_error(&self, error: bool) {
            self.list_units_error.store(error, Ordering::SeqCst);
        }

        fn set_omit_listed_rows(&self, omit: bool) {
            self.omit_listed_rows.store(omit, Ordering::SeqCst);
        }
    }

    impl SystemdManager for FakeSystemd {
        fn manager_owner(&self) -> Result<String, String> {
            Ok(":1.1".to_string())
        }

        fn systemd_version(&self, _owner: Option<&str>) -> Result<u32, String> {
            Ok(255)
        }

        fn start_unit_fail(
            &self,
            _owner: Option<&str>,
            unit: &str,
        ) -> Result<String, StartUnitError> {
            self.starts.lock().expect("starts").push(unit.to_string());
            let mut snapshots = self.snapshots.lock().expect("snapshots");
            for (unit, snapshot) in self
                .after_start
                .lock()
                .expect("after-start snapshots")
                .drain()
            {
                snapshots.insert(unit, snapshot);
            }
            drop(snapshots);
            self.start_results
                .lock()
                .expect("start results")
                .pop_front()
                .unwrap_or_else(|| Err(StartUnitError::Rejected("no fake result".to_string())))
        }

        fn unit_snapshot(
            &self,
            _owner: Option<&str>,
            unit: &str,
        ) -> Result<Option<UnitSnapshot>, String> {
            let snapshot = self
                .snapshots
                .lock()
                .expect("snapshots")
                .get(unit)
                .cloned()
                .flatten();
            let Some(snapshot) = snapshot else {
                return Ok(None);
            };
            let listed = self.list_units(None)?;
            crate::anchor::unit_snapshot_with_listed_state(snapshot, listed).map(Some)
        }

        fn list_units(&self, _owner: Option<&str>) -> Result<Vec<UnitSnapshot>, String> {
            if self.list_units_error.load(Ordering::SeqCst) {
                return Err("fake ListUnits readback failed".to_string());
            }
            if self.omit_listed_rows.load(Ordering::SeqCst) {
                return Ok(Vec::new());
            }
            Ok(self
                .snapshots
                .lock()
                .expect("snapshots")
                .values()
                .filter_map(|snapshot| snapshot.clone())
                .filter(|snapshot| snapshot.is_active_or_queued())
                .collect())
        }

        fn template_installation(
            &self,
            _owner: Option<&str>,
            template: &str,
        ) -> Result<Option<crate::anchor::InstalledTemplate>, String> {
            if let Some(result) = self
                .installed_template
                .lock()
                .expect("installed template")
                .clone()
            {
                return result;
            }
            Ok(Some(default_installed_template(template)))
        }
    }

    fn default_installed_template(template: &str) -> crate::anchor::InstalledTemplate {
        crate::anchor::InstalledTemplate {
            path: format!("/etc/systemd/system/{template}"),
            unit_file_state: "static".to_string(),
            fragment_owner: 0,
            fragment_mode: 0o644,
            fragment_text: "[Unit]\nRequisite=seatloomd.service\nAfter=seatloomd.service\nStopPropagatedFrom=seatloomd.service\nCollectMode=inactive-or-failed\n\n[Service]\nUser=seatloom\nGroup=seatloom\nInaccessiblePaths=/run/seatloom/managed-sessions\nExecStart=/usr/libexec/seatloom-session-anchor --session-bootstrap --deployment-config /etc/seatloom/deployment.json --unit-instance %N\nKillMode=control-group\n".to_string(),
        }
    }

    fn proven_initial_state() -> InitialStateEvidence {
        InitialStateEvidence {
            live_units: Vec::new(),
            start_job_quiescent: true,
            old_session: SessionLookup::Missing,
            control_request_absent: Some(true),
            device_shares_settled: true,
            copies_settled: true,
            scanout: ScanoutSettlement::Stopped,
            records_reconciled_empty: true,
        }
    }

    fn snapshot(
        unit: &str,
        state: &str,
        invocation_id: Option<&str>,
        main_pid: Option<u32>,
        main_pid_start_time: Option<u64>,
    ) -> UnitSnapshot {
        UnitSnapshot {
            unit: unit.to_string(),
            load_state: "loaded".to_string(),
            active_state: state.to_string(),
            sub_state: "running".to_string(),
            invocation_id: invocation_id.map(str::to_string),
            main_pid,
            main_pid_start_time,
            job_id: None,
            job_type: None,
            job_path: None,
            fragment_path: Some("/etc/systemd/system/seatloom-session-anchor@.service".to_string()),
            drop_in_paths: Vec::new(),
            exec_start: Some(vec![ExecStartEntry {
                path: "/usr/libexec/seatloom-session-anchor".to_string(),
                argv: vec![
                    "/usr/libexec/seatloom-session-anchor".to_string(),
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
                restart: "no".to_string(),
                kill_mode: "control-group".to_string(),
                collect_mode: "inactive-or-failed".to_string(),
                inaccessible_paths: vec!["/run/seatloom/managed-sessions".to_string()],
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

    fn test_store() -> (tempfile::TempDir, Arc<TrustedStartupStore>) {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755))
            .expect("parent mode");
        let records = dir.path().join("managed-sessions");
        std::fs::create_dir(&records).expect("record dir");
        std::fs::set_permissions(&records, std::fs::Permissions::from_mode(0o700))
            .expect("record dir mode");
        let uid = nix::unistd::Uid::effective().as_raw();
        let boot_id = crate::anchor::read_kernel_boot_id().expect("boot id");
        let store =
            TrustedStartupStore::open_verified(dir.path(), &records, uid, uid, uid, &boot_id)
                .expect("store");
        (dir, Arc::new(store))
    }

    fn supervised_record(
        unit_instance: &str,
        bootstrap_pid: u32,
        bootstrap_start: u64,
        anchor_pid: u32,
        anchor_start: u64,
    ) -> TrustedStartupRecord {
        let uid = nix::unistd::Uid::effective().as_raw();
        TrustedStartupRecord {
            version: 1,
            boot_id: crate::anchor::read_kernel_boot_id().expect("boot id"),
            stage: StartupStage::Registered,
            service_generation: 1,
            seat_probe_generation: 1,
            logical_seat_id: 1,
            system_seat: "seat-a".to_string(),
            expected_uid: uid,
            unit_instance: unit_instance.to_string(),
            template_unit: "seatloom-session-anchor@.service".to_string(),
            prior_unit_active: false,
            prior_job_pending: false,
            invocation_id: Some("inv-1".to_string()),
            bootstrap_pid: Some(bootstrap_pid),
            bootstrap_start_time: Some(bootstrap_start),
            anchor_pid: Some(anchor_pid),
            anchor_start_time: Some(anchor_start),
            bus_id: Some("bus-1".to_string()),
            logind_owner: Some(":1.42".to_string()),
            bootstrap_invocation_verified: true,
            pam_allowed: true,
            session_id: Some("c1".to_string()),
            session_path: Some("/org/freedesktop/login1/session/c1".to_string()),
            session_user: Some(uid),
            session_seat: Some("seat-a".to_string()),
            session_class: Some("greeter".to_string()),
            session_leader: Some(anchor_pid),
            session_scope: Some("session-c1.scope".to_string()),
            session_timestamp_monotonic: Some(3000),
            control_client_unique_name: None,
            control_bus_id: None,
            take_control_pending: false,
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

    fn supervised_evidence(
        record: &TrustedStartupRecord,
        snapshot: &UnitSnapshot,
        live_bootstrap: bool,
        live_anchor: bool,
    ) -> ReconcileEvidence {
        let session = LiveSession {
            id: "c1".to_string(),
            path: "/org/freedesktop/login1/session/c1".to_string(),
            uid: record.expected_uid,
            seat: record.system_seat.clone(),
            class: "greeter".to_string(),
            leader: record.anchor_pid.expect("anchor pid"),
            scope: "session-c1.scope".to_string(),
            timestamp_monotonic: 3000,
            newly_created_by_anchor: false,
        };
        ReconcileEvidence {
            manager_authority_matches: true,
            logind_authority_matches: true,
            logind_readable: true,
            live_units: vec![snapshot.to_live_instance()],
            start_job_quiescent: false,
            live_bootstrap: live_bootstrap.then(|| {
                live_process(
                    record.bootstrap_pid.unwrap(),
                    record.bootstrap_start_time.unwrap(),
                )
            }),
            live_anchor: live_anchor.then(|| {
                live_process(
                    record.anchor_pid.unwrap(),
                    record.anchor_start_time.unwrap(),
                )
            }),
            old_session: SessionLookup::Present(session),
            reverse_lookup_session: None,
            pam_handle_live: false,
            control_client_disconnected: None,
            device_shares_settled: true,
            copies_settled: true,
            scanout: ScanoutSettlement::Stopped,
            rescue: None,
            rescue_evidence_key: None,
        }
    }

    fn wait_child_exit(child: &mut std::process::Child) -> bool {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            match child.try_wait() {
                Ok(Some(_)) => return true,
                Ok(None) if Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(10));
                }
                _ => return false,
            }
        }
    }

    struct FakeCloseAuthority {
        anchor_pid: u32,
        missing_after_exit: bool,
        owner: String,
        bus_id: String,
        session: crate::logind::LogindSession,
        session_path: String,
    }

    impl FakeCloseAuthority {
        fn for_record(record: &TrustedStartupRecord, missing_after_exit: bool) -> Self {
            FakeCloseAuthority {
                anchor_pid: record.anchor_pid.expect("anchor pid"),
                missing_after_exit,
                owner: record.logind_owner.clone().expect("logind owner"),
                bus_id: record.bus_id.clone().expect("bus id"),
                session: crate::logind::LogindSession {
                    id: record.session_id.clone().expect("session id"),
                    path: record.session_path.clone().expect("session path"),
                    uid: record.expected_uid,
                    seat: record.system_seat.clone(),
                    seat_path: format!("/org/freedesktop/login1/seat/{}", record.system_seat),
                    class: "greeter".to_string(),
                    leader: record.anchor_pid.expect("anchor pid"),
                    active: true,
                    vtnr: 0,
                    state: "active".to_string(),
                    session_type: "unspecified".to_string(),
                    controller: None,
                    scope: record.session_scope.clone().expect("session scope"),
                    timestamp_monotonic: record
                        .session_timestamp_monotonic
                        .expect("session timestamp"),
                },
                session_path: record.session_path.clone().expect("session path"),
            }
        }

        fn session_removed_after_anchor_exit(&self) -> bool {
            self.missing_after_exit && crate::proc::process_has_exited(self.anchor_pid)
        }

        fn missing_session(&self) -> LogindError {
            LogindError::Remote(format!("No session '{}' known", self.session.id))
        }
    }

    impl CloseSessionAuthority for FakeCloseAuthority {
        fn current_owner(&self) -> Result<Option<String>, LogindError> {
            Ok(Some(self.owner.clone()))
        }

        fn bus_id(&self) -> Result<String, LogindError> {
            Ok(self.bus_id.clone())
        }

        fn get_session(&self, _owner: &str, _session_id: &str) -> Result<String, LogindError> {
            if self.session_removed_after_anchor_exit() {
                Err(self.missing_session())
            } else {
                Ok(self.session_path.clone())
            }
        }

        fn session_props(
            &self,
            _owner: &str,
            path: &str,
        ) -> Result<crate::logind::LogindSession, LogindError> {
            let mut session = self.session.clone();
            session.path = path.to_string();
            Ok(session)
        }

        fn get_session_by_pid(&self, _owner: &str, _pid: u32) -> Result<String, LogindError> {
            if self.session_removed_after_anchor_exit() {
                Err(self.missing_session())
            } else {
                Ok(self.session_path.clone())
            }
        }
    }

    fn close_fixture() -> (
        tempfile::TempDir,
        Arc<TrustedStartupStore>,
        DeploymentConfig,
        FakeSystemd,
        std::process::Child,
        std::process::Child,
        TrustedStartupRecord,
        String,
    ) {
        let (dir, store) = test_store();
        let mut config = test_config();
        config.session_start_timeout_ms = 200;
        config.take_control_timeout_ms = 100;
        let target_unit = config
            .unit_for_system_seat(&config.seats[0].system_seat)
            .expect("target unit");
        let bootstrap = spawn_sleeper();
        let anchor = spawn_sleeper();
        let bootstrap_pid = bootstrap.id();
        let anchor_pid = anchor.id();
        let bootstrap_start =
            crate::proc::process_start_time(bootstrap_pid).expect("bootstrap start");
        let anchor_start = crate::proc::process_start_time(anchor_pid).expect("anchor start");
        let record = supervised_record(
            &target_unit,
            bootstrap_pid,
            bootstrap_start,
            anchor_pid,
            anchor_start,
        );
        let systemd = FakeSystemd::new();
        systemd.set_snapshot(
            &target_unit,
            Some(snapshot(
                &target_unit,
                "active",
                Some("inv-1"),
                Some(bootstrap_pid),
                Some(bootstrap_start),
            )),
        );
        store.commit_and_read_back(&record).expect("seed record");
        (
            dir,
            store,
            config,
            systemd,
            bootstrap,
            anchor,
            record,
            target_unit,
        )
    }

    #[test]
    fn shared_control_domains_group_seats_by_verified_domain() {
        assert!(shared_control_domains(&[]).is_empty());
        assert!(shared_control_domains(&[(1, "gpu-0".to_string())]).is_empty());
        assert_eq!(
            shared_control_domains(&[
                (1, "gpu-0".to_string()),
                (2, "gpu-0".to_string()),
                (3, "gpu-1".to_string()),
            ]),
            BTreeSet::from([1, 2]),
            "seats sharing one verified control domain are isolated together"
        );
    }

    fn test_config() -> DeploymentConfig {
        let body = serde_json::json!({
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
            "greeter_pam_stack_verified": true,
            "channel_path": "/run/seatloom/runtime/anchor.sock",
            "channel_mode": 0o600,
        "rescue_signer": "luwe-rescue",
        "rescue_signer_uid": 0,
        "rescue_entry_executable": "/usr/libexec/seatloom-rescue",
        "rescue_service_unit": "luwe-rescue.service",
        "rescue_channel_path": "/run/seatloom/runtime/rescue.sock",
        "rescue_channel_mode": 0o600,
        "rescue_replay_window_ms": 2000,
        "rescue_evidence_key": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "rescue_observation_key": "8f6a2f0cd6b2b42dc3a4a5c6d7e8f901a2b3c4d5e6f708192a3b4c5d6e7f8091",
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
            ]
        });
        DeploymentConfig::parse(&body.to_string()).expect("deployment config")
    }

    fn spawn_sleeper() -> std::process::Child {
        std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("sleep")
    }

    fn accept_anchor_record(
        registry: &mut StartupRegistry,
        instance: &str,
        child: &std::process::Child,
        uid: u32,
    ) {
        let pid = child.id();
        let start = crate::proc::process_start_time(pid).expect("start time");
        let pidfd = crate::anchor::pidfd_open(pid).expect("pidfd");
        registry.record(StartupRecord::new(
            instance.to_string(),
            1,
            1,
            1,
            "seat-a".to_string(),
            uid,
            "seatloom".to_string(),
            None,
        ));
        let request = crate::anchor::AnchorRequest::Register {
            startup_instance: instance.to_string(),
            service_generation: 1,
            seat_probe_generation: 1,
            system_seat: "seat-a".to_string(),
            uid,
            session_id: format!("session-{instance}"),
            anchor_pid: pid,
            anchor_start_time: start,
        };
        registry
            .accept(
                &request,
                &crate::anchor::PeerCredentials { pid, uid, gid: 0 },
                Some(pidfd),
            )
            .expect("registration accepted");
    }

    #[test]
    fn anchor_registration_must_match_the_supervised_child_instance() {
        let uid = nix::unistd::Uid::effective().as_raw();
        // A registration naming a different live process is not the child the
        // supervisor spawned, even when that process is alive and same-UID.
        let mut registered = spawn_sleeper();
        let supervised = spawn_sleeper();
        let mut registry = StartupRegistry::new(None, Duration::from_secs(5));
        accept_anchor_record(&mut registry, "instance-1", &registered, uid);
        let registry = Arc::new(Mutex::new(registry));
        let mut guard = AnchorGuard::new(supervised, "instance-1".to_string(), registry);
        let error = guard
            .wait_for_registration(Duration::from_millis(500))
            .expect_err("another instance must not be accepted");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        drop(guard);
        let _ = registered.kill();
        let _ = registered.wait();

        // The supervisor's own child instance is accepted.
        let supervised = spawn_sleeper();
        let pid = supervised.id();
        let mut registry = StartupRegistry::new(None, Duration::from_secs(5));
        accept_anchor_record(&mut registry, "instance-2", &supervised, uid);
        let registry = Arc::new(Mutex::new(registry));
        let mut guard = AnchorGuard::new(supervised, "instance-2".to_string(), registry);
        let accepted = guard
            .wait_for_registration(Duration::from_millis(500))
            .expect("matching child accepted");
        assert_eq!(accepted.anchor_pid, pid);
        assert!(accepted.is_alive());
    }

    #[test]
    fn supervised_stop_hook_signals_only_identity_matched_groups() {
        let unit = "seatloom-session-anchor@seat\\x2da.service";
        let mut bootstrap = spawn_sleeper();
        let mut anchor = spawn_sleeper();
        let bootstrap_pid = bootstrap.id();
        let anchor_pid = anchor.id();
        let bootstrap_start =
            crate::proc::process_start_time(bootstrap_pid).expect("bootstrap start");
        let anchor_start = crate::proc::process_start_time(anchor_pid).expect("anchor start");
        let record = supervised_record(
            unit,
            bootstrap_pid,
            bootstrap_start,
            anchor_pid,
            anchor_start,
        );
        let unit_snapshot = snapshot(
            unit,
            "active",
            Some("inv-1"),
            Some(bootstrap_pid),
            Some(bootstrap_start),
        );
        let evidence = supervised_evidence(&record, &unit_snapshot, true, true);
        let bootstrap_pidfd = pidfd_open(bootstrap_pid).expect("bootstrap pidfd");
        let anchor_pidfd = pidfd_open(anchor_pid).expect("anchor pidfd");
        assert_eq!(
            signal_verified_supervised_groups(
                &record,
                &evidence,
                (anchor_pid, anchor_start, anchor_pidfd.as_raw_fd()),
                (bootstrap_pid, bootstrap_start, bootstrap_pidfd.as_raw_fd()),
            ),
            (true, true)
        );
        assert!(wait_child_exit(&mut bootstrap));
        assert!(wait_child_exit(&mut anchor));

        // A competing InvocationID invalidates both identity groups; neither
        // process receives a signal, even though both PIDs are still live.
        let mut bootstrap = spawn_sleeper();
        let mut anchor = spawn_sleeper();
        let bootstrap_pid = bootstrap.id();
        let anchor_pid = anchor.id();
        let bootstrap_start =
            crate::proc::process_start_time(bootstrap_pid).expect("bootstrap start");
        let anchor_start = crate::proc::process_start_time(anchor_pid).expect("anchor start");
        let record = supervised_record(
            unit,
            bootstrap_pid,
            bootstrap_start,
            anchor_pid,
            anchor_start,
        );
        let unit_snapshot = snapshot(
            unit,
            "active",
            Some("inv-1"),
            Some(bootstrap_pid),
            Some(bootstrap_start),
        );
        let mut competing = supervised_evidence(&record, &unit_snapshot, true, true);
        competing.live_units[0].invocation_id = Some("inv-2".to_string());
        let bootstrap_pidfd = pidfd_open(bootstrap_pid).expect("bootstrap pidfd");
        let anchor_pidfd = pidfd_open(anchor_pid).expect("anchor pidfd");
        assert_eq!(
            signal_verified_supervised_groups(
                &record,
                &competing,
                (anchor_pid, anchor_start, anchor_pidfd.as_raw_fd()),
                (bootstrap_pid, bootstrap_start, bootstrap_pidfd.as_raw_fd()),
            ),
            (false, false)
        );
        assert!(bootstrap.try_wait().expect("bootstrap status").is_none());
        assert!(anchor.try_wait().expect("anchor status").is_none());
        let _ = bootstrap.kill();
        let _ = anchor.kill();
        let _ = bootstrap.wait();
        let _ = anchor.wait();

        // A replaced logind Leader invalidates only the anchor group; the
        // independently proven narrow bootstrap is still terminated.
        let mut bootstrap = spawn_sleeper();
        let mut anchor = spawn_sleeper();
        let bootstrap_pid = bootstrap.id();
        let anchor_pid = anchor.id();
        let bootstrap_start =
            crate::proc::process_start_time(bootstrap_pid).expect("bootstrap start");
        let anchor_start = crate::proc::process_start_time(anchor_pid).expect("anchor start");
        let record = supervised_record(
            unit,
            bootstrap_pid,
            bootstrap_start,
            anchor_pid,
            anchor_start,
        );
        let unit_snapshot = snapshot(
            unit,
            "active",
            Some("inv-1"),
            Some(bootstrap_pid),
            Some(bootstrap_start),
        );
        let mut replaced = supervised_evidence(&record, &unit_snapshot, true, true);
        if let SessionLookup::Present(session) = &mut replaced.old_session {
            session.leader = anchor_pid + 1000;
        }
        let bootstrap_pidfd = pidfd_open(bootstrap_pid).expect("bootstrap pidfd");
        let anchor_pidfd = pidfd_open(anchor_pid).expect("anchor pidfd");
        assert_eq!(
            signal_verified_supervised_groups(
                &record,
                &replaced,
                (anchor_pid, anchor_start, anchor_pidfd.as_raw_fd()),
                (bootstrap_pid, bootstrap_start, bootstrap_pidfd.as_raw_fd()),
            ),
            (false, true)
        );
        assert!(wait_child_exit(&mut bootstrap));
        assert!(anchor.try_wait().expect("anchor status").is_none());
        let _ = anchor.kill();
        let _ = anchor.wait();
    }

    #[test]
    fn supervised_guard_keeps_anchor_when_logind_is_not_provable() {
        let unit = "seatloom-session-anchor@seat\\x2da.service";
        let mut bootstrap = spawn_sleeper();
        let mut anchor = spawn_sleeper();
        let bootstrap_pid = bootstrap.id();
        let anchor_pid = anchor.id();
        let bootstrap_start =
            crate::proc::process_start_time(bootstrap_pid).expect("bootstrap start");
        let anchor_start = crate::proc::process_start_time(anchor_pid).expect("anchor start");
        let record = supervised_record(
            unit,
            bootstrap_pid,
            bootstrap_start,
            anchor_pid,
            anchor_start,
        );
        let systemd = Arc::new(FakeSystemd::new());
        systemd.set_snapshot(
            unit,
            Some(snapshot(
                unit,
                "active",
                Some("inv-1"),
                Some(bootstrap_pid),
                Some(bootstrap_start),
            )),
        );
        let registry = Arc::new(Mutex::new(StartupRegistry::new(
            None,
            Duration::from_secs(1),
        )));
        let guard = AnchorGuard::from_systemd_unit(
            unit.to_string(),
            "inv-1".to_string(),
            bootstrap_pid,
            bootstrap_start,
            Arc::new(pidfd_open(bootstrap_pid).expect("bootstrap pidfd")),
            anchor_pid,
            anchor_start,
            pidfd_open(anchor_pid).expect("anchor pidfd"),
            registry,
            systemd,
            Some("unix:path=/nonexistent/seatloom-stop-test.sock".to_string()),
            Arc::new(Mutex::new(record)),
        );
        drop(guard);
        assert!(wait_child_exit(&mut bootstrap));
        assert!(
            anchor.try_wait().expect("anchor status").is_none(),
            "an unprovable logind association must leave the anchor unsignaled"
        );
        let _ = anchor.kill();
        let _ = anchor.wait();
    }

    #[test]
    fn supervised_unit_start_uses_configured_template_and_cleans_failed_attempts() {
        let (dir, store) = test_store();
        let _ = dir;
        let mut config = test_config();
        config.session_start_timeout_ms = 30;
        let systemd = Arc::new(FakeSystemd::new());
        let manager: Arc<dyn SystemdManager> = systemd.clone();
        let target_unit = config
            .unit_for_system_seat(&config.seats[0].system_seat)
            .expect("configured unit instance");
        let template_unit = config.template_unit_name().expect("template unit");
        let registry = Arc::new(Mutex::new(StartupRegistry::new(
            None,
            Duration::from_millis(100),
        )));
        let start = || {
            start_supervised_unit_anchor(
                &config,
                Path::new("/etc/seatloom/deployment.json"),
                &manager,
                Some(&store),
                Some("unix:path=/nonexistent/seatloom-start-test.sock"),
                &registry,
                &config.seats[0],
                1,
                1,
                1,
                ":1.42",
                "bus-1",
                &|_, _, _, _, _| SessionLookup::Missing,
                &proven_initial_state,
            )
        };

        // A missing template refuses before any record or StartUnit call.
        systemd.set_installed_template_error("manager template readback failed");
        let error = match start() {
            Err(error) => error,
            Ok(_) => panic!("template readback failure must refuse the start"),
        };
        assert!(
            error.contains("manager template readback failed"),
            "{error}"
        );
        assert!(store.read(&target_unit).expect("read").is_none());
        assert!(systemd.starts().is_empty());
        let mut unproven = proven_initial_state();
        unproven.control_request_absent = None;
        let error = start_supervised_unit_anchor(
            &config,
            Path::new("/etc/seatloom/deployment.json"),
            &manager,
            Some(&store),
            Some("unix:path=/nonexistent/seatloom-start-test.sock"),
            &registry,
            &config.seats[0],
            1,
            1,
            1,
            ":1.42",
            "bus-1",
            &|_, _, _, _, _| SessionLookup::Missing,
            &|| unproven.clone(),
        )
        .err()
        .expect("an unproven empty initial state must block the start");
        assert!(
            error.contains("empty initial state is not independently proven"),
            "{error}"
        );
        assert!(systemd.starts().is_empty());
        assert!(store.read(&target_unit).expect("read").is_none());
        systemd.set_installed_template(None);
        assert!(start().is_err());
        assert!(store.read(&target_unit).expect("read").is_none());
        assert!(systemd.starts().is_empty());
        systemd.set_installed_template(Some(default_installed_template(&template_unit)));

        // An active instance is a conflict, never a replace/stop.
        systemd.set_snapshot(
            &template_unit,
            Some(snapshot(&template_unit, "inactive", None, None, None)),
        );
        systemd.set_snapshot(
            &target_unit,
            Some(snapshot(
                &target_unit,
                "active",
                Some("inv-0"),
                Some(1),
                Some(1),
            )),
        );
        let error = match start() {
            Err(error) => error,
            Ok(_) => panic!("active instance conflict must be refused"),
        };
        assert!(error.contains("active or queued"), "{error}");
        assert!(systemd.starts().is_empty());
        assert!(store.read(&target_unit).expect("read").is_none());

        // A rejected StartUnit with a manager-confirmed idle unit removes the
        // pre-start record and never issues StopUnit.
        systemd.set_snapshot(
            &target_unit,
            Some(snapshot(&target_unit, "inactive", None, None, None)),
        );
        systemd.push_start(Err(StartUnitError::Rejected("masked".to_string())));
        assert!(start().is_err());
        assert_eq!(systemd.starts(), vec![target_unit.clone()]);
        assert!(store.read(&target_unit).expect("read").is_none());

        // Unknown receipt with no live instance and a quiescent job is
        // classified as exited and cleans only the pre-start record.
        systemd.push_start(Err(StartUnitError::Unknown("reply lost".to_string())));
        assert!(start().is_err());
        assert!(store.read(&target_unit).expect("read").is_none());

        // A successful receipt that never produces a live instance is not
        // adopted after the deadline; the pre-start record is removed.
        systemd.push_start(Ok("/org/freedesktop/systemd1/job/1".to_string()));
        assert!(start().is_err());
        assert!(store.read(&target_unit).expect("read").is_none());

        // An unknown receipt with a live candidate continues only after the
        // protected handoff; without it, the pre-start record is retained.
        let mut bootstrap = spawn_sleeper();
        let bootstrap_pid = bootstrap.id();
        let bootstrap_start =
            crate::proc::process_start_time(bootstrap_pid).expect("bootstrap start");
        systemd.set_after_start_snapshot(
            &target_unit,
            Some(snapshot(
                &target_unit,
                "active",
                Some("inv-7"),
                Some(bootstrap_pid),
                Some(bootstrap_start),
            )),
        );
        systemd.push_start(Err(StartUnitError::Unknown("reply lost".to_string())));
        let error = match start() {
            Err(error) => error,
            Ok(_) => panic!("missing handoff must time out"),
        };
        assert!(error.contains("protected handoff"), "{error}");
        let retained = store
            .read(&target_unit)
            .expect("read")
            .expect("pre-start record retained");
        assert_eq!(retained.stage, StartupStage::BeforeStartUnit);
        assert_eq!(retained.unit_instance, target_unit);
        let _ = bootstrap.kill();
        let _ = bootstrap.wait();

        // At protected handoff, the current manager must still report the
        // same unit instance, InvocationID, MainPID and start time.
        let mut live = spawn_sleeper();
        let pid = live.id();
        let started = crate::proc::process_start_time(pid).expect("live start");
        systemd.set_snapshot(
            &target_unit,
            Some(snapshot(
                &target_unit,
                "active",
                Some("inv-9"),
                Some(pid),
                Some(started),
            )),
        );
        assert!(current_bootstrap_unit_matches(
            manager.as_ref(),
            &config,
            Path::new("/etc/seatloom/deployment.json"),
            &target_unit,
            "inv-9",
            pid,
            started,
        ));
        assert!(!current_bootstrap_unit_matches(
            manager.as_ref(),
            &config,
            Path::new("/etc/seatloom/deployment.json"),
            &target_unit,
            "inv-8",
            pid,
            started,
        ));
        let _ = live.kill();
        let _ = live.wait();
        assert!(!current_bootstrap_unit_matches(
            manager.as_ref(),
            &config,
            Path::new("/etc/seatloom/deployment.json"),
            &target_unit,
            "inv-9",
            pid,
            started,
        ));
    }

    #[test]
    fn startup_reconciliation_retains_records_without_current_logind_authority() {
        let (dir, store) = test_store();
        let _ = dir;
        let mut config = test_config();
        config.take_control_timeout_ms = 50;
        let systemd = FakeSystemd::new();
        let uid = nix::unistd::Uid::effective().as_raw();
        let mut record =
            supervised_record("seatloom-session-anchor@seat\\x2da.service", 1, 1, 2, 2);
        record.expected_uid = uid;
        let evidence = production_reconcile_evidence(
            &record,
            &config,
            &systemd,
            Some("unix:path=/nonexistent/seatloom-reconcile.sock"),
            &store,
            LocalReconcileFacts::default(),
        );
        assert!(!evidence.logind_readable);
        let decision = reconcile_startup_record(&record, &evidence);
        assert_eq!(decision.outcome, ReconcileOutcome::Quarantine);
        assert!(decision.retain_record && !decision.delete_record);
    }
    #[test]
    fn managed_acceptance_probe_checks_human_authority_and_fixed_entry() {
        struct ProbeAuth(Option<&'static str>, bool);
        impl Authenticator for ProbeAuth {
            fn start(
                &self,
                _request: seatloom_core::AuthRequest,
            ) -> Result<Box<dyn seatloom_core::PendingAuthentication>, String> {
                Err("probe test never starts authentication".to_string())
            }

            fn service_name(&self) -> Option<&str> {
                self.0
            }

            fn authority_available(&self) -> bool {
                self.1
            }
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("deployment.json");
        let entry = dir.path().join("luwe-session");
        std::fs::write(&entry, b"#!/bin/sh\nexit 0\n").expect("write fixed entry");
        std::fs::set_permissions(&entry, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .expect("entry mode");
        let service_uid = nix::unistd::Uid::effective().as_raw();
        let body = serde_json::json!({
            "generation": "gen-1",
            "anchor_executable": "/usr/libexec/seatloom-session-anchor",
            "anchor_entry": "session-anchor",
            "user_session_entry": entry.to_string_lossy(),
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
            "greeter_pam_stack_verified": true,
            "channel_path": "/run/seatloom/runtime/anchor.sock",
            "channel_mode": 0o600,
        "rescue_signer": "luwe-rescue",
        "rescue_signer_uid": 0,
        "rescue_entry_executable": "/usr/libexec/seatloom-rescue",
        "rescue_service_unit": "luwe-rescue.service",
        "rescue_channel_path": "/run/seatloom/runtime/rescue.sock",
        "rescue_channel_mode": 0o600,
        "rescue_replay_window_ms": 2000,
        "rescue_evidence_key": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "rescue_observation_key": "8f6a2f0cd6b2b42dc3a4a5c6d7e8f901a2b3c4d5e6f708192a3b4c5d6e7f8091",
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
                {"logical_seat": "left", "system_seat": "seat-a", "card": "/dev/dri/card0"}
            ]
        });
        std::fs::write(&path, body.to_string()).expect("write config");
        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600))
            .expect("chmod");
        let authority = Some(Arc::new(ProbeAuth(Some("seatloom"), true)) as Arc<dyn Authenticator>);
        let probe = managed_acceptance_probe(
            path.clone(),
            entry.clone(),
            authority.clone(),
            "left".to_string(),
            "seat-a".to_string(),
        );
        assert_eq!(probe(), AcceptanceProbeResult::Accepted);
        std::fs::set_permissions(&entry, std::os::unix::fs::PermissionsExt::from_mode(0o644))
            .expect("non-executable entry");
        assert!(matches!(probe(), AcceptanceProbeResult::Rejected(_)));
        std::fs::set_permissions(&entry, std::os::unix::fs::PermissionsExt::from_mode(0o775))
            .expect("group-writable entry");
        assert!(matches!(probe(), AcceptanceProbeResult::Rejected(_)));
        std::fs::set_permissions(&entry, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .expect("restore executable entry");
        std::fs::remove_file(&entry).expect("remove entry");
        assert!(matches!(probe(), AcceptanceProbeResult::Rejected(_)));
        std::fs::write(&entry, b"#!/bin/sh\nexit 0\n").expect("rewrite fixed entry");
        std::fs::set_permissions(&entry, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .expect("restore entry mode");
        assert_eq!(probe(), AcceptanceProbeResult::Accepted);
        let no_authority = managed_acceptance_probe(
            path.clone(),
            entry.clone(),
            None,
            "left".to_string(),
            "seat-a".to_string(),
        );
        assert!(matches!(no_authority(), AcceptanceProbeResult::Rejected(_)));
        let wrong_service = managed_acceptance_probe(
            path.clone(),
            entry.clone(),
            Some(Arc::new(ProbeAuth(Some("other-pam"), true)) as Arc<dyn Authenticator>),
            "left".to_string(),
            "seat-a".to_string(),
        );
        assert!(matches!(
            wrong_service(),
            AcceptanceProbeResult::Rejected(_)
        ));
        let unavailable_authority = managed_acceptance_probe(
            path.clone(),
            entry.clone(),
            Some(Arc::new(ProbeAuth(Some("seatloom"), false)) as Arc<dyn Authenticator>),
            "left".to_string(),
            "seat-a".to_string(),
        );
        assert!(matches!(
            unavailable_authority(),
            AcceptanceProbeResult::Rejected(_)
        ));
        let relative_entry = managed_acceptance_probe(
            path.clone(),
            PathBuf::from("seatloom-session"),
            authority.clone(),
            "left".to_string(),
            "seat-a".to_string(),
        );
        assert!(matches!(
            relative_entry(),
            AcceptanceProbeResult::Rejected(_)
        ));
        let other_seat = managed_acceptance_probe(
            path.clone(),
            entry.clone(),
            authority.clone(),
            "right".to_string(),
            "seat-b".to_string(),
        );
        assert!(matches!(other_seat(), AcceptanceProbeResult::Rejected(_)));
        let target = dir.path().join("real-session-entry");
        std::fs::write(&target, b"#!/bin/sh\nexit 0\n").expect("write real fixed entry");
        std::fs::set_permissions(&target, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .expect("real entry mode");
        std::fs::remove_file(&entry).expect("remove regular entry");
        std::os::unix::fs::symlink(&target, &entry).expect("symlink fixed entry");
        assert!(
            matches!(probe(), AcceptanceProbeResult::Rejected(_)),
            "a symlinked fixed entry must be refused even when its target is executable"
        );
        let unreadable = managed_acceptance_probe(
            dir.path().join("missing.json"),
            entry,
            authority,
            "left".to_string(),
            "seat-a".to_string(),
        );
        assert!(matches!(unreadable(), AcceptanceProbeResult::Rejected(_)));
    }

    fn present_greeter_session(uid: u32, seat: &str) -> LiveSession {
        LiveSession {
            id: "c7".to_string(),
            path: "/org/freedesktop/login1/session/c7".to_string(),
            uid,
            seat: seat.to_string(),
            class: "greeter".to_string(),
            leader: 4242,
            scope: "session-c7.scope".to_string(),
            timestamp_monotonic: 7,
            newly_created_by_anchor: false,
        }
    }

    #[test]
    fn a_residual_session_blocks_a_new_generation_before_start_unit() {
        let (dir, store) = test_store();
        let _ = dir;
        let mut config = test_config();
        config.session_start_timeout_ms = 30;
        let systemd = Arc::new(FakeSystemd::new());
        let manager: Arc<dyn SystemdManager> = systemd.clone();
        let target_unit = config
            .unit_for_system_seat(&config.seats[0].system_seat)
            .expect("target unit");
        let template_unit = config.template_unit_name().expect("template unit");
        systemd.set_snapshot(
            &template_unit,
            Some(snapshot(&template_unit, "inactive", None, None, None)),
        );
        systemd.set_snapshot(
            &target_unit,
            Some(snapshot(&target_unit, "inactive", None, None, None)),
        );
        let registry = Arc::new(Mutex::new(StartupRegistry::new(
            None,
            Duration::from_millis(100),
        )));
        let residual = present_greeter_session(config.service_uid, "seat-a");
        let error = start_supervised_unit_anchor(
            &config,
            Path::new("/etc/seatloom/deployment.json"),
            &manager,
            Some(&store),
            Some("unix:path=/nonexistent/seatloom-start-test.sock"),
            &registry,
            &config.seats[0],
            1,
            1,
            1,
            ":1.42",
            "bus-1",
            &move |_, _, _, _, _| SessionLookup::Present(residual.clone()),
            &proven_initial_state,
        )
        .err()
        .expect("residual session must refuse a new generation");
        assert!(error.contains("blocks a new generation"), "{error}");
        assert!(
            systemd.starts().is_empty(),
            "no StartUnit may run while an old Session is still present"
        );
        assert!(store.read(&target_unit).expect("read").is_none());
    }

    #[test]
    fn effective_unit_exec_start_binding_refuses_replaced_entry() {
        let (dir, store) = test_store();
        let _ = dir;
        let mut config = test_config();
        config.session_start_timeout_ms = 30;
        let systemd = Arc::new(FakeSystemd::new());
        let manager: Arc<dyn SystemdManager> = systemd.clone();
        let target_unit = config
            .unit_for_system_seat(&config.seats[0].system_seat)
            .expect("target unit");
        let template_unit = config.template_unit_name().expect("template unit");
        systemd.set_snapshot(
            &template_unit,
            Some(snapshot(&template_unit, "inactive", None, None, None)),
        );
        let registry = Arc::new(Mutex::new(StartupRegistry::new(
            None,
            Duration::from_millis(100),
        )));
        let start = || {
            start_supervised_unit_anchor(
                &config,
                Path::new("/etc/seatloom/deployment.json"),
                &manager,
                Some(&store),
                Some("unix:path=/nonexistent/seatloom-start-test.sock"),
                &registry,
                &config.seats[0],
                1,
                1,
                1,
                ":1.42",
                "bus-1",
                &|_, _, _, _, _| SessionLookup::Missing,
                &proven_initial_state,
            )
        };

        // Same executable path and flags, but the effective manager argv
        // replaced the protected deployment config argument.
        let mut replaced = snapshot(&target_unit, "inactive", None, None, None);
        replaced.exec_start.as_mut().expect("exec start")[0].argv[3] =
            "/etc/seatloom/other.json".to_string();
        systemd.set_snapshot(&target_unit, Some(replaced));
        let error = start().err().expect("replaced effective entry must refuse");
        assert!(
            systemd.starts().is_empty(),
            "a pre-start effective mismatch must make zero StartUnit calls"
        );
        assert!(
            error.contains("ExecStart argv") || error.contains("protected narrow bootstrap"),
            "{error}"
        );
        assert!(store.read(&target_unit).expect("read").is_none());

        // A snapshot that changes after the StartUnit receipt must isolate
        // and retain the pre-start record rather than adopt the instance.
        systemd.set_snapshot(
            &target_unit,
            Some(snapshot(&target_unit, "inactive", None, None, None)),
        );
        let mut replaced_active =
            snapshot(&target_unit, "active", Some("inv-1"), Some(4321), Some(7));
        replaced_active.exec_start.as_mut().expect("exec start")[0].path =
            "/usr/bin/true".to_string();
        systemd.set_after_start_snapshot(&target_unit, Some(replaced_active));
        systemd.push_start(Ok("/org/freedesktop/systemd1/job/1".to_string()));
        let error = start()
            .err()
            .expect("effective mismatch after StartUnit must not be adopted");
        assert!(error.contains("needs isolation after StartUnit"), "{error}");
        assert_eq!(systemd.starts(), vec![target_unit.clone()]);
        assert!(
            store.read(&target_unit).expect("read").is_some(),
            "the pre-start record must be retained for isolation"
        );

        // The protected handoff check also rejects a manager snapshot whose
        // effective entry no longer matches the verified template.
        let mut live = spawn_sleeper();
        let pid = live.id();
        let started = crate::proc::process_start_time(pid).expect("live start");
        let good = snapshot(
            &target_unit,
            "active",
            Some("inv-2"),
            Some(pid),
            Some(started),
        );
        systemd.set_snapshot(&target_unit, Some(good.clone()));
        assert!(current_bootstrap_unit_matches(
            manager.as_ref(),
            &config,
            Path::new("/etc/seatloom/deployment.json"),
            &target_unit,
            "inv-2",
            pid,
            started,
        ));
        let mut switched = good;
        switched.exec_start.as_mut().expect("exec start")[0].argv[5] = "other-unit".to_string();
        systemd.set_snapshot(&target_unit, Some(switched));
        assert!(
            !current_bootstrap_unit_matches(
                manager.as_ref(),
                &config,
                Path::new("/etc/seatloom/deployment.json"),
                &target_unit,
                "inv-2",
                pid,
                started,
            ),
            "a snapshot switched at the handoff barrier must block PAM release"
        );
        let _ = live.kill();
        let _ = live.wait();
    }

    #[test]
    fn reconciled_start_permit_is_consumed_once_per_unit() {
        let (dir, store) = test_store();
        let _ = dir;
        let mut config = test_config();
        config.session_start_timeout_ms = 30;
        let systemd = Arc::new(FakeSystemd::new());
        let manager: Arc<dyn SystemdManager> = systemd.clone();
        let target_unit = config
            .unit_for_system_seat(&config.seats[0].system_seat)
            .expect("target unit");
        let template_unit = config.template_unit_name().expect("template unit");
        systemd.set_snapshot(
            &template_unit,
            Some(snapshot(&template_unit, "inactive", None, None, None)),
        );
        systemd.set_snapshot(
            &target_unit,
            Some(snapshot(&target_unit, "inactive", None, None, None)),
        );
        let registry = Arc::new(Mutex::new(StartupRegistry::new(
            None,
            Duration::from_millis(100),
        )));
        let mut unproven = proven_initial_state();
        unproven.control_request_absent = None;

        // Without a same-pass reconciliation result, an empty initial state
        // without the independent control proof must fail closed.
        let unpermitted = start_supervised_unit_anchor_inner(
            &config,
            Path::new("/etc/seatloom/deployment.json"),
            &manager,
            Some(&store),
            Some("unix:path=/nonexistent/seatloom-start-test.sock"),
            &registry,
            &config.seats[0],
            1,
            1,
            1,
            ":1.42",
            "bus-1",
            &|_, _, _, _, _| SessionLookup::Missing,
            &|| unproven.clone(),
            &|record| {
                production_reconcile_evidence(
                    record,
                    &config,
                    manager.as_ref(),
                    None,
                    &store,
                    LocalReconcileFacts {
                        device_shares_settled: None,
                        copies_settled: None,
                        scanout: None,
                    },
                )
            },
            None,
        )
        .err()
        .expect("unproven empty initial state must stay blocked");
        assert!(
            systemd.starts().is_empty(),
            "an unproven empty initial state must make zero StartUnit calls"
        );
        assert!(
            unpermitted.contains("empty initial state is not independently proven"),
            "{unpermitted}"
        );

        // The one-shot reconciliation result permits the same configured
        // unit to proceed to a real StartUnit in this admission only.
        let report = crate::anchor::ReconciliationReport {
            deleted_records: vec![target_unit.clone()],
            ..crate::anchor::ReconciliationReport::default()
        };
        let permits = ReconcilePermits::from_report(&report);
        let permit = permits.consume(&target_unit).expect("first permit");
        assert!(
            permits.consume(&target_unit).is_none(),
            "a reconciliation result must be consumed once"
        );
        // The permit does not replace the post-reconciliation current-authority
        // readback: an unknown obligation still refuses admission.
        let residual_report = crate::anchor::ReconciliationReport {
            deleted_records: vec![target_unit.clone()],
            ..crate::anchor::ReconciliationReport::default()
        };
        let residual_permits = ReconcilePermits::from_report(&residual_report);
        let residual_permit = residual_permits
            .consume(&target_unit)
            .expect("residual permit");
        let residual_error = start_supervised_unit_anchor_inner(
            &config,
            Path::new("/etc/seatloom/deployment.json"),
            &manager,
            Some(&store),
            Some("unix:path=/nonexistent/seatloom-start-test.sock"),
            &registry,
            &config.seats[0],
            1,
            1,
            1,
            ":1.42",
            "bus-1",
            &|_, _, _, _, _| SessionLookup::Missing,
            &|| unproven.clone(),
            &|record| {
                production_reconcile_evidence(
                    record,
                    &config,
                    manager.as_ref(),
                    None,
                    &store,
                    LocalReconcileFacts {
                        device_shares_settled: None,
                        copies_settled: None,
                        scanout: None,
                    },
                )
            },
            Some(&residual_permit),
        )
        .err()
        .expect("a residual post-reconciliation readback must refuse admission");
        assert!(
            residual_error.contains("empty initial state is not independently proven"),
            "{residual_error}"
        );
        assert!(systemd.starts().is_empty());
        assert!(store.read(&target_unit).expect("read").is_none());
        systemd.push_start(Err(StartUnitError::Rejected("masked".to_string())));
        let _ = start_supervised_unit_anchor_inner(
            &config,
            Path::new("/etc/seatloom/deployment.json"),
            &manager,
            Some(&store),
            Some("unix:path=/nonexistent/seatloom-start-test.sock"),
            &registry,
            &config.seats[0],
            1,
            1,
            1,
            ":1.42",
            "bus-1",
            &|_, _, _, _, _| SessionLookup::Missing,
            &proven_initial_state,
            &|record| {
                production_reconcile_evidence(
                    record,
                    &config,
                    manager.as_ref(),
                    None,
                    &store,
                    LocalReconcileFacts {
                        device_shares_settled: None,
                        copies_settled: None,
                        scanout: None,
                    },
                )
            },
            Some(&permit),
        )
        .err()
        .expect("rejected StartUnit still returns an error");
        assert_eq!(systemd.starts(), vec![target_unit.clone()]);
        assert!(store.read(&target_unit).expect("read").is_none());

        // The proof is not a persistent empty-state licence: a later
        // admission without the reconciliation result is refused again.
        let reused = start_supervised_unit_anchor_inner(
            &config,
            Path::new("/etc/seatloom/deployment.json"),
            &manager,
            Some(&store),
            Some("unix:path=/nonexistent/seatloom-start-test.sock"),
            &registry,
            &config.seats[0],
            2,
            1,
            1,
            ":1.42",
            "bus-1",
            &|_, _, _, _, _| SessionLookup::Missing,
            &|| unproven.clone(),
            &|record| {
                production_reconcile_evidence(
                    record,
                    &config,
                    manager.as_ref(),
                    None,
                    &store,
                    LocalReconcileFacts {
                        device_shares_settled: None,
                        copies_settled: None,
                        scanout: None,
                    },
                )
            },
            None,
        )
        .err()
        .expect("reconciliation result must not be reusable");
        assert!(
            reused.contains("empty initial state is not independently proven"),
            "{reused}"
        );
    }

    #[test]
    fn reconciled_record_deletion_still_requires_clean_current_authority() {
        let (dir, store) = test_store();
        let _ = dir;
        let mut config = test_config();
        config.session_start_timeout_ms = 30;
        let systemd = Arc::new(FakeSystemd::new());
        let manager: Arc<dyn SystemdManager> = systemd.clone();
        let target_unit = config
            .unit_for_system_seat(&config.seats[0].system_seat)
            .expect("target unit");
        let template_unit = config.template_unit_name().expect("template unit");
        systemd.set_snapshot(
            &template_unit,
            Some(snapshot(&template_unit, "inactive", None, None, None)),
        );
        systemd.set_snapshot(
            &target_unit,
            Some(snapshot(&target_unit, "inactive", None, None, None)),
        );
        let registry = Arc::new(Mutex::new(StartupRegistry::new(
            None,
            Duration::from_millis(100),
        )));
        let released_record = || {
            let mut record = supervised_record(&target_unit, 10, 10, 11, 11);
            record.stage = StartupStage::Started;
            record.pam_allowed = false;
            record.session_id = None;
            record.session_path = None;
            record.session_user = None;
            record.session_seat = None;
            record.session_class = None;
            record.session_leader = None;
            record.session_scope = None;
            record.session_timestamp_monotonic = None;
            record
        };
        let reconcile = |record: &TrustedStartupRecord| {
            let mut evidence = supervised_evidence(
                record,
                &snapshot(&target_unit, "inactive", None, None, None),
                false,
                false,
            );
            evidence.live_units = Vec::new();
            evidence.start_job_quiescent = true;
            evidence.old_session = SessionLookup::Missing;
            evidence.reverse_lookup_session = None;
            evidence
        };

        store
            .commit_and_read_back(&released_record())
            .expect("seed record");
        let mut residual = proven_initial_state();
        residual.control_request_absent = None;
        let error = start_supervised_unit_anchor_inner(
            &config,
            Path::new("/etc/seatloom/deployment.json"),
            &manager,
            Some(&store),
            Some("unix:path=/nonexistent/seatloom-start-test.sock"),
            &registry,
            &config.seats[0],
            1,
            1,
            1,
            ":1.42",
            "bus-1",
            &|_, _, _, _, _| SessionLookup::Missing,
            &|| residual.clone(),
            &reconcile,
            None,
        )
        .err()
        .expect("residual current authority after reconciliation must refuse admission");
        assert!(
            error.contains("empty initial state is not independently proven"),
            "{error}"
        );
        assert!(systemd.starts().is_empty());
        assert!(
            store.read(&target_unit).expect("read").is_none(),
            "the reconciled old record is deleted, but no new record is committed"
        );

        store
            .commit_and_read_back(&released_record())
            .expect("seed record");
        systemd.push_start(Err(StartUnitError::Rejected("masked".to_string())));
        let error = start_supervised_unit_anchor_inner(
            &config,
            Path::new("/etc/seatloom/deployment.json"),
            &manager,
            Some(&store),
            Some("unix:path=/nonexistent/seatloom-start-test.sock"),
            &registry,
            &config.seats[0],
            1,
            1,
            1,
            ":1.42",
            "bus-1",
            &|_, _, _, _, _| SessionLookup::Missing,
            &proven_initial_state,
            &reconcile,
            None,
        )
        .err()
        .expect("rejected StartUnit still returns an error");
        assert!(!error.contains("empty initial state is not independently proven"));
        assert_eq!(systemd.starts(), vec![target_unit.clone()]);
        assert!(store.read(&target_unit).expect("read").is_none());
    }

    #[test]
    fn unknown_start_unit_receipt_with_a_residual_session_keeps_the_pre_start_record() {
        let (dir, store) = test_store();
        let _ = dir;
        let mut config = test_config();
        config.session_start_timeout_ms = 30;
        let systemd = Arc::new(FakeSystemd::new());
        let manager: Arc<dyn SystemdManager> = systemd.clone();
        let target_unit = config
            .unit_for_system_seat(&config.seats[0].system_seat)
            .expect("target unit");
        let template_unit = config.template_unit_name().expect("template unit");
        systemd.set_snapshot(
            &template_unit,
            Some(snapshot(&template_unit, "inactive", None, None, None)),
        );
        systemd.set_snapshot(
            &target_unit,
            Some(snapshot(&target_unit, "inactive", None, None, None)),
        );
        systemd.push_start(Err(StartUnitError::Unknown("reply lost".to_string())));
        let registry = Arc::new(Mutex::new(StartupRegistry::new(
            None,
            Duration::from_millis(100),
        )));
        let calls = Arc::new(Mutex::new(0u64));
        let calls_for_lookup = calls.clone();
        let residual = present_greeter_session(config.service_uid, "seat-a");
        let error = start_supervised_unit_anchor(
            &config,
            Path::new("/etc/seatloom/deployment.json"),
            &manager,
            Some(&store),
            Some("unix:path=/nonexistent/seatloom-start-test.sock"),
            &registry,
            &config.seats[0],
            1,
            1,
            1,
            ":1.42",
            "bus-1",
            &move |_, _, _, _, _| {
                let mut count = calls_for_lookup.lock().expect("residual calls");
                *count += 1;
                if *count == 1 {
                    SessionLookup::Missing
                } else {
                    SessionLookup::Present(residual.clone())
                }
            },
            &proven_initial_state,
        )
        .err()
        .expect("unknown receipt with a residual session must not be Exited");
        assert!(error.contains("needs isolation"), "{error}");
        let retained = store
            .read(&target_unit)
            .expect("read")
            .expect("pre-start record must be retained for isolation");
        assert_eq!(retained.stage, StartupStage::BeforeStartUnit);
    }

    #[test]
    fn same_name_new_generation_refuses_to_start_over_an_unsettled_record() {
        let (dir, store) = test_store();
        let _ = dir;
        let mut config = test_config();
        config.session_start_timeout_ms = 30;
        let systemd = Arc::new(FakeSystemd::new());
        let manager: Arc<dyn SystemdManager> = systemd.clone();
        let target_unit = config
            .unit_for_system_seat(&config.seats[0].system_seat)
            .expect("target unit");
        let template_unit = config.template_unit_name().expect("template unit");
        systemd.set_snapshot(
            &template_unit,
            Some(snapshot(&template_unit, "inactive", None, None, None)),
        );
        systemd.set_snapshot(
            &target_unit,
            Some(snapshot(&target_unit, "inactive", None, None, None)),
        );
        let record = supervised_record(&target_unit, 1, 1, 2, 2);
        store.commit_and_read_back(&record).expect("seed record");
        let registry = Arc::new(Mutex::new(StartupRegistry::new(
            None,
            Duration::from_millis(100),
        )));
        let error = start_supervised_unit_anchor(
            &config,
            Path::new("/etc/seatloom/deployment.json"),
            &manager,
            Some(&store),
            Some("unix:path=/nonexistent/seatloom-start-test.sock"),
            &registry,
            &config.seats[0],
            1,
            1,
            1,
            ":1.42",
            "bus-1",
            &|_, _, _, _, _| SessionLookup::Missing,
            &proven_initial_state,
        )
        .err()
        .expect("a same-name new generation must not start over an unsettled record");
        assert!(error.contains("unsettled trusted record"), "{error}");
        assert!(systemd.starts().is_empty());
        assert!(store.read(&target_unit).expect("read").is_some());
    }

    #[test]
    fn production_close_requires_authority_gone_then_deletes_after_readback() {
        let (_dir, store, config, systemd, mut bootstrap, mut anchor, record, target_unit) =
            close_fixture();
        let active = snapshot(
            &target_unit,
            "active",
            Some("inv-1"),
            record.bootstrap_pid,
            record.bootstrap_start_time,
        );
        let authority = FakeCloseAuthority::for_record(&record, true);
        let configured = vec![(target_unit.clone(), record.system_seat.clone())];
        let config_path = Path::new("/etc/seatloom/deployment.json");
        let closed_session = GreeterSessionClose {
            close_session: 0,
            setcred: 0,
            end: 0,
        };
        let mut evidence_reads = 0usize;
        let mut close_calls = 0usize;
        let mut close_result = None;
        let report = reconcile_trusted_records_with_session_closer(
            &store,
            &configured,
            &mut |current| {
                evidence_reads += 1;
                if evidence_reads == 1 {
                    let mut evidence = supervised_evidence(current, &active, true, true);
                    evidence.pam_handle_live = true;
                    evidence
                } else {
                    let mut evidence = supervised_evidence(current, &active, false, false);
                    evidence.live_units.clear();
                    evidence.start_job_quiescent = true;
                    evidence.old_session = SessionLookup::Missing;
                    evidence.pam_handle_live = false;
                    evidence
                }
            },
            &mut |current, session_id| {
                close_calls += 1;
                assert_eq!(session_id, "c1");
                assert_eq!(current, &record);
                let closed = close_original_session_with_authority(
                    current,
                    session_id,
                    &config,
                    config_path,
                    &systemd,
                    &authority,
                    &mut || Some(closed_session),
                );
                close_result = Some(closed);
                closed
            },
        )
        .expect("reconcile with production close");
        assert_eq!(close_calls, 1);
        assert_eq!(close_result, Some(true));
        assert_eq!(
            report.deleted_records,
            vec![target_unit.clone()],
            "the record may be deleted only after the authority confirms the Session is gone"
        );
        assert!(report.retained_records.is_empty());
        assert!(store.read(&target_unit).expect("readback").is_none());
        let _ = anchor.wait().expect("reap anchor");
        let _ = bootstrap.kill();
        let _ = bootstrap.wait();
    }

    #[test]
    fn production_close_retains_isolated_record_when_session_survives_exit() {
        let (_dir, store, config, systemd, mut bootstrap, mut anchor, record, target_unit) =
            close_fixture();
        let active = snapshot(
            &target_unit,
            "active",
            Some("inv-1"),
            record.bootstrap_pid,
            record.bootstrap_start_time,
        );
        // The anchor exits on SIGTERM, but logind never confirms the old
        // Session object is gone. Process exit alone must not delete the
        // record or release the Seat.
        let authority = FakeCloseAuthority::for_record(&record, false);
        let configured = vec![(target_unit.clone(), record.system_seat.clone())];
        let config_path = Path::new("/etc/seatloom/deployment.json");
        let closed_session = GreeterSessionClose {
            close_session: 0,
            setcred: 0,
            end: 0,
        };
        let mut close_calls = 0usize;
        let mut close_result = None;
        let report = reconcile_trusted_records_with_session_closer(
            &store,
            &configured,
            &mut |current| {
                let mut evidence = supervised_evidence(current, &active, true, true);
                evidence.pam_handle_live = true;
                evidence
            },
            &mut |current, session_id| {
                close_calls += 1;
                let closed = close_original_session_with_authority(
                    current,
                    session_id,
                    &config,
                    config_path,
                    &systemd,
                    &authority,
                    &mut || Some(closed_session),
                );
                close_result = Some(closed);
                closed
            },
        )
        .expect("reconcile with failed production close");
        assert_eq!(close_calls, 1);
        assert_eq!(
            close_result,
            Some(false),
            "process exit without logind's Session-gone confirmation is not a close"
        );
        assert_eq!(
            report.deleted_records,
            Vec::<String>::new(),
            "a failed paired PAM close must not delete the isolated record"
        );
        assert_eq!(report.retained_records, vec![target_unit.clone()]);
        assert!(report.quarantined_seats.contains(&record.system_seat));
        assert!(
            store.read(&target_unit).expect("readback").is_some(),
            "a failed close must retain the isolated record"
        );
        assert!(
            anchor.wait().expect("reap anchor").code().is_none(),
            "the original anchor receives SIGTERM before logind is checked"
        );
        let _ = bootstrap.kill();
        let _ = bootstrap.wait();
    }

    #[test]
    fn production_close_retains_isolated_record_when_pam_close_fails() {
        let (_dir, store, config, systemd, mut bootstrap, mut anchor, record, target_unit) =
            close_fixture();
        let active = snapshot(
            &target_unit,
            "active",
            Some("inv-1"),
            record.bootstrap_pid,
            record.bootstrap_start_time,
        );
        // The original anchor exits and logind removes the Session, but the
        // paired PAM close reported a failed `pam_close_session`. A gone
        // Session must not settle the record while the same handle's close
        // failed.
        let authority = FakeCloseAuthority::for_record(&record, true);
        let configured = vec![(target_unit.clone(), record.system_seat.clone())];
        let config_path = Path::new("/etc/seatloom/deployment.json");
        let failed_close = GreeterSessionClose {
            close_session: 14,
            setcred: 0,
            end: 0,
        };
        let mut evidence_reads = 0usize;
        let mut close_result = None;
        let report = reconcile_trusted_records_with_session_closer(
            &store,
            &configured,
            &mut |current| {
                evidence_reads += 1;
                if evidence_reads == 1 {
                    let mut evidence = supervised_evidence(current, &active, true, true);
                    evidence.pam_handle_live = true;
                    evidence
                } else {
                    let mut evidence = supervised_evidence(current, &active, false, false);
                    evidence.live_units.clear();
                    evidence.start_job_quiescent = true;
                    evidence.old_session = SessionLookup::Missing;
                    evidence.pam_handle_live = false;
                    evidence
                }
            },
            &mut |current, session_id| {
                let closed = close_original_session_with_authority(
                    current,
                    session_id,
                    &config,
                    config_path,
                    &systemd,
                    &authority,
                    &mut || Some(failed_close),
                );
                close_result = Some(closed);
                closed
            },
        )
        .expect("reconcile with failed PAM close");
        assert_eq!(
            report.deleted_records,
            Vec::<String>::new(),
            "a failed paired PAM close must not delete the isolated record"
        );
        assert_eq!(
            close_result,
            Some(false),
            "a failed paired PAM close must not be accepted as a close"
        );
        assert_eq!(report.retained_records, vec![target_unit.clone()]);
        assert!(report.quarantined_seats.contains(&record.system_seat));
        assert!(
            store.read(&target_unit).expect("readback").is_some(),
            "a failed paired PAM close must retain the isolated record"
        );
        let permits = ReconcilePermits::from_report(&report);
        assert!(
            permits.consume(&target_unit).is_none(),
            "a failed paired PAM close must not issue a new-generation permit"
        );
        let next_systemd = Arc::new(FakeSystemd::new());
        let manager: Arc<dyn SystemdManager> = next_systemd.clone();
        let template_unit = config.template_unit_name().expect("template unit");
        next_systemd.set_snapshot(
            &template_unit,
            Some(snapshot(&template_unit, "inactive", None, None, None)),
        );
        next_systemd.set_snapshot(
            &target_unit,
            Some(snapshot(&target_unit, "inactive", None, None, None)),
        );
        let next_registry = Arc::new(Mutex::new(StartupRegistry::new(
            None,
            Duration::from_millis(100),
        )));
        let error = start_supervised_unit_anchor(
            &config,
            config_path,
            &manager,
            Some(&store),
            Some("unix:path=/nonexistent/seatloom-start-test.sock"),
            &next_registry,
            &config.seats[0],
            1,
            1,
            1,
            ":1.42",
            "bus-1",
            &|_, _, _, _, _| SessionLookup::Missing,
            &proven_initial_state,
        )
        .err()
        .expect("a new generation must not start over a failed PAM close record");
        assert!(error.contains("unsettled trusted record"), "{error}");
        assert!(next_systemd.starts().is_empty());
        assert!(store.read(&target_unit).expect("readback").is_some());
        let _ = anchor.wait().expect("reap anchor");
        let _ = bootstrap.kill();
        let _ = bootstrap.wait();
    }

    #[test]
    fn production_close_retains_isolated_record_when_paired_close_is_missing() {
        let (_dir, store, config, systemd, mut bootstrap, mut anchor, record, target_unit) =
            close_fixture();
        let active = snapshot(
            &target_unit,
            "active",
            Some("inv-1"),
            record.bootstrap_pid,
            record.bootstrap_start_time,
        );
        let authority = FakeCloseAuthority::for_record(&record, true);
        let configured = vec![(target_unit.clone(), record.system_seat.clone())];
        let config_path = Path::new("/etc/seatloom/deployment.json");
        let mut evidence_reads = 0usize;
        let mut close_result = None;
        let report = reconcile_trusted_records_with_session_closer(
            &store,
            &configured,
            &mut |current| {
                evidence_reads += 1;
                if evidence_reads == 1 {
                    let mut evidence = supervised_evidence(current, &active, true, true);
                    evidence.pam_handle_live = true;
                    evidence
                } else {
                    let mut evidence = supervised_evidence(current, &active, false, false);
                    evidence.live_units.clear();
                    evidence.start_job_quiescent = true;
                    evidence.old_session = SessionLookup::Missing;
                    evidence.pam_handle_live = false;
                    evidence
                }
            },
            &mut |current, session_id| {
                let closed = close_original_session_with_authority(
                    current,
                    session_id,
                    &config,
                    config_path,
                    &systemd,
                    &authority,
                    &mut || None,
                );
                close_result = Some(closed);
                closed
            },
        )
        .expect("reconcile without paired PAM close evidence");
        assert_eq!(
            report.deleted_records,
            Vec::<String>::new(),
            "missing paired PAM close evidence must not delete the isolated record"
        );
        assert_eq!(
            close_result,
            Some(false),
            "missing paired PAM close evidence must not settle a removed Session"
        );
        assert_eq!(report.retained_records, vec![target_unit.clone()]);
        assert!(report.quarantined_seats.contains(&record.system_seat));
        assert!(store.read(&target_unit).expect("readback").is_some());
        let _ = anchor.wait().expect("reap anchor");
        let _ = bootstrap.kill();
        let _ = bootstrap.wait();
    }

    #[test]
    fn paired_close_wait_requires_a_successful_close_for_pam_release() {
        let uid = nix::unistd::Uid::effective().as_raw();
        let mut anchor = spawn_sleeper();
        let anchor_pid = anchor.id();
        let mut registry = StartupRegistry::new(None, Duration::from_secs(1));
        accept_anchor_record(&mut registry, "instance", &anchor, uid);
        let registry = Arc::new(Mutex::new(registry));
        let mut record = supervised_record(
            "seatloom-session-anchor@seat\\x2da.service",
            anchor_pid,
            1,
            anchor_pid,
            1,
        );
        record.pam_allowed = false;
        assert!(wait_for_paired_close(
            &registry,
            &record,
            Duration::from_millis(10)
        ));
        record.pam_allowed = true;
        record.invocation_id = Some("instance".to_string());
        record.anchor_pid = Some(anchor_pid);
        assert!(!wait_for_paired_close(
            &registry,
            &record,
            Duration::from_millis(20)
        ));
        registry.lock().unwrap().note_session_close(
            "instance",
            anchor_pid,
            GreeterSessionClose {
                close_session: 14,
                setcred: 0,
                end: 0,
            },
        );
        assert!(!wait_for_paired_close(
            &registry,
            &record,
            Duration::from_millis(20)
        ));
        registry.lock().unwrap().note_session_close(
            "instance",
            anchor_pid,
            GreeterSessionClose {
                close_session: 0,
                setcred: 25,
                end: 0,
            },
        );
        assert!(wait_for_paired_close(
            &registry,
            &record,
            Duration::from_millis(20)
        ));
        let _ = anchor.kill();
        let _ = anchor.wait();
    }
    struct StubKernelReadback {
        shares: bool,
        copies: bool,
        scanout: ScanoutSettlement,
    }

    impl KernelDeviceReadback for StubKernelReadback {
        fn device_shares_settled(&self, _card: &Path, _service_uid: u32) -> bool {
            self.shares
        }

        fn copies_settled(&self, _card: &Path, _service_uid: u32) -> bool {
            self.copies
        }

        fn scanout(&self, _card: &Path) -> ScanoutSettlement {
            self.scanout
        }
    }

    #[test]
    fn empty_initial_state_residuals_block_a_new_generation_until_directory_is_reconciled() {
        let (_dir, store) = test_store();
        let config = test_config();
        let systemd = Arc::new(FakeSystemd::new());
        let manager: Arc<dyn SystemdManager> = systemd.clone();
        let target_unit = config
            .unit_for_system_seat(&config.seats[0].system_seat)
            .expect("configured unit instance");
        let template_unit = config.template_unit_name().expect("template unit");
        let registry = Arc::new(Mutex::new(StartupRegistry::new(
            None,
            Duration::from_millis(100),
        )));
        systemd.set_installed_template(Some(default_installed_template(&template_unit)));
        systemd.set_snapshot(
            &template_unit,
            Some(snapshot(&template_unit, "inactive", None, None, None)),
        );
        systemd.set_snapshot(
            &target_unit,
            Some(snapshot(&target_unit, "inactive", None, None, None)),
        );

        let attempt = |evidence: InitialStateEvidence| {
            start_supervised_unit_anchor(
                &config,
                Path::new("/etc/seatloom/deployment.json"),
                &manager,
                Some(&store),
                Some("unix:path=/nonexistent/seatloom-empty-state.sock"),
                &registry,
                &config.seats[0],
                1,
                1,
                1,
                ":1.42",
                "bus-1",
                &|_, _, _, _, _| SessionLookup::Missing,
                &|| evidence.clone(),
            )
        };

        let old_session = LiveSession {
            id: "c9".to_string(),
            path: "/org/freedesktop/login1/session/c9".to_string(),
            uid: config.service_uid,
            seat: config.seats[0].system_seat.clone(),
            class: "greeter".to_string(),
            leader: 77,
            scope: "session-c9.scope".to_string(),
            timestamp_monotonic: 5,
            newly_created_by_anchor: false,
        };
        let mut cases: Vec<(&str, InitialStateEvidence)> = Vec::new();
        let mut evidence = proven_initial_state();
        evidence.start_job_quiescent = false;
        cases.push(("a pending start job", evidence));
        let mut evidence = proven_initial_state();
        evidence.live_units.push(LiveUnitInstance {
            unit: target_unit.clone(),
            invocation_id: Some("inv-old".to_string()),
            main_pid: Some(77),
            main_pid_start_time: Some(5),
            active: true,
            job_pending: false,
        });
        cases.push(("a live unit", evidence));
        let mut evidence = proven_initial_state();
        evidence.old_session = SessionLookup::Present(old_session);
        cases.push(("an old Session", evidence));
        let mut evidence = proven_initial_state();
        evidence.old_session = SessionLookup::Unknown;
        cases.push(("an unreadable Session directory", evidence));
        let mut evidence = proven_initial_state();
        evidence.control_request_absent = Some(false);
        cases.push(("an old control request", evidence));
        let mut evidence = proven_initial_state();
        evidence.control_request_absent = None;
        cases.push(("an unreadable control authority", evidence));
        let mut evidence = proven_initial_state();
        evidence.device_shares_settled = false;
        cases.push(("an unsettled device share", evidence));
        let mut evidence = proven_initial_state();
        evidence.copies_settled = false;
        cases.push(("an unsettled device copy", evidence));
        let mut evidence = proven_initial_state();
        evidence.scanout = ScanoutSettlement::Unproven;
        cases.push(("an old scanout that cannot be proven stopped", evidence));
        let mut evidence = proven_initial_state();
        evidence.scanout = ScanoutSettlement::SafeReplacement;
        cases.push(("an old scanout awaiting rescue", evidence));
        let mut evidence = proven_initial_state();
        evidence.records_reconciled_empty = false;
        cases.push(("a record directory not reconciled empty", evidence));

        for (name, evidence) in cases {
            let error = match attempt(evidence) {
                Err(error) => error,
                Ok(_) => panic!("{name} must keep the unit instance isolated"),
            };
            assert!(
                error.contains("empty initial state is not independently proven"),
                "{name}: {error}"
            );
            assert!(
                systemd.starts().is_empty(),
                "{name} must not request StartUnit"
            );
            assert!(
                store.read(&target_unit).expect("read").is_none(),
                "{name} must not commit a trusted record"
            );
        }

        // Only the reconciled empty directory initial state reaches the new
        // generation registration and StartUnit request.
        systemd.push_start(Err(StartUnitError::Rejected("probe".to_string())));
        let error = match attempt(proven_initial_state()) {
            Err(error) => error,
            Ok(_) => panic!("rejected StartUnit must fail"),
        };
        assert!(
            !error.contains("empty initial state is not independently proven"),
            "{error}"
        );
        assert_eq!(systemd.starts(), vec![target_unit.clone()]);
        assert!(store.read(&target_unit).expect("read").is_none());

        // The reconciled directory is empty again only after the failed
        // attempt cleaned its pre-start record.
        assert!(record_directory_reconciled_empty(
            &config,
            &store,
            &target_unit,
            1
        ));
        let record_path = store.directory().join(format!("{target_unit}.record"));
        std::fs::write(&record_path, b"").expect("write empty record file");
        assert!(
            !record_directory_reconciled_empty(&config, &store, &target_unit, 1),
            "an empty record file is not an empty reconciled directory"
        );
        std::fs::remove_file(&record_path).expect("remove record file");
        std::fs::write(store.directory().join(".tmp-leftover"), b"partial")
            .expect("write temporary");
        assert!(!record_directory_reconciled_empty(
            &config,
            &store,
            &target_unit,
            1
        ));
        std::fs::remove_file(store.directory().join(".tmp-leftover")).expect("remove temp");
        assert!(record_directory_reconciled_empty(
            &config,
            &store,
            &target_unit,
            1
        ));
    }

    #[test]
    fn production_initial_state_reads_kernel_obligations_and_rejects_record_residue() {
        let (_dir, store) = test_store();
        let config = test_config();
        let systemd = FakeSystemd::new();
        let target_unit = config
            .unit_for_system_seat(&config.seats[0].system_seat)
            .expect("configured unit instance");
        systemd.set_snapshot(
            &target_unit,
            Some(snapshot(&target_unit, "inactive", None, None, None)),
        );
        let clean_kernel = StubKernelReadback {
            shares: true,
            copies: true,
            scanout: ScanoutSettlement::Stopped,
        };
        let logind_address = "unix:path=/nonexistent/seatloom-readback.sock";
        let evidence = production_initial_state(
            &config,
            &systemd,
            Some(logind_address),
            ":1.42",
            &config.seats[0],
            &target_unit,
            1,
            &store,
            &clean_kernel,
        );
        assert!(evidence.live_units.is_empty());
        assert!(evidence.start_job_quiescent);
        assert!(evidence.device_shares_settled);
        assert!(evidence.copies_settled);
        assert_eq!(evidence.scanout, ScanoutSettlement::Stopped);
        assert!(evidence.records_reconciled_empty);
        // An unreadable logind or system-bus authority stays unproven rather
        // than defaulting to absent.
        assert_eq!(evidence.old_session, SessionLookup::Unknown);
        assert_eq!(evidence.control_request_absent, None);
        assert!(!no_record_initial_state_proven(&evidence));

        let residual_kernel = StubKernelReadback {
            shares: false,
            copies: false,
            scanout: ScanoutSettlement::Unproven,
        };
        let residual = production_initial_state(
            &config,
            &systemd,
            Some(logind_address),
            ":1.42",
            &config.seats[0],
            &target_unit,
            1,
            &store,
            &residual_kernel,
        );
        assert!(!residual.device_shares_settled);
        assert!(!residual.copies_settled);
        assert_eq!(residual.scanout, ScanoutSettlement::Unproven);
        assert!(!no_record_initial_state_proven(&residual));

        // The current systemd manager reports a live unit instance.
        systemd.set_snapshot(
            &target_unit,
            Some(snapshot(
                &target_unit,
                "active",
                Some("inv-9"),
                Some(77),
                Some(5),
            )),
        );
        let busy = production_initial_state(
            &config,
            &systemd,
            Some(logind_address),
            ":1.42",
            &config.seats[0],
            &target_unit,
            1,
            &store,
            &clean_kernel,
        );
        assert!(!busy.live_units.is_empty());
        assert!(!busy.start_job_quiescent);

        // A leftover file in the protected record directory keeps the
        // reconciled-empty obligation unproven.
        systemd.set_snapshot(
            &target_unit,
            Some(snapshot(&target_unit, "inactive", None, None, None)),
        );
        let record_path = store.directory().join(format!("{target_unit}.record"));
        std::fs::write(&record_path, b"").expect("write empty record file");
        let with_record = production_initial_state(
            &config,
            &systemd,
            Some(logind_address),
            ":1.42",
            &config.seats[0],
            &target_unit,
            1,
            &store,
            &clean_kernel,
        );
        assert!(!with_record.records_reconciled_empty);
        std::fs::remove_file(&record_path).expect("remove record file");
    }

    #[test]
    fn systemd_262_inactive_unlisted_unit_allows_new_generation_while_job_or_readback_error_isolates(
    ) {
        let (_dir, store) = test_store();
        let config = test_config();
        let systemd = Arc::new(FakeSystemd::new());
        let manager: Arc<dyn SystemdManager> = systemd.clone();
        let target_unit = config
            .unit_for_system_seat(&config.seats[0].system_seat)
            .expect("configured unit instance");
        let template_unit = config.template_unit_name().expect("template unit");
        let registry = Arc::new(Mutex::new(StartupRegistry::new(
            None,
            Duration::from_millis(100),
        )));
        systemd.set_installed_template(Some(default_installed_template(&template_unit)));
        systemd.set_snapshot(
            &template_unit,
            Some(snapshot(&template_unit, "inactive", None, None, None)),
        );
        let mut idle = snapshot(&target_unit, "inactive", None, None, None);
        idle.sub_state = "dead".to_string();
        systemd.set_snapshot(&target_unit, Some(idle));
        systemd.set_omit_listed_rows(true);
        let clean_kernel = StubKernelReadback {
            shares: true,
            copies: true,
            scanout: ScanoutSettlement::Stopped,
        };
        let logind_address = "unix:path=/nonexistent/seatloom-systemd-262.sock";
        // The unit test has no logind bus: production_initial_state still proves
        // the systemd obligations from the stub manager, while the already-tested
        // logind/kernel obligations are supplied as clean fixtures so the real
        // admission path can evaluate the systemd readback.
        let initial_state = || {
            let mut evidence = production_initial_state(
                &config,
                systemd.as_ref(),
                Some(logind_address),
                ":1.42",
                &config.seats[0],
                &target_unit,
                1,
                &store,
                &clean_kernel,
            );
            evidence.old_session = SessionLookup::Missing;
            evidence.control_request_absent = Some(true);
            evidence
        };
        let attempt = || {
            start_supervised_unit_anchor(
                &config,
                Path::new("/etc/seatloom/deployment.json"),
                &manager,
                Some(&store),
                Some(logind_address),
                &registry,
                &config.seats[0],
                1,
                1,
                1,
                ":1.42",
                "bus-1",
                &|_, _, _, _, _| SessionLookup::Missing,
                &initial_state,
            )
        };

        // systemd 262.2 reports loaded/inactive properties but no ListUnits
        // row for a template instance that was only loaded. This must prove the
        // empty initial state and reach new-generation registration/StartUnit.
        let proof = initial_state();
        assert!(proof.live_units.is_empty());
        assert!(proof.start_job_quiescent);
        assert!(no_record_initial_state_proven(&proof));
        systemd.push_start(Err(StartUnitError::Rejected("probe".to_string())));
        let positive_error = match attempt() {
            Ok(_) => panic!("probe StartUnit rejection should surface"),
            Err(error) => error,
        };
        assert!(
            !positive_error.contains("empty initial state is not independently proven"),
            "{positive_error}"
        );
        assert_eq!(systemd.starts(), vec![target_unit.clone()]);

        // A pending start job is live evidence even when ListUnits reports a
        // row with no active state yet; it must keep the Seat isolated.
        systemd.set_omit_listed_rows(false);
        let mut busy = snapshot(&target_unit, "inactive", None, None, None);
        busy.sub_state = "dead".to_string();
        busy.job_id = Some(7);
        busy.job_type = Some("start".to_string());
        busy.job_path = Some("/org/freedesktop/systemd1/job/7".to_string());
        systemd.set_snapshot(&target_unit, Some(busy));
        let busy_evidence = initial_state();
        assert!(!busy_evidence.live_units.is_empty());
        assert!(!busy_evidence.start_job_quiescent);
        assert!(!no_record_initial_state_proven(&busy_evidence));
        let starts_before = systemd.starts().len();
        let busy_error = attempt().err().expect("a pending job must isolate");
        assert!(
            busy_error.contains("empty initial state is not independently proven"),
            "{busy_error}"
        );
        assert_eq!(systemd.starts().len(), starts_before);

        // A manager readback failure is never interpreted as an empty row.
        systemd.set_list_units_error(true);
        let error_evidence = initial_state();
        assert!(error_evidence.live_units.is_empty());
        assert!(!error_evidence.start_job_quiescent);
        assert!(!no_record_initial_state_proven(&error_evidence));
        let error = attempt().err().expect("an authority failure must isolate");
        assert!(
            error.contains("empty initial state is not independently proven"),
            "{error}"
        );
        assert_eq!(systemd.starts().len(), starts_before);
        systemd.set_list_units_error(false);
    }

    #[test]
    fn drm_mode_crtc_reference_layout_matches_linux_uapi_offsets() {
        assert_eq!(std::mem::offset_of!(DrmModeCrtc, crtc_id), 12);
        assert_eq!(std::mem::offset_of!(DrmModeCrtc, fb_id), 16);
        assert_eq!(std::mem::offset_of!(DrmModeCrtc, x), 20);
        assert_eq!(std::mem::offset_of!(DrmModeCrtc, y), 24);
        assert_eq!(std::mem::offset_of!(DrmModeCrtc, gamma_size), 28);
        assert_eq!(std::mem::offset_of!(DrmModeCrtc, mode_valid), 32);
        assert_eq!(std::mem::offset_of!(DrmModeCrtc, mode), 36);
    }

    #[test]
    fn sysfs_scanout_readback_distinguishes_idle_active_and_unreadable() {
        let root = tempfile::tempdir().expect("temp dir");
        let root_path = root.path();
        let hdmi = root_path.join("card0-HDMI-A-1");
        let dp = root_path.join("card0-DP-1");
        let other_card = root_path.join("card1-HDMI-A-1");
        for dir in [&hdmi, &dp, &other_card] {
            std::fs::create_dir(dir).expect("connector dir");
        }
        std::fs::write(hdmi.join("enabled"), "disabled\n").expect("write enabled");
        std::fs::write(dp.join("enabled"), "disabled\n").expect("write enabled");
        std::fs::write(other_card.join("enabled"), "enabled\n").expect("write enabled");
        assert_eq!(
            probe_scanout_from_sysfs(root_path, "card0"),
            ScanoutSettlement::Stopped,
            "all connectors of this card disabled is idle"
        );

        std::fs::write(dp.join("enabled"), "enabled\n").expect("write active");
        assert_eq!(
            probe_scanout_from_sysfs(root_path, "card0"),
            ScanoutSettlement::Unproven,
            "an active connector keeps scanout unproven"
        );
        std::fs::write(dp.join("enabled"), "auto\n").expect("write malformed");
        assert_eq!(
            probe_scanout_from_sysfs(root_path, "card0"),
            ScanoutSettlement::Unproven
        );
        std::fs::remove_file(dp.join("enabled")).expect("remove enabled");
        assert_eq!(
            probe_scanout_from_sysfs(root_path, "card0"),
            ScanoutSettlement::Unproven,
            "a missing connector state is unreadable authority"
        );

        std::fs::remove_dir_all(&dp).expect("remove connector");
        std::fs::remove_dir_all(&hdmi).expect("remove connector");
        assert_eq!(
            probe_scanout_from_sysfs(root_path, "card0"),
            ScanoutSettlement::Unproven,
            "a card without connectors is not proven idle"
        );
        assert_eq!(
            probe_scanout_from_sysfs(&root_path.join("missing"), "card0"),
            ScanoutSettlement::Unproven
        );
    }

    #[test]
    fn scanout_readback_uses_actual_device_identity_for_aliases_and_mismatched_names() {
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().expect("temp dir");
        let dev_char = root.path().join("dev-char");
        let devices = root.path().join("devices");
        let drm = root.path().join("drm");
        let card_paths = root.path().join("cards");
        for dir in [&dev_char, &devices, &drm, &card_paths] {
            std::fs::create_dir_all(dir).expect("directory");
        }
        for card in ["card0", "card1"] {
            std::fs::create_dir_all(devices.join(card)).expect("fake sysfs card");
            let connector = drm.join(format!("{card}-HDMI-A-1"));
            std::fs::create_dir_all(&connector).expect("connector");
            std::fs::write(connector.join("enabled"), "disabled\n").expect("idle");
        }
        let alias_card0 = card_paths.join("card0");
        let alias_card7 = card_paths.join("card7");
        symlink("/dev/null", &alias_card0).expect("alias card0");
        symlink("/dev/null", &alias_card7).expect("alias card7");
        let identity = |card: &str| {
            let link = dev_char.join("1:3");
            let _ = std::fs::remove_file(&link);
            symlink(devices.join(card), link).expect("identity symlink");
        };

        // A path named card0 whose real device identity is card1 must read
        // card1: card0's idle state cannot mask card1's active scanout.
        identity("card1");
        std::fs::write(drm.join("card0-HDMI-A-1/enabled"), "disabled\n").expect("card0 idle");
        std::fs::write(drm.join("card1-HDMI-A-1/enabled"), "enabled\n").expect("card1 busy");
        assert_eq!(
            probe_scanout_for_card_path(&alias_card0, &dev_char, &drm),
            ScanoutSettlement::Unproven,
            "mismatched configured name must follow the actual device identity"
        );
        std::fs::write(drm.join("card1-HDMI-A-1/enabled"), "disabled\n").expect("card1 idle");
        assert_eq!(
            probe_scanout_for_card_path(&alias_card0, &dev_char, &drm),
            ScanoutSettlement::Stopped
        );

        // Two aliases of the same device collapse to the same identity even
        // when the path basenames disagree; both read card0.
        identity("card0");
        std::fs::write(drm.join("card0-HDMI-A-1/enabled"), "disabled\n").expect("card0 idle");
        std::fs::write(drm.join("card1-HDMI-A-1/enabled"), "enabled\n").expect("card1 busy");
        assert_eq!(
            probe_scanout_for_card_path(&alias_card0, &dev_char, &drm),
            ScanoutSettlement::Stopped
        );
        assert_eq!(
            probe_scanout_for_card_path(&alias_card7, &dev_char, &drm),
            ScanoutSettlement::Stopped,
            "an alias with another basename must resolve to the same actual card"
        );

        std::fs::remove_file(dev_char.join("1:3")).expect("remove identity");
        assert_eq!(
            probe_scanout_for_card_path(&alias_card0, &dev_char, &drm),
            ScanoutSettlement::Unproven,
            "an unknown device identity stays unproven even when named card0"
        );
    }

    #[test]
    fn record_directory_allows_located_other_seat_residue_only_when_domains_are_separate() {
        let (_dir, store) = test_store();
        let mut config = test_config();
        config.seats.push(DeploymentSeat {
            logical_seat: "right".to_string(),
            system_seat: "seat-b".to_string(),
            card: PathBuf::from("/dev/dri/card1"),
        });
        let target_unit = config.unit_for_system_seat("seat-a").expect("target unit");
        let other_unit = config.unit_for_system_seat("seat-b").expect("other unit");
        assert!(record_directory_reconciled_empty_with_domain(
            &config,
            &store,
            &target_unit,
            1,
            Some("gpu-a"),
            &|_| None,
        ));
        let mut record = supervised_record(&other_unit, 20, 20, 21, 21);
        record.system_seat = "seat-b".to_string();
        record.logical_seat_id = 2;
        record.session_seat = Some("seat-b".to_string());
        store
            .commit_and_read_back(&record)
            .expect("commit peer record");
        let resolve = |card: &Path| match card.to_string_lossy().as_ref() {
            "/dev/dri/card0" => Some("gpu-a".to_string()),
            "/dev/dri/card1" => Some("gpu-b".to_string()),
            _ => None,
        };
        assert!(
            record_directory_reconciled_empty_with_domain(
                &config,
                &store,
                &target_unit,
                1,
                Some("gpu-a"),
                &resolve,
            ),
            "the first fresh seat's current-generation record must not pollute the second seat"
        );
        assert!(
            !record_directory_reconciled_empty_with_domain(
                &config,
                &store,
                &target_unit,
                1,
                Some("gpu-a"),
                &|_| Some("gpu-a".to_string()),
            ),
            "a peer record sharing the DRM control domain must isolate the candidate"
        );
        assert!(!record_directory_reconciled_empty_with_domain(
            &config,
            &store,
            &target_unit,
            1,
            Some("gpu-a"),
            &|_| None,
        ));
        assert!(!record_directory_reconciled_empty(
            &config,
            &store,
            &target_unit,
            1
        ));
        // A located older-generation record for another configured Seat is
        // that Seat's isolated residue; it must not spread isolation to an
        // independently proven candidate with a distinct control domain.
        std::fs::remove_file(store.directory().join(format!("{other_unit}.record")))
            .expect("remove peer record");
        let mut residual = record.clone();
        residual.service_generation = 0;
        store
            .commit_and_read_back(&residual)
            .expect("commit residue");
        assert!(record_directory_reconciled_empty_with_domain(
            &config,
            &store,
            &target_unit,
            1,
            Some("gpu-a"),
            &resolve,
        ));
        assert!(
            !record_directory_reconciled_empty_with_domain(
                &config,
                &store,
                &target_unit,
                1,
                Some("gpu-a"),
                &|_| Some("gpu-a".to_string()),
            ),
            "an older located residue still blocks a Seat sharing its control domain"
        );
        std::fs::remove_file(store.directory().join(format!("{other_unit}.record")))
            .expect("remove residue");
        let mut unlocated = record.clone();
        unlocated.system_seat = "seat-unknown".to_string();
        unlocated.session_seat = Some("seat-unknown".to_string());
        store
            .commit_and_read_back(&unlocated)
            .expect("commit unlocated record");
        assert!(
            !record_directory_reconciled_empty_with_domain(
                &config,
                &store,
                &target_unit,
                1,
                Some("gpu-a"),
                &resolve,
            ),
            "a record not located to a configured Seat blocks the candidate"
        );
        std::fs::remove_file(store.directory().join(format!("{other_unit}.record")))
            .expect("remove unlocated record");
        let own = supervised_record(&target_unit, 30, 30, 31, 31);
        store
            .commit_and_read_back(&own)
            .expect("commit own residue");
        assert!(
            !record_directory_reconciled_empty_with_domain(
                &config,
                &store,
                &target_unit,
                1,
                Some("gpu-a"),
                &resolve,
            ),
            "the candidate's own final record still blocks it"
        );
        store.delete(&target_unit).expect("remove own record");
        std::fs::write(store.directory().join(".tmp-unlocated"), b"partial")
            .expect("write temporary");
        assert!(!record_directory_reconciled_empty_with_domain(
            &config,
            &store,
            &target_unit,
            1,
            Some("gpu-a"),
            &resolve,
        ));
    }

    #[test]
    fn admission_boundary_isolates_located_other_seat_residue_by_domain() {
        let (_dir, store) = test_store();
        let mut config = test_config();
        config.session_start_timeout_ms = 30;
        config.seats[0].card = PathBuf::from("/dev/null");
        config.seats.push(DeploymentSeat {
            logical_seat: "right".to_string(),
            system_seat: "seat-b".to_string(),
            card: PathBuf::from("/dev/zero"),
        });
        let target_unit = config
            .unit_for_system_seat("seat-b")
            .expect("target seat-b unit");
        let other_unit = config
            .unit_for_system_seat("seat-a")
            .expect("other seat-a unit");
        let template_unit = config.template_unit_name().expect("template unit");
        let systemd = Arc::new(FakeSystemd::new());
        systemd.set_snapshot(
            &template_unit,
            Some(snapshot(&template_unit, "inactive", None, None, None)),
        );
        systemd.set_snapshot(
            &target_unit,
            Some(snapshot(&target_unit, "inactive", None, None, None)),
        );
        let registry = Arc::new(Mutex::new(StartupRegistry::new(
            None,
            Duration::from_millis(100),
        )));

        let attempt = |config: &DeploymentConfig,
                       store: &Arc<TrustedStartupStore>,
                       systemd: &Arc<FakeSystemd>,
                       registry: &Arc<Mutex<StartupRegistry>>|
         -> Result<(), String> {
            let manager: Arc<dyn SystemdManager> = systemd.clone();
            let target_unit = config
                .unit_for_system_seat("seat-b")
                .expect("target seat-b unit");
            let initial_config = config.clone();
            let initial_store = store.clone();
            let initial = move || {
                let mut evidence = proven_initial_state();
                evidence.records_reconciled_empty = record_directory_reconciled_empty(
                    &initial_config,
                    &initial_store,
                    &target_unit,
                    1,
                );
                evidence
            };
            start_supervised_unit_anchor_inner(
                config,
                Path::new("/etc/seatloom/deployment.json"),
                &manager,
                Some(store),
                Some("unix:path=/nonexistent/seatloom-start-test.sock"),
                registry,
                &config.seats[1],
                2,
                1,
                1,
                ":1.42",
                "bus-1",
                &|_, _, _, _, _| SessionLookup::Missing,
                &initial,
                &|record| {
                    production_reconcile_evidence(
                        record,
                        config,
                        manager.as_ref(),
                        None,
                        store,
                        LocalReconcileFacts::default(),
                    )
                },
                None,
            )
            .map(|_| ())
        };

        // A located old-generation residue for the independently configured
        // seat-a must not block seat-b from committing its record/StartUnit.
        let mut residue = supervised_record(&other_unit, 20, 20, 21, 21);
        residue.service_generation = 0;
        store
            .commit_and_read_back(&residue)
            .expect("seed located residue");
        systemd.push_start(Err(StartUnitError::Rejected("masked".to_string())));
        let positive = attempt(&config, &store, &systemd, &registry)
            .expect_err("rejected StartUnit still fails after admission proof");
        assert!(
            !positive.contains("empty initial state"),
            "located distinct residue must not block seat-b admission: {positive}"
        );
        assert_eq!(systemd.starts(), vec![target_unit.clone()]);

        // Same DRM domain residue blocks B before any StartUnit.
        systemd.set_snapshot(
            &target_unit,
            Some(snapshot(&target_unit, "inactive", None, None, None)),
        );
        let mut same_domain_config = config.clone();
        same_domain_config.seats[0].card = PathBuf::from("/dev/zero");
        let baseline_starts = systemd.starts().len();
        let blocked = attempt(&same_domain_config, &store, &systemd, &registry)
            .expect_err("same-domain residue must block seat-b");
        assert!(blocked.contains("empty initial state"), "{blocked}");
        assert_eq!(systemd.starts().len(), baseline_starts);
        assert!(store.read(&target_unit).expect("read target").is_none());

        // Unknown attribution blocks B before any StartUnit.
        let unlocated_path = store.directory().join(format!("{other_unit}.record"));
        std::fs::remove_file(&unlocated_path).expect("remove located residue");
        let mut unlocated = residue.clone();
        unlocated.system_seat = "seat-unknown".to_string();
        unlocated.session_seat = Some("seat-unknown".to_string());
        store
            .commit_and_read_back(&unlocated)
            .expect("seed unlocated residue");
        let blocked = attempt(&config, &store, &systemd, &registry)
            .expect_err("unknown-owner residue must block seat-b");
        assert!(blocked.contains("empty initial state"), "{blocked}");
        assert_eq!(systemd.starts().len(), baseline_starts);
        assert!(store.read(&target_unit).expect("read target").is_none());

        // B's own residual final record is preserved as unsettled and never
        // issues StartUnit.
        std::fs::remove_file(&unlocated_path).expect("remove unlocated residue");
        let mut own = supervised_record(&target_unit, 30, 30, 31, 31);
        own.system_seat = "seat-b".to_string();
        own.session_seat = Some("seat-b".to_string());
        store.commit_and_read_back(&own).expect("seed own residue");
        let blocked = attempt(&config, &store, &systemd, &registry)
            .expect_err("own residue must block seat-b");
        assert!(!blocked.is_empty());
        assert_eq!(systemd.starts().len(), baseline_starts);
        assert!(store.read(&target_unit).expect("read target").is_some());
    }

    #[test]
    fn production_rescue_authority_binds_current_generation_and_old_scan_evidence() {
        let (_dir, store) = test_store();
        let config = Arc::new(test_config());
        let systemd: Arc<dyn SystemdManager> = Arc::new(FakeSystemd::new());
        let target_unit = config
            .unit_for_system_seat(&config.seats[0].system_seat)
            .expect("target unit");
        let mut old_record = supervised_record(&target_unit, 30, 30, 31, 31);
        old_record.service_generation = 7;
        store
            .commit_and_read_back(&old_record)
            .expect("retain old record");
        let authority = ProductionRescueAuthority {
            config: config.clone(),
            systemd,
            store: store.clone(),
            logind_address: Some("unix:path=/nonexistent/seatloom-rescue-test.sock".to_string()),
            service_generation: 8,
        };
        let target = authority.target(&target_unit).expect("current target");
        assert_eq!(target.service_generation, 8);
        assert_eq!(
            target.seat_probe_generation,
            old_record.seat_probe_generation
        );
        let make_confirmation = |generation: u64, bind_to: &TrustedStartupRecord| {
            let mut confirmation = RescueConfirmation {
                boot_id: old_record.boot_id.clone(),
                unit_instance: old_record.unit_instance.clone(),
                invocation_id: old_record.invocation_id.clone(),
                service_generation: generation,
                seat_probe_generation: old_record.seat_probe_generation,
                outcome: crate::rescue::RescueOutcome::SafeReplacement,
                readback: "safe replacement frame verified".to_string(),
                schema_version: 1,
                system_seat: old_record.system_seat.clone(),
                affected_scan_refs: Vec::new(),
                affected_control_refs: Vec::new(),
                evidence_digest: String::new(),
                issued_at_monotonic_ns: 1_000_000_000,
                signer: authority.declared_signer().to_string(),
            };
            confirmation
                .bind_old_scan_evidence_with_key(bind_to, &config.rescue_evidence_key)
                .expect("bind rescue evidence");
            confirmation
        };
        let evaluate = |gate: &mut RescueGate,
                        authority: &ProductionRescueAuthority,
                        confirmation: &RescueConfirmation| {
            let target = authority.target(&target_unit);
            let mut consume = |confirmation: &RescueConfirmation, target: &RescueTarget| {
                authority.consume(confirmation, target)
            };
            gate.evaluate(
                confirmation,
                confirmation.issued_at_monotonic_ns + 1_000,
                true,
                authority.declared_signer(),
                target.as_ref(),
                &|| true,
                &mut consume,
            )
        };

        let mut gate = RescueGate::new(2000).expect("gate");
        let old_generation = make_confirmation(7, &old_record);
        let outcome = evaluate(&mut gate, &authority, &old_generation);
        assert!(matches!(
            outcome,
            crate::rescue::RescueGateOutcome::Rejected(ref receipt)
                if receipt.reason_code == crate::rescue::RescueReasonCode::GenerationMismatch
        ));
        assert!(!gate.is_seen(&old_generation));
        assert!(store.read(&target_unit).expect("read").is_some());

        // Evidence bound to another scan of the same target is not accepted
        // as scanout proof, even under the current generation.
        let mut other_scan = old_record.clone();
        other_scan.seat_probe_generation += 1;
        let unrelated = make_confirmation(8, &other_scan);
        let outcome = evaluate(&mut gate, &authority, &unrelated);
        assert!(
            matches!(
                outcome,
                crate::rescue::RescueGateOutcome::Rejected(ref receipt)
                    if receipt.reason_code == crate::rescue::RescueReasonCode::InvalidRequest
            ),
            "unrelated evidence must be rejected before consumption"
        );
        assert!(!gate.is_seen(&unrelated));
        assert!(store.read(&target_unit).expect("read").is_some());

        // Same target and correct canonical refs, but a readback issued by
        // another evidence source (wrong issuance key) is not accepted.
        let mut foreign_source = RescueConfirmation {
            boot_id: old_record.boot_id.clone(),
            unit_instance: old_record.unit_instance.clone(),
            invocation_id: old_record.invocation_id.clone(),
            service_generation: 8,
            seat_probe_generation: old_record.seat_probe_generation,
            outcome: crate::rescue::RescueOutcome::SafeReplacement,
            readback: "readback from another scan source".to_string(),
            schema_version: 1,
            system_seat: old_record.system_seat.clone(),
            affected_scan_refs: Vec::new(),
            affected_control_refs: Vec::new(),
            evidence_digest: String::new(),
            issued_at_monotonic_ns: 1_000_000_000,
            signer: authority.declared_signer().to_string(),
        };
        foreign_source
            .bind_old_scan_evidence_with_key(&old_record, &[0xAA; 32])
            .expect("foreign-key issuance");
        let outcome = evaluate(&mut gate, &authority, &foreign_source);
        assert!(
            matches!(
                outcome,
                crate::rescue::RescueGateOutcome::Rejected(ref receipt)
                    if receipt.reason_code == crate::rescue::RescueReasonCode::Unauthorized
            ),
            "unrelated readback source must be rejected as unissued"
        );
        assert!(!gate.is_seen(&foreign_source));
        assert!(store.read(&target_unit).expect("read").is_some());

        let mut gate = RescueGate::new(2000).expect("gate");
        let current = make_confirmation(8, &old_record);
        assert!(current.matches_old_scan_with_key(&old_record, &config.rescue_evidence_key));
        let outcome = evaluate(&mut gate, &authority, &current);
        assert!(matches!(
            outcome,
            crate::rescue::RescueGateOutcome::Consumed(_)
        ));
        assert!(gate.is_seen(&current));
    }

    #[test]
    fn rescue_authority_authenticates_declared_root_unit_without_proc_exe_access() {
        let (_dir, store) = test_store();
        let config = Arc::new(test_config());
        let systemd = Arc::new(FakeSystemd::new());
        let pid = std::process::id();
        let start_time = crate::proc::process_start_time(pid).expect("process start time");
        let mut rescue_snapshot = snapshot(
            &config.rescue_service_unit,
            "active",
            Some("rescue-invocation"),
            Some(pid),
            Some(start_time),
        );
        let rescue_entry = config
            .rescue_entry_executable
            .to_string_lossy()
            .into_owned();
        rescue_snapshot.exec_start = Some(vec![ExecStartEntry {
            path: rescue_entry.clone(),
            argv: vec![rescue_entry],
        }]);
        systemd.set_snapshot(&config.rescue_service_unit, Some(rescue_snapshot.clone()));
        let authority = ProductionRescueAuthority {
            config: config.clone(),
            systemd: systemd.clone(),
            store: store.clone(),
            logind_address: None,
            service_generation: 3,
        };
        let peer = PeerCredentials {
            pid,
            uid: config.rescue_signer_uid,
            gid: 0,
        };
        assert!(
            authority.authenticate_peer(&peer),
            "the declared root UID and live rescue unit must authenticate without /proc exe access"
        );

        assert!(!authority.authenticate_peer(&PeerCredentials {
            uid: peer.uid + 1,
            ..peer
        }));
        assert!(!authority.authenticate_peer(&PeerCredentials {
            pid: pid + 1,
            ..peer
        }));

        let mut wrong_start = rescue_snapshot.clone();
        wrong_start.main_pid_start_time = Some(start_time + 1);
        systemd.set_snapshot(&config.rescue_service_unit, Some(wrong_start));
        assert!(!authority.authenticate_peer(&peer));

        let mut wrong_exec = rescue_snapshot.clone();
        wrong_exec.exec_start = Some(vec![ExecStartEntry {
            path: "/tmp/replaced-rescue".to_string(),
            argv: vec!["/tmp/replaced-rescue".to_string()],
        }]);
        systemd.set_snapshot(&config.rescue_service_unit, Some(wrong_exec));
        assert!(!authority.authenticate_peer(&peer));

        let mut inactive = rescue_snapshot;
        inactive.active_state = "inactive".to_string();
        systemd.set_snapshot(&config.rescue_service_unit, Some(inactive));
        assert!(!authority.authenticate_peer(&peer));
    }

    #[test]
    fn ready_publication_failure_refuses_admission_and_preserves_healthy_seats() {
        let dir = tempfile::tempdir().expect("temp dir");
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
            .expect("protect runtime dir");
        let ready_path = dir.path().join("ready");
        let uid = nix::unistd::Uid::effective().as_raw();
        let publisher = ReadyPublisher {
            path: ready_path.clone(),
            service_generation: 5,
            simulate_final_sync_failure: std::sync::atomic::AtomicBool::new(false),
            simulate_restore_failure: std::sync::atomic::AtomicBool::new(false),
            simulate_invalidation_failure: std::sync::atomic::AtomicBool::new(false),
        };
        publisher
            .publish(&["left".to_string()])
            .expect("initial ready publication");
        let initial = crate::ready::read_ready_file(&ready_path, uid, 5).expect("read ready");
        assert_eq!(initial.seats, vec!["left".to_string()]);
        assert_eq!(initial.managed_sessions, 1);

        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755))
            .expect("widen runtime dir");
        let mut active = vec!["left".to_string()];
        let admitted = std::cell::Cell::new(0u32);
        let rolled_back = std::cell::Cell::new(0u32);
        let outcome = admit_with_ready_publication(
            Some(&publisher),
            &mut active,
            "right",
            || {
                admitted.set(admitted.get() + 1);
                Ok(())
            },
            |_| true,
            |_| Ok::<(), (String, String)>(()),
            |_| rolled_back.set(rolled_back.get() + 1),
        );
        assert!(outcome.is_err(), "unsafe runtime dir must refuse readiness");
        assert_eq!(
            admitted.get(),
            0,
            "the affected seat must have no admission side effects"
        );
        assert_eq!(
            rolled_back.get(),
            0,
            "healthy seats must not be rolled back"
        );
        assert_eq!(active, vec!["left".to_string()]);
        let still_healthy =
            crate::ready::read_ready_file(&ready_path, uid, 5).expect("healthy ready file");
        assert_eq!(still_healthy.seats, vec!["left".to_string()]);
        assert_eq!(still_healthy.managed_sessions, 1);

        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
            .expect("repair runtime dir");
        let outcome = admit_with_ready_publication(
            Some(&publisher),
            &mut active,
            "right",
            || {
                admitted.set(admitted.get() + 1);
                Ok(())
            },
            |_| true,
            |_| Ok::<(), (String, String)>(()),
            |_| rolled_back.set(rolled_back.get() + 1),
        );
        assert!(outcome.is_ok(), "repaired runtime dir admits the seat");
        assert_eq!(admitted.get(), 1);
        assert_eq!(active, vec!["left".to_string(), "right".to_string()]);
        let recovered = crate::ready::read_ready_file(&ready_path, uid, 5).expect("read ready");
        assert_eq!(
            recovered.seats,
            vec!["left".to_string(), "right".to_string()]
        );
        assert_eq!(recovered.managed_sessions, 2);
    }

    #[test]
    fn ready_readback_never_counts_candidate_while_admission_is_blocked_or_rejected() {
        let dir = tempfile::tempdir().expect("temp dir");
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
            .expect("protect runtime dir");
        let ready_path = dir.path().join("ready");
        let uid = nix::unistd::Uid::effective().as_raw();
        let publisher = ReadyPublisher {
            path: ready_path.clone(),
            service_generation: 5,
            simulate_final_sync_failure: std::sync::atomic::AtomicBool::new(false),
            simulate_restore_failure: std::sync::atomic::AtomicBool::new(false),
            simulate_invalidation_failure: std::sync::atomic::AtomicBool::new(false),
        };
        publisher
            .publish(&["left".to_string()])
            .expect("initial healthy ready publication");
        let mut active = vec!["left".to_string()];

        // The admission closure blocks before the new Session exists. An
        // operator reading ready during that window must still see only the
        // already-proven Seat, not the candidate being prepared.
        let rejected = std::thread::scope(|scope| {
            let (started_tx, started_rx) = std::sync::mpsc::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
            let publisher_ref = &publisher;
            let active_ref = &mut active;
            let handle = scope.spawn(move || {
                admit_with_ready_publication(
                    Some(publisher_ref),
                    active_ref,
                    "right",
                    || {
                        started_tx.send(()).expect("admission started signal");
                        release_rx.recv().expect("release blocked admission");
                        Err((
                            "right".to_string(),
                            "blocked admission rejected".to_string(),
                        ))
                    },
                    |_: &()| true,
                    |_| Ok::<(), (String, String)>(()),
                    |_| panic!("rejected admission must not rollback healthy seats"),
                )
            });
            started_rx.recv().expect("admission reached blocking point");
            let during = crate::ready::read_ready_file(&ready_path, uid, 5)
                .expect("ready readable during blocked admission");
            assert_eq!(during.seats, vec!["left".to_string()]);
            assert_eq!(during.managed_sessions, 1);
            release_tx.send(()).expect("release admission");
            handle.join().expect("admission thread joined")
        });
        let error = rejected.expect_err("rejected admission must fail");
        assert!(error.message.contains("blocked admission rejected"));
        assert!(!error.ready_publication);
        assert_eq!(active, vec!["left".to_string()]);
        let after_reject =
            crate::ready::read_ready_file(&ready_path, uid, 5).expect("ready after reject");
        assert_eq!(after_reject.seats, vec!["left".to_string()]);
        assert_eq!(after_reject.managed_sessions, 1);

        // The same holds while a successful admission blocks; the candidate
        // appears only after the Session is established and publication
        // commits.
        let during_success = std::thread::scope(|scope| {
            let (started_tx, started_rx) = std::sync::mpsc::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
            let publisher_ref = &publisher;
            let active_ref = &mut active;
            let handle = scope.spawn(move || {
                admit_with_ready_publication(
                    Some(publisher_ref),
                    active_ref,
                    "right",
                    || {
                        started_tx.send(()).expect("admission started signal");
                        release_rx.recv().expect("release blocked admission");
                        Ok(())
                    },
                    |_: &()| true,
                    |_| Ok::<(), (String, String)>(()),
                    |_| panic!("successful admission must not rollback healthy seats"),
                )
            });
            started_rx.recv().expect("admission reached blocking point");
            let during = crate::ready::read_ready_file(&ready_path, uid, 5)
                .expect("ready readable during blocked admission");
            assert_eq!(during.seats, vec!["left".to_string()]);
            assert_eq!(during.managed_sessions, 1);
            release_tx.send(()).expect("release admission");
            handle
                .join()
                .expect("admission thread joined")
                .expect("admitted seat");
            crate::ready::read_ready_file(&ready_path, uid, 5).expect("ready after admission")
        });
        assert_eq!(
            during_success.seats,
            vec!["left".to_string(), "right".to_string()]
        );
        assert_eq!(during_success.managed_sessions, 2);
        assert_eq!(active, vec!["left".to_string(), "right".to_string()]);
    }

    #[test]
    fn final_commit_failure_refuses_candidate_before_admission_and_keeps_healthy_seat() {
        let (_store_dir, store) = test_store();
        let config = test_config();
        let target_unit = config
            .unit_for_system_seat(&config.seats[0].system_seat)
            .expect("target unit");
        let dir = tempfile::tempdir().expect("temp dir");
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
            .expect("protect runtime dir");
        let ready_path = dir.path().join("ready");
        let uid = nix::unistd::Uid::effective().as_raw();
        let publisher = ReadyPublisher {
            path: ready_path.clone(),
            service_generation: 5,
            simulate_final_sync_failure: std::sync::atomic::AtomicBool::new(false),
            simulate_restore_failure: std::sync::atomic::AtomicBool::new(false),
            simulate_invalidation_failure: std::sync::atomic::AtomicBool::new(false),
        };
        publisher
            .publish(&["left".to_string()])
            .expect("initial healthy ready publication");
        publisher
            .simulate_final_sync_failure
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let mut active = vec!["left".to_string()];
        let admitted = std::cell::Cell::new(0u32);
        let activated = std::cell::Cell::new(0u32);
        let rolled_back = std::cell::Cell::new(0u32);
        let registered = std::cell::Cell::new(false);
        let login_open = std::cell::Cell::new(false);
        let outcome = admit_with_ready_publication(
            Some(&publisher),
            &mut active,
            "right",
            || {
                admitted.set(admitted.get() + 1);
                store
                    .commit_and_read_back(&supervised_record(&target_unit, 10, 11, 12, 13))
                    .expect("register candidate");
                registered.set(true);
                Ok(())
            },
            |_| true,
            |_| {
                activated.set(activated.get() + 1);
                login_open.set(true);
                Ok::<(), (String, String)>(())
            },
            |_| {
                rolled_back.set(rolled_back.get() + 1);
                assert!(store.delete(&target_unit).expect("delete candidate record"));
                registered.set(false);
                login_open.set(false);
            },
        );
        let error = outcome.expect_err("final publish failure must refuse admission");
        assert!(error.ready_publication);
        assert!(error.message.contains("before admission"));
        assert_eq!(
            admitted.get(),
            0,
            "final commit failure must occur before admission opens any surface"
        );
        assert_eq!(
            activated.get(),
            0,
            "final commit failure must occur before the runtime/login surface is opened"
        );
        assert_eq!(
            rolled_back.get(),
            0,
            "no admission was opened, so nothing needs rollback"
        );
        assert!(
            !registered.get(),
            "the refused candidate must leave no active registration"
        );
        assert!(
            store.read(&target_unit).expect("read store").is_none(),
            "the refused candidate startup record must be removed"
        );
        assert!(
            !login_open.get(),
            "the refused candidate must leave no open login surface"
        );
        assert_eq!(active, vec!["left".to_string()]);
        let healthy =
            crate::ready::read_ready_file(&ready_path, uid, 5).expect("healthy ready intact");
        assert_eq!(healthy.seats, vec!["left".to_string()]);
        assert_eq!(healthy.managed_sessions, 1);

        // The current daemon retries its pending ready publication; after the
        // protected runtime directory is repaired it reads back the real
        // active seat count instead of the refused candidate.
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755))
            .expect("widen runtime dir");
        publisher
            .simulate_final_sync_failure
            .store(false, std::sync::atomic::Ordering::SeqCst);
        let mut pending = true;
        retry_pending_ready_publication(Some(&publisher), &active, &mut pending);
        assert!(
            pending,
            "unprotected runtime directory must keep readiness pending"
        );
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
            .expect("repair runtime dir");
        retry_pending_ready_publication(Some(&publisher), &active, &mut pending);
        assert!(!pending, "repaired directory clears the pending publish");
        let recovered =
            crate::ready::read_ready_file(&ready_path, uid, 5).expect("recovered ready file");
        assert_eq!(recovered.seats, vec!["left".to_string()]);
        assert_eq!(recovered.managed_sessions, 1);

        assert!(store.read(&target_unit).expect("read store").is_none());
    }

    #[test]
    fn unrecoverable_final_commit_restore_and_invalidation_failure_serves_healthy_seat() {
        let (_store_dir, store) = test_store();
        let config = test_config();
        let target_unit = config
            .unit_for_system_seat(&config.seats[0].system_seat)
            .expect("target unit");
        let dir = tempfile::tempdir().expect("temp dir");
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
            .expect("protect runtime dir");
        let ready_path = dir.path().join("ready");
        let uid = nix::unistd::Uid::effective().as_raw();
        let publisher = ReadyPublisher {
            path: ready_path.clone(),
            service_generation: 5,
            simulate_final_sync_failure: std::sync::atomic::AtomicBool::new(false),
            simulate_restore_failure: std::sync::atomic::AtomicBool::new(false),
            simulate_invalidation_failure: std::sync::atomic::AtomicBool::new(false),
        };
        publisher
            .publish(&["left".to_string()])
            .expect("initial healthy ready");
        publisher
            .simulate_final_sync_failure
            .store(true, std::sync::atomic::Ordering::SeqCst);
        publisher
            .simulate_restore_failure
            .store(true, std::sync::atomic::Ordering::SeqCst);
        publisher
            .simulate_invalidation_failure
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let mut active = vec!["left".to_string()];
        let rolled_back = std::cell::Cell::new(0u32);
        let outcome = admit_with_ready_publication(
            Some(&publisher),
            &mut active,
            "right",
            || {
                store
                    .commit_and_read_back(&supervised_record(&target_unit, 10, 11, 12, 13))
                    .expect("register candidate");
                Ok(())
            },
            |_| true,
            |_| Ok::<(), (String, String)>(()),
            |_| {
                rolled_back.set(rolled_back.get() + 1);
                assert!(store.delete(&target_unit).expect("delete candidate record"));
            },
        );
        let error = outcome.expect_err("unrecoverable final commit must reject candidate");
        assert!(error.ready_publication);
        assert!(error.message.contains("could not be invalidated"));
        assert_eq!(rolled_back.get(), 0);
        assert!(
            store.read(&target_unit).expect("read store").is_none(),
            "candidate registration must be rolled back"
        );
        assert_eq!(active, vec!["left".to_string()]);
        let during = crate::ready::read_ready_file(&ready_path, uid, 5)
            .expect("formal readback keeps the previous healthy document");
        assert_eq!(during.seats, vec!["left".to_string()]);
        assert_eq!(during.managed_sessions, 1);
        let raw =
            std::fs::read_to_string(&ready_path).expect("candidate bytes remain at final path");
        assert!(
            raw.contains("\"right\""),
            "candidate document is left at the final path"
        );

        // The healthy Seat remains active; the actual daemon retry path
        // republishes its true count under the same generation after repair.
        publisher
            .simulate_final_sync_failure
            .store(false, std::sync::atomic::Ordering::SeqCst);
        publisher
            .simulate_restore_failure
            .store(false, std::sync::atomic::Ordering::SeqCst);
        publisher
            .simulate_invalidation_failure
            .store(false, std::sync::atomic::Ordering::SeqCst);
        let mut pending = true;
        retry_pending_ready_publication(Some(&publisher), &active, &mut pending);
        assert!(!pending, "repaired publication clears pending");
        let recovered =
            crate::ready::read_ready_file(&ready_path, uid, 5).expect("recovered healthy ready");
        assert_eq!(recovered.seats, vec!["left".to_string()]);
        assert_eq!(recovered.managed_sessions, 1);
    }

    #[test]
    fn final_commit_failure_precedes_production_registration_and_start_unit() {
        let (_dir, store) = test_store();
        let config = test_config();
        let target_unit = config
            .unit_for_system_seat(&config.seats[0].system_seat)
            .expect("target unit");
        let template_unit = config.template_unit_name().expect("template unit");
        let systemd = Arc::new(FakeSystemd::new());
        systemd.set_snapshot(
            &template_unit,
            Some(snapshot(&template_unit, "inactive", None, None, None)),
        );
        systemd.set_snapshot(
            &target_unit,
            Some(snapshot(&target_unit, "inactive", None, None, None)),
        );
        let registry = Arc::new(Mutex::new(StartupRegistry::new(
            None,
            Duration::from_millis(100),
        )));
        let dir = tempfile::tempdir().expect("temp dir");
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
            .expect("protect runtime dir");
        let ready_path = dir.path().join("ready");
        let uid = nix::unistd::Uid::effective().as_raw();
        let publisher = ReadyPublisher {
            path: ready_path.clone(),
            service_generation: 5,
            simulate_final_sync_failure: std::sync::atomic::AtomicBool::new(false),
            simulate_restore_failure: std::sync::atomic::AtomicBool::new(false),
            simulate_invalidation_failure: std::sync::atomic::AtomicBool::new(false),
        };
        publisher
            .publish(&["left".to_string()])
            .expect("initial healthy ready publication");
        let mut active = vec!["left".to_string()];
        let admitted = std::cell::Cell::new(0u32);
        let attempt = |systemd: &Arc<FakeSystemd>| {
            admitted.set(admitted.get() + 1);
            let manager: Arc<dyn SystemdManager> = systemd.clone();
            let initial_config = config.clone();
            let initial_store = store.clone();
            let target_unit = target_unit.clone();
            let initial = move || {
                let mut evidence = proven_initial_state();
                evidence.records_reconciled_empty = record_directory_reconciled_empty(
                    &initial_config,
                    &initial_store,
                    &target_unit,
                    1,
                );
                evidence
            };
            start_supervised_unit_anchor_inner(
                &config,
                Path::new("/etc/seatloom/deployment.json"),
                &manager,
                Some(&store),
                Some("unix:path=/nonexistent/seatloom-start-test.sock"),
                &registry,
                &config.seats[0],
                1,
                5,
                1,
                ":1.42",
                "bus-1",
                &|_, _, _, _, _| SessionLookup::Missing,
                &initial,
                &|record| {
                    production_reconcile_evidence(
                        record,
                        &config,
                        manager.as_ref(),
                        None,
                        &store,
                        LocalReconcileFacts::default(),
                    )
                },
                None,
            )
            .map(|_| ())
            .map_err(|err| (config.seats[0].logical_seat.clone(), err))
        };
        publisher
            .simulate_final_sync_failure
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let outcome = admit_with_ready_publication(
            Some(&publisher),
            &mut active,
            "right",
            || attempt(&systemd),
            |_| true,
            |_| Ok::<(), (String, String)>(()),
            |_| {},
        );
        let error = outcome.expect_err("final commit failure must refuse the Seat");
        assert!(error.ready_publication);
        assert!(
            error.message.contains("before admission"),
            "{}",
            error.message
        );
        assert_eq!(
            admitted.get(),
            0,
            "the production admission path must not run after the final ready write fails"
        );
        assert!(
            systemd.starts().is_empty(),
            "final ready write failure must happen before StartUnit"
        );
        let listing = store.list().expect("list records");
        assert!(listing.finals.is_empty());
        assert!(listing.temporaries.is_empty());
        assert_eq!(active, vec!["left".to_string()]);
        let healthy = crate::ready::read_ready_file(&ready_path, uid, 5).expect("healthy ready");
        assert_eq!(healthy.seats, vec!["left".to_string()]);
        assert_eq!(healthy.managed_sessions, 1);

        // With the final write healthy, the same production admission path
        // reaches registration and StartUnit; its rejection rolls the
        // provisional ready transaction back to the healthy document.
        publisher
            .simulate_final_sync_failure
            .store(false, std::sync::atomic::Ordering::SeqCst);
        systemd.push_start(Err(StartUnitError::Rejected("masked".to_string())));
        let outcome = admit_with_ready_publication(
            Some(&publisher),
            &mut active,
            "right",
            || attempt(&systemd),
            |_| true,
            |_| Ok::<(), (String, String)>(()),
            |_| {},
        );
        let error = outcome.expect_err("rejected StartUnit still fails admission");
        assert!(!error.ready_publication);
        assert_eq!(admitted.get(), 1);
        assert_eq!(systemd.starts(), vec![target_unit.clone()]);
        assert_eq!(active, vec!["left".to_string()]);
        let after =
            crate::ready::read_ready_file(&ready_path, uid, 5).expect("healthy ready restored");
        assert_eq!(after.seats, vec!["left".to_string()]);
        assert_eq!(after.managed_sessions, 1);
        assert!(store.read(&target_unit).expect("read store").is_none());
    }

    #[test]
    fn zero_active_seat_startup_publishes_empty_current_generation_ready() {
        let (_store_dir, store) = test_store();
        let config = test_config();
        let target_unit = config
            .unit_for_system_seat(&config.seats[0].system_seat)
            .expect("target unit");
        let residue = supervised_record(&target_unit, 10, 10, 11, 11);
        store
            .commit_and_read_back(&residue)
            .expect("seed unresolved residue");
        let dir = tempfile::tempdir().expect("temp dir");
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
            .expect("protect runtime dir");
        let ready_path = dir.path().join("ready");
        let uid = nix::unistd::Uid::effective().as_raw();
        let publisher = ReadyPublisher {
            path: ready_path.clone(),
            service_generation: 11,
            simulate_final_sync_failure: std::sync::atomic::AtomicBool::new(false),
            simulate_restore_failure: std::sync::atomic::AtomicBool::new(false),
            simulate_invalidation_failure: std::sync::atomic::AtomicBool::new(false),
        };
        let active: Vec<String> = Vec::new();
        let mut pending = true;
        publish_empty_ready_if_no_active_seats(Some(&publisher), &active, &mut pending);
        assert!(!pending);
        let body = std::fs::read_to_string(&ready_path).expect("ready file");
        assert_eq!(
            body,
            "ready\nschema-version=1\nservice-generation=11\ninput=disabled\ngreeter=unavailable\nseats=[]\nmanaged-sessions=0\n"
        );
        let parsed = crate::ready::read_ready_file(&ready_path, uid, 11).expect("readback");
        assert!(parsed.seats.is_empty());
        assert_eq!(parsed.managed_sessions, 0);
        assert!(!body.contains("seat0"));
        assert!(!body.contains("proven"));
        assert!(
            store.read(&target_unit).expect("read").is_some(),
            "an empty ready document must not clear startup residue"
        );

        // A real write failure still refuses readiness and leaves no readable
        // current-generation file until the protected directory is repaired.
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755))
            .expect("widen runtime dir");
        std::fs::remove_file(&ready_path).expect("remove old ready");
        let mut pending = false;
        publish_empty_ready_if_no_active_seats(Some(&publisher), &active, &mut pending);
        assert!(pending, "write failure must leave publication pending");
        assert!(crate::ready::read_ready_file(&ready_path, uid, 11).is_err());
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
            .expect("repair runtime dir");
        retry_pending_ready_publication(Some(&publisher), &active, &mut pending);
        assert!(!pending);
        let recovered = crate::ready::read_ready_file(&ready_path, uid, 11).expect("readback");
        assert!(recovered.seats.is_empty());
        assert_eq!(recovered.managed_sessions, 0);
        assert!(store.read(&target_unit).expect("read").is_some());
    }
}
