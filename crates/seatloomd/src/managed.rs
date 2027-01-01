//! C-R6 / C-R6-P managed device-session lifecycle.
//!
//! The formal entry records one protected startup per deployment Seat, spawns
//! the narrow anchor, accepts its registration, and then proves the anchor's
//! logind Session through an independent per-Seat logind connection. The DRM
//! backend receives the proven `TakeDevice` fd; there is no direct-open or
//! libseat fallback on the managed path. This entry covers startup admission,
//! effective-unit binding and restart reconciliation. Each proven Seat runs a
//! per-Seat authority event worker for cooperative pause and resume and a
//! managed input worker that opens trusted input through `TakeDevice`.
//! Retirement isolation and VT handoff remain separate work.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::c_int;
use std::io;
use std::os::fd::{AsFd, AsRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::process::Child;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use seatloom_core::{
    Authenticator, AuthorityBinding, DrmKmsBackend, DrmKmsDevice, Engine, GreeterSessionClose,
    HeadlessBackend, OutputConfig, SeatConfig, SeatDevice, SessionLauncher, SystemClock,
    VerifiedSessionEntry,
};

use crate::anchor::{
    anchor_identity_matches, bootstrap_identity_matches, classify_unknown_start_unit,
    no_record_initial_state_proven, pidfd_is_alive, pidfd_open, pidfd_process, pidfd_signal,
    reconcile_startup_record, reconcile_trusted_records_with_session_closer,
    validate_effective_unit, validate_installed_template, AcceptedAnchor, AnchorChannel,
    InitialStateEvidence, LiveProcess, LiveSession, LiveUnitInstance, ReconcileEvidence,
    ReconcileOutcome, ScanoutSettlement, SessionCommitHook, SessionLookup, StartUnitError,
    StartUnitUnknownOutcome, StartupRegistry, StartupStage, SystemdDbusClient, SystemdManager,
    TrustedStartupRecord, TrustedStartupStore, UnknownStartEvidence,
};
use crate::authority::{ManagedSessionLauncher, SessionEntryGate};
use crate::deployment::DeploymentConfig;
use crate::deployment::DeploymentSeat;
use crate::display_manager::{
    AcceptanceProbeResult, AttemptAcceptanceProbe, DisplayCommand, DisplayCommandQueue,
    DisplayManagerConfig, DisplayOutput, SubmissionConfig,
};
use crate::effect::PauseReport;
use crate::logind::{LogindClient, LogindError, LogindEvent, LogindSession};
use crate::managed_session::{
    ManagedEvent, ManagedSeatIdentity, ManagedSeatSession, PauseCompletion, SeatDevicePlan,
};
use crate::multi_seat::{SeatRuntime, SeatSpec, SeatSupervisor};
use crate::server::{pump_input_admitted, DeviceInputSink};
use crate::starter::StartGate;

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
    events: Receiver<LogindEvent>,
    anchor: AnchorGuard,
    duplicate_fd: Option<OwnedFd>,
    domain: String,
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
    permit: Option<&ReconcilePermit>,
) -> Result<(AnchorGuard, Arc<Mutex<TrustedStartupRecord>>), String> {
    let unit_instance = config
        .unit_for_system_seat(&deployment_seat.system_seat)
        .map_err(|err| err.to_string())?;
    let template_unit = config.template_unit_name().map_err(|err| err.to_string())?;
    let mut reconciled_clean = false;
    if let Some(store) = store {
        if let Some(existing) = store.read(&unit_instance).map_err(|err| err.to_string())? {
            let evidence = production_reconcile_evidence(
                &existing,
                config,
                systemd.as_ref(),
                logind_address,
                store,
                LocalReconcileFacts::default(),
            );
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
                    let after_close = production_reconcile_evidence(
                        &existing,
                        config,
                        systemd.as_ref(),
                        logind_address,
                        store,
                        LocalReconcileFacts::default(),
                    );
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
                reconciled_clean = true;
            } else {
                return Err(format!(
                    "unit instance {unit_instance} still has an unsettled trusted record; keep it isolated"
                ));
            }
        }
    }
    if !reconciled_clean {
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
            reconciled_clean = true;
        }
    }
    if !reconciled_clean {
        let evidence = initial_state();
        if !no_record_initial_state_proven(&evidence) {
            return Err(format!(
                "unit instance {unit_instance} has no final record and the empty initial state is not independently proven; keep isolated"
            ));
        }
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

    let clock = Arc::new(SystemClock);
    let total_seats = config.seats.len();
    let mut opened: Vec<OpenedSeat> = Vec::new();
    // The configured seats are candidates only: the current logind authority
    // must list the SystemSeat before an anchor is spawned for it.
    for (index, deployment_seat) in config.seats.iter().enumerate() {
        let seat_id = index as u64 + 1;
        if quarantined_seats.contains(&deployment_seat.system_seat) {
            eprintln!(
                "seatloomd: seat {} is isolated by an unsettled trusted startup record",
                deployment_seat.logical_seat
            );
            continue;
        }
        match open_managed_seat(
            &config,
            config_path,
            &registry,
            &store,
            &systemd,
            logind_address.as_deref(),
            index,
            deployment_seat,
            seat_id,
            Some(&permits),
        ) {
            Ok(seat) => opened.push(seat),
            Err((name, err)) => {
                eprintln!("seatloomd: seat {name}: {err}");
            }
        }
    }

    let mut shared_inputs = opened
        .iter()
        .map(|seat| (seat.seat_id, seat.domain.clone()))
        .collect::<Vec<_>>();
    // A quarantined Seat still belongs to its verified DRM control domain.
    // A later candidate sharing that domain must not be treated as independent
    // just because the quarantined Seat never reached an opened runtime.
    for (index, seat) in config.seats.iter().enumerate() {
        if quarantined_seats.contains(&seat.system_seat) {
            if let Ok(node) = crate::managed_session::DeviceNode::from_card_path(&seat.card) {
                shared_inputs.push((index as u64 + 1, node.control_domain()));
            }
        }
    }
    let shared = shared_control_domains(&shared_inputs);

    let mut supervisor = SeatSupervisor::new(control_socket.clone(), authority_uid);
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
    for seat in opened {
        let quarantined = shared.contains(&seat.seat_id);
        match start_managed_seat(&context, &mut supervisor, seat, quarantined) {
            Ok(running_seat) => running.push(running_seat),
            Err((name, err)) => eprintln!("seatloomd: seat {name}: {err}"),
        }
    }

    if let Err(err) = supervisor.start_public_control() {
        drop(channel);
        for seat in &mut running {
            seat.close();
        }
        supervisor.stop();
        return Err(format!("public control endpoint failed: {err}"));
    }
    if let Some(path) = ready_file {
        // Endpoints and proven managed sessions are up, but this narrowed
        // entry has no trusted input production path, so it must not report a
        // Greeter as ready (C-R6/C-71 remain D/U gaps).
        let _ = std::fs::write(
            path,
            format!(
                "ready\ninput=disabled\ngreeter=unavailable\nseats={}\nmanaged-sessions=proven\n",
                supervisor.seats().count()
            ),
        );
    }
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
        std::thread::sleep(Duration::from_millis(50));
    }
    drop(channel);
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
    worker: Option<JoinHandle<()>>,
    input_worker: Option<JoinHandle<()>>,
    input_stop: Arc<AtomicBool>,
}

impl RunningSeat {
    /// Close the proven device/control session and then let the anchor guard
    /// shut down its exact supervised unit instance. The event and input
    /// workers observe the closed session and exit.
    fn close(&mut self) {
        self.input_stop.store(true, Ordering::SeqCst);
        self.session.lock().expect("managed session").close();
        if let Some(input_worker) = self.input_worker.take() {
            let _ = input_worker.join();
        }
        self.anchor.take();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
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
        1,
        1,
        &owner,
        &bus_id,
        &|config, address, owner, uid, seat| {
            pre_start_residual_lookup(config, address, owner, uid, seat)
        },
        &|| {
            let (live_units, start_job_quiescent) =
                collect_unit_live_state(systemd.as_ref(), &initial_unit)
                    .unwrap_or((Vec::new(), false));
            let old_session = pre_start_residual_lookup(
                config,
                logind_address,
                &owner,
                config.service_uid,
                &deployment_seat.system_seat,
            );
            // Production has no readback for an old control request,
            // unsettled device shares, copies or scanout without a record;
            // those obligations stay unproven and fail closed.
            InitialStateEvidence {
                live_units,
                start_job_quiescent,
                old_session,
                control_request_absent: None,
                device_shares_settled: false,
                copies_settled: false,
                scanout: ScanoutSettlement::Unproven,
            }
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
    // Subscribe to the same authority-bound logind connection's events before
    // the device session is proven. Every later PauseDevice, ResumeDevice,
    // activity or owner change is then bound to that connection and Seat.
    let events = client
        .start_events()
        .map_err(|err| fail(format!("logind event subscription failed: {err}")))?;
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
        events,
        anchor,
        duplicate_fd: Some(duplicate_fd),
        domain,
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

/// Build and register one managed Seat runtime from a proven `OpenedSeat`.
#[allow(clippy::too_many_arguments)]
fn start_managed_seat(
    ctx: &ManagedRuntimeContext,
    supervisor: &mut SeatSupervisor,
    seat: OpenedSeat,
    quarantined: bool,
) -> Result<RunningSeat, (String, String)> {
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
        let duplicate_fd = seat.duplicate_fd.expect("proven fd");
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
    let (input_source, input_opener) = open_managed_input(
        &deployment_seat.system_seat,
        seat.session.clone(),
        quarantined,
    );
    let input_available = seat
        .session
        .lock()
        .expect("managed session")
        .input_shares_live();
    let display_config = DisplayManagerConfig {
        host_label: String::new(),
        seat_name: deployment_seat.logical_seat.clone(),
        pam_service: ctx.config.user_pam_service.clone(),
        session_command: Some(ctx.config.user_session_entry.clone()),
        session_args: ctx.session_args.to_vec(),
        // The initial surface opens only when TakeDevice input shares were
        // proven for this Seat; the probe keeps readiness live afterwards.
        input_available,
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
    let entry_gate = SessionEntryGate::new();
    let session_launcher = ctx.session_launcher.clone().or_else(|| {
        Some(Arc::new(ManagedSessionLauncher::with_entry_gate(
            ctx.config_path.to_path_buf(),
            ctx.session_args.to_vec(),
            entry_gate.clone(),
        )) as Arc<dyn SessionLauncher>)
    });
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
            session_launcher.clone(),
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
        let input_ready = seat
            .session
            .lock()
            .expect("managed session")
            .input_ready_flag();
        manager.set_input_probe(Arc::new(move || input_ready.load(Ordering::SeqCst)));
        // Submission acceptance verifies the current protected config and
        // fixed entry, then requires the C-71-B1 proof from the live
        // supervised execution instance for this attempt binding. Neither is
        // probed at startup, and the device anchor is never login evidence.
        manager.set_attempt_acceptance_probe(managed_attempt_acceptance_probe(
            ctx.config_path.to_path_buf(),
            ctx.config.user_session_entry.clone(),
            deployment_seat.logical_seat.clone(),
            deployment_seat.system_seat.clone(),
            entry_gate,
        ));
        manager.set_authority_proof(managed_authority_proof((*ctx.auth).clone()));
    }
    let identity = seat.session.lock().expect("managed session").identity();
    let worker = spawn_managed_worker(
        seat.seat_id,
        runtime.engine(),
        runtime.gate(),
        runtime.commands(),
        seat.session.clone(),
        identity,
        seat.events,
    );
    let input_stop = Arc::new(AtomicBool::new(false));
    let input_worker = match (input_source, input_opener) {
        (Some(source), Some(opener)) => Some(spawn_managed_input_worker(
            seat.seat_id,
            Box::new(source),
            opener,
            runtime.input_sink(),
            input_stop.clone(),
            seat.session.clone(),
        )),
        _ => None,
    };
    supervisor.add(runtime);
    Ok(RunningSeat {
        session: seat.session,
        anchor: Some(seat.anchor),
        worker: Some(worker),
        input_worker,
        input_stop,
    })
}

/// Opens trusted input devices through this Seat's controlled logind Session
/// (`TakeDevice`) and binds each actual open-instance id to its admission
/// token. An internal suspend keeps the authority share so a later resume can
/// consume the replacement fd through this same opener.
pub struct ManagedInputOpener {
    session: Arc<Mutex<ManagedSeatSession>>,
    next_device_id: AtomicU32,
    devices: Mutex<HashMap<u32, (u32, u32)>>,
    suspended: AtomicBool,
}

impl ManagedInputOpener {
    pub fn new(session: Arc<Mutex<ManagedSeatSession>>) -> Self {
        Self {
            session,
            next_device_id: AtomicU32::new(1),
            devices: Mutex::new(HashMap::new()),
            suspended: AtomicBool::new(false),
        }
    }

    fn set_suspended(&self, suspended: bool) {
        self.suspended.store(suspended, Ordering::SeqCst);
    }

    fn suspended(&self) -> bool {
        self.suspended.load(Ordering::SeqCst)
    }
}

impl seatloom_core::input_device::DeviceOpener for ManagedInputOpener {
    fn open_device_with_id(
        &self,
        path: &Path,
    ) -> Result<(OwnedFd, c_int), seatloom_core::BackendError> {
        let mut session = self.session.lock().expect("managed session");
        let (fd, major, minor, source) = session
            .take_input_device(path)
            .map_err(|err| seatloom_core::BackendError::Unavailable(err.to_string()))?;
        let id = self.next_device_id.fetch_add(1, Ordering::SeqCst);
        self.devices
            .lock()
            .expect("managed input devices")
            .insert(id, (major, minor));
        session
            .input_state()
            .bind_device(u64::from(id), major, minor, source);
        Ok((fd, id as c_int))
    }

    fn close_device(&self, device_id: c_int) -> Result<(), seatloom_core::BackendError> {
        let id = device_id as u32;
        let binding = self
            .devices
            .lock()
            .expect("managed input devices")
            .remove(&id);
        let mut session = self.session.lock().expect("managed session");
        session.input_state().unbind_device(u64::from(id));
        if let Some((major, minor)) = binding {
            if self.suspended.load(Ordering::SeqCst) {
                session.detach_input_device(major, minor);
            } else {
                session.release_input_device(major, minor);
            }
        }
        Ok(())
    }
}

fn open_managed_input(
    system_seat: &str,
    session: Arc<Mutex<ManagedSeatSession>>,
    quarantined: bool,
) -> (
    Option<seatloom_core::input_device::LibInputSource>,
    Option<Arc<ManagedInputOpener>>,
) {
    if quarantined {
        return (None, None);
    }
    let opener = Arc::new(ManagedInputOpener::new(session));
    match seatloom_core::input_device::LibInputSource::open_with_device_opener(
        system_seat,
        Some(opener.clone() as Arc<dyn seatloom_core::input_device::DeviceOpener>),
    ) {
        Ok(source) => (Some(source), Some(opener)),
        Err(err) => {
            eprintln!(
                "seatloomd: seat {system_seat}: managed libinput unavailable: {err}; input routing disabled"
            );
            (None, None)
        }
    }
}

pub fn spawn_managed_input_worker(
    seat_id: u64,
    mut source: Box<dyn seatloom_core::input_device::InputSource>,
    opener: Arc<ManagedInputOpener>,
    sink: DeviceInputSink,
    shutdown: Arc<AtomicBool>,
    session: Arc<Mutex<ManagedSeatSession>>,
) -> JoinHandle<()> {
    std::thread::Builder::new()
        .name(format!("seatloomd-managed-input-{seat_id}"))
        .spawn(move || {
            let admission = session.lock().expect("managed session").input_admission();
            while !shutdown.load(Ordering::SeqCst) {
                let (suspend, resume, closed) = {
                    let guard = session.lock().expect("managed session");
                    (
                        guard.take_input_suspend_request(),
                        guard.take_input_resume_request(),
                        guard.is_closed(),
                    )
                };
                if closed {
                    break;
                }
                if resume {
                    if !opener.suspended() {
                        opener.set_suspended(true);
                        source.suspend();
                        session
                            .lock()
                            .expect("managed session")
                            .mark_input_suspended(true);
                    }
                    source.resume();
                    opener.set_suspended(false);
                    session
                        .lock()
                        .expect("managed session")
                        .mark_input_suspended(false);
                } else if suspend && !opener.suspended() {
                    opener.set_suspended(true);
                    source.suspend();
                    session
                        .lock()
                        .expect("managed session")
                        .mark_input_suspended(true);
                }
                let lost = {
                    let guard = session.lock().expect("managed session");
                    guard.is_closed() || guard.is_revoked() || guard.is_isolated()
                };
                if lost {
                    sink.set_input_enabled_admitted(
                        false,
                        Some(admission.as_ref()),
                        0,
                        &BTreeMap::new(),
                    );
                    break;
                }
                if pump_input_admitted(
                    source.as_mut(),
                    &sink,
                    seat_id,
                    Duration::from_millis(50),
                    Some(admission.as_ref()),
                )
                .is_err()
                {
                    sink.set_input_enabled(false);
                }
            }
            sink.set_input_enabled(false);
        })
        .expect("spawn managed input worker")
}

/// Spawn the per-Seat logind event worker. Every event is handled on the same
/// authority-bound connection that proved the Session; a closed subscription
/// is treated as authority loss instead of waiting for a signal that can no
/// longer arrive.
fn spawn_managed_worker(
    seat_id: u64,
    engine: Arc<Mutex<Engine>>,
    gate: Option<Arc<StartGate>>,
    commands: DisplayCommandQueue,
    session: Arc<Mutex<ManagedSeatSession>>,
    identity: ManagedSeatIdentity,
    events: Receiver<LogindEvent>,
) -> JoinHandle<()> {
    std::thread::Builder::new()
        .name(format!("seatloomd-managed-{seat_id}"))
        .spawn(move || loop {
            match session.try_lock() {
                Ok(guard) if guard.is_closed() => break,
                Ok(_) | Err(std::sync::TryLockError::WouldBlock) => {}
                Err(std::sync::TryLockError::Poisoned(_)) => break,
            }
            match events.recv_timeout(Duration::from_millis(50)) {
                Ok(event) => {
                    let _ = handle_managed_event(
                        &engine,
                        gate.as_ref(),
                        &commands,
                        &session,
                        &identity,
                        event,
                    );
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    seal_and_isolate(&engine, gate.as_ref(), &session);
                    break;
                }
            }
        })
        .expect("spawn managed seat worker")
}

/// Formal managed event entry: ingest one authority event on the shared
/// Session barrier. The lock-free terminal latch is sealed at the entry,
/// before any Session or barrier wait, whenever the event can affect this
/// Seat's authority. A cooperative pause then uses one absolute deadline from
/// the signal arrival for the platform stop and the single platform answer.
pub fn handle_managed_event(
    engine: &Arc<Mutex<Engine>>,
    gate: Option<&Arc<StartGate>>,
    commands: &DisplayCommandQueue,
    session: &Arc<Mutex<ManagedSeatSession>>,
    identity: &ManagedSeatIdentity,
    event: LogindEvent,
) -> Option<PauseReport> {
    if identity.is_authority_loss(&event) {
        if let Some(gate) = gate {
            gate.seal_effect_latch();
        }
    }
    // Bind the cooperative pause from the immutable identity before any lock
    // wait, so a contended Session mutex cannot consume the budget needed for
    // the single platform answer.
    let pause_binding = identity.cooperative_pause(&event);
    let session_limit = pause_binding.map(|binding| {
        let reserve = Duration::from_millis((binding.timeout_ms / 2).min(PAUSE_ANSWER_RESERVE_MS));
        binding
            .deadline
            .checked_sub(reserve)
            .unwrap_or(binding.deadline)
    });
    let acquired = match session_limit {
        Some(limit) => lock_session_until(session, limit),
        None => Some(session.lock().expect("managed session")),
    };
    let Some(mut guard) = acquired else {
        // The Session stayed contended through the whole stop-scan budget.
        // Publish the lock-free isolation verdict first, then answer once
        // with the generation bound at signal arrival.
        seal_and_isolate(engine, gate, session);
        if let Some(binding) = pause_binding {
            let _ = identity.pause_answer().answer_once(
                binding.generation,
                binding.major,
                binding.minor,
                binding.deadline,
            );
        }
        return None;
    };
    let outcome = guard.ingest(event);
    let deadline = guard.pending_pause_deadline();
    match outcome {
        ManagedEvent::Ignored(_) => None,
        ManagedEvent::CooperativePause {
            major: _,
            minor: _,
            generation,
            timeout_ms,
        } => {
            let deadline =
                deadline.unwrap_or_else(|| Instant::now() + Duration::from_millis(timeout_ms));
            // Leave a bounded reserve for PauseDeviceComplete itself: the
            // platform answer must land before the original deadline, not
            // after it through the expired-budget fallback.
            let reserve = Duration::from_millis((timeout_ms / 2).min(PAUSE_ANSWER_RESERVE_MS));
            let answer_at = deadline.checked_sub(reserve).unwrap_or(deadline);
            let (ack_tx, ack_rx) = std::sync::mpsc::channel();
            let queued = commands.enqueue(DisplayCommand::PlatformPause {
                device_generation: generation,
                deadline,
                ack: ack_tx,
            });
            let report = if queued {
                let wait = answer_at.saturating_duration_since(Instant::now());
                ack_rx.recv_timeout(wait).ok()
            } else {
                None
            };
            let proved = report.as_ref().is_some_and(|report| {
                report.proven
                    && report.device_generation == generation
                    && Instant::now() < answer_at
            });
            let completion = guard.complete_cooperative_pause(proved);
            drop(guard);
            if !proved || completion == PauseCompletion::Isolated {
                seal_and_isolate(engine, gate, session);
            }
            report.filter(|report| report.device_generation == generation)
        }
        ManagedEvent::ForcedPause { .. }
        | ManagedEvent::SessionRevoked(_)
        | ManagedEvent::OwnerChanged { .. } => {
            drop(guard);
            seal_and_isolate(engine, gate, session);
            None
        }
        ManagedEvent::InputCooperativePause {
            major,
            minor,
            generation,
            timeout_ms,
            received_at,
        } => {
            // The input worker needs the Session mutex to mark the old open
            // instance suspended, so this branch must wait without holding it.
            drop(guard);
            let (deadline, answer, wait) = {
                let guard = session.lock().expect("managed session");
                (
                    guard
                        .pending_input_pause_deadline(major, minor)
                        .unwrap_or_else(|| received_at + Duration::from_millis(timeout_ms)),
                    guard.input_pause_answer_handle(),
                    guard.input_wait_handle(),
                )
            };
            // Wait only while the input worker closes the old open instance;
            // the platform answer is still issued once within the original
            // signal deadline even when that proof never arrives.
            let proved = loop {
                if wait.is_suspended() {
                    break true;
                }
                if Instant::now() >= deadline {
                    break false;
                }
                std::thread::sleep(Duration::from_millis(1));
            };
            let completion = match lock_session_until(session, deadline) {
                Some(mut guard) => guard.complete_input_pause(major, minor, deadline, proved),
                None => answer.answer_once(generation, major, minor, deadline),
            };
            if !proved || completion == PauseCompletion::Isolated {
                seal_and_isolate(engine, gate, session);
            }
            None
        }
        ManagedEvent::InputRevoked { .. } => None,
        ManagedEvent::InputResumed { .. } => None,
        ManagedEvent::ResumeCandidate { generation, .. } => {
            let duplicate = guard.duplicate_device_fd();
            drop(guard);
            let swapped = match duplicate {
                Some(fd) => engine
                    .lock()
                    .expect("engine lock")
                    .replace_backend_device_fd(fd.as_fd()),
                None => Err(seatloom_core::BackendError::Unavailable(
                    "resumed device fd is not active".to_string(),
                )),
            };
            if swapped.is_err() {
                seal_and_isolate(engine, gate, session);
                return None;
            }
            let _ = commands.enqueue(DisplayCommand::Resume {
                device_reprobed: true,
                new_device_generation: generation as u32,
            });
            None
        }
    }
}

const PAUSE_ANSWER_RESERVE_MS: u64 = 100;

fn lock_session_until<'a>(
    session: &'a Arc<Mutex<ManagedSeatSession>>,
    deadline: Instant,
) -> Option<std::sync::MutexGuard<'a, ManagedSeatSession>> {
    loop {
        match session.try_lock() {
            Ok(guard) => return Some(guard),
            Err(std::sync::TryLockError::WouldBlock) => {
                if Instant::now() >= deadline {
                    return None;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(std::sync::TryLockError::Poisoned(_)) => return None,
        }
    }
}

/// Seal the terminal latch and isolate the Seat without waiting for any lock.
/// If the Engine or Session mutex is contended the lock-free latch remains
/// the observable terminal gate and the caller still answers the platform on
/// time.
fn seal_and_isolate(
    engine: &Arc<Mutex<Engine>>,
    gate: Option<&Arc<StartGate>>,
    session: &Arc<Mutex<ManagedSeatSession>>,
) {
    if let Some(gate) = gate {
        gate.seal_effect_latch();
    }
    if let Ok(mut engine) = engine.try_lock() {
        engine.seal_effects();
        engine.system_mut().quarantine();
        for output_id in engine.output_ids() {
            engine.quarantine_output(output_id, seatloom_core::QuarantineReason::StopScanUnproven);
        }
    }
    if let Ok(mut guard) = session.try_lock() {
        guard.force_isolate();
    }
}

/// Verify the protected human-login entry with the same descriptor-bound
/// check the launcher uses. Evaluated only after a user submission, never as
/// a startup preflight.
fn fixed_session_entry(path: &Path, service_uid: u32) -> Result<VerifiedSessionEntry, String> {
    VerifiedSessionEntry::open(path, service_uid).map_err(|err| err.to_string())
}

fn acceptance_requirements(
    config_path: &Path,
    session_command: &Path,
    logical_seat: &str,
    system_seat: &str,
) -> Result<(DeploymentConfig, VerifiedSessionEntry), &'static str> {
    if session_command.as_os_str().is_empty() || !session_command.is_absolute() {
        return Err("configured fixed session entry is unavailable");
    }
    let Ok(config) = DeploymentConfig::load(config_path) else {
        return Err("protected deployment configuration is unreadable");
    };
    if config.user_session_entry != session_command {
        return Err("fixed session entry changed in the protected configuration");
    }
    let entry = fixed_session_entry(&config.user_session_entry, config.service_uid)
        .map_err(|_| "configured fixed session entry is not executable or not protected")?;
    let service_ok = !config.user_pam_service.trim().is_empty()
        && config.user_pam_service != config.greeter_pam_service
        && !config.user_pam_service.contains('/')
        && !config.user_pam_service.contains(char::is_whitespace);
    if !config.greeter_pam_stack_verified || !service_ok {
        return Err("human login authority is not eligible for this deployment");
    }
    if !config
        .seats
        .iter()
        .any(|seat| seat.logical_seat == logical_seat && seat.system_seat == system_seat)
    {
        return Err("configured fixed entry does not cover this Seat");
    }
    Ok((config, entry))
}

/// Submission acceptance probe for the formal managed entry. It checks the
/// current protected deployment config, eligible human-login PAM service and
/// fixed session entry for this Seat. The live C-71-B1 authority proof is a
/// separate closure bound to the attempt binding.
#[cfg(test)]
fn managed_acceptance_probe(
    config_path: PathBuf,
    session_command: PathBuf,
    logical_seat: String,
    system_seat: String,
) -> Arc<dyn Fn() -> AcceptanceProbeResult + Send + Sync> {
    Arc::new(move || {
        match acceptance_requirements(&config_path, &session_command, &logical_seat, &system_seat) {
            Ok(_) => AcceptanceProbeResult::Accepted,
            Err(reason) => AcceptanceProbeResult::Rejected(reason),
        }
    })
}

/// Submission acceptance probe that binds the verified fixed session entry
/// itself to the current attempt. The launcher consumes this accepted
/// descriptor instead of reopening the configured path.
pub fn managed_attempt_acceptance_probe(
    config_path: PathBuf,
    session_command: PathBuf,
    logical_seat: String,
    system_seat: String,
    gate: SessionEntryGate,
) -> AttemptAcceptanceProbe {
    Arc::new(move |attempt_id| {
        let (config, entry) = match acceptance_requirements(
            &config_path,
            &session_command,
            &logical_seat,
            &system_seat,
        ) {
            Ok(accepted) => accepted,
            Err(reason) => {
                gate.clear();
                return AcceptanceProbeResult::Rejected(reason);
            }
        };
        match gate.bind_attempt(
            attempt_id,
            &config.generation,
            &config.user_session_entry,
            entry,
        ) {
            Ok(()) => AcceptanceProbeResult::Accepted,
            Err(_) => {
                gate.clear();
                AcceptanceProbeResult::Rejected("configured fixed entry changed after acceptance")
            }
        }
    })
}

/// C-71-B1 proof closure for the formal managed entry: only the live
/// supervised execution instance may issue `ready` for this attempt binding.
pub fn managed_authority_proof(
    auth: Option<Arc<dyn Authenticator>>,
) -> Arc<dyn Fn(&AuthorityBinding) -> AcceptanceProbeResult + Send + Sync> {
    Arc::new(move |binding| {
        let Some(auth) = auth.as_ref() else {
            return AcceptanceProbeResult::Rejected("human login authority is unavailable");
        };
        if auth.service_name() != Some(binding.pam_service.as_str()) {
            return AcceptanceProbeResult::Rejected(
                "human login authority does not match the protected PAM service",
            );
        }
        match auth.prove_authority(binding) {
            seatloom_core::AuthorityProofOutcome::Ready => AcceptanceProbeResult::Accepted,
            seatloom_core::AuthorityProofOutcome::Pending => AcceptanceProbeResult::Pending,
            seatloom_core::AuthorityProofOutcome::Unavailable(_) => {
                AcceptanceProbeResult::Rejected("human login authority is not currently available")
            }
        }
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
    use crate::authority::test_support::formal_deployment;
    use crate::authority::ManagedAuthorityAuthenticator;
    use crate::display_manager::{
        DisplayCommandQueue, DisplayManager, DisplayManagerConfig, DisplayOutput,
    };
    use crate::server::TrustedInputQueue;
    use seatloom_core::credential::CredentialSigner;
    use seatloom_core::{EngineConfig, ManualClock, StaticProcessVerifier};
    use std::collections::HashMap;
    use std::collections::VecDeque;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::PermissionsExt;
    use std::thread;

    struct FakeSystemd {
        snapshots: Mutex<HashMap<String, Option<UnitSnapshot>>>,
        after_start: Mutex<HashMap<String, Option<UnitSnapshot>>>,
        start_results: Mutex<VecDeque<Result<String, StartUnitError>>>,
        starts: Mutex<Vec<String>>,
        installed_template: Mutex<Option<Result<Option<crate::anchor::InstalledTemplate>, String>>>,
    }

    impl FakeSystemd {
        fn new() -> Self {
            FakeSystemd {
                snapshots: Mutex::new(HashMap::new()),
                after_start: Mutex::new(HashMap::new()),
                start_results: Mutex::new(VecDeque::new()),
                starts: Mutex::new(Vec::new()),
                installed_template: Mutex::new(None),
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
            Ok(self
                .snapshots
                .lock()
                .expect("snapshots")
                .get(unit)
                .cloned()
                .flatten())
        }

        fn list_units(&self, _owner: Option<&str>) -> Result<Vec<UnitSnapshot>, String> {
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
            "user_pam_runtime_view": {
                "library": {"path": "/usr/lib/libpam.so.0", "sha256": "0000000000000000000000000000000000000000000000000000000000000000"},
                "service_policy": {"path": "/etc/pam.d/seatloom", "sha256": "1111111111111111111111111111111111111111111111111111111111111111"},
                "included_policies": [],
                "modules": [
                    {"path": "/usr/lib/security/pam_unix.so", "sha256": "2222222222222222222222222222222222222222222222222222222222222222"}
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
    fn managed_acceptance_checks_current_config_and_fixed_entry() {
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
            "user_pam_runtime_view": {
                "library": {"path": "/usr/lib/libpam.so.0", "sha256": "0000000000000000000000000000000000000000000000000000000000000000"},
                "service_policy": {"path": "/etc/pam.d/seatloom", "sha256": "1111111111111111111111111111111111111111111111111111111111111111"},
                "included_policies": [],
                "modules": [
                    {"path": "/usr/lib/security/pam_unix.so", "sha256": "2222222222222222222222222222222222222222222222222222222222222222"}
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
                {"logical_seat": "left", "system_seat": "seat-a", "card": "/dev/dri/card0"}
            ]
        });
        std::fs::write(&path, body.to_string()).expect("write config");
        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600))
            .expect("chmod");
        let probe = managed_acceptance_probe(
            path.clone(),
            entry.clone(),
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
        let relative_entry = managed_acceptance_probe(
            path.clone(),
            PathBuf::from("seatloom-session"),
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
            "left".to_string(),
            "seat-a".to_string(),
        );
        assert!(matches!(unreadable(), AcceptanceProbeResult::Rejected(_)));
    }

    fn session_marker_script(marker: &Path) -> String {
        format!(
            "#!/bin/sh\nsleep 30 & child=$!\nprintf '%s\\n' \"$child\" >&3\n\
             printf '%s' written > '{}'\nread -r credential <&3\n\
             kill \"$child\" 2>/dev/null\n[ \"$credential\" = one-time ]\n",
            marker.display()
        )
    }

    #[test]
    fn accepted_session_entry_is_executed_after_pre_launch_path_replacement() {
        let dir = tempfile::tempdir().expect("tempdir");
        let Some((_config, config_path, entry, _module)) = formal_deployment(dir.path()) else {
            return;
        };
        let accepted_marker = dir.path().join("accepted.marker");
        let replacement_marker = dir.path().join("replacement.marker");
        std::fs::write(&entry, session_marker_script(&accepted_marker)).expect("accepted script");
        std::fs::set_permissions(&entry, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .expect("accepted mode");
        let replacement = dir.path().join("replacement-session");
        std::fs::write(&replacement, session_marker_script(&replacement_marker))
            .expect("replacement script");
        std::fs::set_permissions(
            &replacement,
            std::os::unix::fs::PermissionsExt::from_mode(0o755),
        )
        .expect("replacement mode");

        let launch_gate = SessionEntryGate::new();
        let launch_probe = managed_attempt_acceptance_probe(
            config_path.clone(),
            entry.clone(),
            "left".to_string(),
            "seat-a".to_string(),
            launch_gate.clone(),
        );
        assert_eq!(launch_probe(7), AcceptanceProbeResult::Accepted);
        let reprobe_gate = SessionEntryGate::new();
        let reprobe = managed_attempt_acceptance_probe(
            config_path.clone(),
            entry.clone(),
            "left".to_string(),
            "seat-a".to_string(),
            reprobe_gate,
        );
        assert_eq!(reprobe(8), AcceptanceProbeResult::Accepted);

        std::fs::rename(&replacement, &entry).expect("replace configured path");
        assert!(
            matches!(reprobe(8), AcceptanceProbeResult::Rejected(_)),
            "a post-acceptance replacement must be rejected on re-check"
        );

        let launcher =
            ManagedSessionLauncher::with_entry_gate(config_path, Vec::new(), launch_gate);
        let uid = nix::unistd::Uid::effective().as_raw();
        let gid = nix::unistd::Gid::effective().as_raw();
        let user = nix::unistd::User::from_uid(nix::unistd::Uid::effective())
            .expect("user lookup")
            .expect("current user");
        let request = seatloom_core::SessionLaunch {
            identity: seatloom_core::UserIdentity {
                name: user.name.clone(),
                uid,
                gid,
                home: user.dir.clone(),
                shell: user.shell.clone(),
                pam_env: Vec::new(),
            },
            seat_id: 1,
            seat_generation: 1,
            login_instance: 1,
            login_generation: 1,
            domain: 1,
            pam_service: "seatloom".to_string(),
            session_instance: 1,
            session_control_socket: None,
            config_generation: "gen-1".to_string(),
            fixed_entry: entry.to_string_lossy().into_owned(),
        };
        let mut session = launcher
            .spawn(&request)
            .expect("spawn accepted entry")
            .finish(&mut |_, _| Ok(b"one-time\n".to_vec()))
            .expect("finish session");
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match session.try_wait().expect("wait session") {
                Some(status) => {
                    assert!(status.success(), "session status {status:?}");
                    break;
                }
                None if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                None => panic!("session did not exit"),
            }
        }
        assert!(
            accepted_marker.exists(),
            "the descriptor accepted before the replacement must be executed"
        );
        assert!(
            !replacement_marker.exists(),
            "the replacement file at the same path must not run"
        );
    }

    struct FormalSubmissionOutcome {
        reached_pam: bool,
        pam_starts: usize,
        secret_deliveries: usize,
        proof_attempts: usize,
        status_label: &'static str,
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum FormalAuthorityFact {
        Present,
        Removed,
        RemovedAtFinalGate,
    }

    fn run_formal_submission(fact: FormalAuthorityFact) -> FormalSubmissionOutcome {
        let dir = tempfile::tempdir().expect("tempdir");
        let (config, config_path, entry, module) =
            formal_deployment(dir.path()).expect("formal deployment requires libpam.so.0");
        if fact == FormalAuthorityFact::Removed {
            // Remove the declared runtime-view module; the live execution
            // instance must refuse the same formal submission with zero PAM.
            std::fs::remove_file(&module).expect("remove runtime view module");
        }
        let managed_auth = Arc::new(ManagedAuthorityAuthenticator::new(
            config_path.clone(),
            crate::authority::test_support::helper_executable(&config_path),
            &config,
        ));
        let clock = Arc::new(ManualClock::new(1));
        let engine = Engine::new(
            EngineConfig::new(SeatConfig {
                seat_id: 1,
                outputs: vec![OutputConfig::standard("primary", 640, 480)],
            }),
            clock.clone(),
            Arc::new(StaticProcessVerifier::new()),
            CredentialSigner::new([1; 32], 1),
            Box::new(HeadlessBackend::new(clock)),
        )
        .expect("engine");
        let engine = Arc::new(Mutex::new(engine));
        let trusted: TrustedInputQueue = Arc::new(Mutex::new(Vec::new()));
        let commands = DisplayCommandQueue::new();
        let manager_config = DisplayManagerConfig {
            host_label: "testhost".to_string(),
            seat_name: "left".to_string(),
            pam_service: "seatloom".to_string(),
            session_command: Some(entry.clone()),
            session_args: Vec::new(),
            input_available: true,
            rescue_available: false,
            osk_available: false,
            preparation_timeout: Duration::from_secs(5),
            auth_timeout: Duration::from_secs(5),
            login_accept_timeout: Duration::from_millis(3000),
            config_generation: "gen-1".to_string(),
        };
        let mut manager = DisplayManager::new(
            engine.clone(),
            vec![DisplayOutput {
                output_id: 1,
                width: 640,
                height: 480,
            }],
            manager_config,
            Some(managed_auth.clone() as Arc<dyn Authenticator>),
            Some(Arc::new(crate::authority::ManagedSessionLauncher::new(
                config_path.clone(),
                Vec::new(),
            )) as Arc<dyn SessionLauncher>),
            trusted,
            Some(commands),
        );
        let load_path = config_path.clone();
        manager.set_submission_config_source(Arc::new(move || {
            crate::deployment::DeploymentConfig::load(&load_path)
                .ok()
                .map(|config| SubmissionConfig {
                    generation: config.generation,
                    login_accept_timeout: Duration::from_millis(config.login_accept_timeout_ms),
                    pam_service: config.user_pam_service,
                    user_session_entry: config.user_session_entry.to_string_lossy().into_owned(),
                    fixed_entry: config.user_session_entry.to_string_lossy().into_owned(),
                })
        }));
        manager.set_acceptance_probe(managed_acceptance_probe(
            config_path.clone(),
            entry.clone(),
            "left".to_string(),
            "seat-a".to_string(),
        ));
        manager.set_authority_proof(managed_authority_proof(Some(
            managed_auth.clone() as Arc<dyn Authenticator>
        )));
        manager.start().expect("display manager start");
        let challenge = manager.view().challenge().expect("initial challenge");
        if fact == FormalAuthorityFact::RemovedAtFinalGate {
            let invalidate = managed_auth.clone();
            let attempt_id = manager.view().attempt_id();
            let fired = std::sync::atomic::AtomicBool::new(false);
            manager
                .committer()
                .set_before_begin_auth_final_gate(move |_, _| {
                    if !fired.swap(true, Ordering::SeqCst) {
                        invalidate.invalidate_authority(attempt_id);
                    }
                });
        }
        for code in [30u32, 28, 30, 28] {
            for pressed in [true, false] {
                manager.handle_event(&crate::control::TrustedInputEvent {
                    challenge_id: challenge.id,
                    challenge_generation: challenge.generation,
                    device_id: 1,
                    kind: "key".to_string(),
                    code,
                    pressed,
                    x: 0,
                    y: 0,
                    contact_id: 0,
                    phase: "none".to_string(),
                });
            }
        }
        let deadline = Instant::now() + Duration::from_millis(4000);
        while Instant::now() < deadline {
            manager.poll();
            let starts = managed_auth.pam_starts();
            let status_label = manager.view().status_label();
            if starts > 0
                || status_label == "LOGIN UNAVAILABLE"
                || status_label == "LOGIN FAILED"
                || (fact != FormalAuthorityFact::Present && managed_auth.secret_deliveries() > 0)
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        FormalSubmissionOutcome {
            reached_pam: managed_auth.pam_starts() > 0,
            pam_starts: managed_auth.pam_starts(),
            secret_deliveries: managed_auth.secret_deliveries(),
            proof_attempts: managed_auth.proof_attempts(),
            status_label: manager.view().status_label(),
        }
    }

    #[test]
    fn manual_display_manager_authority_gate_blocks_submission_without_it() {
        // Unit-level gate check with an injected DisplayManager. The formal
        // managed worker, trusted routing and acceptance path evidence lives
        // in the controlled-logind integration test.
        let positive = run_formal_submission(FormalAuthorityFact::Present);
        assert!(
            positive.reached_pam,
            "the live authority proof must reach PAM"
        );
        assert_eq!(
            positive.pam_starts, 1,
            "the proven instance must start PAM once"
        );
        assert_eq!(
            positive.secret_deliveries, 1,
            "the secret must be delivered once to the proven instance"
        );
        assert!(
            positive.proof_attempts >= 1,
            "the live authority must be consulted"
        );
        // Negative: removing the authority fact makes the same assertion
        // refuse with zero challenge handoff, zero secret delivery and zero PAM.
        let negative = run_formal_submission(FormalAuthorityFact::Removed);
        assert!(
            !negative.reached_pam,
            "a missing authority fact must refuse before PAM"
        );
        assert_eq!(
            negative.pam_starts, 0,
            "a missing authority fact must keep PAM at zero"
        );
        assert_eq!(
            negative.secret_deliveries, 0,
            "a missing authority fact must refuse before secret delivery"
        );
        assert!(
            negative.proof_attempts >= 1,
            "the formal entry must consult the live authority and reject it"
        );
        assert_eq!(
            negative.status_label, "LOGIN UNAVAILABLE",
            "the refusal must surface the generic login-unavailable state"
        );
        // Losing the proof inside the challenge-issuance critical section must
        // still refuse before any challenge, secret or PAM start.
        let raced = run_formal_submission(FormalAuthorityFact::RemovedAtFinalGate);
        assert!(
            !raced.reached_pam,
            "a proof lost before challenge issuance must not reach PAM"
        );
        assert_eq!(raced.pam_starts, 0);
        assert_eq!(
            raced.secret_deliveries, 0,
            "a proof lost before challenge issuance must deliver no secret"
        );
        assert!(raced.proof_attempts >= 1);
        assert_eq!(raced.status_label, "LOGIN UNAVAILABLE");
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
            &|| unproven.clone(),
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
}
