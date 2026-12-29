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
//! Seat discovery, authority-confirmed retirement and the bounded 500 ms
//! missing-proof isolation run on a dedicated authority-bound lifecycle
//! watcher: acceptance withdraws the public route at once and either the
//! Engine or the lock-free effect latch publishes isolation inside the
//! budget, independent of a blocked stop-scan or worker join. VT handoff
//! remains separate work.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::c_int;
use std::io;
use std::os::fd::{AsFd, AsRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::process::Child;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, TryRecvError};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use seatloom_core::{
    Authenticator, AuthorityBinding, DrmKmsBackend, DrmKmsDevice, Engine, GreeterSessionClose,
    HeadlessBackend, OutputConfig, SeatConfig, SeatDevice, SeatState, SessionLauncher, SystemClock,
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
use crate::starter::{StartGate, WritePortClose};

type AuthoritySeatsProbe =
    dyn Fn() -> Result<(String, Vec<(String, String)>), String> + Send + Sync;

/// R3/R5 missing-proof isolation budget for a Seat that is being retired or
/// quarantined: the public route is removed at acceptance and the bounded
/// stop-scanout proof must finish inside this window.
const MISSING_PROOF_ISOLATION_BUDGET: Duration = Duration::from_millis(500);

/// Upper bound for waiting out the logind teardown of a failed attempt's
/// greeter session and the per-user manager it started. logind keeps
/// `user@<uid>.service` for `UserStopDelaySec` (10s by default) after the
/// last session for that UID ends; a shorter bound would let those same-UID
/// processes linger into the next empty-initial-state proof.
const FAILED_RESIDUAL_SETTLE: Duration = Duration::from_secs(20);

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
    system_seat: String,
    session: Arc<Mutex<ManagedSeatSession>>,
    events: Receiver<LogindEvent>,
    anchor: AnchorGuard,
    duplicate_fd: Option<OwnedFd>,
    domain: String,
    trusted_record: TrustedStartupRecord,
}

/// Seat-level logind lifecycle signal forwarded by the daemon's
/// authority-bound watcher; the coordinator validates it against the current
/// authority before deciding whether it affects an accepted Seat.
#[derive(Debug, Clone, PartialEq, Eq)]
enum SeatLifecycleEvent {
    SeatNew {
        sender: Option<String>,
        manager_path: String,
        seat_path: String,
        seat_name: String,
    },
    SeatRemoved {
        sender: Option<String>,
        manager_path: String,
        seat_path: String,
        seat_name: String,
    },
    /// A new logind subscription replaced an earlier (possibly disconnected)
    /// one. The handler re-reads the current directory and reconciles any
    /// discovery or removal gap before accepting new signals.
    Resubscribed,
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

pub(crate) fn collect_unit_live_state(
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
    write_port_unknown: bool,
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
        vt: deployment_seat.vt,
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
    // systemd publishes MainPID as soon as it forks the unit process, before
    // the child finishes dropping to the service UID. Wait for the declared
    // service UID and re-check liveness, pidfd target and start time within
    // the startup deadline instead of treating the pre-credential window as
    // an identity mismatch.
    loop {
        let running =
            crate::proc::process_exit_state(bootstrap_pid) == crate::proc::ProcessExit::Running;
        let uid_ready = crate::proc::process_uid(bootstrap_pid) == Some(config.service_uid);
        let alive = pidfd_is_alive(bootstrap_pidfd.as_raw_fd());
        let pidfd_matches = pidfd_process(bootstrap_pidfd.as_raw_fd()).ok() == Some(bootstrap_pid);
        let start_matches =
            crate::proc::process_start_time(bootstrap_pid) == Some(bootstrap_start_time);
        if running && uid_ready && alive && pidfd_matches && start_matches {
            break;
        }
        if !running || Instant::now() >= deadline {
            return Err(format!(
                "bootstrap process identity did not match the manager readback for pid {bootstrap_pid} (running={running} uid_ready={uid_ready} alive={alive} pidfd_matches={pidfd_matches} start_matches={start_matches})"
            ));
        }
        std::thread::sleep(Duration::from_millis(5));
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

/// Build the managed ready file from the proven per-Seat state: input is
/// enabled only while at least one running Seat holds live managed input
/// shares, and the Greeter is ready only while at least one Seat has actually
/// presented its trusted form (C-R6).
pub fn managed_ready_file_content(
    seats: usize,
    input_enabled: bool,
    greeter_ready: bool,
) -> String {
    format!(
        "ready\ninput={}\ngreeter={}\nseats={seats}\nmanaged-sessions=proven\n",
        if input_enabled { "enabled" } else { "disabled" },
        if greeter_ready {
            "ready"
        } else {
            "unavailable"
        },
    )
}

fn managed_ready_snapshot(
    supervisor: &SeatSupervisor,
    running: &BTreeMap<u64, RunningSeat>,
) -> (usize, bool, bool) {
    let seats = supervisor.seats().count();
    let mut input_enabled = false;
    let mut greeter_ready = false;
    for seat in running.values() {
        let input_live = seat.input_ready.load(Ordering::SeqCst);
        input_enabled |= input_live;
        if input_live
            && supervisor
                .seat(seat.seat_id)
                .and_then(|runtime| runtime.greeter_phase())
                == Some(seatloom_core::GreeterPhase::Ready)
        {
            greeter_ready = true;
        }
    }
    (seats, input_enabled, greeter_ready)
}

fn publish_managed_ready_file(
    path: Option<&Path>,
    last: &mut Option<String>,
    supervisor: &SeatSupervisor,
    running: &BTreeMap<u64, RunningSeat>,
) {
    let (seats, input_enabled, greeter_ready) = managed_ready_snapshot(supervisor, running);
    publish_managed_ready_snapshot(path, last, seats, input_enabled, greeter_ready);
}

fn publish_managed_ready_snapshot(
    path: Option<&Path>,
    last: &mut Option<String>,
    seats: usize,
    input_enabled: bool,
    greeter_ready: bool,
) {
    let Some(path) = path else {
        return;
    };
    let content = managed_ready_file_content(seats, input_enabled, greeter_ready);
    if last.as_deref() == Some(content.as_str()) {
        return;
    }
    // A failed publish must not look cached: keeping the previous snapshot
    // lets the next daemon tick retry once the path is writable.
    if std::fs::write(path, &content).is_err() {
        return;
    }
    *last = Some(content);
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
    let state_root = crate::config_records::state_root_for_config(config_path);
    if !state_root.join("config-records").exists() {
        if let Err(err) =
            crate::config_records::sync_config_records_for_path(config_path, &state_root)
        {
            eprintln!("seatloomd: trusted config records unavailable: {err}");
        }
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
    let anchor_start_socket = crate::anchor_start::anchor_start_socket_path(&config)
        .map_err(|err| format!("anchor start authorization: {err}"))?;
    let systemd: Arc<dyn SystemdManager> = Arc::new(
        crate::anchor_start::BrokerAuthorizedSystemd::new(systemd_client, anchor_start_socket),
    );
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
    let (lifecycle_tx, lifecycle_rx) = std::sync::mpsc::channel::<SeatLifecycleEvent>();
    let mut running: BTreeMap<u64, RunningSeat> = BTreeMap::new();
    let mut retired: Vec<RetiredSeat> = Vec::new();
    let mut next_seat_id = total_seats as u64 + 1;
    let mut domains: BTreeMap<String, BTreeSet<u64>> = BTreeMap::new();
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
        registry: &registry,
        logind_address: logind_address.as_deref(),
        authority_seats: None,
        store: Some(&store),
        systemd: Some(&systemd),
    };
    // Seat discovery and retirement run on an authority-bound subscription,
    // not on subscriptions owned by already-proven seats: a machine with no
    // live managed Seat yet, or after every seat worker exited, must still
    // observe new and removed Seats.
    let lifecycle_stop = Arc::new(AtomicBool::new(false));
    let lifecycle_watcher = spawn_lifecycle_watcher(
        logind_address.clone(),
        Duration::from_millis(config.take_control_timeout_ms),
        lifecycle_tx.clone(),
        lifecycle_stop.clone(),
    );
    for seat in opened {
        let quarantined = shared.contains(&seat.seat_id);
        match start_managed_seat(&context, &mut supervisor, seat, quarantined) {
            Ok(running_seat) => {
                domains
                    .entry(running_seat.domain.clone())
                    .or_default()
                    .insert(running_seat.seat_id);
                running.insert(running_seat.seat_id, running_seat);
            }
            Err((name, err)) => eprintln!("seatloomd: seat {name}: {err}"),
        }
    }

    // Zero proven Seats is not a fatal startup error: the authority-bound
    // lifecycle watcher must stay alive so a later SeatNew can discover and
    // start the first Seat. Public control stays available and reports no
    // Seats until one is proven.
    if let Err(err) = supervisor.start_public_control() {
        drop(channel);
        supervisor.stop();
        lifecycle_stop.store(true, Ordering::SeqCst);
        let _ = lifecycle_watcher.join();
        finalize_running_seat_records(&context, &mut running);
        return Err(format!("public control endpoint failed: {err}"));
    }
    let mut last_ready = None;
    publish_managed_ready_file(
        ready_file.as_deref(),
        &mut last_ready,
        &supervisor,
        &running,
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
        match lifecycle_rx.try_recv() {
            Ok(event) => handle_seat_lifecycle(
                &context,
                &mut supervisor,
                &mut running,
                &mut domains,
                &mut retired,
                &mut next_seat_id,
                event,
            ),
            Err(TryRecvError::Empty) | Err(TryRecvError::Disconnected) => {}
        }
        publish_managed_ready_file(
            ready_file.as_deref(),
            &mut last_ready,
            &supervisor,
            &running,
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    lifecycle_stop.store(true, Ordering::SeqCst);
    let _ = lifecycle_watcher.join();
    drop(channel);
    supervisor.stop();
    // Seal and close the managed session before joining workers: a normal
    // shutdown must never join a worker while the old device generation can
    // still commit or hold a blocked release, and each record is only
    // removed after the reconciliation criteria hold.
    finalize_running_seat_records(&context, &mut running);
    for seat in &retired {
        // Retirement already sealed the lock-free latch and closed the
        // session; a contended Engine lock must not turn closeout into an
        // unbounded wait or hide the retained ledger.
        if let Ok(mut guard) = seat.engine.try_lock() {
            guard.seal_effects();
        }
        if let Ok(mut session) = seat.session.try_lock() {
            session.close();
        }
        eprintln!(
            "seatloomd: retained seat ledger {} ({}) path {} domain {} quarantined={} unavailable_after_ms={} isolation_after_ms={} engine_quarantined={} lock_free_isolation={} write_port_closed_after_ms={} write_port_unknown_after_ms={} scanout_stopped={} anchor_retained={} record={}",
            seat.seat_id,
            seat.system_seat,
            seat.seat_path,
            seat.domain,
            seat.quarantined,
            seat.unavailable_at
                .saturating_duration_since(seat.accepted_at)
                .as_millis(),
            seat.quarantined_at
                .saturating_duration_since(seat.accepted_at)
                .as_millis(),
            seat.engine_quarantined_at.is_some(),
            seat.lock_free_isolation,
            seat.write_port_closed_at
                .map(|at| at.saturating_duration_since(seat.accepted_at).as_millis())
                .unwrap_or(0),
            seat.write_port_unknown_at
                .map(|at| at.saturating_duration_since(seat.accepted_at).as_millis())
                .unwrap_or(0),
            seat.scanout_stopped,
            seat.anchor.is_some(),
            seat.trusted_record
                .as_ref()
                .map(|record| record.unit_instance.as_str())
                .unwrap_or("none")
        );
    }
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
    registry: &'a Arc<Mutex<StartupRegistry>>,
    logind_address: Option<&'a str>,
    authority_seats: Option<&'a Arc<AuthoritySeatsProbe>>,
    store: Option<&'a Arc<TrustedStartupStore>>,
    systemd: Option<&'a Arc<dyn SystemdManager>>,
}

/// One managed Seat that has passed the proof chain and has a live runtime.
struct RunningSeat {
    seat_id: u64,
    system_seat: String,
    seat_path: String,
    domain: String,
    engine: Arc<Mutex<Engine>>,
    gate: Option<Arc<StartGate>>,
    session: Arc<Mutex<ManagedSeatSession>>,
    input_ready: Arc<AtomicBool>,
    anchor: Option<AnchorGuard>,
    worker: Option<JoinHandle<()>>,
    input_worker: Option<JoinHandle<()>>,
    input_stop: Arc<AtomicBool>,
    trusted_record: Option<TrustedStartupRecord>,
    local_scanout_stopped: bool,
    local_release_settled: bool,
}

impl RunningSeat {
    /// Seal the effect gate, prove a bounded stop-scanout and close the
    /// device/control session before joining any worker, so a normal shutdown
    /// never waits behind an old generation that still commits or holds a
    /// blocked release.
    fn close_and_shutdown(&mut self) {
        if let Some(gate) = self.gate.as_ref() {
            gate.seal_effect_latch();
            gate.force_seal();
        }
        if let Ok(mut guard) = self.engine.try_lock() {
            guard.seal_effects();
        }
        if self.trusted_record.is_some() {
            self.local_scanout_stopped = seal_and_stop_scanout(
                &self.engine,
                Instant::now() + MISSING_PROOF_ISOLATION_BUDGET,
            );
        }
        self.session.lock().expect("managed session").close();
        self.local_release_settled = self
            .session
            .lock()
            .expect("managed session")
            .release_settled();
        self.shutdown();
        self.anchor.take();
    }

    /// Seal the old generation and close its session after the isolation
    /// verdict is already observable. Never waits on the Engine lock: a
    /// contended Engine may still be held by an old effect, and the lock-free
    /// effect latch is already the published isolation verdict.
    fn seal_and_close(&self) {
        if let Some(gate) = self.gate.as_ref() {
            gate.seal_effect_latch();
            gate.force_seal();
        }
        if let Ok(mut guard) = self.engine.try_lock() {
            guard.seal_effects();
        }
        self.session.lock().expect("managed session").close();
    }

    fn shutdown(&mut self) {
        self.input_stop.store(true, Ordering::SeqCst);
        if let Some(input_worker) = self.input_worker.take() {
            let _ = input_worker.join();
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

/// A Seat that left the running set keeps its sealed Engine and closed
/// session in this ledger. Old-generation accounts are never silently
/// dropped, and a later same-name Seat cannot reuse the old routing id.
struct RetiredSeat {
    seat_id: u64,
    system_seat: String,
    seat_path: String,
    domain: String,
    quarantined: bool,
    /// Authority-confirmed removal/acceptance instant that anchors the 500 ms
    /// missing-proof budget.
    accepted_at: Instant,
    /// Instant the public route was withdrawn.
    unavailable_at: Instant,
    /// Instant the isolation verdict became observable: engine quarantine when
    /// the lock was acquired, otherwise the lock-free effect latch seal.
    quarantined_at: Instant,
    /// Present only when the engine lock was actually acquired and the
    /// Engine itself was quarantined; `None` records a lock-free-only result.
    engine_quarantined_at: Option<Instant>,
    /// True when isolation was published by the lock-free effect latch
    /// because the Engine lock could not be obtained inside the budget.
    lock_free_isolation: bool,
    /// Set when the real write-port gate was free and sealed under its lock,
    /// proving that no writer is inside `sendmsg` or `drmModeAtomicCommit`.
    write_port_closed_at: Option<Instant>,
    /// Set when the write-port gate was occupied at retirement and the
    /// in-flight write outcome cannot be proven closed.
    write_port_unknown_at: Option<Instant>,
    /// Separate from isolation: whether endpoint stop-scan-out was proven.
    scanout_stopped: bool,
    engine: Arc<Mutex<Engine>>,
    session: Arc<Mutex<ManagedSeatSession>>,
    /// The anchor guard is kept so acceptance itself never stops the live
    /// anchor session; it is released only when the daemon shuts down.
    anchor: Option<AnchorGuard>,
    trusted_record: Option<TrustedStartupRecord>,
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
    // The in-memory snapshot may lag the record this attempt committed through
    // the session hook (`production_session_hook` updates the store and the
    // registry, not the anchor's clone). Read the latest committed record so the
    // greeter session the hook created is settled even when the attempt died
    // before `open_managed_seat` synced its local snapshot.
    let latest = store
        .read(&record.unit_instance)
        .ok()
        .flatten()
        .unwrap_or_else(|| record.clone());
    settle_failed_greeter_session(config, systemd, logind_address, &latest);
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
            write_port_unknown: false,
        },
    );
}

/// Reclaim the greeter session a failed attempt left behind so its logind
/// Session, its per-user manager and the same-UID processes they spawn do not
/// outlive the attempt and falsify the next empty-initial-state proof
/// (`managed-device-sessions.md` :63, :82). The anchor already closed its own
/// PAM handle on drop; this only waits out logind's bounded teardown. It never
/// signals units: without a live PAM handle no termination request may be
/// sent by bare Session ID (`:89`), and a residual that still belongs to another
/// active session is left untouched.
fn settle_failed_greeter_session(
    config: &DeploymentConfig,
    systemd: &dyn SystemdManager,
    logind_address: Option<&str>,
    record: &TrustedStartupRecord,
) {
    let Some(session_id) = record.session_id.as_deref() else {
        return;
    };
    let Ok(client) = connect_managed_logind(
        logind_address,
        Duration::from_millis(config.take_control_timeout_ms),
    ) else {
        return;
    };
    let Ok(Some(owner)) = client.current_owner() else {
        return;
    };
    let _ = wait_for_failed_session_teardown(
        session_id,
        config.service_uid,
        FAILED_RESIDUAL_SETTLE,
        Duration::from_millis(50),
        |session_id| client.get_session(&owner, session_id).is_ok(),
        || {
            client
                .list_sessions(&owner)
                .map(|sessions| {
                    sessions
                        .iter()
                        .any(|session| session.uid == config.service_uid)
                })
                .unwrap_or(true)
        },
        |user_unit| {
            systemd
                .unit_snapshot(None, user_unit)
                .ok()
                .flatten()
                .map(|snapshot| snapshot.is_active_or_queued())
                .unwrap_or(false)
        },
    );
}

/// Wait out the bounded logind teardown of a failed attempt's greeter Session.
/// Returns true when the Session is gone, no other session of the service UID
/// remains, and the per-user manager for that UID is inactive. It never
/// signals units: without a live PAM handle no termination request may be
/// sent by bare Session ID (`managed-device-sessions.md` :89), and a residual
/// that still belongs to another active session is left untouched. `timeout`
/// is one shared deadline across both phases: the per-user manager wait only
/// gets what the Session wait left over.
fn wait_for_failed_session_teardown(
    session_id: &str,
    service_uid: u32,
    timeout: Duration,
    poll: Duration,
    mut session_present: impl FnMut(&str) -> bool,
    mut other_service_session_present: impl FnMut() -> bool,
    mut user_manager_active: impl FnMut(&str) -> bool,
) -> bool {
    let deadline = Instant::now() + timeout;
    // The logind Session must be gone before logind can stop its per-user
    // manager; wait for the recorded Session to disappear.
    if !wait_until(deadline, poll, || !session_present(session_id)) {
        return false;
    }
    // Only wait out the per-user manager when no other session of the
    // service UID remains; another active session legitimately keeps it
    // alive and is not this attempt's residual.
    if other_service_session_present() {
        return false;
    }
    let user_unit = format!("user@{service_uid}.service");
    wait_until(deadline, poll, || !user_manager_active(&user_unit))
}

fn wait_until(deadline: Instant, poll: Duration, mut predicate: impl FnMut() -> bool) -> bool {
    loop {
        if predicate() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(poll);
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
    let production_initial_state = |config: &DeploymentConfig,
                                    systemd: &dyn SystemdManager,
                                    owner: &str,
                                    unit_instance: &str,
                                    system_seat: &str,
                                    seat_card: &Path,
                                    logical_seat: &str| {
        let (live_units, start_job_quiescent) =
            collect_unit_live_state(systemd, unit_instance).unwrap_or((Vec::new(), false));
        let old_session = pre_start_residual_lookup(
            config,
            logind_address,
            owner,
            config.service_uid,
            system_seat,
        );
        let template_unit = config.template_unit_name().unwrap_or_default();
        let card_node = crate::managed_session::DeviceNode::from_card_path(seat_card).ok();
        let card_rdev = card_node.as_ref().map(|node| node.rdev).unwrap_or(0);
        let (live_processes, card_holders) = match card_node.as_ref() {
            Some(node) => {
                crate::rescue::collect_process_facts(config, card_rdev, &node.control_domain())
                    .unwrap_or_else(|err| {
                        eprintln!(
                            "seatloomd: process facts for {}: {err}",
                            seat_card.display()
                        );
                        (
                            vec![format!("process-state-unreadable: {err}")],
                            vec!["card-holder-state-unreadable".to_string()],
                        )
                    })
            }
            None => (
                vec!["card-node-unreadable".to_string()],
                vec!["card-node-unreadable".to_string()],
            ),
        };
        let current_scanout = crate::rescue::probe_scanout_state_for_service(seat_card).ok();
        let current_systemd_owner = systemd.manager_owner().ok();
        let current_logind_owner = client.current_owner().ok().flatten();
        let current_logind_bus_id = client.bus_id().ok();
        let current_facts = crate::rescue::CurrentRescueFacts {
            live_units: live_units.clone(),
            start_job_quiescent,
            old_session_present: !matches!(old_session, SessionLookup::Missing),
            live_seatloom_processes: live_processes,
            card_holders,
            scanout: current_scanout,
            systemd_owner: current_systemd_owner.clone(),
            logind_owner: current_logind_owner.clone(),
            logind_bus_id: current_logind_bus_id.clone(),
        };
        let rescue = match crate::rescue::take_production_empty_initial_state(
            crate::rescue::ProductionRescueBinding {
                unit_instance,
                template_unit: &template_unit,
                logical_seat,
                system_seat,
                service_uid: config.service_uid,
                config_generation: &config.generation,
                card: seat_card,
                card_rdev,
                systemd_owner: current_systemd_owner.as_deref().unwrap_or(""),
                logind_owner: current_logind_owner.as_deref().unwrap_or(""),
                logind_bus_id: current_logind_bus_id.as_deref().unwrap_or(""),
            },
            &current_facts,
        ) {
            Ok(proof) => proof,
            Err(err) => {
                eprintln!("seatloomd: rescue proof for {unit_instance} was rejected: {err}");
                None
            }
        };
        let rescue_proven = rescue.is_some();
        InitialStateEvidence {
            live_units,
            start_job_quiescent,
            old_session,
            control_request_absent: rescue_proven.then_some(true),
            device_shares_settled: rescue_proven,
            copies_settled: rescue_proven,
            scanout: if rescue_proven {
                ScanoutSettlement::Stopped
            } else {
                ScanoutSettlement::Unproven
            },
            rescue: if rescue_proven { rescue } else { None },
        }
    };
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
            production_initial_state(
                config,
                systemd.as_ref(),
                &owner,
                &initial_unit,
                &deployment_seat.system_seat,
                &deployment_seat.card,
                &deployment_seat.logical_seat,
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
        vt: deployment_seat.vt,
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
    let trusted_record = record.lock().expect("trusted record").clone();
    Ok(OpenedSeat {
        deployment_index: index,
        seat_id,
        system_seat: deployment_seat.system_seat.clone(),
        session,
        events,
        anchor,
        duplicate_fd: Some(duplicate_fd),
        domain,
        trusted_record,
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
    let account_history = crate::account_history::AccountHistoryRuntime::for_managed(
        ctx.config_path,
        ctx.config,
        &deployment_seat.logical_seat,
        &deployment_seat.system_seat,
    );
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
            Some(account_history.clone()),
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
    let engine = runtime.engine();
    let gate = runtime.gate();
    let input_ready = seat
        .session
        .lock()
        .expect("managed session")
        .input_ready_flag();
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
        let probe = input_ready.clone();
        manager.set_input_probe(Arc::new(move || probe.load(Ordering::SeqCst)));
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
        engine.clone(),
        gate.clone(),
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
    let seat_path = seat
        .session
        .lock()
        .expect("managed session")
        .seat_path()
        .to_string();
    supervisor.add(runtime);
    Ok(RunningSeat {
        seat_id: seat.seat_id,
        system_seat: seat.system_seat,
        seat_path,
        domain: seat.domain,
        engine,
        gate,
        session: seat.session,
        input_ready,
        anchor: Some(seat.anchor),
        worker: Some(worker),
        input_worker,
        input_stop,
        trusted_record: Some(seat.trusted_record),
        local_scanout_stopped: false,
        local_release_settled: false,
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

fn seal_and_stop_scanout(engine: &Arc<Mutex<Engine>>, deadline: Instant) -> bool {
    let (targets, backend) = {
        let mut guard = loop {
            match engine.try_lock() {
                Ok(guard) => break guard,
                Err(std::sync::TryLockError::WouldBlock) => {
                    if Instant::now() >= deadline {
                        return false;
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(std::sync::TryLockError::Poisoned(_)) => return false,
            }
        };
        guard.seal_effects();
        let targets = guard
            .output_ids()
            .into_iter()
            .filter_map(|output_id| {
                guard
                    .output_generation(output_id)
                    .map(|generation| (output_id, generation))
            })
            .collect::<Vec<_>>();
        (targets, guard.backend_handle())
    };
    // The backend stop runs on its own worker so a blocked kernel call can
    // never postpone the bounded isolation deadline; on timeout the Engine is
    // quarantined immediately and the late worker result is not settled.
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let worker_backend = backend.clone();
    let worker_targets = targets.clone();
    if let Err(err) = std::thread::Builder::new()
        .name("seatloomd-stop-scanout".to_string())
        .spawn(move || {
            let mut proved = true;
            for (output_id, generation) in &worker_targets {
                if worker_backend
                    .lock()
                    .expect("backend lock")
                    .stop_scanout(*output_id, *generation)
                    .is_err()
                {
                    proved = false;
                }
            }
            let _ = done_tx.send(proved);
        })
    {
        eprintln!("seatloomd: stop-scanout worker could not start: {err}");
        return false;
    }
    let remaining = deadline.saturating_duration_since(Instant::now());
    match done_rx.recv_timeout(remaining) {
        Ok(true) => {
            if let Ok(mut guard) = engine.try_lock() {
                for (output_id, _) in &targets {
                    guard.settle_scanout_stop(*output_id);
                }
                true
            } else {
                false
            }
        }
        Ok(false) | Err(_) => {
            if let Ok(mut guard) = engine.try_lock() {
                guard.system_mut().quarantine();
                for (output_id, _) in &targets {
                    guard.quarantine_output(
                        *output_id,
                        seatloom_core::QuarantineReason::StopScanUnproven,
                    );
                }
            } else {
                seal_and_quarantine_bounded(engine, deadline);
            }
            false
        }
    }
}

/// Make the removal visible as quarantined within the accepted budget without
/// waiting behind a backend stop or session release. The caller already
/// sealed the lock-free effect latch, so any commit that acquires the Engine
/// after this point observes the sealed state even if the Engine lock is
/// contended until the deadline.
fn seal_and_quarantine_bounded(engine: &Arc<Mutex<Engine>>, deadline: Instant) -> bool {
    loop {
        match engine.try_lock() {
            Ok(mut guard) => {
                quarantine_engine_guard(&mut guard);
                return true;
            }
            Err(std::sync::TryLockError::WouldBlock) => {
                if Instant::now() >= deadline {
                    return false;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(std::sync::TryLockError::Poisoned(_)) => return false,
        }
    }
}

fn quarantine_engine_guard(guard: &mut Engine) {
    guard.seal_effects();
    if guard.system().state() != SeatState::Quarantined {
        guard.system_mut().quarantine();
    }
    for output_id in guard.output_ids() {
        guard.quarantine_output(output_id, seatloom_core::QuarantineReason::StopScanUnproven);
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

#[allow(clippy::too_many_arguments)]
fn handle_seat_lifecycle(
    ctx: &ManagedRuntimeContext,
    supervisor: &mut SeatSupervisor,
    running: &mut BTreeMap<u64, RunningSeat>,
    domains: &mut BTreeMap<String, BTreeSet<u64>>,
    retired: &mut Vec<RetiredSeat>,
    next_seat_id: &mut u64,
    event: SeatLifecycleEvent,
) {
    let (owner, listed) = match lifecycle_authority(ctx) {
        Ok(value) => value,
        Err(err) => {
            eprintln!("seatloomd: seat lifecycle authority unavailable: {err}");
            return;
        }
    };
    match event {
        SeatLifecycleEvent::SeatNew {
            sender,
            manager_path,
            seat_path,
            seat_name,
        } => {
            if sender.as_deref() != Some(owner.as_str())
                || manager_path != crate::logind::LOGIND_MANAGER_PATH
            {
                return;
            }
            if !listed
                .iter()
                .any(|(name, path)| name == &seat_name && path == &seat_path)
            {
                return;
            }
            adopt_lifecycle_seat(
                ctx,
                supervisor,
                running,
                domains,
                retired,
                next_seat_id,
                &seat_name,
                &seat_path,
            );
        }
        SeatLifecycleEvent::Resubscribed => {
            // Retirement gap: every running Seat whose current object is no
            // longer listed by the authority is reconciled as removed.
            let stale: Vec<u64> = running
                .values()
                .filter(|seat| {
                    !listed
                        .iter()
                        .any(|(name, path)| name == &seat.system_seat && path == &seat.seat_path)
                })
                .map(|seat| seat.seat_id)
                .collect();
            // R3/R5 acceptance time: the current authority listing has just
            // confirmed these Seats are absent. The 500 ms missing-proof
            // window starts here, not after a blocked stop or worker join.
            let accepted_at = Instant::now();
            retire_running_seats(
                supervisor,
                running,
                domains,
                retired,
                stale,
                Some(ctx),
                accepted_at,
                false,
            );
            // Discovery gap: every listed configured Seat that is not running
            // yet is reconciled through the same adopt path as SeatNew.
            let missing: Vec<(String, String)> = listed
                .iter()
                .filter(|(name, path)| {
                    ctx.config
                        .seats
                        .iter()
                        .any(|seat| &seat.system_seat == name)
                        && !running
                            .values()
                            .any(|seat| &seat.system_seat == name && &seat.seat_path == path)
                })
                .cloned()
                .collect();
            for (seat_name, seat_path) in missing {
                adopt_lifecycle_seat(
                    ctx,
                    supervisor,
                    running,
                    domains,
                    retired,
                    next_seat_id,
                    &seat_name,
                    &seat_path,
                );
            }
        }
        SeatLifecycleEvent::SeatRemoved {
            sender,
            manager_path,
            seat_path,
            seat_name,
        } => {
            if sender.as_deref() != Some(owner.as_str())
                || manager_path != crate::logind::LOGIND_MANAGER_PATH
            {
                return;
            }
            // A removal is only confirmed when the current authority no
            // longer lists this Seat object at this path.
            if listed
                .iter()
                .any(|(name, path)| name == &seat_name && path == &seat_path)
            {
                return;
            }
            // The authority-confirmed removal and acceptance of this
            // generation is the single 500 ms budget origin.
            let accepted_at = Instant::now();
            let targets: Vec<u64> = running
                .iter()
                .filter(|(_, seat)| seat.system_seat == seat_name && seat.seat_path == seat_path)
                .map(|(seat_id, _)| *seat_id)
                .collect();
            retire_running_seats(
                supervisor,
                running,
                domains,
                retired,
                targets,
                Some(ctx),
                accepted_at,
                false,
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn adopt_lifecycle_seat(
    ctx: &ManagedRuntimeContext,
    supervisor: &mut SeatSupervisor,
    running: &mut BTreeMap<u64, RunningSeat>,
    domains: &mut BTreeMap<String, BTreeSet<u64>>,
    retired: &mut Vec<RetiredSeat>,
    next_seat_id: &mut u64,
    seat_name: &str,
    seat_path: &str,
) {
    if running
        .values()
        .any(|seat| seat.system_seat == seat_name && seat.seat_path == seat_path)
    {
        return;
    }
    let Some((index, deployment_seat)) = ctx
        .config
        .seats
        .iter()
        .enumerate()
        .find(|(_, seat)| seat.system_seat == seat_name)
    else {
        return;
    };
    // An older instance of the same name that was never observed as removed
    // must not share routing ids with the new generation.
    let stale: Vec<u64> = running
        .values()
        .filter(|seat| seat.system_seat == seat_name)
        .map(|seat| seat.seat_id)
        .collect();
    quarantine_running_seats(
        supervisor,
        running,
        domains,
        retired,
        stale,
        Some(ctx),
        Instant::now(),
    );
    // Each discovered Seat gets a fresh monotonic routing id so a request
    // captured for an earlier instance never matches it.
    let seat_id = *next_seat_id;
    *next_seat_id += 1;
    let (Some(store), Some(systemd)) = (ctx.store, ctx.systemd) else {
        eprintln!("seatloomd: seat {seat_name}: trusted startup record context unavailable");
        return;
    };
    let opened = match open_managed_seat(
        ctx.config,
        ctx.config_path,
        ctx.registry,
        store,
        systemd,
        ctx.logind_address,
        index,
        deployment_seat,
        seat_id,
        None,
    ) {
        Ok(seat) => seat,
        Err((name, err)) => {
            eprintln!("seatloomd: seat {name}: {err}");
            return;
        }
    };
    // Any domain still holding an unsettled retired ledger stays isolated:
    // a later candidate sharing it must not be treated as independent.
    let shared = candidate_shared_domains(ctx, seat_id, &opened.domain, running, retired);
    // A Seat added to an already-running or still-quarantined shared control
    // domain cannot get a independent write/scanout scope. Isolate the
    // affected group and keep its ledger; this is not a Seat removal.
    let existing: Vec<u64> = running
        .keys()
        .copied()
        .filter(|existing_id| shared.contains(existing_id))
        .collect();
    quarantine_running_seats(
        supervisor,
        running,
        domains,
        retired,
        existing,
        Some(ctx),
        Instant::now(),
    );
    match start_managed_seat(ctx, supervisor, opened, shared.contains(&seat_id)) {
        Ok(running_seat) => {
            domains
                .entry(running_seat.domain.clone())
                .or_default()
                .insert(running_seat.seat_id);
            running.insert(running_seat.seat_id, running_seat);
        }
        Err((name, err)) => eprintln!("seatloomd: seat {name}: {err}"),
    }
}

/// A retired Seat still holds an unsettled ledger while its trusted startup
/// record remains persisted; a settled removal deletes that record.
fn retired_ledger_unsettled(ctx: &ManagedRuntimeContext, seat: &RetiredSeat) -> bool {
    let Some(record) = seat.trusted_record.as_ref() else {
        return false;
    };
    match ctx.store {
        // Only an authoritative `Ok(None)` proves the record is gone. A
        // permission, digest or I/O error is missing evidence, not a clean
        // ledger.
        Some(store) => !matches!(store.read(&record.unit_instance), Ok(None)),
        None => true,
    }
}

/// Shared control-domain membership for one candidate Seat, including
/// running Seats and retired Seats whose old ledger is still unsettled. A
/// domain that has left `running` but still owes reconciliation must isolate
/// any later candidate on the same verified domain.
fn candidate_shared_domains(
    ctx: &ManagedRuntimeContext,
    candidate_seat_id: u64,
    candidate_domain: &str,
    running: &BTreeMap<u64, RunningSeat>,
    retired: &[RetiredSeat],
) -> BTreeSet<u64> {
    let retired_unsettled: Vec<(u64, String)> = retired
        .iter()
        .filter(|seat| {
            seat.quarantined
                || seat.write_port_unknown_at.is_some()
                || retired_ledger_unsettled(ctx, seat)
        })
        .map(|seat| (seat.seat_id, seat.domain.clone()))
        .collect();
    shared_control_domains(
        &[(candidate_seat_id, candidate_domain.to_string())]
            .into_iter()
            .chain(
                running
                    .values()
                    .map(|seat| (seat.seat_id, seat.domain.clone())),
            )
            .chain(retired_unsettled)
            .collect::<Vec<_>>(),
    )
}

fn lifecycle_authority(
    ctx: &ManagedRuntimeContext,
) -> Result<(String, Vec<(String, String)>), String> {
    if let Some(probe) = ctx.authority_seats {
        return probe();
    }
    let client = connect_managed_logind(
        ctx.logind_address,
        Duration::from_millis(ctx.config.take_control_timeout_ms),
    )?;
    let owner = client
        .current_owner()
        .map_err(|err| err.to_string())?
        .ok_or_else(|| "logind has no current owner".to_string())?;
    let listed = client.list_seats(&owner).map_err(|err| err.to_string())?;
    Ok((owner, listed))
}

/// Bridge the daemon's own logind subscription into seat lifecycle events.
/// The subscription is independent of every managed seat worker so discovery
/// and removal keep working before the first seat is proven and after all
/// seat workers exit. Sender and object validation happen in the receiver
/// against the current authority, never from this raw signal alone.
fn bridge_lifecycle_event(event: LogindEvent, lifecycle: &Sender<SeatLifecycleEvent>) {
    match event {
        LogindEvent::SeatNew {
            sender,
            manager_path,
            seat_path,
            seat_name,
        } => {
            let _ = lifecycle.send(SeatLifecycleEvent::SeatNew {
                sender,
                manager_path,
                seat_path,
                seat_name,
            });
        }
        LogindEvent::SeatRemoved {
            sender,
            manager_path,
            seat_path,
            seat_name,
        } => {
            let _ = lifecycle.send(SeatLifecycleEvent::SeatRemoved {
                sender,
                manager_path,
                seat_path,
                seat_name,
            });
        }
        _ => {}
    }
}

fn wait_for_lifecycle_retry(stop: &AtomicBool, duration: Duration) {
    let deadline = Instant::now() + duration;
    while !stop.load(Ordering::SeqCst) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn spawn_lifecycle_watcher(
    logind_address: Option<String>,
    timeout: Duration,
    lifecycle: Sender<SeatLifecycleEvent>,
    stop: Arc<AtomicBool>,
) -> JoinHandle<()> {
    std::thread::Builder::new()
        .name("seatloomd-lifecycle".to_string())
        .spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                let client = match connect_managed_logind(logind_address.as_deref(), timeout) {
                    Ok(client) => client,
                    Err(err) => {
                        eprintln!("seatloomd: lifecycle logind connection failed: {err}");
                        wait_for_lifecycle_retry(&stop, Duration::from_millis(200));
                        continue;
                    }
                };
                let events = match client.start_events() {
                    Ok(events) => events,
                    Err(err) => {
                        eprintln!("seatloomd: lifecycle subscription failed: {err}");
                        wait_for_lifecycle_retry(&stop, Duration::from_millis(200));
                        continue;
                    }
                };
                // Re-read the current Seat directory after every subscribe so
                // a signal missed between subscriptions is reconciled.
                let _ = lifecycle.send(SeatLifecycleEvent::Resubscribed);
                while !stop.load(Ordering::SeqCst) {
                    match events.recv_timeout(Duration::from_millis(100)) {
                        Ok(event) => bridge_lifecycle_event(event, &lifecycle),
                        Err(RecvTimeoutError::Timeout) => {}
                        Err(RecvTimeoutError::Disconnected) => break,
                    }
                }
            }
        })
        .expect("spawn lifecycle watcher")
}

struct WithdrawnSeat {
    seat: RunningSeat,
    runtime: Option<SeatRuntime>,
    accepted_at: Instant,
    unavailable_at: Instant,
    quarantined: bool,
}

struct RetirePending {
    seat: RunningSeat,
    runtime: Option<SeatRuntime>,
    accepted_at: Instant,
    unavailable_at: Instant,
    write_port_closed_at: Option<Instant>,
    write_port_unknown_at: Option<Instant>,
    quarantined: bool,
}

/// Withdraw one Seat from the live routing table without waiting for a gate
/// seal, stop-scanout, session release or worker join.
#[allow(clippy::too_many_arguments)]
fn withdraw_running_seat(
    supervisor: &mut SeatSupervisor,
    running: &mut BTreeMap<u64, RunningSeat>,
    domains: &mut BTreeMap<String, BTreeSet<u64>>,
    seat_id: u64,
    accepted_at: Instant,
    quarantined: bool,
) -> Option<WithdrawnSeat> {
    let seat = running.remove(&seat_id)?;
    if let Some(members) = domains.get_mut(&seat.domain) {
        members.remove(&seat_id);
    }
    // The public route is withdrawn before any cleanup wait, so R5 cannot
    // observe the old Seat while the old ledger is unsettled.
    let runtime = supervisor.remove(seat_id);
    let unavailable_at = Instant::now();
    Some(WithdrawnSeat {
        seat,
        runtime,
        accepted_at,
        unavailable_at,
        quarantined,
    })
}

/// Attempt an Engine quarantine without waiting. A contended Engine lock
/// keeps the already-sealed lock-free effect latch as the observable
/// isolation verdict, and never delays other Seats in the same batch.
fn try_quarantine_engine(engine: &Arc<Mutex<Engine>>) -> bool {
    let Ok(mut guard) = engine.try_lock() else {
        return false;
    };
    quarantine_engine_guard(&mut guard);
    true
}

/// Retire a batch of removed or stale Seats under one acceptance deadline.
/// Every Seat is withdrawn and given an observable isolation verdict before
/// any stop-scanout, session release or worker join can obstruct another.
#[allow(clippy::too_many_arguments)]
fn retire_running_seats<I>(
    supervisor: &mut SeatSupervisor,
    running: &mut BTreeMap<u64, RunningSeat>,
    domains: &mut BTreeMap<String, BTreeSet<u64>>,
    retired: &mut Vec<RetiredSeat>,
    seat_ids: I,
    runtime: Option<&ManagedRuntimeContext>,
    accepted_at: Instant,
    quarantined: bool,
) where
    I: IntoIterator<Item = u64>,
{
    let deadline = accepted_at + MISSING_PROOF_ISOLATION_BUDGET;
    let withdrawn: Vec<WithdrawnSeat> = seat_ids
        .into_iter()
        .filter_map(|seat_id| {
            withdraw_running_seat(
                supervisor,
                running,
                domains,
                seat_id,
                accepted_at,
                quarantined,
            )
        })
        .collect();
    if withdrawn.is_empty() {
        return;
    }
    // Every removed Seat loses its public route before the batch seals any
    // effect gate, so the first Seat's seal cannot delay another Seat's
    // unavailable verdict.
    let mut pending: Vec<RetirePending> = Vec::with_capacity(withdrawn.len());
    for work in withdrawn {
        let (write_port_closed_at, write_port_unknown_at) = match work.seat.gate.as_ref() {
            Some(gate) => match gate.close_write_port_without_wait() {
                WritePortClose::Closed { at } => (Some(at), None),
                WritePortClose::Busy { at } => (None, Some(at)),
            },
            None => (None, Some(Instant::now())),
        };
        pending.push(RetirePending {
            seat: work.seat,
            runtime: work.runtime,
            accepted_at: work.accepted_at,
            unavailable_at: work.unavailable_at,
            write_port_closed_at,
            write_port_unknown_at,
            quarantined: work.quarantined,
        });
    }
    let mut cleanup: Vec<(RetirePending, usize)> = Vec::with_capacity(pending.len());
    for mut work in pending {
        let engine_quarantined_at = try_quarantine_engine(&work.seat.engine).then(Instant::now);
        let isolation_at = work
            .write_port_closed_at
            .or(work.write_port_unknown_at)
            .unwrap_or_else(Instant::now);
        let quarantined_at = engine_quarantined_at.unwrap_or(isolation_at);
        let quarantined = work.quarantined || work.write_port_unknown_at.is_some();
        let index = retired.len();
        retired.push(RetiredSeat {
            seat_id: work.seat.seat_id,
            system_seat: work.seat.system_seat.clone(),
            seat_path: work.seat.seat_path.clone(),
            domain: work.seat.domain.clone(),
            quarantined,
            accepted_at: work.accepted_at,
            unavailable_at: work.unavailable_at,
            quarantined_at,
            engine_quarantined_at,
            lock_free_isolation: engine_quarantined_at.is_none(),
            write_port_closed_at: work.write_port_closed_at,
            write_port_unknown_at: work.write_port_unknown_at,
            scanout_stopped: false,
            engine: work.seat.engine.clone(),
            session: work.seat.session.clone(),
            anchor: work.seat.anchor.take(),
            trusted_record: work.seat.trusted_record.take(),
        });
        cleanup.push((work, index));
    }
    // Cleanup is bounded by the same acceptance deadline and runs only after
    // the entire batch has its observable isolation conclusion.
    for (mut work, index) in cleanup {
        let scanout_stopped = if retired[index].trusted_record.is_some() {
            seal_and_stop_scanout(&retired[index].engine, deadline)
        } else {
            false
        };
        retired[index].scanout_stopped = scanout_stopped;
        work.seat.seal_and_close();
        if let Some(mut seat_runtime) = work.runtime.take() {
            seat_runtime.stop();
        }
        work.seat.shutdown();
        let release_settled = work
            .seat
            .session
            .lock()
            .expect("managed session")
            .release_settled();
        let copies_settled = work
            .seat
            .engine
            .try_lock()
            .map(|guard| guard.copies_settled())
            .unwrap_or(false);
        let _ = cleanup_retired_record(
            runtime,
            retired[index].trusted_record.as_ref(),
            LocalReconcileFacts {
                device_shares_settled: Some(release_settled),
                copies_settled: Some(copies_settled),
                scanout: Some(if scanout_stopped {
                    ScanoutSettlement::Stopped
                } else {
                    ScanoutSettlement::Unproven
                }),
                write_port_unknown: retired[index].write_port_unknown_at.is_some(),
            },
        );
    }
}

/// Quarantine a group of affected or stale Seats under one acceptance
/// deadline, keeping their sealed ledgers for reconciliation.
fn quarantine_running_seats<I>(
    supervisor: &mut SeatSupervisor,
    running: &mut BTreeMap<u64, RunningSeat>,
    domains: &mut BTreeMap<String, BTreeSet<u64>>,
    retired: &mut Vec<RetiredSeat>,
    seat_ids: I,
    runtime: Option<&ManagedRuntimeContext>,
    accepted_at: Instant,
) where
    I: IntoIterator<Item = u64>,
{
    retire_running_seats(
        supervisor,
        running,
        domains,
        retired,
        seat_ids,
        runtime,
        accepted_at,
        true,
    );
}

fn cleanup_retired_record(
    runtime: Option<&ManagedRuntimeContext>,
    record: Option<&TrustedStartupRecord>,
    local: LocalReconcileFacts,
) -> ReconcileOutcome {
    if local.write_port_unknown {
        return ReconcileOutcome::Quarantine;
    }
    match (runtime, record) {
        (Some(runtime), Some(record)) => match (runtime.store, runtime.systemd) {
            (Some(store), Some(systemd)) => finalize_trusted_record(
                runtime.config,
                store,
                systemd.as_ref(),
                runtime.logind_address,
                runtime.registry,
                record,
                local,
            ),
            _ => ReconcileOutcome::Quarantine,
        },
        _ => ReconcileOutcome::Quarantine,
    }
}

fn finalize_running_seat_records(
    ctx: &ManagedRuntimeContext,
    running: &mut BTreeMap<u64, RunningSeat>,
) {
    for seat in running.values_mut() {
        seat.close_and_shutdown();
        if let Some(record) = &seat.trusted_record {
            let copies_settled = seat
                .engine
                .try_lock()
                .map(|guard| guard.copies_settled())
                .unwrap_or(false);
            let _ = cleanup_retired_record(
                Some(ctx),
                Some(record),
                LocalReconcileFacts {
                    device_shares_settled: Some(seat.local_release_settled),
                    copies_settled: Some(copies_settled),
                    scanout: Some(if seat.local_scanout_stopped {
                        ScanoutSettlement::Stopped
                    } else {
                        ScanoutSettlement::Unproven
                    }),
                    write_port_unknown: false,
                },
            );
        }
    }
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
    use crate::managed_session::tests::{accepted_anchor, plan, session_fixture, FakeLogind};
    use crate::multi_seat::tests::{start_runtime, stub_backend};
    use crate::server::TrustedInputQueue;
    use seatloom_core::credential::CredentialSigner;
    use seatloom_core::{
        BackendDecision, BackendError, BackendFrame, DeviceEvent, EngineConfig, FirstFrameProof,
        HeadlessBackend, InputKind, InputPayload, IssueRequest, LoginGrant, ManualClock,
        PresentationBackend, RouteDecision, RouteFacts, RouteTarget, ScanoutStopEvidence,
        StaticProcessVerifier, SystemClock, SystemLayer,
    };
    use seatloom_sdk::{Client, ConnectOptions, EventKind};
    use std::collections::HashMap;
    use std::collections::VecDeque;
    use std::os::fd::{AsRawFd, BorrowedFd};
    use std::os::unix::fs::PermissionsExt;
    use std::sync::{mpsc, Condvar};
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
            fragment_text: "[Unit]\nRequisite=seatloomd.service\nAfter=seatloomd.service\nStopPropagatedFrom=seatloomd.service\nCollectMode=inactive-or-failed\n\n[Service]\nUser=seatloom\nGroup=seatloom\nAmbientCapabilities=CAP_SETUID\nCapabilityBoundingSet=CAP_SETUID\nInaccessiblePaths=/run/seatloom/managed-sessions /run/seatloom/rescue-consumed\nExecStart=/usr/libexec/seatloom-session-anchor --session-bootstrap --deployment-config /etc/seatloom/deployment.json --unit-instance %N\nKillMode=control-group\n".to_string(),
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
            rescue: None,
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
                ambient_capabilities: 1 << 7,
                capability_bounding_set: 1 << 7,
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
            vt: None,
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
                {"logical_seat": "left", "system_seat": "seat-a", "card": "/dev/dri/card0"},
            ]
        });
        DeploymentConfig::parse(&body.to_string()).expect("deployment config")
    }

    const SEAT_PATH: &str = "/org/freedesktop/login1/seat/seat-a";

    fn open_session(
        seat: &str,
        device_plan: &SeatDevicePlan,
    ) -> (FakeLogind, Arc<Mutex<ManagedSeatSession>>) {
        let uid = nix::unistd::Uid::effective().as_raw();
        let session = session_fixture("c1", seat, SEAT_PATH, uid);
        let authority = FakeLogind::new(":1.7", session, SEAT_PATH);
        let anchor = accepted_anchor("c1", seat, uid);
        let opened = ManagedSeatSession::open(Arc::new(authority.clone()), &anchor, device_plan)
            .expect("open managed session");
        (authority, Arc::new(Mutex::new(opened)))
    }

    fn runtime_context<'a>(
        config: &'a DeploymentConfig,
        outputs: &'a [OutputConfig],
        registry: &'a Arc<Mutex<StartupRegistry>>,
        clock: &'a Arc<SystemClock>,
    ) -> ManagedRuntimeContext<'a> {
        ManagedRuntimeContext {
            config,
            config_path: Path::new("/etc/seatloom/deployment.json"),
            total_seats: config.seats.len(),
            outputs,
            producer_socket: Path::new("/run/seatloom/runtime/producer.sock"),
            control_socket: Path::new("/run/seatloom/runtime/control.sock"),
            authority_uid: nix::unistd::Uid::effective().as_raw(),
            auth: &None,
            session_launcher: &None,
            session_args: &[],
            clock,
            registry,
            logind_address: None,
            authority_seats: None,
            store: None,
            systemd: None,
        }
    }

    fn lifecycle_probe(
        owner: &'static str,
        seats: Arc<Mutex<Vec<(String, String)>>>,
    ) -> Arc<AuthoritySeatsProbe> {
        Arc::new(move || {
            Ok((
                owner.to_string(),
                seats.lock().expect("lifecycle seats").clone(),
            ))
        })
    }

    fn running_seat(
        runtime: &SeatRuntime,
        session: Arc<Mutex<ManagedSeatSession>>,
        domain: &str,
    ) -> RunningSeat {
        let input_ready = session.lock().expect("managed session").input_ready_flag();
        RunningSeat {
            seat_id: 1,
            system_seat: "seat-a".to_string(),
            seat_path: SEAT_PATH.to_string(),
            domain: domain.to_string(),
            engine: runtime.engine(),
            gate: runtime.gate(),
            session,
            input_ready,
            anchor: None,
            worker: None,
            input_worker: None,
            input_stop: Arc::new(AtomicBool::new(false)),
            trusted_record: None,
            local_scanout_stopped: false,
            local_release_settled: false,
        }
    }

    fn connect_desktop_producer(runtime: &SeatRuntime) -> Client {
        let own_pid = std::process::id();
        let own_start_time = crate::proc::process_start_time(own_pid).expect("start time");
        let own_uid = nix::unistd::Uid::effective().as_raw();
        let credential = {
            let engine = runtime.engine();
            let mut engine = engine.lock().expect("engine");
            if engine.system().state() == SeatState::Checking {
                engine.display_manager_ready(true, true);
            }
            engine
                .grant_login(LoginGrant {
                    login_instance: 1,
                    login_generation: 1,
                    domain: 1,
                    seat: runtime.seat_id(),
                    uid: own_uid,
                    authorized_outputs: None,
                })
                .expect("grant login");
            assert_eq!(
                engine.system().state(),
                SeatState::Preparing,
                "the granted login must prepare the seat"
            );
            engine
                .issue_credential(IssueRequest {
                    login_instance: 1,
                    login_generation: 1,
                    process_pid: own_pid,
                    process_start_time: own_start_time,
                    role: 1,
                    purpose: 1,
                    domain: 1,
                    seat: runtime.seat_id(),
                })
                .expect("producer credential")
        };
        runtime.set_input_enabled(true);
        let client = Client::connect(ConnectOptions::new(runtime.producer_path(), credential))
            .expect("producer connects");
        let producer_id = client.producer().producer_id;
        let engine = runtime.engine();
        let mut engine = engine.lock().expect("engine");
        let step = engine.system_mut().first_frame_presented(
            FirstFrameProof::current(true, true, true, true, true),
            RouteFacts {
                domain: 1,
                producer_id,
                authorization_generation: 1,
            },
        );
        assert_eq!(
            step.state,
            SeatState::Desktop,
            "the proven first frame must open the ordinary producer route"
        );
        drop(engine);
        client
    }

    fn input_key_event() -> DeviceEvent {
        DeviceEvent::Input {
            device_id: 77,
            kind: InputKind::Keyboard,
            payload: Some(InputPayload::Key {
                code: 30,
                pressed: true,
            }),
        }
    }

    fn next_input_event(client: &Client, timeout: Duration) -> Option<EventKind> {
        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return None;
            }
            match client.next_event(Some(remaining)) {
                Ok(event) if matches!(event.kind, EventKind::Input { .. }) => {
                    return Some(event.kind)
                }
                Ok(_) => continue,
                Err(_) => return None,
            }
        }
    }

    struct ProbeStopBackend {
        inner: HeadlessBackend,
        socket: PathBuf,
        observed: Arc<Mutex<Vec<String>>>,
        delay: Duration,
        generation: Arc<std::sync::atomic::AtomicU32>,
    }

    impl PresentationBackend for ProbeStopBackend {
        fn submit(&mut self, frame: &BackendFrame, storage: &[BorrowedFd<'_>]) -> BackendDecision {
            self.inner.submit(frame, storage)
        }

        fn submit_system(
            &mut self,
            output_id: u64,
            output_generation: u32,
            layers: &[SystemLayer],
        ) -> BackendDecision {
            self.inner
                .submit_system(output_id, output_generation, layers)
        }

        fn stop_scanout(
            &mut self,
            output_id: u64,
            output_generation: u32,
        ) -> Result<ScanoutStopEvidence, BackendError> {
            use std::io::Write;
            if let Ok(mut stream) = std::os::unix::net::UnixStream::connect(&self.socket) {
                let request = serde_json::json!({
                    "op": "seat_status",
                    "seat_id": 1,
                    "seat_generation": self.generation.load(Ordering::SeqCst),
                });
                let body = serde_json::to_vec(&request).expect("request");
                crate::control::write_frame(&mut stream, &body).expect("write frame");
                let _ = stream.flush();
                if let Ok(Some(reply)) = crate::control::read_frame(&mut stream) {
                    let response: crate::control::ControlResponse =
                        serde_json::from_slice(&reply).expect("response");
                    self.observed
                        .lock()
                        .expect("observed")
                        .push(format!("{response:?}"));
                }
            } else {
                self.observed
                    .lock()
                    .expect("observed")
                    .push("connect-failed".to_string());
            }
            if !self.delay.is_zero() {
                std::thread::sleep(self.delay);
            }
            Ok(ScanoutStopEvidence {
                output_id,
                output_generation,
                crtc_id: 1,
                crtc_active: false,
                planes: Vec::new(),
                observed_at_ns: 1,
            })
        }

        fn set_session_enabled(&mut self, _enabled: bool) -> Result<(), BackendError> {
            Ok(())
        }
    }

    struct BlockingStopBackend {
        inner: HeadlessBackend,
        entered: mpsc::Sender<()>,
        release: Arc<(Mutex<bool>, std::sync::Condvar)>,
    }

    impl PresentationBackend for BlockingStopBackend {
        fn submit(&mut self, frame: &BackendFrame, storage: &[BorrowedFd<'_>]) -> BackendDecision {
            self.inner.submit(frame, storage)
        }

        fn submit_system(
            &mut self,
            output_id: u64,
            output_generation: u32,
            layers: &[SystemLayer],
        ) -> BackendDecision {
            self.inner
                .submit_system(output_id, output_generation, layers)
        }

        fn stop_scanout(
            &mut self,
            output_id: u64,
            output_generation: u32,
        ) -> Result<ScanoutStopEvidence, BackendError> {
            let _ = self.entered.send(());
            let (lock, cvar) = &*self.release;
            let mut released = lock.lock().expect("stop release lock");
            let deadline = Instant::now() + Duration::from_secs(2);
            while !*released && Instant::now() < deadline {
                let remaining = deadline.saturating_duration_since(Instant::now());
                let (next, _) = cvar
                    .wait_timeout(released, remaining)
                    .expect("stop release wait");
                released = next;
            }
            Ok(ScanoutStopEvidence {
                output_id,
                output_generation,
                crtc_id: 1,
                crtc_active: false,
                planes: Vec::new(),
                observed_at_ns: 1,
            })
        }

        fn set_session_enabled(&mut self, _enabled: bool) -> Result<(), BackendError> {
            Ok(())
        }
    }

    fn public_control_response(
        socket: &Path,
        seat_id: u64,
        seat_generation: u32,
    ) -> crate::control::ControlResponse {
        use std::io::Write;
        let mut stream =
            std::os::unix::net::UnixStream::connect(socket).expect("connect public control");
        let request = serde_json::json!({
            "op": "seat_status",
            "seat_id": seat_id,
            "seat_generation": seat_generation,
        });
        let body = serde_json::to_vec(&request).expect("request");
        crate::control::write_frame(&mut stream, &body).expect("write frame");
        let _ = stream.flush();
        let reply = crate::control::read_frame(&mut stream)
            .expect("read frame")
            .expect("control reply");
        serde_json::from_slice(&reply).expect("control response")
    }

    #[test]
    fn seat_lifecycle_binds_authority_object_and_keeps_the_retired_ledger() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (backend, _) = stub_backend();
        let runtime = start_runtime(dir.path(), 1, "seat-a", backend, false, false);
        let (_authority, session) = open_session("seat-a", &plan());
        let mut supervisor = SeatSupervisor::new(
            dir.path().join("control.sock"),
            nix::unistd::Uid::effective().as_raw(),
        );
        let mut running: BTreeMap<u64, RunningSeat> = BTreeMap::new();
        running.insert(1u64, running_seat(&runtime, session.clone(), "gpu-0"));
        supervisor.add(runtime);
        let mut domains: BTreeMap<String, BTreeSet<u64>> = BTreeMap::new();
        domains.insert("gpu-0".to_string(), BTreeSet::from([1u64]));
        let config = test_config();
        let outputs = [OutputConfig::standard("primary", 640, 480)];
        let registry = Arc::new(Mutex::new(StartupRegistry::new(
            None,
            Duration::from_secs(5),
        )));
        let clock = Arc::new(SystemClock);
        let listed = Arc::new(Mutex::new(vec![(
            "seat-a".to_string(),
            SEAT_PATH.to_string(),
        )]));
        let probe = lifecycle_probe(":1.7", listed.clone());
        let mut context = runtime_context(&config, &outputs, &registry, &clock);
        context.authority_seats = Some(&probe);
        let mut retired: Vec<RetiredSeat> = Vec::new();
        let mut next_seat_id = 2u64;
        // A duplicate SeatNew for the same exact object is a no-op.
        handle_seat_lifecycle(
            &context,
            &mut supervisor,
            &mut running,
            &mut domains,
            &mut retired,
            &mut next_seat_id,
            SeatLifecycleEvent::SeatNew {
                sender: Some(":1.7".to_string()),
                manager_path: crate::logind::LOGIND_MANAGER_PATH.to_string(),
                seat_path: SEAT_PATH.to_string(),
                seat_name: "seat-a".to_string(),
            },
        );
        assert!(supervisor.seat(1).is_some());
        assert_eq!(running.len(), 1);

        // A SeatRemoved from another sender or another object path is ignored.
        handle_seat_lifecycle(
            &context,
            &mut supervisor,
            &mut running,
            &mut domains,
            &mut retired,
            &mut next_seat_id,
            SeatLifecycleEvent::SeatRemoved {
                sender: Some(":1.99".to_string()),
                manager_path: crate::logind::LOGIND_MANAGER_PATH.to_string(),
                seat_path: SEAT_PATH.to_string(),
                seat_name: "seat-a".to_string(),
            },
        );
        assert!(supervisor.seat(1).is_some());
        assert_eq!(running.len(), 1);
        handle_seat_lifecycle(
            &context,
            &mut supervisor,
            &mut running,
            &mut domains,
            &mut retired,
            &mut next_seat_id,
            SeatLifecycleEvent::SeatRemoved {
                sender: Some(":1.7".to_string()),
                manager_path: crate::logind::LOGIND_MANAGER_PATH.to_string(),
                seat_path: "/org/freedesktop/login1/seat/stale".to_string(),
                seat_name: "seat-a".to_string(),
            },
        );
        assert!(supervisor.seat(1).is_some());
        assert!(retired.is_empty());

        // While the current authority still lists the Seat object, the
        // removal signal is not confirmed and changes nothing.
        handle_seat_lifecycle(
            &context,
            &mut supervisor,
            &mut running,
            &mut domains,
            &mut retired,
            &mut next_seat_id,
            SeatLifecycleEvent::SeatRemoved {
                sender: Some(":1.7".to_string()),
                manager_path: crate::logind::LOGIND_MANAGER_PATH.to_string(),
                seat_path: SEAT_PATH.to_string(),
                seat_name: "seat-a".to_string(),
            },
        );
        assert!(supervisor.seat(1).is_some());

        // Once the authority no longer lists that Seat object, retirement
        // seals the Seat, removes its route and retains the old ledger.
        listed.lock().expect("listed").clear();
        handle_seat_lifecycle(
            &context,
            &mut supervisor,
            &mut running,
            &mut domains,
            &mut retired,
            &mut next_seat_id,
            SeatLifecycleEvent::SeatRemoved {
                sender: Some(":1.7".to_string()),
                manager_path: crate::logind::LOGIND_MANAGER_PATH.to_string(),
                seat_path: SEAT_PATH.to_string(),
                seat_name: "seat-a".to_string(),
            },
        );
        assert!(running.is_empty());
        assert!(supervisor.seat(1).is_none());
        assert!(domains
            .get("gpu-0")
            .is_some_and(|members| members.is_empty()));
        assert!(session.lock().expect("session").is_closed());
        assert_eq!(retired.len(), 1);
        assert_eq!(retired[0].seat_id, 1);
        assert!(!retired[0].quarantined);
        assert!(retired[0]
            .engine
            .lock()
            .expect("engine")
            .system()
            .lifecycle()
            .effects_sealed());
    }

    #[test]
    fn shared_group_is_quarantined_without_touching_an_independent_seat() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (backend_a, _) = stub_backend();
        let (backend_b, _) = stub_backend();
        let runtime_a = start_runtime(dir.path(), 1, "seat-a", backend_a, false, false);
        let runtime_b = start_runtime(dir.path(), 2, "seat-b", backend_b, false, false);
        let (_auth_a, session_a) = open_session("seat-a", &plan());
        let (_auth_b, session_b) = open_session("seat-b", &plan());
        let mut supervisor = SeatSupervisor::new(
            dir.path().join("control.sock"),
            nix::unistd::Uid::effective().as_raw(),
        );
        let mut running: BTreeMap<u64, RunningSeat> = BTreeMap::new();
        let mut seat_a = running_seat(&runtime_a, session_a.clone(), "gpu-shared");
        seat_a.seat_id = 1;
        let mut seat_b = running_seat(&runtime_b, session_b.clone(), "gpu-b");
        seat_b.seat_id = 2;
        running.insert(1, seat_a);
        running.insert(2, seat_b);
        supervisor.add(runtime_a);
        supervisor.add(runtime_b);
        let mut domains: BTreeMap<String, BTreeSet<u64>> = BTreeMap::new();
        domains.insert("gpu-shared".to_string(), BTreeSet::from([1u64]));
        domains.insert("gpu-b".to_string(), BTreeSet::from([2u64]));
        let mut retired: Vec<RetiredSeat> = Vec::new();

        retire_running_seats(
            &mut supervisor,
            &mut running,
            &mut domains,
            &mut retired,
            [1u64],
            None,
            Instant::now(),
            true,
        );

        assert!(supervisor.seat(1).is_none());
        assert!(session_a.lock().expect("session a").is_closed());
        assert!(retired
            .iter()
            .any(|seat| seat.seat_id == 1 && seat.quarantined));
        assert!(supervisor.seat(2).is_some());
        assert!(!session_b.lock().expect("session b").is_closed());
        assert!(domains.get("gpu-b").is_some_and(|set| set.contains(&2)));
    }

    #[test]
    fn resubscription_reconciles_a_missed_seat_removal_against_the_current_authority() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (backend, _) = stub_backend();
        let runtime = start_runtime(dir.path(), 1, "seat-a", backend, false, false);
        let (_authority, session) = open_session("seat-a", &plan());
        let mut supervisor = SeatSupervisor::new(
            dir.path().join("control.sock"),
            nix::unistd::Uid::effective().as_raw(),
        );
        let mut running: BTreeMap<u64, RunningSeat> = BTreeMap::new();
        running.insert(1u64, running_seat(&runtime, session.clone(), "gpu-0"));
        supervisor.add(runtime);
        let mut domains: BTreeMap<String, BTreeSet<u64>> = BTreeMap::new();
        domains.insert("gpu-0".to_string(), BTreeSet::from([1u64]));
        let config = test_config();
        let outputs = [OutputConfig::standard("primary", 640, 480)];
        let registry = Arc::new(Mutex::new(StartupRegistry::new(
            None,
            Duration::from_secs(5),
        )));
        let clock = Arc::new(SystemClock);
        let listed = Arc::new(Mutex::new(vec![(
            "seat-a".to_string(),
            SEAT_PATH.to_string(),
        )]));
        let probe = lifecycle_probe(":1.7", listed.clone());
        let mut context = runtime_context(&config, &outputs, &registry, &clock);
        context.authority_seats = Some(&probe);
        let mut retired: Vec<RetiredSeat> = Vec::new();
        let mut next_seat_id = 2u64;
        // The signal carrying the removal was lost while the subscription was
        // down; re-subscribing reconciles against the current directory.
        listed.lock().expect("listed").clear();
        handle_seat_lifecycle(
            &context,
            &mut supervisor,
            &mut running,
            &mut domains,
            &mut retired,
            &mut next_seat_id,
            SeatLifecycleEvent::Resubscribed,
        );
        assert!(running.is_empty(), "the gap removal must retire the Seat");
        assert!(supervisor.seat(1).is_none());
        assert!(retired.iter().any(|seat| seat.seat_id == 1));
        assert!(session.lock().expect("session").is_closed());
        assert!(retired[0]
            .engine
            .lock()
            .expect("engine")
            .system()
            .lifecycle()
            .effects_sealed());
    }

    #[test]
    fn retirement_withdraws_the_public_route_before_a_blocked_stop_and_isolates_in_budget() {
        let (dir, store) = test_store();
        let observed = Arc::new(Mutex::new(Vec::new()));
        let socket = dir.path().join("public.sock");
        let generation = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let backend: Box<dyn PresentationBackend> = Box::new(ProbeStopBackend {
            inner: HeadlessBackend::new(Arc::new(SystemClock)),
            socket: socket.clone(),
            observed: observed.clone(),
            delay: Duration::from_secs(2),
            generation: generation.clone(),
        });
        let runtime = start_runtime(dir.path(), 1, "seat-a", backend, false, false);
        let (backend_b, _) = stub_backend();
        let runtime_b = start_runtime(dir.path(), 2, "seat-b", backend_b, false, false);
        let generation_b = runtime_b
            .engine()
            .lock()
            .expect("engine b")
            .system()
            .lifecycle()
            .seat_generation();
        generation.store(
            runtime
                .engine()
                .lock()
                .expect("engine")
                .system()
                .lifecycle()
                .seat_generation(),
            Ordering::SeqCst,
        );
        let (_authority, session) = open_session("seat-a", &plan());
        let (_authority_b, session_b) = open_session("seat-b", &plan());
        let mut supervisor =
            SeatSupervisor::new(socket.clone(), nix::unistd::Uid::effective().as_raw());
        let mut running: BTreeMap<u64, RunningSeat> = BTreeMap::new();
        let unit_instance = "seatloom-session-anchor@seat\\x2da.service";
        let record = supervised_record(unit_instance, 1, 1, 2, 2);
        store.commit_and_read_back(&record).expect("commit record");
        let mut seat = running_seat(&runtime, session.clone(), "gpu-0");
        seat.trusted_record = Some(record);
        running.insert(1u64, seat);
        supervisor.add(runtime);
        let mut seat_b = running_seat(&runtime_b, session_b.clone(), "gpu-b");
        seat_b.seat_id = 2;
        seat_b.system_seat = "seat-b".to_string();
        seat_b.seat_path = "/org/freedesktop/login1/seat/seat-b".to_string();
        running.insert(2u64, seat_b);
        supervisor.add(runtime_b);
        let engine = running.get(&1).expect("running seat").engine.clone();
        let engine_b = running
            .get(&2)
            .expect("the independent seat")
            .engine
            .clone();
        supervisor.start_public_control().expect("public control");
        let mut domains: BTreeMap<String, BTreeSet<u64>> = BTreeMap::new();
        domains.insert("gpu-0".to_string(), BTreeSet::from([1u64]));
        domains.insert("gpu-b".to_string(), BTreeSet::from([2u64]));
        let mut retired: Vec<RetiredSeat> = Vec::new();
        let config = test_config();
        let outputs = [OutputConfig::standard("primary", 640, 480)];
        let registry = Arc::new(Mutex::new(StartupRegistry::new(
            None,
            Duration::from_secs(5),
        )));
        let clock = Arc::new(SystemClock);
        let listed = Arc::new(Mutex::new(vec![(
            "seat-b".to_string(),
            "/org/freedesktop/login1/seat/seat-b".to_string(),
        )]));
        let probe = lifecycle_probe(":1.7", listed);
        let mut context = runtime_context(&config, &outputs, &registry, &clock);
        context.authority_seats = Some(&probe);
        let systemd: Arc<dyn SystemdManager> = Arc::new(FakeSystemd::new());
        context.store = Some(&store);
        context.systemd = Some(&systemd);
        let mut next_seat_id = 3u64;
        let accepted_at = Instant::now();
        handle_seat_lifecycle(
            &context,
            &mut supervisor,
            &mut running,
            &mut domains,
            &mut retired,
            &mut next_seat_id,
            SeatLifecycleEvent::SeatRemoved {
                sender: Some(":1.7".to_string()),
                manager_path: crate::logind::LOGIND_MANAGER_PATH.to_string(),
                seat_path: SEAT_PATH.to_string(),
                seat_name: "seat-a".to_string(),
            },
        );
        let elapsed = accepted_at.elapsed();
        assert!(
            elapsed < Duration::from_millis(900),
            "a blocked stop-scanout must not stretch the 500 ms isolation budget: {elapsed:?}"
        );
        let retired_seat = retired.first().expect("retired seat");
        assert!(retired_seat.accepted_at >= accepted_at);
        assert!(retired_seat.unavailable_at >= retired_seat.accepted_at);
        assert!(
            retired_seat.quarantined_at
                <= retired_seat.accepted_at + MISSING_PROOF_ISOLATION_BUDGET,
            "isolation must be observable inside the accepted 500 ms budget"
        );
        assert!(retired_seat.engine_quarantined_at.is_some());
        assert!(!retired_seat.scanout_stopped);
        assert!(retired_seat.lock_free_isolation == retired_seat.engine_quarantined_at.is_none());
        let seen = observed.lock().expect("observed").clone();
        assert!(
            seen.iter().any(|response| response.contains("unavailable")),
            "the old public route must be unavailable before the stop proof: {seen:?}"
        );
        assert!(engine
            .lock()
            .expect("engine")
            .system()
            .lifecycle()
            .effects_sealed());
        assert_eq!(
            engine.lock().expect("engine").system().state(),
            SeatState::Quarantined
        );
        assert!(session.lock().expect("session").is_closed());
        assert!(
            store.read(unit_instance).expect("read").is_some(),
            "the unsettled record must be retained, not deleted during retirement"
        );
        // An independent Seat keeps its route and authority unchanged.
        assert!(supervisor.seat(1).is_none());
        assert!(supervisor.seat(2).is_some());
        assert!(!session_b.lock().expect("session b").is_closed());
        assert_ne!(
            engine_b.lock().expect("engine b").system().state(),
            SeatState::Quarantined
        );
        assert!(!engine_b
            .lock()
            .expect("engine b")
            .system()
            .lifecycle()
            .effects_sealed());
        let response = supervisor.route_control(serde_json::json!({
            "op": "seat_status",
            "seat_id": 2,
            "seat_generation": generation_b,
        }));
        assert!(
            !format!("{response:?}").contains("unavailable"),
            "the independent seat must remain queryable: {response:?}"
        );
        supervisor.stop();
    }

    #[test]
    fn same_batch_removal_isolates_every_seat_before_a_blocked_cleanup() {
        let (dir, store) = test_store();
        let public_socket = dir.path().join("public.sock");
        let (entered_tx, entered_rx) = mpsc::channel();
        let release = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        let backend_a: Box<dyn PresentationBackend> = Box::new(BlockingStopBackend {
            inner: HeadlessBackend::new(Arc::new(SystemClock)),
            entered: entered_tx,
            release: release.clone(),
        });
        let runtime_a = start_runtime(dir.path(), 1, "seat-a", backend_a, false, false);
        let (backend_b, _) = stub_backend();
        let runtime_b = start_runtime(dir.path(), 2, "seat-b", backend_b, false, false);
        let (backend_c, _) = stub_backend();
        let runtime_c = start_runtime(dir.path(), 3, "seat-c", backend_c, false, false);
        let (_auth_a, session_a) = open_session("seat-a", &plan());
        let (_auth_b, session_b) = open_session("seat-b", &plan());
        let (_auth_c, session_c) = open_session("seat-c", &plan());
        let engine_a = runtime_a.engine();
        let engine_b = runtime_b.engine();
        let engine_c = runtime_c.engine();
        let gate_b = runtime_b.gate().expect("seat b gate");
        let gate_c = runtime_c.gate().expect("seat c gate");
        let generation_b = engine_b
            .lock()
            .expect("engine b")
            .system()
            .lifecycle()
            .seat_generation();
        let generation_c = engine_c
            .lock()
            .expect("engine c")
            .system()
            .lifecycle()
            .seat_generation();
        let unit_a = "seatloom-session-anchor@seat\\x2da.service";
        let unit_b = "seatloom-session-anchor@seat\\x2db.service";
        let record_a = supervised_record(unit_a, 1, 1, 2, 2);
        let record_b = supervised_record(unit_b, 1, 1, 2, 2);
        store
            .commit_and_read_back(&record_a)
            .expect("commit record a");
        store
            .commit_and_read_back(&record_b)
            .expect("commit record b");
        let mut supervisor = SeatSupervisor::new(
            public_socket.clone(),
            nix::unistd::Uid::effective().as_raw(),
        );
        let mut running: BTreeMap<u64, RunningSeat> = BTreeMap::new();
        let mut seat_a = running_seat(&runtime_a, session_a.clone(), "gpu-a");
        seat_a.seat_id = 1;
        seat_a.system_seat = "seat-a".to_string();
        seat_a.seat_path = SEAT_PATH.to_string();
        seat_a.trusted_record = Some(record_a);
        let mut seat_b = running_seat(&runtime_b, session_b.clone(), "gpu-b");
        seat_b.seat_id = 2;
        seat_b.system_seat = "seat-b".to_string();
        seat_b.seat_path = "/org/freedesktop/login1/seat/seat-b".to_string();
        seat_b.trusted_record = Some(record_b);
        let mut seat_c = running_seat(&runtime_c, session_c.clone(), "gpu-c");
        seat_c.seat_id = 3;
        seat_c.system_seat = "seat-c".to_string();
        seat_c.seat_path = "/org/freedesktop/login1/seat/seat-c".to_string();
        running.insert(1, seat_a);
        running.insert(2, seat_b);
        running.insert(3, seat_c);
        supervisor.add(runtime_a);
        supervisor.add(runtime_b);
        supervisor.add(runtime_c);
        supervisor.start_public_control().expect("public control");
        let mut domains: BTreeMap<String, BTreeSet<u64>> = BTreeMap::new();
        domains.insert("gpu-a".to_string(), BTreeSet::from([1u64]));
        domains.insert("gpu-b".to_string(), BTreeSet::from([2u64]));
        domains.insert("gpu-c".to_string(), BTreeSet::from([3u64]));
        let config = test_config();
        let outputs = [OutputConfig::standard("primary", 640, 480)];
        let registry = Arc::new(Mutex::new(StartupRegistry::new(
            None,
            Duration::from_secs(5),
        )));
        let clock = Arc::new(SystemClock);
        let listed = Arc::new(Mutex::new(vec![(
            "seat-c".to_string(),
            "/org/freedesktop/login1/seat/seat-c".to_string(),
        )]));
        let probe = lifecycle_probe(":1.7", listed);
        let mut context = runtime_context(&config, &outputs, &registry, &clock);
        context.authority_seats = Some(&probe);
        let systemd: Arc<dyn SystemdManager> = Arc::new(FakeSystemd::new());
        context.store = Some(&store);
        context.systemd = Some(&systemd);
        let mut retired: Vec<RetiredSeat> = Vec::new();
        let mut next_seat_id = 4u64;
        let accepted_at = Instant::now();
        thread::scope(|scope| {
            let lifecycle = scope.spawn(|| {
                handle_seat_lifecycle(
                    &context,
                    &mut supervisor,
                    &mut running,
                    &mut domains,
                    &mut retired,
                    &mut next_seat_id,
                    SeatLifecycleEvent::Resubscribed,
                );
            });
            entered_rx
                .recv_timeout(Duration::from_secs(1))
                .expect("first removed Seat must reach the blocked stop-scanout");
            // Seat A's cleanup is held open here. Seat B must already be
            // withdrawn and isolated instead of waiting behind Seat A.
            let response_b = public_control_response(&public_socket, 2, generation_b);
            assert!(
                format!("{response_b:?}").contains("unavailable"),
                "the second removed Seat route must be withdrawn before the first stops: {response_b:?}"
            );
            assert!(
                gate_b.effect_latch_sealed(),
                "the second removed Seat latch must be sealed before the first stops"
            );
            {
                let engine_b = engine_b.lock().expect("engine b");
                assert_eq!(engine_b.system().state(), SeatState::Quarantined);
                assert!(engine_b.system().lifecycle().effects_sealed());
            }
            let response_c = public_control_response(&public_socket, 3, generation_c);
            assert!(
                !format!("{response_c:?}").contains("unavailable"),
                "the listed seat C must remain available: {response_c:?}"
            );
            {
                let (lock, cvar) = &*release;
                *lock.lock().expect("stop release") = true;
                cvar.notify_all();
            }
            lifecycle.join().expect("lifecycle completion");
        });
        let elapsed = accepted_at.elapsed();
        assert!(
            elapsed < Duration::from_millis(900),
            "the shared isolation budget must cover the whole batch: {elapsed:?}"
        );
        assert_eq!(retired.len(), 2, "both removed Seats must enter the ledger");
        for seat_id in [1u64, 2u64] {
            let seat = retired
                .iter()
                .find(|seat| seat.seat_id == seat_id)
                .expect("retired seat");
            assert!(seat.accepted_at >= accepted_at);
            assert!(seat.unavailable_at >= seat.accepted_at);
            assert!(
                seat.unavailable_at <= accepted_at + MISSING_PROOF_ISOLATION_BUDGET,
                "seat {seat_id} route withdrawal must stay inside the shared deadline"
            );
            assert!(
                seat.quarantined_at <= accepted_at + MISSING_PROOF_ISOLATION_BUDGET,
                "seat {seat_id} isolation must stay inside the shared deadline"
            );
            assert!(seat.engine_quarantined_at.is_some());
            assert!(!seat.lock_free_isolation);
            assert!(seat.trusted_record.is_some());
        }
        assert!(supervisor.seat(1).is_none());
        assert!(supervisor.seat(2).is_none());
        assert!(session_a.lock().expect("session a").is_closed());
        assert!(session_b.lock().expect("session b").is_closed());
        assert!(engine_a
            .lock()
            .expect("engine a")
            .system()
            .lifecycle()
            .effects_sealed());
        assert!(store.read(unit_a).expect("read a").is_some());
        assert!(store.read(unit_b).expect("read b").is_some());
        assert!(supervisor.seat(3).is_some());
        assert!(running.contains_key(&3));
        assert!(!session_c.lock().expect("session c").is_closed());
        assert!(!gate_c.effect_latch_sealed());
        assert_ne!(
            engine_c.lock().expect("engine c").system().state(),
            SeatState::Quarantined
        );
        assert!(!engine_c
            .lock()
            .expect("engine c")
            .system()
            .lifecycle()
            .effects_sealed());
        supervisor.stop();
    }

    #[test]
    fn same_batch_retirement_withdraws_every_route_before_a_contended_commit_gate() {
        let dir = tempfile::tempdir().expect("tempdir");
        let public_socket = dir.path().join("public.sock");
        let (backend_a, _) = stub_backend();
        let runtime_a = start_runtime(dir.path(), 1, "seat-a", backend_a, false, false);
        let (backend_b, _) = stub_backend();
        let runtime_b = start_runtime(dir.path(), 2, "seat-b", backend_b, false, false);
        let (backend_c, _) = stub_backend();
        let runtime_c = start_runtime(dir.path(), 3, "seat-c", backend_c, false, false);
        let (_authority_a, session_a) = open_session("seat-a", &plan());
        let (_authority_b, session_b) = open_session("seat-b", &plan());
        let (_authority_c, session_c) = open_session("seat-c", &plan());
        let engine_a = runtime_a.engine();
        let engine_b = runtime_b.engine();
        let engine_c = runtime_c.engine();
        let gate_a = runtime_a.gate().expect("seat a gate");
        let gate_b = runtime_b.gate().expect("seat b gate");
        let gate_c = runtime_c.gate().expect("seat c gate");
        let generation_a = engine_a
            .lock()
            .expect("engine a")
            .system()
            .lifecycle()
            .seat_generation();
        let generation_b = engine_b
            .lock()
            .expect("engine b")
            .system()
            .lifecycle()
            .seat_generation();
        let generation_c = engine_c
            .lock()
            .expect("engine c")
            .system()
            .lifecycle()
            .seat_generation();
        let mut supervisor = SeatSupervisor::new(
            public_socket.clone(),
            nix::unistd::Uid::effective().as_raw(),
        );
        let mut running: BTreeMap<u64, RunningSeat> = BTreeMap::new();
        let mut seat_a = running_seat(&runtime_a, session_a.clone(), "gpu-a");
        seat_a.seat_id = 1;
        seat_a.system_seat = "seat-a".to_string();
        let mut seat_b = running_seat(&runtime_b, session_b.clone(), "gpu-b");
        seat_b.seat_id = 2;
        seat_b.system_seat = "seat-b".to_string();
        seat_b.seat_path = "/org/freedesktop/login1/seat/seat-b".to_string();
        let mut seat_c = running_seat(&runtime_c, session_c.clone(), "gpu-c");
        seat_c.seat_id = 3;
        seat_c.system_seat = "seat-c".to_string();
        seat_c.seat_path = "/org/freedesktop/login1/seat/seat-c".to_string();
        running.insert(1, seat_a);
        running.insert(2, seat_b);
        running.insert(3, seat_c);
        supervisor.add(runtime_a);
        supervisor.add(runtime_b);
        supervisor.add(runtime_c);
        supervisor.start_public_control().expect("public control");
        let mut domains: BTreeMap<String, BTreeSet<u64>> = BTreeMap::new();
        domains.insert("gpu-a".to_string(), BTreeSet::from([1u64]));
        domains.insert("gpu-b".to_string(), BTreeSet::from([2u64]));
        domains.insert("gpu-c".to_string(), BTreeSet::from([3u64]));
        let mut retired: Vec<RetiredSeat> = Vec::new();
        let accepted_at = Instant::now();

        // Hold the first removed Seat's effect-commit gate to model a commit
        // that is already inside its effect window. Both removed routes must
        // still become unavailable before that seal can finish.
        let mut both_withdrawn = false;
        let mut listed_available = false;
        let commit_gate = gate_a.lock_effect_commit();
        thread::scope(|scope| {
            let retirement = scope.spawn(|| {
                retire_running_seats(
                    &mut supervisor,
                    &mut running,
                    &mut domains,
                    &mut retired,
                    [1u64, 2u64],
                    None,
                    accepted_at,
                    false,
                );
            });
            let poll_deadline = Instant::now() + Duration::from_millis(200);
            while Instant::now() < poll_deadline {
                let first = public_control_response(&public_socket, 1, generation_a);
                let second = public_control_response(&public_socket, 2, generation_b);
                if format!("{first:?}").contains("unavailable")
                    && format!("{second:?}").contains("unavailable")
                {
                    both_withdrawn = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            let listed = public_control_response(&public_socket, 3, generation_c);
            listed_available = !format!("{listed:?}").contains("unavailable");
            drop(commit_gate);
            retirement.join().expect("batch retirement");
        });
        assert!(
            both_withdrawn,
            "both removed routes must be withdrawn before the first gate seal finishes"
        );
        assert!(
            listed_available,
            "the listed seat C must remain available while others retire"
        );

        assert!(
            accepted_at.elapsed() < Duration::from_millis(900),
            "the shared isolation budget must cover the whole batch: {:?}",
            accepted_at.elapsed()
        );
        assert_eq!(retired.len(), 2, "both removed Seats must enter the ledger");
        for seat_id in [1u64, 2u64] {
            let seat = retired
                .iter()
                .find(|seat| seat.seat_id == seat_id)
                .expect("retired seat");
            assert!(seat.unavailable_at >= seat.accepted_at);
            assert!(
                seat.unavailable_at <= accepted_at + MISSING_PROOF_ISOLATION_BUDGET,
                "seat {seat_id} route withdrawal must stay inside the shared deadline"
            );
            assert!(
                seat.quarantined_at <= accepted_at + MISSING_PROOF_ISOLATION_BUDGET,
                "seat {seat_id} isolation must stay inside the shared deadline"
            );
            assert!(seat.engine_quarantined_at.is_some());
            assert!(!seat.lock_free_isolation);
        }
        assert!(gate_a.effect_latch_sealed());
        assert!(gate_b.effect_latch_sealed());
        assert!(supervisor.seat(1).is_none());
        assert!(supervisor.seat(2).is_none());
        assert!(session_a.lock().expect("session a").is_closed());
        assert!(session_b.lock().expect("session b").is_closed());
        assert_eq!(
            engine_a.lock().expect("engine a").system().state(),
            SeatState::Quarantined
        );
        assert_eq!(
            engine_b.lock().expect("engine b").system().state(),
            SeatState::Quarantined
        );
        assert!(supervisor.seat(3).is_some());
        assert!(running.contains_key(&3));
        assert!(!session_c.lock().expect("session c").is_closed());
        assert!(!gate_c.effect_latch_sealed());
        assert_ne!(
            engine_c.lock().expect("engine c").system().state(),
            SeatState::Quarantined
        );
        assert!(!engine_c
            .lock()
            .expect("engine c")
            .system()
            .lifecycle()
            .effects_sealed());
        supervisor.stop();
    }

    #[test]
    fn same_batch_retirement_isolates_every_seat_while_the_commit_gate_outlasts_the_budget() {
        let dir = tempfile::tempdir().expect("tempdir");
        let public_socket = dir.path().join("public.sock");
        let (backend_a, _) = stub_backend();
        let runtime_a = start_runtime(dir.path(), 1, "seat-a", backend_a, false, false);
        let (backend_b, _) = stub_backend();
        let runtime_b = start_runtime(dir.path(), 2, "seat-b", backend_b, false, false);
        let (backend_c, _) = stub_backend();
        let runtime_c = start_runtime(dir.path(), 3, "seat-c", backend_c, false, false);
        let (_authority_a, session_a) = open_session("seat-a", &plan());
        let (_authority_b, session_b) = open_session("seat-b", &plan());
        let (_authority_c, session_c) = open_session("seat-c", &plan());
        let engine_a = runtime_a.engine();
        let engine_b = runtime_b.engine();
        let engine_c = runtime_c.engine();
        let gate_a = runtime_a.gate().expect("seat a gate");
        let gate_b = runtime_b.gate().expect("seat b gate");
        let gate_c = runtime_c.gate().expect("seat c gate");
        let generation_a = engine_a
            .lock()
            .expect("engine a")
            .system()
            .lifecycle()
            .seat_generation();
        let generation_b = engine_b
            .lock()
            .expect("engine b")
            .system()
            .lifecycle()
            .seat_generation();
        let generation_c = engine_c
            .lock()
            .expect("engine c")
            .system()
            .lifecycle()
            .seat_generation();
        let mut supervisor = SeatSupervisor::new(
            public_socket.clone(),
            nix::unistd::Uid::effective().as_raw(),
        );
        let mut running: BTreeMap<u64, RunningSeat> = BTreeMap::new();
        let mut seat_a = running_seat(&runtime_a, session_a.clone(), "gpu-a");
        seat_a.seat_id = 1;
        seat_a.system_seat = "seat-a".to_string();
        let mut seat_b = running_seat(&runtime_b, session_b.clone(), "gpu-b");
        seat_b.seat_id = 2;
        seat_b.system_seat = "seat-b".to_string();
        seat_b.seat_path = "/org/freedesktop/login1/seat/seat-b".to_string();
        let mut seat_c = running_seat(&runtime_c, session_c.clone(), "gpu-c");
        seat_c.seat_id = 3;
        seat_c.system_seat = "seat-c".to_string();
        seat_c.seat_path = "/org/freedesktop/login1/seat/seat-c".to_string();
        running.insert(1, seat_a);
        running.insert(2, seat_b);
        running.insert(3, seat_c);
        supervisor.add(runtime_a);
        supervisor.add(runtime_b);
        supervisor.add(runtime_c);
        supervisor.start_public_control().expect("public control");
        let mut domains: BTreeMap<String, BTreeSet<u64>> = BTreeMap::new();
        domains.insert("gpu-a".to_string(), BTreeSet::from([1u64]));
        domains.insert("gpu-b".to_string(), BTreeSet::from([2u64]));
        domains.insert("gpu-c".to_string(), BTreeSet::from([3u64]));
        let mut retired: Vec<RetiredSeat> = Vec::new();
        let accepted_at = Instant::now();
        let budget_deadline = accepted_at + MISSING_PROOF_ISOLATION_BUDGET;
        let commit_gate = gate_a.lock_effect_commit();

        let mut isolation_observed_at = None;
        let mut routes_removed = false;
        let mut listed_available = false;
        let mut listed_unchanged = false;
        thread::scope(|scope| {
            let retirement = scope.spawn(|| {
                retire_running_seats(
                    &mut supervisor,
                    &mut running,
                    &mut domains,
                    &mut retired,
                    [1u64, 2u64],
                    None,
                    accepted_at,
                    false,
                );
            });
            while Instant::now() < budget_deadline {
                let sealed_a = gate_a.force_sealed() && gate_a.effect_latch_sealed();
                let sealed_b = gate_b.force_sealed() && gate_b.effect_latch_sealed();
                let engine_a_sealed = engine_a
                    .try_lock()
                    .map(|guard| {
                        guard.system().state() == SeatState::Quarantined
                            && guard.system().lifecycle().effects_sealed()
                    })
                    .unwrap_or(false);
                let engine_b_sealed = engine_b
                    .try_lock()
                    .map(|guard| {
                        guard.system().state() == SeatState::Quarantined
                            && guard.system().lifecycle().effects_sealed()
                    })
                    .unwrap_or(false);
                if sealed_a && sealed_b && engine_a_sealed && engine_b_sealed {
                    isolation_observed_at = Some(Instant::now());
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            // Keep the first removed Seat's commit gate held across the whole
            // budget. Both removed Seats are already isolated, old commits
            // observe the sealed gate when they acquire it, and the listed
            // third Seat stays completely unchanged.
            while Instant::now() < budget_deadline + Duration::from_millis(50) {
                std::thread::sleep(Duration::from_millis(10));
            }
            routes_removed = [(1u64, generation_a), (2u64, generation_b)]
                .into_iter()
                .all(|(seat_id, generation)| {
                    let response = public_control_response(&public_socket, seat_id, generation);
                    format!("{response:?}").contains("unavailable")
                });
            let listed = public_control_response(&public_socket, 3, generation_c);
            listed_available = !format!("{listed:?}").contains("unavailable");
            let listed_engine_unchanged = {
                let guard = engine_c.lock().expect("engine c");
                guard.system().state() != SeatState::Quarantined
                    && !guard.system().lifecycle().effects_sealed()
            };
            listed_unchanged = !gate_c.force_sealed()
                && !gate_c.effect_latch_sealed()
                && !session_c.lock().expect("session c").is_closed()
                && listed_engine_unchanged;
            drop(commit_gate);
            retirement.join().expect("batch retirement");
        });
        let observed_at = isolation_observed_at.expect(
            "both removed Seats must publish a fail-closed isolation verdict inside the shared budget",
        );
        assert!(
            observed_at <= budget_deadline,
            "isolation must not wait behind the held commit gate: {observed_at:?} > {budget_deadline:?}"
        );
        assert!(routes_removed, "both removed routes must be unavailable");
        assert!(listed_available, "the listed Seat C must remain available");
        assert!(
            listed_unchanged,
            "the listed Seat C must remain unchanged while the first Seat's commit gate is held"
        );

        // After the contention releases, an old connection that acquires the
        // same commit gate still observes a sealed effect gate.
        {
            let _commit = gate_a.lock_effect_commit();
            assert!(
                gate_a.force_sealed() || gate_a.effect_latch_sealed(),
                "an old connection acquiring the commit gate must observe the seal"
            );
        }
        assert!(gate_a.effect_latch_sealed());
        assert!(gate_b.effect_latch_sealed());
        assert!(gate_a.force_sealed());
        assert!(gate_b.force_sealed());
        assert_eq!(retired.len(), 2, "both removed Seats must enter the ledger");
        for seat_id in [1u64, 2u64] {
            let seat = retired
                .iter()
                .find(|seat| seat.seat_id == seat_id)
                .expect("retired seat");
            assert!(seat.unavailable_at >= seat.accepted_at);
            assert!(
                seat.unavailable_at <= accepted_at + MISSING_PROOF_ISOLATION_BUDGET,
                "seat {seat_id} route withdrawal must stay inside the shared deadline"
            );
            assert!(
                seat.quarantined_at <= accepted_at + MISSING_PROOF_ISOLATION_BUDGET,
                "seat {seat_id} isolation must stay inside the shared deadline"
            );
            assert!(seat.engine_quarantined_at.is_some());
            assert!(!seat.lock_free_isolation);
        }
        assert!(supervisor.seat(1).is_none());
        assert!(supervisor.seat(2).is_none());
        assert!(session_a.lock().expect("session a").is_closed());
        assert!(session_b.lock().expect("session b").is_closed());
        assert_eq!(
            engine_a.lock().expect("engine a").system().state(),
            SeatState::Quarantined
        );
        assert_eq!(
            engine_b.lock().expect("engine b").system().state(),
            SeatState::Quarantined
        );
        assert!(supervisor.seat(3).is_some());
        assert!(running.contains_key(&3));
        assert!(!session_c.lock().expect("session c").is_closed());
        assert!(!gate_c.effect_latch_sealed());
        assert!(!gate_c.force_sealed());
        assert_ne!(
            engine_c.lock().expect("engine c").system().state(),
            SeatState::Quarantined
        );
        assert!(!engine_c
            .lock()
            .expect("engine c")
            .system()
            .lifecycle()
            .effects_sealed());
        supervisor.stop();
    }

    #[test]
    fn retirement_publish_gate_blocks_old_producer_and_trusted_publish_after_deadline() {
        let dir = tempfile::tempdir().expect("tempdir");
        let public_socket = dir.path().join("public.sock");
        let (backend_a, _) = stub_backend();
        let runtime_a = start_runtime(dir.path(), 1, "seat-a", backend_a, false, false);
        let (backend_b, _) = stub_backend();
        let runtime_b = start_runtime(dir.path(), 2, "seat-b", backend_b, false, false);
        let (backend_c, _) = stub_backend();
        let runtime_c = start_runtime(dir.path(), 3, "seat-c", backend_c, false, false);

        let gate_a = runtime_a.gate().expect("seat a gate");
        let sink_a = runtime_a.input_sink();
        let generation_a = runtime_a.generation();
        let producer_client = connect_desktop_producer(&runtime_a);

        let engine_b = runtime_b.engine();
        let gate_b = runtime_b.gate().expect("seat b gate");
        let sink_b = runtime_b.input_sink();
        let trusted_b = runtime_b.trusted_input();
        let generation_b = runtime_b.generation();
        {
            let mut engine = engine_b.lock().expect("engine b");
            if engine.system().state() == SeatState::Checking {
                engine.display_manager_ready(true, true);
            }
            if engine.system().state() == SeatState::Greeter
                && engine.system().trusted_challenge().is_none()
            {
                let _ = engine.begin_authentication();
            }
            assert!(
                matches!(
                    engine.system().state(),
                    SeatState::Greeter | SeatState::Authenticating | SeatState::Locked
                ),
                "seat B must own a trusted challenge route"
            );
            assert!(
                engine.system().trusted_challenge().is_some(),
                "seat B must expose a trusted challenge"
            );
        }

        let engine_c = runtime_c.engine();
        let gate_c = runtime_c.gate().expect("seat c gate");
        let generation_c = runtime_c.generation();

        assert!(sink_a
            .deliver(1, &DeviceEvent::Added { device_id: 77 })
            .is_none());
        assert!(matches!(
            sink_a
                .deliver(1, &input_key_event())
                .expect("producer baseline"),
            RouteDecision::Routed(RouteTarget::DomainProducer { .. })
        ));
        assert!(
            next_input_event(&producer_client, Duration::from_secs(2)).is_some(),
            "baseline input must reach the live producer"
        );
        assert!(sink_b
            .deliver(2, &DeviceEvent::Added { device_id: 77 })
            .is_none());
        assert!(matches!(
            sink_b
                .deliver(2, &input_key_event())
                .expect("trusted baseline"),
            RouteDecision::Routed(RouteTarget::TrustedChallenge { .. })
        ));
        assert_eq!(trusted_b.lock().expect("trusted b").len(), 1);
        trusted_b.lock().expect("trusted b").clear();

        let (_authority_a, session_a) = open_session("seat-a", &plan());
        let (_authority_b, session_b) = open_session("seat-b", &plan());
        let (_authority_c, session_c) = open_session("seat-c", &plan());
        let mut supervisor = SeatSupervisor::new(
            public_socket.clone(),
            nix::unistd::Uid::effective().as_raw(),
        );
        let mut running: BTreeMap<u64, RunningSeat> = BTreeMap::new();
        let mut seat_a = running_seat(&runtime_a, session_a.clone(), "gpu-a");
        seat_a.seat_id = 1;
        seat_a.system_seat = "seat-a".to_string();
        let mut seat_b = running_seat(&runtime_b, session_b.clone(), "gpu-b");
        seat_b.seat_id = 2;
        seat_b.system_seat = "seat-b".to_string();
        seat_b.seat_path = "/org/freedesktop/login1/seat/seat-b".to_string();
        let mut seat_c = running_seat(&runtime_c, session_c.clone(), "gpu-c");
        seat_c.seat_id = 3;
        seat_c.system_seat = "seat-c".to_string();
        seat_c.seat_path = "/org/freedesktop/login1/seat/seat-c".to_string();
        running.insert(1, seat_a);
        running.insert(2, seat_b);
        running.insert(3, seat_c);
        supervisor.add(runtime_a);
        supervisor.add(runtime_b);
        supervisor.add(runtime_c);
        supervisor.start_public_control().expect("public control");
        let mut domains: BTreeMap<String, BTreeSet<u64>> = BTreeMap::new();
        domains.insert("gpu-a".to_string(), BTreeSet::from([1u64]));
        domains.insert("gpu-b".to_string(), BTreeSet::from([2u64]));
        domains.insert("gpu-c".to_string(), BTreeSet::from([3u64]));
        let mut retired: Vec<RetiredSeat> = Vec::new();

        let install_after_check =
            |gate: &Arc<StartGate>,
             entered: mpsc::Sender<()>,
             release: Arc<(Mutex<bool>, Condvar)>| {
                gate.set_after_publish_check(move || {
                    let _ = entered.send(());
                    let (lock, cvar) = &*release;
                    let mut released = lock.lock().expect("release lock");
                    while !*released {
                        released = cvar.wait(released).expect("release wait");
                    }
                });
            };

        // Write-first ordering: work that passed the publish check before the
        // seal writes as a prior effect and is settled by the old ledger.
        {
            let release = Arc::new((Mutex::new(false), Condvar::new()));
            let (entered_tx, entered_rx) = mpsc::channel();
            install_after_check(&gate_a, entered_tx.clone(), release.clone());
            install_after_check(&gate_b, entered_tx, release.clone());
            let parked_a = sink_a.clone();
            let parked_b = sink_b.clone();
            let delivery_a = thread::spawn(move || parked_a.deliver(1, &input_key_event()));
            let delivery_b = thread::spawn(move || parked_b.deliver(2, &input_key_event()));
            for _ in 0..2 {
                entered_rx
                    .recv_timeout(Duration::from_secs(2))
                    .expect("both production commits must pause after the publish check");
            }
            {
                let (lock, cvar) = &*release;
                *lock.lock().expect("release lock") = true;
                cvar.notify_all();
            }
            assert!(matches!(
                delivery_a.join().expect("delivery a"),
                Some(RouteDecision::Routed(RouteTarget::DomainProducer { .. }))
            ));
            assert!(matches!(
                delivery_b.join().expect("delivery b"),
                Some(RouteDecision::Routed(RouteTarget::TrustedChallenge { .. }))
            ));
            assert!(
                next_input_event(&producer_client, Duration::from_secs(2)).is_some(),
                "a write that won before the seal must settle in the old producer ledger"
            );
            assert_eq!(
                trusted_b.lock().expect("trusted b").len(),
                1,
                "a write that won before the seal must settle in the old trusted ledger"
            );
            trusted_b.lock().expect("trusted b").clear();
        }

        // Seal-first ordering: both old commits pause immediately after the
        // publish check and before any irreversible recipient write.
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let (entered_tx, entered_rx) = mpsc::channel();
        install_after_check(&gate_a, entered_tx.clone(), release.clone());
        install_after_check(&gate_b, entered_tx, release.clone());
        let parked_a = sink_a.clone();
        let delivery_a = thread::spawn(move || parked_a.deliver(1, &input_key_event()));
        let parked_b = sink_b.clone();
        let delivery_b = thread::spawn(move || parked_b.deliver(2, &input_key_event()));
        for _ in 0..2 {
            entered_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("both production commits must pause after the publish check");
        }

        let accepted_at = Instant::now();
        let budget_deadline = accepted_at + MISSING_PROOF_ISOLATION_BUDGET;
        let mut isolation_observed_at = None;
        let mut decision_a = None;
        let mut decision_b = None;
        let mut routes_removed = false;
        let mut third_available = false;
        let mut third_unchanged = false;
        thread::scope(|scope| {
            let retirement = scope.spawn(|| {
                retire_running_seats(
                    &mut supervisor,
                    &mut running,
                    &mut domains,
                    &mut retired,
                    [1u64, 2u64],
                    None,
                    accepted_at,
                    false,
                );
            });
            while Instant::now() < budget_deadline {
                if gate_a.force_sealed()
                    && gate_a.effect_latch_sealed()
                    && gate_b.force_sealed()
                    && gate_b.effect_latch_sealed()
                {
                    isolation_observed_at = Some(Instant::now());
                    break;
                }
                thread::sleep(Duration::from_millis(5));
            }
            // Keep both production commits past the shared isolation deadline.
            while Instant::now() < budget_deadline + Duration::from_millis(50) {
                thread::sleep(Duration::from_millis(10));
            }
            routes_removed = [(1u64, generation_a), (2u64, generation_b)]
                .into_iter()
                .all(|(seat_id, generation)| {
                    let response = public_control_response(&public_socket, seat_id, generation);
                    format!("{response:?}").contains("unavailable")
                });
            let listed = public_control_response(&public_socket, 3, generation_c);
            third_available = !format!("{listed:?}").contains("unavailable");
            third_unchanged = !gate_c.force_sealed()
                && !gate_c.effect_latch_sealed()
                && !session_c.lock().expect("session c").is_closed()
                && {
                    let engine = engine_c.lock().expect("engine c");
                    engine.system().state() != SeatState::Quarantined
                        && !engine.system().lifecycle().effects_sealed()
                };

            {
                let (lock, cvar) = &*release;
                *lock.lock().expect("release lock") = true;
                cvar.notify_all();
            }
            decision_a = Some(delivery_a.join().expect("delivery a"));
            decision_b = Some(delivery_b.join().expect("delivery b"));
            retirement.join().expect("retirement");
        });
        let observed_at = isolation_observed_at.expect(
            "both removed seats must publish an isolation verdict inside the shared budget",
        );
        assert!(observed_at <= budget_deadline);
        assert!(routes_removed, "both removed routes must be unavailable");
        assert!(
            third_available,
            "the third listed seat must remain available"
        );
        assert!(
            third_unchanged,
            "the third listed seat must remain unchanged"
        );
        assert!(
            next_input_event(&producer_client, Duration::from_millis(250)).is_none(),
            "released old work must deliver no producer input"
        );
        assert!(
            trusted_b.lock().expect("trusted b").is_empty(),
            "released old work must deliver no trusted input"
        );
        assert!(matches!(
            decision_a.expect("delivery a result"),
            Some(RouteDecision::Dropped(seatloom_core::DropReason::Sealed))
        ));
        assert!(matches!(
            decision_b.expect("delivery b result"),
            Some(RouteDecision::Dropped(seatloom_core::DropReason::Sealed))
        ));

        assert_eq!(retired.len(), 2);
        for seat_id in [1u64, 2u64] {
            let seat = retired
                .iter()
                .find(|seat| seat.seat_id == seat_id)
                .expect("retired seat");
            assert!(seat.unavailable_at <= accepted_at + MISSING_PROOF_ISOLATION_BUDGET);
            assert!(seat.quarantined_at <= accepted_at + MISSING_PROOF_ISOLATION_BUDGET);
            assert!(seat.lock_free_isolation);
            assert!(seat.engine_quarantined_at.is_none());
        }
        assert!(supervisor.seat(1).is_none());
        assert!(supervisor.seat(2).is_none());
        assert!(supervisor.seat(3).is_some());
        assert!(running.contains_key(&3));
        assert!(session_a.lock().expect("session a").is_closed());
        assert!(session_b.lock().expect("session b").is_closed());
        assert!(!session_c.lock().expect("session c").is_closed());
        supervisor.stop();
    }

    #[test]
    fn same_batch_retirement_seals_the_real_socket_writer_before_old_work_sends() {
        let dir = tempfile::tempdir().expect("tempdir");
        let public_socket = dir.path().join("public.sock");
        let (backend_a, _) = stub_backend();
        let runtime_a = start_runtime(dir.path(), 1, "seat-a", backend_a, false, false);
        let (backend_b, _) = stub_backend();
        let runtime_b = start_runtime(dir.path(), 2, "seat-b", backend_b, false, false);
        let (backend_c, _) = stub_backend();
        let runtime_c = start_runtime(dir.path(), 3, "seat-c", backend_c, false, false);

        let gate_a = runtime_a.gate().expect("seat a gate");
        let sink_a = runtime_a.input_sink();
        let generation_a = runtime_a.generation();
        let producer_client = connect_desktop_producer(&runtime_a);

        let engine_b = runtime_b.engine();
        let gate_b = runtime_b.gate().expect("seat b gate");
        let sink_b = runtime_b.input_sink();
        let trusted_b = runtime_b.trusted_input();
        let generation_b = runtime_b.generation();
        {
            let mut engine = engine_b.lock().expect("engine b");
            if engine.system().state() == SeatState::Checking {
                engine.display_manager_ready(true, true);
            }
            if engine.system().state() == SeatState::Greeter
                && engine.system().trusted_challenge().is_none()
            {
                let _ = engine.begin_authentication();
            }
            assert!(engine.system().trusted_challenge().is_some());
        }
        let engine_c = runtime_c.engine();
        let gate_c = runtime_c.gate().expect("seat c gate");
        let generation_c = runtime_c.generation();

        assert!(sink_a
            .deliver(1, &DeviceEvent::Added { device_id: 77 })
            .is_none());
        assert!(matches!(
            sink_a
                .deliver(1, &input_key_event())
                .expect("producer baseline"),
            RouteDecision::Routed(RouteTarget::DomainProducer { .. })
        ));
        assert!(
            next_input_event(&producer_client, Duration::from_secs(2)).is_some(),
            "baseline input must reach the live producer"
        );
        assert!(sink_b
            .deliver(2, &DeviceEvent::Added { device_id: 77 })
            .is_none());
        assert!(matches!(
            sink_b
                .deliver(2, &input_key_event())
                .expect("trusted baseline"),
            RouteDecision::Routed(RouteTarget::TrustedChallenge { .. })
        ));
        assert_eq!(trusted_b.lock().expect("trusted b").len(), 1);
        trusted_b.lock().expect("trusted b").clear();

        let (_authority_a, session_a) = open_session("seat-a", &plan());
        let (_authority_b, session_b) = open_session("seat-b", &plan());
        let (_authority_c, session_c) = open_session("seat-c", &plan());
        let mut supervisor = SeatSupervisor::new(
            public_socket.clone(),
            nix::unistd::Uid::effective().as_raw(),
        );
        let mut running: BTreeMap<u64, RunningSeat> = BTreeMap::new();
        let mut seat_a = running_seat(&runtime_a, session_a.clone(), "gpu-a");
        seat_a.seat_id = 1;
        seat_a.system_seat = "seat-a".to_string();
        let mut seat_b = running_seat(&runtime_b, session_b.clone(), "gpu-b");
        seat_b.seat_id = 2;
        seat_b.system_seat = "seat-b".to_string();
        seat_b.seat_path = "/org/freedesktop/login1/seat/seat-b".to_string();
        let mut seat_c = running_seat(&runtime_c, session_c.clone(), "gpu-c");
        seat_c.seat_id = 3;
        seat_c.system_seat = "seat-c".to_string();
        seat_c.seat_path = "/org/freedesktop/login1/seat/seat-c".to_string();
        running.insert(1, seat_a);
        running.insert(2, seat_b);
        running.insert(3, seat_c);
        supervisor.add(runtime_a);
        supervisor.add(runtime_b);
        supervisor.add(runtime_c);
        supervisor.start_public_control().expect("public control");
        let mut domains: BTreeMap<String, BTreeSet<u64>> = BTreeMap::new();
        domains.insert("gpu-a".to_string(), BTreeSet::from([1u64]));
        domains.insert("gpu-b".to_string(), BTreeSet::from([2u64]));
        domains.insert("gpu-c".to_string(), BTreeSet::from([3u64]));
        let mut retired: Vec<RetiredSeat> = Vec::new();

        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let (entered_tx, entered_rx) = mpsc::channel();
        let install_before = |gate: &Arc<StartGate>,
                              entered: mpsc::Sender<()>,
                              release: Arc<(Mutex<bool>, Condvar)>| {
            gate.set_before_write_port(move || {
                let _ = entered.send(());
                let (lock, cvar) = &*release;
                let mut released = lock.lock().expect("release lock");
                while !*released {
                    released = cvar.wait(released).expect("release wait");
                }
            });
        };
        install_before(&gate_a, entered_tx.clone(), release.clone());
        install_before(&gate_b, entered_tx, release.clone());
        let parked_a = sink_a.clone();
        let delivery_a = thread::spawn(move || parked_a.deliver(1, &input_key_event()));
        let parked_b = sink_b.clone();
        let delivery_b = thread::spawn(move || parked_b.deliver(2, &input_key_event()));
        for _ in 0..2 {
            entered_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("both writers must pause after preparation and before taking the gate");
        }

        let accepted_at = Instant::now();
        let budget_deadline = accepted_at + MISSING_PROOF_ISOLATION_BUDGET;
        // Hold the old effect-commit gate so retirement reaches the socket
        // cleanup wait instead of closing the live producer socket first. The
        // writer under test is already past preparation, so this isolates the
        // real write-port decision from socket teardown.
        let commit_guard_a = gate_a.lock_effect_commit();
        let mut isolation_observed_at = None;
        let mut decision_a = None;
        let mut decision_b = None;
        let mut producer_input_after_release = None;
        let mut routes_removed = false;
        let mut third_available = false;
        let mut third_unchanged = false;
        thread::scope(|scope| {
            let retirement = scope.spawn(|| {
                retire_running_seats(
                    &mut supervisor,
                    &mut running,
                    &mut domains,
                    &mut retired,
                    [1u64, 2u64],
                    None,
                    accepted_at,
                    false,
                );
            });
            while Instant::now() < budget_deadline {
                if gate_a.force_sealed()
                    && gate_a.effect_latch_sealed()
                    && gate_b.force_sealed()
                    && gate_b.effect_latch_sealed()
                {
                    isolation_observed_at = Some(Instant::now());
                    break;
                }
                thread::sleep(Duration::from_millis(5));
            }
            while Instant::now() < budget_deadline + Duration::from_millis(50) {
                thread::sleep(Duration::from_millis(10));
            }
            routes_removed = [(1u64, generation_a), (2u64, generation_b)]
                .into_iter()
                .all(|(seat_id, generation)| {
                    let response = public_control_response(&public_socket, seat_id, generation);
                    format!("{response:?}").contains("unavailable")
                });
            let listed = public_control_response(&public_socket, 3, generation_c);
            third_available = !format!("{listed:?}").contains("unavailable");
            third_unchanged = !gate_c.force_sealed()
                && !gate_c.effect_latch_sealed()
                && !session_c.lock().expect("session c").is_closed()
                && {
                    let engine = engine_c.lock().expect("engine c");
                    engine.system().state() != SeatState::Quarantined
                        && !engine.system().lifecycle().effects_sealed()
                };
            {
                let (lock, cvar) = &*release;
                *lock.lock().expect("release lock") = true;
                cvar.notify_all();
            }
            decision_a = Some(delivery_a.join().expect("delivery a"));
            decision_b = Some(delivery_b.join().expect("delivery b"));
            producer_input_after_release =
                next_input_event(&producer_client, Duration::from_millis(250));
            drop(commit_guard_a);
            retirement.join().expect("retirement");
        });
        let observed_at = isolation_observed_at.expect(
            "both removed seats must publish an isolation verdict inside the shared budget",
        );
        assert!(observed_at <= budget_deadline);
        assert!(routes_removed, "both removed routes must be unavailable");
        assert!(
            third_available,
            "the third listed seat must remain available"
        );
        assert!(
            third_unchanged,
            "the third listed seat must remain unchanged"
        );
        assert!(
            producer_input_after_release.is_none(),
            "a seal that won the real write-port gate must not sendmsg"
        );
        assert!(
            trusted_b.lock().expect("trusted b").is_empty(),
            "a seal that won the real write-port gate must publish no trusted input"
        );
        assert!(matches!(
            decision_a.expect("delivery a result"),
            Some(RouteDecision::Routed(RouteTarget::DomainProducer { .. }))
        ));
        assert!(matches!(
            decision_b.expect("delivery b result"),
            Some(RouteDecision::Dropped(seatloom_core::DropReason::Sealed))
        ));

        assert_eq!(retired.len(), 2);
        for seat_id in [1u64, 2u64] {
            let seat = retired
                .iter()
                .find(|seat| seat.seat_id == seat_id)
                .expect("retired seat");
            assert!(seat.unavailable_at <= accepted_at + MISSING_PROOF_ISOLATION_BUDGET);
            assert!(seat.quarantined_at <= accepted_at + MISSING_PROOF_ISOLATION_BUDGET);
            assert!(
                seat.write_port_closed_at.is_some(),
                "seat {seat_id} must record the real write-port gate closed"
            );
            assert!(seat
                .write_port_closed_at
                .is_some_and(|at| at <= accepted_at + MISSING_PROOF_ISOLATION_BUDGET));
            assert!(seat.write_port_unknown_at.is_none());
        }
        let seat_b = retired
            .iter()
            .find(|seat| seat.seat_id == 2)
            .expect("retired seat b");
        assert!(seat_b.lock_free_isolation);
        assert!(seat_b.engine_quarantined_at.is_none());
        assert!(supervisor.seat(1).is_none());
        assert!(supervisor.seat(2).is_none());
        assert!(supervisor.seat(3).is_some());
        assert!(running.contains_key(&3));
        assert!(session_a.lock().expect("session a").is_closed());
        assert!(session_b.lock().expect("session b").is_closed());
        assert!(!session_c.lock().expect("session c").is_closed());
        supervisor.stop();
    }

    #[test]
    fn same_batch_retirement_records_unknown_write_port_and_late_old_work_without_reopen() {
        let dir = tempfile::tempdir().expect("tempdir");
        let public_socket = dir.path().join("public.sock");
        let (backend_a, _) = stub_backend();
        let runtime_a = start_runtime(dir.path(), 1, "seat-a", backend_a, false, false);
        let (backend_b, _) = stub_backend();
        let runtime_b = start_runtime(dir.path(), 2, "seat-b", backend_b, false, false);
        let (backend_c, _) = stub_backend();
        let runtime_c = start_runtime(dir.path(), 3, "seat-c", backend_c, false, false);

        let gate_a = runtime_a.gate().expect("seat a gate");
        let sink_a = runtime_a.input_sink();
        let generation_a = runtime_a.generation();
        let producer_client = connect_desktop_producer(&runtime_a);

        let engine_b = runtime_b.engine();
        let gate_b = runtime_b.gate().expect("seat b gate");
        let sink_b = runtime_b.input_sink();
        let trusted_b = runtime_b.trusted_input();
        let generation_b = runtime_b.generation();
        {
            let mut engine = engine_b.lock().expect("engine b");
            if engine.system().state() == SeatState::Checking {
                engine.display_manager_ready(true, true);
            }
            if engine.system().state() == SeatState::Greeter
                && engine.system().trusted_challenge().is_none()
            {
                let _ = engine.begin_authentication();
            }
            assert!(engine.system().trusted_challenge().is_some());
        }
        let engine_c = runtime_c.engine();
        let gate_c = runtime_c.gate().expect("seat c gate");
        let generation_c = runtime_c.generation();

        assert!(sink_a
            .deliver(1, &DeviceEvent::Added { device_id: 77 })
            .is_none());
        assert!(matches!(
            sink_a
                .deliver(1, &input_key_event())
                .expect("producer baseline"),
            RouteDecision::Routed(RouteTarget::DomainProducer { .. })
        ));
        assert!(next_input_event(&producer_client, Duration::from_secs(2)).is_some());
        assert!(sink_b
            .deliver(2, &DeviceEvent::Added { device_id: 77 })
            .is_none());
        assert!(matches!(
            sink_b
                .deliver(2, &input_key_event())
                .expect("trusted baseline"),
            RouteDecision::Routed(RouteTarget::TrustedChallenge { .. })
        ));
        assert_eq!(trusted_b.lock().expect("trusted b").len(), 1);
        trusted_b.lock().expect("trusted b").clear();

        let (_authority_a, session_a) = open_session("seat-a", &plan());
        let (_authority_b, session_b) = open_session("seat-b", &plan());
        let (_authority_c, session_c) = open_session("seat-c", &plan());
        let mut supervisor = SeatSupervisor::new(
            public_socket.clone(),
            nix::unistd::Uid::effective().as_raw(),
        );
        let mut running: BTreeMap<u64, RunningSeat> = BTreeMap::new();
        let mut seat_a = running_seat(&runtime_a, session_a.clone(), "gpu-a");
        seat_a.seat_id = 1;
        seat_a.system_seat = "seat-a".to_string();
        let mut seat_b = running_seat(&runtime_b, session_b.clone(), "gpu-b");
        seat_b.seat_id = 2;
        seat_b.system_seat = "seat-b".to_string();
        seat_b.seat_path = "/org/freedesktop/login1/seat/seat-b".to_string();
        let mut seat_c = running_seat(&runtime_c, session_c.clone(), "gpu-c");
        seat_c.seat_id = 3;
        seat_c.system_seat = "seat-c".to_string();
        seat_c.seat_path = "/org/freedesktop/login1/seat/seat-c".to_string();
        running.insert(1, seat_a);
        running.insert(2, seat_b);
        running.insert(3, seat_c);
        supervisor.add(runtime_a);
        supervisor.add(runtime_b);
        supervisor.add(runtime_c);
        supervisor.start_public_control().expect("public control");
        let mut domains: BTreeMap<String, BTreeSet<u64>> = BTreeMap::new();
        domains.insert("gpu-a".to_string(), BTreeSet::from([1u64]));
        domains.insert("gpu-b".to_string(), BTreeSet::from([2u64]));
        domains.insert("gpu-c".to_string(), BTreeSet::from([3u64]));
        let mut retired: Vec<RetiredSeat> = Vec::new();

        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let (entered_tx, entered_rx) = mpsc::channel();
        let install_after_check =
            |gate: &Arc<StartGate>,
             entered: mpsc::Sender<()>,
             release: Arc<(Mutex<bool>, Condvar)>| {
                gate.set_after_write_port_check(move || {
                    let _ = entered.send(());
                    let (lock, cvar) = &*release;
                    let mut released = lock.lock().expect("release lock");
                    while !*released {
                        released = cvar.wait(released).expect("release wait");
                    }
                });
            };
        install_after_check(&gate_a, entered_tx.clone(), release.clone());
        install_after_check(&gate_b, entered_tx, release.clone());
        let parked_a = sink_a.clone();
        let delivery_a = thread::spawn(move || parked_a.deliver(1, &input_key_event()));
        let parked_b = sink_b.clone();
        let delivery_b = thread::spawn(move || parked_b.deliver(2, &input_key_event()));
        for _ in 0..2 {
            entered_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("both writers must hold their real write-port gate after the check");
        }

        let accepted_at = Instant::now();
        let budget_deadline = accepted_at + MISSING_PROOF_ISOLATION_BUDGET;
        let mut isolation_observed_at = None;
        let mut decision_a = None;
        let mut decision_b = None;
        let mut routes_removed = false;
        let mut third_available = false;
        let mut third_unchanged = false;
        thread::scope(|scope| {
            let retirement = scope.spawn(|| {
                retire_running_seats(
                    &mut supervisor,
                    &mut running,
                    &mut domains,
                    &mut retired,
                    [1u64, 2u64],
                    None,
                    accepted_at,
                    false,
                );
            });
            while Instant::now() < budget_deadline {
                if gate_a.force_sealed()
                    && gate_a.effect_latch_sealed()
                    && gate_b.force_sealed()
                    && gate_b.effect_latch_sealed()
                {
                    isolation_observed_at = Some(Instant::now());
                    break;
                }
                thread::sleep(Duration::from_millis(5));
            }
            while Instant::now() < budget_deadline + Duration::from_millis(50) {
                thread::sleep(Duration::from_millis(10));
            }
            routes_removed = [(1u64, generation_a), (2u64, generation_b)]
                .into_iter()
                .all(|(seat_id, generation)| {
                    let response = public_control_response(&public_socket, seat_id, generation);
                    format!("{response:?}").contains("unavailable")
                });
            let listed = public_control_response(&public_socket, 3, generation_c);
            third_available = !format!("{listed:?}").contains("unavailable");
            third_unchanged = !gate_c.force_sealed()
                && !gate_c.effect_latch_sealed()
                && !session_c.lock().expect("session c").is_closed()
                && {
                    let engine = engine_c.lock().expect("engine c");
                    engine.system().state() != SeatState::Quarantined
                        && !engine.system().lifecycle().effects_sealed()
                };
            {
                let (lock, cvar) = &*release;
                *lock.lock().expect("release lock") = true;
                cvar.notify_all();
            }
            decision_a = Some(delivery_a.join().expect("delivery a"));
            decision_b = Some(delivery_b.join().expect("delivery b"));
            retirement.join().expect("retirement");
        });
        let observed_at = isolation_observed_at.expect(
            "both removed seats must publish an isolation verdict inside the shared budget",
        );
        assert!(observed_at <= budget_deadline);
        assert!(routes_removed, "both removed routes must be unavailable");
        assert!(
            third_available,
            "the third listed seat must remain available"
        );
        assert!(
            third_unchanged,
            "the third listed seat must remain unchanged"
        );
        assert!(
            next_input_event(&producer_client, Duration::from_secs(2)).is_some(),
            "the already-entered old producer write must settle once after release"
        );
        assert!(
            next_input_event(&producer_client, Duration::from_millis(200)).is_none(),
            "only the already-entered old write may settle; no new write may follow"
        );
        assert_eq!(
            trusted_b.lock().expect("trusted b").len(),
            1,
            "the already-entered trusted commit must settle once as old work"
        );
        trusted_b.lock().expect("trusted b").clear();
        assert!(matches!(
            decision_a.expect("delivery a result"),
            Some(RouteDecision::Routed(RouteTarget::DomainProducer { .. }))
        ));
        assert!(matches!(
            decision_b.expect("delivery b result"),
            Some(RouteDecision::Routed(RouteTarget::TrustedChallenge { .. }))
        ));
        assert!(gate_a.effect_latch_sealed());
        assert!(gate_b.effect_latch_sealed());
        assert!(matches!(
            sink_a.deliver(1, &input_key_event()),
            Some(RouteDecision::Dropped(seatloom_core::DropReason::Sealed))
        ));
        assert!(matches!(
            sink_b.deliver(2, &input_key_event()),
            Some(RouteDecision::Dropped(seatloom_core::DropReason::Sealed))
        ));
        assert!(trusted_b.lock().expect("trusted b").is_empty());

        assert_eq!(retired.len(), 2);
        for seat_id in [1u64, 2u64] {
            let seat = retired
                .iter()
                .find(|seat| seat.seat_id == seat_id)
                .expect("retired seat");
            assert!(seat.unavailable_at <= accepted_at + MISSING_PROOF_ISOLATION_BUDGET);
            assert!(seat.quarantined_at <= accepted_at + MISSING_PROOF_ISOLATION_BUDGET);
            assert!(
                seat.write_port_unknown_at.is_some(),
                "seat {seat_id} must record an occupied write port as unknown"
            );
            assert!(seat
                .write_port_unknown_at
                .is_some_and(|at| at <= accepted_at + MISSING_PROOF_ISOLATION_BUDGET));
            assert!(seat.write_port_closed_at.is_none());
            assert!(
                seat.quarantined,
                "seat {seat_id} with an unknown write port must be quarantined"
            );
        }
        let seat_b = retired
            .iter()
            .find(|seat| seat.seat_id == 2)
            .expect("retired seat b");
        assert!(seat_b.lock_free_isolation);
        assert!(seat_b.engine_quarantined_at.is_none());
        assert!(supervisor.seat(1).is_none());
        assert!(supervisor.seat(2).is_none());
        assert!(supervisor.seat(3).is_some());
        assert!(running.contains_key(&3));
        assert!(session_a.lock().expect("session a").is_closed());
        assert!(session_b.lock().expect("session b").is_closed());
        assert!(!session_c.lock().expect("session c").is_closed());
        supervisor.stop();
    }

    #[test]
    fn retirement_with_unsettled_obligations_keeps_the_trusted_record() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (backend, _) = stub_backend();
        let runtime = start_runtime(dir.path(), 1, "seat-a", backend, false, false);
        let (_authority, session) = open_session("seat-a", &plan());
        let mut supervisor = SeatSupervisor::new(
            dir.path().join("control.sock"),
            nix::unistd::Uid::effective().as_raw(),
        );
        let mut running: BTreeMap<u64, RunningSeat> = BTreeMap::new();
        let mut seat = running_seat(&runtime, session.clone(), "gpu-0");
        seat.trusted_record = Some(supervised_record(
            "seatloom-session-anchor@seat-a.service",
            1,
            1,
            2,
            2,
        ));
        running.insert(1u64, seat);
        supervisor.add(runtime);
        let mut domains: BTreeMap<String, BTreeSet<u64>> = BTreeMap::new();
        domains.insert("gpu-0".to_string(), BTreeSet::from([1u64]));
        let mut retired: Vec<RetiredSeat> = Vec::new();
        retire_running_seats(
            &mut supervisor,
            &mut running,
            &mut domains,
            &mut retired,
            [1u64],
            None,
            Instant::now(),
            false,
        );
        assert_eq!(retired.len(), 1);
        assert!(
            retired[0].trusted_record.is_some(),
            "an unproven ledger settlement must retain the record for isolation"
        );
        assert!(session.lock().expect("session").is_closed());
    }

    #[test]
    fn retirement_reports_lock_free_isolation_when_engine_lock_is_held() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (backend, _) = stub_backend();
        let runtime = start_runtime(dir.path(), 1, "seat-a", backend, false, false);
        let (_authority, session) = open_session("seat-a", &plan());
        let mut supervisor = SeatSupervisor::new(
            dir.path().join("control.sock"),
            nix::unistd::Uid::effective().as_raw(),
        );
        let mut running: BTreeMap<u64, RunningSeat> = BTreeMap::new();
        let mut seat = running_seat(&runtime, session.clone(), "gpu-0");
        seat.trusted_record = Some(supervised_record(
            "seatloom-session-anchor@seat\\x2da.service",
            1,
            1,
            2,
            2,
        ));
        running.insert(1u64, seat);
        let gate = runtime.gate().expect("seat gate");
        supervisor.add(runtime);
        let engine = running.get(&1).expect("running seat").engine.clone();
        let mut domains: BTreeMap<String, BTreeSet<u64>> = BTreeMap::new();
        domains.insert("gpu-0".to_string(), BTreeSet::from([1u64]));
        let mut retired: Vec<RetiredSeat> = Vec::new();
        let guard = engine.lock().expect("hold engine lock across retirement");
        let accepted_at = Instant::now();
        retire_running_seats(
            &mut supervisor,
            &mut running,
            &mut domains,
            &mut retired,
            [1u64],
            None,
            accepted_at,
            false,
        );
        drop(guard);
        let seat = retired.first().expect("retired seat ledger");
        assert!(
            seat.unavailable_at >= accepted_at
                && seat.unavailable_at <= accepted_at + MISSING_PROOF_ISOLATION_BUDGET
        );
        assert!(
            seat.quarantined_at <= accepted_at + MISSING_PROOF_ISOLATION_BUDGET,
            "the isolation verdict must be observable inside the 500 ms budget"
        );
        assert!(seat.lock_free_isolation);
        assert!(seat.engine_quarantined_at.is_none());
        assert!(
            gate.effect_latch_sealed(),
            "the lock-free effect latch must be the observable isolation verdict"
        );
        assert!(!seat.scanout_stopped);
        assert!(seat.trusted_record.is_some());
        assert!(session.lock().expect("session").is_closed());
    }

    #[test]
    fn retired_unsettled_domain_keeps_later_candidates_quarantined() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (backend, _) = stub_backend();
        let runtime = start_runtime(dir.path(), 1, "seat-a", backend, false, false);
        let (_authority, session) = open_session("seat-a", &plan());
        let config = test_config();
        let outputs = [OutputConfig::standard("primary", 640, 480)];
        let registry = Arc::new(Mutex::new(StartupRegistry::new(
            None,
            Duration::from_secs(5),
        )));
        let clock = Arc::new(SystemClock);
        let context = runtime_context(&config, &outputs, &registry, &clock);
        let now = Instant::now();
        let retired = vec![RetiredSeat {
            seat_id: 1,
            system_seat: "seat-a".to_string(),
            seat_path: SEAT_PATH.to_string(),
            domain: "gpu-shared".to_string(),
            quarantined: true,
            accepted_at: now,
            unavailable_at: now,
            quarantined_at: now,
            engine_quarantined_at: Some(now),
            lock_free_isolation: false,
            write_port_closed_at: Some(now),
            write_port_unknown_at: None,
            scanout_stopped: false,
            engine: runtime.engine(),
            session,
            anchor: None,
            trusted_record: Some(supervised_record(
                "seatloom-session-anchor@seat\\x2da.service",
                1,
                1,
                2,
                2,
            )),
        }];
        let mut running: BTreeMap<u64, RunningSeat> = BTreeMap::new();
        let shared = candidate_shared_domains(&context, 3, "gpu-shared", &running, &retired);
        assert!(
            shared.contains(&3),
            "a candidate reusing an unsettled retired domain must be isolated"
        );
        let independent =
            candidate_shared_domains(&context, 3, "gpu-independent", &running, &retired);
        assert!(
            independent.is_empty(),
            "an independently proven domain is unaffected by the unsettled ledger"
        );
        let (backend_b, _) = stub_backend();
        let runtime_b = start_runtime(dir.path(), 2, "seat-b", backend_b, false, false);
        let (_authority_b, session_b) = open_session("seat-b", &plan());
        let mut seat_b = running_seat(&runtime_b, session_b, "gpu-shared");
        seat_b.seat_id = 2;
        running.insert(2, seat_b);
        let shared = candidate_shared_domains(&context, 3, "gpu-shared", &running, &retired);
        assert!(shared.contains(&2) && shared.contains(&3));
    }

    #[test]
    fn retired_unknown_write_port_keeps_later_candidates_quarantined() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (backend, _) = stub_backend();
        let runtime = start_runtime(dir.path(), 1, "seat-a", backend, false, false);
        let (_authority, session) = open_session("seat-a", &plan());
        let config = test_config();
        let outputs = [OutputConfig::standard("primary", 640, 480)];
        let registry = Arc::new(Mutex::new(StartupRegistry::new(
            None,
            Duration::from_secs(5),
        )));
        let clock = Arc::new(SystemClock);
        let context = runtime_context(&config, &outputs, &registry, &clock);
        let now = Instant::now();
        let retired = vec![RetiredSeat {
            seat_id: 1,
            system_seat: "seat-a".to_string(),
            seat_path: SEAT_PATH.to_string(),
            domain: "gpu-shared".to_string(),
            quarantined: false,
            accepted_at: now,
            unavailable_at: now,
            quarantined_at: now,
            engine_quarantined_at: None,
            lock_free_isolation: true,
            write_port_closed_at: None,
            write_port_unknown_at: Some(now),
            scanout_stopped: false,
            engine: runtime.engine(),
            session,
            anchor: None,
            trusted_record: None,
        }];
        let shared =
            candidate_shared_domains(&context, 3, "gpu-shared", &BTreeMap::new(), &retired);
        assert!(
            shared.contains(&3),
            "an unknown in-flight write port is unsettled, not a closed old ledger"
        );
        let independent =
            candidate_shared_domains(&context, 3, "gpu-independent", &BTreeMap::new(), &retired);
        assert!(independent.is_empty());
    }

    #[test]
    fn retired_store_error_keeps_later_candidates_quarantined() {
        let (dir, store) = test_store();
        let (backend, _) = stub_backend();
        let runtime = start_runtime(dir.path(), 1, "seat-a", backend, false, false);
        let (_authority, session) = open_session("seat-a", &plan());
        let config = test_config();
        let outputs = [OutputConfig::standard("primary", 640, 480)];
        let registry = Arc::new(Mutex::new(StartupRegistry::new(
            None,
            Duration::from_secs(5),
        )));
        let clock = Arc::new(SystemClock);
        let mut context = runtime_context(&config, &outputs, &registry, &clock);
        context.store = Some(&store);
        let unit_instance = "seatloom-session-anchor@seat\\x2da.service";
        let record = supervised_record(unit_instance, 1, 1, 2, 2);
        store.commit_and_read_back(&record).expect("commit record");
        let path = store.directory().join(format!("{unit_instance}.record"));
        std::fs::write(&path, b"corrupt record payload").expect("corrupt record");
        assert!(
            store.read(unit_instance).is_err(),
            "the corrupted record must be missing evidence"
        );
        let now = Instant::now();
        let retired = vec![RetiredSeat {
            seat_id: 1,
            system_seat: "seat-a".to_string(),
            seat_path: SEAT_PATH.to_string(),
            domain: "gpu-shared".to_string(),
            quarantined: false,
            accepted_at: now,
            unavailable_at: now,
            quarantined_at: now,
            engine_quarantined_at: Some(now),
            lock_free_isolation: false,
            write_port_closed_at: Some(now),
            write_port_unknown_at: None,
            scanout_stopped: false,
            engine: runtime.engine(),
            session,
            anchor: None,
            trusted_record: Some(record),
        }];
        let shared =
            candidate_shared_domains(&context, 3, "gpu-shared", &BTreeMap::new(), &retired);
        assert!(
            shared.contains(&3),
            "a store read error is missing evidence, not a clean ledger"
        );
    }

    #[test]
    fn lifecycle_watcher_bridges_only_seat_signals() {
        let (lifecycle_tx, lifecycle_rx) = mpsc::channel::<SeatLifecycleEvent>();

        bridge_lifecycle_event(
            LogindEvent::SeatNew {
                sender: Some(":1.7".to_string()),
                manager_path: "/org/freedesktop/login1".to_string(),
                seat_path: "/org/freedesktop/login1/seat/seat-b".to_string(),
                seat_name: "seat-b".to_string(),
            },
            &lifecycle_tx,
        );
        assert_eq!(
            lifecycle_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("SeatNew bridged"),
            SeatLifecycleEvent::SeatNew {
                sender: Some(":1.7".to_string()),
                manager_path: "/org/freedesktop/login1".to_string(),
                seat_path: "/org/freedesktop/login1/seat/seat-b".to_string(),
                seat_name: "seat-b".to_string(),
            }
        );

        bridge_lifecycle_event(
            LogindEvent::SeatRemoved {
                sender: Some(":1.99".to_string()),
                manager_path: "/org/freedesktop/login1".to_string(),
                seat_path: SEAT_PATH.to_string(),
                seat_name: "seat-a".to_string(),
            },
            &lifecycle_tx,
        );
        assert_eq!(
            lifecycle_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("SeatRemoved bridged"),
            SeatLifecycleEvent::SeatRemoved {
                sender: Some(":1.99".to_string()),
                manager_path: "/org/freedesktop/login1".to_string(),
                seat_path: SEAT_PATH.to_string(),
                seat_name: "seat-a".to_string(),
            }
        );

        // Authorization happens in the authority-bound receiver, so the
        // bridge must not invent or filter lifecycle signals.
        bridge_lifecycle_event(
            LogindEvent::OwnerChanged {
                new_owner: Some(":1.7".to_string()),
                old_owner: None,
            },
            &lifecycle_tx,
        );
        assert!(lifecycle_rx
            .recv_timeout(Duration::from_millis(80))
            .is_err());
    }

    #[test]
    fn lifecycle_watcher_survives_with_no_connected_seats() {
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, _rx) = mpsc::channel();
        let watcher = spawn_lifecycle_watcher(
            Some("unix:path=/nonexistent/seatloom-lifecycle-watcher.sock".to_string()),
            Duration::from_millis(50),
            tx,
            stop.clone(),
        );
        thread::sleep(Duration::from_millis(150));
        assert!(
            !watcher.is_finished(),
            "the authority-bound lifecycle watcher must keep retrying even with zero proven Seats"
        );
        stop.store(true, Ordering::SeqCst);
        watcher.join().expect("watcher stops cleanly");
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
        // Spawned test processes run as the test's effective UID; production
        // starts the unit as the configured service UID.
        config.service_uid = nix::unistd::Uid::effective().as_raw();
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
                {"logical_seat": "left", "system_seat": "seat-a", "card": "/dev/dri/card0"}
            ]
        });
        std::fs::write(&path, body.to_string()).expect("write config");
        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o400))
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
                account_fact: None,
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
    fn stale_rescue_proof_cannot_reach_start_unit_and_clean_proof_starts_once() {
        let (dir, store) = test_store();
        let _ = dir;
        let config = test_config();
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
        let proof = crate::rescue::EmptyInitialStateProof {
            version: 3,
            nonce: "0123456789abcdef0123456789abcdef".to_string(),
            boot_id: crate::anchor::read_kernel_boot_id().expect("boot id"),
            unit_instance: target_unit.clone(),
            template_unit: template_unit.clone(),
            logical_seat: config.seats[0].logical_seat.clone(),
            system_seat: config.seats[0].system_seat.clone(),
            service_uid: config.service_uid,
            config_generation: config.generation.clone(),
            card: config.seats[0].card.clone(),
            card_rdev: 1,
            systemd_owner: ":1.10".to_string(),
            logind_owner: ":1.42".to_string(),
            logind_bus_id: "bus-1".to_string(),
            control_request_absent: true,
            device_shares_settled: true,
            copies_settled: true,
            scanout_stopped: true,
            readback: "clean rescue readback".to_string(),
        };
        let rescue_evidence = InitialStateEvidence {
            live_units: Vec::new(),
            start_job_quiescent: true,
            old_session: SessionLookup::Missing,
            control_request_absent: None,
            device_shares_settled: false,
            copies_settled: false,
            scanout: ScanoutSettlement::Unproven,
            rescue: Some(proof.clone()),
        };
        let stale = InitialStateEvidence {
            live_units: vec![crate::anchor::LiveUnitInstance {
                unit: target_unit.clone(),
                invocation_id: Some("inv-stale".to_string()),
                main_pid: Some(1),
                main_pid_start_time: Some(1),
                active: true,
                job_pending: false,
            }],
            ..rescue_evidence.clone()
        };
        let error = start_supervised_unit_anchor(
            &config,
            Path::new("/etc/seatloom/deployment.json"),
            &manager,
            Some(&store),
            Some("unix:path=/nonexistent/seatloom-rescue-test.sock"),
            &registry,
            &config.seats[0],
            1,
            1,
            1,
            ":1.42",
            "bus-1",
            &|_, _, _, _, _| SessionLookup::Missing,
            &|| stale.clone(),
        )
        .err()
        .expect("stale current facts must keep the seat isolated");
        assert!(error.contains("empty initial state is not independently proven"));
        assert!(
            systemd.starts().is_empty(),
            "a stale rescue proof must make zero StartUnit calls"
        );

        systemd.push_start(Err(StartUnitError::Rejected("masked".to_string())));
        let clean_error = start_supervised_unit_anchor(
            &config,
            Path::new("/etc/seatloom/deployment.json"),
            &manager,
            Some(&store),
            Some("unix:path=/nonexistent/seatloom-rescue-test.sock"),
            &registry,
            &config.seats[0],
            1,
            1,
            1,
            ":1.42",
            "bus-1",
            &|_, _, _, _, _| SessionLookup::Missing,
            &|| rescue_evidence.clone(),
        )
        .err()
        .expect("rejected StartUnit returns an error after the one allowed attempt");
        assert!(clean_error.contains("rejected"), "{clean_error}");
        assert_eq!(systemd.starts(), vec![target_unit]);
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

    #[test]
    fn failed_session_teardown_waits_for_session_and_user_manager() {
        let mut session_polls = 0;
        let mut manager_polls = 0;
        let mut manager_units = Vec::new();
        let settled = wait_for_failed_session_teardown(
            "c24",
            942,
            Duration::from_secs(1),
            Duration::from_millis(1),
            |session_id| {
                assert_eq!(session_id, "c24");
                session_polls += 1;
                session_polls < 3
            },
            || false,
            |unit| {
                manager_units.push(unit.to_string());
                manager_polls += 1;
                manager_polls < 3
            },
        );
        assert!(settled);
        assert_eq!(session_polls, 3);
        assert_eq!(manager_polls, 3);
        assert!(manager_units.iter().all(|unit| unit == "user@942.service"));
    }

    #[test]
    fn failed_session_teardown_skips_user_manager_when_another_session_remains() {
        let mut manager_queried = false;
        let settled = wait_for_failed_session_teardown(
            "c24",
            942,
            Duration::from_secs(1),
            Duration::from_millis(1),
            |_| false,
            || true,
            |_| {
                manager_queried = true;
                true
            },
        );
        assert!(!settled);
        assert!(!manager_queried);
    }

    #[test]
    fn failed_session_teardown_times_out_when_session_never_closes() {
        let mut manager_queried = false;
        let settled = wait_for_failed_session_teardown(
            "c24",
            942,
            Duration::from_millis(20),
            Duration::from_millis(2),
            |_| true,
            || false,
            |_| {
                manager_queried = true;
                false
            },
        );
        assert!(!settled);
        assert!(!manager_queried);
    }

    #[test]
    fn failed_session_teardown_gives_user_manager_only_the_remaining_budget() {
        let timeout = Duration::from_millis(300);
        let session_wait = Duration::from_millis(200);
        let started = Instant::now();
        let mut session_gone_at = None;
        let mut manager_first_poll = None;
        let mut manager_last_poll = None;
        let settled = wait_for_failed_session_teardown(
            "c24",
            942,
            timeout,
            Duration::from_millis(2),
            |_| {
                let still_present = started.elapsed() < session_wait;
                if !still_present {
                    session_gone_at = Some(Instant::now());
                }
                still_present
            },
            || false,
            |_| {
                let now = Instant::now();
                manager_first_poll.get_or_insert(now);
                manager_last_poll = Some(now);
                true
            },
        );
        assert!(!settled);
        let session_gone_at =
            session_gone_at.expect("session phase must finish before the deadline");
        let manager_first_poll = manager_first_poll.expect("manager phase must be entered");
        let manager_last_poll = manager_last_poll.expect("manager phase must poll");
        assert!(manager_first_poll >= session_gone_at);
        let manager_window = manager_last_poll.duration_since(session_gone_at);
        let remaining = timeout.saturating_sub(session_wait);
        assert!(
            manager_window >= remaining / 2,
            "manager phase should use the remaining budget: {manager_window:?}"
        );
        assert!(
            manager_window < remaining + remaining / 2,
            "manager phase must not get a fresh full budget: {manager_window:?}"
        );
    }

    #[test]
    fn managed_ready_file_reports_only_proven_input_and_greeter() {
        assert_eq!(
            managed_ready_file_content(1, false, false),
            "ready\ninput=disabled\ngreeter=unavailable\nseats=1\nmanaged-sessions=proven\n"
        );
        assert_eq!(
            managed_ready_file_content(2, true, false),
            "ready\ninput=enabled\ngreeter=unavailable\nseats=2\nmanaged-sessions=proven\n"
        );
        assert_eq!(
            managed_ready_file_content(2, true, true),
            "ready\ninput=enabled\ngreeter=ready\nseats=2\nmanaged-sessions=proven\n"
        );
    }

    #[test]
    fn managed_ready_file_refreshes_only_when_live_state_changes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("ready");
        let mut last = None;
        publish_managed_ready_snapshot(Some(&path), &mut last, 1, false, false);
        assert_eq!(
            std::fs::read_to_string(&path).expect("ready file"),
            "ready\ninput=disabled\ngreeter=unavailable\nseats=1\nmanaged-sessions=proven\n"
        );
        std::fs::write(&path, "sentinel\n").expect("overwrite sentinel");
        publish_managed_ready_snapshot(Some(&path), &mut last, 1, false, false);
        assert_eq!(
            std::fs::read_to_string(&path).expect("ready file"),
            "sentinel\n",
            "an unchanged snapshot must not rewrite the ready file"
        );
        publish_managed_ready_snapshot(Some(&path), &mut last, 1, true, true);
        assert_eq!(
            std::fs::read_to_string(&path).expect("ready file"),
            "ready\ninput=enabled\ngreeter=ready\nseats=1\nmanaged-sessions=proven\n"
        );
    }

    #[test]
    fn managed_ready_file_retries_after_first_write_fails() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("not-yet-created").join("ready");
        let mut last = None;
        publish_managed_ready_snapshot(Some(&path), &mut last, 1, true, true);
        assert_eq!(
            last, None,
            "a failed write must not cache the snapshot as published"
        );

        std::fs::create_dir(dir.path().join("not-yet-created")).expect("create parent");
        publish_managed_ready_snapshot(Some(&path), &mut last, 1, true, true);
        assert_eq!(
            std::fs::read_to_string(&path).expect("ready file"),
            "ready\ninput=enabled\ngreeter=ready\nseats=1\nmanaged-sessions=proven\n"
        );
    }

    #[test]
    fn managed_ready_file_keeps_previous_snapshot_when_refresh_write_fails() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("ready");
        let mut last = None;
        publish_managed_ready_snapshot(Some(&path), &mut last, 1, false, false);
        let previous = last.clone().expect("first snapshot published");

        std::fs::remove_file(&path).expect("remove ready file");
        std::fs::create_dir(&path).expect("directory blocks the refresh write");
        publish_managed_ready_snapshot(Some(&path), &mut last, 1, true, true);
        assert_eq!(
            last.as_deref(),
            Some(previous.as_str()),
            "a failed refresh must keep the previous snapshot so it retries"
        );

        std::fs::remove_dir(&path).expect("unblock the ready path");
        publish_managed_ready_snapshot(Some(&path), &mut last, 1, true, true);
        assert_eq!(
            std::fs::read_to_string(&path).expect("ready file"),
            "ready\ninput=enabled\ngreeter=ready\nseats=1\nmanaged-sessions=proven\n"
        );
    }

    fn ready_runtime(dir: &Path, input_available: bool) -> SeatRuntime {
        let uid = nix::unistd::Uid::effective().as_raw();
        let (backend, _) = stub_backend();
        SeatRuntime::start(
            SeatSpec {
                seat_id: 1,
                name: "seat-a".to_string(),
            },
            SeatConfig {
                seat_id: 1,
                outputs: vec![OutputConfig::standard("primary", 640, 480)],
            },
            vec![DisplayOutput {
                output_id: 1,
                width: 640,
                height: 480,
            }],
            backend,
            dir.join("producer.sock"),
            dir.join("control.sock"),
            uid,
            true,
            Some((
                DisplayManagerConfig {
                    host_label: "testhost".to_string(),
                    seat_name: "seat-a".to_string(),
                    pam_service: "seatloom".to_string(),
                    session_command: None,
                    session_args: Vec::new(),
                    input_available,
                    rescue_available: false,
                    osk_available: false,
                    preparation_timeout: Duration::from_secs(5),
                    auth_timeout: Duration::from_secs(5),
                    login_accept_timeout: Duration::from_secs(5),
                    config_generation: "test".to_string(),
                },
                None,
                None,
                false,
                None,
            )),
            false,
            None,
            None,
            None,
            None,
        )
        .expect("seat runtime")
    }

    #[test]
    fn managed_ready_snapshot_requires_live_input_before_greeter_ready() {
        let uid = nix::unistd::Uid::effective().as_raw();
        let session = session_fixture("c1", "seat-a", SEAT_PATH, uid);
        let authority = FakeLogind::new(":1.7", session, SEAT_PATH);
        authority.set_device_path(1, 5, "/dev/zero");
        let anchor = accepted_anchor("c1", "seat-a", uid);
        let session = Arc::new(Mutex::new(
            ManagedSeatSession::open(Arc::new(authority), &anchor, &plan()).expect("session"),
        ));

        let unavailable_dir = tempfile::tempdir().expect("tempdir");
        let unavailable = ready_runtime(unavailable_dir.path(), false);
        assert_eq!(
            unavailable.greeter_phase(),
            Some(seatloom_core::GreeterPhase::Unavailable)
        );
        let running = BTreeMap::from([(1, running_seat(&unavailable, session.clone(), "domain"))]);
        let mut supervisor = SeatSupervisor::new(PathBuf::from("/tmp/seatloom-control.sock"), uid);
        supervisor.add(unavailable);
        assert_eq!(
            managed_ready_snapshot(&supervisor, &running),
            (1, false, false)
        );

        let ready_without_input_dir = tempfile::tempdir().expect("tempdir");
        let ready_without_input = ready_runtime(ready_without_input_dir.path(), true);
        assert_eq!(
            ready_without_input.greeter_phase(),
            Some(seatloom_core::GreeterPhase::Ready)
        );
        let ready_without_input_running = BTreeMap::from([(
            1,
            running_seat(&ready_without_input, session.clone(), "domain"),
        )]);
        let mut ready_without_input_supervisor =
            SeatSupervisor::new(PathBuf::from("/tmp/seatloom-ready-no-input.sock"), uid);
        ready_without_input_supervisor.add(ready_without_input);
        assert_eq!(
            managed_ready_snapshot(
                &ready_without_input_supervisor,
                &ready_without_input_running
            ),
            (1, false, false),
            "a presented Greeter must not be reported ready before input is proven"
        );

        session
            .lock()
            .expect("session")
            .take_input_device(Path::new("/dev/zero"))
            .expect("take input share");
        assert_eq!(
            managed_ready_snapshot(&supervisor, &running),
            (1, true, false)
        );

        let ready_dir = tempfile::tempdir().expect("tempdir");
        let ready = ready_runtime(ready_dir.path(), true);
        assert_eq!(
            ready.greeter_phase(),
            Some(seatloom_core::GreeterPhase::Ready)
        );
        let ready_running = BTreeMap::from([(1, running_seat(&ready, session.clone(), "domain"))]);
        let mut ready_supervisor =
            SeatSupervisor::new(PathBuf::from("/tmp/seatloom-ready-control.sock"), uid);
        ready_supervisor.add(ready);
        assert_eq!(
            managed_ready_snapshot(&ready_supervisor, &ready_running),
            (1, true, true)
        );
    }
}
