//! One daemon, many logical Seats.
//!
//! A [`SeatRuntime`] owns exactly one Engine, DisplayManager, backend, command
//! queue, trusted-input queue and zero or more worker threads. The supervisor
//! only maps Seat ids to runtimes and routes control requests; it never shares
//! an Engine lock between Seats. This keeps C-86's per-Seat View/challenge and
//! C-87's per-Seat transitions independent while C-85's single `seatloomd`
//! still owns the process.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use seatloom_core::credential::CredentialSigner;
use seatloom_core::{
    Authenticator, Engine, EngineConfig, PresentationBackend, SeatConfig, SessionLauncher,
    SystemClock,
};

use crate::control::{self, ControlResponse, SeatRecord};
use crate::display_manager::{
    DisplayCommandQueue, DisplayManager, DisplayManagerConfig, DisplayOutput,
};
use crate::proc::ProcVerifier;
use crate::server::{self, DaemonConfig, DaemonHandle, TrustedInputQueue};

use crate::vt::VtProof;

pub struct SeatFlags {
    quarantined: AtomicBool,
    vt_proof: Option<Arc<VtProof>>,
}

type SeatRoutes =
    Arc<Mutex<BTreeMap<u64, (Arc<Mutex<Engine>>, Arc<DaemonHandle>, Arc<SeatFlags>)>>>;

const GLOBAL_OPS: &[&str] = &["support_info", "enable_tier", "trace_dump"];

/// Real underlying device identity for shared-card detection. `rdev` catches
/// aliases, symlinks and different node paths that resolve to the same DRM
/// device; canonical path is the fallback when metadata is unavailable.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct DeviceIdentity {
    key: String,
}

impl DeviceIdentity {
    pub fn key(&self) -> &str {
        &self.key
    }
}

pub fn device_identity(path: &Path) -> DeviceIdentity {
    let canonical = std::fs::canonicalize(path)
        .unwrap_or_else(|_| path.to_path_buf())
        .to_string_lossy()
        .into_owned();
    let rdev = std::fs::metadata(path).ok().map(|meta| {
        use std::os::unix::fs::MetadataExt;
        meta.rdev()
    });
    DeviceIdentity {
        key: match rdev {
            Some(rdev) => format!("rdev:{rdev}"),
            None => format!("path:{canonical}"),
        },
    }
}
/// One discovered or deployment-listed Seat. The id is opaque to control
/// clients; the name is only used to open the device authority.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeatSpec {
    pub seat_id: u64,
    pub name: String,
}

/// Display manager inputs for one Seat: config, authenticator, launcher and
/// whether the runtime should own its polling thread.
pub type SeatDisplayDeps = (
    DisplayManagerConfig,
    Option<Arc<dyn Authenticator>>,
    Option<Arc<dyn SessionLauncher>>,
    bool,
);

pub struct SeatRuntime {
    spec: SeatSpec,
    engine: Arc<Mutex<Engine>>,
    handle: Arc<DaemonHandle>,
    commands: DisplayCommandQueue,
    trusted: TrustedInputQueue,
    display: Option<Arc<Mutex<DisplayManager>>>,
    gate: Option<Arc<crate::starter::StartGate>>,
    display_thread: Option<JoinHandle<()>>,
    shutdown: Arc<AtomicBool>,
    flags: Arc<SeatFlags>,
    device_card: Option<String>,
}

impl SeatRuntime {
    /// Build one Seat runtime: its own Engine, endpoints, View and optional
    /// display poll thread. `quarantined` is used for the C-89 shared-DRM-card
    /// policy: the Seat object still exists for bookkeeping, but it never
    /// commits, routes ordinary input or claims scanout stop evidence.
    #[allow(clippy::too_many_arguments)]
    pub fn start(
        spec: SeatSpec,
        seat: SeatConfig,
        display_outputs: Vec<DisplayOutput>,
        backend: Box<dyn PresentationBackend>,
        producer_socket: PathBuf,
        control_socket: PathBuf,
        authority_uid: u32,
        managed_display: bool,
        display: Option<SeatDisplayDeps>,
        quarantined: bool,
        vt_proof: Option<Arc<VtProof>>,
        device_card: Option<String>,
    ) -> io::Result<Self> {
        let engine = Engine::new(
            EngineConfig::new(seat.clone()),
            Arc::new(SystemClock),
            Arc::new(ProcVerifier),
            CredentialSigner::random(1),
            backend,
        )
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?;
        let mut engine = engine;
        if quarantined {
            engine.seal_effects();
            engine.system_mut().quarantine();
            for output_id in engine.output_ids() {
                engine.quarantine_output(
                    output_id,
                    seatloom_core::QuarantineReason::StopScanUnproven,
                );
            }
        }
        let handle = server::start_with_engine_producer_only(
            DaemonConfig {
                producer_socket,
                control_socket,
                seat,
                authority_uid,
            },
            engine,
            managed_display,
            vt_proof.clone(),
        )?;
        let engine = handle.engine();
        let commands = handle.display_commands();
        let trusted = handle.trusted_input_handle();
        let mut display_manager = None;
        let mut gate = None;
        let mut display_thread = None;
        let shutdown = Arc::new(AtomicBool::new(false));
        if let Some((config, auth, launcher, auto_poll)) = display {
            let manager = DisplayManager::new(
                engine.clone(),
                display_outputs,
                config,
                auth,
                launcher,
                trusted.clone(),
                Some(commands.clone()),
            );
            gate = Some(manager.gate());
            if !quarantined {
                let mut manager = manager;
                manager
                    .start()
                    .map_err(|err| io::Error::other(err.to_string()))?;
                let manager = Arc::new(Mutex::new(manager));
                if auto_poll {
                    let worker = manager.clone();
                    let worker_shutdown = shutdown.clone();
                    display_thread = Some(
                        thread::Builder::new()
                            .name(format!("seatloom-display-{}", spec.seat_id))
                            .spawn(move || {
                                while !worker_shutdown.load(Ordering::SeqCst) {
                                    worker.lock().expect("display manager").poll();
                                    thread::sleep(Duration::from_millis(50));
                                }
                            })?,
                    );
                }
                display_manager = Some(manager);
            } else {
                display_manager = Some(Arc::new(Mutex::new(manager)));
            }
        }
        Ok(SeatRuntime {
            spec,
            engine,
            handle: Arc::new(handle),
            commands,
            trusted,
            display: display_manager,
            gate,
            display_thread,
            shutdown,
            flags: Arc::new(SeatFlags {
                quarantined: AtomicBool::new(quarantined),
                vt_proof,
            }),
            device_card,
        })
    }

    pub fn spec(&self) -> &SeatSpec {
        &self.spec
    }

    pub fn seat_id(&self) -> u64 {
        self.spec.seat_id
    }

    pub fn name(&self) -> &str {
        &self.spec.name
    }

    pub fn generation(&self) -> u32 {
        self.engine
            .lock()
            .expect("engine lock")
            .system()
            .lifecycle()
            .seat_generation()
    }

    pub fn state(&self) -> seatloom_core::SeatState {
        self.engine.lock().expect("engine lock").system().state()
    }

    pub fn engine(&self) -> Arc<Mutex<Engine>> {
        self.engine.clone()
    }

    pub fn commands(&self) -> DisplayCommandQueue {
        self.commands.clone()
    }

    pub fn trusted_input(&self) -> TrustedInputQueue {
        self.trusted.clone()
    }

    pub fn display(&self) -> Option<Arc<Mutex<DisplayManager>>> {
        self.display.clone()
    }

    pub fn gate(&self) -> Option<Arc<crate::starter::StartGate>> {
        self.gate.clone()
    }

    pub fn producer_path(&self) -> &Path {
        self.handle.producer_path()
    }

    pub fn is_quarantined(&self) -> bool {
        self.flags.quarantined.load(Ordering::SeqCst)
    }

    pub fn is_vt_proven(&self) -> bool {
        !self.flags.quarantined.load(Ordering::SeqCst)
            && self
                .flags
                .vt_proof
                .as_ref()
                .is_some_and(|proof| proof.is_valid())
    }

    pub fn vt_proof(&self) -> Option<Arc<VtProof>> {
        self.flags.vt_proof.clone()
    }

    pub fn control_request(&self, request: crate::control::ControlRequest) -> ControlResponse {
        self.handle.control_request(request)
    }

    /// Isolate a live Seat when a newly discovered Seat is proven to share its
    /// DRM card. The display thread stops and no further effect can commit.
    pub fn quarantine_live(&mut self) {
        // Managed seal path: force the StartGate and quarantine under the
        // Engine lock; never only flip a cached routing flag.
        if let Some(gate) = self.gate.as_ref() {
            crate::effect::isolate_seat(&self.engine, gate);
        } else {
            let mut engine = self.engine.lock().expect("engine lock");
            engine.seal_effects();
            engine.system_mut().quarantine();
            for output_id in engine.output_ids() {
                engine.quarantine_output(
                    output_id,
                    seatloom_core::QuarantineReason::StopScanUnproven,
                );
            }
        }
        self.flags.quarantined.store(true, Ordering::SeqCst);
        if let Some(proof) = &self.flags.vt_proof {
            proof.invalidate();
        }
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(worker) = self.display_thread.take() {
            let _ = worker.join();
        }
    }

    pub fn device_card(&self) -> Option<&str> {
        self.device_card.as_deref()
    }

    pub fn set_input_enabled(&self, enabled: bool) {
        self.handle.device_input().set_input_enabled(enabled);
    }

    pub fn input_sink(&self) -> crate::server::DeviceInputSink {
        self.handle.device_input()
    }

    pub fn greeter_phase(&self) -> Option<seatloom_core::GreeterPhase> {
        self.display
            .as_ref()
            .map(|manager| manager.lock().expect("display manager").greeter_phase())
    }

    pub fn poll_once(&self) {
        if let Some(manager) = &self.display {
            manager.lock().expect("display manager").poll();
        }
    }

    pub fn stop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        self.handle.stop();
        if let Some(worker) = self.display_thread.take() {
            let _ = worker.join();
        }
    }
}

impl Drop for SeatRuntime {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
    }
}

/// Supervisor state. It deliberately has no shared Engine lock: only map
/// lookup and routing live here.
pub struct SeatSupervisor {
    seats: BTreeMap<u64, SeatRuntime>,
    routes: SeatRoutes,
    public_control: PathBuf,
    authority_uid: u32,
    shutdown: Arc<AtomicBool>,
    listener_thread: Option<JoinHandle<()>>,
}

impl SeatSupervisor {
    pub fn new(public_control: PathBuf, authority_uid: u32) -> Self {
        Self {
            seats: BTreeMap::new(),
            routes: Arc::new(Mutex::new(BTreeMap::new())),
            public_control,
            authority_uid,
            shutdown: Arc::new(AtomicBool::new(false)),
            listener_thread: None,
        }
    }

    pub fn add(&mut self, runtime: SeatRuntime) {
        let route = (
            runtime.engine(),
            runtime.handle.clone(),
            runtime.flags.clone(),
        );
        self.routes
            .lock()
            .expect("seat routes")
            .insert(runtime.seat_id(), route);
        self.seats.insert(runtime.seat_id(), runtime);
    }

    pub fn seats(&self) -> impl Iterator<Item = &SeatRuntime> {
        self.seats.values()
    }

    pub fn seats_mut(&mut self) -> impl Iterator<Item = &mut SeatRuntime> {
        self.seats.values_mut()
    }

    pub fn seat(&self, seat_id: u64) -> Option<&SeatRuntime> {
        self.seats.get(&seat_id)
    }

    pub fn start_public_control(&mut self) -> io::Result<()> {
        let _ = std::fs::remove_file(&self.public_control);
        let listener = UnixListener::bind(&self.public_control)?;
        listener.set_nonblocking(true)?;
        std::fs::set_permissions(&self.public_control, std::fs::Permissions::from_mode(0o600))?;
        let seats = self.routes.clone();
        let shutdown = self.shutdown.clone();
        let authority_uid = self.authority_uid;
        self.listener_thread = Some(
            thread::Builder::new()
                .name("seatloom-supervisor-control".to_string())
                .spawn(move || {
                    while !shutdown.load(Ordering::SeqCst) {
                        match listener.accept() {
                            Ok((stream, _)) => {
                                let seats = seats.clone();
                                thread::spawn(move || {
                                    let _ = serve_control_client(stream, &seats, authority_uid);
                                });
                            }
                            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                                thread::sleep(Duration::from_millis(20));
                            }
                            Err(_) => break,
                        }
                    }
                })?,
        );
        Ok(())
    }

    /// Route one control frame in-process. The public listener authenticates
    /// the original peer once; no second internal socket exists to bypass it.
    pub fn route_control(&self, value: serde_json::Value) -> ControlResponse {
        let op = value
            .get("op")
            .and_then(|value| value.as_str())
            .unwrap_or("")
            .to_string();
        if GLOBAL_OPS.contains(&op.as_str())
            && value.get("seat_id").is_none()
            && value.get("seat").is_none()
        {
            let Some(runtime) = self.seats.values().next() else {
                return unavailable();
            };
            return dispatch_control(
                &runtime.handle,
                &runtime.engine,
                &runtime.flags,
                value,
                &op,
                false,
            );
        }
        if op == "seat_status" && value.get("seat_id").is_none() && value.get("seat").is_none() {
            let seats = self
                .seats
                .values()
                .map(|runtime| SeatRecord {
                    seat_id: runtime.seat_id(),
                    seat_generation: runtime.generation(),
                    state: runtime.state().label().to_string(),
                })
                .collect();
            return ControlResponse::Seats { seats };
        }
        let Some(seat_id) = value
            .get("seat_id")
            .and_then(|value| value.as_u64())
            .or_else(|| value.get("seat").and_then(|value| value.as_u64()))
        else {
            return unavailable();
        };
        let Some(runtime) = self.seats.get(&seat_id) else {
            return unavailable();
        };
        dispatch_control(
            &runtime.handle,
            &runtime.engine,
            &runtime.flags,
            value,
            &op,
            true,
        )
    }

    pub fn stop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(thread) = self.listener_thread.take() {
            let _ = thread.join();
        }
        let _ = std::fs::remove_file(&self.public_control);
        for runtime in self.seats.values_mut() {
            runtime.stop();
        }
    }
}

impl Drop for SeatSupervisor {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
    }
}

fn unavailable() -> ControlResponse {
    ControlResponse::Err {
        error: "unavailable".to_string(),
    }
}

fn dispatch_control(
    handle: &DaemonHandle,
    engine: &Arc<Mutex<Engine>>,
    flags: &SeatFlags,
    mut value: serde_json::Value,
    op: &str,
    targeted: bool,
) -> ControlResponse {
    if targeted {
        let Some(generation) = value.get("seat_generation").and_then(|v| v.as_u64()) else {
            return unavailable();
        };
        let Ok(generation) = u32::try_from(generation) else {
            return unavailable();
        };
        let actual = engine
            .lock()
            .expect("engine lock")
            .system()
            .lifecycle()
            .seat_generation();
        if actual != generation {
            return unavailable();
        }
        if flags.quarantined.load(Ordering::SeqCst) {
            return unavailable();
        }
        if matches!(op, "seat_vt_yield" | "seat_vt_resume")
            && !flags
                .vt_proof
                .as_ref()
                .is_some_and(|proof| proof.is_valid())
        {
            return unavailable();
        }
        let Some(seat_id) = value
            .get("seat_id")
            .and_then(|v| v.as_u64())
            .or_else(|| value.get("seat").and_then(|v| v.as_u64()))
        else {
            return unavailable();
        };
        for key in ["seat", "seat_id"] {
            if let Some(embedded) = value.get(key).and_then(|v| v.as_u64()) {
                if embedded != seat_id {
                    return unavailable();
                }
            }
        }
        if op != "input_route" {
            if let Some(object) = value.as_object_mut() {
                object.remove("seat_generation");
                object.remove("seat_id");
            }
        }
    }
    let request = match serde_json::from_value::<crate::control::ControlRequest>(value) {
        Ok(request) => request,
        Err(_) => return unavailable(),
    };
    handle.control_request(request)
}

fn serve_control_client(
    mut stream: UnixStream,
    seats: &SeatRoutes,
    authority_uid: u32,
) -> io::Result<()> {
    let authorized =
        nix::sys::socket::getsockopt(&stream, nix::sys::socket::sockopt::PeerCredentials)
            .map(|credentials| credentials.uid() == authority_uid)
            .unwrap_or(false);
    if !authorized {
        let body = serde_json::to_vec(&ControlResponse::Err {
            error: "unauthorized".to_string(),
        })
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
        control::write_frame(&mut stream, &body)?;
        return Ok(());
    }
    loop {
        let Some(body) = control::read_frame(&mut stream)? else {
            return Ok(());
        };
        let value: serde_json::Value = match serde_json::from_slice(&body) {
            Ok(value) => value,
            Err(_) => {
                control::write_frame(
                    &mut stream,
                    &serde_json::to_vec(&unavailable()).map_err(|err| {
                        io::Error::new(io::ErrorKind::InvalidData, err.to_string())
                    })?,
                )?;
                continue;
            }
        };
        let response = match route_from_routes(seats, value) {
            Ok(response) => response,
            Err(_) => unavailable(),
        };
        control::write_frame(
            &mut stream,
            &serde_json::to_vec(&response)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?,
        )?;
    }
}

fn route_from_routes(seats: &SeatRoutes, value: serde_json::Value) -> io::Result<ControlResponse> {
    let op = value
        .get("op")
        .and_then(|value| value.as_str())
        .unwrap_or("")
        .to_string();
    if op == "seat_status" && value.get("seat_id").is_none() && value.get("seat").is_none() {
        // Snapshot the route table and release it before touching any Seat
        // Engine, so one blocked Seat cannot hold up another Seat's control.
        let snapshot = seats
            .lock()
            .expect("seat routes")
            .iter()
            .map(|(id, (engine, _, _))| (*id, engine.clone()))
            .collect::<Vec<_>>();
        let records = snapshot
            .into_iter()
            .map(|(id, engine)| {
                let engine = engine.lock().expect("engine lock");
                SeatRecord {
                    seat_id: id,
                    seat_generation: engine.system().lifecycle().seat_generation(),
                    state: engine.system().state().label().to_string(),
                }
            })
            .collect();
        return Ok(ControlResponse::Seats { seats: records });
    }
    if GLOBAL_OPS.contains(&op.as_str())
        && value.get("seat_id").is_none()
        && value.get("seat").is_none()
    {
        let target = seats
            .lock()
            .expect("seat routes")
            .values()
            .next()
            .cloned()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "seat"))?;
        return Ok(dispatch_control(
            &target.1, &target.0, &target.2, value, &op, false,
        ));
    }
    let Some(seat_id) = value
        .get("seat_id")
        .and_then(|value| value.as_u64())
        .or_else(|| value.get("seat").and_then(|value| value.as_u64()))
    else {
        return Ok(unavailable());
    };
    let target = seats
        .lock()
        .expect("seat routes")
        .get(&seat_id)
        .cloned()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "seat"))?;
    Ok(dispatch_control(
        &target.1, &target.0, &target.2, value, &op, true,
    ))
}

/// Seats whose device evidence points at the same DRM card cannot be modelled
/// as independent hardware domains. C-89 requires isolating all of them.
pub fn shared_card_seats(cards: &[(u64, Option<DeviceIdentity>)]) -> BTreeSet<u64> {
    let mut by_card: BTreeMap<&str, Vec<u64>> = BTreeMap::new();
    for (seat_id, card) in cards {
        if let Some(card) = card {
            by_card.entry(card.key.as_str()).or_default().push(*seat_id);
        }
    }
    by_card
        .into_values()
        .filter(|seats| seats.len() > 1)
        .flatten()
        .collect()
}

/// Resolve the deployment's logical Seat list. Logical Seats belong to
/// Seatloom and are never enumerated from or identified by logind/VT state.
pub fn logical_seats(deployment: &[String], filter: &[String]) -> Result<Vec<SeatSpec>, String> {
    if deployment.is_empty() {
        return Err(
            "no logical Seat configured: pass --seat NAME or set SEATLOOM_SEATS".to_string(),
        );
    }
    let mut seen = BTreeSet::new();
    for name in deployment {
        if name.is_empty() {
            return Err("Seat name must not be empty".to_string());
        }
        if !seen.insert(name.clone()) {
            return Err(format!("duplicate Seat name {name}"));
        }
    }
    if !filter.is_empty() {
        for name in filter {
            if !seen.contains(name) {
                return Err(format!("Seat filter did not match {name}"));
            }
        }
    }
    let specs = deployment
        .iter()
        .enumerate()
        .filter(|(_, name)| filter.is_empty() || filter.contains(name))
        .map(|(index, name)| SeatSpec {
            seat_id: index as u64 + 1,
            name: name.clone(),
        })
        .collect::<Vec<_>>();
    if specs.is_empty() {
        return Err("Seat filter selected no Seat".to_string());
    }
    Ok(specs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::BorrowedFd;
    use std::sync::atomic::AtomicUsize;
    use std::sync::mpsc::{self, channel};

    use seatloom_core::auth::{AuthPermit, PendingAuthentication};
    use seatloom_core::{
        AuthDecision, AuthRequest, BackendDecision, BackendError, BackendFrame, GreeterPhase,
        HeadlessBackend, OutputConfig, PendingSession, SeatState, SessionError, SessionLaunch,
        SystemLayer,
    };

    use crate::control::{ControlRequest, ControlResponse, TrustedInputEvent};
    use crate::display_manager::{DisplayCommand, DisplayManagerConfig};
    use crate::effect::AuthorityKind;

    struct DenyAuth;
    struct DenyPending;
    impl PendingAuthentication for DenyPending {
        fn finish(self: Box<Self>, _permit: &mut dyn AuthPermit) -> AuthDecision {
            AuthDecision::Denied
        }
    }
    impl Authenticator for DenyAuth {
        fn start(&self, _request: AuthRequest) -> Result<Box<dyn PendingAuthentication>, String> {
            Ok(Box::new(DenyPending))
        }
    }
    struct NoLauncher;
    impl SessionLauncher for NoLauncher {
        fn spawn(&self, _request: &SessionLaunch) -> Result<Box<dyn PendingSession>, SessionError> {
            Err(SessionError::Unavailable("test".to_string()))
        }
    }

    struct StubBackend {
        inner: HeadlessBackend,
        submissions: Arc<AtomicUsize>,
    }
    impl PresentationBackend for StubBackend {
        fn submit(&mut self, frame: &BackendFrame, storage: &[BorrowedFd<'_>]) -> BackendDecision {
            self.submissions.fetch_add(1, Ordering::SeqCst);
            self.inner.submit(frame, storage)
        }
        fn submit_system(
            &mut self,
            output_id: u64,
            output_generation: u32,
            layers: &[SystemLayer],
        ) -> BackendDecision {
            self.submissions.fetch_add(1, Ordering::SeqCst);
            self.inner
                .submit_system(output_id, output_generation, layers)
        }
        fn stop_scanout(
            &mut self,
            output_id: u64,
            output_generation: u32,
        ) -> Result<seatloom_core::ScanoutStopEvidence, BackendError> {
            Ok(seatloom_core::ScanoutStopEvidence {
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

    fn display_config(name: &str) -> SeatDisplayDeps {
        (
            DisplayManagerConfig {
                host_label: "testhost".to_string(),
                seat_name: name.to_string(),
                pam_service: "seatloom".to_string(),
                session_command: None,
                session_args: Vec::new(),
                input_available: true,
                rescue_available: false,
                preparation_timeout: Duration::from_secs(5),
                auth_timeout: Duration::from_secs(5),
            },
            Some(Arc::new(DenyAuth) as Arc<dyn Authenticator>),
            Some(Arc::new(NoLauncher) as Arc<dyn SessionLauncher>),
            false,
        )
    }

    fn start_runtime(
        dir: &Path,
        id: u64,
        name: &str,
        backend: Box<dyn PresentationBackend>,
        quarantined: bool,
        vt_proven: bool,
    ) -> SeatRuntime {
        start_runtime_with_proof(
            dir,
            id,
            name,
            backend,
            quarantined,
            if vt_proven {
                Some(Arc::new(VtProof::new(true)))
            } else {
                None
            },
        )
    }

    fn start_runtime_with_proof(
        dir: &Path,
        id: u64,
        name: &str,
        backend: Box<dyn PresentationBackend>,
        quarantined: bool,
        vt_proof: Option<Arc<VtProof>>,
    ) -> SeatRuntime {
        let uid = nix::unistd::Uid::effective().as_raw();
        SeatRuntime::start(
            SeatSpec {
                seat_id: id,
                name: name.to_string(),
            },
            SeatConfig {
                seat_id: id,
                outputs: vec![OutputConfig::standard("primary", 640, 480)],
            },
            vec![DisplayOutput {
                output_id: 1,
                width: 640,
                height: 480,
            }],
            backend,
            dir.join(format!("producer-{id}.sock")),
            dir.join(format!("control-{id}.sock")),
            uid,
            true,
            Some(display_config(name)),
            quarantined,
            vt_proof,
            None,
        )
        .expect("seat runtime")
    }

    fn stub_backend() -> (Box<dyn PresentationBackend>, Arc<AtomicUsize>) {
        let submissions = Arc::new(AtomicUsize::new(0));
        (
            Box::new(StubBackend {
                inner: HeadlessBackend::new(Arc::new(SeatClock)),
                submissions: submissions.clone(),
            }),
            submissions,
        )
    }

    struct SeatClock;
    impl seatloom_core::Clock for SeatClock {
        fn mono_ns(&self) -> u64 {
            1
        }

        fn unix_ns(&self) -> u64 {
            1
        }
    }

    fn seal_and_poll(
        runtime: &SeatRuntime,
        deadline: std::time::Instant,
    ) -> crate::display_manager::SealReport {
        let (ack, rx) = mpsc::channel();
        runtime
            .commands()
            .lock()
            .expect("commands")
            .push_back(DisplayCommand::Seal { ack, deadline });
        loop {
            runtime.poll_once();
            if let Ok(report) = rx.try_recv() {
                return report;
            }
            assert!(std::time::Instant::now() < deadline + Duration::from_millis(500));
            thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn logical_seat_source_has_no_implicit_seat0_and_filters_the_configuration() {
        assert!(logical_seats(&[], &[]).is_err());
        let seats = logical_seats(
            &["seat-alpha".to_string(), "seat-beta".to_string()],
            &["seat-beta".to_string()],
        )
        .expect("logical deployment list");
        assert_eq!(
            seats,
            vec![SeatSpec {
                seat_id: 2,
                name: "seat-beta".to_string()
            }]
        );
        assert!(
            logical_seats(&["seat-alpha".to_string()], &["seat-missing".to_string()],).is_err()
        );
        // Logical Seat names are not required to be Linux/logind seat names.
        let logical = logical_seats(
            &["logical-left".to_string(), "logical-right".to_string()],
            &[],
        )
        .expect("logical names");
        assert_eq!(
            logical
                .iter()
                .map(|seat| seat.name.as_str())
                .collect::<Vec<_>>(),
            vec!["logical-left", "logical-right"]
        );
    }

    #[test]
    fn two_seats_keep_independent_views_challenges_and_pause_state() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (backend_a, _) = stub_backend();
        let (backend_b, _) = stub_backend();
        let mut supervisor = SeatSupervisor::new(
            dir.path().join("public-control.sock"),
            nix::unistd::Uid::effective().as_raw(),
        );
        supervisor.add(start_runtime(
            dir.path(),
            1,
            "seat-a",
            backend_a,
            false,
            false,
        ));
        supervisor.add(start_runtime(
            dir.path(),
            2,
            "seat-b",
            backend_b,
            false,
            false,
        ));
        let a = supervisor.seat(1).expect("seat a");
        let b = supervisor.seat(2).expect("seat b");
        a.poll_once();
        b.poll_once();
        assert_eq!(a.state(), SeatState::Greeter);
        assert_eq!(b.state(), SeatState::Greeter);
        let challenge_a = a
            .display()
            .expect("display")
            .lock()
            .expect("manager")
            .view()
            .challenge();
        let challenge_b = b
            .display()
            .expect("display")
            .lock()
            .expect("manager")
            .view()
            .challenge();
        assert!(challenge_a.is_some());
        assert!(challenge_b.is_some());
        assert_eq!(
            a.display()
                .expect("display")
                .lock()
                .expect("manager")
                .greeter_phase(),
            GreeterPhase::Ready
        );
        assert_eq!(
            b.display()
                .expect("display")
                .lock()
                .expect("manager")
                .greeter_phase(),
            GreeterPhase::Ready
        );
        // Typing into B's challenge changes only B's View.
        let challenge_b = challenge_b.expect("B challenge");
        let (a_display, b_display) = (
            a.display().expect("A display"),
            b.display().expect("B display"),
        );
        assert!(!Arc::ptr_eq(&a_display, &b_display));
        b_display
            .lock()
            .expect("B manager")
            .handle_event(&TrustedInputEvent {
                challenge_id: challenge_b.id,
                challenge_generation: challenge_b.generation,
                device_id: 1,
                kind: "key".to_string(),
                code: 48,
                pressed: true,
                x: 0,
                y: 0,
                contact_id: 0,
                phase: "none".to_string(),
            });
        assert_eq!(b_display.lock().expect("B manager").view().account(), "b");
        assert_eq!(a_display.lock().expect("A manager").view().account(), "");

        // A isolated; B's view, challenge and state are untouched.
        a.commands()
            .lock()
            .expect("commands")
            .push_back(DisplayCommand::Authority(AuthorityKind::ControlPlaneLost {
                safe_state_proven: false,
            }));
        a.poll_once();
        b.poll_once();
        assert_eq!(a.state(), SeatState::Quarantined);
        assert_eq!(b.state(), SeatState::Greeter);
        assert_eq!(
            b.display()
                .expect("display")
                .lock()
                .expect("manager")
                .view()
                .challenge(),
            Some(challenge_b)
        );

        // Per-seat pause on B leaves A isolated and resumes to Greeter.
        let report = seal_and_poll(b, std::time::Instant::now() + Duration::from_millis(500));
        assert!(report.paused);
        assert_eq!(b.state(), SeatState::Paused);
        assert_eq!(a.state(), SeatState::Quarantined);
        b.commands()
            .lock()
            .expect("commands")
            .push_back(DisplayCommand::Resume {
                device_reprobed: true,
                new_device_generation: 0,
            });
        for _ in 0..50 {
            b.poll_once();
            if b.state() == SeatState::Greeter {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(b.state(), SeatState::Greeter);
        assert_eq!(a.state(), SeatState::Quarantined);

        // Control-plane binding: valid target returns its own record; unknown
        // and stale-generation targets are unavailable without side effects.
        let generation = b.generation();
        let response = supervisor.route_control(serde_json::json!({
            "op": "seat_status",
            "seat_id": 2,
            "seat_generation": generation,
        }));
        match response {
            ControlResponse::Seat {
                seat_id,
                seat_generation,
                state,
                ..
            } => {
                assert_eq!(seat_id, 2);
                assert_eq!(seat_generation, generation);
                assert_eq!(state, "greeter");
            }
            other => panic!("expected seat status, got {other:?}"),
        }
        let before = b.state();
        assert!(matches!(
            supervisor.route_control(serde_json::json!({
                "op": "seat_status",
                "seat_id": 99,
                "seat_generation": 1,
            })),
            ControlResponse::Err { error } if error == "unavailable"
        ));
        assert!(matches!(
            supervisor.route_control(serde_json::json!({
                "op": "seat_status",
                "seat_id": 2,
                "seat_generation": generation + 99,
            })),
            ControlResponse::Err { error } if error == "unavailable"
        ));
        assert_eq!(b.state(), before);
        match supervisor.route_control(serde_json::json!({"op": "seat_status"})) {
            ControlResponse::Seats { seats } => {
                assert_eq!(seats.len(), 2);
                assert_eq!(
                    seats.iter().map(|seat| seat.seat_id).collect::<Vec<_>>(),
                    vec![1, 2]
                );
            }
            other => panic!("expected seat list, got {other:?}"),
        }
        supervisor.stop();
    }

    #[test]
    fn shared_card_quarantines_all_seats_without_commits() {
        let dir = tempfile::tempdir().expect("tempdir");
        let alias = dir.path().join("card0-alias");
        std::os::unix::fs::symlink("/dev/null", &alias).expect("alias");
        let card0 = device_identity(Path::new("/dev/null"));
        let card0_alias = device_identity(&alias);
        let card1 = device_identity(Path::new("/dev/zero"));
        assert_eq!(
            card0, card0_alias,
            "aliases must share the same device identity"
        );
        assert_ne!(card0, card1);
        let shared =
            shared_card_seats(&[(1, Some(card0)), (2, Some(card0_alias)), (3, Some(card1))]);
        assert_eq!(shared, BTreeSet::from([1, 2]));
        let (backend_a, submissions_a) = stub_backend();
        let (backend_b, submissions_b) = stub_backend();
        let a = start_runtime(
            dir.path(),
            1,
            "seat-a",
            backend_a,
            shared.contains(&1),
            false,
        );
        let b = start_runtime(
            dir.path(),
            2,
            "seat-b",
            backend_b,
            shared.contains(&2),
            false,
        );
        a.poll_once();
        b.poll_once();
        assert_eq!(a.state(), SeatState::Quarantined);
        assert_eq!(b.state(), SeatState::Quarantined);
        assert!(a
            .engine()
            .lock()
            .expect("engine")
            .system()
            .is_normal_input_sealed());
        assert!(b
            .engine()
            .lock()
            .expect("engine")
            .system()
            .is_normal_input_sealed());
        assert_eq!(submissions_a.load(Ordering::SeqCst), 0);
        assert_eq!(submissions_b.load(Ordering::SeqCst), 0);
        let (backend_c, submissions_c) = stub_backend();
        let c = start_runtime(
            dir.path(),
            3,
            "seat-c",
            backend_c,
            shared.contains(&3),
            false,
        );
        c.poll_once();
        assert_eq!(c.state(), SeatState::Greeter);
        assert!(submissions_c.load(Ordering::SeqCst) > 0);
    }
    #[test]
    fn public_control_routes_by_seat_and_rejects_unknown_stale_targets() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (backend_a, _) = stub_backend();
        let mut supervisor = SeatSupervisor::new(
            dir.path().join("public.sock"),
            nix::unistd::Uid::effective().as_raw(),
        );
        supervisor.add(start_runtime(
            dir.path(),
            1,
            "seat-a",
            backend_a,
            false,
            false,
        ));
        supervisor.start_public_control().expect("public control");
        let connect = |path: &Path| std::os::unix::net::UnixStream::connect(path).expect("connect");
        let mut stream = connect(&dir.path().join("public.sock"));
        control::write_frame(
            &mut stream,
            &serde_json::to_vec(&serde_json::json!({"op": "seat_status"})).unwrap(),
        )
        .unwrap();
        let body = control::read_frame(&mut stream).unwrap().expect("frame");
        let response: ControlResponse = serde_json::from_slice(&body).unwrap();
        match response {
            ControlResponse::Seats { seats } => assert_eq!(seats.len(), 1),
            other => panic!("expected seat list, got {other:?}"),
        }
        let generation = supervisor.seat(1).unwrap().generation();
        control::write_request_with_seat(&mut stream, 1, generation, &ControlRequest::SeatStatus)
            .unwrap();
        let body = control::read_frame(&mut stream).unwrap().expect("frame");
        let response: ControlResponse = serde_json::from_slice(&body).unwrap();
        assert!(matches!(response, ControlResponse::Seat { seat_id: 1, .. }));
        control::write_request_with_seat(&mut stream, 99, 1, &ControlRequest::SeatStatus).unwrap();
        let body = control::read_frame(&mut stream).unwrap().expect("frame");
        let response: ControlResponse = serde_json::from_slice(&body).unwrap();
        assert!(matches!(response, ControlResponse::Err { error } if error == "unavailable"));
        control::write_request_with_seat(
            &mut stream,
            1,
            generation + 1,
            &ControlRequest::SeatStatus,
        )
        .unwrap();
        let body = control::read_frame(&mut stream).unwrap().expect("frame");
        let response: ControlResponse = serde_json::from_slice(&body).unwrap();
        assert!(matches!(response, ControlResponse::Err { error } if error == "unavailable"));
        drop(stream);
        // A newly discovered Seat joins the running supervisor and its routes.
        let (backend_b, _) = stub_backend();
        supervisor.add(start_runtime(
            dir.path(),
            2,
            "seat-b",
            backend_b,
            false,
            false,
        ));
        let mut stream = connect(&dir.path().join("public.sock"));
        control::write_frame(
            &mut stream,
            &serde_json::to_vec(&serde_json::json!({"op": "seat_status"})).unwrap(),
        )
        .unwrap();
        let body = control::read_frame(&mut stream).unwrap().expect("frame");
        let response: ControlResponse = serde_json::from_slice(&body).unwrap();
        match response {
            ControlResponse::Seats { seats } => {
                assert_eq!(
                    seats.iter().map(|seat| seat.seat_id).collect::<Vec<_>>(),
                    vec![1, 2]
                );
            }
            other => panic!("expected seat list, got {other:?}"),
        }
        let generation = supervisor.seat(2).unwrap().generation();
        control::write_request_with_seat(&mut stream, 2, generation, &ControlRequest::SeatStatus)
            .unwrap();
        let body = control::read_frame(&mut stream).unwrap().expect("frame");
        let response: ControlResponse = serde_json::from_slice(&body).unwrap();
        assert!(matches!(response, ControlResponse::Seat { seat_id: 2, .. }));
        supervisor.stop();
    }
    #[test]
    fn vt_yield_is_only_reachable_from_the_proven_seat0_combination() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (backend0, _) = stub_backend();
        let (backend1, _) = stub_backend();
        let mut supervisor = SeatSupervisor::new(
            dir.path().join("vt-control.sock"),
            nix::unistd::Uid::effective().as_raw(),
        );
        supervisor.add(start_runtime(dir.path(), 1, "seat0", backend0, false, true));
        supervisor.add(start_runtime(
            dir.path(),
            2,
            "seat1",
            backend1,
            false,
            false,
        ));
        let seat1_state = supervisor.seat(2).unwrap().state();
        let before = supervisor.route_control(serde_json::json!({
            "op": "seat_vt_yield",
            "seat_id": 2,
            "seat_generation": 1,
            "trusted_coverage_proven": true,
            "stop_scan_proven": true,
        }));
        assert!(matches!(before, ControlResponse::Err { error } if error == "unavailable"));
        assert_eq!(supervisor.seat(2).unwrap().state(), seat1_state);
        let resume = supervisor.route_control(serde_json::json!({
            "op": "seat_vt_resume",
            "seat_id": 2,
            "seat_generation": 1,
            "device_reprobed": true,
            "new_device_generation": 1,
            "target": "greeter",
        }));
        assert!(matches!(resume, ControlResponse::Err { error } if error == "unavailable"));
        let seat0 = supervisor.route_control(serde_json::json!({
            "op": "seat_vt_yield",
            "seat_id": 1,
            "seat_generation": 1,
            "trusted_coverage_proven": true,
            "stop_scan_proven": true,
        }));
        assert!(!matches!(seat0, ControlResponse::Err { error } if error == "unavailable"));
        supervisor.stop();
    }
    #[test]
    fn vt_requires_authority_proof_not_the_seat0_name() {
        let dir = tempfile::tempdir().expect("tempdir");
        let uid = nix::unistd::Uid::effective().as_raw();
        let mut supervisor = SeatSupervisor::new(dir.path().join("vt2.sock"), uid);
        let (backend0, _) = stub_backend();
        supervisor.add(start_runtime(
            dir.path(),
            1,
            "seat0",
            backend0,
            false,
            false,
        ));
        let response = supervisor.route_control(serde_json::json!({
            "op": "seat_vt_yield",
            "seat_id": 1,
            "seat_generation": 1,
            "trusted_coverage_proven": true,
            "stop_scan_proven": true,
        }));
        assert!(matches!(response, ControlResponse::Err { error } if error == "unavailable"));
        let (backend_q, _) = stub_backend();
        supervisor.add(start_runtime(dir.path(), 2, "seat0", backend_q, true, true));
        let response = supervisor.route_control(serde_json::json!({
            "op": "seat_vt_yield",
            "seat_id": 2,
            "seat_generation": 1,
            "trusted_coverage_proven": true,
            "stop_scan_proven": true,
        }));
        assert!(matches!(response, ControlResponse::Err { error } if error == "unavailable"));
        supervisor.stop();
    }

    #[test]
    fn revoked_platform_grant_invalidates_vt_route_immediately() {
        let dir = tempfile::tempdir().expect("tempdir");
        let uid = nix::unistd::Uid::effective().as_raw();
        let proof = Arc::new(VtProof::new(true));
        let (backend, _) = stub_backend();
        let mut supervisor = SeatSupervisor::new(dir.path().join("vt-revoke.sock"), uid);
        supervisor.add(start_runtime_with_proof(
            dir.path(),
            1,
            "seat0",
            backend,
            false,
            Some(proof.clone()),
        ));
        let request = serde_json::json!({
            "op": "seat_vt_yield",
            "seat_id": 1,
            "seat_generation": 1,
            "trusted_coverage_proven": true,
            "stop_scan_proven": true,
        });
        let accepted = supervisor.route_control(request.clone());
        assert!(!matches!(&accepted, ControlResponse::Err { error } if error == "unavailable"));
        proof.revoke();
        let state = supervisor.seat(1).unwrap().state();
        let rejected = supervisor.route_control(request);
        assert!(matches!(rejected, ControlResponse::Err { error } if error == "unavailable"));
        assert_eq!(supervisor.seat(1).unwrap().state(), state);
        supervisor.stop();
    }

    #[test]
    fn vt_commit_rechecks_live_proof_and_additional_seat_without_grant_is_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let uid = nix::unistd::Uid::effective().as_raw();
        let proof = Arc::new(VtProof::new(true));
        let (backend, submissions) = stub_backend();
        let mut supervisor = SeatSupervisor::new(dir.path().join("vt-commit.sock"), uid);
        supervisor.add(start_runtime_with_proof(
            dir.path(),
            1,
            "seat0",
            backend,
            false,
            Some(proof.clone()),
        ));
        let yield_request = ControlRequest::SeatVtYield {
            trusted_coverage_proven: true,
            stop_scan_proven: true,
        };
        let accepted = supervisor
            .seat(1)
            .unwrap()
            .control_request(yield_request.clone());
        assert!(
            !matches!(&accepted, ControlResponse::Err { error } if error == "unavailable"),
            "live proof must allow the commit point: {accepted:?}"
        );
        let after_accept = supervisor.seat(1).unwrap().state();
        // Revoke without touching the routing cache: the commit point itself
        // must recheck the live token.
        proof.revoke();
        let rejected = supervisor.seat(1).unwrap().control_request(yield_request);
        assert!(matches!(rejected, ControlResponse::Err { error } if error == "unavailable"));
        assert_eq!(supervisor.seat(1).unwrap().state(), after_accept);
        let _ = submissions;

        // An additional Seat with no platform grant cannot enter VT handoff
        // even when it is called in-process with a valid generation.
        let (backend2, _) = stub_backend();
        supervisor.add(start_runtime(
            dir.path(),
            2,
            "seat1",
            backend2,
            false,
            false,
        ));
        let response = supervisor
            .seat(2)
            .unwrap()
            .control_request(ControlRequest::SeatVtYield {
                trusted_coverage_proven: true,
                stop_scan_proven: true,
            });
        assert!(matches!(response, ControlResponse::Err { error } if error == "unavailable"));
        supervisor.stop();
    }

    #[test]
    fn vt_proof_loss_invalidates_public_route_and_no_internal_socket_exists() {
        let dir = tempfile::tempdir().expect("tempdir");
        let uid = nix::unistd::Uid::effective().as_raw();
        let (backend, _) = stub_backend();
        let mut supervisor = SeatSupervisor::new(dir.path().join("vt-live.sock"), uid);
        supervisor.add(start_runtime(dir.path(), 1, "seat0", backend, false, true));
        supervisor.start_public_control().expect("listener");
        assert!(!dir.path().join("control-1.sock").exists());
        let mut stream = std::os::unix::net::UnixStream::connect(dir.path().join("vt-live.sock"))
            .expect("connect");
        let request = serde_json::json!({
            "op": "seat_vt_yield",
            "seat_id": 1,
            "seat_generation": 1,
            "trusted_coverage_proven": true,
            "stop_scan_proven": true,
        });
        control::write_frame(&mut stream, &serde_json::to_vec(&request).unwrap()).unwrap();
        let body = control::read_frame(&mut stream).unwrap().expect("frame");
        let before: ControlResponse = serde_json::from_slice(&body).unwrap();
        assert!(!matches!(before, ControlResponse::Err { error } if error == "unavailable"));
        supervisor.seats_mut().next().unwrap().quarantine_live();
        control::write_frame(&mut stream, &serde_json::to_vec(&request).unwrap()).unwrap();
        let body = control::read_frame(&mut stream).unwrap().expect("frame");
        let after: ControlResponse = serde_json::from_slice(&body).unwrap();
        assert!(matches!(after, ControlResponse::Err { error } if error == "unavailable"));
        supervisor.stop();
    }

    #[test]
    fn public_control_enforces_authority_uid() {
        let dir = tempfile::tempdir().expect("tempdir");
        let uid = nix::unistd::Uid::effective().as_raw();
        let (backend, _) = stub_backend();
        let mut supervisor = SeatSupervisor::new(dir.path().join("deny.sock"), uid.wrapping_add(1));
        supervisor.add(start_runtime(
            dir.path(),
            1,
            "seat-a",
            backend,
            false,
            false,
        ));
        supervisor.start_public_control().expect("listener");
        let mut stream =
            std::os::unix::net::UnixStream::connect(dir.path().join("deny.sock")).expect("connect");
        control::write_frame(
            &mut stream,
            &serde_json::to_vec(&serde_json::json!({"op": "seat_status"})).unwrap(),
        )
        .unwrap();
        let body = control::read_frame(&mut stream).unwrap().expect("frame");
        let response: ControlResponse = serde_json::from_slice(&body).unwrap();
        assert!(matches!(response, ControlResponse::Err { error } if error == "unauthorized"));
        supervisor.stop();

        let (backend, _) = stub_backend();
        let mut allowed = SeatSupervisor::new(dir.path().join("allow.sock"), uid);
        allowed.add(start_runtime(
            dir.path(),
            1,
            "seat-a",
            backend,
            false,
            false,
        ));
        allowed.start_public_control().expect("listener");
        let mut stream = std::os::unix::net::UnixStream::connect(dir.path().join("allow.sock"))
            .expect("connect");
        control::write_frame(
            &mut stream,
            &serde_json::to_vec(&serde_json::json!({"op": "seat_status"})).unwrap(),
        )
        .unwrap();
        let body = control::read_frame(&mut stream).unwrap().expect("frame");
        let response: ControlResponse = serde_json::from_slice(&body).unwrap();
        assert!(matches!(response, ControlResponse::Seats { seats } if seats.len() == 1));
        allowed.stop();
    }

    fn targeted_effect_requests() -> Vec<crate::control::ControlRequest> {
        use crate::control::ControlRequest as R;
        vec![
            R::GrantLogin {
                login_instance: 1,
                login_generation: 1,
                domain: 1,
                seat: 1,
                uid: 1000,
                authorized_outputs: None,
            },
            R::IssueCredential {
                login_instance: 1,
                login_generation: 1,
                process_pid: 1,
                process_start_time: 1,
                role: 1,
                purpose: 1,
                domain: 1,
                seat: 1,
            },
            R::RevokeDomain {
                domain: 1,
                reason: "test".to_string(),
            },
            R::SeatLock {
                trusted_coverage_proven: true,
                stop_scan_proven: true,
            },
            R::SeatUnlock {
                challenge_current: true,
            },
            R::SeatLogout {
                trusted_coverage_proven: true,
                stop_scan_proven: true,
            },
            R::SeatVtYield {
                trusted_coverage_proven: true,
                stop_scan_proven: true,
            },
            R::SeatVtResume {
                device_reprobed: true,
                new_device_generation: 1,
                target: "greeter".to_string(),
            },
            R::SeatHotplug {
                layout_generation: 1,
            },
            R::SeatGpuReset,
            R::SeatCompositorLost,
            R::SeatControlPlaneLost {
                safe_state_proven: false,
            },
            R::SeatControlPlaneRestored,
            R::DisplayLock,
            R::DisplayLogout,
            R::TrustedLayerShow {
                output_id: 1,
                kind: "lock".to_string(),
                visible_order: 1,
                opaque: true,
                covers_output: true,
            },
            R::TrustedLayerHide {
                output_id: 1,
                layer_id: 1,
            },
            R::QuarantineOutput {
                output_id: 1,
                reason: "test".to_string(),
            },
            R::ReprobeOutput {
                output_id: 1,
                generation: 1,
            },
            R::InputRoute {
                device_id: 1,
                device_generation: 1,
                seat_id: 1,
                seat_generation: 1,
                route_generation: 0,
                authorization_generation: 1,
                trust: "ordinary".to_string(),
                kind: "keyboard".to_string(),
                challenge_id: None,
                challenge_generation: None,
            },
        ]
    }

    fn enveloped(request: crate::control::ControlRequest) -> serde_json::Value {
        let mut value = serde_json::to_value(request).expect("request json");
        let object = value.as_object_mut().expect("object");
        object.insert("seat_id".to_string(), serde_json::json!(1));
        object.insert("seat_generation".to_string(), serde_json::json!(1));
        value
    }

    #[test]
    fn public_control_denies_untrusted_uid_for_every_targeted_effect_without_side_effects() {
        let dir = tempfile::tempdir().expect("tempdir");
        let uid = nix::unistd::Uid::effective().as_raw();
        let (backend, _) = stub_backend();
        let mut supervisor =
            SeatSupervisor::new(dir.path().join("matrix.sock"), uid.wrapping_add(1));
        supervisor.add(start_runtime(dir.path(), 1, "seat0", backend, false, true));
        supervisor.start_public_control().expect("listener");
        assert!(!dir.path().join("control-1.sock").exists());
        let before_state = supervisor.seat(1).unwrap().state();
        let before = {
            let engine = supervisor.seat(1).unwrap().engine();
            let engine = engine.lock().expect("engine");
            (
                engine.system().state(),
                engine.system().is_normal_input_sealed(),
                engine.system().trusted_challenge(),
                engine.system().trusted_layers(1).len(),
                engine.system().lifecycle().effects_sealed(),
            )
        };
        for request in targeted_effect_requests() {
            let mut stream =
                std::os::unix::net::UnixStream::connect(dir.path().join("matrix.sock"))
                    .expect("connect");
            control::write_frame(
                &mut stream,
                &serde_json::to_vec(&enveloped(request)).unwrap(),
            )
            .unwrap();
            let body = control::read_frame(&mut stream).unwrap().expect("frame");
            let response: ControlResponse = serde_json::from_slice(&body).unwrap();
            assert!(
                matches!(&response, ControlResponse::Err { error } if error == "unauthorized"),
                "untrusted peer must be denied before parsing: {response:?}"
            );
        }
        assert_eq!(supervisor.seat(1).unwrap().state(), before_state);
        assert!(supervisor.seat(1).unwrap().is_vt_proven());
        let after = {
            let engine = supervisor.seat(1).unwrap().engine();
            let engine = engine.lock().expect("engine");
            (
                engine.system().state(),
                engine.system().is_normal_input_sealed(),
                engine.system().trusted_challenge(),
                engine.system().trusted_layers(1).len(),
                engine.system().lifecycle().effects_sealed(),
            )
        };
        assert_eq!(after, before, "denied requests must have zero side effects");
        supervisor.stop();
    }

    #[test]
    fn public_control_authorized_uid_reaches_every_targeted_effect() {
        let uid = nix::unistd::Uid::effective().as_raw();
        for request in targeted_effect_requests() {
            let dir = tempfile::tempdir().expect("tempdir");
            let (backend, _) = stub_backend();
            let mut supervisor = SeatSupervisor::new(dir.path().join("allow.sock"), uid);
            supervisor.add(start_runtime(dir.path(), 1, "seat0", backend, false, true));
            supervisor.start_public_control().expect("listener");
            let mut stream = std::os::unix::net::UnixStream::connect(dir.path().join("allow.sock"))
                .expect("connect");
            control::write_frame(
                &mut stream,
                &serde_json::to_vec(&enveloped(request)).unwrap(),
            )
            .unwrap();
            let body = control::read_frame(&mut stream).unwrap().expect("frame");
            let response: ControlResponse = serde_json::from_slice(&body).unwrap();
            assert!(
                !matches!(&response, ControlResponse::Err { error } if error == "unauthorized"),
                "authorized peer must reach the bound Seat: {response:?}"
            );
            supervisor.stop();
        }
    }

    #[test]
    fn public_control_routes_input_route_and_rejects_overflow_or_mismatched_targets() {
        let dir = tempfile::tempdir().expect("tempdir");
        let uid = nix::unistd::Uid::effective().as_raw();
        let (backend, _) = stub_backend();
        let mut supervisor = SeatSupervisor::new(dir.path().join("input.sock"), uid);
        supervisor.add(start_runtime(
            dir.path(),
            1,
            "seat-a",
            backend,
            false,
            false,
        ));
        supervisor.start_public_control().expect("listener");
        let mut stream = std::os::unix::net::UnixStream::connect(dir.path().join("input.sock"))
            .expect("connect");
        control::write_frame(
            &mut stream,
            &serde_json::to_vec(&serde_json::json!({
                "op": "input_route",
                "seat_id": 1,
                "seat_generation": 1,
                "device_id": 10,
                "device_generation": 1,
                "route_generation": 0,
                "authorization_generation": 1,
                "trust": "ordinary",
                "kind": "keyboard",
                "challenge_id": null,
                "challenge_generation": null,
            }))
            .unwrap(),
        )
        .unwrap();
        let body = control::read_frame(&mut stream).unwrap().expect("frame");
        let response: ControlResponse = serde_json::from_slice(&body).unwrap();
        assert!(
            matches!(response, ControlResponse::Route { .. }),
            "valid InputRoute must reach the Seat engine: {response:?}"
        );
        // Envelope generation overflow must not truncate to 1.
        let overflow = (1u64 << 32) + 1;
        control::write_frame(
            &mut stream,
            &serde_json::to_vec(&serde_json::json!({
                "op": "seat_status",
                "seat_id": 1,
                "seat_generation": overflow,
            }))
            .unwrap(),
        )
        .unwrap();
        let body = control::read_frame(&mut stream).unwrap().expect("frame");
        let response: ControlResponse = serde_json::from_slice(&body).unwrap();
        assert!(matches!(response, ControlResponse::Err { error } if error == "unavailable"));
        // A request whose embedded seat disagrees with the envelope is refused
        // before any state change.
        let before = supervisor.seat(1).unwrap().state();
        control::write_frame(
            &mut stream,
            &serde_json::to_vec(&serde_json::json!({
                "op": "grant_login",
                "seat_id": 1,
                "seat_generation": 1,
                "login_instance": 1,
                "login_generation": 1,
                "domain": 1,
                "seat": 2,
                "uid": 0,
                "authorized_outputs": null,
            }))
            .unwrap(),
        )
        .unwrap();
        let body = control::read_frame(&mut stream).unwrap().expect("frame");
        let response: ControlResponse = serde_json::from_slice(&body).unwrap();
        assert!(matches!(response, ControlResponse::Err { error } if error == "unavailable"));
        assert_eq!(supervisor.seat(1).unwrap().state(), before);
        supervisor.stop();
    }

    #[test]
    fn batch_status_does_not_hold_the_route_lock_while_a_seat_engine_is_blocked() {
        let dir = tempfile::tempdir().expect("tempdir");
        let uid = nix::unistd::Uid::effective().as_raw();
        let (backend_a, _) = stub_backend();
        let (backend_b, _) = stub_backend();
        let mut supervisor = SeatSupervisor::new(dir.path().join("batch.sock"), uid);
        supervisor.add(start_runtime(
            dir.path(),
            1,
            "seat-a",
            backend_a,
            false,
            false,
        ));
        supervisor.add(start_runtime(
            dir.path(),
            2,
            "seat-b",
            backend_b,
            false,
            false,
        ));
        supervisor.start_public_control().expect("listener");
        let engine_a = supervisor.seat(1).unwrap().engine();
        let (locked_tx, locked_rx) = channel::<()>();
        let (release_tx, release_rx) = channel::<()>();
        let holder = thread::spawn(move || {
            let _guard = engine_a.lock().expect("engine a lock");
            locked_tx.send(()).expect("locked");
            let _ = release_rx.recv();
        });
        locked_rx.recv().expect("A engine locked");
        let mut batch_stream =
            std::os::unix::net::UnixStream::connect(dir.path().join("batch.sock"))
                .expect("connect");
        control::write_frame(
            &mut batch_stream,
            &serde_json::to_vec(&serde_json::json!({"op": "seat_status"})).unwrap(),
        )
        .unwrap();
        let batch = thread::spawn(move || {
            let body = control::read_frame(&mut batch_stream)
                .unwrap()
                .expect("frame");
            serde_json::from_slice::<ControlResponse>(&body).unwrap()
        });
        thread::sleep(Duration::from_millis(50));
        let mut b_stream = std::os::unix::net::UnixStream::connect(dir.path().join("batch.sock"))
            .expect("connect");
        b_stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let generation_b = supervisor.seat(2).unwrap().generation();
        control::write_request_with_seat(
            &mut b_stream,
            2,
            generation_b,
            &ControlRequest::SeatStatus,
        )
        .unwrap();
        let body = control::read_frame(&mut b_stream).unwrap().expect("frame");
        let response: ControlResponse = serde_json::from_slice(&body).unwrap();
        assert!(matches!(response, ControlResponse::Seat { seat_id: 2, .. }));
        release_tx.send(()).expect("release A");
        holder.join().expect("holder");
        match batch.join().expect("batch") {
            ControlResponse::Seats { seats } => assert_eq!(seats.len(), 2),
            other => panic!("expected seat list, got {other:?}"),
        }
        supervisor.stop();
    }
}
