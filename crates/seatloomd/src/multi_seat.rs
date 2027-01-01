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
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use seatloom_core::credential::CredentialSigner;
use seatloom_core::{
    Authenticator, Engine, EngineConfig, PresentationBackend, SeatConfig, SessionLauncher,
    SystemClock,
};
use seatloom_domain_host::{ControlChannel, ControlPeer, SupervisorBinding};

use crate::control::{self, ControlResponse, SeatRecord, SeatStatusItem, SeatTarget};
use crate::display_manager::{
    DisplayCommandQueue, DisplayManager, DisplayManagerConfig, DisplayOutput,
};
use crate::ops_access::{is_operations_role, ControlRoleProof, DenyAllRoles, RoleCheck};
use crate::proc::ProcVerifier;
use crate::render_plane::{RenderDeviceProvider, SystemRenderDeviceProvider};
use crate::server::{self, DaemonConfig, DaemonHandle, TrustedInputQueue};

use crate::vt::VtProof;

pub struct SeatFlags {
    quarantined: AtomicBool,
    vt_proof: Option<Arc<VtProof>>,
}

type SeatRoutes =
    Arc<Mutex<BTreeMap<u64, (Arc<Mutex<Engine>>, Arc<DaemonHandle>, Arc<SeatFlags>)>>>;

/// Real underlying device identity for shared-card detection. `rdev` catches
/// aliases, symlinks and different node paths that resolve to the same DRM
/// device; the GPU parent and connector topology keep two nodes of one GPU in
/// the same control domain. Canonical path is the fallback without metadata.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct DeviceIdentity {
    key: String,
}

impl DeviceIdentity {
    pub fn key(&self) -> &str {
        &self.key
    }

    pub fn from_key(key: impl Into<String>) -> Self {
        DeviceIdentity { key: key.into() }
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
    let topology = rdev
        .map(|rdev| {
            let major = nix::sys::stat::major(rdev);
            let minor = nix::sys::stat::minor(rdev);
            let sys = PathBuf::from(format!("/sys/dev/char/{major}:{minor}"));
            let parent = std::fs::canonicalize(sys.join("device")).ok();
            let mut connectors: Vec<String> = std::fs::canonicalize(&sys)
                .ok()
                .and_then(|real| {
                    let name = real.file_name()?.to_str()?.to_string();
                    let number = name.strip_prefix("card")?;
                    if number.is_empty() || !number.chars().all(|ch| ch.is_ascii_digit()) {
                        return None;
                    }
                    let prefix = format!("{name}-");
                    let mut found = Vec::new();
                    for entry in std::fs::read_dir("/sys/class/drm").ok()?.flatten() {
                        let name = entry.file_name().to_string_lossy().into_owned();
                        if name.starts_with(&prefix) {
                            found.push(name);
                        }
                    }
                    Some(found)
                })
                .unwrap_or_default();
            connectors.sort();
            (parent, connectors)
        })
        .unwrap_or((None, Vec::new()));
    DeviceIdentity {
        key: match (topology.0, rdev) {
            (Some(parent), _) => format!(
                "gpu:{}|connectors:{}",
                parent.display(),
                topology.1.join(",")
            ),
            (None, Some(rdev)) => format!("rdev:{rdev}"),
            (None, None) => format!("path:{canonical}"),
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
    render_plane: Option<Arc<Mutex<crate::render_plane::RenderPlane>>>,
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
        trusted_supervisor: Option<SupervisorBinding>,
        domain_host_launch: Option<crate::domain_supervision::DomainHostLaunch>,
    ) -> io::Result<Self> {
        Self::start_inner(
            spec,
            seat,
            display_outputs,
            backend,
            producer_socket,
            control_socket,
            authority_uid,
            managed_display,
            display,
            quarantined,
            vt_proof,
            device_card,
            trusted_supervisor,
            domain_host_launch,
            false,
            None,
        )
    }

    /// Formal managed entry: installs the production render-plane coordinator
    /// around the real producer and control paths.
    #[allow(clippy::too_many_arguments)]
    pub fn start_managed(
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
        trusted_supervisor: Option<SupervisorBinding>,
        domain_host_launch: Option<crate::domain_supervision::DomainHostLaunch>,
        render_provider: Arc<dyn RenderDeviceProvider>,
    ) -> io::Result<Self> {
        Self::start_inner(
            spec,
            seat,
            display_outputs,
            backend,
            producer_socket,
            control_socket,
            authority_uid,
            managed_display,
            display,
            quarantined,
            vt_proof,
            device_card,
            trusted_supervisor,
            domain_host_launch,
            true,
            Some(render_provider),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn start_inner(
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
        trusted_supervisor: Option<SupervisorBinding>,
        domain_host_launch: Option<crate::domain_supervision::DomainHostLaunch>,
        enable_render_plane: bool,
        render_provider: Option<Arc<dyn RenderDeviceProvider>>,
    ) -> io::Result<Self> {
        let render_plane = if enable_render_plane && managed_display && !quarantined {
            let provider = render_provider.unwrap_or_else(|| {
                Arc::new(SystemRenderDeviceProvider) as Arc<dyn RenderDeviceProvider>
            });
            Some(Arc::new(Mutex::new(
                crate::render_plane::RenderPlane::with_provider(&seat.outputs, provider),
            )))
        } else {
            None
        };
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
        let system_seat = spec.name.clone();
        let handle = server::start_with_engine_producer_only_named(
            DaemonConfig {
                producer_socket,
                control_socket,
                seat,
                authority_uid,
                trusted_supervisor,
            },
            engine,
            managed_display,
            vt_proof.clone(),
            domain_host_launch,
            render_plane.clone(),
            Some(system_seat),
        )?;
        let engine = handle.engine();
        let authority = handle.revocation_authority();
        let commands = handle.display_commands();
        let trusted = handle.trusted_input_handle();
        let mut display_manager = None;
        let mut gate = None;
        let mut display_thread = None;
        let shutdown = Arc::new(AtomicBool::new(false));
        if let Some((config, auth, launcher, auto_poll)) = display {
            let mut manager = DisplayManager::with_authority(
                engine.clone(),
                display_outputs,
                config,
                auth,
                launcher,
                trusted.clone(),
                Some(commands.clone()),
                authority,
            );
            manager.set_domain_hosts(handle.domain_hosts());
            manager.set_session_control_path(handle.session_control_path());
            if let Some(plane) = &render_plane {
                manager.set_render_plane(plane.clone());
            }
            gate = Some(manager.gate());
            if !quarantined {
                manager
                    .start()
                    .map_err(|err| io::Error::other(err.to_string()))?;
                let manager = Arc::new(Mutex::new(manager));
                if auto_poll {
                    let worker = manager.clone();
                    let worker_shutdown = shutdown.clone();
                    let render_sink = handle.device_input();
                    let render_plane_for_poll = render_plane.clone();
                    display_thread = Some(
                        thread::Builder::new()
                            .name(format!("seatloom-display-{}", spec.seat_id))
                            .spawn(move || {
                                while !worker_shutdown.load(Ordering::SeqCst) {
                                    worker.lock().expect("display manager").poll();
                                    sync_render_availability(
                                        &render_sink,
                                        render_plane_for_poll.as_ref(),
                                    );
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
            render_plane,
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

    pub fn control_request(
        &self,
        target: SeatTarget,
        request: crate::control::ControlRequest,
    ) -> ControlResponse {
        dispatch_targeted(
            self.handle.as_ref(),
            &self.engine,
            &self.flags,
            target,
            request,
            crate::domain::self_peer(),
            None,
        )
    }

    /// Isolate a live Seat when a newly discovered Seat is proven to share its
    /// DRM card. The display thread stops and no further effect can commit.
    pub fn quarantine_live(&mut self) {
        isolate_runtime(
            &self.engine,
            self.gate.as_ref(),
            self.flags.vt_proof.as_ref(),
            self.render_plane.as_ref(),
        );
        self.flags.quarantined.store(true, Ordering::SeqCst);
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(worker) = self.display_thread.take() {
            let _ = worker.join();
        }
    }

    pub fn device_card(&self) -> Option<&str> {
        self.device_card.as_deref()
    }

    pub fn render_plane(&self) -> Option<Arc<Mutex<crate::render_plane::RenderPlane>>> {
        self.render_plane.clone()
    }

    pub fn configure_managed_render_device(
        &self,
        node: &crate::managed_session::DeviceNode,
        outputs: &[u64],
    ) -> Result<(), String> {
        let result = self
            .render_plane
            .as_ref()
            .ok_or_else(|| "managed render plane is not enabled".to_string())?
            .lock()
            .expect("render plane lock")
            .configure_managed_device(node, outputs);
        // A display-only managed node still installs the software proof even
        // when hardware configuration reports NotReady, so the effective path
        // comes from the plane state rather than from this result.
        self.sync_render_availability();
        result
    }

    pub fn sync_render_availability(&self) {
        sync_render_availability(&self.handle.device_input(), self.render_plane.as_ref());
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
        self.sync_render_availability();
    }

    pub fn stop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        self.handle.stop();
        if let Some(worker) = self.display_thread.take() {
            let _ = worker.join();
        }
    }
}

/// Isolate a Seat through its shared live handles. Used by the managed logind
/// worker when authority is lost after startup as well as by runtime quarantine.
pub fn isolate_runtime(
    engine: &Arc<Mutex<Engine>>,
    gate: Option<&Arc<crate::starter::StartGate>>,
    vt_proof: Option<&Arc<crate::vt::VtProof>>,
    render_plane: Option<&Arc<Mutex<crate::render_plane::RenderPlane>>>,
) {
    if let Some(gate) = gate {
        gate.force_seal();
    }
    {
        let mut engine = engine.lock().expect("engine lock");
        engine.seal_effects();
        engine.system_mut().quarantine();
        engine.set_render_available(false);
        for output_id in engine.output_ids() {
            engine.quarantine_output(output_id, seatloom_core::QuarantineReason::StopScanUnproven);
        }
    }
    if let Some(plane) = render_plane {
        let mut plane = plane.lock().expect("render plane lock");
        let outputs = plane.outputs();
        for output_id in outputs {
            plane.quarantine_output(output_id);
        }
    }
    if let Some(proof) = vt_proof {
        proof.invalidate();
    }
}

impl Drop for SeatRuntime {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
    }
}

fn sync_render_availability(
    sink: &crate::server::DeviceInputSink,
    render_plane: Option<&Arc<Mutex<crate::render_plane::RenderPlane>>>,
) {
    let available = render_plane.is_some_and(|plane| {
        plane
            .lock()
            .expect("render plane lock")
            .render_path_available()
    });
    sink.set_render_available(available);
}

/// Supervisor state. It deliberately has no shared Engine lock: only map
/// lookup and routing live here.
pub struct SeatSupervisor {
    seats: BTreeMap<u64, SeatRuntime>,
    routes: SeatRoutes,
    public_control: PathBuf,
    authority_uid: u32,
    roles: Arc<dyn ControlRoleProof>,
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
            roles: Arc::new(DenyAllRoles),
            shutdown: Arc::new(AtomicBool::new(false)),
            listener_thread: None,
        }
    }

    pub fn set_control_roles(&mut self, roles: Arc<dyn ControlRoleProof>) {
        self.roles = roles;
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

    /// Retire one Seat: stop its runtime and drop it from both the seat set
    /// and the routing table. The caller seals the Engine and closes the
    /// managed session before this call.
    pub fn remove(&mut self, seat_id: u64) -> Option<SeatRuntime> {
        self.routes.lock().expect("seat routes").remove(&seat_id);
        self.seats.remove(&seat_id)
    }

    pub fn start_public_control(&mut self) -> io::Result<()> {
        let _ = std::fs::remove_file(&self.public_control);
        let listener = UnixListener::bind(&self.public_control)?;
        listener.set_nonblocking(true)?;
        // Callers are authenticated by the control-role proof and kernel peer
        // credentials; the socket mode itself must allow a declared
        // non-privileged role running under a different UID to connect.
        std::fs::set_permissions(&self.public_control, std::fs::Permissions::from_mode(0o666))?;
        let seats = self.routes.clone();
        let shutdown = self.shutdown.clone();
        let authority_uid = self.authority_uid;
        let roles = self.roles.clone();
        self.listener_thread = Some(
            thread::Builder::new()
                .name("seatloom-supervisor-control".to_string())
                .spawn(move || {
                    let active = Arc::new(AtomicUsize::new(0));
                    while !shutdown.load(Ordering::SeqCst) {
                        match listener.accept() {
                            Ok((stream, _)) => {
                                let Some(slot) =
                                    control::ControlConnectionSlot::acquire(active.clone())
                                else {
                                    drop(stream);
                                    continue;
                                };
                                if stream
                                    .set_read_timeout(Some(control::SUPERVISOR_FRAME_TIMEOUT))
                                    .is_err()
                                    || stream
                                        .set_write_timeout(Some(control::SUPERVISOR_FRAME_TIMEOUT))
                                        .is_err()
                                {
                                    drop(slot);
                                    continue;
                                }
                                let seats = seats.clone();
                                let roles = roles.clone();
                                let _ = thread::Builder::new()
                                    .name("seatloom-public-control-client".to_string())
                                    .spawn(move || {
                                        let _slot = slot;
                                        let _ = serve_control_client(
                                            stream,
                                            &seats,
                                            authority_uid,
                                            roles.as_ref(),
                                        );
                                    });
                            }
                            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                                thread::sleep(Duration::from_millis(20));
                            }
                            Err(_) => thread::sleep(Duration::from_millis(20)),
                        }
                    }
                })?,
        );
        Ok(())
    }

    /// Route one control frame in-process. The public listener authenticates
    /// the original peer once; no second internal socket exists to bypass it.
    pub fn route_control(&self, value: serde_json::Value) -> ControlResponse {
        route_value(
            &self.routes,
            value,
            crate::domain::self_peer(),
            self.authority_uid,
            self.roles.as_ref(),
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

fn route_value(
    seats: &SeatRoutes,
    value: serde_json::Value,
    peer: ControlPeer,
    authority_uid: u32,
    roles: &dyn ControlRoleProof,
) -> ControlResponse {
    let unauthorized = || ControlResponse::Err {
        error: "unauthorized".to_string(),
    };
    match control::parse_supervisor_request(value) {
        Err(()) => unavailable(),
        Ok(control::SupervisorRequest::SeatStatusBatch(items)) => {
            if peer.uid != authority_uid {
                return unauthorized();
            }
            batch_status(seats, &items)
        }
        Ok(control::SupervisorRequest::Untargeted(request)) => {
            if is_snapshot_request(&request) {
                let role = match roles.verify(&peer) {
                    RoleCheck::Allowed(role) if is_operations_role(Some(role.as_str())) => role,
                    RoleCheck::Unavailable(stage) => {
                        return server::unavailable_authority_response(&request, &stage)
                    }
                    _ => return unauthorized(),
                };
                return dispatch_untargeted(seats, request, peer, Some(role.as_str()));
            }
            if peer.uid != authority_uid {
                return unauthorized();
            }
            dispatch_untargeted(seats, request, peer, None)
        }
        Ok(control::SupervisorRequest::Targeted { target, request }) => {
            let role = if is_snapshot_request(&request) {
                match roles.verify(&peer) {
                    RoleCheck::Allowed(role) if is_operations_role(Some(role.as_str())) => {
                        Some(role)
                    }
                    RoleCheck::Unavailable(stage) => {
                        return server::unavailable_authority_response(&request, &stage)
                    }
                    _ => return unauthorized(),
                }
            } else {
                if peer.uid != authority_uid {
                    return unauthorized();
                }
                None
            };
            let target_runtime = seats
                .lock()
                .expect("seat routes")
                .get(&target.seat_id)
                .cloned();
            let Some((engine, handle, flags)) = target_runtime else {
                return unavailable();
            };
            dispatch_targeted(
                &handle,
                &engine,
                &flags,
                target,
                request,
                peer,
                role.as_deref(),
            )
        }
    }
}

fn is_snapshot_request(request: &crate::control::ControlRequest) -> bool {
    matches!(
        request,
        crate::control::ControlRequest::SupportInfo
            | crate::control::ControlRequest::GetCapabilitySnapshot
    )
}

fn dispatch_untargeted(
    seats: &SeatRoutes,
    request: crate::control::ControlRequest,
    peer: ControlPeer,
    ops_role: Option<&str>,
) -> ControlResponse {
    match request {
        crate::control::ControlRequest::SeatStatus => legacy_seat_status(seats),
        crate::control::ControlRequest::SupportInfo
        | crate::control::ControlRequest::GetCapabilitySnapshot => {
            if !is_operations_role(ops_role) {
                return ControlResponse::Err {
                    error: "unauthorized".to_string(),
                };
            }
            let Some((primary, snapshot)) = aggregate_snapshot_sources(seats) else {
                return match request {
                    crate::control::ControlRequest::SupportInfo => ControlResponse::Support {
                        json: crate::support_info::zero_seat_report(),
                    },
                    _ => ControlResponse::CapabilitySnapshot {
                        json: crate::support_info::zero_seat_snapshot_json(),
                    },
                };
            };
            match request {
                crate::control::ControlRequest::SupportInfo => {
                    let engine = primary.lock().expect("engine lock");
                    ControlResponse::Support {
                        json: crate::support_info::runtime_report_with_snapshot(&engine, snapshot),
                    }
                }
                _ => ControlResponse::CapabilitySnapshot {
                    json: crate::support_info::capability_snapshot_json_from(&snapshot),
                },
            }
        }
        crate::control::ControlRequest::EnableTier { .. }
        | crate::control::ControlRequest::TraceDump => {
            let target = seats.lock().expect("seat routes").values().next().cloned();
            match target {
                Some((_, handle, _)) => {
                    handle.control_request_with_peer_role(request, peer, ops_role)
                }
                None => unavailable(),
            }
        }
        request if crate::domain::is_domain_request(&request) => {
            // An untargeted domain-host request can only be resolved when a
            // single Seat owns the ledger; multi-Seat callers target the Seat
            // through the supervisor envelope.
            let target = {
                let routes = seats.lock().expect("seat routes");
                if routes.len() == 1 {
                    routes.values().next().map(|(_, handle, _)| handle.clone())
                } else {
                    None
                }
            };
            match target {
                Some(handle) => handle.control_request_with_peer(request, peer),
                None => unavailable(),
            }
        }
        _ => unavailable(),
    }
}

fn aggregate_snapshot_sources(
    seats: &SeatRoutes,
) -> Option<(
    Arc<Mutex<Engine>>,
    seatloom_core::support::CapabilitySnapshot,
)> {
    let routes: Vec<_> = seats
        .lock()
        .expect("seat routes")
        .iter()
        .map(|(id, (engine, handle, _))| (*id, engine.clone(), handle.clone()))
        .collect();
    let (_, primary, _) = routes.first()?.clone();
    let mut sources = Vec::with_capacity(routes.len());
    let mut backend_index_offset = 0;
    for (_, engine, handle) in &routes {
        let engine = engine.lock().expect("engine lock");
        let plane = handle.render_plane();
        let plane = plane
            .as_ref()
            .map(|plane| plane.lock().expect("render plane lock"));
        let source = crate::support_info::snapshot_source(
            &engine,
            plane.as_deref(),
            handle.system_seat(),
            backend_index_offset,
        );
        backend_index_offset += source.backend_count();
        sources.push(source);
    }
    let snapshot = crate::support_info::aggregate_snapshot(sources);
    Some((primary, snapshot))
}

fn legacy_seat_status(seats: &SeatRoutes) -> ControlResponse {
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
    ControlResponse::Seats { seats: records }
}

#[cfg(test)]
type BatchBoundaryProbe = (usize, u64, std::sync::mpsc::Sender<()>);

#[cfg(test)]
static BATCH_BOUNDARY_PROBE: Mutex<Option<BatchBoundaryProbe>> = Mutex::new(None);

#[cfg(test)]
fn notify_batch_engine_boundary(item_count: usize, seat_id: u64) {
    let probe = BATCH_BOUNDARY_PROBE.lock().expect("batch boundary probe");
    if let Some((expected_count, expected_seat, sender)) = probe.as_ref() {
        if *expected_count == item_count && *expected_seat == seat_id {
            let _ = sender.send(());
        }
    }
}

fn batch_status(seats: &SeatRoutes, items: &[Option<SeatTarget>]) -> ControlResponse {
    let snapshot = seats
        .lock()
        .expect("seat routes")
        .iter()
        .map(|(id, (engine, _, _))| (*id, engine.clone()))
        .collect::<Vec<_>>();
    let mut cached: BTreeMap<u64, (u32, String)> = BTreeMap::new();
    let mut results = Vec::with_capacity(items.len());
    for item in items {
        let Some(target) = item else {
            results.push(SeatStatusItem::Unavailable);
            continue;
        };
        let Some((_, engine)) = snapshot.iter().find(|(id, _)| *id == target.seat_id) else {
            results.push(SeatStatusItem::Unavailable);
            continue;
        };
        let (generation, state) = match cached.get(&target.seat_id) {
            Some(record) => record.clone(),
            None => {
                #[cfg(test)]
                notify_batch_engine_boundary(items.len(), target.seat_id);
                let engine = engine.lock().expect("engine lock");
                let record = (
                    engine.system().lifecycle().seat_generation(),
                    engine.system().state().label().to_string(),
                );
                cached.insert(target.seat_id, record.clone());
                record
            }
        };
        if target.seat_generation != generation {
            results.push(SeatStatusItem::Unavailable);
        } else {
            results.push(SeatStatusItem::Seat {
                seat_id: target.seat_id,
                seat_generation: generation,
                state,
            });
        }
    }
    ControlResponse::SeatStatusBatch { results }
}

fn dispatch_targeted(
    handle: &DaemonHandle,
    engine: &Arc<Mutex<Engine>>,
    flags: &SeatFlags,
    target: SeatTarget,
    request: crate::control::ControlRequest,
    peer: ControlPeer,
    ops_role: Option<&str>,
) -> ControlResponse {
    {
        let engine = engine.lock().expect("engine lock");
        if engine.seat_id() != target.seat_id
            || engine.system().lifecycle().seat_generation() != target.seat_generation
        {
            return unavailable();
        }
    }
    if !control::request_binds_target(target, &request) {
        return unavailable();
    }
    if matches!(request, crate::control::ControlRequest::SeatStatus) {
        return handle.control_request_targeted_with_peer(target, request, peer);
    }
    if handle.is_managed() && server::manages_low_level(&request) {
        return handle.control_request_targeted_with_peer(target, request, peer);
    }
    if flags.quarantined.load(Ordering::SeqCst) {
        return unavailable();
    }
    handle.control_request_targeted_with_peer_role(target, request, peer, ops_role)
}

fn serve_control_client(
    mut stream: UnixStream,
    seats: &SeatRoutes,
    authority_uid: u32,
    roles: &dyn ControlRoleProof,
) -> io::Result<()> {
    let peer = nix::sys::socket::getsockopt(&stream, nix::sys::socket::sockopt::PeerCredentials)
        .ok()
        .and_then(|credentials| {
            let uid = credentials.uid();
            let pid = credentials.pid() as u32;
            if pid == 0 {
                return None;
            }
            Some(ControlPeer {
                channel: ControlChannel::Supervisor,
                pid,
                start_time: crate::proc::process_start_time(pid)?,
                uid,
            })
        });
    let Some(peer) = peer else {
        let body = serde_json::to_vec(&ControlResponse::Err {
            error: "unauthorized".to_string(),
        })
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
        control::write_frame(&mut stream, &body)?;
        return Ok(());
    };
    loop {
        let mut reader =
            control::DeadlineReader::new(&mut stream, control::SUPERVISOR_FRAME_TIMEOUT);
        let Some(body) = control::read_frame(&mut reader)? else {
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
        let response = route_value(seats, value, peer, authority_uid, roles);
        control::write_frame(
            &mut stream,
            &serde_json::to_vec(&response)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?,
        )?;
    }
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
pub(crate) mod tests {
    use super::*;
    use std::os::fd::BorrowedFd;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc::channel;
    use std::time::Instant;

    use seatloom_core::auth::{AuthPermit, PendingAuthentication};
    use seatloom_core::{
        AuthDecision, AuthRequest, BackendDecision, BackendError, BackendFrame, FirstFrameProof,
        GreeterPhase, HeadlessBackend, Inbound, IssueRequest, LoginSession, OutputConfig,
        PeerIdentity, PendingSession, RouteFacts, SeatState, SessionError, SessionLaunch,
        SystemLayer, UserIdentity,
    };
    use seatloom_protocol::{ActivateProducer, Hello, Message, VersionRange};

    use crate::control::{ControlRequest, ControlResponse, TrustedInputEvent};
    use crate::display_manager::{DisplayCommand, DisplayManagerConfig};
    use crate::effect::AuthorityKind;
    use crate::render_workers::{ManagedRenderDeviceProvider, ManagedRenderWorkerConfig};

    fn managed_worker_fixture(
        root: &std::path::Path,
    ) -> (
        crate::managed_session::DeviceNode,
        Arc<ManagedRenderDeviceProvider>,
        PathBuf,
    ) {
        let sysfs = root.join("sysfs");
        let parent = sysfs.join("devices/pci0000:00/0000:00:02.0");
        let render = sysfs.join("class/drm/renderD128");
        std::fs::create_dir_all(&parent).expect("gpu parent");
        std::fs::create_dir_all(&render).expect("render node");
        symlink(&parent, render.join("device")).expect("render device link");
        let parent = std::fs::canonicalize(parent).expect("canonical gpu parent");
        let device = crate::managed_session::DeviceNode {
            major: 226,
            minor: 0,
            rdev: 226,
            gpu_parent: Some(parent),
            connectors: vec!["DP-1".to_string()],
        };
        let mode_file = root.join("worker-mode");
        let profile_file = root.join("profiles.json");
        let executable = root.join("render-worker");
        let script = format!(
            "#!/bin/sh\n\
             [ \"$(cat {mode})\" = absent ] && exit 1\n\
             IFS= read -r req\n\
             gpu=$(printf '%s' \"$req\" | sed -n 's/.*\"gpu_generation\":\\([0-9][0-9]*\\).*/\\1/p')\n\
             worker=$(printf '%s' \"$req\" | sed -n 's/.*\"worker_generation\":\\([0-9][0-9]*\\).*/\\1/p')\n\
             printf '{{\"gpu_generation\":%s,\"worker_generation\":%s,\"proofs\":[{{\"api\":\"vulkan\",\"fence_proven\":true,\"acquire_proven\":true,\"release_proven\":true,\"formats\":[{{\"fourcc\":{fourcc},\"modifier\":0}}],\"sync_types\":[1],\"max_width\":4096,\"max_height\":4096,\"effects\":[]}}],\"software\":null}}\\n' \"$gpu\" \"$worker\"\n\
             while [ ! -f {stop} ]; do sleep 0.02; done\n",
            mode = mode_file.display(),
            fourcc = seatloom_core::FOURCC_XR24,
            stop = root.join("worker-stop").display(),
        );
        std::fs::write(&executable, script).expect("worker script");
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700))
            .expect("worker mode");
        std::fs::write(&mode_file, "current").expect("worker mode file");
        let profiles = serde_json::json!({
            "schema_version": 1,
            "profiles": [{
                "device_identity": device.control_domain(),
                "api": "vulkan",
                "fourcc": seatloom_core::FOURCC_XR24,
                "modifier": 0,
                "sync": 1,
                "profile_version": 1,
                "evidence_digest": "reset-test-proof",
                "validated_at_ns": 1,
                "submit_reserve_ns": 1_000_000,
                "verified_cost_bound_ns": 1_000_000,
                "target_ns": 10_000_000,
                "max_queue_depth": 4,
            }]
        });
        std::fs::write(&profile_file, profiles.to_string()).expect("profile file");
        std::fs::set_permissions(&profile_file, std::fs::Permissions::from_mode(0o600))
            .expect("profile mode");
        let provider = Arc::new(ManagedRenderDeviceProvider::with_worker(
            ManagedRenderWorkerConfig {
                executable,
                profiles: profile_file,
                sysfs_root: sysfs,
                service_uid: None,
                probe_timeout: std::time::Duration::from_secs(5),
            },
        ));
        (device, provider, mode_file)
    }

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

    /// Authentication that succeeds with the test process's own uid, so the
    /// engine's real `ProcVerifier` accepts the launch proof.
    struct SuccessAuth {
        uid: u32,
        gid: u32,
    }
    struct SuccessPending {
        decision: AuthDecision,
    }
    impl PendingAuthentication for SuccessPending {
        fn finish(self: Box<Self>, permit: &mut dyn AuthPermit) -> AuthDecision {
            if !matches!(&self.decision, AuthDecision::Success { .. }) {
                return self.decision;
            }
            let mut opened = || 0;
            if permit
                .permit(seatloom_core::AuthStage::Credentials, &mut opened)
                .is_none()
            {
                return AuthDecision::Unavailable("attempt is no longer current".to_string());
            }
            if permit
                .permit(seatloom_core::AuthStage::Session, &mut opened)
                .is_none()
            {
                return AuthDecision::Unavailable("attempt is no longer current".to_string());
            }
            self.decision
        }
    }
    impl Authenticator for SuccessAuth {
        fn start(&self, _request: AuthRequest) -> Result<Box<dyn PendingAuthentication>, String> {
            Ok(Box::new(SuccessPending {
                decision: AuthDecision::Success {
                    identity: UserIdentity {
                        name: "alice".to_string(),
                        uid: self.uid,
                        gid: self.gid,
                        home: PathBuf::from("/home/tester"),
                        shell: PathBuf::from("/bin/sh"),
                        pam_env: Vec::new(),
                    },
                    session: None,
                },
            }))
        }
    }

    /// Launches a stub session that reports the test process itself, so the
    /// engine can verify the compositor process against `/proc` and issue the
    /// real one-time producer credential.
    struct StubLoginSession {
        pid: u32,
    }
    impl LoginSession for StubLoginSession {
        fn pid(&self) -> u32 {
            self.pid
        }

        fn try_wait(&mut self) -> Result<Option<std::process::ExitStatus>, SessionError> {
            Ok(None)
        }

        fn terminate(&mut self) {}
    }
    struct RealPidPending;
    impl PendingSession for RealPidPending {
        fn pid(&self) -> u32 {
            std::process::id()
        }

        fn finish(
            self: Box<Self>,
            credential: &mut dyn FnMut(u32, u64) -> Result<Vec<u8>, String>,
        ) -> Result<Box<dyn LoginSession>, SessionError> {
            let pid = std::process::id();
            let start_time = crate::proc::process_start_time(pid)
                .ok_or_else(|| SessionError::Unavailable("no process start time".to_string()))?;
            credential(pid, start_time).map_err(SessionError::Unavailable)?;
            Ok(Box::new(StubLoginSession { pid }))
        }

        fn terminate(&mut self) {}
    }
    struct RealPidLauncher;
    impl SessionLauncher for RealPidLauncher {
        fn spawn(&self, _request: &SessionLaunch) -> Result<Box<dyn PendingSession>, SessionError> {
            Ok(Box::new(RealPidPending))
        }
    }

    fn desktop_config(name: &str) -> SeatDisplayDeps {
        let own_pid = std::process::id();
        let uid = crate::proc::process_uid(own_pid)
            .unwrap_or_else(|| nix::unistd::Uid::effective().as_raw());
        let gid = nix::unistd::Gid::effective().as_raw();
        (
            DisplayManagerConfig {
                host_label: "testhost".to_string(),
                seat_name: name.to_string(),
                pam_service: "seatloom".to_string(),
                session_command: Some(std::path::PathBuf::from("/usr/libexec/seatloom-session")),
                session_args: Vec::new(),
                input_available: true,
                rescue_available: false,
                osk_available: false,
                preparation_timeout: Duration::from_secs(5),
                auth_timeout: Duration::from_secs(5),
                login_accept_timeout: Duration::from_secs(5),
                config_generation: "deployment".to_string(),
            },
            Some(Arc::new(SuccessAuth { uid, gid }) as Arc<dyn Authenticator>),
            Some(Arc::new(RealPidLauncher) as Arc<dyn SessionLauncher>),
            false,
        )
    }

    fn start_desktop_runtime(
        dir: &Path,
        id: u64,
        name: &str,
        backend: Box<dyn PresentationBackend>,
        vt_proven: bool,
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
            Some(desktop_config(name)),
            false,
            if vt_proven {
                Some(Arc::new(VtProof::new(true)))
            } else {
                None
            },
            None,
            // Production startup configures the daemon as the trusted
            // supervisor, and a managed login is refused unless that
            // supervisor can bind the launch session.
            Some(crate::domain::self_binding()),
            None,
        )
        .expect("seat runtime")
    }

    fn code_for(character: char) -> Option<u32> {
        Some(match character {
            'a' => 30,
            'b' => 48,
            'c' => 46,
            'd' => 32,
            'e' => 18,
            'f' => 33,
            'g' => 34,
            'h' => 35,
            'i' => 23,
            'j' => 36,
            'k' => 37,
            'l' => 38,
            'm' => 50,
            'n' => 49,
            'o' => 24,
            'p' => 25,
            'q' => 16,
            'r' => 19,
            's' => 31,
            't' => 20,
            'u' => 22,
            'v' => 47,
            'w' => 17,
            'x' => 45,
            'y' => 21,
            'z' => 44,
            '0' => 11,
            '1' => 2,
            '2' => 3,
            '3' => 4,
            '4' => 5,
            '5' => 6,
            '6' => 7,
            '7' => 8,
            '8' => 9,
            '9' => 10,
            _ => return None,
        })
    }

    fn press_display(runtime: &SeatRuntime, code: u32) {
        let display = runtime.display().expect("display manager");
        let challenge = display.lock().expect("display manager").view().challenge();
        let (challenge_id, challenge_generation) = challenge
            .map(|challenge| (challenge.id, challenge.generation))
            .unwrap_or((0, 0));
        for pressed in [true, false] {
            display
                .lock()
                .expect("display manager")
                .handle_event(&TrustedInputEvent {
                    challenge_id,
                    challenge_generation,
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

    fn type_into_display(runtime: &SeatRuntime, text: &str) {
        for character in text.chars() {
            let Some(code) = code_for(character) else {
                continue;
            };
            press_display(runtime, code);
        }
    }

    fn submit_login(runtime: &SeatRuntime, account: &str, secret: &str) {
        type_into_display(runtime, account);
        press_display(runtime, 28);
        type_into_display(runtime, secret);
        press_display(runtime, 28);
    }

    fn poll_until(runtime: &SeatRuntime, check: impl Fn(&SeatRuntime) -> bool) {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while std::time::Instant::now() < deadline {
            runtime.poll_once();
            if check(runtime) {
                return;
            }
            thread::sleep(Duration::from_millis(10));
        }
        panic!("condition not reached");
    }

    fn activate_desktop_producer(runtime: &SeatRuntime) -> u64 {
        let own_pid = std::process::id();
        let own_start_time =
            crate::proc::process_start_time(own_pid).expect("test process start time");
        let own_uid = crate::proc::process_uid(own_pid)
            .unwrap_or_else(|| nix::unistd::Uid::effective().as_raw());
        let engine = runtime.engine();
        let credential = engine
            .lock()
            .expect("engine")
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
            .expect("credential");
        let conn = engine
            .lock()
            .expect("engine")
            .open_connection(PeerIdentity {
                pid: own_pid,
                uid: own_uid,
                gid: nix::unistd::Gid::effective().as_raw(),
                start_time: Some(own_start_time),
            });
        let hello = Message::Hello(Hello {
            versions: vec![VersionRange {
                major: 1,
                minor_min: 0,
                minor_max: 2,
            }],
            required: vec!["buffer.v1".to_string()],
            optional: Vec::new(),
        });
        let welcome = engine.lock().expect("engine").handle(
            conn,
            Inbound {
                message: hello,
                request_id: 1,
                generation: 0,
                fds: Vec::new(),
            },
        );
        assert!(matches!(welcome.out[0].message, Message::Welcome(_)));
        let activated = engine.lock().expect("engine").handle(
            conn,
            Inbound {
                message: Message::ActivateProducer(ActivateProducer { credential }),
                request_id: 2,
                generation: 0,
                fds: Vec::new(),
            },
        );
        assert!(!activated.close, "producer must activate");
        match activated.out.into_iter().next().map(|wire| wire.message) {
            Some(Message::ProducerActive(active)) => active.producer_id,
            other => panic!("expected producer active, got {other:?}"),
        }
    }

    fn enter_desktop(runtime: &SeatRuntime) {
        submit_login(runtime, "alice", "hunter2");
        poll_until(runtime, |runtime| {
            runtime
                .display()
                .expect("display manager")
                .lock()
                .expect("display manager")
                .view()
                .phase()
                == GreeterPhase::Preparing
        });
        poll_until(runtime, |runtime| {
            runtime
                .display()
                .expect("display manager")
                .lock()
                .expect("display manager")
                .active_session()
                .is_some()
        });
        let producer_id = activate_desktop_producer(runtime);
        runtime.poll_once();
        assert_eq!(runtime.state(), SeatState::Preparing);
        {
            let engine_arc = runtime.engine();
            let mut engine = engine_arc.lock().expect("engine");
            engine.system_mut().first_frame_presented(
                FirstFrameProof::current(true, true, true, true, true),
                RouteFacts {
                    domain: 1,
                    producer_id,
                    authorization_generation: 1,
                },
            );
        }
        poll_until(runtime, |runtime| runtime.state() == SeatState::Desktop);
    }

    fn seat_snapshot(runtime: &SeatRuntime) -> (SeatState, Option<(u64, u32)>, usize, bool, bool) {
        let engine_arc = runtime.engine();
        let engine = engine_arc.lock().expect("engine");
        (
            engine.system().state(),
            engine.system().trusted_challenge(),
            engine.system().trusted_layers(1).len(),
            engine.system().is_normal_input_sealed(),
            engine.active_producer_for(1),
        )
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
                osk_available: false,
                preparation_timeout: Duration::from_secs(5),
                auth_timeout: Duration::from_secs(5),
                login_accept_timeout: Duration::from_secs(5),
                config_generation: "deployment".to_string(),
            },
            Some(Arc::new(DenyAuth) as Arc<dyn Authenticator>),
            Some(Arc::new(NoLauncher) as Arc<dyn SessionLauncher>),
            false,
        )
    }

    pub(crate) fn start_runtime(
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

    pub(crate) fn start_runtime_with_proof(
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
            Some(crate::domain::self_binding()),
            None,
        )
        .expect("seat runtime")
    }

    fn start_unmanaged_runtime_with_proof(
        dir: &Path,
        id: u64,
        name: &str,
        backend: Box<dyn PresentationBackend>,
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
            Vec::new(),
            backend,
            dir.join(format!("producer-{id}.sock")),
            dir.join(format!("control-{id}.sock")),
            uid,
            false,
            None,
            false,
            vt_proof,
            None,
            None,
            None,
        )
        .expect("seat runtime")
    }

    pub(crate) fn stub_backend() -> (Box<dyn PresentationBackend>, Arc<AtomicUsize>) {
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
        assert!(a
            .commands()
            .enqueue(DisplayCommand::Authority(AuthorityKind::ControlPlaneLost {
                safe_state_proven: false,
            })));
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
        b.engine().lock().expect("engine").system_mut().suspend();
        b.poll_once();
        assert_eq!(b.state(), SeatState::Paused);
        assert_eq!(a.state(), SeatState::Quarantined);
        assert!(b.commands().enqueue(DisplayCommand::Resume {
            device_reprobed: true,
            new_device_generation: 0,
        }));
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
        control::write_request(
            &mut stream,
            &ControlRequest::SeatHotplug {
                layout_generation: 1,
            },
        )
        .unwrap();
        let body = control::read_frame(&mut stream).unwrap().expect("frame");
        let response: ControlResponse = serde_json::from_slice(&body).unwrap();
        assert!(
            matches!(response, ControlResponse::Err { error } if error == "unavailable"),
            "targeted control must not fall back to a default Seat"
        );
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
    fn vt_yield_and_resume_remain_unavailable_with_live_proof_on_unmanaged_seat() {
        let dir = tempfile::tempdir().expect("tempdir");
        let uid = nix::unistd::Uid::effective().as_raw();
        let proof = Arc::new(VtProof::new(true));
        let (backend, submissions) = stub_backend();
        let mut supervisor = SeatSupervisor::new(dir.path().join("vt-proof.sock"), uid);
        supervisor.add(start_unmanaged_runtime_with_proof(
            dir.path(),
            1,
            "seat0",
            backend,
            Some(proof.clone()),
        ));
        let runtime = supervisor.seat(1).expect("seat");
        {
            let engine = runtime.engine();
            let mut engine = engine.lock().expect("engine");
            engine.system_mut().startup_checked(true, true);
        }
        assert_eq!(runtime.state(), SeatState::Greeter);
        assert!(runtime.is_vt_proven());
        let before = seat_snapshot(runtime);
        let submissions_before = submissions.load(Ordering::SeqCst);
        let generation = runtime.generation();
        let yield_response = supervisor.route_control(serde_json::json!({
            "op": "seat_vt_yield",
            "seat_id": 1,
            "seat_generation": generation,
            "trusted_coverage_proven": true,
            "stop_scan_proven": true,
        }));
        assert!(matches!(yield_response, ControlResponse::Err { error } if error == "unavailable"));
        assert_eq!(seat_snapshot(runtime), before);
        assert_eq!(submissions.load(Ordering::SeqCst), submissions_before);
        assert!(runtime.commands().is_empty());
        let device_generation = {
            let engine = runtime.engine();
            let mut engine = engine.lock().expect("engine");
            engine
                .system_mut()
                .vt_yield(seatloom_core::TransitionProof::complete(true, true));
            engine.system().device_generation()
        };
        assert_eq!(runtime.state(), SeatState::Paused);
        let paused_before = seat_snapshot(runtime);
        let resume_response = supervisor.route_control(serde_json::json!({
            "op": "seat_vt_resume",
            "seat_id": 1,
            "seat_generation": generation,
            "device_reprobed": true,
            "new_device_generation": device_generation + 1,
            "target": "greeter",
        }));
        assert!(
            matches!(resume_response, ControlResponse::Err { error } if error == "unavailable")
        );
        assert_eq!(seat_snapshot(runtime), paused_before);
        assert_eq!(submissions.load(Ordering::SeqCst), submissions_before);
        assert!(runtime.commands().is_empty());
        proof.revoke();
        assert!(!runtime.is_vt_proven());
        let after_revoke = supervisor.route_control(serde_json::json!({
            "op": "seat_vt_resume",
            "seat_id": 1,
            "seat_generation": generation,
            "device_reprobed": true,
            "new_device_generation": device_generation + 1,
            "target": "greeter",
        }));
        assert!(matches!(after_revoke, ControlResponse::Err { error } if error == "unavailable"));
        assert_eq!(seat_snapshot(runtime), paused_before);
        supervisor.stop();
    }
    #[test]
    fn vt_requires_authority_proof_not_the_seat0_name() {
        let dir = tempfile::tempdir().expect("tempdir");
        let uid = nix::unistd::Uid::effective().as_raw();
        let mut supervisor = SeatSupervisor::new(dir.path().join("vt2.sock"), uid);
        let (backend0, _) = stub_backend();
        let (backend1, _) = stub_backend();
        supervisor.add(start_unmanaged_runtime_with_proof(
            dir.path(),
            1,
            "seat0",
            backend0,
            None,
        ));
        supervisor.add(start_unmanaged_runtime_with_proof(
            dir.path(),
            2,
            "seat0",
            backend1,
            Some(Arc::new(VtProof::new(true))),
        ));
        for (seat_id, runtime) in [
            (1, supervisor.seat(1).unwrap()),
            (2, supervisor.seat(2).unwrap()),
        ] {
            {
                let engine = runtime.engine();
                let mut engine = engine.lock().expect("engine");
                engine.system_mut().startup_checked(true, true);
            }
            assert_eq!(runtime.state(), SeatState::Greeter);
            let generation = runtime.generation();
            let response = supervisor.route_control(serde_json::json!({
                "op": "seat_vt_yield",
                "seat_id": seat_id,
                "seat_generation": generation,
                "trusted_coverage_proven": true,
                "stop_scan_proven": true,
            }));
            assert!(matches!(response, ControlResponse::Err { error } if error == "unavailable"));
            assert_eq!(runtime.state(), SeatState::Greeter);
        }
        supervisor.stop();
    }

    #[test]
    fn managed_seat_vt_operations_return_managed_without_token() {
        let dir = tempfile::tempdir().expect("tempdir");
        let uid = nix::unistd::Uid::effective().as_raw();
        let (backend, submissions) = stub_backend();
        let mut supervisor = SeatSupervisor::new(dir.path().join("vt-managed.sock"), uid);
        supervisor.add(start_runtime(
            dir.path(),
            1,
            "managed",
            backend,
            false,
            false,
        ));
        let runtime = supervisor.seat(1).expect("seat");
        runtime.poll_once();
        assert_eq!(runtime.state(), SeatState::Greeter);
        let before = seat_snapshot(runtime);
        let submissions_before = submissions.load(Ordering::SeqCst);
        let generation = runtime.generation();
        let yield_response = supervisor.route_control(serde_json::json!({
            "op": "seat_vt_yield",
            "seat_id": 1,
            "seat_generation": generation,
            "trusted_coverage_proven": true,
            "stop_scan_proven": true,
        }));
        assert!(matches!(yield_response, ControlResponse::Err { error } if error == "managed"));
        assert_eq!(seat_snapshot(runtime), before);
        assert_eq!(submissions.load(Ordering::SeqCst), submissions_before);
        assert!(runtime.commands().is_empty());
        let device_generation = {
            let engine = runtime.engine();
            let mut engine = engine.lock().expect("engine");
            engine
                .system_mut()
                .vt_yield(seatloom_core::TransitionProof::complete(true, true));
            engine.system().device_generation()
        };
        let paused_before = seat_snapshot(runtime);
        let resume_response = supervisor.route_control(serde_json::json!({
            "op": "seat_vt_resume",
            "seat_id": 1,
            "seat_generation": generation,
            "device_reprobed": true,
            "new_device_generation": device_generation + 1,
            "target": "greeter",
        }));
        assert!(matches!(resume_response, ControlResponse::Err { error } if error == "managed"));
        assert_eq!(seat_snapshot(runtime), paused_before);
        assert_eq!(submissions.load(Ordering::SeqCst), submissions_before);
        assert!(runtime.commands().is_empty());

        let proof = Arc::new(VtProof::new(true));
        let (backend_proof, _) = stub_backend();
        supervisor.add(start_runtime_with_proof(
            dir.path(),
            2,
            "managed-proof",
            backend_proof,
            false,
            Some(proof.clone()),
        ));
        let runtime2 = supervisor.seat(2).expect("seat");
        runtime2.poll_once();
        let generation2 = runtime2.generation();
        proof.revoke();
        let response = supervisor.route_control(serde_json::json!({
            "op": "seat_vt_yield",
            "seat_id": 2,
            "seat_generation": generation2,
            "trusted_coverage_proven": true,
            "stop_scan_proven": true,
        }));
        assert!(matches!(response, ControlResponse::Err { error } if error == "managed"));
        supervisor.stop();
    }

    #[test]
    fn vt_typed_entry_checks_target_and_refuses_extra_seat() {
        let dir = tempfile::tempdir().expect("tempdir");
        let uid = nix::unistd::Uid::effective().as_raw();
        let (backend, submissions) = stub_backend();
        let mut supervisor = SeatSupervisor::new(dir.path().join("vt-commit.sock"), uid);
        supervisor.add(start_unmanaged_runtime_with_proof(
            dir.path(),
            1,
            "seat0",
            backend,
            Some(Arc::new(VtProof::new(true))),
        ));
        let (generation, state_before, submissions_before) = {
            let runtime = supervisor.seat(1).expect("seat");
            {
                let engine = runtime.engine();
                let mut engine = engine.lock().expect("engine");
                engine.system_mut().startup_checked(true, true);
            }
            (
                runtime.generation(),
                seat_snapshot(runtime),
                submissions.load(Ordering::SeqCst),
            )
        };
        let target = SeatTarget {
            seat_id: 1,
            seat_generation: generation,
        };
        let yield_request = ControlRequest::SeatVtYield {
            trusted_coverage_proven: true,
            stop_scan_proven: true,
        };
        let response = supervisor
            .seat(1)
            .expect("seat")
            .control_request(target, yield_request.clone());
        assert!(matches!(response, ControlResponse::Err { error } if error == "unavailable"));
        assert_eq!(
            seat_snapshot(supervisor.seat(1).expect("seat")),
            state_before
        );
        assert_eq!(submissions.load(Ordering::SeqCst), submissions_before);
        let wrong_target = SeatTarget {
            seat_id: 2,
            seat_generation: generation,
        };
        let response = supervisor
            .seat(1)
            .expect("seat")
            .control_request(wrong_target, yield_request.clone());
        assert!(matches!(response, ControlResponse::Err { error } if error == "unavailable"));
        let stale_target = SeatTarget {
            seat_id: 1,
            seat_generation: generation + 1,
        };
        let response = supervisor
            .seat(1)
            .expect("seat")
            .control_request(stale_target, yield_request.clone());
        assert!(matches!(response, ControlResponse::Err { error } if error == "unavailable"));

        let (managed_backend, _) = stub_backend();
        supervisor.add(start_runtime(
            dir.path(),
            3,
            "managed",
            managed_backend,
            false,
            false,
        ));
        let managed = supervisor.seat(3).expect("managed seat");
        managed.poll_once();
        let managed_target = SeatTarget {
            seat_id: 3,
            seat_generation: managed.generation(),
        };
        let response = managed.control_request(managed_target, yield_request.clone());
        assert!(matches!(response, ControlResponse::Err { error } if error == "managed"));

        let (backend2, _) = stub_backend();
        supervisor.add(start_unmanaged_runtime_with_proof(
            dir.path(),
            2,
            "seat1",
            backend2,
            None,
        ));
        let extra = supervisor.seat(2).expect("extra seat");
        {
            let engine = extra.engine();
            let mut engine = engine.lock().expect("engine");
            engine.system_mut().startup_checked(true, true);
        }
        let extra_target = SeatTarget {
            seat_id: 2,
            seat_generation: extra.generation(),
        };
        let response = extra.control_request(extra_target, yield_request);
        assert!(matches!(response, ControlResponse::Err { error } if error == "unavailable"));
        supervisor.stop();
    }

    #[test]
    fn vt_proof_loss_invalidates_public_route_and_no_internal_socket_exists() {
        let dir = tempfile::tempdir().expect("tempdir");
        let uid = nix::unistd::Uid::effective().as_raw();
        let proof = Arc::new(VtProof::new(true));
        let (backend, _) = stub_backend();
        let mut supervisor = SeatSupervisor::new(dir.path().join("vt-live.sock"), uid);
        supervisor.add(start_unmanaged_runtime_with_proof(
            dir.path(),
            1,
            "seat0",
            backend,
            Some(proof.clone()),
        ));
        {
            let runtime = supervisor.seat(1).expect("seat");
            let engine = runtime.engine();
            let mut engine = engine.lock().expect("engine");
            engine.system_mut().startup_checked(true, true);
        }
        supervisor.start_public_control().expect("listener");
        assert!(!dir.path().join("control-1.sock").exists());
        let mut stream = std::os::unix::net::UnixStream::connect(dir.path().join("vt-live.sock"))
            .expect("connect");
        let generation = supervisor.seat(1).expect("seat").generation();
        let request = serde_json::json!({
            "op": "seat_vt_yield",
            "seat_id": 1,
            "seat_generation": generation,
            "trusted_coverage_proven": true,
            "stop_scan_proven": true,
        });
        control::write_frame(&mut stream, &serde_json::to_vec(&request).unwrap()).unwrap();
        let body = control::read_frame(&mut stream).unwrap().expect("frame");
        let before: ControlResponse = serde_json::from_slice(&body).unwrap();
        assert!(matches!(before, ControlResponse::Err { error } if error == "unavailable"));
        assert!(supervisor.seat(1).expect("seat").is_vt_proven());
        let state_before = seat_snapshot(supervisor.seat(1).expect("seat"));
        proof.revoke();
        assert!(!supervisor.seat(1).expect("seat").is_vt_proven());
        control::write_frame(&mut stream, &serde_json::to_vec(&request).unwrap()).unwrap();
        let body = control::read_frame(&mut stream).unwrap().expect("frame");
        let after: ControlResponse = serde_json::from_slice(&body).unwrap();
        assert!(matches!(after, ControlResponse::Err { error } if error == "unavailable"));
        assert_eq!(
            seat_snapshot(supervisor.seat(1).expect("seat")),
            state_before
        );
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

    #[test]
    fn public_control_bounds_connections_and_recovers_idle_waiters() {
        let dir = tempfile::tempdir().expect("tempdir");
        let uid = nix::unistd::Uid::effective().as_raw();
        let (backend, _) = stub_backend();
        let mut supervisor = SeatSupervisor::new(dir.path().join("bounded.sock"), uid);
        supervisor.add(start_runtime(
            dir.path(),
            1,
            "seat-a",
            backend,
            false,
            false,
        ));
        supervisor.start_public_control().expect("listener");
        let socket = dir.path().join("bounded.sock");

        let mut idle = Vec::new();
        for _ in 0..control::MAX_SUPERVISOR_CONNECTIONS {
            idle.push(UnixStream::connect(&socket).expect("idle connect"));
        }
        let mut over_limit = UnixStream::connect(&socket).expect("over-limit connect");
        over_limit
            .set_read_timeout(Some(Duration::from_millis(500)))
            .expect("read timeout");
        let mut byte = [0u8; 1];
        let read = std::io::Read::read(&mut over_limit, &mut byte);
        assert!(
            matches!(read, Ok(0)),
            "over-limit connection was not closed promptly: {read:?}"
        );

        std::thread::sleep(control::SUPERVISOR_FRAME_TIMEOUT + Duration::from_millis(400));
        let deadline = Instant::now() + Duration::from_secs(2);
        let request = serde_json::to_vec(&serde_json::json!({"op": "seat_status"})).unwrap();
        loop {
            let mut stream = UnixStream::connect(&socket).expect("legitimate connect");
            stream
                .set_read_timeout(Some(Duration::from_millis(500)))
                .expect("read timeout");
            if control::write_frame(&mut stream, &request).is_ok() {
                if let Ok(Some(body)) = control::read_frame(&mut stream) {
                    let response: ControlResponse = serde_json::from_slice(&body).unwrap();
                    match response {
                        ControlResponse::Seats { seats } => {
                            assert_eq!(seats.len(), 1);
                            break;
                        }
                        other => panic!("expected seat list, got {other:?}"),
                    }
                }
            }
            assert!(
                Instant::now() < deadline,
                "bounded control did not reclaim idle connections"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        drop(idle);
        supervisor.stop();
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
    fn strict_supervisor_envelope_rejects_invalid_or_incomplete_targets() {
        let dir = tempfile::tempdir().expect("tempdir");
        let uid = nix::unistd::Uid::effective().as_raw();
        let (backend, _) = stub_backend();
        let (other_backend, _) = stub_backend();
        let mut supervisor = SeatSupervisor::new(dir.path().join("strict.sock"), uid);
        supervisor.add(start_unmanaged_runtime_with_proof(
            dir.path(),
            1,
            "seat-a",
            backend,
            None,
        ));
        supervisor.add(start_unmanaged_runtime_with_proof(
            dir.path(),
            2,
            "seat-b",
            other_backend,
            None,
        ));
        supervisor.start_public_control().expect("listener");
        let generation = supervisor.seat(1).expect("seat").generation();
        let before_first = seat_snapshot(supervisor.seat(1).expect("seat"));
        let before_second = seat_snapshot(supervisor.seat(2).expect("seat"));
        let invalid = vec![
            serde_json::json!({"op": "seat_status", "seat": 1}),
            serde_json::json!({"op": "seat_status", "seat_id": 1}),
            serde_json::json!({"op": "seat_status", "seat_id": 1, "seat_generation": "1"}),
            serde_json::json!({"op": "seat_status", "seat_id": 1, "seat_generation": -1}),
            serde_json::json!({
                "op": "seat_status",
                "seat_id": 1,
                "seat_generation": generation,
                "seat": "bad",
            }),
            serde_json::json!({
                "op": "seat_status",
                "seat_id": 1,
                "seat_generation": generation,
                "seat": 2,
            }),
            serde_json::json!({"op": "seat_status", "targets": "not-array"}),
            serde_json::json!({
                "op": "seat_status",
                "seat_id": 1,
                "seat_generation": generation,
                "targets": [],
            }),
            serde_json::json!({
                "op": "seat_status",
                "targets": vec![
                    serde_json::json!({"seat_id": 1, "seat_generation": generation});
                    257
                ],
            }),
        ];
        for value in invalid {
            let response = supervisor.route_control(value);
            assert!(
                matches!(&response, ControlResponse::Err { error } if error == "unavailable"),
                "invalid target must be unavailable: {response:?}"
            );
        }
        let mut stream = std::os::unix::net::UnixStream::connect(dir.path().join("strict.sock"))
            .expect("connect");
        let missing_canonical = serde_json::json!({
            "op": "seat_status",
            "seat": 1,
            "seat_generation": generation,
        });
        control::write_frame(
            &mut stream,
            &serde_json::to_vec(&missing_canonical).unwrap(),
        )
        .unwrap();
        let body = control::read_frame(&mut stream).unwrap().expect("frame");
        let response: ControlResponse = serde_json::from_slice(&body).unwrap();
        assert!(
            matches!(&response, ControlResponse::Err { error } if error == "unavailable"),
            "missing canonical seat_id must be unavailable: {response:?}"
        );
        assert_eq!(
            seat_snapshot(supervisor.seat(1).expect("seat")),
            before_first
        );
        assert_eq!(
            seat_snapshot(supervisor.seat(2).expect("seat")),
            before_second
        );
        let valid = supervisor.route_control(serde_json::json!({
            "op": "seat_status",
            "seat": 1,
            "seat_id": 1,
            "seat_generation": generation,
        }));
        assert!(matches!(valid, ControlResponse::Seat { seat_id: 1, .. }));
        supervisor.stop();
    }

    #[test]
    fn typed_entry_rejects_embedded_target_conflicts_and_stale_target() {
        let dir = tempfile::tempdir().expect("tempdir");
        let uid = nix::unistd::Uid::effective().as_raw();
        let (backend, _) = stub_backend();
        let mut supervisor = SeatSupervisor::new(dir.path().join("typed-target.sock"), uid);
        supervisor.add(start_unmanaged_runtime_with_proof(
            dir.path(),
            1,
            "seat-a",
            backend,
            None,
        ));
        let runtime = supervisor.seat(1).expect("seat");
        let target = SeatTarget {
            seat_id: 1,
            seat_generation: runtime.generation(),
        };
        let before = seat_snapshot(runtime);
        let login_mismatch = ControlRequest::GrantLogin {
            login_instance: 1,
            login_generation: 1,
            domain: 1,
            seat: 2,
            uid: 1000,
            authorized_outputs: None,
        };
        let response = runtime.control_request(target, login_mismatch);
        assert!(matches!(response, ControlResponse::Err { error } if error == "unavailable"));
        let issue_mismatch = ControlRequest::IssueCredential {
            login_instance: 1,
            login_generation: 1,
            process_pid: 1,
            process_start_time: 1,
            role: 1,
            purpose: 1,
            domain: 1,
            seat: 2,
        };
        let response = runtime.control_request(target, issue_mismatch);
        assert!(matches!(response, ControlResponse::Err { error } if error == "unavailable"));
        let route_mismatch = ControlRequest::InputRoute {
            device_id: 10,
            device_generation: 1,
            seat_id: 2,
            seat_generation: target.seat_generation,
            route_generation: 0,
            authorization_generation: 1,
            trust: "ordinary".to_string(),
            kind: "keyboard".to_string(),
            challenge_id: None,
            challenge_generation: None,
        };
        let response = runtime.control_request(target, route_mismatch);
        assert!(matches!(response, ControlResponse::Err { error } if error == "unavailable"));
        assert_eq!(seat_snapshot(runtime), before);
        let stale = SeatTarget {
            seat_id: 1,
            seat_generation: target.seat_generation + 1,
        };
        let response = runtime.control_request(stale, ControlRequest::SeatStatus);
        assert!(matches!(response, ControlResponse::Err { error } if error == "unavailable"));
        assert_eq!(seat_snapshot(runtime), before);
        supervisor.stop();
    }

    #[test]
    fn write_request_with_seat_enforces_canonical_envelope_and_conflicts() {
        let dir = tempfile::tempdir().expect("tempdir");
        let uid = nix::unistd::Uid::effective().as_raw();
        let (backend, _) = stub_backend();
        let mut supervisor = SeatSupervisor::new(dir.path().join("canonical.sock"), uid);
        supervisor.add(start_unmanaged_runtime_with_proof(
            dir.path(),
            1,
            "seat-a",
            backend,
            None,
        ));
        supervisor.start_public_control().expect("listener");
        let generation = supervisor.seat(1).expect("seat").generation();
        let login = ControlRequest::GrantLogin {
            login_instance: 1,
            login_generation: 1,
            domain: 1,
            seat: 1,
            uid: 1000,
            authorized_outputs: None,
        };
        let mut stream = std::os::unix::net::UnixStream::connect(dir.path().join("canonical.sock"))
            .expect("connect");
        control::write_request_with_seat(&mut stream, 1, generation, &login).unwrap();
        let body = control::read_frame(&mut stream).unwrap().expect("frame");
        let response: ControlResponse = serde_json::from_slice(&body).unwrap();
        assert!(
            !matches!(&response, ControlResponse::Err { error } if error == "unavailable" || error == "unauthorized"),
            "writer must emit canonical envelope: {response:?}"
        );
        let mut framed = Vec::new();
        control::write_request_with_seat(&mut framed, 1, generation, &login).unwrap();
        let body = control::read_frame(&mut framed.as_slice())
            .unwrap()
            .expect("frame");
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["seat_id"], serde_json::json!(1));
        assert_eq!(value["seat_generation"], serde_json::json!(generation));
        assert_eq!(value["seat"], serde_json::json!(1));

        let conflicting = ControlRequest::GrantLogin {
            login_instance: 1,
            login_generation: 1,
            domain: 1,
            seat: 2,
            uid: 1000,
            authorized_outputs: None,
        };
        assert!(
            control::write_request_with_seat(&mut Vec::new(), 1, generation, &conflicting).is_err()
        );
        let input_mismatch = ControlRequest::InputRoute {
            device_id: 10,
            device_generation: 1,
            seat_id: 2,
            seat_generation: generation,
            route_generation: 0,
            authorization_generation: 1,
            trust: "ordinary".to_string(),
            kind: "keyboard".to_string(),
            challenge_id: None,
            challenge_generation: None,
        };
        assert!(
            control::write_request_with_seat(&mut Vec::new(), 1, generation, &input_mismatch)
                .is_err()
        );

        supervisor.stop();
    }

    #[test]
    fn explicit_seat_status_batch_projects_each_target_and_quarantined_seat() {
        let dir = tempfile::tempdir().expect("tempdir");
        let uid = nix::unistd::Uid::effective().as_raw();
        let (backend1, _) = stub_backend();
        let (backend2, _) = stub_backend();
        let (backend3, _) = stub_backend();
        let mut supervisor = SeatSupervisor::new(dir.path().join("batch-order.sock"), uid);
        supervisor.add(start_unmanaged_runtime_with_proof(
            dir.path(),
            1,
            "seat-a",
            backend1,
            None,
        ));
        supervisor.add(start_unmanaged_runtime_with_proof(
            dir.path(),
            2,
            "seat-b",
            backend2,
            None,
        ));
        supervisor.add(start_runtime(
            dir.path(),
            3,
            "seat-quarantined",
            backend3,
            true,
            false,
        ));
        supervisor.start_public_control().expect("listener");
        let generation1 = supervisor.seat(1).expect("seat 1").generation();
        let generation2 = supervisor.seat(2).expect("seat 2").generation();
        let generation3 = supervisor.seat(3).expect("seat 3").generation();
        let mut stream =
            std::os::unix::net::UnixStream::connect(dir.path().join("batch-order.sock"))
                .expect("connect");
        let request = serde_json::json!({
            "op": "seat_status",
            "targets": [
                {"seat_id": 1, "seat_generation": generation1 + 1},
                {"seat_id": 2, "seat_generation": generation2},
                {"seat_id": 99, "seat_generation": 1},
                {"seat_id": 2, "seat_generation": generation2 + 1},
                {"seat_id": 2, "seat_generation": generation2},
                {"seat_id": 3, "seat_generation": generation3},
            ],
        });
        control::write_frame(&mut stream, &serde_json::to_vec(&request).unwrap()).unwrap();
        let body = control::read_frame(&mut stream).unwrap().expect("frame");
        let response: ControlResponse = serde_json::from_slice(&body).unwrap();
        let expected_current = crate::control::SeatStatusItem::Seat {
            seat_id: 2,
            seat_generation: generation2,
            state: "checking".to_string(),
        };
        match response {
            ControlResponse::SeatStatusBatch { results } => {
                assert_eq!(
                    results,
                    vec![
                        crate::control::SeatStatusItem::Unavailable,
                        expected_current.clone(),
                        crate::control::SeatStatusItem::Unavailable,
                        crate::control::SeatStatusItem::Unavailable,
                        expected_current,
                        crate::control::SeatStatusItem::Seat {
                            seat_id: 3,
                            seat_generation: generation3,
                            state: "quarantined".to_string(),
                        },
                    ]
                );
            }
            other => panic!("expected seat_status_batch, got {other:?}"),
        }
        let empty = serde_json::json!({"op": "seat_status", "targets": []});
        control::write_frame(&mut stream, &serde_json::to_vec(&empty).unwrap()).unwrap();
        let body = control::read_frame(&mut stream).unwrap().expect("frame");
        let response: ControlResponse = serde_json::from_slice(&body).unwrap();
        assert!(matches!(
            response,
            ControlResponse::SeatStatusBatch { results } if results.is_empty()
        ));

        control::write_request_with_seat(&mut stream, 3, generation3, &ControlRequest::SeatStatus)
            .unwrap();
        let body = control::read_frame(&mut stream).unwrap().expect("frame");
        let response: ControlResponse = serde_json::from_slice(&body).unwrap();
        match response {
            ControlResponse::Seat {
                seat_id,
                seat_generation,
                state,
                input_sealed,
                quarantined_outputs,
                trace_events,
            } => {
                assert_eq!(seat_id, 3);
                assert_eq!(seat_generation, generation3);
                assert_eq!(state, "quarantined");
                assert!(input_sealed);
                assert_eq!(quarantined_outputs, vec![1]);
                let _ = trace_events;
            }
            other => panic!("expected full Seat status, got {other:?}"),
        }
        assert_eq!(
            supervisor.seat(3).expect("seat 3").state(),
            SeatState::Quarantined
        );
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
        let generation_a = supervisor.seat(1).unwrap().generation();
        let generation_b = supervisor.seat(2).unwrap().generation();
        assert_eq!(supervisor.seat(1).unwrap().state(), SeatState::Greeter);
        assert_eq!(supervisor.seat(2).unwrap().state(), SeatState::Greeter);
        let engine_a = supervisor.seat(1).unwrap().engine();
        let (locked_tx, locked_rx) = channel::<()>();
        let (release_tx, release_rx) = channel::<()>();
        let (batch_boundary_tx, batch_boundary_rx) = channel::<()>();
        *BATCH_BOUNDARY_PROBE.lock().expect("batch boundary probe") =
            Some((2, 1, batch_boundary_tx));
        struct ClearBatchProbe;
        impl Drop for ClearBatchProbe {
            fn drop(&mut self) {
                BATCH_BOUNDARY_PROBE
                    .lock()
                    .expect("batch boundary probe")
                    .take();
            }
        }
        let _clear_batch_probe = ClearBatchProbe;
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
            &serde_json::to_vec(&serde_json::json!({
                "op": "seat_status",
                "targets": [
                    {"seat_id": 1, "seat_generation": generation_a},
                    {"seat_id": 2, "seat_generation": generation_b},
                ],
            }))
            .unwrap(),
        )
        .unwrap();
        let batch = thread::spawn(move || {
            let body = control::read_frame(&mut batch_stream)
                .unwrap()
                .expect("frame");
            serde_json::from_slice::<ControlResponse>(&body).unwrap()
        });
        batch_boundary_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("batch reached the engine boundary");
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
            ControlResponse::SeatStatusBatch { results } => {
                assert_eq!(results.len(), 2);
                assert_eq!(
                    results[0],
                    crate::control::SeatStatusItem::Seat {
                        seat_id: 1,
                        seat_generation: generation_a,
                        state: "greeter".to_string(),
                    }
                );
                assert_eq!(
                    results[1],
                    crate::control::SeatStatusItem::Seat {
                        seat_id: 2,
                        seat_generation: generation_b,
                        state: "greeter".to_string(),
                    }
                );
            }
            other => panic!("expected seat_status_batch, got {other:?}"),
        }
        supervisor.stop();
    }

    fn control_roundtrip(
        path: &Path,
        seat_id: u64,
        generation: u32,
        request: &ControlRequest,
    ) -> ControlResponse {
        let mut stream = std::os::unix::net::UnixStream::connect(path).expect("connect");
        control::write_request_with_seat(&mut stream, seat_id, generation, request).unwrap();
        let body = control::read_frame(&mut stream).unwrap().expect("frame");
        serde_json::from_slice(&body).unwrap()
    }

    #[test]
    fn public_control_low_level_lock_and_logout_are_managed_without_target_effects() {
        let dir = tempfile::tempdir().expect("tempdir");
        let uid = nix::unistd::Uid::effective().as_raw();
        let (backend_a, _) = stub_backend();
        let (backend_b, _) = stub_backend();
        let mut supervisor = SeatSupervisor::new(dir.path().join("per-seat-lock.sock"), uid);
        supervisor.add(start_desktop_runtime(
            dir.path(),
            1,
            "seat-a",
            backend_a,
            false,
        ));
        supervisor.add(start_desktop_runtime(
            dir.path(),
            2,
            "seat-b",
            backend_b,
            false,
        ));
        supervisor.start_public_control().expect("listener");
        let a = supervisor.seat(1).expect("seat a");
        let b = supervisor.seat(2).expect("seat b");
        let greeter_challenge_a = a
            .engine()
            .lock()
            .expect("engine")
            .system()
            .trusted_challenge();
        enter_desktop(a);
        enter_desktop(b);
        assert_eq!(a.state(), SeatState::Desktop);
        assert_eq!(b.state(), SeatState::Desktop);
        assert!(greeter_challenge_a.is_some());
        let a_before = seat_snapshot(a);
        let b_before = seat_snapshot(b);
        let b_view_before = b
            .display()
            .expect("display")
            .lock()
            .expect("manager")
            .view()
            .challenge();
        let a_view_before = a
            .display()
            .expect("display")
            .lock()
            .expect("manager")
            .view()
            .challenge();

        for request in [
            ControlRequest::SeatLock {
                trusted_coverage_proven: true,
                stop_scan_proven: true,
            },
            ControlRequest::SeatLogout {
                trusted_coverage_proven: true,
                stop_scan_proven: true,
            },
        ] {
            let response = control_roundtrip(
                &dir.path().join("per-seat-lock.sock"),
                1,
                a.generation(),
                &request,
            );
            assert!(
                matches!(&response, ControlResponse::Err { error } if error == "managed"),
                "a managed Seat must refuse the low-level request: {response:?}"
            );
            a.poll_once();
            b.poll_once();
            assert_eq!(
                seat_snapshot(a),
                a_before,
                "refused request keeps the target Seat"
            );
            assert_eq!(seat_snapshot(b), b_before);
            assert!(a.commands().is_empty(), "managed refusal enqueues nothing");
            assert!(b.commands().is_empty(), "managed refusal enqueues nothing");
            assert_eq!(
                a.display()
                    .expect("display")
                    .lock()
                    .expect("manager")
                    .view()
                    .challenge(),
                a_view_before
            );
            assert_eq!(
                b.display()
                    .expect("display")
                    .lock()
                    .expect("manager")
                    .view()
                    .challenge(),
                b_view_before
            );
        }
        supervisor.stop();
    }

    #[test]
    fn managed_display_actions_queue_only_on_the_target_seat() {
        let dir = tempfile::tempdir().expect("tempdir");
        let uid = nix::unistd::Uid::effective().as_raw();
        let (backend_a, _) = stub_backend();
        let (backend_b, _) = stub_backend();
        let mut supervisor = SeatSupervisor::new(dir.path().join("managed-actions.sock"), uid);
        supervisor.add(start_desktop_runtime(
            dir.path(),
            1,
            "seat-a",
            backend_a,
            false,
        ));
        supervisor.add(start_desktop_runtime(
            dir.path(),
            2,
            "seat-b",
            backend_b,
            false,
        ));
        supervisor.start_public_control().expect("listener");
        let a = supervisor.seat(1).expect("seat a");
        let b = supervisor.seat(2).expect("seat b");
        b.poll_once();
        enter_desktop(a);
        assert_eq!(a.state(), SeatState::Desktop);
        let b_before = seat_snapshot(b);
        let lock_response = control_roundtrip(
            &dir.path().join("managed-actions.sock"),
            1,
            a.generation(),
            &ControlRequest::DisplayLock,
        );
        assert!(matches!(lock_response, ControlResponse::Ok { .. }));
        assert_eq!(a.commands().len(), 1);
        assert!(b.commands().is_empty());
        assert_eq!(seat_snapshot(b), b_before);
        a.poll_once();
        assert_eq!(a.state(), SeatState::Locked);

        let logout_response = control_roundtrip(
            &dir.path().join("managed-actions.sock"),
            1,
            a.generation(),
            &ControlRequest::DisplayLogout,
        );
        assert!(matches!(logout_response, ControlResponse::Ok { .. }));
        assert_eq!(a.commands().len(), 1);
        assert!(b.commands().is_empty());
        assert_eq!(seat_snapshot(b), b_before);
        a.poll_once();
        assert_eq!(a.state(), SeatState::Greeter);

        let wrong_generation = control_roundtrip(
            &dir.path().join("managed-actions.sock"),
            1,
            a.generation() + 1,
            &ControlRequest::DisplayLock,
        );
        assert!(
            matches!(wrong_generation, ControlResponse::Err { error } if error == "unavailable")
        );
        let unknown_target = control_roundtrip(
            &dir.path().join("managed-actions.sock"),
            99,
            a.generation(),
            &ControlRequest::DisplayLock,
        );
        assert!(matches!(unknown_target, ControlResponse::Err { error } if error == "unavailable"));
        assert!(a.commands().is_empty());
        assert!(b.commands().is_empty());
        assert_eq!(seat_snapshot(b), b_before);
        supervisor.stop();
    }

    #[test]
    fn managed_refusal_through_public_control_leaves_both_seats_unchanged() {
        let dir = tempfile::tempdir().expect("tempdir");
        let uid = nix::unistd::Uid::effective().as_raw();
        let (backend_a, _) = stub_backend();
        let (backend_b, _) = stub_backend();
        let mut supervisor = SeatSupervisor::new(dir.path().join("managed-two.sock"), uid);
        supervisor.add(start_runtime(
            dir.path(),
            1,
            "seat-a",
            backend_a,
            false,
            true,
        ));
        supervisor.add(start_runtime(
            dir.path(),
            2,
            "seat-b",
            backend_b,
            false,
            true,
        ));
        supervisor.start_public_control().expect("listener");
        let a = supervisor.seat(1).expect("seat a");
        let b = supervisor.seat(2).expect("seat b");
        a.poll_once();
        b.poll_once();
        assert_eq!(a.state(), SeatState::Greeter);
        assert_eq!(b.state(), SeatState::Greeter);
        let a_before = seat_snapshot(a);
        let b_before = seat_snapshot(b);

        for (seat_id, runtime) in [(1u64, a), (2u64, b)] {
            let requests = [
                ControlRequest::GrantLogin {
                    login_instance: 1,
                    login_generation: 1,
                    domain: 1,
                    seat: seat_id,
                    uid: 0,
                    authorized_outputs: None,
                },
                ControlRequest::SeatControlPlaneLost {
                    safe_state_proven: false,
                },
                ControlRequest::SeatVtYield {
                    trusted_coverage_proven: true,
                    stop_scan_proven: true,
                },
            ];
            for request in requests {
                let response = control_roundtrip(
                    &dir.path().join("managed-two.sock"),
                    seat_id,
                    runtime.generation(),
                    &request,
                );
                assert!(
                    matches!(&response, ControlResponse::Err { error } if error == "managed"),
                    "a managed Seat must refuse the low-level request: {response:?}"
                );
            }
        }
        assert!(a.commands().is_empty());
        assert!(b.commands().is_empty());
        assert_eq!(seat_snapshot(a), a_before);
        assert_eq!(seat_snapshot(b), b_before);
        supervisor.stop();
    }

    #[test]
    fn managed_gpu_reset_hook_resets_render_plane_binding() {
        let dir = tempfile::tempdir().expect("tempdir");
        let uid = nix::unistd::Uid::effective().as_raw();
        let (node, provider, mode_file) = managed_worker_fixture(dir.path());
        let runtime = SeatRuntime::start_managed(
            SeatSpec {
                seat_id: 1,
                name: "primary".to_string(),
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
            Box::new(HeadlessBackend::new(Arc::new(SystemClock))),
            dir.path().join("producer.sock"),
            dir.path().join("control.sock"),
            uid,
            true,
            Some(desktop_config("primary")),
            false,
            Some(Arc::new(VtProof::new(true))),
            Some("card0".to_string()),
            Some(crate::domain::self_binding()),
            None,
            provider,
        )
        .expect("managed seat runtime");
        let plane = runtime.render_plane().expect("managed render plane");
        {
            let mut plane = plane.lock().expect("render plane");
            plane.set_now_ns(1_000);
            plane.login_domain(1, 1);
        }
        runtime
            .configure_managed_render_device(&node, &[1])
            .expect("managed device configured");
        {
            let plane = plane.lock().expect("render plane");
            assert_eq!(plane.profile_count(), 1);
            assert!(plane.pool_input_open(1));
        }

        std::fs::write(&mode_file, "absent").expect("worker unavailable");

        let outcome = runtime
            .display()
            .expect("display manager")
            .lock()
            .expect("display manager")
            .committer()
            .commit_authority(AuthorityKind::GpuReset);
        assert!(matches!(
            outcome,
            crate::effect::CommitOutcome::Committed(())
        ));
        let plane = plane.lock().expect("render plane");
        assert!(!plane.pool_input_open(1));
        assert!(!plane.queue_input_open(1));
    }
}
