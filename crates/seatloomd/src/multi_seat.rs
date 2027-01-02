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
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use seatloom_core::credential::CredentialSigner;
use seatloom_core::{
    Authenticator, AuthorityRecoveryProof, Engine, EngineConfig, PresentationBackend,
    RemovalAcceptance, RemovalPhase, RemovalRecord, RemovalSource, SeatConfig, SeatState,
    SessionLauncher, SystemClock,
};
use seatloom_domain_host::{ControlChannel, ControlPeer, SupervisorBinding};

use crate::control::{self, ControlResponse, SeatRecord, SeatStatusItem, SeatTarget};
use crate::display_manager::{
    DisplayCommandQueue, DisplayManager, DisplayManagerConfig, DisplayOutput,
};
use crate::domain::SharedDomainHosts;
use crate::input_authority::{AuthorityHosts, InputAuthority, InputAuthorityHandle};
use crate::proc::ProcVerifier;
use crate::render_plane::{RenderDeviceProvider, SystemRenderDeviceProvider};
use crate::server::{self, DaemonConfig, DaemonHandle, TrustedInputQueue};

use crate::vt::VtProof;

pub struct SeatFlags {
    quarantined: AtomicBool,
    removed: AtomicBool,
    watching_removal: AtomicBool,
    vt_proof: Option<Arc<VtProof>>,
    gate: Option<Arc<crate::starter::StartGate>>,
    device_card: Option<String>,
    seat_name: String,
    /// Durable removal accounting shared by every Seat of this authority
    /// instance. Absent in unit fixtures that do not persist state.
    state: OnceLock<Arc<crate::seat_state::SeatLedger>>,
}

impl SeatFlags {
    fn seat_ledger(&self) -> Option<Arc<crate::seat_state::SeatLedger>> {
        self.state.get().cloned()
    }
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
    pub fn domain_hosts(&self) -> SharedDomainHosts {
        self.handle.domain_hosts()
    }

    pub fn trusted_supervisor(&self) -> Option<SupervisorBinding> {
        self.handle.trusted_supervisor()
    }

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
        let handle = server::start_with_engine_producer_only(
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
        let seat_name = spec.name.clone();
        Ok(SeatRuntime {
            spec,
            engine,
            handle: Arc::new(handle),
            commands,
            trusted,
            display: display_manager,
            gate: gate.clone(),
            display_thread,
            shutdown,
            flags: Arc::new(SeatFlags {
                quarantined: AtomicBool::new(quarantined),
                removed: AtomicBool::new(false),
                watching_removal: AtomicBool::new(false),
                vt_proof,
                gate: gate.clone(),
                device_card: device_card.clone(),
                seat_name,
                state: OnceLock::new(),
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

    /// Attach the daemon's durable seat ledger so removal transitions are
    /// persisted for the next authority instance (C-87-R4).
    pub fn attach_seat_ledger(&self, ledger: Arc<crate::seat_state::SeatLedger>) {
        let _ = self.flags.state.set(ledger);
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
            None,
            &self.handle,
            &self.engine,
            &self.flags,
            target,
            request,
            crate::domain::self_peer(),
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
        self.render_plane
            .as_ref()
            .ok_or_else(|| "managed render plane is not enabled".to_string())?
            .lock()
            .expect("render plane lock")
            .configure_managed_device(node, outputs)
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
        advance_removal(&self.engine, &self.handle);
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
    let mut engine = engine.lock().expect("engine lock");
    isolate_locked(&mut engine, gate, vt_proof, render_plane);
}

/// Seal one Seat whose Engine lock is already held. Same-card isolation runs
/// inside the acceptance critical section, so the sibling's Engine lock is
/// the barrier between its last authorized commit and its seal.
fn isolate_locked(
    engine: &mut Engine,
    gate: Option<&Arc<crate::starter::StartGate>>,
    vt_proof: Option<&Arc<crate::vt::VtProof>>,
    render_plane: Option<&Arc<Mutex<crate::render_plane::RenderPlane>>>,
) {
    if let Some(gate) = gate {
        gate.force_seal();
    }
    engine.seal_effects();
    engine.system_mut().quarantine();
    for output_id in engine.output_ids() {
        engine.quarantine_output(output_id, seatloom_core::QuarantineReason::StopScanUnproven);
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

/// Supervisor state. It deliberately has no shared Engine lock: only map
/// lookup and routing live here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplacementRejected {
    PreviousNotRemoved,
    ReferenceInUse,
    RemovalRecordMissing,
    StaleGeneration,
    GenerationRejected,
}

impl std::fmt::Display for ReplacementRejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let label = match self {
            Self::PreviousNotRemoved => "previous seat was not removed",
            Self::ReferenceInUse => "replacement reference is already routed",
            Self::RemovalRecordMissing => "previous removal record is missing",
            Self::StaleGeneration => "removal record belongs to another generation",
            Self::GenerationRejected => "generation could not be reissued",
        };
        f.write_str(label)
    }
}

impl std::error::Error for ReplacementRejected {}

pub struct SeatSupervisor {
    seats: BTreeMap<u64, SeatRuntime>,
    routes: SeatRoutes,
    replacement_of: BTreeMap<u64, SeatTarget>,
    public_control: PathBuf,
    authority_uid: u32,
    shutdown: Arc<AtomicBool>,
    listener_thread: Option<JoinHandle<()>>,
    input_authority: Option<InputAuthorityHandle>,
    input_hosts: Option<AuthorityHosts>,
}

impl SeatSupervisor {
    pub fn new(public_control: PathBuf, authority_uid: u32) -> Self {
        Self {
            seats: BTreeMap::new(),
            routes: Arc::new(Mutex::new(BTreeMap::new())),
            replacement_of: BTreeMap::new(),
            public_control,
            authority_uid,
            shutdown: Arc::new(AtomicBool::new(false)),
            listener_thread: None,
            input_authority: None,
            input_hosts: None,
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
        self.refresh_input_hosts();
    }

    /// Admit a re-confirmed same-name Seat after the previous one was removed
    /// (C-87-R6). The replacement has its own opaque reference and a newer
    /// generation; while the old removal still constrains shared resources it
    /// starts quarantined and only re-verification after the old record is
    /// reclaimed lets it enter `checking`.
    pub fn admit_replacement(
        &mut self,
        previous: SeatTarget,
        runtime: SeatRuntime,
    ) -> Result<SeatTarget, ReplacementRejected> {
        let old = self
            .routes
            .lock()
            .expect("seat routes")
            .get(&previous.seat_id)
            .cloned()
            .ok_or(ReplacementRejected::PreviousNotRemoved)?;
        let (old_engine, _, old_flags) = old;
        if !old_flags.removed.load(Ordering::SeqCst) {
            return Err(ReplacementRejected::PreviousNotRemoved);
        }
        if self
            .routes
            .lock()
            .expect("seat routes")
            .contains_key(&runtime.seat_id())
        {
            return Err(ReplacementRejected::ReferenceInUse);
        }
        let record = old_engine
            .lock()
            .expect("engine")
            .removal_record()
            .ok_or(ReplacementRejected::RemovalRecordMissing)?;
        if record.seat_generation != previous.seat_generation {
            return Err(ReplacementRejected::StaleGeneration);
        }
        let generation = {
            let engine = runtime.engine();
            let mut guard = engine.lock().expect("engine");
            if !guard.reissue_generation(previous.seat_generation) {
                return Err(ReplacementRejected::GenerationRejected);
            }
            guard.system().lifecycle().seat_generation()
        };
        if record.constrains_resources() {
            let engine = runtime.engine();
            let outputs = {
                let mut guard = engine.lock().expect("engine");
                guard.seal_effects();
                guard.system_mut().quarantine();
                let outputs = guard.output_ids();
                for output in &outputs {
                    guard.quarantine_output(
                        *output,
                        seatloom_core::QuarantineReason::StopScanUnproven,
                    );
                }
                outputs
            };
            if let Some(plane) = runtime.render_plane() {
                let mut plane = plane.lock().expect("render plane");
                for output in outputs {
                    plane.quarantine_output(output);
                }
            }
            runtime.flags.quarantined.store(true, Ordering::SeqCst);
        }
        let target = SeatTarget {
            seat_id: runtime.seat_id(),
            seat_generation: generation,
        };
        self.replacement_of.insert(target.seat_id, previous);
        self.add(runtime);
        Ok(target)
    }

    /// Re-verify a quarantined replacement after the old removal record is
    /// reclaimed. Only complete device, login and presentation proof advances
    /// it to `checking`; partial evidence keeps it quarantined.
    pub fn verify_replacement(
        &mut self,
        target: SeatTarget,
        proof: AuthorityRecoveryProof,
    ) -> bool {
        let Some(previous) = self.replacement_of.get(&target.seat_id).copied() else {
            return false;
        };
        let old = self
            .routes
            .lock()
            .expect("seat routes")
            .get(&previous.seat_id)
            .cloned();
        let Some((old_engine, _, _)) = old else {
            return false;
        };
        let settled = old_engine
            .lock()
            .expect("engine")
            .removal_record()
            .map(|record| record.settled())
            .unwrap_or(false);
        if !settled {
            return false;
        }
        let Some(runtime) = self.seats.get(&target.seat_id) else {
            return false;
        };
        if runtime.generation() != target.seat_generation {
            return false;
        }
        let engine = runtime.engine();
        let mut guard = engine.lock().expect("engine");
        guard.recover_from_quarantine(proof);
        let advanced = guard.system().state() == SeatState::Checking;
        if advanced {
            runtime.flags.quarantined.store(false, Ordering::SeqCst);
        }
        advanced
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
        let removed = self.seats.remove(&seat_id);
        self.refresh_input_hosts();
        removed
    }

    pub fn start_public_control(&mut self) -> io::Result<()> {
        let _ = std::fs::remove_file(&self.public_control);
        let listener = UnixListener::bind(&self.public_control)?;
        listener.set_nonblocking(true)?;
        std::fs::set_permissions(&self.public_control, std::fs::Permissions::from_mode(0o600))?;
        let listener_seats = self.routes.clone();
        let listener_shutdown = self.shutdown.clone();
        let authority_uid = self.authority_uid;
        self.listener_thread = Some(
            thread::Builder::new()
                .name("seatloom-supervisor-control".to_string())
                .spawn(move || {
                    while !listener_shutdown.load(Ordering::SeqCst) {
                        match listener.accept() {
                            Ok((stream, _)) => {
                                let seats = listener_seats.clone();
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

    pub fn start_input_authority(&mut self, socket: &Path) -> io::Result<()> {
        let hosts = AuthorityHosts::new(
            self.seats
                .values()
                .map(|runtime| runtime.domain_hosts())
                .collect(),
        );
        let trusted_supervisor = self
            .seats
            .values()
            .find_map(|runtime| runtime.trusted_supervisor());
        let handle = InputAuthority::start(
            socket,
            self.authority_uid,
            trusted_supervisor,
            hosts.clone(),
        )?;
        self.input_authority = Some(handle);
        self.input_hosts = Some(hosts);
        Ok(())
    }

    fn refresh_input_hosts(&self) {
        if let Some(hosts) = &self.input_hosts {
            hosts.replace(
                self.seats
                    .values()
                    .map(|runtime| runtime.domain_hosts())
                    .collect(),
            );
        }
    }

    /// Route one control frame in-process. The public listener authenticates
    /// the original peer once; no second internal socket exists to bypass it.
    pub fn route_control(&self, value: serde_json::Value) -> ControlResponse {
        route_value(&self.routes, value, crate::domain::self_peer())
    }

    pub fn stop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(mut authority) = self.input_authority.take() {
            authority.stop();
        }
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

/// Drive a removed Seat's safety budget from the supervisor loop. Crossing
/// the budget without proof quarantines the Seat's outputs even when no
/// removal proof ever arrives.
fn advance_removal(engine: &Arc<Mutex<Engine>>, handle: &DaemonHandle) -> Option<RemovalPhase> {
    let mut guard = engine.lock().expect("engine lock");
    let phase = guard.poll_removal()?;
    quarantine_plane_outputs(handle);
    Some(phase)
}

/// Take every output of the Seat's render plane off scanout while the Engine
/// lock is held (same order as the domain revocation path).
fn quarantine_plane_outputs(handle: &DaemonHandle) {
    let Some(plane) = handle.render_plane() else {
        return;
    };
    let mut plane = plane.lock().expect("render plane lock");
    let outputs = plane.outputs();
    for output in outputs {
        plane.quarantine_output(output);
    }
}

/// Hand the latest removal accounting to the ledger writer and return at
/// once: no watchdog or writer-handoff thread may block on the ledger, or a
/// slow write would delay the 500 ms deadline or a scanout stop. Called with
/// no Engine lock held.
fn persist_removal(flags: &SeatFlags, record: Option<RemovalRecord>) {
    let (Some(record), Some(ledger)) = (record, flags.seat_ledger()) else {
        return;
    };
    ledger.record_removal_background(&flags.seat_name, &record);
}

/// Restricted diagnostic view of an original removal record (C-87-R5):
/// the record itself, the last proven stage and the still-unmet obligations.
/// `read_tickets_open` is the engine ledger's live fact, so the report never
/// claims an obligation the ledger already settled or hides one still in
/// flight. It is separate from SeatStatus, whose removed-reference result
/// stays the uniform `unavailable`.
fn removal_record_json(record: &RemovalRecord, read_tickets_open: bool) -> serde_json::Value {
    serde_json::json!({
        "seat_id": record.seat_id,
        "seat_generation": record.seat_generation,
        "source": match record.source {
            RemovalSource::DeviceAuthority => "device_authority",
            RemovalSource::LogicalDeletion => "logical_deletion",
        },
        "discovery_instance": record.discovery_instance,
        "accepted_at_ns": record.accepted_at_ns,
        "deadline_ns": record.deadline_ns,
        "phase": removal_phase_label(record.phase),
        "last_proven_stage": record
            .closure
            .last_proven_stage(record.phase, read_tickets_open),
        "settled": record.settled(),
        "constrains_resources": record.constrains_resources(),
        "closure": {
            "input_route_closed": record.closure.input_route_closed,
            "challenge_closed": record.closure.challenge_closed,
            "old_frame_gate_closed": record.closure.old_frame_gate_closed,
            "capture_egress_closed": record.closure.capture_egress_closed,
            "remote_egress_closed": record.closure.remote_egress_closed,
            "safe_replacement": record.closure.safe_replacement,
            "stop_scan_proven": record.closure.stop_scan_proven,
            "device_returned": record.closure.device_returned,
            "read_tickets_isolated": record.closure.read_tickets_isolated,
        },
        "unmet": record.closure.unmet_obligations(read_tickets_open),
    })
}

fn trace_value(engine: &Engine) -> serde_json::Value {
    serde_json::from_str(&engine.trace_json()).unwrap_or_else(|_| serde_json::json!([]))
}

fn trace_events(engine: &Engine) -> Vec<serde_json::Value> {
    match trace_value(engine) {
        serde_json::Value::Array(events) => events,
        _ => Vec::new(),
    }
}

/// The page budget for a diagnostic document. The document travels inside
/// the `Trace { json }` string, so a 24 KiB document stays below one 64 KiB
/// control frame even after string escaping.
const DIAGNOSTIC_DOC_BUDGET: usize = 24 * 1024;
const DIAGNOSTIC_MIN_BUDGET: usize = 512;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct DiagnosticCursor {
    trace: usize,
    removal: usize,
}

impl DiagnosticCursor {
    fn parse(cursor: Option<&str>) -> Option<Self> {
        let Some(cursor) = cursor else {
            return Some(DiagnosticCursor::default());
        };
        let mut parts = cursor.split(':');
        let trace = parts.next()?.parse::<usize>().ok()?;
        let removal = parts.next().unwrap_or("0").parse::<usize>().ok()?;
        if parts.next().is_some() {
            return None;
        }
        Some(DiagnosticCursor { trace, removal })
    }

    fn token(self) -> String {
        format!("{}:{}", self.trace, self.removal)
    }
}

fn invalid_diagnostic_cursor() -> ControlResponse {
    ControlResponse::Err {
        error: "invalid diagnostic cursor".to_string(),
    }
}

/// Shrink the page budget until the serialized response fits one control
/// frame; an oversized page is what used to make the whole diagnostic
/// unreachable, and dropping an unsettled record is never an alternative.
fn fit_diagnostic(mut build: impl FnMut(usize) -> ControlResponse) -> ControlResponse {
    let mut budget = DIAGNOSTIC_DOC_BUDGET;
    loop {
        let response = build(budget);
        let size = serde_json::to_vec(&response).map_or(usize::MAX, |body| body.len());
        if size <= crate::control::MAX_FRAME || budget <= DIAGNOSTIC_MIN_BUDGET {
            return response;
        }
        budget = budget * 3 / 4;
    }
}

/// Fill `doc["trace"]` from `start` within `budget`; returns the next index
/// and whether more events remain. At least one event always advances so a
/// single event cannot trap a caller on the same cursor.
fn fill_trace_page(
    doc: &mut serde_json::Value,
    events: &[serde_json::Value],
    start: usize,
    budget: usize,
) -> (usize, bool) {
    let mut used = serde_json::to_string(&*doc).map_or(budget, |text| text.len());
    let mut at = start;
    let mut progressed = false;
    while at < events.len() {
        let cost = serde_json::to_string(&events[at]).map_or(budget, |text| text.len()) + 1;
        if used + cost > budget {
            break;
        }
        doc["trace"]
            .as_array_mut()
            .expect("trace array")
            .push(events[at].clone());
        used += cost;
        at += 1;
        progressed = true;
    }
    if !progressed && at < events.len() {
        doc["trace"]
            .as_array_mut()
            .expect("trace array")
            .push(events[at].clone());
        at += 1;
    }
    (at, at < events.len())
}

/// Targeted diagnostic for a removed Seat reference still present in this
/// authority instance. Its trace and original removal record are reachable
/// here; ordinary queries keep returning `unavailable`.
fn removed_seat_diagnostic(
    engine: &Arc<Mutex<Engine>>,
    flags: &SeatFlags,
    target: SeatTarget,
    cursor: Option<&str>,
) -> ControlResponse {
    let Some(cursor) = DiagnosticCursor::parse(cursor) else {
        return invalid_diagnostic_cursor();
    };
    let (state, removed, events, removal) = {
        let guard = engine.lock().expect("engine lock");
        let read_tickets_open = guard.has_open_tickets();
        let removal = guard
            .removal_record()
            .map(|record| removal_record_json(&record, read_tickets_open));
        (
            guard.system().state().label(),
            flags.removed.load(Ordering::SeqCst),
            trace_events(&guard),
            removal,
        )
    };
    if cursor.trace > events.len() {
        return invalid_diagnostic_cursor();
    }
    fit_diagnostic(|budget| {
        let mut doc = serde_json::json!({
            "schema": "seatloom.diagnostic.v1",
            "seat_id": target.seat_id,
            "seat_generation": target.seat_generation,
            "state": state,
            "removed": removed,
            "trace": [],
            "removal": removal,
        });
        let (next, more) = fill_trace_page(&mut doc, &events, cursor.trace, budget);
        if more {
            doc["next_cursor"] = serde_json::json!(DiagnosticCursor {
                trace: next,
                removal: 0,
            }
            .token());
        }
        ControlResponse::Trace {
            json: doc.to_string(),
        }
    })
}

struct SeatDiagnostic {
    seat_id: u64,
    seat_generation: u32,
    state: &'static str,
    removed: bool,
    removal: Option<serde_json::Value>,
    events: Vec<serde_json::Value>,
}

/// Aggregate restricted diagnostic across every Seat of the authority
/// instance, including removed ones and removal records persisted from an
/// earlier instance. C-87-R5 requires the original record, last proven stage
/// and unmet reasons to stay reachable for an authorized administrator; a
/// document larger than one control frame is paged with `next_cursor` and
/// never drops an unsettled account.
fn collected_diagnostics(seats: &SeatRoutes, cursor: Option<&str>) -> ControlResponse {
    let Some(cursor) = DiagnosticCursor::parse(cursor) else {
        return invalid_diagnostic_cursor();
    };
    let snapshot = seats
        .lock()
        .expect("seat routes")
        .iter()
        .map(|(id, (engine, _, flags))| (*id, engine.clone(), flags.clone()))
        .collect::<Vec<_>>();
    let stored = snapshot
        .iter()
        .find_map(|(_, _, flags)| flags.seat_ledger())
        .map(|ledger| ledger.removals())
        .unwrap_or_default();
    let mut seat_entries = Vec::new();
    let mut removal_values = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for (id, engine, flags) in snapshot {
        let guard = engine.lock().expect("engine lock");
        let read_tickets_open = guard.has_open_tickets();
        let removal = guard.removal_record();
        if let Some(record) = &removal {
            if seen.insert((record.seat_id, record.seat_generation)) {
                removal_values.push(removal_record_json(record, read_tickets_open));
            }
        }
        seat_entries.push(SeatDiagnostic {
            seat_id: id,
            seat_generation: guard.system().lifecycle().seat_generation(),
            state: guard.system().state().label(),
            removed: flags.removed.load(Ordering::SeqCst),
            removal: removal
                .as_ref()
                .map(|record| removal_record_json(record, read_tickets_open)),
            events: trace_events(&guard),
        });
    }
    for record in stored {
        if seen.insert((record.seat_id, record.seat_generation)) {
            // No Engine is attached to an account persisted by an earlier
            // instance; an unsettled account is reported with its isolation
            // obligation still open.
            removal_values.push(removal_record_json(&record, !record.settled()));
        }
    }
    let flat_events = seat_entries
        .iter()
        .enumerate()
        .flat_map(|(seat_index, seat)| {
            seat.events
                .iter()
                .cloned()
                .map(move |event| (seat_index, event))
        })
        .collect::<Vec<_>>();
    if cursor.trace > flat_events.len() || cursor.removal > removal_values.len() {
        return invalid_diagnostic_cursor();
    }
    fit_diagnostic(|budget| {
        let doc =
            aggregate_diagnostic_page(&seat_entries, &removal_values, &flat_events, cursor, budget);
        ControlResponse::Trace {
            json: doc.to_string(),
        }
    })
}

fn aggregate_diagnostic_page(
    seats: &[SeatDiagnostic],
    removals: &[serde_json::Value],
    events: &[(usize, serde_json::Value)],
    cursor: DiagnosticCursor,
    budget: usize,
) -> serde_json::Value {
    let seat_values = seats
        .iter()
        .map(|seat| {
            serde_json::json!({
                "seat_id": seat.seat_id,
                "seat_generation": seat.seat_generation,
                "state": seat.state,
                "removed": seat.removed,
                "trace": [],
                "removal": seat.removal,
            })
        })
        .collect::<Vec<_>>();
    let mut doc = serde_json::json!({
        "schema": "seatloom.diagnostic.v1",
        "seats": seat_values,
        "removals": [],
    });
    let mut used = serde_json::to_string(&doc).map_or(budget, |text| text.len());
    let mut removal_at = cursor.removal;
    let mut trace_at = cursor.trace;
    let mut progressed = false;
    while removal_at < removals.len() {
        let cost =
            serde_json::to_string(&removals[removal_at]).map_or(budget, |text| text.len()) + 1;
        if used + cost > budget {
            break;
        }
        doc["removals"]
            .as_array_mut()
            .expect("removals array")
            .push(removals[removal_at].clone());
        used += cost;
        removal_at += 1;
        progressed = true;
    }
    while trace_at < events.len() {
        let (seat_index, event) = &events[trace_at];
        let cost = serde_json::to_string(event).map_or(budget, |text| text.len()) + 1;
        if used + cost > budget {
            break;
        }
        doc["seats"][*seat_index]["trace"]
            .as_array_mut()
            .expect("trace array")
            .push(event.clone());
        used += cost;
        trace_at += 1;
        progressed = true;
    }
    if !progressed {
        if removal_at < removals.len() {
            doc["removals"]
                .as_array_mut()
                .expect("removals array")
                .push(removals[removal_at].clone());
            removal_at += 1;
        } else if trace_at < events.len() {
            let (seat_index, event) = &events[trace_at];
            doc["seats"][*seat_index]["trace"]
                .as_array_mut()
                .expect("trace array")
                .push(event.clone());
            trace_at += 1;
        }
    }
    if removal_at < removals.len() || trace_at < events.len() {
        doc["next_cursor"] = serde_json::json!(DiagnosticCursor {
            trace: trace_at,
            removal: removal_at,
        }
        .token());
    }
    doc
}

/// Trace diagnostic for an embedded single-Seat daemon: small traces keep the
/// raw event array, while a trace larger than one control frame is paged with
/// `next_cursor` instead of closing the control connection.
pub(crate) fn engine_trace_diagnostic(engine: &Engine, cursor: Option<&str>) -> ControlResponse {
    let Some(cursor) = DiagnosticCursor::parse(cursor) else {
        return invalid_diagnostic_cursor();
    };
    if cursor == DiagnosticCursor::default() {
        let response = ControlResponse::Trace {
            json: engine.trace_json(),
        };
        let size = serde_json::to_vec(&response).map_or(usize::MAX, |body| body.len());
        if size <= crate::control::MAX_FRAME {
            return response;
        }
    }
    let events = trace_events(engine);
    if cursor.trace > events.len() {
        return invalid_diagnostic_cursor();
    }
    fit_diagnostic(|budget| {
        let mut doc = serde_json::json!({
            "schema": "seatloom.diagnostic.v1",
            "trace": [],
        });
        let (next, more) = fill_trace_page(&mut doc, &events, cursor.trace, budget);
        if more {
            doc["next_cursor"] = serde_json::json!(DiagnosticCursor {
                trace: next,
                removal: 0,
            }
            .token());
        }
        ControlResponse::Trace {
            json: doc.to_string(),
        }
    })
}

/// Restricted diagnostic for a removed reference from an earlier authority
/// instance: only the persisted removal record is available.
fn persisted_removal_diagnostic(seats: &SeatRoutes, target: SeatTarget) -> Option<ControlResponse> {
    let store = {
        let routes = seats.lock().expect("seat routes");
        routes
            .values()
            .find_map(|(_, _, flags)| flags.seat_ledger())
    }?;
    let record = store.removal_for(target.seat_id, target.seat_generation)?;
    let doc = serde_json::json!({
        "schema": "seatloom.diagnostic.v1",
        "seat_id": target.seat_id,
        "seat_generation": target.seat_generation,
        "trace": [],
        "removal": removal_record_json(&record, !record.settled()),
    });
    Some(ControlResponse::Trace {
        json: doc.to_string(),
    })
}

fn route_value(seats: &SeatRoutes, value: serde_json::Value, peer: ControlPeer) -> ControlResponse {
    match control::parse_supervisor_request(value) {
        Err(()) => unavailable(),
        Ok(control::SupervisorRequest::SeatStatusBatch(items)) => batch_status(seats, &items),
        Ok(control::SupervisorRequest::Untargeted(request)) => {
            dispatch_untargeted(seats, request, peer)
        }
        Ok(control::SupervisorRequest::Targeted { target, request }) => {
            let target_runtime = seats
                .lock()
                .expect("seat routes")
                .get(&target.seat_id)
                .cloned();
            let Some((engine, handle, flags)) = target_runtime else {
                if matches!(&request, crate::control::ControlRequest::TraceDump { .. }) {
                    if let Some(response) = persisted_removal_diagnostic(seats, target) {
                        return response;
                    }
                }
                return unavailable();
            };
            dispatch_targeted(Some(seats), &handle, &engine, &flags, target, request, peer)
        }
    }
}

/// One Seat whose Engine lock the removal acceptance has to hold: the target
/// plus every other non-removed Seat on the same verified device card, in
/// seat-id order so concurrent removals on one card take locks consistently.
struct CardRoute {
    seat_id: u64,
    engine: Arc<Mutex<Engine>>,
    handle: Arc<DaemonHandle>,
    flags: Arc<SeatFlags>,
    is_target: bool,
}

fn card_routes(
    seats: Option<&SeatRoutes>,
    target: SeatTarget,
    engine: &Arc<Mutex<Engine>>,
    handle: &Arc<DaemonHandle>,
    flags: &Arc<SeatFlags>,
) -> Vec<CardRoute> {
    let mut routes = vec![CardRoute {
        seat_id: target.seat_id,
        engine: engine.clone(),
        handle: handle.clone(),
        flags: flags.clone(),
        is_target: true,
    }];
    if let (Some(seats), Some(card)) = (seats, flags.device_card.as_deref()) {
        let siblings = seats.lock().expect("seat routes");
        for (seat_id, (sibling_engine, sibling_handle, sibling_flags)) in siblings.iter() {
            if *seat_id == target.seat_id
                || sibling_flags.removed.load(Ordering::SeqCst)
                || sibling_flags.device_card.as_deref() != Some(card)
            {
                continue;
            }
            routes.push(CardRoute {
                seat_id: *seat_id,
                engine: sibling_engine.clone(),
                handle: sibling_handle.clone(),
                flags: sibling_flags.clone(),
                is_target: false,
            });
        }
    }
    routes.sort_by_key(|route| route.seat_id);
    routes
}

/// True only while a sibling still holds the C-89 evidence: a live platform
/// VT proof and a live authorized surface (an active producer or a bound
/// trusted challenge). The proof is read while the sibling's Engine lock is
/// held, so the same critical section that accepts removal decides whether a
/// proof that lapsed in between still protects the sibling.
fn keeps_surface_locked(engine: &Engine, flags: &SeatFlags) -> bool {
    let Some(proof) = flags.vt_proof.as_ref() else {
        return false;
    };
    if !proof.is_valid() || flags.quarantined.load(Ordering::SeqCst) {
        return false;
    }
    if engine.effects_sealed() || engine.removal_terminal() {
        return false;
    }
    if matches!(
        engine.system().state(),
        SeatState::Checking | SeatState::Quarantined | SeatState::Retiring
    ) {
        return false;
    }
    engine.has_active_producer() || engine.trusted_challenge().is_some()
}

const REMOVAL_WATCHDOG_MIN_SLEEP: Duration = Duration::from_millis(1);
const REMOVAL_WATCHDOG_MAX_SLEEP: Duration = Duration::from_millis(5);

/// C-87-R3: each accepted removal owns its deadline. This thread polls only
/// its own Seat's Engine, so an unrelated Seat holding its Engine lock can
/// never delay this Seat's 500 ms quarantine judgement. The ledger handoff
/// runs outside the Engine lock, so a slow ledger write can neither hold the
/// Engine lock nor push the deadline judgement later.
fn spawn_removal_watchdog(
    engine: Arc<Mutex<Engine>>,
    handle: Arc<DaemonHandle>,
    flags: Arc<SeatFlags>,
) {
    if flags.watching_removal.swap(true, Ordering::SeqCst) {
        return;
    }
    let _ = thread::Builder::new()
        .name("seatloom-removal-watchdog".to_string())
        .spawn(move || loop {
            if handle.is_stopped() {
                return;
            }
            let (record, wait) = {
                let mut guard = engine.lock().expect("engine lock");
                if guard.poll_removal().is_some() {
                    quarantine_plane_outputs(&handle);
                }
                let record = guard.removal_record();
                let wait = match &record {
                    None => None,
                    Some(record)
                        if record.phase == RemovalPhase::Retiring
                            && !record.closure.safety_surface_proven() =>
                    {
                        let remaining = record.deadline_ns.saturating_sub(guard.mono_now());
                        Some(
                            Duration::from_nanos(remaining)
                                .clamp(REMOVAL_WATCHDOG_MIN_SLEEP, REMOVAL_WATCHDOG_MAX_SLEEP),
                        )
                    }
                    Some(_) => Some(Duration::from_millis(25)),
                };
                (record, wait)
            };
            let Some(record) = record else {
                return;
            };
            let ledger = flags.seat_ledger();
            if record.phase == RemovalPhase::Reclaimed {
                // A settled account must land on disk before the watchdog
                // retires; retry the same record until the write succeeds.
                let Some(ledger) = ledger else {
                    return;
                };
                if ledger.record_removal(&flags.seat_name, &record).is_ok() {
                    return;
                }
                thread::sleep(Duration::from_millis(25));
                continue;
            }
            if let Some(ledger) = ledger {
                ledger.record_removal_background(&flags.seat_name, &record);
            }
            let Some(wait) = wait else {
                return;
            };
            thread::sleep(wait);
        });
}

/// C-87-R1 step 3: while the device authority is still held, ask the real
/// display writer to stop scanout and accept only its returned evidence as
/// proof. Anything less leaves the Seat quarantined with its old accounting;
/// acceptance itself never waits for the hardware.
fn spawn_removal_handoff(
    engine: Arc<Mutex<Engine>>,
    handle: Arc<DaemonHandle>,
    flags: Arc<SeatFlags>,
    seat_generation: u32,
) {
    let _ = thread::Builder::new()
        .name("seatloom-removal-handoff".to_string())
        .spawn(move || {
            if handle.is_stopped() {
                return;
            }
            let (backend, outputs) = {
                let guard = engine.lock().expect("engine lock");
                if guard.system().lifecycle().seat_generation() != seat_generation {
                    return;
                }
                let outputs = guard
                    .output_ids()
                    .into_iter()
                    .filter_map(|output_id| {
                        guard
                            .output_generation(output_id)
                            .map(|generation| (output_id, generation))
                    })
                    .collect::<Vec<_>>();
                (guard.backend_handle(), outputs)
            };
            if outputs.is_empty() {
                return;
            }
            // The backend call runs without the Engine lock: a driver that
            // blocks must not hold the lock the deadline watchdog needs.
            let mut proven = Vec::with_capacity(outputs.len());
            {
                let mut backend = backend.lock().expect("backend lock");
                for (output_id, output_generation) in outputs {
                    let Ok(evidence) = backend.stop_scanout(output_id, output_generation) else {
                        return;
                    };
                    if evidence.output_id != output_id
                        || evidence.output_generation != output_generation
                        || evidence.crtc_active
                    {
                        return;
                    }
                    proven.push(output_id);
                }
            }
            let record = {
                let mut guard = engine.lock().expect("engine lock");
                if guard.system().lifecycle().seat_generation() != seat_generation
                    || guard.removal_record().is_none()
                {
                    return;
                }
                for output_id in proven {
                    guard.settle_scanout_stop(output_id);
                }
                let proof = seatloom_core::RemovalClosureProof {
                    stop_scan_proven: true,
                    ..Default::default()
                };
                let _ = guard.submit_removal_proof(seat_generation, proof, false);
                guard.removal_record()
            };
            persist_removal(&flags, record);
        });
}

fn dispatch_untargeted(
    seats: &SeatRoutes,
    request: crate::control::ControlRequest,
    peer: ControlPeer,
) -> ControlResponse {
    match request {
        crate::control::ControlRequest::SeatStatus => legacy_seat_status(seats),
        crate::control::ControlRequest::TraceDump { cursor } => {
            collected_diagnostics(seats, cursor.as_deref())
        }
        crate::control::ControlRequest::SupportInfo
        | crate::control::ControlRequest::EnableTier { .. } => {
            let target = seats.lock().expect("seat routes").values().next().cloned();
            match target {
                Some((_, handle, flags)) if !flags.removed.load(Ordering::SeqCst) => {
                    handle.control_request_with_peer(request, peer)
                }
                None => unavailable(),
                Some(_) => unavailable(),
            }
        }
        request if crate::gpu_switch_control::is_gpu_switch_request(&request) => {
            let target = seats.lock().expect("seat routes").values().next().cloned();
            match target {
                Some((_, handle, _)) => handle.control_request_with_peer(request, peer),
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
                    routes
                        .values()
                        .next()
                        .filter(|(_, _, flags)| !flags.removed.load(Ordering::SeqCst))
                        .map(|(_, handle, _)| handle.clone())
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

fn legacy_seat_status(seats: &SeatRoutes) -> ControlResponse {
    let snapshot = seats
        .lock()
        .expect("seat routes")
        .iter()
        .filter(|(_, (_, _, flags))| !flags.removed.load(Ordering::SeqCst))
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
        .map(|(id, (engine, _, flags))| (*id, engine.clone(), flags.clone()))
        .collect::<Vec<_>>();
    let mut cached: BTreeMap<u64, (u32, String)> = BTreeMap::new();
    let mut results = Vec::with_capacity(items.len());
    for item in items {
        let Some(target) = item else {
            results.push(SeatStatusItem::Unavailable);
            continue;
        };
        let Some((_, engine, flags)) = snapshot.iter().find(|(id, _, _)| *id == target.seat_id)
        else {
            results.push(SeatStatusItem::Unavailable);
            continue;
        };
        // A removed Seat is uniformly unavailable from the acceptance point,
        // including while it is still retiring or quarantined.
        if flags.removed.load(Ordering::SeqCst) {
            results.push(SeatStatusItem::Unavailable);
            continue;
        }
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
    seats: Option<&SeatRoutes>,
    handle: &Arc<DaemonHandle>,
    engine: &Arc<Mutex<Engine>>,
    flags: &Arc<SeatFlags>,
    target: SeatTarget,
    request: crate::control::ControlRequest,
    peer: ControlPeer,
) -> ControlResponse {
    match &request {
        crate::control::ControlRequest::SeatRemove {
            source,
            discovery_instance,
        } => {
            return accept_seat_removal(
                seats,
                handle,
                engine,
                flags,
                target,
                source,
                *discovery_instance,
            );
        }
        crate::control::ControlRequest::SeatRemovalProof { .. } => {
            return submit_seat_removal_proof(flags, engine, target, &request);
        }
        _ => {}
    }
    // Once removal is accepted every old reference is unavailable, whatever
    // its generation or request kind.
    if flags.removed.load(Ordering::SeqCst) {
        if let crate::control::ControlRequest::TraceDump { cursor } = &request {
            let matches_target = {
                let engine = engine.lock().expect("engine lock");
                engine.seat_id() == target.seat_id
                    && engine.system().lifecycle().seat_generation() == target.seat_generation
            };
            if matches_target {
                return removed_seat_diagnostic(engine, flags, target, cursor.as_deref());
            }
        }
        return unavailable();
    }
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
    handle.control_request_targeted_with_peer(target, request, peer)
}

fn removal_phase_label(phase: RemovalPhase) -> &'static str {
    match phase {
        RemovalPhase::Retiring => "retiring",
        RemovalPhase::Quarantined => "quarantined",
        RemovalPhase::Reclaimed => "reclaimed",
    }
}

fn accept_seat_removal(
    seats: Option<&SeatRoutes>,
    handle: &Arc<DaemonHandle>,
    engine: &Arc<Mutex<Engine>>,
    flags: &Arc<SeatFlags>,
    target: SeatTarget,
    source: &str,
    discovery_instance: Option<u64>,
) -> ControlResponse {
    let Some(source) = RemovalSource::from_name(source) else {
        return unavailable();
    };
    let ledger = flags.seat_ledger();
    // C-87-R1/R4: write the removal intent before the Engine transitions, so
    // a failed write leaves the Seat untouched and an interrupted authority
    // cannot restart with the old reference still enabled. No Engine lock is
    // held across this write, and the deadline watchdog starts only after it
    // landed.
    if let Some(ledger) = ledger.as_ref() {
        let intent = {
            let guard = engine.lock().expect("engine lock");
            if guard.seat_id() != target.seat_id
                || guard.system().lifecycle().seat_generation() != target.seat_generation
            {
                return unavailable();
            }
            if guard.removal_record().is_some() {
                None
            } else {
                let accepted_at_ns = guard.mono_now();
                Some(RemovalRecord {
                    seat_id: target.seat_id,
                    seat_generation: target.seat_generation,
                    source,
                    discovery_instance,
                    accepted_at_ns,
                    deadline_ns: accepted_at_ns
                        .saturating_add(seatloom_core::REMOVAL_SAFETY_BUDGET_NS),
                    phase: RemovalPhase::Retiring,
                    closure: Default::default(),
                })
            }
        };
        if let Some(intent) = intent {
            if let Err(err) = ledger.begin_removal(&flags.seat_name, &intent) {
                return ControlResponse::Err {
                    error: format!("removal record not persisted: {err}"),
                };
            }
        }
    }
    // C-89: hold the target and every same-card sibling Engine lock through
    // acceptance. The sibling's proof is checked under its own lock, so a
    // proof that lapses before this critical section seals the sibling
    // instead of being carried across the acceptance point.
    loop {
        let routes = card_routes(seats, target, engine, handle, flags);
        let mut guards: Vec<std::sync::MutexGuard<'_, Engine>> = Vec::with_capacity(routes.len());
        let mut blocked = false;
        for route in &routes {
            match route.engine.try_lock() {
                Ok(guard) => guards.push(guard),
                Err(std::sync::TryLockError::WouldBlock) => {
                    blocked = true;
                    break;
                }
                Err(std::sync::TryLockError::Poisoned(_)) => panic!("engine lock"),
            }
        }
        if blocked {
            drop(guards);
            thread::sleep(Duration::from_millis(1));
            continue;
        }
        let Some(target_index) = routes.iter().position(|route| route.is_target) else {
            return unavailable();
        };
        if guards[target_index].seat_id() != target.seat_id
            || guards[target_index].system().lifecycle().seat_generation() != target.seat_generation
        {
            return unavailable();
        }
        if guards[target_index].removal_record().is_none() {
            for (index, route) in routes.iter().enumerate() {
                if route.is_target || route.flags.removed.load(Ordering::SeqCst) {
                    continue;
                }
                if keeps_surface_locked(&guards[index], &route.flags) {
                    continue;
                }
                let plane = route.handle.render_plane();
                isolate_locked(
                    &mut guards[index],
                    route.flags.gate.as_ref(),
                    route.flags.vt_proof.as_ref(),
                    plane.as_ref(),
                );
                route.flags.quarantined.store(true, Ordering::SeqCst);
            }
        }
        let outcome = guards[target_index].remove_seat(source, discovery_instance);
        flags.removed.store(true, Ordering::SeqCst);
        quarantine_plane_outputs(handle);
        handle.deliver_events(outcome.deliveries.clone());
        let accepted = matches!(outcome.acceptance, RemovalAcceptance::Accepted);
        let record = outcome.record;
        let response = ControlResponse::Removed {
            seat_id: record.seat_id,
            seat_generation: record.seat_generation,
            acceptance: Some(
                match outcome.acceptance {
                    RemovalAcceptance::Accepted => "accepted",
                    RemovalAcceptance::Duplicate => "duplicate",
                    RemovalAcceptance::Stale => "stale",
                }
                .to_string(),
            ),
            phase: removal_phase_label(record.phase).to_string(),
        };
        let seat_generation = record.seat_generation;
        drop(guards);
        if accepted {
            spawn_removal_watchdog(engine.clone(), handle.clone(), flags.clone());
            spawn_removal_handoff(
                engine.clone(),
                handle.clone(),
                flags.clone(),
                seat_generation,
            );
            // Only a landed record releases the accepted answer; on failure
            // the watchdog keeps retrying the same record and the caller
            // sees an error instead of a removal that the next restart would
            // not know about.
            if let Some(ledger) = ledger.as_ref() {
                if let Err(err) = ledger.record_removal(&flags.seat_name, &record) {
                    return ControlResponse::Err {
                        error: format!("removal record not persisted: {err}"),
                    };
                }
            }
        } else if let Some(ledger) = ledger.as_ref() {
            ledger.record_removal_background(&flags.seat_name, &record);
        }
        return response;
    }
}

fn submit_seat_removal_proof(
    flags: &SeatFlags,
    engine: &Arc<Mutex<Engine>>,
    target: SeatTarget,
    request: &crate::control::ControlRequest,
) -> ControlResponse {
    let crate::control::ControlRequest::SeatRemovalProof {
        input_route_closed,
        challenge_closed,
        old_frame_gate_closed,
        capture_egress_closed,
        remote_egress_closed,
        device_returned,
        read_tickets_isolated,
        failed,
    } = request
    else {
        return unavailable();
    };
    let (progress, record) = {
        let mut guard = engine.lock().expect("engine lock");
        if guard.seat_id() != target.seat_id
            || guard.system().lifecycle().seat_generation() != target.seat_generation
        {
            return unavailable();
        }
        let proof = seatloom_core::RemovalClosureProof {
            input_route_closed: *input_route_closed,
            challenge_closed: *challenge_closed,
            old_frame_gate_closed: *old_frame_gate_closed,
            capture_egress_closed: *capture_egress_closed,
            remote_egress_closed: *remote_egress_closed,
            // Only runtime writer/plane receipts (spawn_removal_handoff) can
            // prove the safety surface; a control client cannot assert either
            // proof.
            safe_replacement: false,
            stop_scan_proven: false,
            device_returned: *device_returned,
            read_tickets_isolated: *read_tickets_isolated,
        };
        let progress = guard.submit_removal_proof(target.seat_generation, proof, *failed);
        (progress, guard.removal_record())
    };
    let phase = match progress {
        seatloom_core::RemovalProgress::Reclaimed => "reclaimed",
        seatloom_core::RemovalProgress::Pending(RemovalPhase::Retiring) => "retiring",
        seatloom_core::RemovalProgress::Pending(RemovalPhase::Quarantined) => "quarantined",
        seatloom_core::RemovalProgress::Pending(RemovalPhase::Reclaimed) => "reclaimed",
        _ => return unavailable(),
    };
    if let (Some(ledger), Some(record)) = (flags.seat_ledger(), record) {
        if let Err(err) = ledger.record_removal(&flags.seat_name, &record) {
            return ControlResponse::Err {
                error: format!("removal record not persisted: {err}"),
            };
        }
    }
    ControlResponse::Removed {
        seat_id: target.seat_id,
        seat_generation: target.seat_generation,
        acceptance: None,
        phase: phase.to_string(),
    }
}

fn serve_control_client(
    mut stream: UnixStream,
    seats: &SeatRoutes,
    authority_uid: u32,
) -> io::Result<()> {
    let peer = nix::sys::socket::getsockopt(&stream, nix::sys::socket::sockopt::PeerCredentials)
        .ok()
        .and_then(|credentials| {
            let uid = credentials.uid();
            let pid = credentials.pid() as u32;
            if uid != authority_uid || pid == 0 {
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
        let response = route_value(seats, value, peer);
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

    use seatloom_core::auth::{AuthPermit, PendingAuthentication};
    use seatloom_core::{
        AuthDecision, AuthRequest, BackendDecision, BackendError, BackendFrame, DeviceEvent,
        FirstFrameProof, GreeterPhase, HeadlessBackend, Inbound, InputKind, IssueRequest,
        LoginSession, OutputConfig, PeerIdentity, PendingSession, RouteDecision, RouteFacts,
        SeatState, SessionError, SessionLaunch, SystemLayer, UserIdentity,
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
        start_desktop_runtime_with_card(
            dir,
            id,
            name,
            backend,
            vt_proven.then(|| Arc::new(VtProof::new(true))),
            None,
        )
    }

    fn start_desktop_runtime_with_card(
        dir: &Path,
        id: u64,
        name: &str,
        backend: Box<dyn PresentationBackend>,
        vt_proof: Option<Arc<VtProof>>,
        device_card: Option<&str>,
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
            vt_proof,
            device_card.map(str::to_string),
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
        start_unmanaged_runtime_with_card(dir, id, name, backend, vt_proof, None)
    }

    fn start_unmanaged_runtime_with_card(
        dir: &Path,
        id: u64,
        name: &str,
        backend: Box<dyn PresentationBackend>,
        vt_proof: Option<Arc<VtProof>>,
        device_card: Option<&str>,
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
            device_card.map(str::to_string),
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

    /// A backend that cannot prove scanout stop (trait default), used where a
    /// removal must stay without safety-surface evidence until the deadline.
    struct UnprovableStopBackend {
        inner: HeadlessBackend,
    }
    impl PresentationBackend for UnprovableStopBackend {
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
    }

    fn unprovable_stop_backend() -> Box<dyn PresentationBackend> {
        Box::new(UnprovableStopBackend {
            inner: HeadlessBackend::new(Arc::new(SeatClock)),
        })
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum StopScanoutBehavior {
        Proven,
        StillActive,
        Unsupported,
    }

    /// Records the real display-writer stop request and returns the chosen
    /// evidence, so tests can tell the proven handoff from the unproven one.
    struct RecordingStopBackend {
        inner: HeadlessBackend,
        stops: Arc<Mutex<Vec<(u64, u32)>>>,
        gate: Option<Arc<(Mutex<bool>, std::sync::Condvar)>>,
        behavior: StopScanoutBehavior,
    }
    impl PresentationBackend for RecordingStopBackend {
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
        ) -> Result<seatloom_core::ScanoutStopEvidence, BackendError> {
            self.stops
                .lock()
                .expect("stop calls")
                .push((output_id, output_generation));
            if let Some(gate) = &self.gate {
                let (lock, ready) = &**gate;
                let mut released = lock.lock().expect("stop gate");
                while !*released {
                    released = ready.wait(released).expect("stop gate wait");
                }
            }
            match self.behavior {
                StopScanoutBehavior::Proven => Ok(seatloom_core::ScanoutStopEvidence {
                    output_id,
                    output_generation,
                    crtc_id: 1,
                    crtc_active: false,
                    planes: Vec::new(),
                    observed_at_ns: 2,
                }),
                StopScanoutBehavior::StillActive => Ok(seatloom_core::ScanoutStopEvidence {
                    output_id,
                    output_generation,
                    crtc_id: 1,
                    crtc_active: true,
                    planes: Vec::new(),
                    observed_at_ns: 2,
                }),
                StopScanoutBehavior::Unsupported => Err(BackendError::Unsupported(
                    "backend cannot stop scanout".to_string(),
                )),
            }
        }
        fn set_session_enabled(&mut self, _enabled: bool) -> Result<(), BackendError> {
            Ok(())
        }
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

    #[test]
    fn removed_seat_queries_are_uniformly_unavailable_and_excluded_from_batches() {
        let dir = tempfile::tempdir().expect("tempdir");
        let uid = nix::unistd::Uid::effective().as_raw();
        let mut supervisor = SeatSupervisor::new(dir.path().join("public.sock"), uid);
        let (backend_a, _) = stub_backend();
        let (backend_b, _) = stub_backend();
        supervisor.add(start_unmanaged_runtime_with_proof(
            dir.path(),
            1,
            "seat-a",
            backend_a,
            None,
        ));
        supervisor.add(start_unmanaged_runtime_with_proof(
            dir.path(),
            2,
            "seat-b",
            backend_b,
            None,
        ));
        let live = supervisor.route_control(serde_json::json!({
            "op": "seat_status",
            "seat_id": 1,
            "seat_generation": 1,
        }));
        assert!(matches!(
            live,
            ControlResponse::Seat {
                seat_id: 1,
                seat_generation: 1,
                ref state,
                ..
            } if state == "checking"
        ));

        let removed = supervisor.route_control(serde_json::json!({
            "op": "seat_remove",
            "seat_id": 1,
            "seat_generation": 1,
            "source": "device_authority",
            "discovery_instance": 11,
        }));
        assert!(matches!(
            removed,
            ControlResponse::Removed {
                seat_id: 1,
                seat_generation: 1,
                acceptance: Some(ref acceptance),
                ref phase,
            } if acceptance == "accepted" && phase == "retiring"
        ));

        for request in [
            serde_json::json!({"op": "seat_status", "seat_id": 1, "seat_generation": 1}),
            serde_json::json!({"op": "seat_status", "seat_id": 99, "seat_generation": 1}),
            serde_json::json!({"op": "seat_status", "seat_id": 1, "seat_generation": 2}),
        ] {
            let response = supervisor.route_control(request);
            assert!(
                matches!(&response, ControlResponse::Err { error } if error == "unavailable"),
                "removed, unknown and stale targets must be indistinguishable: {response:?}"
            );
        }

        let batch = supervisor.route_control(serde_json::json!({
            "op": "seat_status",
            "targets": [
                {"seat_id": 1, "seat_generation": 1},
                {"seat_id": 2, "seat_generation": 1},
                {"seat_id": 99, "seat_generation": 1},
                {"seat_id": 2, "seat_generation": 2},
                {"seat_id": 2, "seat_generation": 1},
            ],
        }));
        match batch {
            ControlResponse::SeatStatusBatch { results } => {
                assert_eq!(results.len(), 5);
                assert_eq!(results[0], SeatStatusItem::Unavailable);
                assert!(matches!(
                    &results[1],
                    SeatStatusItem::Seat {
                        seat_id: 2,
                        seat_generation: 1,
                        state,
                    } if state == "checking"
                ));
                assert_eq!(results[2], SeatStatusItem::Unavailable);
                assert_eq!(results[3], SeatStatusItem::Unavailable);
                assert_eq!(results[1], results[4]);
            }
            other => panic!("expected batch results, got {other:?}"),
        }
        let empty = supervisor.route_control(serde_json::json!({
            "op": "seat_status",
            "targets": [],
        }));
        assert!(matches!(
            empty,
            ControlResponse::SeatStatusBatch { results } if results.is_empty()
        ));
        let seats = supervisor.route_control(serde_json::json!({"op": "seat_status"}));
        assert!(matches!(
            seats,
            ControlResponse::Seats { ref seats } if seats.len() == 1 && seats[0].seat_id == 2
        ));

        let duplicate = supervisor.route_control(serde_json::json!({
            "op": "seat_remove",
            "seat_id": 1,
            "seat_generation": 1,
            "source": "device_authority",
            "discovery_instance": 11,
        }));
        assert!(matches!(
            duplicate,
            ControlResponse::Removed {
                acceptance: Some(ref acceptance),
                ref phase,
                ..
            } if acceptance == "duplicate" && phase == "retiring"
        ));
        let stale = supervisor.route_control(serde_json::json!({
            "op": "seat_remove",
            "seat_id": 1,
            "seat_generation": 1,
            "source": "device_authority",
            "discovery_instance": 12,
        }));
        assert!(matches!(
            stale,
            ControlResponse::Removed {
                acceptance: Some(ref acceptance),
                ..
            } if acceptance == "stale"
        ));
        let wrong_generation = supervisor.route_control(serde_json::json!({
            "op": "seat_remove",
            "seat_id": 1,
            "seat_generation": 2,
            "source": "device_authority",
        }));
        assert!(matches!(
            wrong_generation,
            ControlResponse::Err { error } if error == "unavailable"
        ));
        supervisor.stop();
    }

    #[test]
    fn same_name_readd_gets_new_generation_and_waits_for_old_obligations() {
        let dir = tempfile::tempdir().expect("tempdir");
        let uid = nix::unistd::Uid::effective().as_raw();
        let mut supervisor = SeatSupervisor::new(dir.path().join("public.sock"), uid);
        let (backend_a, _) = stub_backend();
        supervisor.add(start_unmanaged_runtime_with_proof(
            dir.path(),
            1,
            "seat-a",
            backend_a,
            None,
        ));
        let removed = supervisor.route_control(serde_json::json!({
            "op": "seat_remove",
            "seat_id": 1,
            "seat_generation": 1,
            "source": "device_authority",
            "discovery_instance": 5,
        }));
        assert!(matches!(
            removed,
            ControlResponse::Removed {
                acceptance: Some(ref acceptance),
                ..
            } if acceptance == "accepted"
        ));
        // The stub writer answers the runtime handoff with a matching stop
        // receipt; wait for it so the later reclaim assertion is deterministic.
        let engine_a = supervisor.seat(1).expect("seat a").engine();
        let limit = std::time::Instant::now() + Duration::from_secs(2);
        loop {
            let proven = engine_a
                .lock()
                .expect("seat a engine")
                .removal_record()
                .is_some_and(|record| record.closure.stop_scan_proven);
            if proven {
                break;
            }
            assert!(
                std::time::Instant::now() < limit,
                "the stub display writer receipt must prove stop-scan"
            );
            thread::sleep(Duration::from_millis(5));
        }

        let (backend_new, _) = stub_backend();
        let runtime =
            start_unmanaged_runtime_with_proof(dir.path(), 4, "seat-a", backend_new, None);
        let new_target = supervisor
            .admit_replacement(
                SeatTarget {
                    seat_id: 1,
                    seat_generation: 1,
                },
                runtime,
            )
            .expect("replacement admitted");
        assert_eq!(new_target.seat_id, 4);
        assert_eq!(new_target.seat_generation, 2);
        assert_eq!(
            supervisor.seat(4).expect("new seat").state(),
            SeatState::Quarantined
        );
        let old = supervisor.route_control(serde_json::json!({
            "op": "seat_status",
            "seat_id": 1,
            "seat_generation": 1,
        }));
        assert!(matches!(
            old,
            ControlResponse::Err { error } if error == "unavailable"
        ));
        let new_status = supervisor.route_control(serde_json::json!({
            "op": "seat_status",
            "seat_id": 4,
            "seat_generation": 2,
        }));
        assert!(matches!(
            new_status,
            ControlResponse::Seat {
                seat_id: 4,
                seat_generation: 2,
                ref state,
                ..
            } if state == "quarantined"
        ));

        let partial = supervisor.route_control(serde_json::json!({
            "op": "seat_removal_proof",
            "seat_id": 1,
            "seat_generation": 1,
            "input_route_closed": true,
            "challenge_closed": true,
            "old_frame_gate_closed": true,
        }));
        assert!(matches!(
            partial,
            ControlResponse::Removed { ref phase, .. } if phase == "retiring"
        ));
        assert!(!supervisor.verify_replacement(
            new_target,
            AuthorityRecoveryProof {
                device_verified: true,
                login_verified: true,
                presentation_verified: true,
            }
        ));
        assert_eq!(
            supervisor.seat(4).expect("new seat").state(),
            SeatState::Quarantined
        );

        let full = supervisor.route_control(serde_json::json!({
            "op": "seat_removal_proof",
            "seat_id": 1,
            "seat_generation": 1,
            "capture_egress_closed": true,
            "remote_egress_closed": true,
            "device_returned": true,
        }));
        assert!(matches!(
            full,
            ControlResponse::Removed { ref phase, .. } if phase == "reclaimed"
        ));
        assert!(!supervisor.verify_replacement(
            new_target,
            AuthorityRecoveryProof {
                device_verified: true,
                login_verified: true,
                presentation_verified: false,
            }
        ));
        assert_eq!(
            supervisor.seat(4).expect("new seat").state(),
            SeatState::Quarantined
        );
        assert!(supervisor.verify_replacement(
            new_target,
            AuthorityRecoveryProof {
                device_verified: true,
                login_verified: true,
                presentation_verified: true,
            }
        ));
        assert_eq!(
            supervisor.seat(4).expect("new seat").state(),
            SeatState::Checking
        );

        let (backend_b, _) = stub_backend();
        supervisor.add(start_unmanaged_runtime_with_proof(
            dir.path(),
            2,
            "seat-b",
            backend_b,
            None,
        ));
        assert_eq!(
            supervisor.seat(2).expect("seat b").state(),
            SeatState::Checking
        );
        supervisor.stop();
    }

    #[test]
    fn removal_quarantines_unproven_shared_card_siblings_without_removing_them() {
        let dir = tempfile::tempdir().expect("tempdir");
        let uid = nix::unistd::Uid::effective().as_raw();
        let mut supervisor = SeatSupervisor::new(dir.path().join("shared-card.sock"), uid);
        let (backend_a, _) = stub_backend();
        let (backend_b, _) = stub_backend();
        let (backend_c, _) = stub_backend();
        supervisor.add(start_unmanaged_runtime_with_card(
            dir.path(),
            1,
            "seat-a",
            backend_a,
            None,
            Some("gpu-shared"),
        ));
        supervisor.add(start_unmanaged_runtime_with_card(
            dir.path(),
            2,
            "seat-b",
            backend_b,
            None,
            Some("gpu-shared"),
        ));
        supervisor.add(start_unmanaged_runtime_with_card(
            dir.path(),
            3,
            "seat-c",
            backend_c,
            None,
            Some("gpu-other"),
        ));
        let removed = supervisor.route_control(serde_json::json!({
            "op": "seat_remove",
            "seat_id": 1,
            "seat_generation": 1,
            "source": "device_authority",
            "discovery_instance": 9,
        }));
        assert!(matches!(
            removed,
            ControlResponse::Removed {
                seat_id: 1,
                acceptance: Some(ref acceptance),
                ..
            } if acceptance == "accepted"
        ));
        let sibling = supervisor.route_control(serde_json::json!({
            "op": "seat_status",
            "seat_id": 2,
            "seat_generation": 1,
        }));
        assert!(
            matches!(
                sibling,
                ControlResponse::Seat {
                    seat_id: 2,
                    seat_generation: 1,
                    ref state,
                    ..
                } if state == "quarantined"
            ),
            "unproven shared-card sibling must be quarantined: {sibling:?}"
        );
        let independent = supervisor.route_control(serde_json::json!({
            "op": "seat_status",
            "seat_id": 3,
            "seat_generation": 1,
        }));
        assert!(
            matches!(
                independent,
                ControlResponse::Seat { seat_id: 3, ref state, .. }
                    if state == "checking"
            ),
            "an independent seat must keep working: {independent:?}"
        );
        let engine_b = supervisor.seat(2).expect("seat b").engine();
        let guard = engine_b.lock().expect("engine");
        assert!(guard.effects_sealed());
        assert_eq!(guard.system().state(), SeatState::Quarantined);
        assert!(guard.removal_record().is_none());
        assert!(guard.system().lifecycle().removal_phase().is_none());
        supervisor.stop();
    }

    #[test]
    fn removal_keeps_proven_same_card_sibling_working_and_isolates_unproven_ones() {
        let dir = tempfile::tempdir().expect("tempdir");
        let uid = nix::unistd::Uid::effective().as_raw();
        let mut supervisor = SeatSupervisor::new(dir.path().join("shared-card-proven.sock"), uid);
        let (backend_a, _) = stub_backend();
        let (backend_b, _) = stub_backend();
        let (backend_c, _) = stub_backend();
        let (backend_d, _) = stub_backend();
        let (backend_e, _) = stub_backend();
        supervisor.add(start_desktop_runtime_with_card(
            dir.path(),
            1,
            "seat-a",
            backend_a,
            None,
            Some("gpu-shared"),
        ));
        let proof_b = Arc::new(VtProof::new(true));
        supervisor.add(start_desktop_runtime_with_card(
            dir.path(),
            2,
            "seat-b",
            backend_b,
            Some(proof_b.clone()),
            Some("gpu-shared"),
        ));
        supervisor.add(start_desktop_runtime_with_card(
            dir.path(),
            3,
            "seat-c",
            backend_c,
            None,
            Some("gpu-shared"),
        ));
        supervisor.add(start_desktop_runtime_with_card(
            dir.path(),
            4,
            "seat-d",
            backend_d,
            None,
            Some("gpu-other"),
        ));
        let proof_e = Arc::new(VtProof::new(true));
        supervisor.add(start_desktop_runtime_with_card(
            dir.path(),
            5,
            "seat-e",
            backend_e,
            Some(proof_e.clone()),
            Some("gpu-shared"),
        ));
        for id in [1, 2, 3, 4] {
            enter_desktop(supervisor.seat(id).expect("seat"));
        }
        let e = supervisor.seat(5).expect("seat e");
        e.poll_once();
        assert_eq!(e.state(), SeatState::Greeter);
        let challenge_e = e
            .engine()
            .lock()
            .expect("engine")
            .system()
            .trusted_challenge();
        assert!(challenge_e.is_some());

        let removed = supervisor.route_control(serde_json::json!({
            "op": "seat_remove",
            "seat_id": 1,
            "seat_generation": 1,
            "source": "device_authority",
            "discovery_instance": 9,
        }));
        assert!(
            matches!(
                removed,
                ControlResponse::Removed {
                    seat_id: 1,
                    acceptance: Some(ref acceptance),
                    ..
                } if acceptance == "accepted"
            ),
            "removal must be accepted: {removed:?}"
        );
        let seat_status = |seat_id: u64| {
            supervisor.route_control(serde_json::json!({
                "op": "seat_status",
                "seat_id": seat_id,
                "seat_generation": 1,
            }))
        };

        // Proven same-card sibling keeps its real scan surface and input.
        assert!(
            matches!(
                seat_status(2),
                ControlResponse::Seat {
                    seat_id: 2,
                    ref state,
                    ..
                } if state == "desktop"
            ),
            "proven same-card sibling must keep its desktop surface"
        );
        let engine_b = supervisor.seat(2).expect("seat b").engine();
        {
            let mut guard = engine_b.lock().expect("engine");
            assert_eq!(guard.system().state(), SeatState::Desktop);
            assert!(!guard.effects_sealed());
            assert!(!guard.system().is_normal_input_sealed());
            assert!(guard.has_active_producer());
            assert!(!guard.is_output_quarantined(1));
            assert!(guard.removal_record().is_none());
            assert!(guard.system().lifecycle().removal_phase().is_none());
            assert!(guard.login_is_authorized(1, 1));
            assert_eq!(guard.login_count(), 1);
            assert_eq!(
                guard.route_device_event(2, &DeviceEvent::Added { device_id: 77 }),
                None
            );
            match guard.route_device_event(
                2,
                &DeviceEvent::Input {
                    device_id: 77,
                    kind: InputKind::Keyboard,
                    payload: None,
                },
            ) {
                Some(RouteDecision::Routed(_)) => {}
                other => panic!("proven same-card sibling must keep receiving input: {other:?}"),
            }
        }
        assert!(proof_b.is_valid());
        assert!(!supervisor.seat(2).expect("seat b").is_quarantined());

        // Unproven same-card sibling is isolated with the removed Seat.
        assert!(
            matches!(
                seat_status(3),
                ControlResponse::Seat {
                    seat_id: 3,
                    ref state,
                    ..
                } if state == "quarantined"
            ),
            "unproven same-card sibling must be isolated"
        );
        let engine_c = supervisor.seat(3).expect("seat c").engine();
        {
            let mut guard = engine_c.lock().expect("engine");
            assert!(guard.effects_sealed());
            assert_eq!(guard.system().state(), SeatState::Quarantined);
            assert!(guard.is_output_quarantined(1));
            assert!(guard.removal_record().is_none());
            assert!(guard.system().lifecycle().removal_phase().is_none());
            assert_eq!(guard.login_count(), 1);
            assert!(matches!(
                guard.route_device_event(
                    3,
                    &DeviceEvent::Input {
                        device_id: 77,
                        kind: InputKind::Keyboard,
                        payload: None,
                    },
                ),
                Some(RouteDecision::Dropped(_))
            ));
        }
        assert!(supervisor.seat(3).expect("seat c").is_quarantined());

        // Another card is untouched.
        assert!(matches!(
            seat_status(4),
            ControlResponse::Seat {
                seat_id: 4,
                ref state,
                ..
            } if state == "desktop"
        ));
        let engine_d = supervisor.seat(4).expect("seat d").engine();
        {
            let guard = engine_d.lock().expect("engine");
            assert_eq!(guard.system().state(), SeatState::Desktop);
            assert!(!guard.effects_sealed());
            assert!(!guard.is_output_quarantined(1));
            assert!(guard.removal_record().is_none());
        }

        // Proven same-card greeter keeps its bound challenge.
        assert!(
            matches!(
                seat_status(5),
                ControlResponse::Seat {
                    seat_id: 5,
                    ref state,
                    ..
                } if state == "greeter"
            ),
            "proven same-card greeter must keep its challenge"
        );
        let engine_e = supervisor.seat(5).expect("seat e").engine();
        {
            let guard = engine_e.lock().expect("engine");
            assert_eq!(guard.system().state(), SeatState::Greeter);
            assert!(!guard.effects_sealed());
            assert_eq!(guard.system().trusted_challenge(), challenge_e);
            assert!(guard.removal_record().is_none());
        }
        assert!(proof_e.is_valid());
        assert!(!supervisor.seat(5).expect("seat e").is_quarantined());

        // The removed Seat itself is unavailable and keeps its own record.
        assert!(matches!(
            seat_status(1),
            ControlResponse::Err { ref error } if error == "unavailable"
        ));
        assert!(supervisor
            .seat(1)
            .expect("seat a")
            .engine()
            .lock()
            .expect("engine")
            .removal_record()
            .is_some());
        supervisor.stop();
    }

    #[test]
    fn removal_isolates_same_card_sibling_with_revoked_independence_proof() {
        let dir = tempfile::tempdir().expect("tempdir");
        let uid = nix::unistd::Uid::effective().as_raw();
        let mut supervisor = SeatSupervisor::new(dir.path().join("shared-card-revoked.sock"), uid);
        let (backend_a, _) = stub_backend();
        let (backend_b, _) = stub_backend();
        supervisor.add(start_desktop_runtime_with_card(
            dir.path(),
            1,
            "seat-a",
            backend_a,
            None,
            Some("gpu-shared"),
        ));
        let proof_b = Arc::new(VtProof::new(true));
        supervisor.add(start_desktop_runtime_with_card(
            dir.path(),
            2,
            "seat-b",
            backend_b,
            Some(proof_b.clone()),
            Some("gpu-shared"),
        ));
        for id in [1, 2] {
            enter_desktop(supervisor.seat(id).expect("seat"));
        }
        proof_b.revoke();
        assert!(!proof_b.is_valid());
        let removed = supervisor.route_control(serde_json::json!({
            "op": "seat_remove",
            "seat_id": 1,
            "seat_generation": 1,
            "source": "device_authority",
            "discovery_instance": 9,
        }));
        assert!(matches!(
            removed,
            ControlResponse::Removed {
                seat_id: 1,
                acceptance: Some(ref acceptance),
                ..
            } if acceptance == "accepted"
        ));
        let sibling = supervisor.route_control(serde_json::json!({
            "op": "seat_status",
            "seat_id": 2,
            "seat_generation": 1,
        }));
        assert!(
            matches!(
                sibling,
                ControlResponse::Seat {
                    seat_id: 2,
                    ref state,
                    ..
                } if state == "quarantined"
            ),
            "a revoked independence proof must not protect the sibling: {sibling:?}"
        );
        let engine_b = supervisor.seat(2).expect("seat b").engine();
        let guard = engine_b.lock().expect("engine");
        assert_eq!(guard.system().state(), SeatState::Quarantined);
        assert!(guard.effects_sealed());
        assert!(guard.removal_record().is_none());
        assert!(guard.system().lifecycle().removal_phase().is_none());
        drop(guard);
        supervisor.stop();
    }

    /// C-89/TC-252: unproven same-card siblings are sealed before the removal
    /// is accepted. A sibling request already in flight holds its own Engine
    /// lock first, so the removal waits for it to drain; until then the target
    /// is still a live `checking` Seat with unsealed effects, never a Seat that
    /// was removed while its sibling could still commit work.
    #[test]
    fn removal_seals_unproven_shared_card_siblings_before_accepting() {
        let dir = tempfile::tempdir().expect("tempdir");
        let uid = nix::unistd::Uid::effective().as_raw();
        let mut supervisor = SeatSupervisor::new(dir.path().join("shared-card-race.sock"), uid);
        let (backend_a, _) = stub_backend();
        let (backend_b, _) = stub_backend();
        supervisor.add(start_unmanaged_runtime_with_card(
            dir.path(),
            1,
            "seat-a",
            backend_a,
            None,
            Some("gpu-shared"),
        ));
        supervisor.add(start_unmanaged_runtime_with_card(
            dir.path(),
            2,
            "seat-b",
            backend_b,
            None,
            Some("gpu-shared"),
        ));
        let seats = supervisor.routes.clone();
        let engine_a = supervisor.seat(1).expect("seat a").engine();
        let engine_b = supervisor.seat(2).expect("seat b").engine();
        let held = engine_b.lock().expect("sibling engine lock");
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let worker = {
            let seats = seats.clone();
            std::thread::spawn(move || {
                let response = route_value(
                    &seats,
                    serde_json::json!({
                        "op": "seat_remove",
                        "seat_id": 1,
                        "seat_generation": 1,
                        "source": "device_authority",
                        "discovery_instance": 9,
                    }),
                    crate::domain::self_peer(),
                );
                let _ = done_tx.send(response);
            })
        };
        std::thread::sleep(Duration::from_millis(250));
        assert!(
            done_rx.try_recv().is_err(),
            "the removal must wait for the in-flight sibling request"
        );
        {
            let guard = engine_a.lock().expect("engine a");
            assert!(
                guard.removal_record().is_none(),
                "acceptance must not happen before the sibling is sealed"
            );
            assert!(!guard.effects_sealed());
        }
        let status = supervisor.route_control(serde_json::json!({
            "op": "seat_status",
            "seat_id": 1,
            "seat_generation": 1,
        }));
        assert!(
            matches!(
                &status,
                ControlResponse::Seat { seat_id: 1, state, .. } if state == "checking"
            ),
            "the target stays a live Seat while the sibling drains: {status:?}"
        );
        drop(held);
        let response = done_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("removal response");
        worker.join().expect("worker");
        assert!(
            matches!(
                &response,
                ControlResponse::Removed {
                    seat_id: 1,
                    acceptance: Some(acceptance),
                    phase,
                    ..
                } if acceptance == "accepted" && phase == "retiring"
            ),
            "removal is accepted only after the sibling seal: {response:?}"
        );
        {
            let guard = engine_b.lock().expect("engine b");
            assert_eq!(guard.system().state(), SeatState::Quarantined);
            assert!(guard.effects_sealed());
            assert!(guard.removal_record().is_none());
        }
        {
            let guard = engine_a.lock().expect("engine a");
            assert_eq!(guard.system().state(), SeatState::Retiring);
            assert!(guard.effects_sealed());
            assert_eq!(
                guard.removal_record().map(|record| record.phase),
                Some(RemovalPhase::Retiring)
            );
        }
        let removed_status = supervisor.route_control(serde_json::json!({
            "op": "seat_status",
            "seat_id": 1,
            "seat_generation": 1,
        }));
        assert!(matches!(
            removed_status,
            ControlResponse::Err { ref error } if error == "unavailable"
        ));
        supervisor.stop();
    }

    /// C-87-R3/TC-250: the supervisor advances the removal safety budget on
    /// its own, so a Retiring Seat with no closure proof at all quarantines at
    /// 500 ms instead of staying Retiring indefinitely.
    #[test]
    fn supervisor_quarantines_retiring_seat_when_no_proof_arrives() {
        let dir = tempfile::tempdir().expect("tempdir");
        let uid = nix::unistd::Uid::effective().as_raw();
        let mut supervisor = SeatSupervisor::new(dir.path().join("removal-timeout.sock"), uid);
        supervisor.add(start_unmanaged_runtime_with_card(
            dir.path(),
            1,
            "seat-a",
            unprovable_stop_backend(),
            None,
            None,
        ));
        supervisor.start_public_control().expect("public control");
        let removed = supervisor.route_control(serde_json::json!({
            "op": "seat_remove",
            "seat_id": 1,
            "seat_generation": 1,
            "source": "device_authority",
            "discovery_instance": 9,
        }));
        assert!(
            matches!(
                &removed,
                ControlResponse::Removed { seat_id: 1, phase, .. } if phase == "retiring"
            ),
            "acceptance starts in retiring: {removed:?}"
        );
        let engine = supervisor.seat(1).expect("seat a").engine();
        let limit = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            let phase = engine
                .lock()
                .expect("engine")
                .removal_record()
                .map(|record| record.phase);
            if phase == Some(RemovalPhase::Quarantined) {
                break;
            }
            assert!(
                std::time::Instant::now() < limit,
                "without any closure proof the 500 ms budget must quarantine: {phase:?}"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        let guard = engine.lock().expect("engine");
        assert_eq!(guard.system().state(), SeatState::Quarantined);
        assert!(guard.effects_sealed());
        assert_eq!(
            guard.system().lifecycle().removal_phase(),
            Some(RemovalPhase::Quarantined)
        );
        drop(guard);
        supervisor.stop();
    }

    /// C-87-R4/TC-250: accepting a removal quarantines the Seat's own
    /// RenderPlane outputs before the response, so the removed surface cannot
    /// keep scanning out.
    #[test]
    fn removal_acceptance_quarantines_the_seat_render_plane() {
        let dir = tempfile::tempdir().expect("tempdir");
        let uid = nix::unistd::Uid::effective().as_raw();
        let (_node, provider, _mode) = managed_worker_fixture(dir.path());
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
            None,
            Some("card0".to_string()),
            Some(crate::domain::self_binding()),
            None,
            provider,
        )
        .expect("managed seat runtime");
        let plane = runtime.render_plane().expect("managed render plane");
        let outputs = plane.lock().expect("render plane").outputs();
        assert!(!outputs.is_empty());
        for output in &outputs {
            assert!(
                !plane
                    .lock()
                    .expect("render plane")
                    .is_output_quarantined(*output),
                "the output starts unquarantined"
            );
        }
        let mut supervisor = SeatSupervisor::new(dir.path().join("removal-plane.sock"), uid);
        supervisor.add(runtime);
        let removed = supervisor.route_control(serde_json::json!({
            "op": "seat_remove",
            "seat_id": 1,
            "seat_generation": 1,
            "source": "device_authority",
            "discovery_instance": 9,
        }));
        assert!(
            matches!(
                &removed,
                ControlResponse::Removed { seat_id: 1, acceptance: Some(acceptance), .. }
                    if acceptance == "accepted"
            ),
            "removal is accepted: {removed:?}"
        );
        let plane = plane.lock().expect("render plane");
        for output in &outputs {
            assert!(
                plane.is_output_quarantined(*output),
                "removal acceptance must quarantine RenderPlane output {output}"
            );
        }
        assert_eq!(plane.outputs(), outputs);
        drop(plane);
        let engine = supervisor.seat(1).expect("seat").engine();
        let guard = engine.lock().expect("engine");
        assert!(guard.effects_sealed());
        assert_eq!(guard.system().state(), SeatState::Retiring);
        drop(guard);
        supervisor.stop();
    }

    fn manual_seat(
        dir: &std::path::Path,
        seat_id: u64,
        clock: Arc<seatloom_core::ManualClock>,
        backend: Box<dyn PresentationBackend>,
        device_card: Option<&str>,
    ) -> (Arc<Mutex<Engine>>, Arc<DaemonHandle>, Arc<SeatFlags>) {
        let seat = SeatConfig {
            seat_id,
            outputs: vec![OutputConfig::standard("primary", 640, 480)],
        };
        let engine = Engine::new(
            EngineConfig::new(seat.clone()),
            clock,
            Arc::new(seatloom_core::StaticProcessVerifier::new()),
            seatloom_core::CredentialSigner::new([7u8; 32], 1),
            backend,
        )
        .expect("seat engine");
        let handle = Arc::new(
            server::start_with_engine_producer_only(
                DaemonConfig {
                    producer_socket: dir.join(format!("seat-{seat_id}-producer.sock")),
                    control_socket: dir.join(format!("seat-{seat_id}-control.sock")),
                    seat,
                    authority_uid: nix::unistd::Uid::effective().as_raw(),
                    trusted_supervisor: None,
                },
                engine,
                false,
                None,
                None,
                None,
            )
            .expect("seat daemon"),
        );
        let flags = Arc::new(SeatFlags {
            quarantined: AtomicBool::new(false),
            removed: AtomicBool::new(false),
            watching_removal: AtomicBool::new(false),
            vt_proof: None,
            gate: None,
            device_card: device_card.map(str::to_string),
            seat_name: format!("seat-{seat_id}"),
            state: OnceLock::new(),
        });
        (handle.engine(), handle, flags)
    }

    /// C-87-R3: an unrelated Seat holding its Engine lock must not delay the
    /// 500 ms boundary of an accepted removal elsewhere; 499 ms stays
    /// retiring and 500 ms quarantines.
    #[test]
    fn removal_watchdog_quarantines_at_five_hundred_ms_while_an_unrelated_seat_holds_its_lock() {
        let dir = tempfile::tempdir().expect("tempdir");
        let clock_a = Arc::new(seatloom_core::ManualClock::new(1));
        let clock_b = Arc::new(seatloom_core::ManualClock::new(1));
        let (engine_a, handle_a, flags_a) = manual_seat(
            dir.path(),
            1,
            clock_a.clone(),
            Box::new(HeadlessBackend::new(clock_a)),
            Some("gpu-other"),
        );
        let (engine_b, handle_b, flags_b) = manual_seat(
            dir.path(),
            2,
            clock_b.clone(),
            Box::new(UnprovableStopBackend {
                inner: HeadlessBackend::new(clock_b.clone()),
            }),
            Some("gpu-shared"),
        );
        let mut route_map = std::collections::BTreeMap::new();
        route_map.insert(1, (engine_a.clone(), handle_a.clone(), flags_a));
        route_map.insert(2, (engine_b.clone(), handle_b.clone(), flags_b));
        let seats: SeatRoutes = Arc::new(Mutex::new(route_map));
        let held = engine_a.lock().expect("seat a engine lock");
        let removed = route_value(
            &seats,
            serde_json::json!({
                "op": "seat_remove",
                "seat_id": 2,
                "seat_generation": 1,
                "source": "device_authority",
                "discovery_instance": 9,
            }),
            crate::domain::self_peer(),
        );
        assert!(
            matches!(
                &removed,
                ControlResponse::Removed {
                    seat_id: 2,
                    acceptance: Some(acceptance),
                    phase,
                    ..
                } if acceptance == "accepted" && phase == "retiring"
            ),
            "removal is accepted while the other seat holds its lock: {removed:?}"
        );
        clock_b.advance(seatloom_core::REMOVAL_SAFETY_BUDGET_NS - 1);
        thread::sleep(Duration::from_millis(80));
        {
            let guard = engine_b.lock().expect("seat b engine");
            assert_eq!(
                guard.removal_record().map(|record| record.phase),
                Some(RemovalPhase::Retiring),
                "499 ms stays retiring although seat a holds its lock"
            );
            assert_eq!(guard.system().state(), SeatState::Retiring);
        }
        clock_b.advance(1);
        let limit = std::time::Instant::now() + Duration::from_secs(2);
        loop {
            let phase = engine_b
                .lock()
                .expect("seat b engine")
                .removal_record()
                .map(|record| record.phase);
            if phase == Some(RemovalPhase::Quarantined) {
                break;
            }
            assert!(
                std::time::Instant::now() < limit,
                "500 ms must quarantine although seat a still holds its lock: {phase:?}"
            );
            thread::sleep(Duration::from_millis(5));
        }
        {
            let guard = engine_b.lock().expect("seat b engine");
            assert_eq!(guard.system().state(), SeatState::Quarantined);
            assert!(guard.effects_sealed());
        }
        drop(held);
        handle_a.stop();
        handle_b.stop();
    }

    /// C-89: a same-card sibling whose independence proof lapses while the
    /// acceptance is waiting for its Engine lock is sealed before removal is
    /// accepted instead of riding an earlier exemption.
    #[test]
    fn removal_seals_same_card_sibling_whose_proof_lapses_before_acceptance() {
        let dir = tempfile::tempdir().expect("tempdir");
        let uid = nix::unistd::Uid::effective().as_raw();
        let mut supervisor = SeatSupervisor::new(dir.path().join("shared-card-lapse.sock"), uid);
        let (backend_a, _) = stub_backend();
        let (backend_b, _) = stub_backend();
        supervisor.add(start_desktop_runtime_with_card(
            dir.path(),
            1,
            "seat-a",
            backend_a,
            None,
            Some("gpu-shared"),
        ));
        let proof_b = Arc::new(VtProof::new(true));
        supervisor.add(start_desktop_runtime_with_card(
            dir.path(),
            2,
            "seat-b",
            backend_b,
            Some(proof_b.clone()),
            Some("gpu-shared"),
        ));
        for id in [1, 2] {
            enter_desktop(supervisor.seat(id).expect("seat"));
        }
        let seats = supervisor.routes.clone();
        let engine_b = supervisor.seat(2).expect("seat b").engine();
        let held = engine_b.lock().expect("sibling engine lock");
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let worker = {
            let seats = seats.clone();
            std::thread::spawn(move || {
                let response = route_value(
                    &seats,
                    serde_json::json!({
                        "op": "seat_remove",
                        "seat_id": 1,
                        "seat_generation": 1,
                        "source": "device_authority",
                        "discovery_instance": 9,
                    }),
                    crate::domain::self_peer(),
                );
                let _ = done_tx.send(response);
            })
        };
        thread::sleep(Duration::from_millis(150));
        assert!(done_rx.try_recv().is_err());
        proof_b.revoke();
        assert!(!proof_b.is_valid());
        drop(held);
        let response = done_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("removal response");
        worker.join().expect("worker");
        assert!(
            matches!(
                &response,
                ControlResponse::Removed {
                    seat_id: 1,
                    acceptance: Some(acceptance),
                    phase,
                    ..
                } if acceptance == "accepted" && phase == "retiring"
            ),
            "removal is accepted after the lapsed sibling is sealed: {response:?}"
        );
        {
            let guard = engine_b.lock().expect("seat b engine");
            assert_eq!(
                guard.system().state(),
                SeatState::Quarantined,
                "the sibling whose proof lapsed before acceptance must be sealed"
            );
            assert!(guard.effects_sealed());
            assert!(guard.removal_record().is_none());
            assert!(guard.system().lifecycle().removal_phase().is_none());
            assert_eq!(guard.login_count(), 1);
        }
        let engine_a = supervisor.seat(1).expect("seat a").engine();
        let guard = engine_a.lock().expect("seat a engine");
        assert_eq!(guard.system().state(), SeatState::Retiring);
        assert!(guard.effects_sealed());
        assert_eq!(
            guard.removal_record().map(|record| record.phase),
            Some(RemovalPhase::Retiring)
        );
        drop(guard);
        supervisor.stop();
    }

    /// C-89: the same barrier without the proof lapsing keeps the proven
    /// same-card sibling's desktop surface, input and login untouched.
    #[test]
    fn removal_keeps_same_card_sibling_when_proof_is_held_through_acceptance() {
        let dir = tempfile::tempdir().expect("tempdir");
        let uid = nix::unistd::Uid::effective().as_raw();
        let mut supervisor = SeatSupervisor::new(dir.path().join("shared-card-held.sock"), uid);
        let (backend_a, _) = stub_backend();
        let (backend_b, _) = stub_backend();
        supervisor.add(start_desktop_runtime_with_card(
            dir.path(),
            1,
            "seat-a",
            backend_a,
            None,
            Some("gpu-shared"),
        ));
        let proof_b = Arc::new(VtProof::new(true));
        supervisor.add(start_desktop_runtime_with_card(
            dir.path(),
            2,
            "seat-b",
            backend_b,
            Some(proof_b.clone()),
            Some("gpu-shared"),
        ));
        for id in [1, 2] {
            enter_desktop(supervisor.seat(id).expect("seat"));
        }
        let seats = supervisor.routes.clone();
        let engine_b = supervisor.seat(2).expect("seat b").engine();
        let held = engine_b.lock().expect("sibling engine lock");
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let worker = {
            let seats = seats.clone();
            std::thread::spawn(move || {
                let response = route_value(
                    &seats,
                    serde_json::json!({
                        "op": "seat_remove",
                        "seat_id": 1,
                        "seat_generation": 1,
                        "source": "device_authority",
                        "discovery_instance": 9,
                    }),
                    crate::domain::self_peer(),
                );
                let _ = done_tx.send(response);
            })
        };
        thread::sleep(Duration::from_millis(150));
        assert!(done_rx.try_recv().is_err());
        drop(held);
        let response = done_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("removal response");
        worker.join().expect("worker");
        assert!(
            matches!(
                &response,
                ControlResponse::Removed {
                    seat_id: 1,
                    acceptance: Some(acceptance),
                    ..
                } if acceptance == "accepted"
            ),
            "removal is accepted: {response:?}"
        );
        let mut guard = engine_b.lock().expect("seat b engine");
        assert_eq!(guard.system().state(), SeatState::Desktop);
        assert!(!guard.effects_sealed());
        assert!(!guard.system().is_normal_input_sealed());
        assert!(guard.has_active_producer());
        assert!(!guard.is_output_quarantined(1));
        assert!(guard.removal_record().is_none());
        assert!(guard.system().lifecycle().removal_phase().is_none());
        assert!(guard.login_is_authorized(1, 1));
        assert_eq!(guard.login_count(), 1);
        assert_eq!(
            guard.route_device_event(2, &DeviceEvent::Added { device_id: 77 }),
            None
        );
        assert!(matches!(
            guard.route_device_event(
                2,
                &DeviceEvent::Input {
                    device_id: 77,
                    kind: InputKind::Keyboard,
                    payload: None,
                },
            ),
            Some(RouteDecision::Routed(_))
        ));
        drop(guard);
        assert!(proof_b.is_valid());
        assert!(!supervisor.seat(2).expect("seat b").is_quarantined());
        supervisor.stop();
    }

    /// C-87-R1 step 3: acceptance returns without waiting for the display
    /// writer, then the handoff asks that writer to stop scanout; its real
    /// stop evidence becomes the closure proof and keeps the Seat retiring.
    #[test]
    fn removal_handoff_stops_scanout_on_the_real_writer_and_keeps_retiring_when_proven() {
        let dir = tempfile::tempdir().expect("tempdir");
        let uid = nix::unistd::Uid::effective().as_raw();
        let gate = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        let stops = Arc::new(Mutex::new(Vec::new()));
        let backend = Box::new(RecordingStopBackend {
            inner: HeadlessBackend::new(Arc::new(SeatClock)),
            stops: stops.clone(),
            gate: Some(gate.clone()),
            behavior: StopScanoutBehavior::Proven,
        });
        let mut supervisor =
            SeatSupervisor::new(dir.path().join("removal-handoff-proven.sock"), uid);
        supervisor.add(start_unmanaged_runtime_with_card(
            dir.path(),
            1,
            "seat-a",
            backend,
            None,
            None,
        ));
        let engine = supervisor.seat(1).expect("seat a").engine();
        let generation = engine
            .lock()
            .expect("seat a engine")
            .output_generation(1)
            .expect("output generation");
        let removed = supervisor.route_control(serde_json::json!({
            "op": "seat_remove",
            "seat_id": 1,
            "seat_generation": 1,
            "source": "device_authority",
            "discovery_instance": 9,
        }));
        assert!(
            matches!(
                &removed,
                ControlResponse::Removed { seat_id: 1, phase, .. } if phase == "retiring"
            ),
            "acceptance returns without waiting for the blocked writer: {removed:?}"
        );
        let limit = std::time::Instant::now() + Duration::from_secs(2);
        loop {
            let recorded = stops.lock().expect("stop calls").clone();
            if recorded.contains(&(1, generation)) {
                break;
            }
            assert!(
                std::time::Instant::now() < limit,
                "the handoff must ask the real writer to stop scanout: {recorded:?}"
            );
            thread::sleep(Duration::from_millis(5));
        }
        {
            let (lock, ready) = &*gate;
            *lock.lock().expect("stop gate") = true;
            ready.notify_all();
        }
        let limit = std::time::Instant::now() + Duration::from_secs(2);
        loop {
            let proven = engine
                .lock()
                .expect("seat a engine")
                .removal_record()
                .is_some_and(|record| record.closure.stop_scan_proven);
            if proven {
                break;
            }
            assert!(
                std::time::Instant::now() < limit,
                "the writer's returned evidence must become the stop-scan proof"
            );
            thread::sleep(Duration::from_millis(5));
        }
        thread::sleep(Duration::from_millis(600));
        let guard = engine.lock().expect("seat a engine");
        assert_eq!(
            guard.removal_record().map(|record| record.phase),
            Some(RemovalPhase::Retiring)
        );
        assert_eq!(guard.system().state(), SeatState::Retiring);
        assert!(guard.effects_sealed());
        drop(guard);
        supervisor.stop();
    }

    /// C-87-R1 step 3 / C-87-R3: a writer that returns active-CRTC or no
    /// support leaves the removal without proof, so the deadline quarantines
    /// the Seat and keeps its old accounting.
    #[test]
    fn removal_handoff_keeps_quarantine_and_old_accounting_when_stop_is_not_proven() {
        let dir = tempfile::tempdir().expect("tempdir");
        let uid = nix::unistd::Uid::effective().as_raw();
        for (index, behavior) in [
            StopScanoutBehavior::StillActive,
            StopScanoutBehavior::Unsupported,
        ]
        .into_iter()
        .enumerate()
        {
            let stops = Arc::new(Mutex::new(Vec::new()));
            let backend = Box::new(RecordingStopBackend {
                inner: HeadlessBackend::new(Arc::new(SeatClock)),
                stops: stops.clone(),
                gate: None,
                behavior,
            });
            let mut supervisor = SeatSupervisor::new(
                dir.path()
                    .join(format!("removal-handoff-unproven-{index}.sock")),
                uid,
            );
            supervisor.add(start_unmanaged_runtime_with_card(
                dir.path(),
                1,
                "seat-a",
                backend,
                None,
                None,
            ));
            let engine = supervisor.seat(1).expect("seat a").engine();
            let generation = engine
                .lock()
                .expect("seat a engine")
                .output_generation(1)
                .expect("output generation");
            let removed = supervisor.route_control(serde_json::json!({
                "op": "seat_remove",
                "seat_id": 1,
                "seat_generation": 1,
                "source": "device_authority",
                "discovery_instance": 9,
            }));
            assert!(
                matches!(
                    &removed,
                    ControlResponse::Removed { seat_id: 1, phase, .. } if phase == "retiring"
                ),
                "acceptance returns without waiting for hardware: {removed:?}"
            );
            let limit = std::time::Instant::now() + Duration::from_secs(2);
            loop {
                let recorded = stops.lock().expect("stop calls").clone();
                if recorded.contains(&(1, generation)) {
                    break;
                }
                assert!(
                    std::time::Instant::now() < limit,
                    "the handoff must still ask the real writer to stop scanout: {recorded:?}"
                );
                thread::sleep(Duration::from_millis(5));
            }
            let limit = std::time::Instant::now() + Duration::from_secs(4);
            loop {
                let phase = engine
                    .lock()
                    .expect("seat a engine")
                    .removal_record()
                    .map(|record| record.phase);
                if phase == Some(RemovalPhase::Quarantined) {
                    break;
                }
                assert!(
                    std::time::Instant::now() < limit,
                    "unproven stop must quarantine at the deadline: {phase:?}"
                );
                thread::sleep(Duration::from_millis(10));
            }
            let guard = engine.lock().expect("seat a engine");
            let record = guard.removal_record().expect("removal record");
            assert!(!record.closure.stop_scan_proven);
            assert!(!record.settled());
            assert!(record.constrains_resources());
            assert_eq!(guard.system().state(), SeatState::Quarantined);
            assert!(guard.effects_sealed());
            drop(guard);
            supervisor.stop();
        }
    }

    /// C-87-R1 step 3: a control request cannot assert stop-scan proof; only
    /// the display writer's receipt can, so a caller claim leaves the removal
    /// unproven and quarantined at the deadline instead of reclaimed.
    #[test]
    fn removal_proof_request_cannot_claim_stop_scan_proven_without_writer_receipt() {
        let dir = tempfile::tempdir().expect("tempdir");
        let uid = nix::unistd::Uid::effective().as_raw();
        let mut supervisor = SeatSupervisor::new(dir.path().join("removal-proof-claim.sock"), uid);
        supervisor.add(start_unmanaged_runtime_with_card(
            dir.path(),
            1,
            "seat-a",
            unprovable_stop_backend(),
            None,
            None,
        ));
        let engine = supervisor.seat(1).expect("seat a").engine();
        let removed = supervisor.route_control(serde_json::json!({
            "op": "seat_remove",
            "seat_id": 1,
            "seat_generation": 1,
            "source": "device_authority",
            "discovery_instance": 9,
        }));
        assert!(
            matches!(&removed, ControlResponse::Removed { phase, .. } if phase == "retiring"),
            "acceptance starts in retiring: {removed:?}"
        );
        let claimed = supervisor.route_control(serde_json::json!({
            "op": "seat_removal_proof",
            "seat_id": 1,
            "seat_generation": 1,
            "input_route_closed": true,
            "challenge_closed": true,
            "old_frame_gate_closed": true,
            "capture_egress_closed": true,
            "remote_egress_closed": true,
            "stop_scan_proven": true,
            "device_returned": true,
            "read_tickets_isolated": true,
        }));
        assert!(
            matches!(&claimed, ControlResponse::Removed { phase, .. } if phase == "retiring"),
            "a caller-claimed stop-scan proof must not reclaim the removal: {claimed:?}"
        );
        {
            let guard = engine.lock().expect("seat a engine");
            let record = guard.removal_record().expect("removal record");
            assert!(
                !record.closure.stop_scan_proven,
                "stop-scan proof requires a real writer receipt"
            );
            assert!(!record.settled());
            assert_eq!(record.phase, RemovalPhase::Retiring);
            assert!(record.constrains_resources());
        }
        let limit = std::time::Instant::now() + Duration::from_secs(4);
        loop {
            let phase = engine
                .lock()
                .expect("seat a engine")
                .removal_record()
                .map(|record| record.phase);
            if phase == Some(RemovalPhase::Quarantined) {
                break;
            }
            assert!(
                std::time::Instant::now() < limit,
                "unproven removal must quarantine at the deadline: {phase:?}"
            );
            thread::sleep(Duration::from_millis(10));
        }
        {
            let guard = engine.lock().expect("seat a engine");
            let record = guard.removal_record().expect("removal record");
            assert!(!record.closure.stop_scan_proven);
            assert!(!record.settled());
            assert_eq!(guard.system().state(), SeatState::Quarantined);
            assert!(guard.effects_sealed());
        }
        drop(engine);
        supervisor.stop();
    }

    /// C-87-R1 step 3: a control request cannot assert a safe replacement
    /// either; without a runtime writer/plane receipt the removal stays
    /// unproven and quarantines at the deadline instead of being reclaimed.
    #[test]
    fn removal_proof_request_cannot_claim_safe_replacement_without_runtime_receipt() {
        let dir = tempfile::tempdir().expect("tempdir");
        let uid = nix::unistd::Uid::effective().as_raw();
        let mut supervisor = SeatSupervisor::new(dir.path().join("removal-claim-safe.sock"), uid);
        supervisor.add(start_unmanaged_runtime_with_card(
            dir.path(),
            1,
            "seat-a",
            unprovable_stop_backend(),
            None,
            None,
        ));
        let engine = supervisor.seat(1).expect("seat a").engine();
        let removed = supervisor.route_control(serde_json::json!({
            "op": "seat_remove",
            "seat_id": 1,
            "seat_generation": 1,
            "source": "device_authority",
            "discovery_instance": 9,
        }));
        assert!(
            matches!(&removed, ControlResponse::Removed { phase, .. } if phase == "retiring"),
            "acceptance starts in retiring: {removed:?}"
        );
        let claimed = supervisor.route_control(serde_json::json!({
            "op": "seat_removal_proof",
            "seat_id": 1,
            "seat_generation": 1,
            "input_route_closed": true,
            "challenge_closed": true,
            "old_frame_gate_closed": true,
            "capture_egress_closed": true,
            "remote_egress_closed": true,
            "safe_replacement": true,
            "device_returned": true,
            "read_tickets_isolated": true,
        }));
        assert!(
            matches!(&claimed, ControlResponse::Removed { phase, .. } if phase == "retiring"),
            "a caller-claimed safe replacement must not reclaim the removal: {claimed:?}"
        );
        {
            let guard = engine.lock().expect("seat a engine");
            let record = guard.removal_record().expect("removal record");
            assert!(
                !record.closure.safe_replacement,
                "safe replacement requires a runtime writer/plane receipt"
            );
            assert!(!record.settled());
            assert_eq!(record.phase, RemovalPhase::Retiring);
            assert!(record.constrains_resources());
        }
        let limit = std::time::Instant::now() + Duration::from_secs(4);
        loop {
            let phase = engine
                .lock()
                .expect("seat a engine")
                .removal_record()
                .map(|record| record.phase);
            if phase == Some(RemovalPhase::Quarantined) {
                break;
            }
            assert!(
                std::time::Instant::now() < limit,
                "unproven removal must quarantine at the deadline: {phase:?}"
            );
            thread::sleep(Duration::from_millis(10));
        }
        {
            let guard = engine.lock().expect("seat a engine");
            let record = guard.removal_record().expect("removal record");
            assert!(!record.closure.safe_replacement);
            assert!(!record.settled());
            assert_eq!(guard.system().state(), SeatState::Quarantined);
            assert!(guard.effects_sealed());
        }
        drop(engine);
        supervisor.stop();
    }

    #[test]
    fn removed_seat_trace_dump_reaches_removal_record_without_changing_seat_status() {
        let dir = tempfile::tempdir().expect("tempdir");
        let uid = nix::unistd::Uid::effective().as_raw();
        let mut supervisor = SeatSupervisor::new(dir.path().join("diag.sock"), uid);
        let (backend_a, _) = stub_backend();
        let (backend_b, _) = stub_backend();
        supervisor.add(start_unmanaged_runtime_with_proof(
            dir.path(),
            1,
            "seat-a",
            backend_a,
            None,
        ));
        supervisor.add(start_unmanaged_runtime_with_proof(
            dir.path(),
            2,
            "seat-b",
            backend_b,
            None,
        ));
        match supervisor.route_control(serde_json::json!({"op": "trace_dump"})) {
            ControlResponse::Trace { json } => {
                assert!(
                    !json.contains("seat_removed"),
                    "no removal record before a Seat is removed: {json}"
                );
            }
            other => panic!("expected trace diagnostic, got {other:?}"),
        }
        let removed = supervisor.route_control(serde_json::json!({
            "op": "seat_remove",
            "seat_id": 1,
            "seat_generation": 1,
            "source": "device_authority",
            "discovery_instance": 4,
        }));
        assert!(
            matches!(&removed, ControlResponse::Removed { phase, .. } if phase == "retiring"),
            "removal accepted: {removed:?}"
        );
        let status = supervisor.route_control(serde_json::json!({
            "op": "seat_status",
            "seat_id": 1,
            "seat_generation": 1,
        }));
        assert!(
            matches!(&status, ControlResponse::Err { error } if error == "unavailable"),
            "ordinary SeatStatus stays uniformly unavailable: {status:?}"
        );
        match supervisor.route_control(serde_json::json!({
            "op": "trace_dump",
            "seat_id": 1,
            "seat_generation": 1,
        })) {
            ControlResponse::Trace { json } => {
                assert!(
                    json.contains("seat_removed"),
                    "trace keeps seat_removed: {json}"
                );
                let diagnostic: serde_json::Value =
                    serde_json::from_str(&json).expect("diagnostic json");
                assert_eq!(diagnostic["removal"]["seat_id"], 1);
                assert_eq!(diagnostic["removal"]["phase"], "retiring");
                assert!(
                    matches!(
                        diagnostic["removal"]["last_proven_stage"].as_str(),
                        Some("sealed" | "safety_surface_proven")
                    ),
                    "removal record reports a proven stage: {diagnostic}"
                );
                assert!(
                    diagnostic["removal"]["unmet"]
                        .as_array()
                        .is_some_and(|unmet| !unmet.is_empty()),
                    "unmet obligations are listed: {diagnostic}"
                );
            }
            other => panic!("expected targeted diagnostic trace, got {other:?}"),
        }
        let removed_b = supervisor.route_control(serde_json::json!({
            "op": "seat_remove",
            "seat_id": 2,
            "seat_generation": 1,
            "source": "device_authority",
            "discovery_instance": 5,
        }));
        assert!(
            matches!(&removed_b, ControlResponse::Removed { phase, .. } if phase == "retiring"),
            "second removal accepted: {removed_b:?}"
        );
        match supervisor.route_control(serde_json::json!({"op": "trace_dump"})) {
            ControlResponse::Trace { json } => {
                let diagnostic: serde_json::Value =
                    serde_json::from_str(&json).expect("diagnostic json");
                let removals = diagnostic["removals"].as_array().expect("removals");
                assert_eq!(removals.len(), 2, "both original removal records: {json}");
                assert!(removals.iter().any(|record| record["seat_id"] == 1));
                assert!(removals.iter().any(|record| record["seat_id"] == 2));
            }
            other => panic!("expected aggregated diagnostic trace, got {other:?}"),
        }
        supervisor.stop();
    }

    fn ledger_fixture(
        dir: &std::path::Path,
        names: &[&str],
    ) -> (
        Arc<Mutex<crate::seat_state::SeatStateStore>>,
        Arc<crate::seat_state::SeatLedger>,
    ) {
        let store =
            crate::seat_state::SeatStateStore::open(&dir.join("control.sock")).expect("seat state");
        let store = Arc::new(Mutex::new(store));
        for name in names {
            store.lock().expect("seat state").admit(name);
        }
        let ledger =
            Arc::new(crate::seat_state::SeatLedger::start(store.clone()).expect("seat ledger"));
        (store, ledger)
    }

    /// The production writer swaps the file by rename; hooks that stand in for
    /// it must do the same or a concurrent reader can catch a half-written file.
    fn atomic_write(path: &std::path::Path, body: &[u8]) -> std::io::Result<()> {
        let staging = path.with_extension(format!("hook-tmp-{}", std::process::id()));
        std::fs::write(&staging, body)?;
        std::fs::rename(&staging, path)
    }

    fn seat_with_ledger(
        dir: &std::path::Path,
        seat_id: u64,
        clock: Arc<seatloom_core::ManualClock>,
        backend: Box<dyn PresentationBackend>,
        ledger: &Arc<crate::seat_state::SeatLedger>,
    ) -> (Arc<Mutex<Engine>>, Arc<DaemonHandle>, Arc<SeatFlags>) {
        let (engine, handle, flags) = manual_seat(dir, seat_id, clock, backend, None);
        assert!(
            flags.state.set(ledger.clone()).is_ok(),
            "ledger attaches once"
        );
        (engine, handle, flags)
    }

    /// C-87-R1 step 1: a removal whose durable intent cannot be written is
    /// answered with an error, never `accepted`, and leaves the Seat running.
    #[test]
    fn removal_intent_write_failure_answers_an_error_and_leaves_the_seat_running() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (store, ledger) = ledger_fixture(dir.path(), &["seat-1"]);
        store
            .lock()
            .expect("seat state")
            .set_write_hook(Some(Arc::new(|_, _| Err(io::Error::other("disk full")))));
        let clock = Arc::new(seatloom_core::ManualClock::new(1));
        let (engine, handle, flags) = seat_with_ledger(
            dir.path(),
            1,
            clock.clone(),
            Box::new(HeadlessBackend::new(clock)),
            &ledger,
        );
        let mut route_map = BTreeMap::new();
        route_map.insert(1, (engine.clone(), handle.clone(), flags.clone()));
        let seats: SeatRoutes = Arc::new(Mutex::new(route_map));
        let remove = serde_json::json!({
            "op": "seat_remove",
            "seat_id": 1,
            "seat_generation": 1,
            "source": "device_authority",
            "discovery_instance": 9,
        });
        match route_value(&seats, remove.clone(), crate::domain::self_peer()) {
            ControlResponse::Err { error } => assert!(
                error.starts_with("removal record not persisted"),
                "unexpected error: {error}"
            ),
            other => panic!("an unpersisted removal must not report success: {other:?}"),
        }
        {
            let guard = engine.lock().expect("seat engine");
            assert!(guard.removal_record().is_none());
            assert!(!guard.effects_sealed());
            assert_eq!(guard.system().state(), SeatState::Checking);
        }
        assert!(!flags.removed.load(Ordering::SeqCst));
        store.lock().expect("seat state").set_write_hook(None);
        match route_value(&seats, remove, crate::domain::self_peer()) {
            ControlResponse::Removed {
                seat_id,
                seat_generation,
                acceptance,
                phase,
            } => {
                assert_eq!((seat_id, seat_generation), (1, 1));
                assert_eq!(acceptance.as_deref(), Some("accepted"));
                assert_eq!(phase, "retiring");
            }
            other => panic!("the retried removal must be accepted once writes land: {other:?}"),
        }
        handle.stop();
        drop(seats);
        thread::sleep(Duration::from_millis(50));
        let mut reopened =
            crate::seat_state::SeatStateStore::open(&dir.path().join("control.sock"))
                .expect("reopen seat state");
        let record = reopened
            .removal_for(1, 1)
            .expect("persisted removal record");
        assert_eq!(record.phase, RemovalPhase::Retiring);
        let admitted = reopened.admit("seat-1");
        assert_ne!(
            admitted.seat_id, 1,
            "a persisted removal rotates the reference"
        );
        assert_eq!(admitted.seat_generation, 2);
        assert!(admitted.quarantined);
    }

    /// C-87-R1 step 1: when the accounting write fails after the intent
    /// landed, the reply is an error rather than `accepted`; a restart still
    /// refuses the old reference, and the same record lands on a retry once
    /// the disk recovers.
    #[test]
    fn removal_record_write_failure_answers_an_error_and_the_intent_still_fences_restart() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (store, ledger) = ledger_fixture(dir.path(), &["seat-1"]);
        let writes = Arc::new(AtomicUsize::new(0));
        let allowed = writes.clone();
        store
            .lock()
            .expect("seat state")
            .set_write_hook(Some(Arc::new(move |path, body| {
                if allowed.fetch_add(1, Ordering::SeqCst) == 0 {
                    atomic_write(path, body)
                } else {
                    Err(io::Error::other("disk full"))
                }
            })));
        let clock = Arc::new(seatloom_core::ManualClock::new(1));
        let (engine, handle, flags) = seat_with_ledger(
            dir.path(),
            1,
            clock.clone(),
            unprovable_stop_backend(),
            &ledger,
        );
        engine
            .lock()
            .expect("seat engine")
            .system_mut()
            .quarantine();
        let mut route_map = BTreeMap::new();
        route_map.insert(1, (engine.clone(), handle.clone(), flags.clone()));
        let seats: SeatRoutes = Arc::new(Mutex::new(route_map));
        match route_value(
            &seats,
            serde_json::json!({
                "op": "seat_remove",
                "seat_id": 1,
                "seat_generation": 1,
                "source": "device_authority",
                "discovery_instance": 9,
            }),
            crate::domain::self_peer(),
        ) {
            ControlResponse::Err { error } => assert!(
                error.starts_with("removal record not persisted"),
                "unexpected error: {error}"
            ),
            other => panic!("an unpersisted removal record must not report success: {other:?}"),
        }
        {
            let guard = engine.lock().expect("seat engine");
            assert!(
                guard.removal_record().is_some(),
                "the seat is fenced in memory"
            );
            assert!(guard.effects_sealed());
        }
        let mut reopened =
            crate::seat_state::SeatStateStore::open(&dir.path().join("control.sock"))
                .expect("reopen seat state");
        assert_eq!(
            reopened.removal_for(1, 1).map(|record| record.phase),
            Some(RemovalPhase::Retiring),
            "the durable intent landed before the Seat was sealed"
        );
        let admitted = reopened.admit("seat-1");
        assert_ne!(
            admitted.seat_id, 1,
            "a failed follow-up write never re-enables the old reference"
        );
        assert_eq!(admitted.seat_generation, 2);
        assert!(admitted.quarantined);
        store.lock().expect("seat state").set_write_hook(None);
        match route_value(
            &seats,
            serde_json::json!({
                "op": "seat_removal_proof",
                "seat_id": 1,
                "seat_generation": 1,
                "device_returned": true,
            }),
            crate::domain::self_peer(),
        ) {
            ControlResponse::Removed {
                acceptance, phase, ..
            } => {
                assert!(acceptance.is_none());
                assert_eq!(phase, "quarantined");
            }
            other => panic!("the retried proof must persist once the disk recovers: {other:?}"),
        }
        handle.stop();
        drop(seats);
        thread::sleep(Duration::from_millis(50));
        let persisted = crate::seat_state::SeatStateStore::open(&dir.path().join("control.sock"))
            .expect("reopen seat state");
        let record = persisted
            .removal_for(1, 1)
            .expect("persisted removal record");
        assert!(
            record.closure.device_returned,
            "the retried record reached disk"
        );
    }

    /// C-87-R1/R3: a blocked ledger write never holds up the writer handoff or
    /// another accepted Seat's 500 ms safety deadline.
    #[test]
    fn removal_deadline_and_writer_handoff_proceed_while_a_ledger_write_blocks() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (store, ledger) = ledger_fixture(dir.path(), &["seat-1", "seat-2"]);
        let stop_gate = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        let stops = Arc::new(Mutex::new(Vec::new()));
        let clock_a = Arc::new(seatloom_core::ManualClock::new(1));
        let clock_b = Arc::new(seatloom_core::ManualClock::new(1));
        let backend_a = Box::new(RecordingStopBackend {
            inner: HeadlessBackend::new(clock_a.clone()),
            stops: stops.clone(),
            gate: Some(stop_gate.clone()),
            behavior: StopScanoutBehavior::Proven,
        });
        let (engine_a, handle_a, flags_a) =
            seat_with_ledger(dir.path(), 1, clock_a.clone(), backend_a, &ledger);
        let (engine_b, handle_b, flags_b) = seat_with_ledger(
            dir.path(),
            2,
            clock_b.clone(),
            Box::new(UnprovableStopBackend {
                inner: HeadlessBackend::new(clock_b.clone()),
            }),
            &ledger,
        );
        let mut route_map = BTreeMap::new();
        route_map.insert(1, (engine_a.clone(), handle_a.clone(), flags_a));
        route_map.insert(2, (engine_b.clone(), handle_b.clone(), flags_b));
        let seats: SeatRoutes = Arc::new(Mutex::new(route_map));
        for seat_id in [1u64, 2u64] {
            let removed = route_value(
                &seats,
                serde_json::json!({
                    "op": "seat_remove",
                    "seat_id": seat_id,
                    "seat_generation": 1,
                    "source": "device_authority",
                    "discovery_instance": seat_id,
                }),
                crate::domain::self_peer(),
            );
            assert!(
                matches!(&removed, ControlResponse::Removed { phase, .. } if phase == "retiring"),
                "seat {seat_id} accepted before the slow write: {removed:?}"
            );
        }
        let entered = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        let release = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        {
            let entered = entered.clone();
            let release = release.clone();
            store
                .lock()
                .expect("seat state")
                .set_write_hook(Some(Arc::new(move |path, body| {
                    let (lock, ready) = &*entered;
                    *lock.lock().expect("entered") = true;
                    ready.notify_all();
                    let (lock, ready) = &*release;
                    let mut released = lock.lock().expect("release");
                    while !*released {
                        released = ready.wait(released).expect("release wait");
                    }
                    atomic_write(path, body)
                })));
        }
        {
            let (lock, ready) = &*stop_gate;
            *lock.lock().expect("stop gate") = true;
            ready.notify_all();
        }
        {
            let (lock, ready) = &*entered;
            let mut seen = lock.lock().expect("entered");
            while !*seen {
                let (guard, timeout) = ready
                    .wait_timeout(seen, Duration::from_secs(2))
                    .expect("entered wait");
                seen = guard;
                assert!(
                    !timeout.timed_out(),
                    "the handoff must persist its stop-scan proof while the write blocks"
                );
            }
        }
        let limit = std::time::Instant::now() + Duration::from_secs(2);
        loop {
            let proven = engine_a
                .lock()
                .expect("seat a engine")
                .removal_record()
                .is_some_and(|record| record.closure.stop_scan_proven);
            if proven {
                break;
            }
            assert!(
                std::time::Instant::now() < limit,
                "the writer's stop-scan receipt must land although the ledger write blocks"
            );
            thread::sleep(Duration::from_millis(5));
        }
        clock_b.advance(seatloom_core::REMOVAL_SAFETY_BUDGET_NS - 1);
        thread::sleep(Duration::from_millis(80));
        {
            let guard = engine_b.lock().expect("seat b engine");
            assert_eq!(
                guard.removal_record().map(|record| record.phase),
                Some(RemovalPhase::Retiring),
                "499 ms stays retiring while the ledger write is blocked"
            );
            assert_eq!(guard.system().state(), SeatState::Retiring);
        }
        clock_b.advance(1);
        let limit = std::time::Instant::now() + Duration::from_secs(2);
        loop {
            let phase = engine_b
                .lock()
                .expect("seat b engine")
                .removal_record()
                .map(|record| record.phase);
            if phase == Some(RemovalPhase::Quarantined) {
                break;
            }
            assert!(
                std::time::Instant::now() < limit,
                "500 ms must quarantine while the ledger write is blocked: {phase:?}"
            );
            thread::sleep(Duration::from_millis(5));
        }
        {
            let guard = engine_b.lock().expect("seat b engine");
            assert_eq!(guard.system().state(), SeatState::Quarantined);
            assert!(guard.effects_sealed());
        }
        {
            let (lock, ready) = &*release;
            *lock.lock().expect("release") = true;
            ready.notify_all();
        }
        store.lock().expect("seat state").set_write_hook(None);
        let limit = std::time::Instant::now() + Duration::from_secs(2);
        loop {
            let Ok(persisted) =
                crate::seat_state::SeatStateStore::open(&dir.path().join("control.sock"))
            else {
                assert!(
                    std::time::Instant::now() < limit,
                    "the seat state must be readable once the write completes"
                );
                thread::sleep(Duration::from_millis(5));
                continue;
            };
            let proven = persisted
                .removal_for(1, 1)
                .is_some_and(|record| record.closure.stop_scan_proven);
            let quarantined = persisted
                .removal_for(2, 1)
                .is_some_and(|record| record.phase == RemovalPhase::Quarantined);
            if proven && quarantined {
                break;
            }
            assert!(
                std::time::Instant::now() < limit,
                "queued accounting must land once the write completes: proven={proven} quarantined={quarantined}"
            );
            thread::sleep(Duration::from_millis(5));
        }
        handle_a.stop();
        handle_b.stop();
    }

    /// C-87-R5: an oversized aggregate diagnostic is returned in pages that
    /// fit one control frame, and following `next_cursor` yields every trace
    /// event and every removal record without dropping anything.
    #[test]
    fn diagnostic_pages_keep_an_oversized_trace_readable_over_the_control_socket() {
        let dir = tempfile::tempdir().expect("tempdir");
        let uid = nix::unistd::Uid::effective().as_raw();
        let socket = dir.path().join("paged-trace.sock");
        let mut supervisor = SeatSupervisor::new(socket.clone(), uid);
        let (backend_a, _) = stub_backend();
        supervisor.add(start_unmanaged_runtime_with_proof(
            dir.path(),
            1,
            "seat-a",
            backend_a,
            None,
        ));
        let engine = supervisor.seat(1).expect("seat a").engine();
        let dropped = supervisor.route_control(serde_json::json!({
            "op": "seat_remove",
            "seat_id": 1,
            "seat_generation": 1,
            "source": "device_authority",
            "discovery_instance": 3,
        }));
        assert!(
            matches!(&dropped, ControlResponse::Removed { phase, .. } if phase == "retiring"),
            "removal accepted: {dropped:?}"
        );
        let expected_events = 320usize;
        {
            let mut guard = engine.lock().expect("seat a engine");
            for index in 0..expected_events {
                guard
                    .system_mut()
                    .record_event(seatloom_core::TraceEvent::new(
                        1_000 + index as u64,
                        11,
                        seatloom_core::TraceName::FrameAccepted,
                    ))
                    .expect("record event");
            }
        }
        supervisor.start_public_control().expect("public control");
        let mut stream = UnixStream::connect(&socket).expect("connect");
        let mut cursor: Option<String> = None;
        let mut pages = 0usize;
        let mut ours = 0usize;
        let mut removals = Vec::new();
        loop {
            let request = match &cursor {
                Some(cursor) => serde_json::json!({"op": "trace_dump", "cursor": cursor}),
                None => serde_json::json!({"op": "trace_dump"}),
            };
            control::write_frame(&mut stream, &serde_json::to_vec(&request).expect("request"))
                .expect("write request");
            let body = control::read_frame(&mut stream)
                .expect("read response")
                .expect("response frame");
            assert!(
                body.len() <= control::MAX_FRAME,
                "page fits one control frame: {}",
                body.len()
            );
            let response: ControlResponse = serde_json::from_slice(&body).expect("response");
            let ControlResponse::Trace { json } = response else {
                panic!("expected trace diagnostic, got {response:?}");
            };
            let page: serde_json::Value = serde_json::from_str(&json).expect("page json");
            assert_eq!(page["schema"], "seatloom.diagnostic.v1");
            pages += 1;
            assert!(pages < 512, "pagination must terminate");
            for seat in page["seats"].as_array().expect("seats") {
                for event in seat["trace"].as_array().expect("trace") {
                    if event["trace_id"] == 11 {
                        ours += 1;
                    }
                }
            }
            if let Some(items) = page["removals"].as_array() {
                removals.extend(items.iter().cloned());
            }
            match page.get("next_cursor").and_then(|value| value.as_str()) {
                Some(next) => cursor = Some(next.to_string()),
                None => break,
            }
        }
        assert!(pages > 1, "the oversized diagnostic must be paged: {pages}");
        assert_eq!(
            ours, expected_events,
            "every trace event is reachable across pages"
        );
        assert_eq!(
            removals.len(),
            1,
            "the unsettled removal record is not dropped"
        );
        assert_eq!(removals[0]["seat_id"], 1);
        assert_eq!(removals[0]["phase"], "retiring");
        control::write_frame(
            &mut stream,
            &serde_json::to_vec(&serde_json::json!({
                "op": "trace_dump",
                "cursor": "not-a-cursor",
            }))
            .expect("request"),
        )
        .expect("write request");
        let body = control::read_frame(&mut stream)
            .expect("read response")
            .expect("response frame");
        let response: ControlResponse = serde_json::from_slice(&body).expect("response");
        assert!(
            matches!(&response, ControlResponse::Err { error } if error == "invalid diagnostic cursor"),
            "an unknown cursor is refused: {response:?}"
        );
        supervisor.stop();
    }

    /// C-87-R5: the diagnostic derives the stage and unmet obligations from
    /// the live read-ticket ledger, not from the closure flag alone.
    #[test]
    fn removal_diagnostic_reports_the_live_read_ticket_ledger() {
        let mut record = RemovalRecord {
            seat_id: 1,
            seat_generation: 1,
            source: RemovalSource::DeviceAuthority,
            discovery_instance: Some(3),
            accepted_at_ns: 10,
            deadline_ns: 20,
            phase: RemovalPhase::Retiring,
            closure: seatloom_core::RemovalClosureProof {
                read_tickets_isolated: false,
                ..seatloom_core::RemovalClosureProof::complete()
            },
        };
        let open = removal_record_json(&record, true);
        assert_eq!(open["last_proven_stage"], "safety_surface_proven");
        assert!(
            open["unmet"]
                .as_array()
                .expect("unmet")
                .iter()
                .any(|item| item == "read_tickets_isolated"),
            "an open ticket keeps the read-ticket obligation unmet: {open}"
        );
        let settled = removal_record_json(&record, false);
        assert_eq!(settled["last_proven_stage"], "obligations_met");
        assert!(
            !settled["unmet"]
                .as_array()
                .expect("unmet")
                .iter()
                .any(|item| item == "read_tickets_isolated"),
            "settled tickets leave no read-ticket obligation: {settled}"
        );
        record.phase = RemovalPhase::Reclaimed;
        let reclaimed = removal_record_json(&record, false);
        assert_eq!(reclaimed["last_proven_stage"], "reclaimed");
        assert!(reclaimed["unmet"].as_array().expect("unmet").is_empty());
    }
}
