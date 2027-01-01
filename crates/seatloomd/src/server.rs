use std::collections::HashMap;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use nix::sys::socket::{
    accept, bind, getsockopt, listen, recvmsg, sendmsg, shutdown, socket, sockopt, AddressFamily,
    Backlog, ControlMessageOwned, MsgFlags, Shutdown, SockFlag, SockType, UnixAddr,
};
use seatloom_core::credential::CredentialSigner;
use seatloom_core::{
    BackendError, ControlError, DeviceEvent, DeviceInputDelivery, Engine, EngineConfig,
    HeadlessBackend, Inbound, InputKind, InputPayload, InputSource, IssueRequest, LoginGrant,
    PeerIdentity, PresentationPath, RouteDecision, SeatConfig, SystemClock, WireMessage,
};
use seatloom_domain_host::{
    ControlChannel, ControlPeer, HostGeneration, HostScope, LaunchError, SupervisorBinding,
};
use seatloom_protocol::{
    encode_record, parse_record, Message, ProtocolError, Reason, WireError, HEADER_LEN, MAX_FDS,
    MAX_PAYLOAD,
};

use crate::control::{self, ControlRequest, ControlResponse, SeatTarget, TrustedInputEvent};
use crate::display_manager::{DisplayCommand, DisplayCommandQueue};
use crate::domain::{self, HostLaneBinding, HostLanes, SharedDomainHosts};
use crate::domain_supervision::DomainHostLaunch;
use crate::gpu_switch_control::GpuSwitchControl;
use crate::gpu_workers::GpuId;
use crate::proc::{process_start_time, ProcVerifier};
use crate::render_plane::RenderPlane;
use crate::revocation::RevocationAuthority;
use crate::vt::VtProof;

/// Daemon endpoints and the authorized account. Only `authority_uid` may issue
/// login grants and credentials on the control socket.
#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub producer_socket: PathBuf,
    pub control_socket: PathBuf,
    pub seat: SeatConfig,
    pub authority_uid: u32,
    /// Supervisor identity configured by the protected launcher. Without
    /// it, the supervisor role stays closed even for the authority UID.
    pub trusted_supervisor: Option<SupervisorBinding>,
}

enum WriterCommand {
    Messages(Vec<WireMessage>),
    Close,
}

type Writers = Arc<Mutex<HashMap<u64, Sender<WriterCommand>>>>;
pub type TrustedInputQueue = Arc<Mutex<Vec<TrustedInputEvent>>>;
const MAX_TRUSTED_INPUT: usize = 64;

type HostConnections = HostLanes;

/// Route device input through the engine and deliver it to the recipient the
/// route chose: the active producer connection or the trusted-challenge queue.
#[derive(Clone)]
pub struct DeviceInputSink {
    engine: Arc<Mutex<Engine>>,
    writers: Writers,
    trusted: TrustedInputQueue,
}

impl DeviceInputSink {
    /// Publish the effective input state and deliver any capability-change
    /// events the engine produced for already-connected producers.
    pub fn set_input_enabled(&self, enabled: bool) -> bool {
        let mut engine = self.engine.lock().expect("engine lock");
        let deliveries = engine.set_input_enabled(enabled);
        // Enqueue before releasing the engine lock: every event id is allocated
        // under this lock, so holding it across the send is what keeps the
        // per-connection order equal to the id order. A larger id that jumps
        // ahead would make the client discard the smaller change event.
        let writers = self.writers.lock().expect("writers lock");
        for delivery in deliveries {
            if let Some(sender) = writers.get(&delivery.connection) {
                let _ = sender.send(WriterCommand::Messages(delivery.events));
            }
        }
        enabled
    }

    /// Route one libinput event. Every queued delivery is consumed so the
    /// engine's per-recipient queues cannot accumulate across polls.
    pub fn deliver(&self, seat_id: u64, event: &DeviceEvent) -> Option<RouteDecision> {
        let mut engine = self.engine.lock().expect("engine lock");
        let decision = engine.route_device_event(seat_id, event);
        let deliveries = engine.take_device_input_deliveries();
        for delivery in deliveries {
            match delivery {
                DeviceInputDelivery::Producer { producer_id, .. } => {
                    let queued = engine.take_producer_input(producer_id);
                    let Some(connection) = engine.producer_connection(producer_id) else {
                        continue;
                    };
                    let generation = engine.connection_generation(connection);
                    let can_send = engine.connection_input_capability(connection);
                    let mut messages = Vec::new();
                    for queued in queued {
                        let DeviceInputDelivery::Producer {
                            device_id,
                            kind,
                            payload,
                            ..
                        } = queued
                        else {
                            continue;
                        };
                        if !can_send {
                            continue;
                        }
                        let Some(event_id) = engine.allocate_event_id(connection) else {
                            continue;
                        };
                        messages.push(WireMessage {
                            message: input_message(event_id, device_id, kind, payload),
                            request_id: 0,
                            generation,
                        });
                    }
                    if messages.is_empty() {
                        continue;
                    }
                    if let Some(sender) =
                        self.writers.lock().expect("writers lock").get(&connection)
                    {
                        let _ = sender.send(WriterCommand::Messages(messages));
                    }
                }
                DeviceInputDelivery::TrustedChallenge { .. } => {
                    let queued = engine.take_trusted_input();
                    let mut trusted = self.trusted.lock().expect("trusted input lock");
                    for queued in queued {
                        if let DeviceInputDelivery::TrustedChallenge {
                            challenge_id,
                            challenge_generation,
                            device_id,
                            kind,
                            payload,
                        } = queued
                        {
                            let (wire_kind, code, pressed, x, y, contact_id, phase) =
                                input_fields(kind, payload);
                            trusted.push(TrustedInputEvent {
                                challenge_id,
                                challenge_generation,
                                device_id,
                                kind: wire_kind,
                                code,
                                pressed,
                                x,
                                y,
                                contact_id,
                                phase,
                            });
                            if trusted.len() > MAX_TRUSTED_INPUT {
                                let overflow = trusted.len() - MAX_TRUSTED_INPUT;
                                trusted.drain(0..overflow);
                            }
                        }
                    }
                }
            }
        }
        decision
    }
}

/// Turn a routed device payload into the producer protocol message.
fn input_message(
    event_id: u64,
    device_id: u64,
    kind: InputKind,
    payload: Option<InputPayload>,
) -> Message {
    let (kind, code, pressed, x, y, contact_id, phase) = input_fields(kind, payload);
    let kind = match kind.as_str() {
        "button" => seatloom_protocol::InputEventKind::Button,
        "motion" => seatloom_protocol::InputEventKind::Motion,
        "motion_absolute" => seatloom_protocol::InputEventKind::MotionAbsolute,
        "touch" => seatloom_protocol::InputEventKind::Touch,
        _ => seatloom_protocol::InputEventKind::Key,
    };
    let phase = match phase.as_str() {
        "down" => seatloom_protocol::TouchPhase::Down,
        "motion" => seatloom_protocol::TouchPhase::Motion,
        "up" => seatloom_protocol::TouchPhase::Up,
        "cancel" => seatloom_protocol::TouchPhase::Cancel,
        _ => seatloom_protocol::TouchPhase::None,
    };
    Message::InputEvent(seatloom_protocol::InputEvent {
        event_id,
        device_id,
        kind,
        code,
        pressed,
        x,
        y,
        contact_id,
        phase,
    })
}

fn touch_phase_label(phase: seatloom_core::TouchPhase) -> &'static str {
    match phase {
        seatloom_core::TouchPhase::Down => "down",
        seatloom_core::TouchPhase::Motion => "motion",
        seatloom_core::TouchPhase::Up => "up",
        seatloom_core::TouchPhase::Cancel => "cancel",
    }
}

/// Wire fields for one payload. `code` carries a key or button code and
/// `x`/`y` either motion deltas or absolute coordinates.
fn input_fields(
    kind: InputKind,
    payload: Option<InputPayload>,
) -> (String, u32, bool, i32, i32, u32, String) {
    let coordinate = |value: f64| {
        value
            .round()
            .clamp(f64::from(i32::MIN), f64::from(i32::MAX)) as i32
    };
    match payload {
        Some(InputPayload::Key { code, pressed }) => (
            "key".to_string(),
            code,
            pressed,
            0,
            0,
            0,
            "none".to_string(),
        ),
        Some(InputPayload::Button { button, pressed }) => (
            "button".to_string(),
            button,
            pressed,
            0,
            0,
            0,
            "none".to_string(),
        ),
        Some(InputPayload::Motion { dx, dy }) => (
            "motion".to_string(),
            0,
            false,
            coordinate(dx),
            coordinate(dy),
            0,
            "none".to_string(),
        ),
        Some(InputPayload::MotionAbsolute { x, y }) => (
            "motion_absolute".to_string(),
            0,
            false,
            coordinate(x),
            coordinate(y),
            0,
            "none".to_string(),
        ),
        Some(InputPayload::Touch {
            contact_id,
            phase,
            x,
            y,
        }) => (
            "touch".to_string(),
            0,
            false,
            coordinate(x),
            coordinate(y),
            contact_id,
            touch_phase_label(phase).to_string(),
        ),
        None => match kind {
            InputKind::Keyboard => ("key".to_string(), 0, false, 0, 0, 0, "none".to_string()),
            InputKind::Pointer => ("motion".to_string(), 0, false, 0, 0, 0, "none".to_string()),
            InputKind::Touch => ("touch".to_string(), 0, false, 0, 0, 0, "none".to_string()),
            InputKind::Other => ("key".to_string(), 0, false, 0, 0, 0, "none".to_string()),
        },
    }
}

/// A running daemon. Dropping the handle stops the accept loops and unlinks
/// both sockets.
pub struct DaemonHandle {
    config: DaemonConfig,
    engine: Arc<Mutex<Engine>>,
    revocation: Arc<RevocationAuthority>,
    domain_hosts: SharedDomainHosts,
    host_connections: HostConnections,
    writers: Writers,
    shutdown: Arc<AtomicBool>,
    threads: Mutex<Vec<JoinHandle<()>>>,
    sockets: Arc<Mutex<HashMap<u64, OwnedFd>>>,
    stopped: AtomicBool,
    trusted_inputs: TrustedInputQueue,
    display_commands: DisplayCommandQueue,
    managed: bool,
    vt_proof: Option<Arc<VtProof>>,
    render_plane: Option<Arc<Mutex<RenderPlane>>>,
    gpu_switch: Arc<Mutex<GpuSwitchControl>>,
}

impl DaemonHandle {
    pub fn engine(&self) -> Arc<Mutex<Engine>> {
        self.engine.clone()
    }

    /// Per-Seat revocation authority shared by every in-process display
    /// manager generation, the Starter worker and effect committer for this
    /// Seat. It lives as long as the daemon's Seat.
    pub fn revocation_authority(&self) -> Arc<RevocationAuthority> {
        self.revocation.clone()
    }

    /// Shared managed-domain host state for tests and the control plane.
    pub fn domain_hosts(&self) -> SharedDomainHosts {
        self.domain_hosts.clone()
    }

    pub fn producer_path(&self) -> &Path {
        &self.config.producer_socket
    }

    pub fn control_path(&self) -> &Path {
        &self.config.control_socket
    }

    /// Protected host control channel. Only the live host process may use it.
    pub fn host_control_path(&self) -> PathBuf {
        companion_socket(&self.config.control_socket, "host")
    }

    /// Protected session control channel for the login's verified session.
    pub fn session_control_path(&self) -> PathBuf {
        companion_socket(&self.config.control_socket, "session")
    }

    pub fn shutdown(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
    }

    /// Cloneable input delivery handle for the daemon's input worker.
    pub fn device_input(&self) -> DeviceInputSink {
        DeviceInputSink {
            engine: self.engine.clone(),
            writers: self.writers.clone(),
            trusted: self.trusted_inputs.clone(),
        }
    }

    /// Queue of routed trusted-challenge input. The display manager is the
    /// consumer when it is enabled; the control-plane poll remains available
    /// for deployments without the built-in Greeter.
    pub fn trusted_input_handle(&self) -> TrustedInputQueue {
        self.trusted_inputs.clone()
    }

    /// Queue of privileged display-manager commands. The manager consumes it
    /// from its own worker; the control plane only records the intent.
    pub fn display_commands(&self) -> DisplayCommandQueue {
        self.display_commands.clone()
    }

    pub fn render_plane(&self) -> Option<Arc<Mutex<RenderPlane>>> {
        self.render_plane.clone()
    }

    /// In-process control dispatch for the multi-Seat supervisor. The caller
    /// has already authenticated the original peer and bound the Seat id and
    /// generation; no second socket endpoint exists to bypass that check.
    pub fn control_request(&self, request: ControlRequest) -> ControlResponse {
        self.control_request_with_peer(request, domain::self_peer())
    }

    /// In-process control dispatch carrying the kernel-authenticated peer of
    /// the original caller. Domain-host supervisor operations check this peer
    /// against the configured trusted supervisor instead of trusting the
    /// daemon's own identity.
    pub fn control_request_with_peer(
        &self,
        request: ControlRequest,
        peer: ControlPeer,
    ) -> ControlResponse {
        let mut retired = Vec::new();
        let response = handle_control_request_with_render(
            request,
            &self.engine,
            &self.writers,
            &self.trusted_inputs,
            &self.display_commands,
            None,
            self.managed,
            self.vt_proof.as_ref(),
            &self.domain_hosts,
            peer,
            &mut retired,
            self.render_plane.as_ref(),
            Some(&self.gpu_switch),
        );
        for (domain, generation) in retired {
            notify_host_retired(&self.host_connections, domain, generation);
        }
        response
    }

    /// In-process targeted dispatch for the multi-Seat supervisor. The
    /// supervisor has already resolved the Seat and checked its generation.
    pub(crate) fn control_request_targeted_with_peer(
        &self,
        target: SeatTarget,
        request: ControlRequest,
        peer: ControlPeer,
    ) -> ControlResponse {
        let mut retired = Vec::new();
        let response = handle_control_request_with_render(
            request,
            &self.engine,
            &self.writers,
            &self.trusted_inputs,
            &self.display_commands,
            Some(target),
            self.managed,
            self.vt_proof.as_ref(),
            &self.domain_hosts,
            peer,
            &mut retired,
            self.render_plane.as_ref(),
            Some(&self.gpu_switch),
        );
        for (domain, generation) in retired {
            notify_host_retired(&self.host_connections, domain, generation);
        }
        response
    }

    pub(crate) fn is_managed(&self) -> bool {
        self.managed
    }

    pub fn stop(&self) {
        if self.stopped.swap(true, Ordering::SeqCst) {
            return;
        }
        self.shutdown.store(true, Ordering::SeqCst);
        // Close host lanes before stopping supervised hosts: a host that
        // dropped to another UID exits on its lane EOF, and its supervisor
        // may no longer have permission to signal it.
        close_all_host_lanes(&self.host_connections);
        self.domain_hosts.shutdown();
        for fd in self.sockets.lock().expect("sockets").values() {
            let _ = shutdown(fd.as_raw_fd(), Shutdown::Both);
        }
        let mut threads = self.threads.lock().expect("thread list");
        for handle in threads.drain(..) {
            let _ = handle.join();
        }
        let _ = std::fs::remove_file(&self.config.producer_socket);
        let _ = std::fs::remove_file(&self.config.control_socket);
        let _ = std::fs::remove_file(companion_socket(&self.config.control_socket, "host"));
        let _ = std::fs::remove_file(companion_socket(&self.config.control_socket, "session"));
    }
}

impl Drop for DaemonHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

fn companion_socket(base: &Path, suffix: &str) -> PathBuf {
    let name = base
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "control".to_string());
    base.with_file_name(format!("{name}.{suffix}"))
}

/// Start the daemon. The producer endpoint speaks the record protocol on
/// `SOCK_SEQPACKET`; the control endpoint speaks length-prefixed JSON on
/// `SOCK_STREAM` and is restricted to the configured authority UID.
pub fn start(config: DaemonConfig) -> io::Result<DaemonHandle> {
    let clock = Arc::new(SystemClock);
    start_with_backend(config, Box::new(HeadlessBackend::new(clock)))
}

/// Start the single-Seat daemon with an explicit platform VT proof token.
/// Production multi-Seat startup constructs this token from the device
/// session's real grant evidence; library tests inject it directly.
pub fn start_with_vt_proof(
    config: DaemonConfig,
    vt_proof: Option<Arc<VtProof>>,
) -> io::Result<DaemonHandle> {
    let clock = Arc::new(SystemClock);
    let engine = Engine::new(
        EngineConfig::new(config.seat.clone()),
        clock,
        Arc::new(ProcVerifier),
        CredentialSigner::random(1),
        Box::new(HeadlessBackend::new(Arc::new(SystemClock))),
    )
    .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?;
    start_with_engine_inner(config, engine, false, true, vt_proof, None, None)
}

/// Start the daemon with a protected domain-host launch configuration so the
/// daemon itself supervises real domain host processes (C-PD1/C-R9).
pub fn start_with_domain_host_launch(
    config: DaemonConfig,
    domain_host_launch: DomainHostLaunch,
) -> io::Result<DaemonHandle> {
    let clock = Arc::new(SystemClock);
    let engine = Engine::new(
        EngineConfig::new(config.seat.clone()),
        clock,
        Arc::new(ProcVerifier),
        CredentialSigner::random(1),
        Box::new(HeadlessBackend::new(Arc::new(SystemClock))),
    )
    .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?;
    start_with_engine_inner(
        config,
        engine,
        false,
        true,
        None,
        Some(domain_host_launch),
        None,
    )
}

/// Start the daemon with an explicit output backend. Tests use this to drive
/// queued presentation and ticket settlement deterministically.
pub fn start_with_backend(
    config: DaemonConfig,
    backend: Box<dyn seatloom_core::PresentationBackend>,
) -> io::Result<DaemonHandle> {
    start_with_backend_mode(config, backend, false)
}

/// Start the daemon with the managed-display decision fixed before the
/// control listener accepts its first request, so a low-level mutation can
/// never race the mode switch.
pub fn start_with_backend_mode(
    config: DaemonConfig,
    backend: Box<dyn seatloom_core::PresentationBackend>,
    managed_display: bool,
) -> io::Result<DaemonHandle> {
    let clock = Arc::new(SystemClock);
    let engine_config = EngineConfig::new(config.seat.clone());
    let engine = Engine::new(
        engine_config,
        clock,
        Arc::new(ProcVerifier),
        CredentialSigner::random(1),
        backend,
    )
    .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?;
    start_with_engine(config, engine, managed_display)
}

/// Start endpoints around an already-built per-Seat engine. The multi-seat
/// supervisor builds each engine with its own backend and uses this entry so a
/// Seat cannot be replaced by another Seat's engine.
pub fn start_with_engine(
    config: DaemonConfig,
    engine: Engine,
    managed_display: bool,
) -> io::Result<DaemonHandle> {
    start_with_engine_inner(config, engine, managed_display, true, None, None, None)
}

/// Producer-only start used by the multi-Seat supervisor: control requests are
/// dispatched in-process after the public entry authenticated the peer, so no
/// internal control socket exists that could bypass that authorization.
pub fn start_with_engine_producer_only(
    config: DaemonConfig,
    engine: Engine,
    managed_display: bool,
    vt_proof: Option<Arc<VtProof>>,
    domain_host_launch: Option<DomainHostLaunch>,
    render_plane: Option<Arc<Mutex<RenderPlane>>>,
) -> io::Result<DaemonHandle> {
    start_with_engine_inner(
        config,
        engine,
        managed_display,
        false,
        vt_proof,
        domain_host_launch,
        render_plane,
    )
}

fn start_with_engine_inner(
    config: DaemonConfig,
    engine: Engine,
    managed_display: bool,
    with_control: bool,
    vt_proof: Option<Arc<VtProof>>,
    domain_host_launch: Option<DomainHostLaunch>,
    render_plane: Option<Arc<Mutex<RenderPlane>>>,
) -> io::Result<DaemonHandle> {
    let engine = Arc::new(Mutex::new(engine));
    let seat_id = engine.lock().expect("engine lock").seat_id();
    let revocation = RevocationAuthority::for_seat(seat_id);
    let host_control = companion_socket(&config.control_socket, "host");
    let session_control = companion_socket(&config.control_socket, "session");
    let domain_hosts = domain::new_service_with_supervision(
        config.trusted_supervisor,
        domain_host_launch,
        host_control.clone(),
        Some(engine.clone()),
    );
    let writers: Writers = Arc::new(Mutex::new(HashMap::new()));
    let shutdown = Arc::new(AtomicBool::new(false));
    let trusted_inputs: TrustedInputQueue = Arc::new(Mutex::new(Vec::new()));
    let display_commands = DisplayCommandQueue::new();

    let producer_listener = bind_seqpacket(&config.producer_socket)?;
    let control_listener = if with_control {
        Some(bind_stream(&config.control_socket, 0o600)?)
    } else {
        None
    };
    let host_listener = bind_stream(&host_control, 0o666)?;
    let session_listener = bind_stream(&session_control, 0o666)?;

    let producer_engine = engine.clone();
    let producer_writers = writers.clone();
    let sockets = Arc::new(Mutex::new(HashMap::new()));
    let sockets_for_accept = Arc::clone(&sockets);
    let producer_shutdown = shutdown.clone();
    let producer_plane = render_plane.clone();
    let producer_thread = thread::Builder::new()
        .name("seatloomd-producer-accept".to_string())
        .spawn(move || {
            accept_producers(
                producer_listener,
                producer_engine,
                producer_writers,
                sockets_for_accept,
                producer_shutdown,
                producer_plane,
            )
        })?;
    let host_connections: HostConnections = domain_hosts.lanes().clone();
    let gpu_switch = Arc::new(Mutex::new(GpuSwitchControl::new()));
    let control_shared = ControlShared {
        authority_uid: config.authority_uid,
        engine: engine.clone(),
        writers: writers.clone(),
        trusted: trusted_inputs.clone(),
        commands: display_commands.clone(),
        managed: Arc::new(AtomicBool::new(managed_display)),
        vt_proof: vt_proof.clone(),
        domain_hosts: domain_hosts.clone(),
        host_connections: host_connections.clone(),
        next_host_connection: Arc::new(AtomicU64::new(1)),
        render_plane: render_plane.clone(),
        gpu_switch: gpu_switch.clone(),
    };
    let control_shutdown = shutdown.clone();
    let mut threads = vec![producer_thread];
    if let Some(listener) = control_listener {
        let shared = control_shared.clone();
        let shutdown = control_shutdown.clone();
        threads.push(
            thread::Builder::new()
                .name("seatloomd-control-accept".to_string())
                .spawn(move || {
                    accept_control(listener, ControlChannel::Supervisor, shared, shutdown)
                })?,
        );
    }
    let host_shutdown = shutdown.clone();
    let host_shared = control_shared.clone();
    threads.push(
        thread::Builder::new()
            .name("seatloomd-host-control-accept".to_string())
            .spawn(move || {
                accept_control(
                    host_listener,
                    ControlChannel::Host,
                    host_shared,
                    host_shutdown,
                )
            })?,
    );
    let session_shutdown = shutdown.clone();
    let session_shared = control_shared;
    threads.push(
        thread::Builder::new()
            .name("seatloomd-session-control-accept".to_string())
            .spawn(move || {
                accept_control(
                    session_listener,
                    ControlChannel::Session,
                    session_shared,
                    session_shutdown,
                )
            })?,
    );

    Ok(DaemonHandle {
        config,
        engine,
        revocation,
        domain_hosts,
        host_connections,
        writers,
        shutdown,
        threads: Mutex::new(threads),
        sockets,
        stopped: AtomicBool::new(false),
        trusted_inputs,
        display_commands,
        managed: managed_display,
        vt_proof,
        render_plane,
        gpu_switch,
    })
}

fn errno_io(errno: nix::errno::Errno) -> io::Error {
    io::Error::from_raw_os_error(errno as i32)
}

fn bind_seqpacket(path: &Path) -> io::Result<OwnedFd> {
    let fd = socket(
        AddressFamily::Unix,
        SockType::SeqPacket,
        SockFlag::SOCK_CLOEXEC,
        None,
    )
    .map_err(errno_io)?;
    let address = UnixAddr::new(path).map_err(errno_io)?;
    bind(fd.as_raw_fd(), &address).map_err(errno_io)?;
    listen(&fd, Backlog::new(64).map_err(errno_io)?).map_err(errno_io)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    nix::fcntl::fcntl(
        fd.as_raw_fd(),
        nix::fcntl::FcntlArg::F_SETFL(nix::fcntl::OFlag::O_NONBLOCK),
    )
    .map_err(errno_io)?;
    Ok(fd)
}

fn bind_stream(path: &Path, mode: u32) -> io::Result<std::os::unix::net::UnixListener> {
    let listener = std::os::unix::net::UnixListener::bind(path)?;
    listener.set_nonblocking(true)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    Ok(listener)
}

fn accept_producers(
    listener: OwnedFd,
    engine: Arc<Mutex<Engine>>,
    writers: Writers,
    sockets: Arc<Mutex<HashMap<u64, OwnedFd>>>,
    shutdown: Arc<AtomicBool>,
    render_plane: Option<Arc<Mutex<RenderPlane>>>,
) {
    while !shutdown.load(Ordering::SeqCst) {
        match accept(listener.as_raw_fd()) {
            Ok(raw) => {
                // SAFETY: accept returned a new descriptor owned by us.
                let fd = unsafe { OwnedFd::from_raw_fd(raw) };
                spawn_producer_connection(
                    fd,
                    engine.clone(),
                    writers.clone(),
                    Some(sockets.clone()),
                    render_plane.clone(),
                );
            }
            Err(nix::errno::Errno::EAGAIN) => thread::sleep(Duration::from_millis(20)),
            Err(nix::errno::Errno::EINTR) => continue,
            Err(_) => break,
        }
    }
}

fn spawn_producer_connection(
    fd: OwnedFd,
    engine: Arc<Mutex<Engine>>,
    writers: Writers,
    sockets: Option<Arc<Mutex<HashMap<u64, OwnedFd>>>>,
    render_plane: Option<Arc<Mutex<RenderPlane>>>,
) {
    let credentials = match getsockopt(&fd, sockopt::PeerCredentials) {
        Ok(credentials) => credentials,
        Err(_) => return,
    };
    let pid = credentials.pid() as u32;
    let uid = credentials.uid() as u32;
    let gid = credentials.gid() as u32;
    let start_time = process_start_time(pid);
    let connection = engine
        .lock()
        .expect("engine lock")
        .open_connection(PeerIdentity {
            pid,
            uid,
            gid,
            start_time,
        });
    let writer_fd = match fd.try_clone() {
        Ok(writer_fd) => writer_fd,
        Err(_) => return,
    };
    let (sender, receiver) = mpsc::channel();
    writers
        .lock()
        .expect("writers lock")
        .insert(connection, sender.clone());
    if let Some(sockets) = sockets {
        sockets
            .lock()
            .expect("sockets lock")
            .insert(connection, writer_fd.try_clone().expect("clone socket"));
    }
    let writer_thread = thread::Builder::new()
        .name(format!("seatloomd-producer-writer-{connection}"))
        .spawn(move || writer_loop(writer_fd, receiver));
    if writer_thread.is_err() {
        writers.lock().expect("writers lock").remove(&connection);
        return;
    }
    let reader_engine = engine.clone();
    let reader_writers = writers.clone();
    let reader_sender = sender;
    let reader_thread = thread::Builder::new()
        .name(format!("seatloomd-producer-reader-{connection}"))
        .spawn(move || {
            reader_loop(
                fd,
                connection,
                reader_engine.clone(),
                reader_sender,
                render_plane,
            );
            reader_engine
                .lock()
                .expect("engine lock")
                .disconnect(connection);
            reader_writers
                .lock()
                .expect("writers lock")
                .remove(&connection);
        });
    if reader_thread.is_err() {
        writers.lock().expect("writers lock").remove(&connection);
    }
}

fn writer_loop(fd: OwnedFd, receiver: mpsc::Receiver<WriterCommand>) {
    while let Ok(command) = receiver.recv() {
        match command {
            WriterCommand::Messages(messages) => {
                for message in messages {
                    if send_packet(&fd, &message).is_err() {
                        break;
                    }
                }
            }
            WriterCommand::Close => break,
        }
    }
    let _ = shutdown(fd.as_raw_fd(), Shutdown::Both);
}

fn reader_loop(
    fd: OwnedFd,
    connection: u64,
    engine: Arc<Mutex<Engine>>,
    sender: Sender<WriterCommand>,
    render_plane: Option<Arc<Mutex<RenderPlane>>>,
) {
    loop {
        let packet = match recv_packet(&fd) {
            Ok(Some(packet)) => packet,
            Ok(None) => break,
            Err(_) => break,
        };
        let (bytes, fds) = packet;
        let (header, payload) = match parse_record(&bytes, fds.len()) {
            Ok(parsed) => parsed,
            Err(err) => {
                let _ = sender.send(WriterCommand::Messages(vec![wire_error(&err)]));
                let _ = sender.send(WriterCommand::Close);
                return;
            }
        };
        let message = match Message::decode_payload(header.kind, payload) {
            Ok(message) => message,
            Err(err) => {
                let _ = sender.send(WriterCommand::Messages(vec![wire_error(&err)]));
                let _ = sender.send(WriterCommand::Close);
                return;
            }
        };
        // Hold the engine lock across the send: event ids are allocated under
        // it, so this is what keeps enqueue order equal to id order and stops a
        // finer-grained change event from being discarded as out of order.
        let mut guard = engine.lock().expect("engine lock");
        let mut rejected = None;
        let mut recovery_gpus: Vec<GpuId> = Vec::new();
        if let (Some(plane), Message::SubmitBuffer(submit)) = (render_plane.as_ref(), &message) {
            if let Some(domain) = guard.connection_domain(connection) {
                let plane_guard = plane.lock().expect("render plane lock");
                recovery_gpus
                    .extend(plane_guard.bound_gpus_for_domain_output(domain, submit.output_id));
            }
            if !recovery_gpus.is_empty()
                && plane
                    .lock()
                    .expect("render plane lock")
                    .has_pending_recovery(&recovery_gpus)
            {
                drop(guard);
                pump_recoveries_for(plane, &recovery_gpus);
                guard = engine.lock().expect("engine lock");
            }
            match guard.prevalidate_submit(
                connection,
                header.request_id,
                header.generation,
                submit,
                &fds,
            ) {
                Ok((output_generation, path)) => {
                    {
                        let mut plane_guard = plane.lock().expect("render plane lock");
                        crate::server::sync_m4_output_evidence(&guard, &mut plane_guard);
                    }
                    if path != PresentationPath::DirectScanout {
                        let domain = guard.connection_domain(connection);
                        let descriptor =
                            guard.connection_buffer_descriptor(connection, submit.buffer_id);
                        match (domain, descriptor) {
                            (Some(domain), Some(descriptor)) => {
                                // Trusted layers are not composited by this ordinary
                                // path, so Domain content must never cover or scan out
                                // around an active trusted layer.
                                let prepared = if guard.output_has_trusted_layer(submit.output_id) {
                                    Err(crate::render_plane::PlaneRejection {
                                        reason: Reason::Unavailable,
                                        detail:
                                            "domain content cannot cover an active trusted layer"
                                                .to_string(),
                                    })
                                } else {
                                    plane.lock().expect("render plane lock").prepare_submission(
                                        connection,
                                        header.request_id,
                                        domain,
                                        &descriptor,
                                        submit,
                                    )
                                };
                                if let Err(rejection) = prepared {
                                    rejected = Some(rejection);
                                }
                                let (task, hardware_task) = {
                                    let plane_guard = plane.lock().expect("render plane lock");
                                    (
                                        plane_guard
                                            .software_task_pending(connection, submit.frame_id)
                                            .then(|| {
                                                plane_guard.software_task_paths(
                                                    connection,
                                                    submit.frame_id,
                                                )
                                            }),
                                        plane_guard
                                            .hardware_task_pending(connection, submit.frame_id),
                                    )
                                };
                                if rejected.is_none() {
                                    if let Some((input, output)) = task {
                                        if let Some(directory) = input.parent() {
                                            let _ = std::fs::create_dir_all(directory);
                                        }
                                        if guard
                                            .export_buffer_plane(
                                                connection,
                                                submit.buffer_id,
                                                &input,
                                            )
                                            .is_none()
                                        {
                                            let detail =
                                                "cannot export software task input".to_string();
                                            plane
                                                .lock()
                                                .expect("render plane lock")
                                                .cancel_software_submission(
                                                    connection,
                                                    submit.frame_id,
                                                    &detail,
                                                );
                                            rejected = Some(crate::render_plane::PlaneRejection {
                                                reason: Reason::Unavailable,
                                                detail,
                                            });
                                        } else {
                                            let task = plane
                                                .lock()
                                                .expect("render plane lock")
                                                .execute_software_task_for_submission(
                                                    connection,
                                                    submit.frame_id,
                                                    domain,
                                                    &descriptor,
                                                );
                                            match task {
                                                Ok(_) => {
                                                    if guard
                                                        .install_render_product(
                                                            connection,
                                                            submit.buffer_id,
                                                            submit.frame_id,
                                                            &output,
                                                        )
                                                        .is_none()
                                                    {
                                                        let detail =
                                                            "cannot install software task product"
                                                                .to_string();
                                                        plane
                                                            .lock()
                                                            .expect("render plane lock")
                                                            .cancel_software_submission(
                                                                connection,
                                                                submit.frame_id,
                                                                &detail,
                                                            );
                                                        rejected = Some(
                                                            crate::render_plane::PlaneRejection {
                                                                reason: Reason::Unavailable,
                                                                detail,
                                                            },
                                                        );
                                                    }
                                                }
                                                Err(rejection) => rejected = Some(rejection),
                                            }
                                        }
                                    } else if hardware_task {
                                        let acquire_fence =
                                            fds.first().and_then(|fd| fd.try_clone().ok());
                                        let buffer_fds = guard
                                            .connection_buffer_fds(connection, submit.buffer_id);
                                        match (buffer_fds, acquire_fence) {
                                            (Some(buffer_fds), Some(acquire_fence)) => {
                                                let dispatch = plane
                                                .lock()
                                                .expect("render plane lock")
                                                .begin_hardware_task_for_submission(
                                                    crate::render_plane::HardwareTaskSubmission {
                                                        connection,
                                                        frame_id: submit.frame_id,
                                                        domain,
                                                        output_generation,
                                                        descriptor: &descriptor,
                                                        buffer_fds,
                                                        acquire_fence: Some(acquire_fence),
                                                    },
                                                );
                                                match dispatch {
                                                    Ok(dispatch) => {
                                                        if !recovery_gpus.contains(&dispatch.gpu())
                                                        {
                                                            recovery_gpus.push(dispatch.gpu());
                                                        }
                                                        // Worker IPC may wait on a slow GPU; release
                                                        // both daemon locks so unrelated requests
                                                        // keep making progress (C-99).
                                                        drop(guard);
                                                        let outcome = dispatch.execute();
                                                        let task = plane
                                                            .lock()
                                                            .expect("render plane lock")
                                                            .finish_hardware_task(
                                                                connection,
                                                                submit.frame_id,
                                                                outcome,
                                                            );
                                                        guard = engine.lock().expect("engine lock");
                                                        match task {
                                                            Ok(result) => {
                                                                let revalidated = guard
                                                                    .prevalidate_submit(
                                                                        connection,
                                                                        header.request_id,
                                                                        header.generation,
                                                                        submit,
                                                                        &fds,
                                                                    );
                                                                let still_valid =
                                                                    revalidated.is_ok();
                                                                let product =
                                                                    result.receipt.product.as_ref();
                                                                let product_fd =
                                                                    if product.is_some() {
                                                                        result
                                                                            .product_fds
                                                                            .into_iter()
                                                                            .next()
                                                                    } else {
                                                                        None
                                                                    };
                                                                let installed = still_valid
                                                            && match (product, product_fd) {
                                                                (Some(product), Some(fd)) => guard
                                                                    .install_render_product_fd(
                                                                        connection,
                                                                        submit.buffer_id,
                                                                        submit.frame_id,
                                                                        fd,
                                                                        product,
                                                                    )
                                                                    .is_some(),
                                                                _ => false,
                                                            };
                                                                if !still_valid {
                                                                    let (reason, detail) = revalidated
                                                                .err()
                                                                .unwrap_or((
                                                                    Reason::Unavailable,
                                                                    "hardware submission state changed",
                                                                ));
                                                                    let detail = detail.to_string();
                                                                    plane
                                                                        .lock()
                                                                        .expect("render plane lock")
                                                                        .cancel_hardware_submission(
                                                                            connection,
                                                                            submit.frame_id,
                                                                            &detail,
                                                                        );
                                                                    rejected = Some(
                                                                crate::render_plane::PlaneRejection {
                                                                    reason,
                                                                    detail,
                                                                },
                                                            );
                                                                } else if !installed {
                                                                    let detail =
                                                                "cannot install hardware task product"
                                                                    .to_string();
                                                                    plane
                                                                        .lock()
                                                                        .expect("render plane lock")
                                                                        .cancel_hardware_submission(
                                                                            connection,
                                                                            submit.frame_id,
                                                                            &detail,
                                                                        );
                                                                    rejected = Some(crate::render_plane::PlaneRejection {
                                                                reason: Reason::Unavailable,
                                                                detail,
                                                            });
                                                                }
                                                            }
                                                            Err(rejection) => {
                                                                rejected = Some(rejection)
                                                            }
                                                        }
                                                    }
                                                    Err(rejection) => rejected = Some(rejection),
                                                }
                                            }
                                            _ => {
                                                let detail =
                                                    "cannot obtain hardware task descriptors"
                                                        .to_string();
                                                plane
                                                    .lock()
                                                    .expect("render plane lock")
                                                    .cancel_hardware_submission(
                                                        connection,
                                                        submit.frame_id,
                                                        &detail,
                                                    );
                                                rejected =
                                                    Some(crate::render_plane::PlaneRejection {
                                                        reason: Reason::Unavailable,
                                                        detail,
                                                    });
                                            }
                                        }
                                    }
                                }
                            }
                            _ => {
                                rejected = Some(crate::render_plane::PlaneRejection {
                                    reason: Reason::Unavailable,
                                    detail: "domain or buffer descriptor unavailable".to_string(),
                                });
                            }
                        }
                    }
                }
                Err((reason, detail)) => {
                    drop(guard);
                    let wire = WireMessage {
                        message: Message::Error(ProtocolError {
                            reason,
                            detail: Some(detail.to_string()),
                            request_complete: true,
                        }),
                        request_id: header.request_id,
                        generation: header.generation,
                    };
                    if sender.send(WriterCommand::Messages(vec![wire])).is_err() {
                        return;
                    }
                    continue;
                }
            }
        }
        if let Some(rejection) = rejected {
            drop(guard);
            let wire = WireMessage {
                message: Message::Error(ProtocolError {
                    reason: rejection.reason,
                    detail: None,
                    request_complete: true,
                }),
                request_id: header.request_id,
                generation: header.generation,
            };
            if sender.send(WriterCommand::Messages(vec![wire])).is_err() {
                return;
            }
            continue;
        }
        let outcome = guard.handle(
            connection,
            Inbound {
                message,
                request_id: header.request_id,
                generation: header.generation,
                fds,
            },
        );
        drop(guard);
        let guard = engine.lock().expect("engine lock");
        if let Some(plane) = render_plane.as_ref() {
            let (scanout_complete, copy_complete) = guard.last_flip_evidence();
            plane.lock().expect("render plane lock").observe_outcome(
                connection,
                &outcome.out,
                scanout_complete,
                copy_complete,
            );
        }
        let sent = sender.send(WriterCommand::Messages(outcome.out)).is_ok();
        drop(guard);
        if !sent {
            return;
        }
        if outcome.close {
            let _ = sender.send(WriterCommand::Close);
            return;
        }
    }
}

fn wire_error(err: &WireError) -> WireMessage {
    let reason = match err {
        WireError::UnsupportedMajor(_) => Reason::Unsupported,
        _ => Reason::Invalid,
    };
    WireMessage {
        message: Message::Error(ProtocolError {
            reason,
            detail: Some(err.code().to_string()),
            request_complete: false,
        }),
        request_id: 0,
        generation: 0,
    }
}

/// Push the Engine's current M-4 output evidence into the render plane. Called
/// while the Engine lock is held and before probe publication or ticket
/// admission, so a generation change withdraws stale output combinations.
pub(crate) fn sync_m4_output_evidence(engine: &seatloom_core::Engine, plane: &mut RenderPlane) {
    for output_id in engine.output_ids() {
        if let Some(evidence) = engine.m4_output_evidence(output_id) {
            plane.sync_output_generation(output_id, evidence.output_generation);
            plane.sync_m4_output_evidence(evidence);
        }
    }
}

/// Run only the recoveries queued for the GPUs affected by this request. A
/// request for another GPU can never claim the global queue head, and every
/// blocking Worker probe/retirement runs with the shared daemon locks released.
fn pump_recoveries_for(plane: &Arc<Mutex<RenderPlane>>, gpus: &[GpuId]) {
    if gpus.is_empty() {
        return;
    }
    for gpu in gpus {
        loop {
            let dispatch = plane
                .lock()
                .expect("render plane lock")
                .take_pending_recovery(*gpu);
            let Some(dispatch) = dispatch else {
                break;
            };
            let run = dispatch.run();
            let finish = plane
                .lock()
                .expect("render plane lock")
                .finish_api_recovery(run);
            let mut retry = finish.retry;
            while let Some(dispatch) = retry {
                let run = dispatch.run();
                let finish = plane
                    .lock()
                    .expect("render plane lock")
                    .finish_api_recovery(run);
                retry = finish.retry;
            }
        }
    }
    for gpu in gpus {
        let should_retire = plane
            .lock()
            .expect("render plane lock")
            .take_pending_retire(*gpu);
        if should_retire {
            let provider = plane.lock().expect("render plane lock").render_provider();
            provider.retire_worker(*gpu);
        }
    }
}

/// Run reset/hotplug dispatch batches outside every shared lock; each step
/// only claims the next lock long enough for state changes or publication.
pub(crate) fn run_recovery_dispatches(
    plane: &Arc<Mutex<RenderPlane>>,
    mut dispatches: Vec<crate::render_plane::ApiRecoveryDispatch>,
) {
    while let Some(dispatch) = dispatches.pop() {
        let run = dispatch.run();
        let finish = plane
            .lock()
            .expect("render plane lock")
            .finish_api_recovery(run);
        if let Some(retry) = finish.retry {
            dispatches.push(retry);
        }
    }
}

pub(crate) fn run_software_probe(
    plane: &Arc<Mutex<RenderPlane>>,
    dispatch: Option<crate::render_plane::SoftwareProbeDispatch>,
) {
    let Some(dispatch) = dispatch else {
        return;
    };
    let evidence = dispatch.run();
    plane
        .lock()
        .expect("render plane lock")
        .finish_software_probe(&dispatch, evidence);
}

fn send_packet(fd: &OwnedFd, message: &WireMessage) -> io::Result<()> {
    let bytes = encode_record(&message.message, message.request_id, message.generation, 0)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.code()))?;
    let iov = [std::io::IoSlice::new(&bytes)];
    let sent =
        sendmsg::<()>(fd.as_raw_fd(), &iov, &[], MsgFlags::MSG_NOSIGNAL, None).map_err(errno_io)?;
    if sent != bytes.len() {
        return Err(io::Error::new(io::ErrorKind::WriteZero, "short send"));
    }
    Ok(())
}

fn recv_packet(fd: &OwnedFd) -> io::Result<Option<(Vec<u8>, Vec<OwnedFd>)>> {
    let mut buf = vec![0u8; HEADER_LEN + MAX_PAYLOAD];
    let mut cmsg_buf = Vec::with_capacity(nix::sys::socket::cmsg_space::<RawFd>() * MAX_FDS);
    let (bytes_received, truncated, fds) = {
        let mut iov = [std::io::IoSliceMut::new(&mut buf)];
        let msg = recvmsg::<()>(
            fd.as_raw_fd(),
            &mut iov,
            Some(&mut cmsg_buf),
            MsgFlags::MSG_CMSG_CLOEXEC,
        )
        .map_err(errno_io)?;
        let mut fds = Vec::new();
        for cmsg in msg.cmsgs().map_err(errno_io)? {
            if let ControlMessageOwned::ScmRights(list) = cmsg {
                for raw in list {
                    // SAFETY: SCM_RIGHTS descriptors are owned by this process.
                    fds.push(unsafe { OwnedFd::from_raw_fd(raw) });
                }
            }
        }
        (msg.bytes, msg.flags.contains(MsgFlags::MSG_TRUNC), fds)
    };
    if bytes_received == 0 {
        return Ok(None);
    }
    if truncated {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "record exceeds the protocol limit",
        ));
    }
    Ok(Some((buf[..bytes_received].to_vec(), fds)))
}

#[derive(Clone)]
struct ControlShared {
    authority_uid: u32,
    engine: Arc<Mutex<Engine>>,
    writers: Writers,
    trusted: TrustedInputQueue,
    commands: DisplayCommandQueue,
    managed: Arc<AtomicBool>,
    vt_proof: Option<Arc<VtProof>>,
    domain_hosts: SharedDomainHosts,
    host_connections: HostConnections,
    next_host_connection: Arc<AtomicU64>,
    render_plane: Option<Arc<Mutex<RenderPlane>>>,
    gpu_switch: Arc<Mutex<GpuSwitchControl>>,
}

fn accept_control(
    listener: std::os::unix::net::UnixListener,
    channel: ControlChannel,
    shared: ControlShared,
    shutdown: Arc<AtomicBool>,
) {
    while !shutdown.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _)) => {
                let shared = shared.clone();
                let _ = thread::Builder::new()
                    .name("seatloomd-control-connection".to_string())
                    .spawn(move || control_connection(stream, channel, shared));
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20));
            }
            Err(_) => break,
        }
    }
}

struct HostLaneGuard {
    connections: HostConnections,
    id: u64,
}

impl Drop for HostLaneGuard {
    fn drop(&mut self) {
        self.connections
            .lock()
            .expect("host connections lock")
            .remove(&self.id);
    }
}

fn notify_host_retired(connections: &HostConnections, domain: u64, generation: HostGeneration) {
    domain::notify_lane_retired(connections, domain, generation);
}

fn close_all_host_lanes(connections: &HostConnections) {
    domain::close_all_lanes(connections);
}

fn close_host_lane(connections: &HostConnections, id: u64) {
    domain::close_one_lane(connections, id);
}

fn update_host_binding(connections: &HostConnections, id: u64, binding: Option<HostLaneBinding>) {
    domain::set_lane_binding(connections, id, binding);
}

fn host_connection_binding(connections: &HostConnections, id: u64) -> Option<HostLaneBinding> {
    domain::lane_binding(connections, id)
}

/// A host lane closed. Only a connection that was bound to a specific host
/// generation can settle it; an unbound or already-replaced connection is
/// ignored, and a stale generation cannot revoke a successor.
fn settle_host_lane(shared: &ControlShared, peer: ControlPeer, connection_id: Option<u64>) {
    let binding = connection_id
        .and_then(|id| host_connection_binding(&shared.host_connections, id))
        .map(|binding| (binding.domain, binding.generation));
    domain::settle_host_channel_eof(&shared.domain_hosts, &shared.engine, peer, binding);
}

fn control_connection(
    mut stream: std::os::unix::net::UnixStream,
    channel: ControlChannel,
    shared: ControlShared,
) {
    let peer = getsockopt(&stream, sockopt::PeerCredentials)
        .ok()
        .and_then(|credentials| {
            let uid = credentials.uid();
            let pid = credentials.pid() as u32;
            if pid == 0 {
                return None;
            }
            if channel == ControlChannel::Supervisor && uid != shared.authority_uid {
                return None;
            }
            Some(ControlPeer {
                channel,
                pid,
                start_time: process_start_time(pid)?,
                uid,
            })
        });
    let Some(peer) = peer else {
        let _ = control::write_response(
            &mut stream,
            &ControlResponse::Err {
                error: "unauthorized".to_string(),
            },
        );
        return;
    };
    let connection_id = if channel == ControlChannel::Host {
        let Ok(clone) = stream.try_clone() else {
            return;
        };
        let id = shared.next_host_connection.fetch_add(1, Ordering::SeqCst);
        domain::insert_lane(&shared.host_connections, id, clone);
        Some(id)
    } else {
        None
    };
    let _host_lane_guard = connection_id.map(|id| HostLaneGuard {
        connections: Arc::clone(&shared.host_connections),
        id,
    });
    loop {
        let (request, seat) = match control::read_request_with_seat(&mut stream) {
            Ok(Some((request, seat))) => (request, seat),
            Ok(None) => {
                if channel == ControlChannel::Host {
                    settle_host_lane(&shared, peer, connection_id);
                }
                return;
            }
            Err(_) => {
                let _ = control::write_response(
                    &mut stream,
                    &ControlResponse::Err {
                        error: "invalid request".to_string(),
                    },
                );
                if channel == ControlChannel::Host {
                    settle_host_lane(&shared, peer, connection_id);
                }
                return;
            }
        };
        let host_request = match &request {
            ControlRequest::GetHostBinding { domain } => Some((*domain, None)),
            ControlRequest::PublishDomainEndpoints {
                domain,
                host_generation,
                ..
            } => Some((*domain, Some(*host_generation))),
            _ => None,
        };
        let mut retired: Vec<(u64, HostGeneration)> = Vec::new();
        let response = if channel == ControlChannel::Supervisor {
            handle_control_request_with_render(
                request,
                &shared.engine,
                &shared.writers,
                &shared.trusted,
                &shared.commands,
                seat,
                shared.managed.load(Ordering::SeqCst),
                shared.vt_proof.as_ref(),
                &shared.domain_hosts,
                peer,
                &mut retired,
                shared.render_plane.as_ref(),
                Some(&shared.gpu_switch),
            )
        } else {
            match domain::handle_domain_request(
                request,
                &shared.domain_hosts,
                peer,
                &shared.engine,
                &mut retired,
            ) {
                Ok(response) => response,
                Err(_) => ControlResponse::Err {
                    error: "unauthorized".to_string(),
                },
            }
        };
        let succeeded = matches!(
            response,
            ControlResponse::Ok { .. } | ControlResponse::Host { .. }
        );
        if succeeded && channel == ControlChannel::Host {
            if let Some((domain, generation)) = host_request {
                let generation = generation.or_else(|| {
                    shared
                        .domain_hosts
                        .lock()
                        .expect("domain host lock")
                        .current_host(domain)
                        .map(|host| host.generation)
                });
                if let (Some(id), Some(generation)) = (connection_id, generation) {
                    update_host_binding(
                        &shared.host_connections,
                        id,
                        Some(HostLaneBinding { domain, generation }),
                    );
                }
            }
        }
        // Closing the retired host lane is driven by the generation this
        // settlement actually retired, and runs before the response write so
        // a blocked or lost response cannot keep the old binding alive. A
        // host lane that reported its own loss still receives the response
        // first, then closes regardless of whether that write succeeded.
        let self_binding =
            connection_id.and_then(|id| host_connection_binding(&shared.host_connections, id));
        let mut deferred_self_close = false;
        for (domain, generation) in retired.drain(..) {
            let target = HostLaneBinding { domain, generation };
            if self_binding == Some(target) {
                deferred_self_close = true;
            } else {
                notify_host_retired(&shared.host_connections, domain, generation);
            }
        }
        let write_ok = control::write_response(&mut stream, &response).is_ok();
        if deferred_self_close {
            if let Some(id) = connection_id {
                close_host_lane(&shared.host_connections, id);
            }
            return;
        }
        if !write_ok {
            // The ledger settlement above already happened; closing bound
            // host and protocol lanes must not depend on the response
            // reaching the requester.
            if channel == ControlChannel::Host {
                settle_host_lane(&shared, peer, connection_id);
            }
            return;
        }
    }
}

#[allow(clippy::too_many_arguments)]
#[cfg(test)]
fn handle_control_request(
    request: ControlRequest,
    engine: &Arc<Mutex<Engine>>,
    writers: &Writers,
    trusted: &TrustedInputQueue,
    commands: &DisplayCommandQueue,
    seat: Option<SeatTarget>,
    dm_mode: bool,
    vt_proof: Option<&Arc<VtProof>>,
    domain_hosts: &SharedDomainHosts,
    peer: ControlPeer,
    retired: &mut Vec<(u64, HostGeneration)>,
) -> ControlResponse {
    handle_control_request_with_render(
        request,
        engine,
        writers,
        trusted,
        commands,
        seat,
        dm_mode,
        vt_proof,
        domain_hosts,
        peer,
        retired,
        None,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn handle_control_request_with_render(
    request: ControlRequest,
    engine: &Arc<Mutex<Engine>>,
    writers: &Writers,
    trusted: &TrustedInputQueue,
    commands: &DisplayCommandQueue,
    seat: Option<SeatTarget>,
    dm_mode: bool,
    _vt_proof: Option<&Arc<VtProof>>,
    domain_hosts: &SharedDomainHosts,
    peer: ControlPeer,
    retired: &mut Vec<(u64, HostGeneration)>,
    render_plane: Option<&Arc<Mutex<RenderPlane>>>,
    gpu_switch: Option<&Arc<Mutex<GpuSwitchControl>>>,
) -> ControlResponse {
    // Domain-host operations carry their own peer proof and are admitted only
    // through the domain-host service, never through the display-manager
    // low-level drain.
    let request = match domain::handle_domain_request(request, domain_hosts, peer, engine, retired)
    {
        Ok(response) => return response,
        Err(other) => *other,
    };
    if dm_mode && manages_low_level(&request) {
        return ControlResponse::Err {
            error: "managed".to_string(),
        };
    }
    match request {
        ControlRequest::GrantLogin {
            login_instance,
            login_generation,
            domain,
            seat,
            uid,
            authorized_outputs,
        } => {
            let granted = engine.lock().expect("engine lock").grant_login(LoginGrant {
                login_instance,
                login_generation,
                domain,
                seat,
                uid,
                authorized_outputs,
            });
            match granted {
                Ok(()) => {
                    let scope = HostScope {
                        login_instance,
                        login_generation,
                        domain,
                        seat,
                        uid,
                    };
                    if let Err(error) = domain::register_login(domain_hosts, scope) {
                        return crate::domain::host_error_response(error);
                    }
                    domain_hosts.start_supervised_host(scope);
                    if let Some(plane) = render_plane {
                        plane
                            .lock()
                            .expect("render plane lock")
                            .login_domain(domain, seat);
                    }
                    ControlResponse::Ok { credential: None }
                }
                Err(err) => control_error(err),
            }
        }
        ControlRequest::IssueCredential {
            login_instance,
            login_generation,
            process_pid,
            process_start_time,
            role,
            purpose,
            domain,
            seat,
        } => {
            match engine
                .lock()
                .expect("engine lock")
                .issue_credential(IssueRequest {
                    login_instance,
                    login_generation,
                    process_pid,
                    process_start_time,
                    role,
                    purpose,
                    domain,
                    seat,
                }) {
                Ok(credential) => ControlResponse::Ok {
                    credential: Some(credential),
                },
                Err(err) => control_error(err),
            }
        }
        ControlRequest::SeatStatus => {
            let engine = engine.lock().expect("engine lock");
            let quarantined_outputs = engine
                .output_ids()
                .into_iter()
                .filter(|output_id| engine.is_output_quarantined(*output_id))
                .collect();
            ControlResponse::Seat {
                seat_id: engine.seat_id(),
                seat_generation: engine.system().lifecycle().seat_generation(),
                state: engine.system().state().label().to_string(),
                input_sealed: engine.system().is_normal_input_sealed(),
                quarantined_outputs,
                trace_events: engine.trace().events().len(),
            }
        }
        ControlRequest::DisplayLock => {
            match enqueue_display_action(commands, engine, seat, dm_mode, DisplayCommand::Lock) {
                Ok(()) => ControlResponse::Ok { credential: None },
                Err(reason) => ControlResponse::Err {
                    error: reason.to_string(),
                },
            }
        }
        ControlRequest::DisplayLogout => {
            match enqueue_display_action(commands, engine, seat, dm_mode, DisplayCommand::Logout) {
                Ok(()) => ControlResponse::Ok { credential: None },
                Err(reason) => ControlResponse::Err {
                    error: reason.to_string(),
                },
            }
        }
        ControlRequest::SeatLock {
            trusted_coverage_proven,
            stop_scan_proven,
        } => {
            let step = engine.lock().expect("engine lock").system_mut().lock(
                seatloom_core::TransitionProof::complete(trusted_coverage_proven, stop_scan_proven),
            );
            step_response(step, engine)
        }
        ControlRequest::SeatUnlock { challenge_current } => {
            let step = engine
                .lock()
                .expect("engine lock")
                .system_mut()
                .unlock_authenticated(challenge_current);
            step_response(step, engine)
        }
        ControlRequest::SeatLogout {
            trusted_coverage_proven,
            stop_scan_proven,
        } => {
            let step = engine.lock().expect("engine lock").system_mut().logout(
                seatloom_core::TransitionProof::complete(trusted_coverage_proven, stop_scan_proven),
            );
            step_response(step, engine)
        }
        ControlRequest::SeatVtYield { .. } | ControlRequest::SeatVtResume { .. } => {
            ControlResponse::Err {
                error: "unavailable".to_string(),
            }
        }
        ControlRequest::DisplayVtYield { .. } => ControlResponse::Err {
            error: "unavailable".to_string(),
        },
        ControlRequest::SeatHotplug { layout_generation } => {
            let step = engine
                .lock()
                .expect("engine lock")
                .hotplug(layout_generation);
            if let Some(plane) = render_plane {
                let (dispatches, software_probe) = {
                    let guard = engine.lock().expect("engine lock");
                    let mut plane_guard = plane.lock().expect("render plane lock");
                    sync_m4_output_evidence(&guard, &mut plane_guard);
                    (
                        plane_guard.begin_reselect_topology(),
                        plane_guard.begin_software_reprobe_if_display_only(),
                    )
                };
                run_recovery_dispatches(plane, dispatches);
                run_software_probe(plane, software_probe);
            }
            step_response(step, engine)
        }
        ControlRequest::SeatGpuReset => {
            let mut guard = engine.lock().expect("engine lock");
            guard.seal_effects();
            let step = guard.gpu_reset();
            drop(guard);
            if let Some(plane) = render_plane {
                let (dispatches, software_probe) = {
                    let guard = engine.lock().expect("engine lock");
                    let mut plane_guard = plane.lock().expect("render plane lock");
                    sync_m4_output_evidence(&guard, &mut plane_guard);
                    (
                        plane_guard.begin_reset_gpus(),
                        plane_guard.begin_software_reprobe_if_display_only(),
                    )
                };
                run_recovery_dispatches(plane, dispatches);
                run_software_probe(plane, software_probe);
            }
            step_response(step, engine)
        }
        ControlRequest::SeatCompositorLost => {
            let mut guard = engine.lock().expect("engine lock");
            guard.seal_effects();
            let step = guard.system_mut().compositor_disconnected();
            drop(guard);
            step_response(step, engine)
        }
        ControlRequest::SeatControlPlaneLost { safe_state_proven } => {
            let step = engine
                .lock()
                .expect("engine lock")
                .system_mut()
                .control_plane_lost(safe_state_proven);
            step_response(step, engine)
        }
        ControlRequest::SeatControlPlaneRestored => {
            let step = engine
                .lock()
                .expect("engine lock")
                .system_mut()
                .control_plane_restored();
            step_response(step, engine)
        }
        ControlRequest::TrustedLayerShow {
            output_id,
            kind,
            visible_order,
            opaque,
            covers_output,
        } => {
            let kind = match kind.as_str() {
                "safety_base" => seatloom_core::TrustedLayerKind::SafetyBase,
                "greeter" => seatloom_core::TrustedLayerKind::Greeter,
                "lock_screen" => seatloom_core::TrustedLayerKind::LockScreen,
                "recovery" => seatloom_core::TrustedLayerKind::Recovery,
                "blocking_message" => seatloom_core::TrustedLayerKind::BlockingMessage,
                "system_console" => seatloom_core::TrustedLayerKind::SystemConsole,
                "trusted_status_bar" => seatloom_core::TrustedLayerKind::TrustedStatusBar,
                "non_blocking_message" => seatloom_core::TrustedLayerKind::NonBlockingMessage,
                _ => {
                    return ControlResponse::Err {
                        error: "invalid".to_string(),
                    }
                }
            };
            let mut engine = engine.lock().expect("engine lock");
            match engine.show_trusted_layer(output_id, kind, visible_order, opaque, covers_output) {
                Ok(layer) => ControlResponse::Layer {
                    layer_id: layer.layer_id,
                },
                Err(err) => ControlResponse::Err {
                    error: err.to_string(),
                },
            }
        }
        ControlRequest::TrustedLayerHide {
            output_id,
            layer_id,
        } => match engine
            .lock()
            .expect("engine lock")
            .system_mut()
            .hide_trusted_layer(output_id, layer_id)
        {
            Some(_) => ControlResponse::Ok { credential: None },
            None => ControlResponse::Err {
                error: "unavailable".to_string(),
            },
        },
        ControlRequest::QuarantineOutput { output_id, reason } => {
            let reason = match reason.as_str() {
                "stop_scan_unproven" => seatloom_core::QuarantineReason::StopScanUnproven,
                "device_reset" => seatloom_core::QuarantineReason::DeviceReset,
                "unknown_commit_outcome" => seatloom_core::QuarantineReason::UnknownCommitOutcome,
                _ => seatloom_core::QuarantineReason::TrustedCoverageUnproven,
            };
            engine
                .lock()
                .expect("engine lock")
                .quarantine_output(output_id, reason);
            if let Some(plane) = render_plane {
                let engine_guard = engine.lock().expect("engine lock");
                let mut plane_guard = plane.lock().expect("render plane lock");
                crate::server::sync_m4_output_evidence(&engine_guard, &mut plane_guard);
                plane_guard.quarantine_output(output_id);
            }
            ControlResponse::Ok { credential: None }
        }
        ControlRequest::ReprobeOutput {
            output_id,
            generation,
        } => {
            let reprobed = engine
                .lock()
                .expect("engine lock")
                .reprobe_output(output_id, generation);
            if reprobed {
                if let Some(plane) = render_plane {
                    let engine_guard = engine.lock().expect("engine lock");
                    let mut plane_guard = plane.lock().expect("render plane lock");
                    crate::server::sync_m4_output_evidence(&engine_guard, &mut plane_guard);
                    plane_guard.reprobe_output(output_id);
                }
                ControlResponse::Ok { credential: None }
            } else {
                ControlResponse::Err {
                    error: "invalid".to_string(),
                }
            }
        }
        ControlRequest::InputRoute {
            device_id,
            device_generation,
            seat_id,
            seat_generation,
            route_generation,
            authorization_generation,
            trust,
            kind,
            challenge_id,
            challenge_generation,
        } => {
            let trust = match trust.as_str() {
                "trusted" => seatloom_core::InputTrust::Trusted,
                "ordinary" => seatloom_core::InputTrust::Ordinary,
                _ => {
                    return ControlResponse::Err {
                        error: "invalid".to_string(),
                    }
                }
            };
            let kind = match kind.as_str() {
                "pointer" => seatloom_core::InputKind::Pointer,
                "keyboard" => seatloom_core::InputKind::Keyboard,
                "touch" => seatloom_core::InputKind::Touch,
                _ => seatloom_core::InputKind::Other,
            };
            let event = seatloom_core::InputEvent {
                device_id,
                device_generation,
                seat_id,
                seat_generation,
                route_generation,
                authorization_generation,
                trust,
                kind,
                challenge_id,
                challenge_generation,
            };
            match engine
                .lock()
                .expect("engine lock")
                .system_mut()
                .route_input(&event)
            {
                seatloom_core::RouteDecision::Routed(target) => ControlResponse::Route {
                    routed: true,
                    target: Some(match target {
                        seatloom_core::RouteTarget::DomainProducer {
                            domain,
                            producer_id,
                            ..
                        } => format!("domain:{domain}:producer:{producer_id}"),
                        seatloom_core::RouteTarget::TrustedChallenge { challenge_id, .. } => {
                            format!("trusted:{challenge_id}")
                        }
                    }),
                    drop_reason: None,
                },
                seatloom_core::RouteDecision::Dropped(reason) => ControlResponse::Route {
                    routed: false,
                    target: None,
                    drop_reason: Some(format!("{reason:?}")),
                },
            }
        }
        ControlRequest::TraceDump => {
            let engine = engine.lock().expect("engine lock");
            ControlResponse::Trace {
                json: engine.trace_json(),
            }
        }
        ControlRequest::EnableTier { tier } => {
            let decision = engine.lock().expect("engine lock").request_tier(&tier);
            ControlResponse::Tier {
                wire: decision.wire,
                announced: decision.announced,
                spec_status: decision.status,
                evidence: decision.evidence,
                clause: decision.clause.to_string(),
                unlift: decision.unlift.to_string(),
                reason: decision.reason.map(|reason| reason.to_string()),
            }
        }
        ControlRequest::SupportInfo => {
            let engine = engine.lock().expect("engine lock");
            ControlResponse::Support {
                json: crate::support_info::runtime_report(&engine),
            }
        }
        ControlRequest::RenderDiagnostics => match render_plane {
            Some(plane) => ControlResponse::RenderDiagnostics {
                json: plane.lock().expect("render plane lock").diagnostics_json(),
            },
            None => ControlResponse::Err {
                error: "render plane unavailable".to_string(),
            },
        },
        ControlRequest::RevokeDomain { domain, reason } => {
            let reason = Reason::from_name(&reason).unwrap_or(Reason::Unavailable);
            domain_hosts.notify_retired(domain);
            // Keep the cross-account order Engine -> Hosts everywhere.
            let mut guard = engine.lock().expect("engine lock");
            let mut hosts = domain_hosts.lock().expect("domain host lock");
            if !guard.has_domain(domain) {
                return match hosts.retire_domain_by_authority(domain, "revoked") {
                    Ok(loss) => {
                        if let Some(loss) = loss {
                            retired.push((domain, loss.lost_generation));
                        }
                        control_error(ControlError::Unavailable)
                    }
                    Err(LaunchError::NotAvailable) => control_error(ControlError::Unavailable),
                    Err(error) => ControlResponse::Err {
                        error: error.code().to_string(),
                    },
                };
            }
            let mut host_retired = false;
            match hosts.retire_domain_by_authority(domain, "revoked") {
                Ok(loss) => {
                    if let Some(loss) = loss {
                        retired.push((domain, loss.lost_generation));
                    }
                    host_retired = true;
                }
                Err(LaunchError::NotAvailable) => {}
                Err(error) => {
                    return ControlResponse::Err {
                        error: error.code().to_string(),
                    };
                }
            }
            drop(hosts);
            match guard.revoke_domain(domain, reason) {
                Ok(deliveries) => {
                    // Same ordering rule as the input sink: send while the
                    // engine lock is still held, because event ids are
                    // allocated under it.
                    for delivery in deliveries {
                        if let Some(sender) = writers
                            .lock()
                            .expect("writers lock")
                            .get(&delivery.connection)
                        {
                            let _ = sender.send(WriterCommand::Messages(delivery.events));
                        }
                    }
                    if host_retired {
                        // A revoked host is gone: seal its domain route and
                        // candidate rights so no stale producer route survives.
                        guard.host_lost(domain);
                    }
                    drop(guard);
                    if let Some(plane) = render_plane {
                        plane
                            .lock()
                            .expect("render plane lock")
                            .revoke_domain(domain);
                    }
                    ControlResponse::Ok { credential: None }
                }
                Err(err) => control_error(err),
            }
        }
        ControlRequest::InputStatus => ControlResponse::Input {
            enabled: engine.lock().expect("engine lock").input_enabled(),
        },
        ControlRequest::TrustedInputPoll => {
            let current = engine.lock().expect("engine lock").trusted_challenge();
            let mut events = std::mem::take(&mut *trusted.lock().expect("trusted input lock"));
            events
                .retain(|event| current == Some((event.challenge_id, event.challenge_generation)));
            ControlResponse::TrustedInput { events }
        }
        // Cross-GPU switch state lives on the daemon, not in the Engine. Lock
        // order is Engine then render plane then switch, matching producer
        // submission; the plane lock stays held through admission so a GPU or
        // Worker invalidation cannot land between validation and a new ticket.
        request if crate::gpu_switch_control::is_gpu_switch_request(&request) => {
            let Some(gpu_switch) = gpu_switch else {
                return ControlResponse::Err {
                    error: "unavailable".to_string(),
                };
            };
            let engine = engine.lock().expect("engine lock");
            let mut plane = render_plane.map(|plane| plane.lock().expect("render plane lock"));
            gpu_switch.lock().expect("gpu switch lock").handle(
                request,
                &engine,
                plane.as_deref_mut(),
            )
        }
        // Domain-host operations are intercepted before this dispatcher; this
        // arm keeps the match exhaustive if a future caller bypasses it.
        _ => ControlResponse::Err {
            error: "invalid".to_string(),
        },
    }
}

fn step_response(
    step: seatloom_core::LifecycleStep,
    engine: &Arc<Mutex<Engine>>,
) -> ControlResponse {
    let engine = engine.lock().expect("engine lock");
    ControlResponse::Seat {
        seat_id: engine.seat_id(),
        seat_generation: engine.system().lifecycle().seat_generation(),
        state: step.state.label().to_string(),
        input_sealed: step.seal_normal_input,
        quarantined_outputs: Vec::new(),
        trace_events: 0,
    }
}

fn control_error(error: ControlError) -> ControlResponse {
    ControlResponse::Err {
        error: match error {
            ControlError::Unavailable => "unavailable".to_string(),
            ControlError::AlreadyExists => "already_exists".to_string(),
            ControlError::Invalid => "invalid".to_string(),
        },
    }
}

/// UID a daemon should authorize on its control plane by default.
pub fn default_authority_uid() -> u32 {
    nix::unistd::getuid().as_raw()
}

/// Whether device input could be attached at startup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputStartup {
    /// libinput opened and the input worker can run.
    Enabled,
    /// Input was not requested or the automatic path degraded.
    Disabled,
    /// The operator explicitly required libinput and it is unavailable.
    Fatal,
}

/// Resolve the startup policy so `--input auto` degradation is an explicit,
/// observable state rather than a line of log output.
pub fn input_startup_policy(requested: &str, available: bool) -> InputStartup {
    if requested == "none" {
        InputStartup::Disabled
    } else if available {
        InputStartup::Enabled
    } else if requested == "libinput" {
        InputStartup::Fatal
    } else {
        InputStartup::Disabled
    }
}

/// Resolve the startup state from the devices libinput actually opened. The
/// daemon and its tests share this decision so a loaded context with no usable
/// device cannot be published as enabled input.
pub fn input_startup_for_devices(requested: &str, devices: usize) -> InputStartup {
    input_startup_policy(requested, devices > 0)
}

/// One polling step of the daemon input worker: deliver the events, then
/// publish the device count libinput currently holds. Tests drive this same
/// function with a scripted `InputSource`, so removing the publication or
/// treating a count of zero as available fails them.
pub fn pump_input(
    source: &mut dyn InputSource,
    sink: &DeviceInputSink,
    seat_id: u64,
    timeout: Duration,
) -> Result<usize, BackendError> {
    let events = match source.poll(timeout) {
        Ok(events) => events,
        Err(err) => {
            // A poll failure must not skip state publication: a device that
            // disappeared may be exactly why the poll failed.
            sink.set_input_enabled(source.device_count() > 0);
            return Err(err);
        }
    };
    for event in &events {
        let _ = sink.deliver(seat_id, event);
    }
    let devices = source.device_count();
    sink.set_input_enabled(devices > 0);
    Ok(devices)
}

/// Publish the input state on both observable surfaces: the ready file the
/// service manager waits on and the control-plane status.
pub fn apply_input_startup(
    handle: &DaemonHandle,
    startup: InputStartup,
    ready_file: Option<&Path>,
) -> io::Result<()> {
    let enabled = startup == InputStartup::Enabled;
    handle.device_input().set_input_enabled(enabled);
    if let Some(path) = ready_file {
        let state = if enabled { "enabled" } else { "disabled" };
        std::fs::write(path, format!("ready\ninput={state}\n"))?;
    }
    Ok(())
}

/// Requests a managed Seat refuses at the control endpoint. The built-in
/// display manager is the only commit owner there, so these low-level
/// mutations (and caller-supplied presentation proofs) would be a second
/// writer. The display manager's own Lock/Logout entries are `DisplayLock` and
/// `DisplayLogout`, which require a live consumer; the low-level `SeatLock`
/// and `SeatLogout` entries cannot bypass that path.
pub(crate) fn manages_low_level(request: &ControlRequest) -> bool {
    matches!(
        request,
        ControlRequest::GrantLogin { .. }
            | ControlRequest::IssueCredential { .. }
            | ControlRequest::RevokeDomain { .. }
            | ControlRequest::SeatLock { .. }
            | ControlRequest::SeatLogout { .. }
            | ControlRequest::SeatUnlock { .. }
            | ControlRequest::SeatVtYield { .. }
            | ControlRequest::SeatVtResume { .. }
            | ControlRequest::SeatHotplug { .. }
            | ControlRequest::SeatGpuReset
            | ControlRequest::SeatCompositorLost
            | ControlRequest::SeatControlPlaneLost { .. }
            | ControlRequest::SeatControlPlaneRestored
            | ControlRequest::TrustedLayerShow { .. }
            | ControlRequest::TrustedLayerHide { .. }
            | ControlRequest::QuarantineOutput { .. }
            | ControlRequest::ReprobeOutput { .. }
            | ControlRequest::TrustedInputPoll
    )
}

/// Enqueue a privileged display-manager action only while a display manager
/// owns the queue as its live consumer and the request targets the live Seat
/// and generation. A non-managed entry has no consumer, and a wrong or stale
/// target must not be reported as success. Liveness is verified atomically
/// with the enqueue, so an exiting manager's unconsumed actions stay
/// invalidated.
fn enqueue_display_action(
    commands: &DisplayCommandQueue,
    engine: &Arc<Mutex<Engine>>,
    seat: Option<SeatTarget>,
    dm_mode: bool,
    command: DisplayCommand,
) -> Result<(), &'static str> {
    if !dm_mode {
        return Err("no display manager");
    }
    if !commands.has_live_consumer() {
        return Err("no display manager");
    }
    let Some(target) = seat else {
        return Err("seat target required");
    };
    {
        let engine = engine.lock().expect("engine lock");
        if target.seat_id != engine.seat_id()
            || target.seat_generation != engine.system().lifecycle().seat_generation()
        {
            return Err("seat mismatch");
        }
    }
    if commands.enqueue(command) {
        Ok(())
    } else {
        Err("no display manager")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use seatloom_core::{
        CredentialSigner, EngineConfig, HeadlessBackend, ManualClock, OutputConfig, SeatConfig,
    };

    fn fixture() -> (
        Arc<Mutex<Engine>>,
        Writers,
        TrustedInputQueue,
        DisplayCommandQueue,
    ) {
        let clock = Arc::new(ManualClock::new(1));
        let engine = Engine::new(
            EngineConfig::new(SeatConfig {
                seat_id: 1,
                outputs: vec![OutputConfig::standard("primary", 640, 480)],
            }),
            clock.clone(),
            Arc::new(crate::proc::ProcVerifier),
            CredentialSigner::new([1; 32], 1),
            Box::new(HeadlessBackend::new(clock)),
        )
        .expect("engine");
        (
            Arc::new(Mutex::new(engine)),
            Arc::new(Mutex::new(HashMap::new())),
            Arc::new(Mutex::new(Vec::new())),
            DisplayCommandQueue::new(),
        )
    }

    #[test]
    fn managed_display_refuses_low_level_mutations_without_side_effects() {
        let (engine, writers, trusted, commands) = fixture();
        engine
            .lock()
            .expect("engine")
            .display_manager_ready(true, true);
        let challenge_before = engine.lock().expect("engine").system().trusted_challenge();
        let layers_before = engine
            .lock()
            .expect("engine")
            .system()
            .trusted_layers(1)
            .len();
        let requests = vec![
            ControlRequest::GrantLogin {
                login_instance: 1,
                login_generation: 1,
                domain: 1,
                seat: 1,
                uid: 1000,
                authorized_outputs: None,
            },
            ControlRequest::IssueCredential {
                login_instance: 1,
                login_generation: 1,
                process_pid: 42,
                process_start_time: 7,
                role: 1,
                purpose: 1,
                domain: 1,
                seat: 1,
            },
            ControlRequest::RevokeDomain {
                domain: 1,
                reason: "unavailable".to_string(),
            },
            ControlRequest::SeatLock {
                trusted_coverage_proven: false,
                stop_scan_proven: false,
            },
            ControlRequest::SeatLogout {
                trusted_coverage_proven: false,
                stop_scan_proven: false,
            },
            ControlRequest::SeatUnlock {
                challenge_current: true,
            },
            ControlRequest::SeatVtYield {
                trusted_coverage_proven: true,
                stop_scan_proven: true,
            },
            ControlRequest::SeatVtResume {
                device_reprobed: true,
                new_device_generation: 9,
                target: "greeter".to_string(),
            },
            ControlRequest::TrustedLayerShow {
                output_id: 1,
                kind: "greeter".to_string(),
                visible_order: 10,
                opaque: true,
                covers_output: true,
            },
            ControlRequest::QuarantineOutput {
                output_id: 1,
                reason: "stop_scan_unproven".to_string(),
            },
        ];
        for request in requests {
            let response = handle_control_request(
                request,
                &engine,
                &writers,
                &trusted,
                &commands,
                None,
                true,
                None,
                &crate::domain::new_service(None),
                crate::domain::self_peer(),
                &mut Vec::new(),
            );
            match response {
                ControlResponse::Err { error } => {
                    assert_eq!(error, "managed", "low-level requests report managed");
                }
                other => panic!("managed display must refuse the low-level request: {other:?}"),
            }
        }
        assert!(commands.is_empty());
        let engine_guard = engine.lock().expect("engine");
        assert_eq!(
            engine_guard.system().state(),
            seatloom_core::SeatState::Greeter
        );
        assert_eq!(engine_guard.login_count(), 0);
        assert_eq!(engine_guard.system().trusted_challenge(), challenge_before);
        assert_eq!(engine_guard.system().trusted_layers(1).len(), layers_before);
        assert!(!engine_guard.system().lifecycle().effects_sealed());
    }

    #[test]
    fn managed_display_refuses_trusted_input_poll_without_draining_the_manager_queue() {
        let (engine, writers, trusted, commands) = fixture();
        engine
            .lock()
            .expect("engine")
            .display_manager_ready(true, true);
        trusted.lock().expect("trusted").push(TrustedInputEvent {
            challenge_id: 1,
            challenge_generation: 1,
            device_id: 1,
            kind: "key".to_string(),
            code: 28,
            pressed: true,
            x: 0,
            y: 0,
            contact_id: 0,
            phase: "down".to_string(),
        });
        let response = handle_control_request(
            ControlRequest::TrustedInputPoll,
            &engine,
            &writers,
            &trusted,
            &commands,
            None,
            true,
            None,
            &crate::domain::new_service(None),
            crate::domain::self_peer(),
            &mut Vec::new(),
        );
        assert!(matches!(response, ControlResponse::Err { error } if error == "managed"));
        // The display manager's trusted-input queue is not consumed by the
        // refused poll.
        assert_eq!(trusted.lock().expect("trusted").len(), 1);
    }

    #[test]
    fn managed_display_lock_and_logout_verify_seat_and_generation() {
        let (engine, writers, trusted, commands) = fixture();
        engine
            .lock()
            .expect("engine")
            .display_manager_ready(true, true);
        let consumer = commands.register_consumer();
        let target = SeatTarget {
            seat_id: 1,
            seat_generation: 1,
        };
        for (request, expected) in [
            (ControlRequest::DisplayLock, DisplayCommand::Lock),
            (ControlRequest::DisplayLogout, DisplayCommand::Logout),
        ] {
            let response = handle_control_request(
                request,
                &engine,
                &writers,
                &trusted,
                &commands,
                Some(target),
                true,
                None,
                &crate::domain::new_service(None),
                crate::domain::self_peer(),
                &mut Vec::new(),
            );
            assert!(matches!(response, ControlResponse::Ok { .. }));
            let queued = commands.drain(consumer).into_iter().next();
            let command_matches = matches!(
                (&expected, &queued),
                (DisplayCommand::Lock, Some(DisplayCommand::Lock))
                    | (DisplayCommand::Logout, Some(DisplayCommand::Logout))
            );
            assert!(
                command_matches,
                "expected queued {:?}, got {queued:?}",
                expected
            );
        }
        // A wrong Seat target is refused and queues nothing.
        let wrong = SeatTarget {
            seat_id: 9,
            seat_generation: 1,
        };
        for request in [ControlRequest::DisplayLock, ControlRequest::DisplayLogout] {
            let response = handle_control_request(
                request,
                &engine,
                &writers,
                &trusted,
                &commands,
                Some(wrong),
                true,
                None,
                &crate::domain::new_service(None),
                crate::domain::self_peer(),
                &mut Vec::new(),
            );
            assert!(matches!(response, ControlResponse::Err { error } if error == "seat mismatch"));
        }
        assert!(commands.is_empty());
        // A stale generation is refused too.
        let stale = SeatTarget {
            seat_id: 1,
            seat_generation: 7,
        };
        let response = handle_control_request(
            ControlRequest::DisplayLock,
            &engine,
            &writers,
            &trusted,
            &commands,
            Some(stale),
            true,
            None,
            &crate::domain::new_service(None),
            crate::domain::self_peer(),
            &mut Vec::new(),
        );
        assert!(matches!(response, ControlResponse::Err { error } if error == "seat mismatch"));
        // A missing target is refused.
        let response = handle_control_request(
            ControlRequest::DisplayLock,
            &engine,
            &writers,
            &trusted,
            &commands,
            None,
            true,
            None,
            &crate::domain::new_service(None),
            crate::domain::self_peer(),
            &mut Vec::new(),
        );
        assert!(
            matches!(response, ControlResponse::Err { error } if error == "seat target required")
        );
        // Once the consumer is revoked, even a Seat that stayed in `Greeter`
        // has no live consumer and must refuse display actions.
        commands.revoke_consumer(consumer);
        for request in [ControlRequest::DisplayLock, ControlRequest::DisplayLogout] {
            let response = handle_control_request(
                request,
                &engine,
                &writers,
                &trusted,
                &commands,
                Some(target),
                true,
                None,
                &crate::domain::new_service(None),
                crate::domain::self_peer(),
                &mut Vec::new(),
            );
            assert!(
                matches!(response, ControlResponse::Err { error } if error == "no display manager")
            );
        }
        assert!(commands.is_empty());
    }

    #[test]
    fn non_managed_display_lock_and_logout_have_no_consumer() {
        let (engine, writers, trusted, commands) = fixture();
        for request in [ControlRequest::DisplayLock, ControlRequest::DisplayLogout] {
            let response = handle_control_request(
                request,
                &engine,
                &writers,
                &trusted,
                &commands,
                Some(SeatTarget {
                    seat_id: 1,
                    seat_generation: 1,
                }),
                false,
                None,
                &crate::domain::new_service(None),
                crate::domain::self_peer(),
                &mut Vec::new(),
            );
            assert!(
                matches!(response, ControlResponse::Err { error } if error == "no display manager"),
                "non-managed entry has no display-manager consumer"
            );
        }
        assert!(commands.is_empty());
    }
}
