use std::collections::{BTreeMap, HashMap};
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
    BackendError, CommitError, CommitGate, CommitMode, ControlError, DeviceEvent,
    DeviceInputDelivery, Engine, EngineConfig, HeadlessBackend, Inbound, InputKind, InputPayload,
    InputSource, IssueRequest, LoginGrant, PeerIdentity, RouteDecision, SeatConfig, SystemClock,
    WireMessage,
};
use seatloom_domain_host::{
    ControlChannel, ControlPeer, HostGeneration, HostScope, LaunchError, SupervisorBinding,
};
use seatloom_protocol::{
    encode_record, parse_record, Message, ProtocolError, Reason, WireError, HEADER_LEN, MAX_FDS,
    MAX_PAYLOAD,
};

use crate::account_history::{
    AccountHistoryRuntime, ClearHistoryReply, ClearHistoryRequest, ClearHistoryResult,
};
use crate::control::{self, ControlRequest, ControlResponse, SeatTarget, TrustedInputEvent};
use crate::display_manager::{DisplayCommand, DisplayCommandQueue};
use crate::domain::{self, HostLaneBinding, HostLanes, SharedDomainHosts};
use crate::domain_supervision::DomainHostLaunch;
use crate::proc::{process_start_time, ProcVerifier};
use crate::render_plane::{RenderPlane, SubmissionAdmission};
use crate::revocation::RevocationAuthority;
use crate::starter::StartGate;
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
/// Per-device admission for managed trusted input. An event is bound to the
/// open instance (`source`) captured for its `device_id` before the poll, and
/// final delivery and readiness publication re-check that same open instance
/// under the Engine lock. A pause, revocation or fd replacement rotates only
/// the affected device's token, so stale events from that open instance can
/// never be re-signed as current while healthy devices keep their own token.
pub trait InputAdmission: Send + Sync {
    /// Token of the live, unpaused open instance bound to `device_id`.
    fn source_for_device(&self, device_id: u64) -> Option<u64>;

    /// Snapshot of every live `device_id` to its source token, captured before
    /// a poll so an instance replaced during polling is not re-signed.
    fn source_snapshot(&self) -> BTreeMap<u64, u64>;

    /// True only when `source` is still the live open instance for `device_id`.
    fn delivery_allowed(&self, device_id: u64, source: u64) -> bool;

    /// True only when the poll observed devices under tokens that are still
    /// live and the Seat has at least one proven share.
    fn readiness_allowed(&self, devices: usize, sources: &BTreeMap<u64, u64>) -> bool;
}

/// Route device input through the engine and deliver it to the recipient the
/// route chose: the active producer connection or the trusted-challenge queue.
#[derive(Clone)]
pub struct DeviceInputSink {
    engine: Arc<Mutex<Engine>>,
    writers: Writers,
    trusted: TrustedInputQueue,
    gate: Arc<Mutex<Option<Arc<StartGate>>>>,
}

impl DeviceInputSink {
    fn effect_gate(&self) -> Option<Arc<StartGate>> {
        self.gate.lock().expect("effect gate").clone()
    }

    /// Terminal gate shared with the display manager and starter. The caller
    /// holds the gate's effect-commit guard, so a seal either lands before the
    /// check (and is observed) or waits until this commit finishes.
    fn sealed(engine: &Engine, gate: Option<&StartGate>) -> bool {
        engine.system().lifecycle().effects_sealed()
            || gate.is_some_and(|gate| gate.force_sealed() || gate.effect_latch_sealed())
    }
}

impl DeviceInputSink {
    /// Publish the effective input state and deliver any capability-change
    /// events the engine produced for already-connected producers.
    pub fn set_input_enabled(&self, enabled: bool) -> bool {
        self.set_input_enabled_admitted(enabled, None, 0, &BTreeMap::new())
    }

    /// Publish input readiness only when the poll's per-device sources still
    /// match the live open instances for this Seat.
    pub fn set_input_enabled_admitted(
        &self,
        enabled: bool,
        admission: Option<&dyn InputAdmission>,
        devices: usize,
        sources: &BTreeMap<u64, u64>,
    ) -> bool {
        let gate = self.effect_gate();
        // Take the Engine lock before the effect-commit gate. A commit that
        // waits for the Engine must not hold the gate while it waits, or a
        // terminal seal would be delayed behind an unrelated Engine holder.
        let mut engine = self.engine.lock().expect("engine lock");
        let _commit = gate.as_ref().map(|gate| gate.lock_effect_commit());
        // Readiness is a terminal publication: a sealed seat never reports
        // input enabled, even if the input source still holds devices.
        let initially_sealed = Self::sealed(&engine, gate.as_deref());
        let requested_enabled = enabled
            && !initially_sealed
            && admission.is_none_or(|admission| admission.readiness_allowed(devices, sources));
        if requested_enabled
            && gate
                .as_ref()
                .is_some_and(|gate| !gate.precheck_publish(CommitMode::Ordinary))
        {
            let _ = engine.set_input_enabled(false);
            return false;
        }
        // The writer map is acquired before the final check: a commit that
        // waited for the receive queue must not publish after retirement.
        let writers = self.writers.lock().expect("writers lock");
        let mut publish_ready = requested_enabled;
        if publish_ready
            && gate
                .as_ref()
                .is_some_and(|gate| !gate.precheck_publish(CommitMode::Ordinary))
        {
            publish_ready = false;
        }
        // A terminal seal refuses both readiness and change publication.
        // A caller-requested disable while the gate is still open must keep
        // publishing its capability-change events.
        if initially_sealed || (requested_enabled && !publish_ready) {
            let _ = engine.set_input_enabled(false);
            return false;
        }
        let mut publish = || -> Result<(), BackendError> {
            let deliveries = engine.set_input_enabled(publish_ready);
            // Enqueue before releasing the engine lock: every event id is
            // allocated under this lock, so holding it across the send keeps
            // per-connection order equal to id order.
            for delivery in deliveries {
                if let Some(sender) = writers.get(&delivery.connection) {
                    let _ = sender.send(WriterCommand::Messages(delivery.events));
                }
            }
            Ok(())
        };
        if let Some(gate) = gate.as_ref() {
            if gate.run_commit(CommitMode::Ordinary, &mut publish).is_err() {
                let _ = engine.set_input_enabled(false);
                return false;
            }
        } else {
            let _ = publish();
        }
        publish_ready
    }

    /// Route one libinput event. Every queued delivery is consumed so the
    /// engine's per-recipient queues cannot accumulate across polls.
    pub fn deliver(&self, seat_id: u64, event: &DeviceEvent) -> Option<RouteDecision> {
        self.deliver_admitted(seat_id, event, None, None)
    }

    /// Route one libinput event only when the open instance captured for its
    /// `device_id` is still the live share for this Seat.
    pub fn deliver_admitted(
        &self,
        seat_id: u64,
        event: &DeviceEvent,
        admission: Option<&dyn InputAdmission>,
        source: Option<u64>,
    ) -> Option<RouteDecision> {
        let gate = self.effect_gate();
        let mut engine = self.engine.lock().expect("engine lock");
        let _commit = gate.as_ref().map(|gate| gate.lock_effect_commit());
        if Self::sealed(&engine, gate.as_deref()) {
            return Some(RouteDecision::Dropped(seatloom_core::DropReason::Sealed));
        }
        if let Some(admission) = admission {
            let device_id = event_device_id(event);
            let allowed =
                source.is_some_and(|source| admission.delivery_allowed(device_id, source));
            if !allowed {
                return None;
            }
        }
        if gate
            .as_ref()
            .is_some_and(|gate| !gate.precheck_publish(CommitMode::Ordinary))
        {
            return Some(RouteDecision::Dropped(seatloom_core::DropReason::Sealed));
        }
        let decision = engine.route_device_event(seat_id, event);
        let deliveries = engine.take_device_input_deliveries();
        if deliveries.is_empty() {
            return decision;
        }
        // The recipient locks are acquired before the final latch check, so
        // the check and the irreversible send share the same ordering point
        // with retirement and no receive-queue wait remains after the check.
        let writers = self.writers.lock().expect("writers lock");
        let mut trusted = self.trusted.lock().expect("trusted input lock");
        let sealed = gate
            .as_ref()
            .is_some_and(|gate| !gate.precheck_publish(CommitMode::Ordinary));
        if sealed {
            for delivery in &deliveries {
                match delivery {
                    DeviceInputDelivery::Producer { producer_id, .. } => {
                        let _ = engine.take_producer_input(*producer_id);
                    }
                    DeviceInputDelivery::TrustedChallenge { .. } => {
                        let _ = engine.take_trusted_input();
                    }
                }
            }
            return Some(RouteDecision::Dropped(seatloom_core::DropReason::Sealed));
        }
        let mut refusal = false;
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
                    if let Some(sender) = writers.get(&connection) {
                        if gate
                            .as_ref()
                            .is_some_and(|gate| !gate.publish_allowed(CommitMode::Ordinary))
                        {
                            refusal = true;
                            continue;
                        }
                        let _ = sender.send(WriterCommand::Messages(messages));
                    }
                }
                DeviceInputDelivery::TrustedChallenge { .. } => {
                    let queued = engine.take_trusted_input();
                    let mut events = Vec::new();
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
                            events.push(TrustedInputEvent {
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
                        }
                    }
                    if events.is_empty() {
                        continue;
                    }
                    let mut publish_result = Ok(());
                    if let Some(gate) = gate.as_ref() {
                        let mut publish = || -> Result<(), BackendError> {
                            for event in events.drain(..) {
                                trusted.push(event);
                                if trusted.len() > MAX_TRUSTED_INPUT {
                                    let overflow = trusted.len() - MAX_TRUSTED_INPUT;
                                    trusted.drain(0..overflow);
                                }
                            }
                            Ok(())
                        };
                        publish_result = gate.run_commit(CommitMode::Ordinary, &mut publish);
                    } else {
                        for event in events {
                            trusted.push(event);
                            if trusted.len() > MAX_TRUSTED_INPUT {
                                let overflow = trusted.len() - MAX_TRUSTED_INPUT;
                                trusted.drain(0..overflow);
                            }
                        }
                    }
                    if !matches!(publish_result, Ok(())) {
                        refusal = true;
                    }
                }
            }
        }
        if refusal {
            Some(RouteDecision::Dropped(seatloom_core::DropReason::Sealed))
        } else {
            decision
        }
    }
}

fn event_device_id(event: &DeviceEvent) -> u64 {
    match event {
        DeviceEvent::Added { device_id }
        | DeviceEvent::Removed { device_id }
        | DeviceEvent::Input { device_id, .. } => *device_id,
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
    effect_gate: Arc<Mutex<Option<Arc<StartGate>>>>,
    managed: bool,
    vt_proof: Option<Arc<VtProof>>,
    render_plane: Option<Arc<Mutex<RenderPlane>>>,
    account_history: Arc<Mutex<Option<Arc<AccountHistoryRuntime>>>>,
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
            gate: self.effect_gate.clone(),
        }
    }

    /// Bind the lock-free terminal gate owned by this Seat's display manager
    /// so producer submissions, input delivery and readiness all read the same
    /// latch the authority-loss entries seal.
    pub fn set_effect_gate(&self, gate: Arc<StartGate>) {
        *self.effect_gate.lock().expect("effect gate") = Some(gate);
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

    /// Install the Seat's account history runtime so trusted management
    /// requests can clear the history and its projection through this handle.
    pub(crate) fn set_account_history(&self, history: Arc<AccountHistoryRuntime>) {
        *self.account_history.lock().expect("account history") = Some(history);
    }

    pub(crate) fn account_history(&self) -> Option<Arc<AccountHistoryRuntime>> {
        self.account_history
            .lock()
            .expect("account history")
            .clone()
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
        let response = handle_control_request_gated(
            request,
            &self.engine,
            &self.writers,
            &self.trusted_inputs,
            &self.display_commands,
            None,
            self.managed,
            self.vt_proof.as_ref(),
            Some(&self.effect_gate),
            &self.domain_hosts,
            peer,
            &mut retired,
            self.render_plane.as_ref(),
            Some(&self.account_history),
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
        let response = handle_control_request_gated(
            request,
            &self.engine,
            &self.writers,
            &self.trusted_inputs,
            &self.display_commands,
            Some(target),
            self.managed,
            self.vt_proof.as_ref(),
            Some(&self.effect_gate),
            &self.domain_hosts,
            peer,
            &mut retired,
            self.render_plane.as_ref(),
            Some(&self.account_history),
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
    let effect_gate: Arc<Mutex<Option<Arc<StartGate>>>> = Arc::new(Mutex::new(None));
    let account_history: Arc<Mutex<Option<Arc<AccountHistoryRuntime>>>> =
        Arc::new(Mutex::new(None));

    let producer_listener = bind_seqpacket(&config.producer_socket)?;
    let control_listener = if with_control {
        Some(bind_stream(&config.control_socket, CONTROL_ENDPOINT_MODE)?)
    } else {
        None
    };
    let host_listener = bind_stream(&host_control, 0o666)?;
    let session_listener = bind_stream(&session_control, 0o666)?;

    let producer_engine = engine.clone();
    let producer_writers = writers.clone();
    let producer_gate = effect_gate.clone();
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
                producer_gate,
                producer_plane,
            )
        })?;
    let host_connections: HostConnections = domain_hosts.lanes().clone();
    let control_shared = ControlShared {
        authority_uid: config.authority_uid,
        engine: engine.clone(),
        writers: writers.clone(),
        trusted: trusted_inputs.clone(),
        commands: display_commands.clone(),
        managed: Arc::new(AtomicBool::new(managed_display)),
        vt_proof: vt_proof.clone(),
        effect_gate: effect_gate.clone(),
        domain_hosts: domain_hosts.clone(),
        host_connections: host_connections.clone(),
        next_host_connection: Arc::new(AtomicU64::new(1)),
        render_plane: render_plane.clone(),
        account_history: account_history.clone(),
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
        effect_gate,
        managed: managed_display,
        vt_proof,
        render_plane,
        account_history,
    })
}

fn errno_io(errno: nix::errno::Errno) -> io::Error {
    io::Error::from_raw_os_error(errno as i32)
}

/// C-107: the user-domain producer connects itself so the daemon can bind the
/// kernel peer credential to the launch proof; the path has to be reachable
/// from that session's UID, while authorization comes from the credential and
/// never from the socket mode. Only the service UID can create entries in the
/// runtime directory.
const PRODUCER_ENDPOINT_MODE: u32 = 0o666;
/// Every control request acts for the authority UID; no other local user
/// needs to reach this endpoint.
const CONTROL_ENDPOINT_MODE: u32 = 0o600;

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
    std::fs::set_permissions(
        path,
        std::fs::Permissions::from_mode(PRODUCER_ENDPOINT_MODE),
    )?;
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
    effect_gate: Arc<Mutex<Option<Arc<StartGate>>>>,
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
                    effect_gate.clone(),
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
    effect_gate: Arc<Mutex<Option<Arc<StartGate>>>>,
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
    let writer_gate = effect_gate.clone();
    let writer_thread = thread::Builder::new()
        .name(format!("seatloomd-producer-writer-{connection}"))
        .spawn(move || writer_loop(writer_fd, receiver, writer_gate));
    if writer_thread.is_err() {
        writers.lock().expect("writers lock").remove(&connection);
        return;
    }
    let reader_engine = engine.clone();
    let reader_writers = writers.clone();
    let reader_sender = sender;
    let reader_gate = effect_gate;
    let reader_thread = thread::Builder::new()
        .name(format!("seatloomd-producer-reader-{connection}"))
        .spawn(move || {
            reader_loop(
                fd,
                connection,
                reader_engine.clone(),
                reader_sender,
                reader_gate,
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

fn writer_loop(
    fd: OwnedFd,
    receiver: mpsc::Receiver<WriterCommand>,
    effect_gate: Arc<Mutex<Option<Arc<StartGate>>>>,
) {
    'commands: while let Ok(command) = receiver.recv() {
        match command {
            WriterCommand::Messages(messages) => {
                for message in messages {
                    // Encoding is preparation outside the gate. The actual
                    // sendmsg takes the real write-port gate, so a seal that
                    // wins first prevents the socket write itself.
                    let Ok(bytes) = encode_packet(&message) else {
                        break 'commands;
                    };
                    let gate = effect_gate.lock().expect("effect gate").clone();
                    match gate {
                        Some(gate) => {
                            let mut send = || -> Result<(), BackendError> {
                                send_prepared(&fd, &bytes)
                                    .map_err(|err| BackendError::Io(err.to_string()))
                            };
                            if gate.run_commit(CommitMode::Ordinary, &mut send).is_err() {
                                break 'commands;
                            }
                        }
                        None => {
                            if send_prepared(&fd, &bytes).is_err() {
                                break 'commands;
                            }
                        }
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
    effect_gate: Arc<Mutex<Option<Arc<StartGate>>>>,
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
        let gate = effect_gate.lock().expect("effect gate").clone();
        let mut guard = engine.lock().expect("engine lock");
        // Terminal gate: the latch is sealed before the authority-loss path
        // waits for the Engine, so a producer effect that reaches this point
        // after the seal makes zero Engine change and zero backend call.
        let sealed = guard.system().lifecycle().effects_sealed()
            || gate
                .as_ref()
                .is_some_and(|gate| gate.force_sealed() || gate.effect_latch_sealed());
        let mut refused = sealed
            || gate
                .as_ref()
                .is_some_and(|gate| !gate.precheck_publish(CommitMode::Ordinary));
        let gate_ref = gate.as_deref();
        let mut rejected = None;
        if let (Some(plane), Message::SubmitBuffer(submit)) = (render_plane.as_ref(), &message) {
            let domain = guard.connection_domain(connection);
            let descriptor = guard.connection_buffer_descriptor(connection, submit.buffer_id);
            match (domain, descriptor) {
                (Some(domain), Some(descriptor)) => {
                    if refused {
                        if let Err(rejection) = plane
                            .lock()
                            .expect("render plane lock")
                            .diagnose_submission(domain, &descriptor, submit)
                        {
                            rejected = Some(rejection);
                        }
                    } else {
                        let (rejected_here, seal_lost) = {
                            let mut rejected_here = None;
                            let mut seal_lost = false;
                            let mut run = || -> Result<(), BackendError> {
                                let still_open = || {
                                    gate_ref.is_none_or(|gate| {
                                        gate.publish_allowed(CommitMode::Ordinary)
                                    })
                                };
                                let admission = plane
                                    .lock()
                                    .expect("render plane lock")
                                    .admit_submission_ordered(
                                        connection,
                                        header.request_id,
                                        domain,
                                        &descriptor,
                                        submit,
                                        &still_open,
                                    );
                                match admission {
                                    SubmissionAdmission::Admitted => Ok(()),
                                    SubmissionAdmission::Rejected(rejection) => {
                                        rejected_here = Some(rejection);
                                        Err(BackendError::Unavailable(
                                            "render plane rejected".to_string(),
                                        ))
                                    }
                                    SubmissionAdmission::Sealed => {
                                        seal_lost = true;
                                        Err(BackendError::Unavailable("effects sealed".to_string()))
                                    }
                                }
                            };
                            let ordered = match gate_ref {
                                Some(gate) => gate.run_commit(CommitMode::Ordinary, &mut run),
                                None => run().map_err(CommitError::Backend),
                            };
                            match ordered {
                                Ok(()) => {}
                                Err(CommitError::Refused(_)) => seal_lost = true,
                                Err(CommitError::Backend(_)) => {}
                            }
                            (rejected_here, seal_lost)
                        };
                        if let Some(rejection) = rejected_here {
                            rejected = Some(rejection);
                        }
                        if seal_lost {
                            refused = true;
                        }
                    }
                    let task = if refused {
                        None
                    } else {
                        let plane_guard = plane.lock().expect("render plane lock");
                        plane_guard
                            .software_task_pending(connection, submit.frame_id)
                            .then(|| plane_guard.software_task_paths(connection, submit.frame_id))
                    };
                    if rejected.is_none() {
                        if let Some((input, output)) = task {
                            if let Some(directory) = input.parent() {
                                let _ = std::fs::create_dir_all(directory);
                            }
                            if guard
                                .export_buffer_plane(connection, submit.buffer_id, &input)
                                .is_none()
                            {
                                let detail = "cannot export software task input".to_string();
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
                                                "cannot install software task product".to_string();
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
                                        }
                                    }
                                    Err(rejection) => rejected = Some(rejection),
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
        if let Some(rejection) = rejected {
            drop(guard);
            let wire = WireMessage {
                message: Message::Error(ProtocolError {
                    reason: rejection.reason,
                    detail: Some(format!("render_plane:{}", rejection.detail)),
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
        if refused && matches!(&message, Message::SubmitBuffer(_)) {
            let error = WireMessage {
                message: Message::Error(ProtocolError {
                    reason: Reason::Unavailable,
                    detail: Some("effects sealed".to_string()),
                    request_complete: false,
                }),
                request_id: header.request_id,
                generation: 0,
            };
            let sent = sender.send(WriterCommand::Messages(vec![error])).is_ok();
            drop(guard);
            if sent {
                let _ = sender.send(WriterCommand::Close);
            }
            return;
        }
        // The final backend admission runs with the backend lock held inside
        // Engine::handle_admitted, so a seal that wins while the reader waits
        // for that lock refuses the write instead of publishing after it.
        let inbound = Inbound {
            message,
            request_id: header.request_id,
            generation: header.generation,
            fds,
        };
        let outcome = guard.handle_admitted(
            connection,
            inbound,
            || gate_ref.is_none_or(|gate| gate.publish_allowed(CommitMode::Ordinary)),
            gate_ref.map(|gate| gate as &dyn CommitGate),
        );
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

fn encode_packet(message: &WireMessage) -> io::Result<Vec<u8>> {
    encode_record(&message.message, message.request_id, message.generation, 0)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.code()))
}

fn send_prepared(fd: &OwnedFd, bytes: &[u8]) -> io::Result<()> {
    let iov = [std::io::IoSlice::new(bytes)];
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
    effect_gate: Arc<Mutex<Option<Arc<StartGate>>>>,
    domain_hosts: SharedDomainHosts,
    host_connections: HostConnections,
    next_host_connection: Arc<AtomicU64>,
    render_plane: Option<Arc<Mutex<RenderPlane>>>,
    account_history: Arc<Mutex<Option<Arc<AccountHistoryRuntime>>>>,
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
            handle_control_request_gated(
                request,
                &shared.engine,
                &shared.writers,
                &shared.trusted,
                &shared.commands,
                seat,
                shared.managed.load(Ordering::SeqCst),
                shared.vt_proof.as_ref(),
                Some(&shared.effect_gate),
                &shared.domain_hosts,
                peer,
                &mut retired,
                shared.render_plane.as_ref(),
                Some(&shared.account_history),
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
fn handle_control_request_gated(
    request: ControlRequest,
    engine: &Arc<Mutex<Engine>>,
    writers: &Writers,
    trusted: &TrustedInputQueue,
    commands: &DisplayCommandQueue,
    seat: Option<SeatTarget>,
    dm_mode: bool,
    vt_proof: Option<&Arc<VtProof>>,
    effect_gate: Option<&Arc<Mutex<Option<Arc<StartGate>>>>>,
    domain_hosts: &SharedDomainHosts,
    peer: ControlPeer,
    retired: &mut Vec<(u64, HostGeneration)>,
    render_plane: Option<&Arc<Mutex<RenderPlane>>>,
    account_history: Option<&Arc<Mutex<Option<Arc<AccountHistoryRuntime>>>>>,
) -> ControlResponse {
    // Domain-host operations carry their own peer proof and are admitted only
    // through the domain-host service, never through the display-manager
    // low-level drain.
    let request = match domain::handle_domain_request(request, domain_hosts, peer, engine, retired)
    {
        Ok(response) => return response,
        Err(other) => *other,
    };
    let gate = effect_gate.and_then(|slot| slot.lock().expect("effect gate").clone());
    let effect_request = matches!(
        request,
        ControlRequest::GrantLogin { .. }
            | ControlRequest::IssueCredential { .. }
            | ControlRequest::SeatLock { .. }
            | ControlRequest::SeatUnlock { .. }
            | ControlRequest::SeatLogout { .. }
            | ControlRequest::SeatHotplug { .. }
            | ControlRequest::TrustedLayerShow { .. }
            | ControlRequest::TrustedLayerHide { .. }
    );
    // Acquire the Engine before the effect-commit gate so a commit waiting on
    // the Engine never holds the gate that a terminal seal must acquire.
    let mut engine = engine.lock().expect("engine lock");
    let _commit = if effect_request {
        gate.as_ref().map(|gate| gate.lock_effect_commit())
    } else {
        None
    };
    let sealed = engine.system().lifecycle().effects_sealed()
        || gate
            .as_ref()
            .is_some_and(|gate| gate.force_sealed() || gate.effect_latch_sealed());
    if effect_request && sealed {
        return ControlResponse::Err {
            error: "effects sealed".to_string(),
        };
    }
    if effect_request
        && gate
            .as_ref()
            .is_some_and(|gate| !gate.precheck_publish(CommitMode::Ordinary))
    {
        return ControlResponse::Err {
            error: "effects sealed".to_string(),
        };
    }
    let _ = vt_proof;
    let mut request = Some(request);
    let mut response = None;
    match (effect_request, gate.as_ref()) {
        (true, Some(gate)) => {
            let mut commit = || -> Result<(), BackendError> {
                let request = request.take().expect("control request");
                response = Some(handle_control_request_locked(
                    request,
                    &mut engine,
                    writers,
                    trusted,
                    commands,
                    seat,
                    dm_mode,
                    domain_hosts,
                    retired,
                    render_plane,
                    account_history,
                ));
                Ok(())
            };
            if gate.run_commit(CommitMode::Ordinary, &mut commit).is_err() {
                return ControlResponse::Err {
                    error: "effects sealed".to_string(),
                };
            }
        }
        _ => {
            let request = request.take().expect("control request");
            response = Some(handle_control_request_locked(
                request,
                &mut engine,
                writers,
                trusted,
                commands,
                seat,
                dm_mode,
                domain_hosts,
                retired,
                render_plane,
                account_history,
            ));
        }
    }
    response.expect("control response")
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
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
    handle_control_request_gated(
        request,
        engine,
        writers,
        trusted,
        commands,
        seat,
        dm_mode,
        vt_proof,
        None,
        domain_hosts,
        peer,
        retired,
        None,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn handle_control_request_locked(
    request: ControlRequest,
    engine: &mut Engine,
    writers: &Writers,
    trusted: &TrustedInputQueue,
    commands: &DisplayCommandQueue,
    seat: Option<SeatTarget>,
    dm_mode: bool,
    domain_hosts: &SharedDomainHosts,
    retired: &mut Vec<(u64, HostGeneration)>,
    render_plane: Option<&Arc<Mutex<RenderPlane>>>,
    account_history: Option<&Arc<Mutex<Option<Arc<AccountHistoryRuntime>>>>>,
) -> ControlResponse {
    if dm_mode && manages_low_level(&request) {
        return ControlResponse::Err {
            error: "managed".to_string(),
        };
    }
    match request {
        ControlRequest::ClearAccountHistory {
            request_ref,
            logical_seat_ref,
            binding_generation,
            authorization_context,
        } => {
            let request = ClearHistoryRequest {
                request_ref,
                logical_seat_ref,
                binding_generation,
            };
            let reply = match account_history
                .and_then(|slot| slot.lock().expect("account history").clone())
            {
                Some(history) => {
                    history.handle_clear_authorized(request, authorization_context.as_ref())
                }
                None => ClearHistoryReply {
                    result: ClearHistoryResult::Unavailable,
                    request_ref: request.request_ref,
                    logical_seat_ref: request.logical_seat_ref,
                    binding_generation: request.binding_generation,
                },
            };
            ControlResponse::ClearAccountHistory {
                result: reply.result,
                request_ref: reply.request_ref,
                logical_seat_ref: reply.logical_seat_ref,
                binding_generation: reply.binding_generation,
            }
        }
        ControlRequest::GrantLogin {
            login_instance,
            login_generation,
            domain,
            seat,
            uid,
            authorized_outputs,
        } => {
            let granted = engine.grant_login(LoginGrant {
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
            match engine.issue_credential(IssueRequest {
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
            match enqueue_display_action(commands, &*engine, seat, dm_mode, DisplayCommand::Lock) {
                Ok(()) => ControlResponse::Ok { credential: None },
                Err(reason) => ControlResponse::Err {
                    error: reason.to_string(),
                },
            }
        }
        ControlRequest::DisplayLogout => {
            match enqueue_display_action(commands, &*engine, seat, dm_mode, DisplayCommand::Logout)
            {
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
            let step = engine
                .system_mut()
                .lock(seatloom_core::TransitionProof::complete(
                    trusted_coverage_proven,
                    stop_scan_proven,
                ));
            step_response(step, &*engine)
        }
        ControlRequest::SeatUnlock { challenge_current } => {
            let step = engine.system_mut().unlock_authenticated(challenge_current);
            step_response(step, &*engine)
        }
        ControlRequest::SeatLogout {
            trusted_coverage_proven,
            stop_scan_proven,
        } => {
            let step = engine
                .system_mut()
                .logout(seatloom_core::TransitionProof::complete(
                    trusted_coverage_proven,
                    stop_scan_proven,
                ));
            step_response(step, &*engine)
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
            let step = engine.hotplug(layout_generation);
            if let Some(plane) = render_plane {
                plane.lock().expect("render plane lock").reselect_topology();
            }
            step_response(step, &*engine)
        }
        ControlRequest::SeatGpuReset => {
            engine.seal_effects();
            let step = engine.gpu_reset();
            if let Some(plane) = render_plane {
                plane.lock().expect("render plane lock").reset_gpus();
            }
            step_response(step, &*engine)
        }
        ControlRequest::SeatCompositorLost => {
            engine.seal_effects();
            let step = engine.system_mut().compositor_disconnected();
            step_response(step, &*engine)
        }
        ControlRequest::SeatControlPlaneLost { safe_state_proven } => {
            let step = engine.system_mut().control_plane_lost(safe_state_proven);
            step_response(step, &*engine)
        }
        ControlRequest::SeatControlPlaneRestored => {
            let step = engine.system_mut().control_plane_restored();
            step_response(step, &*engine)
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
        } => match engine.system_mut().hide_trusted_layer(output_id, layer_id) {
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
            engine.quarantine_output(output_id, reason);
            if let Some(plane) = render_plane {
                plane
                    .lock()
                    .expect("render plane lock")
                    .quarantine_output(output_id);
            }
            ControlResponse::Ok { credential: None }
        }
        ControlRequest::ReprobeOutput {
            output_id,
            generation,
        } => {
            if engine.reprobe_output(output_id, generation) {
                if let Some(plane) = render_plane {
                    plane
                        .lock()
                        .expect("render plane lock")
                        .reprobe_output(output_id);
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
            match engine.system_mut().route_input(&event) {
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
        ControlRequest::TraceDump => ControlResponse::Trace {
            json: engine.trace_json(),
        },
        ControlRequest::EnableTier { tier } => {
            let decision = engine.request_tier(&tier);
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
        ControlRequest::SupportInfo => ControlResponse::Support {
            json: crate::support_info::runtime_report(engine),
        },
        ControlRequest::RevokeDomain { domain, reason } => {
            let reason = Reason::from_name(&reason).unwrap_or(Reason::Unavailable);
            domain_hosts.notify_retired(domain);
            // Keep the cross-account order Engine -> Hosts everywhere.
            let mut hosts = domain_hosts.lock().expect("domain host lock");
            if !engine.has_domain(domain) {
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
            match engine.revoke_domain(domain, reason) {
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
                        engine.host_lost(domain);
                    }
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
            enabled: engine.input_enabled(),
        },
        ControlRequest::TrustedInputPoll => {
            let current = engine.trusted_challenge();
            let mut events = std::mem::take(&mut *trusted.lock().expect("trusted input lock"));
            events
                .retain(|event| current == Some((event.challenge_id, event.challenge_generation)));
            ControlResponse::TrustedInput { events }
        }
        // Domain-host operations are intercepted before this dispatcher; this
        // arm keeps the match exhaustive if a future caller bypasses it.
        _ => ControlResponse::Err {
            error: "invalid".to_string(),
        },
    }
}

fn step_response(step: seatloom_core::LifecycleStep, engine: &Engine) -> ControlResponse {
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
    pump_input_admitted(source, sink, seat_id, timeout, None)
}

/// One polling step of the managed input worker: capture the per-device source
/// snapshot before the poll, deliver each event only under the source that
/// produced it, then publish readiness only if every observed source is still
/// live. A device added during the poll takes its token at delivery time and is
/// therefore never re-signed from an older open instance.
pub fn pump_input_admitted(
    source: &mut dyn InputSource,
    sink: &DeviceInputSink,
    seat_id: u64,
    timeout: Duration,
    admission: Option<&dyn InputAdmission>,
) -> Result<usize, BackendError> {
    let sources = admission
        .map(InputAdmission::source_snapshot)
        .unwrap_or_default();
    let events = match source.poll(timeout) {
        Ok(events) => events,
        Err(err) => {
            // A poll failure must not skip state publication: a device that
            // disappeared may be exactly why the poll failed.
            let devices = source.device_count();
            sink.set_input_enabled_admitted(devices > 0, admission, devices, &sources);
            return Err(err);
        }
    };
    for event in &events {
        let device_id = event_device_id(event);
        let source_token = match event {
            DeviceEvent::Input { .. } => sources.get(&device_id).copied(),
            DeviceEvent::Added { .. } | DeviceEvent::Removed { .. } => sources
                .get(&device_id)
                .copied()
                .or_else(|| admission.and_then(|admission| admission.source_for_device(device_id))),
        };
        let _ = sink.deliver_admitted(seat_id, event, admission, source_token);
    }
    let devices = source.device_count();
    sink.set_input_enabled_admitted(devices > 0, admission, devices, &sources);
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
    engine: &Engine,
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
    if target.seat_id != engine.seat_id()
        || target.seat_generation != engine.system().lifecycle().seat_generation()
    {
        return Err("seat mismatch");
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

    #[test]
    fn sealed_effect_latch_gates_input_delivery_readiness_and_control_effects() {
        let (engine, writers, trusted, commands) = fixture();
        engine
            .lock()
            .expect("engine")
            .display_manager_ready(true, true);
        let gate = Arc::new(StartGate::new());
        gate.seal_effect_latch();
        let slot = Arc::new(Mutex::new(Some(gate)));
        let sink = DeviceInputSink {
            engine: engine.clone(),
            writers: writers.clone(),
            trusted: trusted.clone(),
            gate: slot.clone(),
        };
        // Input delivery and readiness share the same terminal latch as the
        // display manager and starter.
        let routed = sink.deliver(
            1,
            &DeviceEvent::Input {
                device_id: 1,
                kind: InputKind::Keyboard,
                payload: None,
            },
        );
        assert!(matches!(
            routed,
            Some(seatloom_core::RouteDecision::Dropped(
                seatloom_core::DropReason::Sealed
            ))
        ));
        assert!(trusted.lock().expect("trusted").is_empty());
        assert!(!sink.set_input_enabled(true));
        assert!(!engine.lock().expect("engine").input_enabled());
        // Control effects are a terminal path too.
        let response = handle_control_request_gated(
            ControlRequest::GrantLogin {
                login_instance: 1,
                login_generation: 1,
                domain: 1,
                seat: 1,
                uid: 1000,
                authorized_outputs: None,
            },
            &engine,
            &writers,
            &trusted,
            &commands,
            None,
            false,
            None,
            Some(&slot),
            &crate::domain::new_service(None),
            crate::domain::self_peer(),
            &mut Vec::new(),
            None,
            None,
        );
        assert!(matches!(response, ControlResponse::Err { error } if error == "effects sealed"));
        assert_eq!(engine.lock().expect("engine").login_count(), 0);
    }

    fn trusted_pause_press() -> DeviceEvent {
        DeviceEvent::Input {
            device_id: 77,
            kind: InputKind::Keyboard,
            payload: None,
        }
    }

    #[test]
    fn seal_winning_the_commit_gate_drops_trusted_challenge_input() {
        use seatloom_core::{DropReason, RouteDecision, RouteTarget};

        // Baseline: with an open Greeter challenge the same press reaches the
        // trusted queue, so the sealed run below can tell a drop from a dead
        // route.
        {
            let (engine, writers, trusted, _commands) = fixture();
            engine
                .lock()
                .expect("engine")
                .display_manager_ready(true, true);
            let gate = Arc::new(StartGate::new());
            let slot = Arc::new(Mutex::new(Some(gate)));
            let sink = DeviceInputSink {
                engine: engine.clone(),
                writers,
                trusted: trusted.clone(),
                gate: slot,
            };
            assert!(sink
                .deliver(1, &DeviceEvent::Added { device_id: 77 })
                .is_none());
            let decision = sink.deliver(1, &trusted_pause_press());
            assert!(matches!(
                decision,
                Some(RouteDecision::Routed(RouteTarget::TrustedChallenge { .. }))
            ));
            assert_eq!(trusted.lock().expect("trusted").len(), 1);
        }

        let (engine, writers, trusted, _commands) = fixture();
        engine
            .lock()
            .expect("engine")
            .display_manager_ready(true, true);
        let gate = Arc::new(StartGate::new());
        let slot = Arc::new(Mutex::new(Some(gate.clone())));
        let sink = DeviceInputSink {
            engine: engine.clone(),
            writers: writers.clone(),
            trusted: trusted.clone(),
            gate: slot,
        };
        assert!(sink
            .deliver(1, &DeviceEvent::Added { device_id: 77 })
            .is_none());

        let (seal_started_tx, seal_started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let release_rx = Mutex::new(release_rx);
        gate.set_before_seal_publish(move || {
            seal_started_tx.send(()).expect("seal started");
            release_rx
                .lock()
                .expect("release")
                .recv()
                .expect("release seal");
        });
        let seal_gate = gate.clone();
        let seal = thread::spawn(move || seal_gate.seal_effect_latch());
        seal_started_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("seal acquired the commit gate");

        let (done_tx, done_rx) = mpsc::channel();
        let deliver_sink = sink.clone();
        let delivery = thread::spawn(move || {
            let decision = deliver_sink.deliver(1, &trusted_pause_press());
            let _ = done_tx.send(());
            decision
        });
        assert!(
            done_rx.recv_timeout(Duration::from_millis(100)).is_err(),
            "delivery must wait behind the seal that won the commit gate"
        );

        release_tx.send(()).expect("release seal");
        let decision = delivery.join().expect("delivery thread");
        seal.join().expect("seal thread");
        assert!(matches!(
            decision,
            Some(RouteDecision::Dropped(DropReason::Sealed))
        ));
        assert!(trusted.lock().expect("trusted").is_empty());
        let mut engine = engine.lock().expect("engine");
        assert!(engine.take_trusted_input().is_empty());
    }

    #[test]
    fn sealed_latch_while_waiting_for_receive_queue_drops_trusted_input() {
        use seatloom_core::{DropReason, RouteDecision};

        let (engine, writers, trusted, _commands) = fixture();
        engine
            .lock()
            .expect("engine")
            .display_manager_ready(true, true);
        let gate = Arc::new(StartGate::new());
        let slot = Arc::new(Mutex::new(Some(gate.clone())));
        let sink = DeviceInputSink {
            engine: engine.clone(),
            writers: writers.clone(),
            trusted: trusted.clone(),
            gate: slot,
        };
        assert!(sink
            .deliver(1, &DeviceEvent::Added { device_id: 77 })
            .is_none());

        let (entered_tx, entered_rx) = mpsc::channel();
        gate.set_after_publish_check(move || {
            let _ = entered_tx.send(());
        });
        let writer_guard = writers.lock().expect("hold receive queue");
        let parked = sink.clone();
        let delivery = thread::spawn(move || parked.deliver(1, &trusted_pause_press()));
        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("delivery must pause after the early publish check");
        gate.seal_effect_latch_without_wait();
        drop(writer_guard);

        let decision = delivery.join().expect("delivery thread");
        assert!(matches!(
            decision,
            Some(RouteDecision::Dropped(DropReason::Sealed))
        ));
        assert!(
            trusted.lock().expect("trusted").is_empty(),
            "a seal that won while the receive queue was held must publish nothing"
        );
        assert!(engine
            .lock()
            .expect("engine")
            .take_trusted_input()
            .is_empty());
    }

    #[test]
    fn sealed_latch_while_waiting_for_writer_map_withdraws_readiness_without_publish() {
        let (engine, writers, trusted, _commands) = fixture();
        let gate = Arc::new(StartGate::new());
        let slot = Arc::new(Mutex::new(Some(gate.clone())));
        let sink = DeviceInputSink {
            engine: engine.clone(),
            writers: writers.clone(),
            trusted,
            gate: slot,
        };
        let (entered_tx, entered_rx) = mpsc::channel();
        gate.set_after_publish_check(move || {
            let _ = entered_tx.send(());
        });
        let writer_guard = writers.lock().expect("hold writer map");
        let parked = sink.clone();
        let readiness = thread::spawn(move || parked.set_input_enabled(true));
        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("readiness must pause after the early publish check");
        gate.seal_effect_latch_without_wait();
        drop(writer_guard);

        assert!(
            !readiness.join().expect("readiness thread"),
            "a seal that won while the writer map was held must not publish readiness"
        );
        assert!(!engine.lock().expect("engine").input_enabled());
        assert!(
            writers.lock().expect("writers").is_empty(),
            "the sealed writer map must receive no change publication"
        );
    }

    #[test]
    fn retirement_sealing_the_real_write_port_prevents_readiness_publication() {
        let (engine, writers, trusted, _commands) = fixture();
        let gate = Arc::new(StartGate::new());
        let slot = Arc::new(Mutex::new(Some(gate.clone())));
        let sink = DeviceInputSink {
            engine: engine.clone(),
            writers: writers.clone(),
            trusted,
            gate: slot,
        };
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let release_rx = Mutex::new(release_rx);
        gate.set_before_write_port(move || {
            let _ = entered_tx.send(());
            release_rx
                .lock()
                .expect("release readiness")
                .recv()
                .expect("release readiness");
        });
        let parked = sink.clone();
        let readiness = thread::spawn(move || parked.set_input_enabled(true));
        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("readiness must pause after preparation and before the write port gate");
        let closed = gate.close_write_port_without_wait();
        assert!(matches!(
            closed,
            crate::starter::WritePortClose::Closed { .. }
        ));
        release_tx.send(()).expect("release readiness");

        assert!(
            !readiness.join().expect("readiness thread"),
            "retirement that won the real write-port gate must refuse readiness"
        );
        assert!(!engine.lock().expect("engine").input_enabled());
        assert!(
            writers.lock().expect("writers").is_empty(),
            "no readiness change event may be queued after the close"
        );
    }

    struct TokenAdmission {
        sources: Mutex<BTreeMap<u64, u64>>,
        ready: AtomicBool,
    }

    impl TokenAdmission {
        fn new(sources: &[(u64, u64)]) -> Self {
            Self {
                sources: Mutex::new(sources.iter().copied().collect()),
                ready: AtomicBool::new(true),
            }
        }
    }

    impl InputAdmission for TokenAdmission {
        fn source_for_device(&self, device_id: u64) -> Option<u64> {
            self.sources
                .lock()
                .expect("token sources")
                .get(&device_id)
                .copied()
        }

        fn source_snapshot(&self) -> BTreeMap<u64, u64> {
            self.sources.lock().expect("token sources").clone()
        }

        fn delivery_allowed(&self, device_id: u64, source: u64) -> bool {
            self.ready.load(Ordering::SeqCst) && self.source_for_device(device_id) == Some(source)
        }

        fn readiness_allowed(&self, devices: usize, sources: &BTreeMap<u64, u64>) -> bool {
            devices > 0
                && self.ready.load(Ordering::SeqCst)
                && sources
                    .iter()
                    .all(|(device_id, source)| self.source_for_device(*device_id) == Some(*source))
        }
    }

    struct BatchSource {
        events: Vec<DeviceEvent>,
        devices: usize,
        rotate_device: Option<(Arc<TokenAdmission>, u64, u64)>,
    }

    impl InputSource for BatchSource {
        fn poll(&mut self, _timeout: Duration) -> Result<Vec<DeviceEvent>, BackendError> {
            if let Some((admission, device_id, token)) = self.rotate_device.take() {
                admission
                    .sources
                    .lock()
                    .expect("token sources")
                    .insert(device_id, token);
            }
            Ok(std::mem::take(&mut self.events))
        }

        fn device_count(&self) -> usize {
            self.devices
        }
    }

    #[test]
    fn input_admission_binds_each_event_to_its_device_open_instance() {
        let (engine, writers, trusted, _commands) = fixture();
        engine
            .lock()
            .expect("engine")
            .display_manager_ready(true, true);
        let sink = DeviceInputSink {
            engine: engine.clone(),
            writers,
            trusted: trusted.clone(),
            gate: Arc::new(Mutex::new(None)),
        };
        // Bind both device ids in the Engine so the only drop under test is
        // the admission decision.
        assert!(sink
            .deliver(1, &DeviceEvent::Added { device_id: 10 })
            .is_none());
        assert!(sink
            .deliver(1, &DeviceEvent::Added { device_id: 11 })
            .is_none());
        let admission = Arc::new(TokenAdmission::new(&[(10, 2), (11, 1)]));
        let mut source = BatchSource {
            events: vec![
                DeviceEvent::Input {
                    device_id: 10,
                    kind: InputKind::Keyboard,
                    payload: Some(InputPayload::Key {
                        code: 30,
                        pressed: true,
                    }),
                },
                DeviceEvent::Input {
                    device_id: 11,
                    kind: InputKind::Keyboard,
                    payload: Some(InputPayload::Key {
                        code: 31,
                        pressed: true,
                    }),
                },
            ],
            devices: 2,
            // The snapshot is taken before poll; rotating device 11 during
            // poll must reject only that device's event, not the whole batch.
            rotate_device: Some((admission.clone(), 11, 2)),
        };
        let devices = pump_input_admitted(
            &mut source,
            &sink,
            1,
            Duration::ZERO,
            Some(admission.as_ref()),
        )
        .expect("pump");
        assert_eq!(devices, 2);
        let queued = trusted.lock().expect("trusted");
        assert_eq!(queued.len(), 1, "only the still-live device may deliver");
        assert_eq!(queued[0].device_id, 10);
        assert_eq!(queued[0].code, 30);
        drop(queued);
        assert!(
            !engine.lock().expect("engine").input_enabled(),
            "a poll containing a rotated source must not publish readiness"
        );

        // With every observed source still live, readiness is published.
        let live = TokenAdmission::new(&[(10, 2), (11, 2)]);
        let mut quiet = BatchSource {
            events: Vec::new(),
            devices: 2,
            rotate_device: None,
        };
        pump_input_admitted(&mut quiet, &sink, 1, Duration::ZERO, Some(&live)).expect("pump");
        assert!(engine.lock().expect("engine").input_enabled());
    }
}
