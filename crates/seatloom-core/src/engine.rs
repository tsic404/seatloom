//! Control-plane engine: admission, one-time credentials, output views,
//! buffer import and registration, frame submission with ticket settlement,
//! and control-plane revocation.
//!
//! The engine owns the authoritative state (Seat/Domain/Producer/Output
//! generations, buffer import references and the ticket ledger) and consumes
//! protocol messages, returning fully framed replies. It performs no socket
//! I/O, so the daemon stays a thin transport layer and these semantics are
//! testable deterministically.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;

use nix::sys::stat::fstat;
use seatloom_protocol::{
    pixel_content_digest, Accepted, ActivateProducer, BufferDescriptor, BufferDestroyed,
    BufferRegistered, BufferRetired, BufferReusable, Capabilities, CapabilitiesChanged,
    DiscardReason, Discarded, GetCapabilities, Hello, Message, OutputView, Outputs, ProducerActive,
    ProtocolError, Reason, Rect, ReleaseBuffer, Revoked, SubmitBuffer, Unsupported, Welcome,
};

use crate::backend::{BackendDecision, BackendFrame, PresentationBackend};
use crate::credential::{
    CredentialClaims, CredentialError, CredentialSigner, MAX_CREDENTIAL_TTL_NS, PURPOSE_DESKTOP,
    ROLE_COMPOSITOR,
};
use crate::diagnostic::{EvidenceKind, TraceEvent, TraceName, TraceResult};
use crate::input::{
    DropReason, InputEvent, InputKind, InputPayload, InputTrust, RouteDecision, RouteTarget,
};
use crate::input_device::DeviceEvent;
use crate::ledger::{
    ConsumerKind, DiscardOutcome, FlipOutcome, FrameMeta, HardwareFlipEvidence, ReaderEvidence,
    ReuseOutcome, SettleOutcome, TicketLedger, TicketStatus,
};
use crate::model::{
    ConfigError, ControlError, DeliveredEvents, DomainId, EngineConfig, IssueRequest, LoginGrant,
    OutputState, PeerIdentity, ProcessVerifier, TicketId, WireMessage, FOURCC_AR24, FOURCC_XR24,
    SYNC_TYPE_FILE,
};
use crate::presentation::{
    select_path, FrameCandidate, OutputCapabilities, OutputFormats, PresentationFlow,
    PresentationPath, PresentationState,
};
use crate::removal::{
    RemovalAcceptance, RemovalClosureProof, RemovalPhase, RemovalProgress, RemovalRecord,
    RemovalSource, SeatRemovalOutcome, REMOVAL_SAFETY_BUDGET_NS,
};
use crate::write_gate::QuarantineReason;

pub const SERVER_CAPABILITY: &str = "buffer.v1";
/// Capability that opts a producer connection into normalized input events.
pub const INPUT_CAPABILITY: &str = "input.v1";
pub const MAX_CREDENTIAL_LEN: usize = 4096;
const MAX_HOST_WINDOW_FACTS: usize = 8;

/// Per-connection plan for one effective-capability change: the outputs the
/// connection may see and the generations its notification must carry.
#[derive(Debug)]
struct CapabilityChangePlan {
    connection: u64,
    capabilities: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    AwaitingHello,
    Negotiated,
    Active,
    Revoked,
}

#[derive(Debug, Clone)]
struct Negotiated {
    capabilities: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BufferPhase {
    Active,
    Retiring,
    Destroyed,
}

#[derive(Debug)]
struct BufferState {
    generation: u32,
    descriptor: BufferDescriptor,
    fds: Vec<OwnedFd>,
    phase: BufferPhase,
    current_frame: Option<u64>,
    release_request_id: Option<u64>,
}

#[derive(Debug)]
struct RenderProduct {
    frame_id: u64,
    fd: OwnedFd,
    checksum: u64,
    /// Only a DMA-BUF can be imported by the M-4 scanout path; a Worker
    /// product or a software file copy must stay on CPU full composition.
    scanout_importable: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FramePhase {
    Accepted,
    Executing,
    Presented,
}

struct FrameAccept {
    submit: SubmitBuffer,
    snapshot_id: u64,
    domain: DomainId,
    host_epoch: u64,
    path: PresentationPath,
    layout_generation: u32,
    device_generation: u32,
    trusted_layer_ids: Vec<u64>,
    /// Renderer generation that was in force when this frame was accepted.
    /// A later flip settles this frame's original tickets, but it never proves
    /// a replacement renderer generation.
    renderer_generation: u64,
    /// Non-zero when the frame was admitted through the protected recovery
    /// entry for this replacement renderer generation.
    recovery_generation: u64,
    width: u32,
    height: u32,
    /// Authoritative Host window fact this frame matched, if any. The receipt
    /// carries this record rather than the renderer's submitted labels.
    host_binding: Option<HostWindowBinding>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HostFrameIdentity {
    host_generation: [u8; 16],
    launch_id: [u8; 16],
    window: u64,
    view: u64,
    host_hit_revision: u64,
}

/// Parse the optional Host window identity a managed producer submits. All
/// five fields must be present together; a partial identity is malformed.
fn submitted_host_identity(submit: &SubmitBuffer) -> Result<Option<HostFrameIdentity>, ()> {
    match (
        submit.host_generation,
        submit.launch_id,
        submit.window,
        submit.view,
        submit.host_hit_revision,
    ) {
        (None, None, None, None, None) => Ok(None),
        (
            Some(host_generation),
            Some(launch_id),
            Some(window),
            Some(view),
            Some(host_hit_revision),
        ) => Ok(Some(HostFrameIdentity {
            host_generation,
            launch_id,
            window,
            view,
            host_hit_revision,
        })),
        _ => Err(()),
    }
}

#[derive(Debug, Clone)]
struct FrameState {
    frame_id: u64,
    snapshot_id: u64,
    /// Domain and host recovery epoch this frame was accepted under. A late
    /// flip from an older epoch can never become a new-generation receipt.
    domain: DomainId,
    host_epoch: u64,
    output_id: u64,
    output_generation: u32,
    layout_generation: u32,
    device_generation: u32,
    authorization_generation: u32,
    buffer_id: u64,
    buffer_generation: u32,
    request_id: u64,
    /// Primary scanout ticket, used for protocol correlation.
    ticket_id: TicketId,
    trace_id: u64,
    phase: FramePhase,
    trusted_layer_ids: Vec<u64>,
    flow: PresentationFlow,
    renderer_generation: u64,
    recovery_generation: u64,
    content_revision: u64,
    width: u32,
    height: u32,
    /// Host-verified window identity carried by the submitted frame. Zero
    /// values mean the frame had no such binding and cannot prove a first
    /// window.
    host_generation: [u8; 16],
    launch_id: [u8; 16],
    window: u64,
    view: u64,
    host_hit_revision: u64,
    /// Digest of the submitted buffer pixels the host bound to this window
    /// revision; a presented frame carries it forward.
    content_digest: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pending {
    Submit(u64),
    Release(u64),
}

#[derive(Debug)]
struct Connection {
    generation: u32,
    peer: PeerIdentity,
    phase: Phase,
    negotiated: Option<Negotiated>,
    producer_id: Option<u64>,
    /// The connection asked for input.v1 at HELLO. Only those connections are
    /// notified when the effective input capability changes.
    wants_input: bool,
    /// Required capabilities from HELLO. ACTIVATE re-checks them, because the
    /// effective set can change between WELCOME and activation.
    required: Vec<String>,
    /// Connection-scoped generation of the effective capability set, shared
    /// with `WELCOME` and advanced on every real change. A reply that was
    /// snapshotted before a change carries the old number, so a client can
    /// discard it instead of rolling its cached set back.
    negotiated_generation: u32,
    /// Generation announced in `WELCOME`. ACTIVATE compares it with the current
    /// one: a change while the connection was still negotiating produces no
    /// event, so the change is replayed when the connection becomes active.
    welcome_generation: u32,
    outstanding: HashMap<u64, Pending>,
    event_id: u64,
    buffers: HashMap<u64, BufferState>,
    render_products: HashMap<u64, RenderProduct>,
    frames: HashMap<u64, FrameState>,
    queue: VecDeque<u64>,
    input_events: Vec<DeviceInputDelivery>,
}

#[derive(Debug, Clone)]
struct SeatState {
    seat_id: u64,
    outputs: Vec<OutputState>,
    output_revision: u32,
    layout_generation: u32,
}

#[derive(Debug, Clone)]
struct LoginState {
    login_generation: u32,
    domain: DomainId,
    seat: u64,
    uid: u32,
}

#[derive(Debug, Clone)]
struct DomainState {
    login_instance: u64,
    seat: u64,
    authorized_outputs: Option<Vec<String>>,
    active_producer: Option<u64>,
    authorization_generation: u32,
}

#[derive(Debug, Clone)]
struct ProducerState {
    domain: DomainId,
    connection: u64,
    revoked: bool,
    last_frame_id: u64,
    /// Renderer instance generation bound to this producer when it activated.
    /// Every submitted frame is fixed to this value at acceptance; it is never
    /// re-read from the domain ledger for a later frame on the same instance.
    renderer_generation: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub enum DeviceInputDelivery {
    Producer {
        producer_id: u64,
        device_id: u64,
        kind: InputKind,
        payload: Option<InputPayload>,
    },
    TrustedChallenge {
        challenge_id: u64,
        challenge_generation: u32,
        device_id: u64,
        kind: InputKind,
        payload: Option<InputPayload>,
    },
}

#[derive(Debug)]
struct QuarantinedBuffer {
    descriptor: BufferDescriptor,
    fds: Vec<OwnedFd>,
    ticket_ids: Vec<TicketId>,
}
struct SessionTransitionState {
    next_ticket: u64,
    serving: u64,
}

struct SessionTransitionGate {
    state: std::sync::Mutex<SessionTransitionState>,
    ready: std::sync::Condvar,
}

impl SessionTransitionGate {
    fn new() -> Self {
        Self {
            state: std::sync::Mutex::new(SessionTransitionState {
                next_ticket: 0,
                serving: 0,
            }),
            ready: std::sync::Condvar::new(),
        }
    }

    fn ticket(&self) -> u64 {
        let mut state = self.state.lock().expect("session transition lock");
        let ticket = state.next_ticket;
        state.next_ticket += 1;
        ticket
    }

    fn wait(&self, ticket: u64) {
        let mut state = self.state.lock().expect("session transition lock");
        while state.serving != ticket {
            state = self.ready.wait(state).expect("session transition wait");
        }
    }

    fn finish(&self, ticket: u64) {
        let mut state = self.state.lock().expect("session transition lock");
        debug_assert_eq!(state.serving, ticket);
        state.serving += 1;
        self.ready.notify_all();
    }
}

/// One ordered backend session enable/disable effect. Obtained under the
/// Engine lock, run after dropping it.
pub struct SessionTransition {
    gate: std::sync::Arc<SessionTransitionGate>,
    ticket: u64,
    enabled: bool,
}

impl SessionTransition {
    pub fn run(
        self,
        backend: &std::sync::Arc<std::sync::Mutex<Box<dyn PresentationBackend>>>,
    ) -> Result<(), crate::backend::BackendError> {
        self.gate.wait(self.ticket);
        let result = backend
            .lock()
            .expect("backend lock")
            .set_session_enabled(self.enabled);
        self.gate.finish(self.ticket);
        result
    }
}

#[derive(Debug, Clone, Copy)]
struct RequestedPaths {
    direct_scanout: bool,
    plane_composition: bool,
    full_system_composition: bool,
}

/// C-R9 host-replacement state for one domain. `host_generation` is zero
/// until the replacement host is installed; `proven` becomes true only after
/// a frame carrying that host generation actually flipped. The old frames
/// and outputs recorded at loss keep their C-R9 scanout/media obligations
/// attributable to this domain until the rebuild gate proves them settled.
#[derive(Debug, Clone, PartialEq, Eq)]
struct HostRecovery {
    host_generation: [u8; 16],
    proven: bool,
    recovery_generation: u64,
    /// Outputs with their actual submission generation that must prove a
    /// stopped or trustedly replaced scanout before rebuilding.
    affected_outputs: Vec<(u64, u32)>,
    affected_snapshots: Vec<u64>,
    /// Output generations whose old scanout has already been proven stopped
    /// or replaced, so a later recovery attempt does not re-run the backend
    /// stop for evidence that is still current.
    scanout_proven: Vec<(u64, u32)>,
}

/// Persistent per-domain record of backend submission targets for the current
/// host epoch. Connection disconnects, missing flips and isolation cannot
/// erase these settlement obligations.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct DomainSettlement {
    epoch: u64,
    outputs: BTreeSet<(u64, u32)>,
    snapshots: BTreeSet<u64>,
}

/// Submission that currently owns hardware scanout on one output. Recovery
/// may only stop scanout for its own lost submission: another domain that
/// already flipped a newer frame on the same output generation supersedes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ScanoutOwner {
    domain: DomainId,
    frame_id: u64,
    snapshot_id: u64,
    output_generation: u32,
    presentation_sequence: u64,
}

/// Attachment and security generations captured when a recovery proof was
/// admitted. Installation must re-verify the same proof against the current
/// generations, so a detach, seal or new authorization cannot install a
/// replacement under old evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostRecoveryProof {
    pub domain: DomainId,
    pub login_instance: u64,
    pub login_generation: u32,
    pub seat: u64,
    pub uid: u32,
    pub renderer_generation: u64,
    pub recovery_generation: u64,
    pub authorization_generation: u32,
    pub device_generation: u32,
    pub pause_generation: u64,
}

/// Reason a lost domain is not yet safe to rebuild under C-R9.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostRecoveryError {
    NotRecovering,
    NotAttached,
    InvalidState,
    EffectsSealed,
    ScanoutStopUnproven,
    MediaUnsettled,
}

/// The Seatloom control plane.
type FrameSelection = Result<(PresentationPath, Vec<u64>, u64), (Reason, &'static str, bool)>;

pub struct Engine {
    cfg: EngineConfig,
    clock: std::sync::Arc<dyn crate::model::Clock>,
    verifier: std::sync::Arc<dyn ProcessVerifier>,
    signer: CredentialSigner,
    backend: std::sync::Arc<std::sync::Mutex<Box<dyn PresentationBackend>>>,
    /// Monotonic deadline per authorized domain: authentication must reach a
    /// contemporary first frame before it passes. Cleared when the first frame
    /// lands or the domain is withdrawn.
    authorization_deadlines: HashMap<u64, u64>,
    /// Monotonic epoch bumped whenever a backend session enable commits. A
    /// stop worker that started under an older epoch must not run its late
    /// disable over a newer enable.
    session_enable_epoch: u64,
    /// FIFO ordering for backend session enable/disable effects. Tickets are
    /// taken under the Engine lock and waited outside it, so a blocked backend
    /// call never holds the Engine lock a stop watchdog needs.
    session_transitions: std::sync::Arc<SessionTransitionGate>,
    seat: SeatState,
    requested_paths: HashMap<u64, RequestedPaths>,
    logins: HashMap<u64, LoginState>,
    domains: HashMap<DomainId, DomainState>,
    producers: HashMap<u64, ProducerState>,
    connections: HashMap<u64, Connection>,
    consumed_credentials: HashSet<[u8; 16]>,
    quarantined: Vec<QuarantinedBuffer>,
    ledger: TicketLedger,
    system: crate::system::SystemSeat,
    /// Removal accounting for this Seat (C-87). Kept after reclaim so old
    /// references and duplicate completions stay rejected.
    removal: Option<RemovalRecord>,
    last_presentation: HashMap<u64, EnginePresentationReceipt>,
    /// Confirmed flips per domain that the system has not yet read back.
    /// `last_presentation` only keeps the newest receipt per domain, so a
    /// second launch flipping before the next poll must not erase the first
    /// launch's proof. Each launch keeps its newest receipt until the system
    /// settles it.
    pending_presentations: HashMap<u64, Vec<EnginePresentationReceipt>>,
    renderer_generations: HashMap<u64, u64>,
    renderer_recovery: HashMap<u64, u64>,
    /// Replacement renderer generation proven by a real full-frame flip for
    /// one domain. Cleared when the renderer changes again.
    recovery_presented: HashMap<u64, u64>,
    /// C-R9 host replacement in progress for a domain whose host was lost,
    /// including the old frames whose scanout/media obligations must settle
    /// before a replacement host may be created.
    host_recovery: HashMap<u64, HostRecovery>,
    /// Backend submission targets of the current host epoch per domain.
    domain_settlements: HashMap<u64, DomainSettlement>,
    /// Current host recovery epoch per domain, bumped when a host is lost so
    /// old frames can never prove or settle the replacement generation.
    host_epochs: HashMap<u64, u64>,
    next_recovery_generation: u64,
    /// Window facts the current Host observed on its real protocol peers.
    /// Frames claiming a Host window identity are only bound when they match
    /// one of these recorded facts.
    host_window_facts: HashMap<u64, Vec<HostWindowBinding>>,
    /// Current hardware scanout owner per output, written only by a real
    /// confirmed flip and cleared when that scanout is stopped or replaced.
    scanout_owners: HashMap<u64, ScanoutOwner>,
    presentation_sequence: u64,
    device_input_deliveries: Vec<DeviceInputDelivery>,
    trusted_challenge_inputs: Vec<DeviceInputDelivery>,
    input_enabled: bool,
    next_connection_id: u64,
    next_producer_id: u64,
    next_buffer_id: u64,
    next_snapshot_id: u64,
    next_barrier_id: u64,
    /// Requests for closed tiers, keyed by stable tier name (`unknown` for
    /// names outside the table). The map is bounded by the table size plus one
    /// bucket, so client-supplied strings cannot grow it.
    capability_refusals: std::collections::BTreeMap<String, u64>,
    /// Checksum of the render-worker product handed to the backend on the
    /// most recent submission, when the buffer carried one.
    last_consumed_product_checksum: Option<u64>,
    last_flip_scanout_complete: bool,
    last_flip_copy_complete: bool,
}

/// Actual system presentation receipt derived from a confirmed hardware flip.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnginePresentationReceipt {
    pub domain: u64,
    pub producer_id: u64,
    pub authorization_generation: u32,
    pub renderer_generation: u64,
    pub presentation_sequence: u64,
    pub frame_id: u64,
    pub output_id: u64,
    pub output_generation: u32,
    /// Layout generation the flipped frame was accepted under, which must
    /// match the current seat layout at flip time.
    pub layout_generation: u32,
    pub presented_at_ns: u64,
    pub route_generation: u32,
    pub first_frame_proven: bool,
    /// Content revision and geometry of the frame the backend actually
    /// presented. Cross-checked against the host's window fact.
    pub content_revision: u64,
    pub width: u32,
    pub height: u32,
    /// Digest of the pixels actually flipped for this receipt.
    pub content_digest: u64,
    /// Host window identity from the frame that actually flipped. Together
    /// with the geometry and content revision this binds the receipt to one
    /// verified window rather than any window with similar numbers.
    pub host_generation: [u8; 16],
    pub launch_id: [u8; 16],
    pub window: u64,
    pub view: u64,
    pub host_hit_revision: u64,
}

/// A window fact the Host observed on its real protocol peer. Only facts
/// recorded from the protected host channel can bind a managed frame to a
/// window; the renderer's own submission labels never create a binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostWindowBinding {
    pub host_generation: [u8; 16],
    pub launch_id: [u8; 16],
    pub window: u64,
    pub view: u64,
    pub revision: u64,
    pub content_revision: u64,
    pub width: u32,
    pub height: u32,
    /// Digest of the committed application pixels the host observed.
    pub content_digest: u64,
}

/// Current system input gate derived from the Seat router.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EngineInputGate {
    pub domain: Option<u64>,
    pub producer_id: Option<u64>,
    pub ordinary_input_open: bool,
    pub route_generation: u32,
    pub first_frame_proven: bool,
    pub presented_frame_id: Option<u64>,
    pub presentation_sequence: u64,
}

fn reader_evidence_kind(kind: ConsumerKind) -> EvidenceKind {
    match kind {
        ConsumerKind::Gpu => EvidenceKind::GpuFence,
        ConsumerKind::Copy => EvidenceKind::CopyComplete,
        ConsumerKind::Scanout => EvidenceKind::ScanoutComplete,
        ConsumerKind::Capture => EvidenceKind::CaptureComplete,
    }
}

fn register_path_readers(
    ledger: &mut TicketLedger,
    snapshot_id: u64,
    existing: &[ConsumerKind],
    readers: &[ConsumerKind],
    now_ns: u64,
) -> Result<Vec<TicketId>, crate::ledger::LedgerError> {
    let mut added = Vec::new();
    for kind in readers {
        if existing.contains(kind) {
            continue;
        }
        let ticket = ledger.add_reader(snapshot_id, *kind, now_ns)?;
        added.push(ticket.ticket_id);
    }
    Ok(added)
}

impl Engine {
    pub fn new(
        cfg: EngineConfig,
        clock: std::sync::Arc<dyn crate::model::Clock>,
        verifier: std::sync::Arc<dyn ProcessVerifier>,
        signer: CredentialSigner,
        backend: Box<dyn PresentationBackend>,
    ) -> Result<Engine, ConfigError> {
        cfg.validate()?;
        let outputs = cfg
            .seat
            .outputs
            .iter()
            .enumerate()
            .map(|(index, config)| OutputState {
                output_id: index as u64 + 1,
                config: config.clone(),
                generation: 1,
                capability_generation: 1,
            })
            .collect();
        let seat_id = cfg.seat.seat_id;
        let system_outputs = cfg
            .seat
            .outputs
            .iter()
            .enumerate()
            .map(|(index, _)| crate::system::OutputHandle {
                output_id: index as u64 + 1,
                output_generation: 1,
            })
            .collect();
        let requested_paths = cfg
            .seat
            .outputs
            .iter()
            .enumerate()
            .map(|(index, config)| {
                (
                    index as u64 + 1,
                    RequestedPaths {
                        direct_scanout: config.direct_scanout,
                        plane_composition: config.plane_composition,
                        full_system_composition: config.full_system_composition,
                    },
                )
            })
            .collect();
        let system = crate::system::SystemSeat::with_clock(seat_id, system_outputs, clock.clone());
        let mut engine = Engine {
            cfg,
            clock,
            verifier,
            signer,
            backend: std::sync::Arc::new(std::sync::Mutex::new(backend)),
            authorization_deadlines: HashMap::new(),
            session_enable_epoch: 0,
            session_transitions: std::sync::Arc::new(SessionTransitionGate::new()),
            seat: SeatState {
                seat_id,
                outputs,
                output_revision: 1,
                layout_generation: 1,
            },
            requested_paths,
            logins: HashMap::new(),
            domains: HashMap::new(),
            producers: HashMap::new(),
            connections: HashMap::new(),
            consumed_credentials: HashSet::new(),
            quarantined: Vec::new(),
            ledger: TicketLedger::new(),
            system,
            removal: None,
            last_presentation: HashMap::new(),
            pending_presentations: HashMap::new(),
            renderer_generations: HashMap::new(),
            renderer_recovery: HashMap::new(),
            recovery_presented: HashMap::new(),
            host_recovery: HashMap::new(),
            domain_settlements: HashMap::new(),
            host_epochs: HashMap::new(),
            next_recovery_generation: 1,
            host_window_facts: HashMap::new(),
            scanout_owners: HashMap::new(),
            presentation_sequence: 0,
            device_input_deliveries: Vec::new(),
            trusted_challenge_inputs: Vec::new(),
            input_enabled: false,
            next_connection_id: 1,
            next_producer_id: 1,
            next_buffer_id: 1,
            next_snapshot_id: 1,
            capability_refusals: std::collections::BTreeMap::new(),
            next_barrier_id: 1,
            last_consumed_product_checksum: None,
            last_flip_scanout_complete: false,
            last_flip_copy_complete: false,
        };
        engine.refresh_probed_paths();
        Ok(engine)
    }

    fn refresh_probed_path(&mut self, output_id: u64) {
        let Some(requested) = self.requested_paths.get(&output_id).copied() else {
            return;
        };
        let Some(probed) = self
            .backend
            .lock()
            .expect("backend lock")
            .probed_paths(output_id)
        else {
            return;
        };
        if let Some(output) = self
            .seat
            .outputs
            .iter_mut()
            .find(|output| output.output_id == output_id)
        {
            output.config.direct_scanout = requested.direct_scanout;
            output.config.plane_composition =
                requested.plane_composition && probed.plane_composition;
            output.config.full_system_composition =
                requested.full_system_composition && probed.full_system_composition;
        }
    }

    fn refresh_probed_paths(&mut self) {
        let output_ids: Vec<u64> = self
            .seat
            .outputs
            .iter()
            .map(|output| output.output_id)
            .collect();
        for output_id in output_ids {
            self.refresh_probed_path(output_id);
        }
    }

    pub fn seat_id(&self) -> u64 {
        self.seat.seat_id
    }

    pub fn output_ids(&self) -> Vec<u64> {
        self.seat
            .outputs
            .iter()
            .map(|output| output.output_id)
            .collect()
    }

    pub fn output_alias(&self, output_id: u64) -> Option<&str> {
        self.seat
            .outputs
            .iter()
            .find(|output| output.output_id == output_id)
            .map(|output| output.config.alias.as_str())
    }

    /// Record a refused tier request. The key is always a table name or the
    /// `unknown` bucket, never the raw client string.
    fn record_capability_refusal(&mut self, wire: &str) {
        *self
            .capability_refusals
            .entry(wire.to_string())
            .or_insert(0) += 1;
    }

    pub fn backend_label(&self) -> &'static str {
        self.backend.lock().expect("backend lock").label()
    }

    /// Tiers this deployment actually announces. A table row that is frozen
    /// and proven is announced only while the feature is effective: `input.v1`
    /// requires working input routing, so a deployment that opened no input
    /// device reports `buffer.v1` alone.
    pub fn announced_capabilities(&self) -> Vec<&'static str> {
        crate::support::announced_wires(self.input_enabled)
    }

    /// Refused tier requests since start, ordered by tier name.
    pub fn capability_refusals(&self) -> Vec<crate::support::RefusedCapability> {
        self.capability_refusals
            .iter()
            .map(|(wire, count)| crate::support::RefusedCapability {
                wire: wire.clone(),
                count: *count,
            })
            .collect()
    }

    /// Evaluate an explicit enable request. An announced tier reports success;
    /// every other tier is refused with its status and unlift condition and is
    /// counted, so the attempt is observable without changing the announced
    /// set.
    pub fn request_tier(&mut self, wire: &str) -> crate::support::TierDecision {
        let decision = crate::support::TierDecision::from_request(wire, self.input_enabled);
        if !decision.announced {
            let key = crate::capability::spec(wire)
                .map(|spec| spec.wire)
                .unwrap_or("unknown");
            self.record_capability_refusal(key);
        }
        decision
    }

    /// What this deployment announces and refuses. This is the product support
    /// entry: announced tiers, every closed tier with its unlift condition, the
    /// per-output paths and refresh announcement, and the refusal counters.
    pub fn support_report(&self) -> crate::support::SupportReport {
        let quarantined_outputs = self
            .seat
            .outputs
            .iter()
            .map(|output| output.output_id)
            .filter(|output_id| self.is_output_quarantined(*output_id))
            .collect();
        let outputs = self
            .seat
            .outputs
            .iter()
            .map(|output| crate::support::SupportOutput {
                alias: output.config.alias.clone(),
                output_id: output.output_id,
                generation: output.generation,
                capability_generation: output.capability_generation,
                width: output.config.width,
                height: output.config.height,
                refresh_min_mhz: output.config.refresh_min_mhz,
                refresh_max_mhz: output.config.refresh_max_mhz,
                refresh_announced: output.config.refresh_min_mhz != 0
                    && crate::capability::refresh_announced(output.config.refresh_min_mhz)
                    && crate::capability::refresh_announced(output.config.refresh_max_mhz),
                modes: output.config.modes.clone(),
                direct_scanout: output.config.direct_scanout,
                plane_composition: output.config.plane_composition,
                full_system_composition: output.config.full_system_composition,
            })
            .collect();
        crate::support::SupportReport {
            schema: crate::support::SUPPORT_SCHEMA_VERSION,
            backend: self.backend.lock().expect("backend lock").label(),
            announced: self.announced_capabilities(),
            tiers: crate::support::all_tiers(self.input_enabled),
            refused: self.capability_refusals(),
            seat: crate::support::SupportSeat {
                seat_id: self.seat.seat_id,
                state: self.system.state().label().to_string(),
                device_generation: self.system.device_generation(),
                input_sealed: self.system.is_normal_input_sealed(),
                quarantined_outputs,
            },
            outputs,
        }
    }

    pub fn issuer_generation(&self) -> u32 {
        self.signer.issuer_generation()
    }

    pub fn credential_signer(&self) -> &CredentialSigner {
        &self.signer
    }

    /// System-side Seat coordinator: lifecycle, input routing, trusted UI,
    /// write gate quarantine and the versioned diagnostic trace.
    pub fn system(&self) -> &crate::system::SystemSeat {
        &self.system
    }

    pub fn system_mut(&mut self) -> &mut crate::system::SystemSeat {
        &mut self.system
    }

    /// Withdraw every pending effect at the stop entry. The pause generation
    /// advances and ordinary input seals without publishing a state.
    pub fn seal_effects(&mut self) -> u64 {
        self.system.seal_effects()
    }

    /// True while non-resume effects must not commit.
    pub fn effects_sealed(&self) -> bool {
        self.system.lifecycle().effects_sealed()
    }

    pub fn mono_now(&self) -> u64 {
        self.clock.mono_ns()
    }

    pub fn set_authorization_deadline(&mut self, domain: u64, deadline_ns: u64) {
        self.authorization_deadlines.insert(domain, deadline_ns);
    }

    fn authorization_deadline_expired(&self, domain: u64) -> bool {
        self.authorization_deadlines
            .get(&domain)
            .is_some_and(|deadline| self.clock.mono_ns() > *deadline)
    }

    /// True only while this login instance is the current authorized login of
    /// that domain; a stale job cannot claim a newer login's authorization.
    pub fn login_is_authorized(&self, login_instance: u64, domain: u64) -> bool {
        let Some(login) = self.logins.get(&login_instance) else {
            return false;
        };
        if login.domain != domain {
            return false;
        }
        let lifecycle = self.system.lifecycle();
        lifecycle.authorized_domain() == Some(domain)
            && lifecycle.authorized_login() == Some(u64::from(login.login_generation))
    }

    /// Claim a backend session-enable transition and advance the enable epoch
    /// in the same Engine commit. The caller must drop the Engine guard and run
    /// the returned transition, so no backend lock is taken under Engine.
    pub fn begin_session_enable(&mut self) -> SessionTransition {
        self.session_enable_epoch += 1;
        SessionTransition {
            gate: self.session_transitions.clone(),
            ticket: self.session_transitions.ticket(),
            enabled: true,
        }
    }

    /// Claim a backend disable for a stop that started under `epoch`. Returns
    /// `None` once a newer enable committed, so the late disable never lands.
    pub fn claim_session_disable(&mut self, epoch: u64) -> Option<SessionTransition> {
        if self.session_enable_epoch != epoch {
            return None;
        }
        Some(SessionTransition {
            gate: self.session_transitions.clone(),
            ticket: self.session_transitions.ticket(),
            enabled: false,
        })
    }

    pub fn session_enable_epoch(&self) -> u64 {
        self.session_enable_epoch
    }

    /// The last frame the system actually confirmed from hardware flip
    /// evidence for one domain. A caller cannot make this proof true by
    /// reporting a boolean.
    pub fn last_presentation(&self, domain: u64) -> Option<EnginePresentationReceipt> {
        self.last_presentation.get(&domain).copied()
    }

    /// Domains that still have confirmed flips waiting for system read-back.
    pub fn pending_presentation_domains(&self) -> Vec<u64> {
        self.pending_presentations.keys().copied().collect()
    }

    /// Take one domain's unsettled presentation receipts. The caller is the
    /// system settling them under the Engine lock, so each receipt is handed
    /// out once; a still-pending launch keeps its receipt in the Host ledger.
    pub fn take_pending_presentations(&mut self, domain: u64) -> Vec<EnginePresentationReceipt> {
        self.pending_presentations
            .remove(&domain)
            .unwrap_or_default()
    }

    fn clear_domain_presentation(&mut self, domain: u64) {
        self.last_presentation.remove(&domain);
        self.pending_presentations.remove(&domain);
    }

    /// Current ordinary input gate read from the real Seat router for one
    /// domain. The presented frame and sequence remain those of this domain.
    pub fn input_gate(&self, domain: u64) -> EngineInputGate {
        let active = self.system.active_route_producer();
        let receipt = self.last_presentation.get(&domain).copied();
        EngineInputGate {
            domain: active.map(|(domain, _)| domain),
            producer_id: active.map(|(_, producer)| producer),
            ordinary_input_open: active.is_some_and(|(active_domain, _)| active_domain == domain),
            route_generation: self.system.route_generation(),
            first_frame_proven: self.system.first_frame_proven(),
            presented_frame_id: receipt.map(|receipt| receipt.frame_id),
            presentation_sequence: receipt.map_or(0, |receipt| receipt.presentation_sequence),
        }
    }

    /// A renderer loss withdraws candidate rights and the ordinary route only
    /// for the affected domain, after the system confirms the new renderer
    /// generation. The host ledger keeps the same host generation and
    /// endpoints; trusted layers and other domains stay untouched.
    pub fn renderer_lost(&mut self, domain: DomainId, new_renderer_generation: u64) {
        self.renderer_generations
            .insert(domain, new_renderer_generation);
        self.recovery_presented.remove(&domain);
        if new_renderer_generation != 0 {
            self.renderer_recovery
                .insert(domain, new_renderer_generation);
        }
        // The lost renderer instance is separated from its replacement. Its
        // already active producer connection can no longer submit frames or
        // claim the replacement generation; a fresh instance must activate.
        if let Some(state) = self.domains.get_mut(&domain) {
            if let Some(producer_id) = state.active_producer.take() {
                if let Some(producer) = self.producers.get_mut(&producer_id) {
                    producer.revoked = true;
                }
            }
        }
        self.system.withdraw_candidates(domain);
        self.system.seal_domain_route(domain);
        self.clear_domain_presentation(domain);
    }

    /// A lost domain host is a C-R9 failure of its whole domain: the engine
    /// withdraws candidate rights, seals the ordinary route and stops
    /// admitting frames or new producer activations for that domain until a
    /// replacement host generation, endpoint publication and launch are
    /// proven again. Other domains stay live.
    pub fn host_lost(&mut self, domain: DomainId) {
        // Take the persistent per-domain submission ledger for this host
        // epoch before clearing producer bindings. Connection disconnects,
        // missing flips and isolation never erase these obligations.
        let lost_epoch = self.current_host_epoch(domain);
        let settlement = self
            .domain_settlements
            .remove(&domain)
            .filter(|settlement| settlement.epoch == lost_epoch)
            .unwrap_or_default();
        let mut affected_snapshots: Vec<u64> = settlement.snapshots.iter().copied().collect();
        let mut affected_outputs: Vec<(u64, u32)> = settlement.outputs.iter().copied().collect();
        let domain_connections: Vec<u64> = self
            .producers
            .values()
            .filter(|producer| producer.domain == domain)
            .map(|producer| producer.connection)
            .collect();
        if let Some(receipt) = self.last_presentation.get(&domain) {
            affected_outputs.push((receipt.output_id, receipt.output_generation));
        }
        for connection in domain_connections {
            let frames: Vec<(u64, u64, u64, u32, FramePhase)> = self
                .connections
                .get(&connection)
                .map(|conn| {
                    conn.frames
                        .values()
                        .map(|frame| {
                            (
                                frame.frame_id,
                                frame.snapshot_id,
                                frame.output_id,
                                frame.output_generation,
                                frame.phase,
                            )
                        })
                        .collect()
                })
                .unwrap_or_default();
            for (frame_id, snapshot_id, output_id, output_generation, phase) in frames {
                match phase {
                    // A frame that never reached the backend has no media
                    // obligation to wait for; discard it and release its
                    // open tickets against the old account.
                    FramePhase::Accepted => {
                        let _ =
                            self.discard_frame(connection, frame_id, DiscardReason::Revoked, None);
                    }
                    // Frames already handed to the backend keep their reader
                    // tickets intact so a late completion can settle only the
                    // original account, while the storage stays isolated and
                    // can never become reusable or prove the replacement.
                    FramePhase::Executing | FramePhase::Presented => {
                        affected_snapshots.push(snapshot_id);
                        affected_outputs.push((output_id, output_generation));
                        let _ = self.ledger.isolate_frame(snapshot_id);
                    }
                }
            }
        }
        for snapshot in &affected_snapshots {
            let _ = self.ledger.isolate_frame(*snapshot);
        }
        affected_snapshots.sort_unstable();
        affected_snapshots.dedup();
        affected_outputs.sort_unstable();
        affected_outputs.dedup();
        // Start the next host epoch so no old frame can become a receipt for
        // the replacement generation.
        self.host_epochs.insert(domain, lost_epoch.wrapping_add(1));
        self.system.withdraw_candidates(domain);
        self.system.seal_domain_route(domain);
        self.clear_domain_presentation(domain);
        self.renderer_recovery.remove(&domain);
        self.recovery_presented.remove(&domain);
        self.host_window_facts.remove(&domain);
        let recovery_generation = self.next_recovery_generation;
        self.next_recovery_generation = self.next_recovery_generation.wrapping_add(1);
        self.host_recovery.insert(
            domain,
            HostRecovery {
                host_generation: [0u8; 16],
                proven: false,
                recovery_generation,
                affected_outputs,
                affected_snapshots,
                scanout_proven: Vec::new(),
            },
        );
        if let Some(state) = self.domains.get_mut(&domain) {
            state.active_producer = None;
        }
        self.connection_producers_clear(domain);
    }

    /// Current Renderer generation the system binds into any newly created
    /// host generation. A host installed after a Renderer replacement must
    /// use this generation, not a fresh ledger-local counter.
    pub fn renderer_generation_for(&self, domain: DomainId) -> u64 {
        self.renderer_generations.get(&domain).copied().unwrap_or(1)
    }

    fn current_host_epoch(&self, domain: DomainId) -> u64 {
        self.host_epochs.get(&domain).copied().unwrap_or(0)
    }

    fn note_backend_submission(
        &mut self,
        domain: DomainId,
        snapshot_id: u64,
        output_id: u64,
        output_generation: u32,
    ) {
        let epoch = self.current_host_epoch(domain);
        let settlement = self.domain_settlements.entry(domain).or_default();
        if settlement.epoch != epoch {
            *settlement = DomainSettlement {
                epoch,
                ..DomainSettlement::default()
            };
        }
        settlement.outputs.insert((output_id, output_generation));
        settlement.snapshots.insert(snapshot_id);
    }

    fn note_snapshot_settled(&mut self, snapshot_id: u64) {
        for settlement in self.domain_settlements.values_mut() {
            settlement.snapshots.remove(&snapshot_id);
        }
    }

    fn host_recovery_attachment(
        &self,
        domain: DomainId,
        login_instance: u64,
        login_generation: u32,
        seat: u64,
        uid: u32,
    ) -> Result<u32, HostRecoveryError> {
        let Some(login) = self.logins.get(&login_instance) else {
            return Err(HostRecoveryError::NotAttached);
        };
        if login.domain != domain
            || login.login_generation != login_generation
            || login.seat != seat
            || login.uid != uid
        {
            return Err(HostRecoveryError::NotAttached);
        }
        let Some(domain_state) = self.domains.get(&domain) else {
            return Err(HostRecoveryError::NotAttached);
        };
        if domain_state.login_instance != login_instance
            || domain_state.seat != seat
            || !self.login_is_authorized(login_instance, domain)
            || self.authorization_deadline_expired(domain)
        {
            return Err(HostRecoveryError::NotAttached);
        }
        Ok(domain_state.authorization_generation)
    }

    /// C-R9 rebuild gate for a lost domain host. A replacement may only be
    /// created while the login/seat is still current and attached, every
    /// affected output has an actual scanout stop (or proven trusted
    /// replacement) and the old domain's media obligations are settled.
    /// Unsettled media keeps the old frames isolated and refuses the rebuild.
    /// Returns the attachment and security proof the installation must
    /// re-verify against the current generations.
    pub fn prepare_host_recovery(
        &mut self,
        domain: DomainId,
        login_instance: u64,
        login_generation: u32,
        seat: u64,
        uid: u32,
    ) -> Result<HostRecoveryProof, HostRecoveryError> {
        let Some(recovery) = self.host_recovery.get(&domain).cloned() else {
            return Err(HostRecoveryError::NotRecovering);
        };
        let authorization_generation =
            self.host_recovery_attachment(domain, login_instance, login_generation, seat, uid)?;
        if self.system.lifecycle().effects_sealed() {
            return Err(HostRecoveryError::EffectsSealed);
        }
        if !matches!(
            self.system.state(),
            crate::lifecycle::SeatState::Preparing
                | crate::lifecycle::SeatState::Desktop
                | crate::lifecycle::SeatState::Recovering
                | crate::lifecycle::SeatState::Locked
        ) {
            return Err(HostRecoveryError::InvalidState);
        }
        let affected = recovery.affected_snapshots.clone();
        let mut proven_outputs = recovery.scanout_proven.clone();
        for (output_id, output_generation) in &recovery.affected_outputs {
            if !proven_outputs.contains(&(*output_id, *output_generation)) {
                // Touch hardware only when the affected old generation is still
                // the current one: a re-probed (or removed) output settles the
                // old obligation from the replacement record without stopping a
                // newer owner's current scanout.
                if self.output_generation(*output_id) == Some(*output_generation) {
                    // A newer frame from another domain presented on the same
                    // output and generation has already replaced the lost
                    // submission on hardware; stopping by output id here would
                    // stop that new owner's scanout.
                    let superseded = self.scanout_owners.get(output_id).is_some_and(|owner| {
                        owner.domain != domain && owner.output_generation == *output_generation
                    });
                    if !superseded {
                        let trusted_replacement = self
                            .system
                            .trusted_coverage_proven(*output_id, *output_generation);
                        if !trusted_replacement {
                            let evidence = self
                                .stop_output_scanout_for_recovery(*output_id, *output_generation)
                                .map_err(|_| HostRecoveryError::ScanoutStopUnproven)?;
                            if evidence.output_id != *output_id
                                || evidence.output_generation != *output_generation
                                || evidence.crtc_active
                            {
                                return Err(HostRecoveryError::ScanoutStopUnproven);
                            }
                        }
                        self.scanout_owners.remove(output_id);
                    }
                }
                proven_outputs.push((*output_id, *output_generation));
            }
            // Scanout stop or trusted replacement settles the old scanout
            // reader for snapshots on this output. Media readers remain for
            // the separate closure check below.
            for snapshot in &affected {
                if self.ledger.frame(*snapshot).is_some_and(|frame| {
                    frame.meta.output_id == *output_id
                        && frame.meta.output_generation == *output_generation
                }) {
                    self.ledger.quarantine_scanout(*snapshot);
                }
            }
        }
        if let Some(stored) = self.host_recovery.get_mut(&domain) {
            stored.scanout_proven = proven_outputs;
        }
        for snapshot in &recovery.affected_snapshots {
            if let Some(frame) = self.ledger.frame(*snapshot) {
                if frame.tickets.iter().any(|ticket| {
                    ticket.consumer_kind != ConsumerKind::Scanout
                        && ticket.status != TicketStatus::Released
                }) {
                    return Err(HostRecoveryError::MediaUnsettled);
                }
            }
        }
        let lifecycle = self.system.lifecycle();
        Ok(HostRecoveryProof {
            domain,
            login_instance,
            login_generation,
            seat,
            uid,
            renderer_generation: self.renderer_generation_for(domain),
            recovery_generation: recovery.recovery_generation,
            authorization_generation,
            device_generation: lifecycle.device_generation(),
            pause_generation: lifecycle.pause_generation(),
        })
    }

    /// Re-verify a recovery proof against the current attachment and
    /// security-surface generations immediately before installing the
    /// replacement host. A seal, detach, revocation or device generation
    /// change after `prepare_host_recovery` refuses the installation.
    pub fn confirm_host_recovery_install(
        &self,
        domain: DomainId,
        proof: &HostRecoveryProof,
    ) -> Result<(), HostRecoveryError> {
        if proof.domain != domain {
            return Err(HostRecoveryError::InvalidState);
        }
        let Some(recovery) = self.host_recovery.get(&domain) else {
            return Err(HostRecoveryError::NotRecovering);
        };
        if recovery.recovery_generation != proof.recovery_generation
            || recovery.host_generation != [0u8; 16]
        {
            return Err(HostRecoveryError::InvalidState);
        }
        let authorization_generation = self.host_recovery_attachment(
            domain,
            proof.login_instance,
            proof.login_generation,
            proof.seat,
            proof.uid,
        )?;
        let lifecycle = self.system.lifecycle();
        if lifecycle.effects_sealed() {
            return Err(HostRecoveryError::EffectsSealed);
        }
        if !matches!(
            self.system.state(),
            crate::lifecycle::SeatState::Preparing
                | crate::lifecycle::SeatState::Desktop
                | crate::lifecycle::SeatState::Recovering
                | crate::lifecycle::SeatState::Locked
        ) {
            return Err(HostRecoveryError::InvalidState);
        }
        if authorization_generation != proof.authorization_generation
            || lifecycle.device_generation() != proof.device_generation
            || lifecycle.pause_generation() != proof.pause_generation
            || self.renderer_generation_for(domain) != proof.renderer_generation
        {
            return Err(HostRecoveryError::NotAttached);
        }
        Ok(())
    }

    fn stop_output_scanout_for_recovery(
        &mut self,
        output_id: u64,
        output_generation: u32,
    ) -> Result<crate::backend::ScanoutStopEvidence, crate::backend::BackendError> {
        self.backend
            .lock()
            .expect("backend lock")
            .stop_scanout(output_id, output_generation)
    }

    /// Clear the producer bindings of a domain whose host retired. The
    /// connections themselves are closed by the daemon; this only makes sure
    /// an already disconnected host producer cannot keep an active route.
    fn connection_producers_clear(&mut self, domain: DomainId) {
        let revoked: Vec<u64> = self
            .producers
            .iter()
            .filter(|(_, producer)| producer.domain == domain)
            .map(|(producer_id, _)| *producer_id)
            .collect();
        for producer_id in revoked {
            if let Some(producer) = self.producers.remove(&producer_id) {
                if let Some(connection) = self.connections.get_mut(&producer.connection) {
                    connection.producer_id = None;
                    connection.phase = Phase::Revoked;
                }
            }
        }
    }

    /// Whether a replacement renderer generation is still proving its first
    /// full frame for this domain. Only a full-frame replay may pass the
    /// protected recovery admission while ordinary candidates stay withdrawn.
    pub fn renderer_recovery_pending(&self, domain: DomainId) -> Option<u64> {
        let pending = *self.renderer_recovery.get(&domain)?;
        (self.renderer_generations.get(&domain) == Some(&pending)).then_some(pending)
    }

    /// The replacement renderer generation proven by a real full-frame flip
    /// for this domain, only while it is still the current generation.
    pub fn proven_recovery_generation(&self, domain: DomainId) -> Option<u64> {
        let presented = *self.recovery_presented.get(&domain)?;
        (self.renderer_generations.get(&domain) == Some(&presented)
            && self.renderer_recovery_pending(domain) == Some(presented))
        .then_some(presented)
    }

    /// A replacement renderer proved a full frame matching the host hit
    /// geometry: reopen the candidate gate and ordinary route for this
    /// domain's current active producer only while the seat remains in the
    /// ordinary desktop state.
    pub fn reopen_after_renderer_recovery(
        &mut self,
        domain: DomainId,
        renderer_generation: u64,
        frame_revision: u64,
        host_hit_revision: u64,
    ) -> bool {
        if !self.can_reopen_after_renderer_recovery(
            domain,
            renderer_generation,
            frame_revision,
            host_hit_revision,
        ) {
            return false;
        }
        let Some(state) = self.domains.get(&domain) else {
            return false;
        };
        let Some(producer_id) = state.active_producer else {
            return false;
        };
        let authorization_generation = state.authorization_generation;
        self.renderer_recovery.remove(&domain);
        self.recovery_presented.remove(&domain);
        self.host_recovery.remove(&domain);
        self.system.reopen_candidate_rights(domain);
        self.system
            .reopen_normal_route(domain, producer_id, authorization_generation);
        true
    }

    /// A replacement host generation was installed for a domain whose host
    /// was lost. Only that generation's own full frame may enter the C-R9
    /// recovery admission while ordinary candidates remain withdrawn.
    pub fn host_replacement_started(&mut self, domain: DomainId, host_generation: [u8; 16]) {
        if host_generation == [0u8; 16] {
            return;
        }
        if let Some(recovery) = self.host_recovery.get_mut(&domain) {
            recovery.host_generation = host_generation;
            recovery.proven = false;
        }
    }

    /// Expected replacement host generation while the domain is in C-R9
    /// recovery; zero means no replacement has been installed yet.
    pub fn host_recovery_pending(&self, domain: DomainId) -> Option<[u8; 16]> {
        self.host_recovery
            .get(&domain)
            .map(|recovery| recovery.host_generation)
    }

    /// Whether the replacement host's own frame has actually flipped and can
    /// reopen the ordinary route for this domain.
    pub fn can_reopen_after_host_recovery(
        &self,
        domain: DomainId,
        host_generation: [u8; 16],
        frame_revision: u64,
        host_hit_revision: u64,
    ) -> bool {
        let Some(recovery) = self.host_recovery.get(&domain) else {
            return false;
        };
        if !recovery.proven
            || recovery.host_generation == [0u8; 16]
            || recovery.host_generation != host_generation
        {
            return false;
        }
        if self.system.state() != crate::lifecycle::SeatState::Desktop {
            return false;
        }
        if frame_revision == 0 || frame_revision != host_hit_revision {
            return false;
        }
        let Some(last) = self.last_presentation.get(&domain) else {
            return false;
        };
        if last.domain != domain
            || last.host_generation != host_generation
            || last.host_hit_revision != host_hit_revision
            || last.renderer_generation != self.renderer_generation_for(domain)
        {
            return false;
        }
        self.renderer_recovery_pending(domain).is_none()
    }

    /// Reopen candidate rights and the ordinary route after the replacement
    /// host generation's own frame was actually presented and matched the
    /// host hit geometry. A locked seat stays closed.
    pub fn reopen_after_host_recovery(
        &mut self,
        domain: DomainId,
        host_generation: [u8; 16],
        frame_revision: u64,
        host_hit_revision: u64,
    ) -> bool {
        if !self.can_reopen_after_host_recovery(
            domain,
            host_generation,
            frame_revision,
            host_hit_revision,
        ) {
            return false;
        }
        let Some(state) = self.domains.get(&domain) else {
            return false;
        };
        let Some(producer_id) = state.active_producer else {
            return false;
        };
        let authorization_generation = state.authorization_generation;
        self.host_recovery.remove(&domain);
        self.system.reopen_candidate_rights(domain);
        self.system
            .reopen_normal_route(domain, producer_id, authorization_generation);
        true
    }

    /// Same checks as recovery without changing the gates, so the host ledger
    /// can be reopened only after both ledgers agree.
    pub fn can_reopen_after_renderer_recovery(
        &self,
        domain: DomainId,
        renderer_generation: u64,
        frame_revision: u64,
        host_hit_revision: u64,
    ) -> bool {
        if self.renderer_recovery_pending(domain) != Some(renderer_generation) {
            return false;
        }
        if self.proven_recovery_generation(domain) != Some(renderer_generation) {
            return false;
        }
        if self.renderer_generations.get(&domain).copied() != Some(renderer_generation) {
            return false;
        }
        if self.system.state() != crate::lifecycle::SeatState::Desktop {
            return false;
        }
        if frame_revision == 0 || frame_revision != host_hit_revision {
            return false;
        }
        let Some(state) = self.domains.get(&domain) else {
            return false;
        };
        let Some(producer_id) = state.active_producer else {
            return false;
        };
        !self
            .producers
            .get(&producer_id)
            .is_none_or(|producer| producer.revoked)
    }

    pub fn has_domain(&self, domain: DomainId) -> bool {
        self.domains.contains_key(&domain)
    }

    /// Record a Host-observed window fact from the protected host channel.
    /// Later facts for the same window replace the earlier revision; the
    /// per-domain record is bounded by the number of live windows a first-window
    /// proof can correlate with.
    pub fn record_host_window_fact(&mut self, domain: DomainId, fact: HostWindowBinding) {
        let facts = self.host_window_facts.entry(domain).or_default();
        if let Some(existing) = facts.iter_mut().find(|existing| {
            existing.launch_id == fact.launch_id
                && existing.window == fact.window
                && existing.view == fact.view
        }) {
            *existing = fact;
        } else {
            if facts.len() >= MAX_HOST_WINDOW_FACTS {
                facts.remove(0);
            }
            facts.push(fact);
        }
    }

    /// Window facts recorded for one domain, in arrival order.
    pub fn host_window_facts(&self, domain: DomainId) -> &[HostWindowBinding] {
        self.host_window_facts
            .get(&domain)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    /// Actual layout generation in force for the seat.
    pub fn layout_generation(&self) -> u32 {
        self.seat.layout_generation
    }

    /// Record whether the daemon attached a working device input source.
    /// Control status exposes this so a degraded `--input auto` start is
    /// observable instead of living only in a log line.
    /// Publish the effective input state. A real transition updates the
    /// negotiated capability set and returns one `CAPABILITIES_CHANGED` event
    /// per output for every active producer that asked for input, so a
    /// connected producer observes the withdrawal or renegotiation (C-100)
    /// instead of silently losing input. `INPUT_CAPABILITY` is added back when
    /// routing becomes effective again.
    pub fn set_input_enabled(&mut self, enabled: bool) -> Vec<DeliveredEvents> {
        if self.input_enabled == enabled {
            return Vec::new();
        }
        self.input_enabled = enabled;
        // The negotiated capability set is connection-scoped, so only the
        // connections that asked for input change. The output-scoped
        // `capability_generation` deliberately stays put: it guards formats,
        // sync types, modes, budget and effects, none of which move with
        // input routing. Advancing it here invalidated Buffer-only producers'
        // snapshots without any way for them to learn about it.
        let mut plan: Vec<CapabilityChangePlan> = Vec::new();
        for (connection, conn) in self.connections.iter_mut() {
            if !conn.wants_input {
                continue;
            }
            let Some(negotiated) = conn.negotiated.as_mut() else {
                continue;
            };
            negotiated
                .capabilities
                .retain(|capability| capability != INPUT_CAPABILITY);
            if enabled {
                negotiated.capabilities.push(INPUT_CAPABILITY.to_string());
            }
            conn.negotiated_generation += 1;
            if conn.phase != Phase::Active {
                continue;
            }
            let capabilities = negotiated.capabilities.clone();
            plan.push(CapabilityChangePlan {
                connection: *connection,
                capabilities,
            });
        }
        let mut deliveries = Vec::new();
        for CapabilityChangePlan {
            connection,
            capabilities,
        } in plan
        {
            let Some(conn) = self.connections.get_mut(&connection) else {
                continue;
            };
            let Some(producer) = conn
                .producer_id
                .and_then(|producer_id| self.producers.get(&producer_id))
            else {
                continue;
            };
            let Some(domain) = self.domains.get(&producer.domain) else {
                continue;
            };
            let outputs: Vec<_> = self
                .seat
                .outputs
                .iter()
                .filter(|output| {
                    domain
                        .authorized_outputs
                        .as_ref()
                        .is_none_or(|names| names.contains(&output.config.alias))
                })
                .map(|output| {
                    (
                        output.output_id,
                        output.generation,
                        output.capability_generation,
                    )
                })
                .collect();
            let generation = conn.generation;
            let negotiated_generation = conn.negotiated_generation;
            let mut events = Vec::new();
            for (output_id, output_generation, capability_generation) in outputs {
                conn.event_id += 1;
                events.push(WireMessage {
                    message: Message::CapabilitiesChanged(CapabilitiesChanged {
                        event_id: conn.event_id,
                        output_id,
                        output_generation,
                        capability_generation,
                        capabilities: capabilities.clone(),
                        negotiated_generation,
                    }),
                    request_id: 0,
                    generation,
                });
            }
            if !events.is_empty() {
                deliveries.push(DeliveredEvents { connection, events });
            }
        }
        deliveries
    }

    pub fn input_enabled(&self) -> bool {
        self.input_enabled
    }

    /// Connection that owns an active producer, for delivering normalized
    /// input over the producer socket.
    pub fn producer_connection(&self, producer_id: u64) -> Option<u64> {
        self.producers
            .get(&producer_id)
            .map(|producer| producer.connection)
    }

    /// Domain that owns the active producer on `connection`.
    pub fn connection_domain(&self, connection: u64) -> Option<DomainId> {
        let producer_id = self.connections.get(&connection)?.producer_id?;
        self.producers
            .get(&producer_id)
            .map(|producer| producer.domain)
    }

    /// Current descriptor registered for `buffer_id` on `connection`.
    pub fn connection_buffer_descriptor(
        &self,
        connection: u64,
        buffer_id: u64,
    ) -> Option<BufferDescriptor> {
        self.connections
            .get(&connection)?
            .buffers
            .get(&buffer_id)
            .map(|buffer| buffer.descriptor.clone())
    }

    /// Clone the registered storage descriptors for `buffer_id` so a managed
    /// render Worker task ticket can import the exact plane storage the
    /// Domain submitted without transferring ownership of the buffer.
    pub fn connection_buffer_fds(&self, connection: u64, buffer_id: u64) -> Option<Vec<OwnedFd>> {
        let buffer = self.connections.get(&connection)?.buffers.get(&buffer_id)?;
        let mut cloned = Vec::with_capacity(buffer.fds.len());
        for fd in &buffer.fds {
            cloned.push(fd.try_clone().ok()?);
        }
        Some(cloned)
    }

    /// Copy plane 0 of the registered buffer storage to a path so the managed
    /// render Worker can read the exact bytes the Domain submitted.
    pub fn export_buffer_plane(
        &self,
        connection: u64,
        buffer_id: u64,
        path: &std::path::Path,
    ) -> Option<u64> {
        let conn = self.connections.get(&connection)?;
        let buffer = conn.buffers.get(&buffer_id)?;
        let plane = buffer.descriptor.planes.first()?;
        let storage = &buffer.fds;
        let fd = storage.get(plane.fd_slot as usize)?;
        let row_bytes = buffer.descriptor.width.checked_mul(4)?;
        if row_bytes > plane.stride {
            return None;
        }
        let height = buffer.descriptor.height;
        let mut bytes = Vec::with_capacity((row_bytes as usize).checked_mul(height as usize)?);
        let mut row = vec![0u8; row_bytes as usize];
        for y in 0..height {
            let offset = i64::from(plane.offset) + i64::from(y) * i64::from(plane.stride);
            // SAFETY: the source fd belongs to a registered buffer on this
            // connection and each read is bounded by the descriptor geometry.
            let read = unsafe {
                nix::libc::pread(
                    std::os::fd::AsRawFd::as_raw_fd(fd),
                    row.as_mut_ptr() as *mut std::os::raw::c_void,
                    row.len(),
                    offset,
                )
            };
            if read != row_bytes as isize {
                return None;
            }
            bytes.extend_from_slice(&row);
        }
        let mut file = std::fs::File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .ok()?;
        std::io::Write::write_all(&mut file, &bytes).ok()?;
        Some(bytes.len() as u64)
    }

    /// Install a render-worker product as the storage the terminal consumes
    /// for this buffer/frame. Returns the checksum of the product file.
    pub fn install_render_product(
        &mut self,
        connection: u64,
        buffer_id: u64,
        frame_id: u64,
        path: &std::path::Path,
    ) -> Option<u64> {
        let mut file = std::fs::File::options()
            .read(true)
            .custom_flags(nix::libc::O_NOFOLLOW)
            .open(path)
            .ok()?;
        let mut body = Vec::new();
        std::io::Read::read_to_end(&mut file, &mut body).ok()?;
        let checksum = fnv1a(&body);
        let fd: OwnedFd = file.into();
        let conn = self.connections.get_mut(&connection)?;
        conn.render_products.insert(
            buffer_id,
            RenderProduct {
                frame_id,
                fd,
                checksum,
                scanout_importable: false,
            },
        );
        Some(checksum)
    }

    /// Install a hardware Worker product fd as the storage the terminal
    /// consumes for this buffer/frame. The product rows are verified against
    /// the submitted checksum before they can reach the backend.
    pub fn install_render_product_fd(
        &mut self,
        connection: u64,
        buffer_id: u64,
        frame_id: u64,
        fd: OwnedFd,
        product: &seatloom_protocol::worker::HardwareTaskProduct,
    ) -> Option<u64> {
        let conn = self.connections.get(&connection)?;
        let buffer = conn.buffers.get(&buffer_id)?;
        let plane = buffer.descriptor.planes.first()?;
        let checksum = product.checksum;
        let descriptor = &buffer.descriptor;
        if descriptor.width != product.width
            || descriptor.height != product.height
            || descriptor.fourcc != product.fourcc
            || descriptor.modifier != product.modifier
            || product.plane_count != 1
            || product.planes.len() != 1
        {
            return None;
        }
        let product_plane = &product.planes[0];
        if product_plane.fd_index != Some(0)
            || product_plane.offset != Some(plane.offset)
            || product_plane.stride != Some(plane.stride)
            || product_plane.modifier != Some(descriptor.modifier)
        {
            return None;
        }
        if plane.fd_slot != 0 {
            return None;
        }
        let row_bytes = buffer.descriptor.width.checked_mul(4)?;
        if row_bytes == 0 || row_bytes > plane.stride {
            return None;
        }
        let height = buffer.descriptor.height;
        let mut packed = Vec::with_capacity((row_bytes as usize).checked_mul(height as usize)?);
        let mut row = vec![0u8; row_bytes as usize];
        for y in 0..height {
            let offset = i64::from(plane.offset) + i64::from(y) * i64::from(plane.stride);
            // SAFETY: the product fd is owned by this call and each read is
            // bounded by the registered buffer geometry.
            let read = unsafe {
                nix::libc::pread(
                    fd.as_raw_fd(),
                    row.as_mut_ptr() as *mut std::os::raw::c_void,
                    row.len(),
                    offset,
                )
            };
            if read != row_bytes as isize {
                return None;
            }
            packed.extend_from_slice(&row);
        }
        if fnv1a(&packed) != checksum {
            return None;
        }
        let conn = self.connections.get_mut(&connection)?;
        conn.render_products.insert(
            buffer_id,
            RenderProduct {
                frame_id,
                fd,
                checksum,
                scanout_importable: false,
            },
        );
        Some(checksum)
    }

    pub fn clear_render_product(&mut self, connection: u64, buffer_id: u64) {
        if let Some(conn) = self.connections.get_mut(&connection) {
            conn.render_products.remove(&buffer_id);
        }
    }

    /// Checksum of the product handed to the backend for the most recent
    /// submission that carried a render product.
    pub fn last_consumed_product_checksum(&self) -> Option<u64> {
        self.last_consumed_product_checksum
    }

    /// Scanner/copy completion evidence from the most recent confirmed flip.
    pub fn last_flip_evidence(&self) -> (bool, bool) {
        (
            self.last_flip_scanout_complete,
            self.last_flip_copy_complete,
        )
    }

    /// Connection-scoped event sequence, shared by all asynchronous events.
    /// Input events use the same sequence as presented/reusable/revoked.
    pub fn allocate_event_id(&mut self, connection: u64) -> Option<u64> {
        let conn = self.connections.get_mut(&connection)?;
        conn.event_id += 1;
        Some(conn.event_id)
    }

    /// Current trusted challenge bound on this Seat, if any.
    pub fn trusted_challenge(&self) -> Option<(u64, u32)> {
        self.system.trusted_challenge()
    }

    pub fn backend_last_flip(&self) -> Option<crate::backend::FlipCompletion> {
        self.backend.lock().expect("backend lock").last_flip()
    }

    pub fn backend_last_scanout_stop(&self) -> Option<crate::backend::ScanoutStopEvidence> {
        self.backend
            .lock()
            .expect("backend lock")
            .last_scanout_stop()
    }

    /// Stop scanout on an output and return the backend's kernel-state
    /// evidence. Callers must not treat the output as stopped without it.
    pub fn stop_output_scanout(
        &mut self,
        output_id: u64,
    ) -> Result<crate::backend::ScanoutStopEvidence, crate::backend::BackendError> {
        let generation = self.output_generation(output_id).ok_or_else(|| {
            crate::backend::BackendError::Unavailable("unknown output".to_string())
        })?;
        let evidence = self
            .backend
            .lock()
            .expect("backend lock")
            .stop_scanout(output_id, generation)?;
        self.settle_scanout_stop(output_id);
        Ok(evidence)
    }

    pub fn backend_handle(&self) -> std::sync::Arc<std::sync::Mutex<Box<dyn PresentationBackend>>> {
        self.backend.clone()
    }

    /// Independent copy-obligation readback for reconciliation: only a
    /// ledger where every copy reader ticket is released proves old copies
    /// are settled. A bus `ReleaseControl` receipt is not this evidence.
    pub fn copies_settled(&self) -> bool {
        self.ledger.copies_settled()
    }

    /// Install a newly proven platform device fd on the backend without
    /// holding any Engine state lock across the backend re-probe.
    pub fn replace_backend_device_fd(
        &mut self,
        fd: std::os::fd::BorrowedFd<'_>,
    ) -> Result<(), crate::backend::BackendError> {
        self.backend
            .lock()
            .expect("backend lock")
            .replace_device_fd(fd)
    }

    /// Ledger quarantine after a scanout stop the display manager performed
    /// outside the Engine lock. Kept separate so a blocked backend stop never
    /// holds the Engine lock the deadline watchdog needs.
    pub fn settle_scanout_stop(&mut self, output_id: u64) {
        self.scanout_owners.remove(&output_id);
        let snapshots: Vec<u64> = self
            .connections
            .values()
            .flat_map(|conn| conn.frames.values())
            .filter(|frame| frame.output_id == output_id)
            .map(|frame| frame.snapshot_id)
            .collect();
        for snapshot in snapshots {
            self.ledger.quarantine_scanout(snapshot);
        }
    }

    /// Route a libinput device event into this Seat through the same
    /// generation and trusted-challenge gate as control-plane input.
    pub fn route_device_event(
        &mut self,
        seat_id: u64,
        event: &DeviceEvent,
    ) -> Option<RouteDecision> {
        if seat_id != self.seat.seat_id {
            return None;
        }
        match event {
            DeviceEvent::Added { device_id } => {
                let generation = self.system.device_generation();
                self.system.bind_device(*device_id, generation);
                None
            }
            DeviceEvent::Removed { device_id } => {
                self.system.unbind_device(*device_id);
                None
            }
            DeviceEvent::Input {
                device_id,
                kind,
                payload,
            } => {
                if self.system.lifecycle().effects_sealed() {
                    return Some(RouteDecision::Dropped(DropReason::Sealed));
                }
                let state = self.system.state();
                let trusted = matches!(
                    state,
                    crate::lifecycle::SeatState::Greeter
                        | crate::lifecycle::SeatState::Authenticating
                        | crate::lifecycle::SeatState::Locked
                );
                let challenge_generation =
                    trusted.then(|| self.system.lifecycle().challenge_generation());
                let authorization_generation = self
                    .system
                    .active_route_producer()
                    .and_then(|(domain, _)| self.domains.get(&domain))
                    .map(|domain| domain.authorization_generation)
                    .unwrap_or(1);
                let device_generation = self.system.device_generation();
                let input = InputEvent {
                    device_id: *device_id,
                    device_generation,
                    seat_id,
                    seat_generation: self.system.lifecycle().seat_generation(),
                    route_generation: self.system.route_generation(),
                    authorization_generation,
                    trust: if trusted {
                        InputTrust::Trusted
                    } else {
                        InputTrust::Ordinary
                    },
                    kind: *kind,
                    challenge_id: challenge_generation.map(u64::from),
                    challenge_generation,
                };
                let decision = self.system.route_input(&input);
                if let RouteDecision::Routed(target) = &decision {
                    match target {
                        RouteTarget::DomainProducer {
                            producer_id, kind, ..
                        } => {
                            let delivery = DeviceInputDelivery::Producer {
                                producer_id: *producer_id,
                                device_id: *device_id,
                                kind: *kind,
                                payload: *payload,
                            };
                            self.device_input_deliveries.push(delivery.clone());
                            if let Some(producer) = self.producers.get(producer_id) {
                                if let Some(conn) = self.connections.get_mut(&producer.connection) {
                                    conn.input_events.push(delivery);
                                }
                            }
                        }
                        RouteTarget::TrustedChallenge {
                            challenge_id,
                            challenge_generation,
                            kind,
                            ..
                        } => {
                            let delivery = DeviceInputDelivery::TrustedChallenge {
                                challenge_id: *challenge_id,
                                challenge_generation: *challenge_generation,
                                device_id: *device_id,
                                kind: *kind,
                                payload: *payload,
                            };
                            self.device_input_deliveries.push(delivery.clone());
                            self.trusted_challenge_inputs.push(delivery);
                        }
                    }
                }
                Some(decision)
            }
        }
    }

    /// Drain routed device input so the caller can hand it to the producer or
    /// trusted-challenge recipient identified by the route decision.
    pub fn take_device_input_deliveries(&mut self) -> Vec<DeviceInputDelivery> {
        std::mem::take(&mut self.device_input_deliveries)
    }

    /// Producer-connection input queue for the routed device event.
    pub fn take_producer_input(&mut self, producer_id: u64) -> Vec<DeviceInputDelivery> {
        let Some(producer) = self.producers.get(&producer_id) else {
            return Vec::new();
        };
        let Some(conn) = self.connections.get_mut(&producer.connection) else {
            return Vec::new();
        };
        std::mem::take(&mut conn.input_events)
    }

    /// Trusted-challenge input queue for routed device events.
    pub fn take_trusted_input(&mut self) -> Vec<DeviceInputDelivery> {
        std::mem::take(&mut self.trusted_challenge_inputs)
    }

    /// Show a trusted layer using capabilities probed for this output. The
    /// control caller cannot assert plane/composition support itself.
    pub fn show_trusted_layer(
        &mut self,
        output_id: u64,
        kind: crate::trusted_ui::TrustedLayerKind,
        visible_order: u32,
        opaque: bool,
        covers_output: bool,
    ) -> Result<crate::trusted_ui::TrustedLayer, crate::trusted_ui::TrustedUiError> {
        let Some(output) = self
            .seat
            .outputs
            .iter()
            .find(|output| output.output_id == output_id)
        else {
            return Err(crate::trusted_ui::TrustedUiError::StaleOutputGeneration);
        };
        let spec = crate::trusted_ui::TrustedLayerSpec {
            kind,
            visible_order,
            opaque,
            covers_output,
            hardware_plane_verified: output.config.plane_composition,
            composition_verified: output.config.full_system_composition,
        };
        self.system
            .show_trusted_layer(output_id, output.generation, spec)
    }

    pub fn hide_trusted_layer(
        &mut self,
        output_id: u64,
        layer_id: u64,
    ) -> Option<crate::trusted_ui::TrustedLayer> {
        self.system.hide_trusted_layer(output_id, layer_id)
    }

    /// Whether an output currently carries a trusted layer that ordinary
    /// Domain content cannot safely cover or scan out around.
    pub fn output_has_trusted_layer(&self, output_id: u64) -> bool {
        !self.system.trusted_layers(output_id).is_empty()
    }

    fn sync_layout_generation(&mut self) {
        let layout_generation = self.system.lifecycle().layout_generation();
        if layout_generation > self.seat.layout_generation {
            self.seat.layout_generation = layout_generation;
            self.seat.output_revision += 1;
        }
    }

    fn advance_output_generations(&mut self) {
        for index in 0..self.seat.outputs.len() {
            self.seat.outputs[index].generation += 1;
            self.seat.outputs[index].capability_generation += 1;
            let output_id = self.seat.outputs[index].output_id;
            let generation = self.seat.outputs[index].generation;
            self.refresh_probed_path(output_id);
            self.system.reprobe_output(output_id, generation);
        }
        self.seat.output_revision += 1;
    }

    /// Apply a layout hotplug and make the Engine's layout generation the
    /// same fact the lifecycle records; old-layout submissions then fail.
    pub fn hotplug(&mut self, layout_generation: u32) -> crate::lifecycle::LifecycleStep {
        let before = self.seat.layout_generation;
        let step = self.system.hotplug(layout_generation);
        self.sync_layout_generation();
        if self.seat.layout_generation != before {
            // A layout change invalidates every current output epoch; old
            // tickets and trusted layers cannot be reused under the new layout.
            self.advance_output_generations();
        }
        step
    }

    /// Resume after VT switch. A successful device resume advances output
    /// generations so old frames cannot present into the new device epoch.
    pub fn vt_resume(
        &mut self,
        proof: crate::lifecycle::DeviceResumeProof,
        target: crate::lifecycle::ResumeTarget,
    ) -> crate::lifecycle::LifecycleStep {
        let step = self.system.vt_resume(proof, target);
        self.sync_layout_generation();
        if !step.isolate_outputs && step.reason.is_none() {
            self.advance_output_generations();
        }
        step
    }

    pub fn resume(
        &mut self,
        proof: crate::lifecycle::DeviceResumeProof,
        target: crate::lifecycle::ResumeTarget,
    ) -> crate::lifecycle::LifecycleStep {
        let step = self.system.resume(proof, target);
        self.sync_layout_generation();
        if !step.isolate_outputs && step.reason.is_none() {
            self.advance_output_generations();
        }
        step
    }

    pub fn resume_prepare(
        &mut self,
        proof: crate::lifecycle::DeviceResumeProof,
        target: crate::lifecycle::ResumeTarget,
    ) -> crate::lifecycle::LifecycleStep {
        let step = self.system.resume_prepare(proof, target);
        self.sync_layout_generation();
        if !step.isolate_outputs && step.reason.is_none() {
            self.advance_output_generations();
        }
        step
    }

    pub fn resume_is_pending(
        &self,
        target: crate::lifecycle::ResumeTarget,
        device_generation: u32,
    ) -> bool {
        self.system.resume_is_pending(target, device_generation)
    }

    pub fn resume_finish(
        &mut self,
        target: crate::lifecycle::ResumeTarget,
        device_generation: u32,
    ) -> crate::lifecycle::LifecycleStep {
        self.system.resume_finish(target, device_generation)
    }

    pub fn gpu_reset(&mut self) -> crate::lifecycle::LifecycleStep {
        self.system.gpu_reset()
    }

    pub fn device_reset(&mut self) -> crate::lifecycle::LifecycleStep {
        self.system.device_reset()
    }

    pub fn trace(&self) -> &crate::diagnostic::DiagnosticTrace {
        self.system.trace()
    }

    pub fn trace_json(&self) -> String {
        self.system.trace_json()
    }

    pub fn output_generation(&self, output_id: u64) -> Option<u32> {
        self.seat
            .outputs
            .iter()
            .find(|output| output.output_id == output_id)
            .map(|output| output.generation)
    }

    /// M-4 evidence for one output generation: the paths the presentation
    /// backend has verified, the formats/sync modes the output accepts, and
    /// whether a terminal/trusted layer currently blocks ordinary content.
    pub fn m4_output_evidence(&self, output_id: u64) -> Option<crate::model::M4OutputEvidence> {
        let output = self
            .seat
            .outputs
            .iter()
            .find(|output| output.output_id == output_id)?;
        Some(crate::model::M4OutputEvidence {
            output_id,
            output_generation: u64::from(output.generation),
            formats: output
                .config
                .formats
                .iter()
                .map(|format| (format.fourcc, format.modifier))
                .collect(),
            sync_types: output.config.sync_types.clone(),
            full_system_composition: output.config.full_system_composition,
            plane_composition: output.config.plane_composition,
            direct_scanout: output.config.direct_scanout,
            terminal_ready: !self.is_output_quarantined(output_id),
            trusted_layer_active: self.output_has_trusted_layer(output_id),
        })
    }

    pub fn is_output_quarantined(&self, output_id: u64) -> bool {
        self.output_generation(output_id)
            .is_some_and(|generation| self.system.is_output_quarantined(output_id, generation))
    }

    /// Quarantine the current generation of an output and seal ordinary input.
    pub fn quarantine_output(&mut self, output_id: u64, reason: QuarantineReason) {
        if let Some(generation) = self.output_generation(output_id) {
            self.system.quarantine_output(output_id, generation, reason);
            self.system.seal_input();
        }
    }

    /// True while any authorized Domain has an active producer connection.
    /// The display manager uses this to stop covering the preparing desktop
    /// before the first producer frame arrives.
    pub fn has_active_producer(&self) -> bool {
        self.domains
            .values()
            .any(|domain| domain.active_producer.is_some())
    }

    /// True when the Domain still owns a live, non-revoked producer.
    pub fn active_producer_for(&self, domain: DomainId) -> bool {
        self.domains
            .get(&domain)
            .and_then(|state| state.active_producer)
            .and_then(|producer_id| self.producers.get(&producer_id))
            .is_some_and(|producer| !producer.revoked && producer.domain == domain)
    }

    /// Present a system-owned trusted frame with caller-rendered pixels.
    ///
    /// The caller cannot add, hide or reorder trusted layers: every rendered
    /// layer must match the active trusted stack for the output generation.
    /// Only a confirmed backend flip proves coverage; an uncertain commit
    /// quarantines the output instead of claiming the safe surface is visible.
    pub fn present_system_frame(
        &mut self,
        output_id: u64,
        rendered: &[(u64, crate::render::OwnedSurface)],
    ) -> Result<crate::backend::FlipCompletion, crate::backend::BackendError> {
        self.present_system_frame_admitted(output_id, rendered, || true)
    }

    /// Present a system-owned trusted frame only when `admit` accepts it at
    /// the synchronous backend commit point.
    ///
    /// Layer collection, geometry checks, pixel copies and acquiring the
    /// backend guard all happen before `admit` runs. `admit` is invoked while
    /// the backend guard is held and before `submit_system`, so a caller can
    /// perform its final bounded check and reject stale pixels without
    /// handing them to the backend or recording a flip. The guard is released
    /// by the backend call, never around a ledger lock.
    pub fn present_system_frame_admitted<F>(
        &mut self,
        output_id: u64,
        rendered: &[(u64, crate::render::OwnedSurface)],
        admit: F,
    ) -> Result<crate::backend::FlipCompletion, crate::backend::BackendError>
    where
        F: FnOnce() -> bool,
    {
        let (generation, layers, layer_ids) = self.prepare_system_frame(output_id, rendered)?;
        let backend = self.backend.clone();
        let decision = {
            let mut backend = backend.lock().expect("backend lock");
            if !admit() {
                return Err(crate::backend::BackendError::Unsupported(
                    "system frame was rejected before commit".to_string(),
                ));
            }
            backend.submit_system(output_id, generation, &layers)
        };
        self.finish_system_frame(output_id, generation, &layer_ids, decision)
    }

    fn prepare_system_frame(
        &self,
        output_id: u64,
        rendered: &[(u64, crate::render::OwnedSurface)],
    ) -> Result<(u32, Vec<crate::backend::SystemLayer>, Vec<u64>), crate::backend::BackendError>
    {
        let Some(output) = self
            .seat
            .outputs
            .iter()
            .find(|output| output.output_id == output_id)
        else {
            return Err(crate::backend::BackendError::Unavailable(
                "unknown output".to_string(),
            ));
        };
        let generation = output.generation;
        let (width, height) = (output.config.width, output.config.height);
        if self.system.is_output_quarantined(output_id, generation) {
            return Err(crate::backend::BackendError::Unsupported(
                "output is quarantined".to_string(),
            ));
        }
        let active: Vec<crate::trusted_ui::TrustedLayer> = self
            .system
            .trusted_layers(output_id)
            .into_iter()
            .cloned()
            .collect();
        if active.is_empty() {
            return Err(crate::backend::BackendError::Unsupported(
                "no trusted layer is active".to_string(),
            ));
        }
        if rendered.len() != active.len() {
            return Err(crate::backend::BackendError::Unavailable(
                "rendered trusted layer set does not match the active stack".to_string(),
            ));
        }
        let mut layers = Vec::with_capacity(active.len());
        for layer in &active {
            let Some((_, pixels)) = rendered.iter().find(|(id, _)| *id == layer.layer_id) else {
                return Err(crate::backend::BackendError::Unavailable(
                    "rendered trusted layer set does not match the active stack".to_string(),
                ));
            };
            if pixels.width != width || pixels.height != height {
                return Err(crate::backend::BackendError::Unsupported(
                    "trusted surface geometry does not match the output".to_string(),
                ));
            }
            layers.push(crate::backend::SystemLayer {
                descriptor: crate::backend::TrustedLayerDescriptor {
                    layer_id: layer.layer_id,
                    kind: layer.kind,
                    visible_order: layer.visible_order,
                    opaque: layer.opaque,
                    covers_output: layer.covers_output,
                },
                pixels: pixels.clone(),
            });
        }
        let layer_ids: Vec<u64> = active.iter().map(|layer| layer.layer_id).collect();
        Ok((generation, layers, layer_ids))
    }

    fn finish_system_frame(
        &mut self,
        output_id: u64,
        generation: u32,
        layer_ids: &[u64],
        decision: crate::backend::BackendDecision,
    ) -> Result<crate::backend::FlipCompletion, crate::backend::BackendError> {
        match decision {
            BackendDecision::Presented(crate::backend::FlipEvidence::FlipConfirmed {
                output_frame_id,
                monotonic_time_ns,
                layer_ids: presented,
                submission_sequence,
                ..
            }) => {
                if presented.as_slice() != layer_ids
                    || !self
                        .system
                        .confirm_trusted_displayed(output_id, generation, layer_ids)
                {
                    self.system.quarantine_output(
                        output_id,
                        generation,
                        QuarantineReason::TrustedCoverageUnproven,
                    );
                    self.system.seal_input();
                    let _ = self.system.quarantine();
                    return Err(crate::backend::BackendError::Unavailable(
                        "trusted coverage was not proven by the flip".to_string(),
                    ));
                }
                let trace_id = self.system.next_trace_id();
                let event =
                    TraceEvent::new(self.clock.mono_ns(), trace_id, TraceName::FramePresented)
                        .with_frame(output_frame_id, None)
                        .with_output(output_id, generation, None)
                        .with_transition("flip_confirmed")
                        .with_result(TraceResult::Presented)
                        .with_evidence(EvidenceKind::HardwareFlip);
                let _ = self.system.record_event(event);
                Ok(crate::backend::FlipCompletion {
                    output_id,
                    output_generation: generation,
                    output_frame_id,
                    submission_sequence,
                    vblank: crate::backend::VblankStamp {
                        sequence: 0,
                        tv_sec: 0,
                        tv_usec: 0,
                        monotonic_time_ns,
                    },
                    planes: Vec::new(),
                })
            }
            BackendDecision::Uncertain(_) => {
                self.system.quarantine_output(
                    output_id,
                    generation,
                    QuarantineReason::UnknownCommitOutcome,
                );
                self.system.seal_input();
                let _ = self.system.quarantine();
                Err(crate::backend::BackendError::Protocol(
                    "system frame commit outcome is unknown".to_string(),
                ))
            }
            BackendDecision::Queued => Err(crate::backend::BackendError::Unavailable(
                "queued system frame has no presentation evidence".to_string(),
            )),
            BackendDecision::Rejected(reason) => Err(crate::backend::BackendError::Unsupported(
                format!("system frame rejected: {}", reason.name()),
            )),
            BackendDecision::Presented(_) => Err(crate::backend::BackendError::Unsupported(
                "backend did not report a confirmed flip".to_string(),
            )),
        }
    }

    /// Remove every trusted layer of one kind across outputs.
    pub fn hide_trusted_kind(&mut self, kind: crate::trusted_ui::TrustedLayerKind) -> usize {
        self.system.hide_trusted_kind(kind)
    }

    /// Re-probe an output into a newer generation; only a newer generation
    /// leaves quarantine. Old frames and trusted layers stay on the old
    /// generation and can never present or open input on the new one.
    pub fn reprobe_output(&mut self, output_id: u64, new_generation: u32) -> bool {
        let Some(output) = self
            .seat
            .outputs
            .iter_mut()
            .find(|output| output.output_id == output_id)
        else {
            return false;
        };
        if new_generation <= output.generation {
            return false;
        }
        output.generation = new_generation;
        output.capability_generation += 1;
        self.seat.output_revision += 1;
        self.scanout_owners.remove(&output_id);
        self.refresh_probed_path(output_id);
        self.system.reprobe_output(output_id, new_generation)
    }

    pub fn ticket_for_frame(&self, connection: u64, frame_id: u64) -> Option<TicketId> {
        self.connections
            .get(&connection)?
            .frames
            .get(&frame_id)
            .map(|frame| frame.ticket_id)
    }

    /// Reader tickets opened for a frame, with their consumer kind.
    pub fn tickets_for_frame(
        &self,
        connection: u64,
        frame_id: u64,
    ) -> Vec<(TicketId, ConsumerKind)> {
        let Some(frame) = self
            .connections
            .get(&connection)
            .and_then(|conn| conn.frames.get(&frame_id))
        else {
            return Vec::new();
        };
        self.ledger
            .tickets_for_frame(frame.snapshot_id)
            .map(|tickets| {
                tickets
                    .iter()
                    .map(|ticket| (ticket.ticket_id, ticket.consumer_kind))
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn quarantined_count(&self) -> usize {
        self.quarantined.len()
    }

    pub fn quarantined_ticket_ids(&self) -> Vec<TicketId> {
        let mut ids: Vec<TicketId> = Vec::new();
        for buffer in &self.quarantined {
            debug_assert!(!buffer.descriptor.planes.is_empty());
            debug_assert_eq!(
                buffer.fds.len(),
                buffer
                    .descriptor
                    .planes
                    .iter()
                    .map(|p| p.fd_slot)
                    .max()
                    .unwrap_or(0) as usize
                    + 1
            );
            ids.extend(buffer.ticket_ids.iter().copied());
        }
        ids
    }

    pub fn active_producer(&self, domain: DomainId) -> Option<u64> {
        self.domains
            .get(&domain)
            .and_then(|domain| domain.active_producer)
    }

    /// Open a producer socket connection. The peer identity is recorded so
    /// activation can bind the kernel credential to the launch proof.
    pub fn open_connection(&mut self, peer: PeerIdentity) -> u64 {
        let id = self.next_connection_id;
        self.next_connection_id += 1;
        self.connections.insert(
            id,
            Connection {
                generation: 1,
                peer,
                phase: Phase::AwaitingHello,
                negotiated: None,
                producer_id: None,
                wants_input: false,
                required: Vec::new(),
                negotiated_generation: 1,
                welcome_generation: 1,
                outstanding: HashMap::new(),
                event_id: 0,
                buffers: HashMap::new(),
                render_products: HashMap::new(),
                frames: HashMap::new(),
                queue: VecDeque::new(),
                input_events: Vec::new(),
            },
        );
        id
    }

    /// Drop a producer connection without a protocol fault. Frames in flight
    /// are settled only through their tickets; the engine never synthesizes a
    /// reusable event, and storage with open tickets is quarantined.
    pub fn disconnect(&mut self, connection: u64) {
        let Some(mut conn) = self.connections.remove(&connection) else {
            return;
        };
        let mut affected_active_producer = false;
        if let Some(producer_id) = conn.producer_id {
            if let Some(producer) = self.producers.get(&producer_id).cloned() {
                if producer.connection == connection {
                    if self
                        .domains
                        .get(&producer.domain)
                        .is_some_and(|domain| domain.active_producer == Some(producer_id))
                    {
                        affected_active_producer = true;
                        if let Some(domain) = self.domains.get_mut(&producer.domain) {
                            domain.active_producer = None;
                        }
                    }
                    self.producers.remove(&producer_id);
                }
            }
        }
        for buffer in conn.buffers.values_mut() {
            let Some(snapshot) = buffer.current_frame else {
                continue;
            };
            // A closing producer isolates its storage but leaves its tickets
            // open: a late completion of the old copy must still be able to
            // settle the lost account, while the storage is never reused.
            let did_isolate = self.ledger.isolate_frame(snapshot);
            if did_isolate {
                self.quarantined.push(QuarantinedBuffer {
                    descriptor: buffer.descriptor.clone(),
                    fds: std::mem::take(&mut buffer.fds),
                    ticket_ids: Vec::new(),
                });
            }
        }
        // An unactivated or bypassed connection closing must not disturb the
        // Seat's active compositor/domain.
        if affected_active_producer && !self.effects_sealed() {
            self.system.compositor_disconnected();
        }
    }

    fn record_login(&mut self, grant: &LoginGrant) -> Result<(), ControlError> {
        if self.seat.seat_id != grant.seat {
            return Err(ControlError::Unavailable);
        }
        if let Some(names) = &grant.authorized_outputs {
            let aliases: HashSet<&str> = self
                .seat
                .outputs
                .iter()
                .map(|output| output.config.alias.as_str())
                .collect();
            if names.iter().any(|name| !aliases.contains(name.as_str())) {
                return Err(ControlError::Invalid);
            }
        }
        if let Some(existing) = self.logins.get(&grant.login_instance) {
            if existing.login_generation == grant.login_generation
                && existing.domain == grant.domain
                && existing.seat == grant.seat
                && existing.uid == grant.uid
            {
                return Ok(());
            }
            return Err(ControlError::AlreadyExists);
        }
        if self.domains.contains_key(&grant.domain) {
            return Err(ControlError::AlreadyExists);
        }
        self.logins.insert(
            grant.login_instance,
            LoginState {
                login_generation: grant.login_generation,
                domain: grant.domain,
                seat: grant.seat,
                uid: grant.uid,
            },
        );
        self.domains.insert(
            grant.domain,
            DomainState {
                login_instance: grant.login_instance,
                seat: grant.seat,
                authorized_outputs: grant.authorized_outputs.clone(),
                active_producer: None,
                authorization_generation: 1,
            },
        );
        self.renderer_generations.insert(grant.domain, 1);
        self.renderer_recovery.remove(&grant.domain);
        self.recovery_presented.remove(&grant.domain);
        self.host_window_facts.remove(&grant.domain);
        self.clear_domain_presentation(grant.domain);
        self.host_recovery.remove(&grant.domain);
        Ok(())
    }

    /// Record a login grant from the login authority.
    pub fn grant_login(&mut self, grant: LoginGrant) -> Result<(), ControlError> {
        if self.removal_terminal() {
            return Err(ControlError::Unavailable);
        }
        self.record_login(&grant)?;
        if self.system.state() == crate::lifecycle::SeatState::Checking {
            self.system.startup_checked(true, true);
        }
        if self.system.state() == crate::lifecycle::SeatState::Greeter {
            self.system.auth_started();
            self.system
                .auth_succeeded(u64::from(grant.login_generation), grant.domain);
        }
        Ok(())
    }

    /// Declare that the display manager presented a proven trusted surface.
    /// Without a usable operating screen the Seat stays `checking` and never
    /// accepts credentials.
    pub fn display_manager_ready(
        &mut self,
        outputs_proven: bool,
        operating_screen_available: bool,
    ) -> crate::lifecycle::LifecycleStep {
        self.system
            .startup_checked(outputs_proven, operating_screen_available)
    }

    /// Start an authentication attempt on the current Greeter challenge.
    /// Returns the new Seat-bound challenge the attempt must use.
    pub fn begin_authentication(&mut self) -> Option<(u64, u32)> {
        if self.removal_terminal() {
            return None;
        }
        let step = self.system.auth_started();
        if step.state == crate::lifecycle::SeatState::Authenticating {
            self.system.trusted_challenge()
        } else {
            None
        }
    }

    /// Number of login records currently held by the control plane.
    pub fn login_count(&self) -> usize {
        self.logins.len()
    }

    /// Complete authentication with a login grant issued by the login
    /// authority. The caller must have already opened the PAM session.
    pub fn authentication_succeeded(&mut self, grant: LoginGrant) -> Result<(), ControlError> {
        if self.removal_terminal() {
            return Err(ControlError::Unavailable);
        }
        if self.system.state() != crate::lifecycle::SeatState::Authenticating {
            return Err(ControlError::Invalid);
        }
        self.record_login(&grant)?;
        self.system
            .auth_succeeded(u64::from(grant.login_generation), grant.domain);
        Ok(())
    }

    /// Abort a recorded login whose session launch did not commit. The
    /// lifecycle authorization is cleared even while paused so a later
    /// device generation cannot resume a login that never had a session.
    pub fn abandon_login(&mut self, login_instance: u64, domain: u64) {
        self.logins.remove(&login_instance);
        let _ = self.revoke_domain(domain, seatloom_protocol::Reason::Unavailable);
        self.domains.remove(&domain);
        self.authorization_deadlines.remove(&domain);
        self.host_recovery.remove(&domain);
        self.system.abandon_authorization();
    }

    /// Reclaim only a login this job still owns. A late result for an old job
    /// must not revoke the current route or withdraw a newer authorization;
    /// an already-reclaimed login is a no-op.
    pub fn reclaim_login(&mut self, login_instance: u64, domain: u64) {
        let Some(login) = self.logins.get(&login_instance) else {
            return;
        };
        if login.domain != domain {
            return;
        }
        let login_generation = login.login_generation;
        let owns = self.system.lifecycle().authorized_domain() == Some(domain)
            && self.system.lifecycle().authorized_login() == Some(u64::from(login_generation));
        if owns {
            let _ = self.revoke_domain(domain, seatloom_protocol::Reason::Unavailable);
            self.system.withdraw_authorization();
        }
        self.logins.remove(&login_instance);
        self.domains.remove(&domain);
        self.authorization_deadlines.remove(&domain);
        self.host_recovery.remove(&domain);
    }

    /// A rejected credential returns to the Greeter with a fresh challenge.
    pub fn authentication_failed(&mut self) -> crate::lifecycle::LifecycleStep {
        self.system.auth_failed()
    }

    /// Authentication service failure is not a credential rejection. Enter
    /// recovery and close the login-less recovery back to a fresh Greeter.
    pub fn authentication_unavailable(&mut self) -> crate::lifecycle::LifecycleStep {
        self.system.auth_indeterminate();
        self.system.producer_lost(false)
    }

    /// A rejected or cancelled unlock stays locked with a fresh challenge.
    pub fn unlock_failed(&mut self) -> crate::lifecycle::LifecycleStep {
        self.system.unlock_failed()
    }

    /// Issue a one-time credential for a verified launch. The credential binds
    /// the login instance, process instance, role/purpose, domain, seat,
    /// issuer generation and issuance/expiry time.
    pub fn issue_credential(&mut self, request: IssueRequest) -> Result<Vec<u8>, ControlError> {
        if self.removal_terminal() {
            return Err(ControlError::Unavailable);
        }
        let Some(login) = self.logins.get(&request.login_instance) else {
            return Err(ControlError::Unavailable);
        };
        if login.login_generation != request.login_generation
            || login.domain != request.domain
            || login.seat != request.seat
        {
            return Err(ControlError::Unavailable);
        }
        let Some(domain) = self.domains.get(&request.domain) else {
            return Err(ControlError::Unavailable);
        };
        if domain.login_instance != request.login_instance
            || domain.seat != request.seat
            || domain.active_producer.is_some()
        {
            return Err(ControlError::Unavailable);
        }
        if request.role != ROLE_COMPOSITOR || request.purpose != PURPOSE_DESKTOP {
            return Err(ControlError::Invalid);
        }
        if self.authorization_deadline_expired(request.domain) {
            return Err(ControlError::Unavailable);
        }
        if !self
            .verifier
            .verify(request.process_pid, request.process_start_time, login.uid)
        {
            return Err(ControlError::Unavailable);
        }
        let issued_at = self.clock.unix_ns();
        let ttl = self.cfg.credential_ttl_ns.min(MAX_CREDENTIAL_TTL_NS);
        let mut nonce = [0u8; 16];
        use rand::RngCore;
        rand::thread_rng().fill_bytes(&mut nonce);
        let claims = CredentialClaims {
            issuer_generation: self.signer.issuer_generation(),
            login_instance: request.login_instance,
            login_generation: request.login_generation,
            process_pid: request.process_pid,
            process_start_time: request.process_start_time,
            uid: login.uid,
            role: request.role,
            purpose: request.purpose,
            domain: request.domain,
            seat: request.seat,
            issued_at_ns: issued_at,
            expires_at_ns: issued_at + ttl,
            nonce,
            renderer_generation: self
                .renderer_generations
                .get(&request.domain)
                .copied()
                .unwrap_or(0),
        };
        self.signer
            .issue(&claims)
            .map_err(|_| ControlError::Invalid)
    }

    /// Revoke a domain: seal new producer effects and settle in-flight frames,
    /// sending the resulting events to the live producer connection.
    pub fn revoke_domain(
        &mut self,
        domain: DomainId,
        reason: Reason,
    ) -> Result<Vec<DeliveredEvents>, ControlError> {
        self.authorization_deadlines.remove(&domain);
        self.host_recovery.remove(&domain);
        self.domain_settlements.remove(&domain);
        self.host_epochs.remove(&domain);
        let Some(domain_state) = self.domains.get_mut(&domain) else {
            return Err(ControlError::Unavailable);
        };
        domain_state.authorization_generation += 1;
        let authorization_generation = domain_state.authorization_generation;
        let producer_id = domain_state.active_producer.take();
        let barrier_id = self.next_barrier_id;
        self.next_barrier_id += 1;
        // Revocation seals new ordinary input before any old ticket settles.
        self.system.seal_input();
        self.system.withdraw_candidates(domain);
        self.recovery_presented.remove(&domain);
        self.host_window_facts.remove(&domain);
        let Some(producer_id) = producer_id else {
            return Ok(Vec::new());
        };
        let Some(producer) = self.producers.get_mut(&producer_id) else {
            return Ok(Vec::new());
        };
        producer.revoked = true;
        let connection = producer.connection;
        let (mut events, live_frames) = {
            let Some(conn) = self.connections.get_mut(&connection) else {
                return Ok(Vec::new());
            };
            conn.phase = Phase::Revoked;
            conn.event_id += 1;
            let events = vec![WireMessage {
                message: Message::Revoked(Revoked {
                    event_id: conn.event_id,
                    domain_id: domain,
                    authorization_generation,
                    barrier_id,
                    reason,
                }),
                request_id: 0,
                generation: conn.generation,
            }];
            let live_frames: Vec<u64> = conn
                .frames
                .values()
                .filter(|frame| frame.phase != FramePhase::Presented)
                .map(|frame| frame.frame_id)
                .collect();
            (events, live_frames)
        };
        // Frames handed to the backend are executing or presented; revocation
        // never releases their in-flight reader tickets.
        for frame_id in live_frames {
            events.extend(self.quarantine_frame(connection, frame_id, DiscardReason::Revoked));
        }
        Ok(vec![DeliveredEvents { connection, events }])
    }

    /// Accept device-authority or authorized logical deletion of this Seat
    /// (C-87-R1). Step 1 seals the gate, isolates old frames and revokes every
    /// Domain authorization immediately; closure proofs follow. A repeat
    /// notification for the same discovery instance reuses the original
    /// record, while a stale discovery instance only links that old record.
    pub fn remove_seat(
        &mut self,
        source: RemovalSource,
        discovery_instance: Option<u64>,
    ) -> SeatRemovalOutcome {
        if let Some(existing) = self.removal.clone() {
            let same_generation =
                existing.seat_generation == self.system.lifecycle().seat_generation();
            let stale_discovery = discovery_instance.is_some()
                && existing.discovery_instance.is_some()
                && discovery_instance != existing.discovery_instance;
            let acceptance = if same_generation && !stale_discovery {
                RemovalAcceptance::Duplicate
            } else {
                RemovalAcceptance::Stale
            };
            return SeatRemovalOutcome {
                acceptance,
                record: existing,
                deliveries: Vec::new(),
            };
        }
        let seat_generation = self.system.lifecycle().seat_generation();
        let now = self.mono_now();
        // Isolate old frames before revoking Domains: revocation leaves
        // already-isolated tickets open so each original completion settles
        // exactly once instead of being discarded as a duplicate quarantine.
        for frame_id in self.ledger.frame_ids() {
            self.ledger.isolate_frame(frame_id);
        }
        self.system.accept_removal();
        self.system.force_seal();
        let domain_ids: Vec<DomainId> = self.domains.keys().copied().collect();
        let mut deliveries = Vec::new();
        for domain in domain_ids {
            if let Ok(mut events) = self.revoke_domain(domain, Reason::DeviceLost) {
                deliveries.append(&mut events);
            }
        }
        let phase = self
            .system
            .lifecycle()
            .removal_phase()
            .unwrap_or(RemovalPhase::Retiring);
        let record = RemovalRecord {
            seat_id: self.seat.seat_id,
            seat_generation,
            source,
            discovery_instance,
            accepted_at_ns: now,
            deadline_ns: now.saturating_add(REMOVAL_SAFETY_BUDGET_NS),
            phase,
            closure: RemovalClosureProof::default(),
        };
        self.removal = Some(record.clone());
        SeatRemovalOutcome {
            acceptance: RemovalAcceptance::Accepted,
            record,
            deliveries,
        }
    }

    /// Advance the removal safety budget. Crossing it without a safe
    /// replacement or stop-scan proof quarantines the affected resources;
    /// the budget itself never deletes unsettled accounting.
    pub fn poll_removal(&mut self) -> Option<RemovalPhase> {
        let record = self.removal.clone()?;
        if record.phase != RemovalPhase::Retiring || record.closure.safety_surface_proven() {
            return None;
        }
        if self.mono_now() < record.deadline_ns {
            return None;
        }
        self.system.removal_timeout();
        if let Some(stored) = self.removal.as_mut() {
            stored.phase = RemovalPhase::Quarantined;
        }
        Some(RemovalPhase::Quarantined)
    }

    /// Merge closure proofs from the real writers and planes for the original
    /// Seat generation. A known closure failure quarantines immediately;
    /// matching-old-generation supplementary proof only advances the original
    /// settlement, and reclaim happens only once every obligation is met.
    pub fn submit_removal_proof(
        &mut self,
        seat_generation: u32,
        proof: RemovalClosureProof,
        failed: bool,
    ) -> RemovalProgress {
        self.poll_removal();
        let Some(record) = self.removal.clone() else {
            return RemovalProgress::NotRemoved;
        };
        if record.seat_generation != seat_generation {
            return RemovalProgress::StaleGeneration;
        }
        if record.phase == RemovalPhase::Reclaimed {
            return RemovalProgress::Reclaimed;
        }
        if failed {
            self.system.quarantine();
            if let Some(stored) = self.removal.as_mut() {
                stored.phase = RemovalPhase::Quarantined;
            }
        } else if let Some(stored) = self.removal.as_mut() {
            stored.closure.merge(proof);
        }
        self.reclaim_removal_if_ready();
        let record = self.removal.clone().expect("removal record");
        if record.phase == RemovalPhase::Reclaimed {
            return RemovalProgress::Reclaimed;
        }
        RemovalProgress::Pending(record.phase)
    }

    /// Recycle the removed Seat runtime only once every closure obligation is
    /// met and no old read ticket remains open unless isolated proof covers it
    /// (C-87-R3(c)). The record itself stays for anti-replay accounting.
    fn reclaim_removal_if_ready(&mut self) {
        let Some(record) = self.removal.clone() else {
            return;
        };
        if record.phase == RemovalPhase::Reclaimed {
            return;
        }
        let tickets_closed =
            !self.ledger.has_open_tickets() || record.closure.read_tickets_isolated;
        if record.closure.all_obligations_met() && tickets_closed {
            self.system.mark_removal_reclaimed();
            if let Some(stored) = self.removal.as_mut() {
                stored.phase = RemovalPhase::Reclaimed;
            }
        }
    }

    /// The removal record with the lifecycle's current phase applied: the
    /// lifecycle owns phase transitions (quarantine on authority loss,
    /// device loss or timeout) and the stored record is only its settlement
    /// snapshot.
    pub fn removal_record(&self) -> Option<RemovalRecord> {
        let mut record = self.removal.clone()?;
        if let Some(phase) = self.system.lifecycle().removal_phase() {
            record.phase = phase;
        }
        Some(record)
    }

    pub fn removal_pending(&self) -> bool {
        self.system.lifecycle().removal_pending()
    }

    /// True while any reader ticket of this Engine is still unsettled; the
    /// removal diagnostic derives the read-ticket obligation from this fact.
    pub fn has_open_tickets(&self) -> bool {
        self.ledger.has_open_tickets()
    }

    /// True once removal was accepted, including after the record settled and
    /// its resources were reclaimed. Terminal objects never reopen.
    pub fn removal_terminal(&self) -> bool {
        self.removal.is_some() || self.system.lifecycle().removal_terminal()
    }

    /// Re-confirm a same-name Seat with a new opaque reference and a newer
    /// generation than the removed Seat it replaces (C-87-R6).
    pub fn reissue_generation(&mut self, previous_generation: u32) -> bool {
        self.system.reissue_generation(previous_generation)
    }

    /// Re-verify device, login and presentation facts before a quarantined
    /// replacement Seat may enter `checking`.
    pub fn recover_from_quarantine(
        &mut self,
        proof: crate::lifecycle::AuthorityRecoveryProof,
    ) -> crate::lifecycle::LifecycleStep {
        self.system.recover_from_quarantine(proof)
    }

    /// Consume one protocol message and produce the replies the daemon should
    /// send, plus whether the socket must close.
    pub fn handle(&mut self, connection: u64, inbound: Inbound) -> HandleOutcome {
        let phase = self.connection_phase(connection);
        if !inbound.message.kind().is_request() {
            return self.conn_error(connection, Reason::Invalid, "unexpected message");
        }
        if inbound.request_id == 0 {
            return self.conn_error(connection, Reason::Invalid, "request id is zero");
        }
        if inbound.generation != 0 && inbound.generation != self.connection_generation(connection) {
            return self.conn_error(connection, Reason::Invalid, "unknown connection generation");
        }
        if phase == Phase::AwaitingHello && inbound.message.kind() != seatloom_protocol::Kind::Hello
        {
            return self.conn_error(connection, Reason::Invalid, "hello expected first");
        }
        let allowed_fds = match inbound.message.kind() {
            seatloom_protocol::Kind::RegisterBuffer => self.cfg.max_planes,
            seatloom_protocol::Kind::SubmitBuffer => 1,
            _ => 0,
        };
        if inbound.fds.len() > allowed_fds {
            return self.conn_error(connection, Reason::Invalid, "unexpected descriptors");
        }
        match inbound.message {
            Message::Hello(hello) => self.handle_hello(connection, inbound.request_id, hello),
            Message::ActivateProducer(activate) => {
                self.handle_activate(connection, inbound.request_id, activate)
            }
            Message::GetOutputs => self.handle_get_outputs(connection, inbound.request_id),
            Message::GetCapabilities(get) => {
                self.handle_get_capabilities(connection, inbound.request_id, get)
            }
            Message::Close => self.handle_close(connection, inbound.request_id),
            Message::RegisterBuffer(descriptor) => {
                self.handle_register_buffer(connection, inbound.request_id, descriptor, inbound.fds)
            }
            Message::ReleaseBuffer(release) => {
                self.handle_release_buffer(connection, inbound.request_id, release)
            }
            Message::SubmitBuffer(submit) => {
                self.handle_submit(connection, inbound.request_id, submit, inbound.fds)
            }
            other => self.conn_error(
                connection,
                Reason::Invalid,
                format!("unexpected kind {}", other.kind().code()),
            ),
        }
    }

    /// Confirm a queued frame's flip from real presentation evidence. A frame
    /// only becomes `PRESENTED` from a confirmed flip for the current output
    /// generation; unknown or stale evidence presents nothing.
    pub fn present_queued_frame(
        &mut self,
        connection: u64,
        frame_id: u64,
        output_frame_id: u64,
        monotonic_time_ns: u64,
    ) -> Vec<WireMessage> {
        let Some(frame) = self
            .connections
            .get(&connection)
            .and_then(|conn| conn.frames.get(&frame_id))
        else {
            return Vec::new();
        };
        let layer_ids = frame.trusted_layer_ids.clone();
        let submission_sequence = frame.snapshot_id;
        self.present_queued_frame_with_evidence(
            connection,
            frame_id,
            output_frame_id,
            monotonic_time_ns,
            layer_ids,
            submission_sequence,
        )
    }

    /// Confirm a queued frame with the plane/layer set and commit sequence the
    /// backend actually observed. A mismatched set or sequence is rejected.
    pub fn present_queued_frame_with_evidence(
        &mut self,
        connection: u64,
        frame_id: u64,
        output_frame_id: u64,
        monotonic_time_ns: u64,
        layer_ids: Vec<u64>,
        submission_sequence: u64,
    ) -> Vec<WireMessage> {
        self.last_flip_scanout_complete = false;
        self.last_flip_copy_complete = false;
        self.record_flip(
            connection,
            frame_id,
            output_frame_id,
            monotonic_time_ns,
            layer_ids,
            submission_sequence,
        )
    }

    /// Complete one reader ticket. When the frame's last ticket settles, the
    /// submit request completes and a reusable (or destroyed) event follows.
    /// Settle one reader ticket with evidence matching its consumer kind.
    /// Storage becomes reusable only when the ledger reports every reader
    /// released after a confirmed flip.
    pub fn complete_ticket(&mut self, ticket_id: TicketId) -> Vec<WireMessage> {
        let Some(ticket) = self.ledger.ticket(ticket_id).cloned() else {
            return Vec::new();
        };
        let evidence = match ticket.consumer_kind {
            ConsumerKind::Gpu => ReaderEvidence::GpuComplete,
            ConsumerKind::Copy => ReaderEvidence::CopyComplete,
            ConsumerKind::Scanout => ReaderEvidence::ScanoutComplete,
            ConsumerKind::Capture => ReaderEvidence::CaptureComplete,
        };
        let now = self.clock.mono_ns();
        let settled = self
            .ledger
            .settle_reader(ticket_id, evidence, ticket.output_generation, now);
        let SettleOutcome::Settled {
            frame_id: snapshot,
            consumer_kind,
            all_readers_released,
        } = settled
        else {
            return Vec::new();
        };
        if all_readers_released {
            // No media obligation remains for this snapshot; the output
            // target stays in the settlement ledger until the host epoch ends.
            self.note_snapshot_settled(snapshot);
        }
        let Some((connection, wire_frame_id)) = self.find_frame_by_snapshot(snapshot) else {
            self.reclaim_removal_if_ready();
            return Vec::new();
        };
        let Some(frame) = self
            .connections
            .get(&connection)
            .and_then(|conn| conn.frames.get(&wire_frame_id))
            .cloned()
        else {
            self.reclaim_removal_if_ready();
            return Vec::new();
        };
        let release_event = TraceEvent::new(
            self.clock.mono_ns(),
            frame.trace_id,
            TraceName::TicketReleased,
        )
        .with_request(frame.request_id, None)
        .with_frame(wire_frame_id, Some(snapshot))
        .with_output(frame.output_id, frame.output_generation, None)
        .with_ticket(ticket_id, consumer_kind)
        .with_result(TraceResult::Ok)
        .with_evidence(reader_evidence_kind(consumer_kind));
        let _ = self.system.record_event(release_event);
        if !all_readers_released {
            return Vec::new();
        }
        if let Some(flow) = self
            .connections
            .get_mut(&connection)
            .and_then(|conn| conn.frames.get_mut(&wire_frame_id))
            .map(|frame| &mut frame.flow)
        {
            let _ = flow.advance(PresentationState::ReadersSettled);
        }
        let settled_event = TraceEvent::new(
            self.clock.mono_ns(),
            frame.trace_id,
            TraceName::FrameReadersSettled,
        )
        .with_request(frame.request_id, None)
        .with_frame(wire_frame_id, Some(snapshot))
        .with_output(frame.output_id, frame.output_generation, None)
        .with_transition("readers_settled")
        .with_result(TraceResult::Ok)
        .with_evidence(reader_evidence_kind(consumer_kind));
        let _ = self.system.record_event(settled_event);
        // A removed Seat's old tickets settle once for accounting only and
        // never produce reuse or other new wire effects.
        if self.removal.is_some() {
            self.reclaim_removal_if_ready();
            return Vec::new();
        }
        if self.ledger.reuse_outcome(snapshot) != ReuseOutcome::Reusable
            || frame.phase != FramePhase::Presented
        {
            return Vec::new();
        }
        if let Some(flow) = self
            .connections
            .get_mut(&connection)
            .and_then(|conn| conn.frames.get_mut(&wire_frame_id))
            .map(|frame| &mut frame.flow)
        {
            let _ = flow.advance(PresentationState::Reusable);
        }
        let mut events = Vec::new();
        if let Some(conn) = self.connections.get_mut(&connection) {
            conn.event_id += 1;
            events.push(WireMessage {
                message: Message::BufferReusable(BufferReusable {
                    event_id: conn.event_id,
                    frame_id: wire_frame_id,
                    snapshot_id: frame.snapshot_id,
                    buffer_id: frame.buffer_id,
                    buffer_generation: frame.buffer_generation,
                    ticket_id: frame.ticket_id,
                    reason: seatloom_protocol::ReuseReason::AllReadersReleased,
                    request_complete: true,
                }),
                request_id: frame.request_id,
                generation: conn.generation,
            });
            if let Some(buffer) = conn.buffers.get_mut(&frame.buffer_id) {
                buffer.current_frame = None;
            }
            conn.outstanding.remove(&frame.request_id);
            conn.frames.remove(&wire_frame_id);
            if let Some(buffer) = conn.buffers.get_mut(&frame.buffer_id) {
                if buffer.phase == BufferPhase::Retiring {
                    let release_request_id = buffer.release_request_id.take().unwrap_or(0);
                    buffer.phase = BufferPhase::Destroyed;
                    buffer.fds.clear();
                    conn.event_id += 1;
                    events.push(WireMessage {
                        message: Message::BufferDestroyed(BufferDestroyed {
                            event_id: conn.event_id,
                            buffer_id: frame.buffer_id,
                            buffer_generation: frame.buffer_generation,
                            request_complete: true,
                        }),
                        request_id: release_request_id,
                        generation: conn.generation,
                    });
                    if release_request_id != 0 {
                        conn.outstanding.remove(&release_request_id);
                    }
                }
            }
        }
        let reusable_trace = TraceEvent::new(
            self.clock.mono_ns(),
            frame.trace_id,
            TraceName::BufferReusable,
        )
        .with_request(frame.request_id, None)
        .with_frame(frame.frame_id, Some(frame.snapshot_id))
        .with_output(frame.output_id, frame.output_generation, None)
        .with_ticket(frame.ticket_id, ConsumerKind::Scanout)
        .with_result(TraceResult::Ok);
        let _ = self.system.record_event(reusable_trace);
        self.ledger.remove_frame(snapshot);
        events
    }

    fn handle_hello(&mut self, connection: u64, request_id: u64, hello: Hello) -> HandleOutcome {
        if self.connection_phase(connection) != Phase::AwaitingHello {
            return self.conn_error(connection, Reason::Invalid, "duplicate hello");
        }
        let Some(minor) = hello.best_minor(
            seatloom_protocol::PROTOCOL_MAJOR,
            seatloom_protocol::PROTOCOL_MINOR,
        ) else {
            return HandleOutcome {
                out: vec![self.wire(
                    connection,
                    0,
                    Message::Unsupported(Unsupported {
                        reason: Reason::Unsupported,
                        detail: Some("no common version".to_string()),
                    }),
                )],
                close: true,
            };
        };
        for required in &hello.required {
            match crate::capability::gate(required) {
                crate::capability::GateDecision::Announced => {
                    let Some(spec) = crate::capability::spec(required) else {
                        continue;
                    };
                    if spec.tier == crate::capability::Tier::Input && !self.input_enabled {
                        self.record_capability_refusal(spec.wire);
                        return HandleOutcome {
                            out: vec![self.wire(
                                connection,
                                0,
                                Message::Unsupported(Unsupported {
                                    reason: Reason::Unsupported,
                                    detail: Some(
                                        "input.v1 is frozen but not effective on this deployment: \
                                         input routing is disabled; buffer.v1 remains available"
                                            .to_string(),
                                    ),
                                }),
                            )],
                            close: true,
                        };
                    }
                }
                crate::capability::GateDecision::Refused(spec) => {
                    self.record_capability_refusal(spec.wire);
                    return HandleOutcome {
                        out: vec![self.wire(
                            connection,
                            0,
                            Message::Unsupported(Unsupported {
                                reason: Reason::Unsupported,
                                detail: Some(crate::capability::refusal_detail(spec)),
                            }),
                        )],
                        close: true,
                    };
                }
                crate::capability::GateDecision::Unknown => {
                    self.record_capability_refusal("unknown");
                    return HandleOutcome {
                        out: vec![self.wire(
                            connection,
                            0,
                            Message::Unsupported(Unsupported {
                                reason: Reason::Unsupported,
                                detail: Some(format!("unknown capability {required}")),
                            }),
                        )],
                        close: true,
                    };
                }
            }
        }
        // An optional tier that is not announced stays closed while the
        // announced ones keep working: that is the defined buffer fallback,
        // not an error. Record it so the support entry shows the attempt.
        let announced = self.announced_capabilities();
        for offered in &hello.optional {
            if !announced.iter().any(|wire| wire == offered) {
                let key = crate::capability::spec(offered)
                    .map(|spec| spec.wire)
                    .unwrap_or("unknown");
                self.record_capability_refusal(key);
            }
        }
        let mut capabilities = Vec::new();
        for wire in &announced {
            if hello
                .required
                .iter()
                .chain(hello.optional.iter())
                .any(|offered| offered == *wire)
            {
                capabilities.push((*wire).to_string());
            }
        }
        let generation = self.connection_generation(connection);
        let wants_input = hello
            .required
            .iter()
            .chain(hello.optional.iter())
            .any(|capability| capability == INPUT_CAPABILITY);
        if let Some(conn) = self.connections.get_mut(&connection) {
            conn.phase = Phase::Negotiated;
            conn.wants_input = wants_input;
            conn.required = hello.required.clone();
            conn.welcome_generation = conn.negotiated_generation;
            conn.negotiated = Some(Negotiated {
                capabilities: capabilities.clone(),
            });
        }
        HandleOutcome {
            out: vec![WireMessage {
                message: Message::Welcome(Welcome {
                    version_major: seatloom_protocol::PROTOCOL_MAJOR,
                    version_minor: minor,
                    capabilities,
                    capability_generation: self
                        .connections
                        .get(&connection)
                        .map(|conn| conn.negotiated_generation)
                        .unwrap_or(1),
                }),
                request_id,
                generation,
            }],
            close: false,
        }
    }

    fn handle_activate(
        &mut self,
        connection: u64,
        request_id: u64,
        activate: ActivateProducer,
    ) -> HandleOutcome {
        if self.system.lifecycle().effects_sealed() {
            return self.conn_error(connection, Reason::Unavailable, "effects sealed");
        }
        let phase = self.connection_phase(connection);
        if phase == Phase::Active {
            return self.request_error(
                connection,
                request_id,
                Reason::Conflict,
                "already activated",
            );
        }
        if phase != Phase::Negotiated {
            return self.request_error(
                connection,
                request_id,
                Reason::Unavailable,
                "not negotiated",
            );
        }
        // The effective capability set can change between WELCOME and
        // ACTIVATE. A required capability that was negotiated at WELCOME but
        // is no longer effective must give a definite refusal instead of a
        // silent downgrade.
        let announced = self.announced_capabilities();
        let missing = self
            .connections
            .get(&connection)
            .and_then(|conn| {
                conn.required
                    .iter()
                    .find(|required| !announced.contains(&required.as_str()))
            })
            .cloned();
        if let Some(missing) = missing {
            if let Some(spec) = crate::capability::spec(&missing) {
                self.record_capability_refusal(spec.wire);
            }
            return self.conn_error(
                connection,
                Reason::Unsupported,
                format!("required capability {missing} is no longer effective"),
            );
        }
        let credentials = activate.credential;
        if credentials.len() > MAX_CREDENTIAL_LEN {
            return self.conn_error(connection, Reason::Invalid, "invalid credential");
        }
        let claims = match self.signer.verify(&credentials) {
            Ok(claims) => claims,
            Err(CredentialError::Malformed) => {
                return self.conn_error(connection, Reason::Invalid, "invalid credential")
            }
            Err(CredentialError::BadSignature) => return self.unavailable_credential(connection),
        };
        let now = self.clock.unix_ns();
        let ttl = claims.expires_at_ns.checked_sub(claims.issued_at_ns);
        let valid_time = claims.issued_at_ns <= now
            && now <= claims.expires_at_ns
            && ttl.is_some_and(|ttl| ttl <= MAX_CREDENTIAL_TTL_NS);
        if !valid_time
            || claims.issuer_generation != self.signer.issuer_generation()
            || self.consumed_credentials.contains(&claims.nonce)
        {
            return self.unavailable_credential(connection);
        }
        let peer = self.connection_peer(connection);
        let peer_ok = peer.pid == claims.process_pid
            && peer.uid == claims.uid
            && peer.start_time == Some(claims.process_start_time);
        let login_ok = self
            .logins
            .get(&claims.login_instance)
            .is_some_and(|login| {
                login.login_generation == claims.login_generation
                    && login.domain == claims.domain
                    && login.seat == claims.seat
                    && login.uid == claims.uid
            });
        let domain_ok = self.domains.get(&claims.domain).is_some_and(|domain| {
            domain.login_instance == claims.login_instance
                && domain.seat == claims.seat
                && domain.active_producer.is_none()
        });
        let role_ok = claims.role == ROLE_COMPOSITOR && claims.purpose == PURPOSE_DESKTOP;
        let proof_ok =
            self.verifier
                .verify(claims.process_pid, claims.process_start_time, claims.uid);
        if !(peer_ok && login_ok && domain_ok && role_ok && proof_ok) {
            return self.unavailable_credential(connection);
        }
        // A managed replacement must prove the current non-zero renderer
        // generation before it may take the domain's producer slot. An old
        // or unbound credential must not occupy the sole slot and block the
        // legitimate replacement from activating.
        let current_renderer_generation = self
            .renderer_generations
            .get(&claims.domain)
            .copied()
            .unwrap_or(0);
        if claims.renderer_generation == 0
            || claims.renderer_generation != current_renderer_generation
        {
            return self.unavailable_credential(connection);
        }
        let authorization_generation = self
            .domains
            .get(&claims.domain)
            .map(|domain| domain.authorization_generation)
            .unwrap_or(1);

        // Consume the credential before any response can be lost.
        self.consumed_credentials.insert(claims.nonce);
        let producer_id = self.next_producer_id;
        self.next_producer_id += 1;
        self.producers.insert(
            producer_id,
            ProducerState {
                domain: claims.domain,
                connection,
                revoked: false,
                last_frame_id: 0,
                renderer_generation: claims.renderer_generation,
            },
        );
        if let Some(domain) = self.domains.get_mut(&claims.domain) {
            domain.active_producer = Some(producer_id);
        }
        let generation = self.connection_generation(connection);
        let (negotiated_generation, welcome_generation, capabilities) = self
            .connections
            .get(&connection)
            .map(|conn| {
                (
                    conn.negotiated_generation,
                    conn.welcome_generation,
                    conn.negotiated
                        .as_ref()
                        .map(|negotiated| negotiated.capabilities.clone())
                        .unwrap_or_default(),
                )
            })
            .unwrap_or((1, 1, Vec::new()));
        if let Some(conn) = self.connections.get_mut(&connection) {
            conn.phase = Phase::Active;
            conn.producer_id = Some(producer_id);
        }
        self.system.producer_activated(true);
        let mut out = vec![WireMessage {
            message: Message::ProducerActive(ProducerActive {
                producer_id,
                domain_id: claims.domain,
                seat_id: claims.seat,
                connection_generation: generation,
                authorization_generation,
            }),
            request_id,
            generation,
        }];
        // The effective set can change between WELCOME and ACTIVATE; that
        // change produced no event because the connection was not active yet.
        // Replay it here so the producer never starts from the stale WELCOME
        // set.
        if negotiated_generation != welcome_generation {
            let outputs: Vec<(u64, u32, u32)> = self
                .domains
                .get(&claims.domain)
                .map(|domain| {
                    self.seat
                        .outputs
                        .iter()
                        .filter(|output| {
                            domain
                                .authorized_outputs
                                .as_ref()
                                .is_none_or(|names| names.contains(&output.config.alias))
                        })
                        .map(|output| {
                            (
                                output.output_id,
                                output.generation,
                                output.capability_generation,
                            )
                        })
                        .collect()
                })
                .unwrap_or_default();
            if let Some(conn) = self.connections.get_mut(&connection) {
                for (output_id, output_generation, capability_generation) in outputs {
                    conn.event_id += 1;
                    out.push(WireMessage {
                        message: Message::CapabilitiesChanged(CapabilitiesChanged {
                            event_id: conn.event_id,
                            output_id,
                            output_generation,
                            capability_generation,
                            capabilities: capabilities.clone(),
                            negotiated_generation,
                        }),
                        request_id: 0,
                        generation,
                    });
                }
            }
        }
        HandleOutcome { out, close: false }
    }

    fn handle_get_outputs(&mut self, connection: u64, request_id: u64) -> HandleOutcome {
        let message = match self.outputs_message(connection) {
            Ok(message) => message,
            Err(reason) => return self.request_error(connection, request_id, reason, "not active"),
        };
        HandleOutcome {
            out: vec![self.wire(connection, request_id, message)],
            close: false,
        }
    }

    fn outputs_message(&self, connection: u64) -> Result<Message, Reason> {
        if self.connection_phase(connection) != Phase::Active {
            return Err(Reason::Unavailable);
        }
        let Some(producer) = self.connection_producer(connection) else {
            return Err(Reason::Unavailable);
        };
        let Some(domain) = self.domains.get(&producer.domain) else {
            return Err(Reason::Unavailable);
        };
        let outputs = self
            .seat
            .outputs
            .iter()
            .filter(|output| {
                domain
                    .authorized_outputs
                    .as_ref()
                    .is_none_or(|names| names.contains(&output.config.alias))
            })
            .map(|output| self.output_view(output))
            .collect::<Vec<_>>();
        Ok(Message::Outputs(Outputs {
            output_revision: self.seat.output_revision,
            outputs,
        }))
    }

    fn output_view(&self, output: &OutputState) -> OutputView {
        OutputView {
            alias: output.config.alias.clone(),
            output_id: output.output_id,
            output_generation: output.generation,
            width: output.config.width,
            height: output.config.height,
            logical: output.config.logical,
            scale_num: output.config.scale_num,
            scale_den: output.config.scale_den,
            transform: output.config.transform,
            color_formats: output.config.color_formats.clone(),
            color_spaces: output.config.color_spaces.clone(),
            transfer_functions: output.config.transfer_functions.clone(),
            refresh_min_mhz: output.config.refresh_min_mhz,
            refresh_max_mhz: output.config.refresh_max_mhz,
            layout_generation: self.seat.layout_generation,
            effects: output.config.effects.clone(),
        }
    }

    fn handle_get_capabilities(
        &mut self,
        connection: u64,
        request_id: u64,
        get: GetCapabilities,
    ) -> HandleOutcome {
        let message = match self.capabilities_message(connection, get) {
            Ok(message) => message,
            Err(reason) => {
                return self.request_error(connection, request_id, reason, "unavailable output");
            }
        };
        HandleOutcome {
            out: vec![self.wire(connection, request_id, message)],
            close: false,
        }
    }

    fn capabilities_message(
        &self,
        connection: u64,
        get: GetCapabilities,
    ) -> Result<Message, Reason> {
        if self.connection_phase(connection) != Phase::Active {
            return Err(Reason::Unavailable);
        }
        let Some(producer) = self.connection_producer(connection) else {
            return Err(Reason::Unavailable);
        };
        let Some(domain) = self.domains.get(&producer.domain) else {
            return Err(Reason::Unavailable);
        };
        let Some(output) = self
            .seat
            .outputs
            .iter()
            .find(|output| output.output_id == get.output_id)
        else {
            return Err(Reason::Unavailable);
        };
        if output.generation != get.output_generation {
            return Err(Reason::Unavailable);
        }
        if !domain
            .authorized_outputs
            .as_ref()
            .is_none_or(|names| names.contains(&output.config.alias))
        {
            return Err(Reason::Unavailable);
        }
        let (capabilities, negotiated_generation) = self
            .connections
            .get(&connection)
            .map(|conn| {
                (
                    conn.negotiated
                        .as_ref()
                        .map(|negotiated| negotiated.capabilities.clone())
                        .unwrap_or_default(),
                    conn.negotiated_generation,
                )
            })
            .unwrap_or_default();
        Ok(Message::Capabilities(Capabilities {
            output_id: output.output_id,
            output_generation: output.generation,
            capability_generation: output.capability_generation,
            formats: output.config.formats.clone(),
            sync_types: output.config.sync_types.clone(),
            modes: output.config.modes.clone(),
            budget: output.config.budget,
            effects: output.config.effects.clone(),
            capabilities,
            negotiated_generation,
        }))
    }

    fn handle_register_buffer(
        &mut self,
        connection: u64,
        request_id: u64,
        descriptor: BufferDescriptor,
        fds: Vec<OwnedFd>,
    ) -> HandleOutcome {
        if self.connection_phase(connection) != Phase::Active {
            return self.request_error(connection, request_id, Reason::Unavailable, "not active");
        }
        if !self.connection_has_buffer_capability(connection) {
            return self.request_error(
                connection,
                request_id,
                Reason::Unsupported,
                "buffer not negotiated",
            );
        }
        if let Err(reason) = self.validate_descriptor(&descriptor, fds.len()) {
            return self.request_error(connection, request_id, reason, "invalid buffer descriptor");
        }
        for (index, fd) in fds.iter().enumerate() {
            let stat = match fstat(fd.as_raw_fd()) {
                Ok(stat) => stat,
                Err(_) => {
                    return self.request_error(
                        connection,
                        request_id,
                        Reason::Invalid,
                        "cannot inspect fd",
                    )
                }
            };
            let size = stat.st_size as u64;
            let max = descriptor
                .planes
                .iter()
                .filter(|plane| plane.fd_slot as usize == index)
                .map(|plane| plane.offset as u64 + plane.stride as u64 * descriptor.height as u64)
                .max();
            if let Some(max) = max {
                if size == 0 || size < max {
                    return self.request_error(
                        connection,
                        request_id,
                        Reason::Invalid,
                        "plane outside storage",
                    );
                }
            }
        }
        let buffer_id = self.next_buffer_id;
        self.next_buffer_id += 1;
        let generation = self.connection_generation(connection);
        if let Some(conn) = self.connections.get_mut(&connection) {
            conn.buffers.insert(
                buffer_id,
                BufferState {
                    generation: 1,
                    descriptor,
                    fds,
                    phase: BufferPhase::Active,
                    current_frame: None,
                    release_request_id: None,
                },
            );
        }
        HandleOutcome {
            out: vec![WireMessage {
                message: Message::BufferRegistered(BufferRegistered {
                    buffer_id,
                    buffer_generation: 1,
                }),
                request_id,
                generation,
            }],
            close: false,
        }
    }

    fn validate_descriptor(
        &self,
        descriptor: &BufferDescriptor,
        fd_count: usize,
    ) -> Result<(), Reason> {
        if descriptor.planes.is_empty() || descriptor.planes.len() > self.cfg.max_planes {
            return Err(Reason::Invalid);
        }
        if descriptor.fourcc != FOURCC_XR24 && descriptor.fourcc != FOURCC_AR24 {
            return Err(Reason::Unsupported);
        }
        if descriptor.sync_type != SYNC_TYPE_FILE {
            return Err(Reason::Unsupported);
        }
        if descriptor.width == 0
            || descriptor.height == 0
            || descriptor.width > self.cfg.max_dimension
            || descriptor.height > self.cfg.max_dimension
        {
            return Err(Reason::Invalid);
        }
        let mut max_slot = 0usize;
        for plane in &descriptor.planes {
            let slot = plane.fd_slot as usize;
            if slot >= fd_count {
                return Err(Reason::Invalid);
            }
            max_slot = max_slot.max(slot);
            if plane.stride < descriptor.width * 4 {
                return Err(Reason::Invalid);
            }
            if plane
                .offset
                .checked_add(plane.stride * descriptor.height)
                .is_none()
            {
                return Err(Reason::Invalid);
            }
        }
        if max_slot + 1 != fd_count {
            return Err(Reason::Invalid);
        }
        Ok(())
    }

    fn handle_release_buffer(
        &mut self,
        connection: u64,
        request_id: u64,
        release: ReleaseBuffer,
    ) -> HandleOutcome {
        if !matches!(
            self.connection_phase(connection),
            Phase::Active | Phase::Revoked
        ) {
            return self.request_error(connection, request_id, Reason::Unavailable, "not active");
        }
        let max_outstanding = self.cfg.max_outstanding_requests;
        let validation: Result<(), (Reason, &'static str)> = {
            let Some(conn) = self.connections.get(&connection) else {
                return HandleOutcome {
                    out: Vec::new(),
                    close: true,
                };
            };
            if conn.outstanding.contains_key(&request_id) {
                Err((Reason::Conflict, "request in flight"))
            } else if conn.outstanding.len() >= max_outstanding {
                Err((Reason::Backpressure, "too many requests"))
            } else {
                match conn.buffers.get(&release.buffer_id) {
                    None => Err((Reason::Unavailable, "buffer unavailable")),
                    Some(buffer) if buffer.generation != release.buffer_generation => {
                        Err((Reason::Unavailable, "buffer generation stale"))
                    }
                    Some(buffer) => match buffer.phase {
                        BufferPhase::Destroyed => Err((Reason::Unavailable, "buffer destroyed")),
                        BufferPhase::Retiring => Err((Reason::Conflict, "already retiring")),
                        BufferPhase::Active => Ok(()),
                    },
                }
            }
        };
        if let Err((reason, detail)) = validation {
            return self.request_error(connection, request_id, reason, detail);
        }
        let has_open = {
            let Some(conn) = self.connections.get(&connection) else {
                return HandleOutcome {
                    out: Vec::new(),
                    close: true,
                };
            };
            buffer_has_open_tickets(conn, &self.ledger, release.buffer_id)
        };
        let Some(conn) = self.connections.get_mut(&connection) else {
            return HandleOutcome {
                out: Vec::new(),
                close: true,
            };
        };
        let generation = conn.generation;
        let Some(buffer) = conn.buffers.get_mut(&release.buffer_id) else {
            return HandleOutcome {
                out: Vec::new(),
                close: false,
            };
        };
        let buffer_generation = buffer.generation;
        buffer.phase = BufferPhase::Retiring;
        buffer.release_request_id = Some(request_id);
        conn.outstanding
            .insert(request_id, Pending::Release(release.buffer_id));
        conn.event_id += 1;
        let mut events = vec![WireMessage {
            message: Message::BufferRetired(BufferRetired {
                event_id: conn.event_id,
                buffer_id: release.buffer_id,
                buffer_generation,
                request_complete: false,
            }),
            request_id,
            generation,
        }];
        if !has_open {
            let buffer = conn
                .buffers
                .get_mut(&release.buffer_id)
                .expect("validated buffer");
            buffer.phase = BufferPhase::Destroyed;
            buffer.fds.clear();
            conn.outstanding.remove(&request_id);
            conn.event_id += 1;
            events.push(WireMessage {
                message: Message::BufferDestroyed(BufferDestroyed {
                    event_id: conn.event_id,
                    buffer_id: release.buffer_id,
                    buffer_generation,
                    request_complete: true,
                }),
                request_id,
                generation,
            });
        }
        HandleOutcome {
            out: events,
            close: false,
        }
    }

    fn handle_close(&mut self, connection: u64, request_id: u64) -> HandleOutcome {
        let busy: bool = {
            let Some(conn) = self.connections.get_mut(&connection) else {
                return HandleOutcome {
                    out: Vec::new(),
                    close: true,
                };
            };
            !conn.outstanding.is_empty()
                || conn
                    .buffers
                    .values()
                    .any(|buffer| buffer.phase != BufferPhase::Destroyed)
        };
        if busy {
            return self.request_error(connection, request_id, Reason::Busy, "connection busy");
        }
        let generation = self.connection_generation(connection);
        HandleOutcome {
            out: vec![WireMessage {
                message: Message::CloseAck,
                request_id,
                generation,
            }],
            close: true,
        }
    }

    /// Authoritative admission check that runs before any backend dispatch and
    /// again before a dispatched product may enter the terminal. It applies
    /// the same entry generation, path, recovery and trusted-layer rules as
    /// `handle_submit`, so a rejected or stale submission can never reach a
    /// Worker or replace ordinary terminal storage.
    pub fn prevalidate_submit(
        &mut self,
        connection: u64,
        request_id: u64,
        generation: u32,
        submit: &SubmitBuffer,
        fds: &[OwnedFd],
    ) -> Result<(u64, PresentationPath), (Reason, &'static str)> {
        if generation != 0 && generation != self.connection_generation(connection) {
            return Err((Reason::Invalid, "unknown connection generation"));
        }
        if self.system.lifecycle().effects_sealed() {
            return Err((Reason::Unavailable, "effects sealed"));
        }
        if self.system().state() == crate::lifecycle::SeatState::Preparing {
            if let Some(domain) = self.system().lifecycle().authorized_domain() {
                if self.authorization_deadline_expired(domain) {
                    return Err((Reason::Unavailable, "preparation deadline expired"));
                }
            }
        }
        if !self.connections.contains_key(&connection) {
            return Err((Reason::Unavailable, "connection unavailable"));
        }
        let mut host_binding = None;
        self.validate_submit_request(connection, request_id, submit, fds, &mut host_binding)?;
        if self.output_has_trusted_layer(submit.output_id) {
            return Err((
                Reason::Unavailable,
                "domain content cannot cover an active trusted layer",
            ));
        }
        let acquire_ready = fds.len() == 1 && fence_is_ready(fds[0].as_fd());
        let width = self
            .connection_buffer_width(connection, submit.buffer_id)
            .unwrap_or(0);
        let height = self
            .connection_buffer_height(connection, submit.buffer_id)
            .unwrap_or(0);
        let selected = match self.evaluate_frame_path(
            connection,
            submit,
            width,
            height,
            acquire_ready,
            host_binding,
        ) {
            Ok(selected) => selected,
            Err((reason, detail, isolate)) => {
                if isolate {
                    self.isolate_output(submit.output_id, submit.output_generation);
                }
                return Err((reason, detail));
            }
        };
        Ok((u64::from(submit.output_generation), selected.0))
    }

    fn validate_submit_request(
        &self,
        connection: u64,
        request_id: u64,
        submit: &SubmitBuffer,
        fds: &[OwnedFd],
        host_binding: &mut Option<HostWindowBinding>,
    ) -> Result<(), (Reason, &'static str)> {
        let Some(conn) = self.connections.get(&connection) else {
            return Err((Reason::Unavailable, "connection unavailable"));
        };
        if conn.phase != Phase::Active {
            return Err((Reason::Unavailable, "not active"));
        }
        if !self.connection_has_buffer_capability(connection) {
            return Err((Reason::Unsupported, "buffer not negotiated"));
        }
        if conn.outstanding.contains_key(&request_id) {
            return Err((Reason::Conflict, "request in flight"));
        }
        if conn.outstanding.len() >= self.cfg.max_outstanding_requests {
            return Err((Reason::Backpressure, "too many requests"));
        }
        let Some(producer) = self.producers.get(&conn.producer_id.unwrap_or(0)) else {
            return Err((Reason::Unavailable, "producer unavailable"));
        };
        if producer.revoked {
            return Err((Reason::Unavailable, "producer revoked"));
        }
        if submit.frame_id == 0 || submit.frame_id <= producer.last_frame_id {
            return Err((Reason::Conflict, "frame id not monotonic"));
        }
        let Some(output) = self
            .seat
            .outputs
            .iter()
            .find(|output| output.output_id == submit.output_id)
        else {
            return Err((Reason::Unavailable, "output unavailable"));
        };
        if output.generation != submit.output_generation
            || output.capability_generation != submit.capability_generation
        {
            return Err((Reason::Unavailable, "generation stale"));
        }
        let Some(domain) = self.domains.get(&producer.domain) else {
            return Err((Reason::Unavailable, "domain unavailable"));
        };
        if !domain
            .authorized_outputs
            .as_ref()
            .is_none_or(|names| names.contains(&output.config.alias))
        {
            return Err((Reason::Unavailable, "output not authorized"));
        }
        let Some(buffer) = conn.buffers.get(&submit.buffer_id) else {
            return Err((Reason::Unavailable, "buffer unavailable"));
        };
        if buffer.generation != submit.buffer_generation {
            return Err((Reason::Unavailable, "buffer generation stale"));
        }
        if buffer.phase != BufferPhase::Active {
            return Err((Reason::Unavailable, "buffer not active"));
        }
        if buffer.current_frame.is_some() {
            return Err((Reason::Conflict, "buffer in use"));
        }
        if let Err(reason) = self.validate_damage(submit, &buffer.descriptor) {
            return Err((reason, "invalid damage"));
        }
        if fds.len() != 1 || submit.acquire_fence_slot != 0 {
            return Err((Reason::Invalid, "acquire fence required"));
        }
        if !fence_is_ready(fds[0].as_fd()) {
            return Err((Reason::NotReady, "acquire fence not ready"));
        }
        if conn.queue.len() >= self.cfg.frame_queue_limit {
            return Err((Reason::Backpressure, "queue full"));
        }
        match submitted_host_identity(submit) {
            Err(()) => {
                return Err((Reason::Invalid, "incomplete host window identity"));
            }
            Ok(None) => {}
            Ok(Some(identity)) => {
                let matched = self
                    .host_window_facts
                    .get(&producer.domain)
                    .and_then(|facts| {
                        facts.iter().find(|fact| {
                            fact.host_generation == identity.host_generation
                                && fact.launch_id == identity.launch_id
                                && fact.window == identity.window
                                && fact.view == identity.view
                                && fact.revision == identity.host_hit_revision
                                && fact.content_revision == submit.content_revision
                                && fact.width == buffer.descriptor.width
                                && fact.height == buffer.descriptor.height
                        })
                    });
                let Some(matched) = matched else {
                    return Err((
                        Reason::Invalid,
                        "host window identity was not observed by the host",
                    ));
                };
                let Some(plane) = buffer.descriptor.planes.first() else {
                    return Err((Reason::Invalid, "buffer has no plane"));
                };
                let digest = u64::from(plane.stride)
                    .checked_mul(u64::from(buffer.descriptor.height))
                    .and_then(|len| {
                        pixel_content_digest(buffer.fds[0].as_fd(), u64::from(plane.offset), len)
                    });
                if digest != Some(matched.content_digest) {
                    return Err((
                        Reason::Invalid,
                        "presented buffer content does not match the host window fact",
                    ));
                }
                *host_binding = Some(*matched);
            }
        }
        Ok(())
    }

    fn handle_submit(
        &mut self,
        connection: u64,
        request_id: u64,
        submit: SubmitBuffer,
        fds: Vec<OwnedFd>,
    ) -> HandleOutcome {
        // A seal or an expired preparation budget refuses the frame before
        // any path selection or backend write, including the rejection path.
        if self.system.lifecycle().effects_sealed() {
            return self.request_error(
                connection,
                request_id,
                Reason::Unavailable,
                "effects sealed",
            );
        }
        if self.system().state() == crate::lifecycle::SeatState::Preparing {
            if let Some(domain) = self.system().lifecycle().authorized_domain() {
                if self.authorization_deadline_expired(domain) {
                    return self.request_error(
                        connection,
                        request_id,
                        Reason::Unavailable,
                        "preparation deadline expired",
                    );
                }
            }
        }
        if !self.connections.contains_key(&connection) {
            return HandleOutcome {
                out: Vec::new(),
                close: true,
            };
        }
        let mut host_binding: Option<HostWindowBinding> = None;
        let validated =
            self.validate_submit_request(connection, request_id, &submit, &fds, &mut host_binding);
        let Err((reason, detail)) = validated else {
            let frame_id = submit.frame_id;
            let acquire_ready = fds.len() == 1 && fence_is_ready(fds[0].as_fd());
            let descriptor_width = self
                .connection_buffer_width(connection, submit.buffer_id)
                .unwrap_or(0);
            let descriptor_height = self
                .connection_buffer_height(connection, submit.buffer_id)
                .unwrap_or(0);
            // Path selection and the end-point write gate run for the current
            // output generation and frame before the backend sees anything.
            let (path, trusted_layer_ids, recovery_generation) = match self.select_frame_path(
                connection,
                &submit,
                descriptor_width,
                descriptor_height,
                acquire_ready,
                host_binding,
            ) {
                Ok(selected) => selected,
                Err((reason, detail, _isolate)) => {
                    return self.request_error(connection, request_id, reason, detail);
                }
            };
            let snapshot_id = self.next_snapshot_id;
            self.next_snapshot_id += 1;
            let layout_generation = self.seat.layout_generation;
            let device_generation = self.system.device_generation();
            let renderer_generation = self
                .connections
                .get(&connection)
                .and_then(|conn| conn.producer_id)
                .and_then(|producer_id| self.producers.get(&producer_id))
                .map(|producer| producer.renderer_generation)
                .unwrap_or(0);
            let producer_domain = self
                .connections
                .get(&connection)
                .and_then(|conn| conn.producer_id)
                .and_then(|producer_id| self.producers.get(&producer_id))
                .map(|producer| producer.domain)
                .unwrap_or(0);
            let host_epoch = self.current_host_epoch(producer_domain);
            let output_id = submit.output_id;
            let output_generation = submit.output_generation;
            let buffer_id = submit.buffer_id;
            let buffer_generation = submit.buffer_generation;
            let content_revision = submit.content_revision;
            let Some(buffer_descriptor) = self
                .connections
                .get(&connection)
                .and_then(|conn| conn.buffers.get(&buffer_id))
                .map(|buffer| buffer.descriptor.clone())
            else {
                return self.request_error(
                    connection,
                    request_id,
                    Reason::Unavailable,
                    "buffer unavailable",
                );
            };
            let trusted_layers: Vec<crate::backend::TrustedLayerDescriptor> = self
                .system
                .trusted_layers(output_id)
                .into_iter()
                .map(|layer| crate::backend::TrustedLayerDescriptor {
                    layer_id: layer.layer_id,
                    kind: layer.kind,
                    visible_order: layer.visible_order,
                    opaque: layer.opaque,
                    covers_output: layer.covers_output,
                })
                .collect();
            // Ticketing starts before the backend can observe the storage.
            let (mut events, mut ticket_ids) = self.accept_frame(
                connection,
                request_id,
                FrameAccept {
                    submit,
                    snapshot_id,
                    domain: producer_domain,
                    host_epoch,
                    path,
                    layout_generation,
                    device_generation,
                    trusted_layer_ids: trusted_layer_ids.clone(),
                    renderer_generation,
                    recovery_generation,
                    width: descriptor_width,
                    height: descriptor_height,
                    host_binding,
                },
            );
            let mut actual_path = path;
            let mut backend_frame = BackendFrame {
                frame_id,
                snapshot_id,
                output_id,
                output_generation,
                layout_generation,
                device_generation,
                buffer_id,
                buffer_generation,
                width: descriptor_width,
                height: descriptor_height,
                content_revision,
                path: actual_path,
                descriptor: buffer_descriptor,
                trusted_layer_ids,
                trusted_layers,
            };
            // The persistent settlement ledger records the real backend
            // submission target before the backend can observe storage, so a
            // missing flip or later producer disconnect cannot erase it.
            self.note_backend_submission(
                producer_domain,
                snapshot_id,
                output_id,
                output_generation,
            );
            let mut decision = match self.submit_to_backend(connection, buffer_id, &backend_frame) {
                Some(decision) => decision,
                None => {
                    return self.request_error(
                        connection,
                        request_id,
                        Reason::Unavailable,
                        "buffer storage unavailable",
                    )
                }
            };
            if actual_path != PresentationPath::FullSystemComposition
                && matches!(decision, BackendDecision::Rejected(_))
                && self.output_full_composition_verified(output_id)
            {
                if let Ok(added) = self.add_frame_readers(
                    connection,
                    frame_id,
                    PresentationPath::FullSystemComposition.readers(),
                ) {
                    ticket_ids.extend(added);
                    actual_path = PresentationPath::FullSystemComposition;
                    backend_frame.path = actual_path;
                    decision = match self.submit_to_backend(connection, buffer_id, &backend_frame) {
                        Some(decision) => decision,
                        None => {
                            return self.request_error(
                                connection,
                                request_id,
                                Reason::Unavailable,
                                "buffer storage unavailable",
                            )
                        }
                    };
                }
            }
            match decision {
                BackendDecision::Rejected(backend_reason) => {
                    events.extend(self.discard_frame(
                        connection,
                        frame_id,
                        DiscardReason::Rejected,
                        Some(backend_reason),
                    ));
                }
                BackendDecision::Queued => {
                    self.begin_execution(connection, frame_id, actual_path);
                }
                BackendDecision::Presented(crate::backend::FlipEvidence::FlipConfirmed {
                    path: evidence_path,
                    output_frame_id,
                    monotonic_time_ns,
                    scanout_complete,
                    copy_complete,
                    layer_ids,
                    submission_sequence,
                }) => {
                    self.last_flip_scanout_complete = scanout_complete;
                    self.last_flip_copy_complete = copy_complete;
                    self.begin_execution(connection, frame_id, evidence_path);
                    events.extend(self.record_flip(
                        connection,
                        frame_id,
                        output_frame_id,
                        monotonic_time_ns,
                        layer_ids,
                        submission_sequence,
                    ));
                    for ticket_id in ticket_ids {
                        let Some(ticket) = self.ledger.ticket(ticket_id) else {
                            continue;
                        };
                        let settle = match ticket.consumer_kind {
                            ConsumerKind::Scanout => scanout_complete,
                            ConsumerKind::Copy => copy_complete,
                            _ => false,
                        };
                        if settle {
                            events.extend(self.complete_ticket(ticket_id));
                        }
                    }
                }
                BackendDecision::Presented(_) => {
                    self.begin_execution(connection, frame_id, actual_path);
                    // Non-flip evidence (TEST_ONLY, Worker completion, protocol
                    // acknowledgement) must never be reported as presented;
                    // isolate, never reuse.
                    events.extend(self.quarantine_frame(
                        connection,
                        frame_id,
                        DiscardReason::Rejected,
                    ));
                }
                BackendDecision::Uncertain(_) => {
                    self.begin_execution(connection, frame_id, actual_path);
                    // Unknown commit outcome blocks new submissions on this
                    // output generation until explicit reconciliation; its
                    // framebuffers and tickets stay retained.
                    self.system.quarantine_output(
                        output_id,
                        output_generation,
                        QuarantineReason::UnknownCommitOutcome,
                    );
                    self.system.seal_input();
                    events.extend(self.quarantine_frame(
                        connection,
                        frame_id,
                        DiscardReason::Rejected,
                    ));
                }
            }
            return HandleOutcome {
                out: events,
                close: false,
            };
        };
        self.request_error(connection, request_id, reason, detail)
    }

    fn submit_to_backend(
        &mut self,
        connection: u64,
        buffer_id: u64,
        frame: &BackendFrame,
    ) -> Option<BackendDecision> {
        // A managed render-worker product replaces the producer buffer's
        // storage for this frame only; the terminal consumes the product.
        let has_product = self
            .connections
            .get(&connection)
            .and_then(|conn| conn.render_products.get(&buffer_id))
            .is_some_and(|product| product.frame_id == frame.frame_id);
        if !has_product {
            let storage_buffer = self.connections.get(&connection)?.buffers.get(&buffer_id)?;
            let storage: Vec<BorrowedFd<'_>> =
                storage_buffer.fds.iter().map(|fd| fd.as_fd()).collect();
            return Some(
                self.backend
                    .lock()
                    .expect("backend lock")
                    .submit(frame, &storage),
            );
        }
        let product = self
            .connections
            .get_mut(&connection)?
            .render_products
            .remove(&buffer_id)?;
        let checksum = product.checksum;
        let fd = product.fd;
        self.last_consumed_product_checksum = Some(checksum);
        let storage: Vec<BorrowedFd<'_>> = vec![fd.as_fd()];
        Some(
            self.backend
                .lock()
                .expect("backend lock")
                .submit(frame, &storage),
        )
    }

    /// Register readers for a path the frame is about to take. The ledger
    /// ticket exists before the backend can read the source storage.
    fn add_frame_readers(
        &mut self,
        connection: u64,
        frame_id: u64,
        readers: &[ConsumerKind],
    ) -> Result<Vec<TicketId>, crate::ledger::LedgerError> {
        let Some(frame) = self
            .connections
            .get(&connection)
            .and_then(|conn| conn.frames.get(&frame_id))
            .cloned()
        else {
            return Err(crate::ledger::LedgerError::UnknownFrame);
        };
        let existing: Vec<ConsumerKind> = self
            .ledger
            .tickets_for_frame(frame.snapshot_id)
            .map(|tickets| tickets.iter().map(|ticket| ticket.consumer_kind).collect())
            .unwrap_or_default();
        let now = self.clock.mono_ns();
        register_path_readers(&mut self.ledger, frame.snapshot_id, &existing, readers, now)
    }

    fn output_full_composition_verified(&self, output_id: u64) -> bool {
        self.seat
            .outputs
            .iter()
            .any(|output| output.output_id == output_id && output.config.full_system_composition)
    }

    fn connection_buffer_width(&self, connection: u64, buffer_id: u64) -> Option<u32> {
        self.connections
            .get(&connection)
            .and_then(|conn| conn.buffers.get(&buffer_id))
            .map(|buffer| buffer.descriptor.width)
    }

    fn connection_buffer_height(&self, connection: u64, buffer_id: u64) -> Option<u32> {
        self.connections
            .get(&connection)
            .and_then(|conn| conn.buffers.get(&buffer_id))
            .map(|buffer| buffer.descriptor.height)
    }

    fn accept_frame(
        &mut self,
        connection: u64,
        request_id: u64,
        accept: FrameAccept,
    ) -> (Vec<WireMessage>, Vec<TicketId>) {
        let FrameAccept {
            submit,
            snapshot_id,
            domain,
            host_epoch,
            path,
            layout_generation,
            device_generation,
            trusted_layer_ids,
            renderer_generation,
            recovery_generation,
            width,
            height,
            host_binding,
        } = accept;
        let producer_id = self
            .connections
            .get(&connection)
            .and_then(|conn| conn.producer_id)
            .unwrap_or(0);
        if let Some(producer) = self.producers.get_mut(&producer_id) {
            producer.last_frame_id = submit.frame_id;
        }
        let Some(conn) = self.connections.get(&connection) else {
            return (Vec::new(), Vec::new());
        };
        let producer_generation = self
            .producers
            .get(&conn.producer_id.unwrap_or(0))
            .map(|_| producer_id as u32)
            .unwrap_or(0);
        let authorization_generation = self
            .producers
            .get(&conn.producer_id.unwrap_or(0))
            .and_then(|producer| self.domains.get(&producer.domain))
            .map(|domain| domain.authorization_generation)
            .unwrap_or(1);
        let meta = FrameMeta {
            frame_id: snapshot_id,
            snapshot_id,
            output_id: submit.output_id,
            output_generation: submit.output_generation,
            layout_generation,
            producer_generation,
            authorization_generation,
            device_generation,
            buffer_generation: submit.buffer_generation,
            trusted_layer_ids: trusted_layer_ids.clone(),
        };
        let now = self.clock.mono_ns();
        let Ok(tickets) = self.ledger.accept_frame(meta, path.readers(), now) else {
            return (Vec::new(), Vec::new());
        };
        let ticket_ids: Vec<TicketId> = tickets.iter().map(|ticket| ticket.ticket_id).collect();
        let scanout_ticket = tickets
            .iter()
            .find(|ticket| ticket.consumer_kind == ConsumerKind::Scanout)
            .map(|ticket| ticket.ticket_id)
            .or_else(|| ticket_ids.first().copied())
            .unwrap_or(0);
        let trace_id = self.system.next_trace_id();
        let accepted_trace = TraceEvent::new(now, trace_id, TraceName::FrameAccepted)
            .with_request(request_id, None)
            .with_frame(submit.frame_id, Some(snapshot_id))
            .with_output(
                submit.output_id,
                submit.output_generation,
                Some(submit.capability_generation),
            )
            .with_transition("snapshot_ready")
            .with_result(TraceResult::Accepted)
            .with_evidence(EvidenceKind::ProtocolAck);
        let _ = self.system.record_event(accepted_trace);
        let queued_trace = TraceEvent::new(now, trace_id, TraceName::FrameQueued)
            .with_request(request_id, None)
            .with_frame(submit.frame_id, Some(snapshot_id))
            .with_output(
                submit.output_id,
                submit.output_generation,
                Some(submit.capability_generation),
            )
            .with_transition("queued")
            .with_result(TraceResult::Accepted);
        let _ = self.system.record_event(queued_trace);
        let mut flow =
            PresentationFlow::new(submit.output_id, submit.output_generation, submit.frame_id);
        let _ = flow.advance(PresentationState::Authorized);
        let _ = flow.advance(PresentationState::SnapshotReady);
        let _ = flow.advance(PresentationState::Queued);
        let Some(conn) = self.connections.get_mut(&connection) else {
            return (Vec::new(), Vec::new());
        };
        if let Some(buffer) = conn.buffers.get_mut(&submit.buffer_id) {
            buffer.current_frame = Some(snapshot_id);
        }
        conn.frames.insert(
            submit.frame_id,
            FrameState {
                frame_id: submit.frame_id,
                snapshot_id,
                domain,
                host_epoch,
                output_id: submit.output_id,
                output_generation: submit.output_generation,
                layout_generation,
                device_generation,
                authorization_generation,
                buffer_id: submit.buffer_id,
                buffer_generation: submit.buffer_generation,
                request_id,
                ticket_id: scanout_ticket,
                trace_id,
                phase: FramePhase::Accepted,
                trusted_layer_ids,
                flow,
                renderer_generation,
                recovery_generation,
                content_revision: submit.content_revision,
                width,
                height,
                host_generation: host_binding.map_or([0u8; 16], |fact| fact.host_generation),
                launch_id: host_binding.map_or([0u8; 16], |fact| fact.launch_id),
                window: host_binding.map_or(0, |fact| fact.window),
                view: host_binding.map_or(0, |fact| fact.view),
                host_hit_revision: host_binding.map_or(0, |fact| fact.revision),
                content_digest: host_binding.map_or(0, |fact| fact.content_digest),
            },
        );
        conn.outstanding
            .insert(request_id, Pending::Submit(submit.frame_id));
        conn.queue.push_back(submit.frame_id);
        conn.event_id += 1;
        (
            vec![WireMessage {
                message: Message::Accepted(Accepted {
                    event_id: conn.event_id,
                    frame_id: submit.frame_id,
                    snapshot_id,
                    request_complete: false,
                }),
                request_id,
                generation: conn.generation,
            }],
            ticket_ids,
        )
    }

    /// Hand a ticketed frame to the backend: readers become in-flight and the
    /// per-frame presentation flow leaves the queue.
    fn begin_execution(&mut self, connection: u64, frame_id: u64, path: PresentationPath) {
        let Some(frame) = self
            .connections
            .get(&connection)
            .and_then(|conn| conn.frames.get(&frame_id))
            .cloned()
        else {
            return;
        };
        if self
            .ledger
            .start_execution(frame.snapshot_id, true)
            .is_err()
        {
            return;
        }
        if let Some(stored) = self
            .connections
            .get_mut(&connection)
            .and_then(|conn| conn.frames.get_mut(&frame_id))
        {
            stored.phase = FramePhase::Executing;
            let _ = stored.flow.advance(PresentationState::Executing);
            let _ = stored.flow.begin_path(path);
        }
        let event = TraceEvent::new(
            self.clock.mono_ns(),
            frame.trace_id,
            TraceName::FrameExecuting,
        )
        .with_request(frame.request_id, None)
        .with_frame(frame_id, Some(frame.snapshot_id))
        .with_output(frame.output_id, frame.output_generation, None)
        .with_transition(path.as_state().label())
        .with_result(TraceResult::Accepted);
        let _ = self.system.record_event(event);
    }

    fn emit_presented(
        &mut self,
        connection: u64,
        frame_id: u64,
        output_frame_id: u64,
        monotonic_time_ns: u64,
    ) -> WireMessage {
        let Some(conn) = self.connections.get_mut(&connection) else {
            return empty_wire();
        };
        let Some(frame) = conn.frames.get_mut(&frame_id) else {
            return empty_wire();
        };
        frame.phase = FramePhase::Presented;
        let event_id = {
            conn.event_id += 1;
            conn.event_id
        };
        let request_id = frame.request_id;
        let snapshot_id = frame.snapshot_id;
        let output_id = frame.output_id;
        let output_generation = frame.output_generation;
        conn.queue.retain(|queued| *queued != frame_id);
        WireMessage {
            message: Message::Presented(seatloom_protocol::Presented {
                event_id,
                frame_id,
                snapshot_id,
                output_id,
                output_generation,
                output_frame_id,
                monotonic_time_ns,
                request_complete: false,
            }),
            request_id,
            generation: conn.generation,
        }
    }

    fn route_facts(&self, connection: u64) -> crate::system::RouteFacts {
        let Some(conn) = self.connections.get(&connection) else {
            return crate::system::RouteFacts::none();
        };
        let Some(producer_id) = conn.producer_id else {
            return crate::system::RouteFacts::none();
        };
        let Some(producer) = self.producers.get(&producer_id) else {
            return crate::system::RouteFacts::none();
        };
        let authorization_generation = self
            .domains
            .get(&producer.domain)
            .map(|domain| domain.authorization_generation)
            .unwrap_or(0);
        crate::system::RouteFacts {
            domain: producer.domain,
            producer_id,
            authorization_generation,
        }
    }

    fn find_frame_by_snapshot(&self, snapshot: u64) -> Option<(u64, u64)> {
        for (connection, conn) in &self.connections {
            for frame in conn.frames.values() {
                if frame.snapshot_id == snapshot {
                    return Some((*connection, frame.frame_id));
                }
            }
        }
        None
    }

    /// Select the presentation path for this output generation and frame,
    /// then recheck the end-point write gate. Failures that mean trusted
    /// coverage or a verified path cannot be proven require isolating the
    /// affected output and sealing ordinary input.
    fn select_frame_path(
        &mut self,
        connection: u64,
        submit: &SubmitBuffer,
        width: u32,
        height: u32,
        acquire_ready: bool,
        host_binding: Option<HostWindowBinding>,
    ) -> FrameSelection {
        match self.evaluate_frame_path(
            connection,
            submit,
            width,
            height,
            acquire_ready,
            host_binding,
        ) {
            Ok(selected) => Ok(selected),
            Err((reason, detail, isolate)) => {
                if isolate {
                    self.isolate_output(submit.output_id, submit.output_generation);
                }
                Err((reason, detail, isolate))
            }
        }
    }

    fn evaluate_frame_path(
        &self,
        connection: u64,
        submit: &SubmitBuffer,
        width: u32,
        height: u32,
        acquire_ready: bool,
        host_binding: Option<HostWindowBinding>,
    ) -> FrameSelection {
        let Some(conn) = self.connections.get(&connection) else {
            return Err((Reason::Unavailable, "connection gone", false));
        };
        let Some(buffer) = conn.buffers.get(&submit.buffer_id) else {
            return Err((Reason::Unavailable, "buffer unavailable", false));
        };
        let Some(output) = self
            .seat
            .outputs
            .iter()
            .find(|output| output.output_id == submit.output_id)
        else {
            return Err((Reason::Unavailable, "output unavailable", false));
        };
        let caps = OutputCapabilities {
            output_id: output.output_id,
            output_generation: output.generation,
            capability_generation: output.capability_generation,
            layout_generation: self.seat.layout_generation,
            width: output.config.width,
            height: output.config.height,
            transform: output.config.transform,
            color_formats: !output.config.color_formats.is_empty(),
            sync_types: !output.config.sync_types.is_empty(),
            direct_scanout: output.config.direct_scanout,
            plane_composition: output.config.plane_composition,
            full_system_composition: output.config.full_system_composition,
        };
        let formats = OutputFormats {
            formats: &output.config.formats,
            sync_types: &output.config.sync_types,
            color_spaces: &output.config.color_spaces,
            transfer_functions: &output.config.transfer_functions,
        };
        let producer = conn
            .producer_id
            .and_then(|id| self.producers.get(&id).map(|producer| (id, producer)));
        let frame_domain = producer.map_or(0, |(_, producer)| producer.domain);
        let authorization_valid = conn.phase == Phase::Active
            && producer.is_some_and(|(id, producer)| {
                !producer.revoked
                    && self
                        .domains
                        .get(&producer.domain)
                        .is_some_and(|domain| domain.active_producer == Some(id))
            });
        let Some(color_space) = submit.color_space.clone() else {
            return Err((Reason::Unsupported, "frame color space missing", false));
        };
        let Some(transfer_function) = submit.transfer_function.clone() else {
            return Err((
                Reason::Unsupported,
                "frame transfer function missing",
                false,
            ));
        };
        let Some(transform) = submit.transform else {
            return Err((Reason::Unsupported, "frame transform missing", false));
        };
        let trusted = self.system.trusted_requirement(submit.output_id);
        let layer_ids = trusted.layer_ids.clone();
        let storage_scanout_importable = conn
            .render_products
            .get(&submit.buffer_id)
            .filter(|product| product.frame_id == submit.frame_id)
            .is_none_or(|product| product.scanout_importable);
        let candidate = FrameCandidate {
            frame_id: submit.frame_id,
            output_id: submit.output_id,
            output_generation: submit.output_generation,
            capability_generation: submit.capability_generation,
            layout_generation: self.seat.layout_generation,
            width,
            height,
            fourcc: buffer.descriptor.fourcc,
            modifier: buffer.descriptor.modifier,
            sync_type: buffer.descriptor.sync_type,
            damage: submit.damage.clone(),
            color_space,
            transfer_function,
            transform,
            authorization_valid,
            acquire_sync_ready: acquire_ready,
            storage_scanout_importable,
            trusted,
        };
        match select_path(&caps, formats, &candidate) {
            Ok(path) => {
                let recovery_generation = self.renderer_recovery_pending(frame_domain);
                let host_recovery_admission = recovery_generation.is_none()
                    && self.host_recovery_pending(frame_domain).is_some();
                let admission = match recovery_generation {
                    Some(expected) => self.system.admit_recovery_frame(
                        submit.output_id,
                        submit.output_generation,
                        path,
                        &crate::system::RecoveryFrameFacts {
                            expected_renderer_generation: expected,
                            frame_renderer_generation: producer
                                .map_or(0, |(_, producer)| producer.renderer_generation),
                            source_authorized: authorization_valid,
                            full_coverage: candidate.width == caps.width
                                && candidate.height == caps.height
                                && candidate.width > 0
                                && crate::presentation::damage_covers_full_frame(
                                    candidate.width,
                                    candidate.height,
                                    &candidate.damage,
                                ),
                        },
                    ),
                    None => {
                        if let Some(expected_host_generation) =
                            self.host_recovery_pending(frame_domain)
                        {
                            let full_coverage = candidate.width == caps.width
                                && candidate.height == caps.height
                                && candidate.width > 0
                                && crate::presentation::damage_covers_full_frame(
                                    candidate.width,
                                    candidate.height,
                                    &candidate.damage,
                                );
                            self.system.admit_host_recovery_frame(
                                submit.output_id,
                                submit.output_generation,
                                path,
                                &crate::system::HostRecoveryFrameFacts {
                                    expected_host_generation,
                                    frame_host_generation: host_binding
                                        .map(|fact| fact.host_generation)
                                        .unwrap_or([0u8; 16]),
                                    source_authorized: authorization_valid,
                                    full_coverage,
                                },
                            )
                        } else {
                            self.system.admit_frame(
                                submit.output_id,
                                submit.output_generation,
                                path,
                                frame_domain,
                            )
                        }
                    }
                };
                if let Err(err) = admission {
                    let detail = match err {
                        crate::write_gate::WriteGateError::OutputQuarantined => {
                            "output generation is quarantined"
                        }
                        crate::write_gate::WriteGateError::CandidateRevoked => {
                            "ordinary candidate gate is withdrawn"
                        }
                        crate::write_gate::WriteGateError::TrustedDirectScanout => {
                            "trusted UI requires composition"
                        }
                        crate::write_gate::WriteGateError::TrustedPlaneUnproven => {
                            "trusted plane composition unproven"
                        }
                        crate::write_gate::WriteGateError::TrustedCompositionUnproven => {
                            "trusted composition unproven"
                        }
                        crate::write_gate::WriteGateError::TrustedCoverageUnproven => {
                            "trusted coverage unproven"
                        }
                    };
                    // A frame that does not meet the C-R9 replacement-host
                    // admission is refused without quarantining the output;
                    // the replacement host's own full frame can still recover.
                    let isolate = !host_recovery_admission
                        && !matches!(err, crate::write_gate::WriteGateError::OutputQuarantined);
                    return Err((Reason::Unavailable, detail, isolate));
                }
                Ok((path, layer_ids, recovery_generation.unwrap_or(0)))
            }
            Err(failure) => Err((
                failure.reason(),
                failure.detail(),
                failure.requires_isolation(),
            )),
        }
    }

    fn isolate_output(&mut self, output_id: u64, output_generation: u32) {
        self.system.quarantine_output(
            output_id,
            output_generation,
            QuarantineReason::TrustedCoverageUnproven,
        );
        self.system.seal_input();
    }

    /// A confirmed flip means the previously presented frame on this output
    /// stopped scanning out. Settle its scanout reader only when it belongs to
    /// the same producer connection; other connections keep their ticket open
    /// rather than receiving an event on the wrong connection.
    fn settle_replaced_scanouts(
        &mut self,
        connection: u64,
        output_id: u64,
        current_frame_id: u64,
    ) -> Vec<WireMessage> {
        let Some(conn) = self.connections.get(&connection) else {
            return Vec::new();
        };
        let tickets: Vec<TicketId> = conn
            .frames
            .values()
            .filter(|frame| {
                frame.frame_id != current_frame_id
                    && frame.output_id == output_id
                    && frame.phase == FramePhase::Presented
            })
            .filter_map(|frame| {
                self.ledger
                    .ticket(frame.ticket_id)
                    .filter(|ticket| {
                        ticket.consumer_kind == ConsumerKind::Scanout
                            && ticket.status != TicketStatus::Released
                            && ticket.status != TicketStatus::Quarantined
                    })
                    .map(|_| frame.ticket_id)
            })
            .collect();
        let mut events = Vec::new();
        for ticket_id in tickets {
            events.extend(self.complete_ticket(ticket_id));
        }
        events
    }

    /// Record a confirmed flip and emit `PRESENTED`. Only hardware flip
    /// evidence for the current output generation can present a frame.
    fn record_flip(
        &mut self,
        connection: u64,
        frame_id: u64,
        output_frame_id: u64,
        monotonic_time_ns: u64,
        layer_ids: Vec<u64>,
        submission_sequence: u64,
    ) -> Vec<WireMessage> {
        let Some(frame) = self
            .connections
            .get(&connection)
            .and_then(|conn| conn.frames.get(&frame_id))
            .cloned()
        else {
            return Vec::new();
        };
        let current_generation = self
            .seat
            .outputs
            .iter()
            .find(|output| output.output_id == frame.output_id)
            .map(|output| output.generation)
            .unwrap_or(0);
        let generation_matches = current_generation == frame.output_generation;
        let layout_matches = frame.layout_generation == self.seat.layout_generation;
        let device_matches = frame.device_generation == self.system.device_generation();
        let trusted = self.system.trusted_requirement(frame.output_id);
        let facts = self.route_facts(connection);
        let current_host_epoch = self.current_host_epoch(frame.domain);
        let current_renderer_generation = self
            .renderer_generations
            .get(&facts.domain)
            .copied()
            .unwrap_or(0);
        let producer_renderer_generation = self
            .connections
            .get(&connection)
            .and_then(|conn| conn.producer_id)
            .and_then(|producer_id| self.producers.get(&producer_id))
            .map(|producer| producer.renderer_generation)
            .unwrap_or(0);
        // A frame accepted before a renderer replacement cannot be presented
        // by the new generation. Its late flip only settles the original
        // tickets through the normal ledger paths; it must not emit
        // PRESENTED or become current presentation evidence.
        let renderer_current = frame.renderer_generation != 0
            && frame.renderer_generation == producer_renderer_generation
            && current_renderer_generation == frame.renderer_generation;
        // A flip that omits the approved trusted layers, or a frame from an
        // old layout/device/output epoch, cannot prove coverage.
        if frame.phase != FramePhase::Executing
            || facts.domain != frame.domain
            || frame.host_epoch != current_host_epoch
            || !generation_matches
            || !layout_matches
            || !device_matches
            || !renderer_current
            || self
                .system
                .is_output_quarantined(frame.output_id, current_generation)
            || trusted.layer_ids != frame.trusted_layer_ids
        {
            return self.quarantine_frame(connection, frame_id, DiscardReason::Revoked);
        }
        let outcome = self.ledger.record_flip(
            frame.snapshot_id,
            HardwareFlipEvidence {
                output_frame_id,
                monotonic_time_ns,
                output_generation: frame.output_generation,
                layer_ids,
                submission_sequence,
            },
            current_generation,
        );
        match outcome {
            FlipOutcome::Confirmed => {
                if !trusted.layer_ids.is_empty() {
                    self.system.confirm_trusted_displayed(
                        frame.output_id,
                        frame.output_generation,
                        &frame.trusted_layer_ids,
                    );
                }
                if let Some(flow) = self
                    .connections
                    .get_mut(&connection)
                    .and_then(|conn| conn.frames.get_mut(&frame_id))
                    .map(|frame| &mut frame.flow)
                {
                    let _ = flow.advance(PresentationState::FlipConfirmed);
                }
                let event = TraceEvent::new(
                    self.clock.mono_ns(),
                    frame.trace_id,
                    TraceName::FramePresented,
                )
                .with_request(frame.request_id, None)
                .with_frame(frame.frame_id, Some(frame.snapshot_id))
                .with_output(frame.output_id, frame.output_generation, None)
                .with_transition("flip_confirmed")
                .with_result(TraceResult::Presented)
                .with_evidence(EvidenceKind::HardwareFlip);
                let _ = self.system.record_event(event);
                if self.system.state() == crate::lifecycle::SeatState::Preparing {
                    let (authorization_matches, producer_active) = self
                        .connections
                        .get(&connection)
                        .and_then(|conn| conn.producer_id)
                        .and_then(|producer_id| {
                            self.producers
                                .get(&producer_id)
                                .map(|producer| (producer_id, producer))
                        })
                        .map(|(producer_id, producer)| {
                            let domain = self.domains.get(&producer.domain);
                            (
                                domain.is_some_and(|domain| {
                                    domain.authorization_generation
                                        == frame.authorization_generation
                                }),
                                !producer.revoked
                                    && domain.is_some_and(|domain| {
                                        domain.active_producer == Some(producer_id)
                                    }),
                            )
                        })
                        .unwrap_or((false, false));
                    let proof = crate::lifecycle::FirstFrameProof::current(
                        true,
                        generation_matches,
                        layout_matches,
                        authorization_matches,
                        producer_active,
                    );
                    self.system.first_frame_presented(proof, facts);
                    if self.system.state() == crate::lifecycle::SeatState::Desktop {
                        if let Some(domain) = self.system().lifecycle().authorized_domain() {
                            self.authorization_deadlines.remove(&domain);
                        }
                    }
                }
                self.presentation_sequence = self.presentation_sequence.saturating_add(1);
                self.scanout_owners.insert(
                    frame.output_id,
                    ScanoutOwner {
                        domain: facts.domain,
                        frame_id,
                        snapshot_id: frame.snapshot_id,
                        output_generation: frame.output_generation,
                        presentation_sequence: self.presentation_sequence,
                    },
                );
                // The receipt names the renderer generation that was in
                // force when this frame was accepted, never the ledger's
                // current value.
                let renderer_generation = frame.renderer_generation;
                if frame.recovery_generation != 0
                    && frame.recovery_generation == renderer_generation
                    && self.renderer_recovery_pending(facts.domain)
                        == Some(frame.recovery_generation)
                {
                    self.recovery_presented
                        .insert(facts.domain, frame.recovery_generation);
                }
                let renderer_recovery_pending = self.renderer_recovery_pending(facts.domain);
                let current_renderer_generation = self.renderer_generation_for(facts.domain);
                if let Some(recovery) = self.host_recovery.get_mut(&facts.domain) {
                    if recovery.host_generation != [0u8; 16]
                        && frame.host_generation == recovery.host_generation
                        && frame.renderer_generation == current_renderer_generation
                        && frame.host_hit_revision != 0
                        && renderer_recovery_pending.is_none()
                    {
                        recovery.proven = true;
                    }
                }
                let receipt = EnginePresentationReceipt {
                    domain: facts.domain,
                    producer_id: facts.producer_id,
                    authorization_generation: facts.authorization_generation,
                    renderer_generation,
                    presentation_sequence: self.presentation_sequence,
                    frame_id,
                    output_id: frame.output_id,
                    output_generation: frame.output_generation,
                    layout_generation: frame.layout_generation,
                    presented_at_ns: monotonic_time_ns,
                    route_generation: self.system.route_generation(),
                    first_frame_proven: self.system.first_frame_proven(),
                    content_revision: frame.content_revision,
                    width: frame.width,
                    height: frame.height,
                    content_digest: frame.content_digest,
                    host_generation: frame.host_generation,
                    launch_id: frame.launch_id,
                    window: frame.window,
                    view: frame.view,
                    host_hit_revision: frame.host_hit_revision,
                };
                if receipt.launch_id != [0u8; 16] {
                    let pending = self.pending_presentations.entry(facts.domain).or_default();
                    pending.retain(|stored| stored.launch_id != receipt.launch_id);
                    pending.push(receipt);
                }
                self.last_presentation.insert(facts.domain, receipt);
                let mut events = vec![self.emit_presented(
                    connection,
                    frame_id,
                    output_frame_id,
                    monotonic_time_ns,
                )];
                events.extend(self.settle_replaced_scanouts(connection, frame.output_id, frame_id));
                events
            }
            FlipOutcome::Duplicate => Vec::new(),
            FlipOutcome::Rejected(_) => {
                self.quarantine_frame(connection, frame_id, DiscardReason::Rejected)
            }
        }
    }

    /// Isolate a frame whose storage a backend may already be reading. Its
    /// in-flight tickets are never released and no reusable event is sent.
    fn quarantine_frame(
        &mut self,
        connection: u64,
        frame_id: u64,
        reason: DiscardReason,
    ) -> Vec<WireMessage> {
        let Some(frame) = self
            .connections
            .get(&connection)
            .and_then(|conn| conn.frames.get(&frame_id))
            .cloned()
        else {
            return Vec::new();
        };
        if frame.phase == FramePhase::Presented
            || self
                .ledger
                .frame(frame.snapshot_id)
                .is_some_and(|ledger| ledger.isolated)
        {
            return Vec::new();
        }
        self.ledger.quarantine_frame(frame.snapshot_id);
        if let Some(flow) = self
            .connections
            .get_mut(&connection)
            .and_then(|conn| conn.frames.get_mut(&frame_id))
            .map(|frame| &mut frame.flow)
        {
            let _ = flow.revoke();
        }
        let trace = TraceEvent::new(
            self.clock.mono_ns(),
            frame.trace_id,
            TraceName::FrameDiscarded,
        )
        .with_request(frame.request_id, None)
        .with_frame(frame.frame_id, Some(frame.snapshot_id))
        .with_output(frame.output_id, frame.output_generation, None)
        .with_transition("revoking")
        .with_result(TraceResult::Quarantined)
        .with_evidence(EvidenceKind::Quarantined);
        let _ = self.system.record_event(trace);
        let Some(conn) = self.connections.get_mut(&connection) else {
            return Vec::new();
        };
        conn.queue.retain(|queued| *queued != frame_id);
        conn.event_id += 1;
        vec![WireMessage {
            message: Message::Discarded(Discarded {
                event_id: conn.event_id,
                frame_id,
                snapshot_id: frame.snapshot_id,
                reason,
                request_complete: false,
            }),
            request_id: frame.request_id,
            generation: conn.generation,
        }]
    }

    /// Discard a frame that has not started executing, releasing its
    /// unstarted readers and completing the request only when all readers
    /// are released.
    fn discard_frame(
        &mut self,
        connection: u64,
        frame_id: u64,
        reason: DiscardReason,
        backend_reason: Option<Reason>,
    ) -> Vec<WireMessage> {
        let Some(frame) = self
            .connections
            .get(&connection)
            .and_then(|conn| conn.frames.get(&frame_id))
            .cloned()
        else {
            return Vec::new();
        };
        let outcome = self.ledger.discard_unstarted(frame.snapshot_id, reason);
        let DiscardOutcome::Discarded {
            all_readers_released,
            ..
        } = outcome
        else {
            return Vec::new();
        };
        if all_readers_released {
            self.note_snapshot_settled(frame.snapshot_id);
        }
        let trace = TraceEvent::new(
            self.clock.mono_ns(),
            frame.trace_id,
            TraceName::FrameDiscarded,
        )
        .with_request(frame.request_id, None)
        .with_frame(frame.frame_id, Some(frame.snapshot_id))
        .with_output(frame.output_id, frame.output_generation, None)
        .with_transition("revoking")
        .with_result(TraceResult::Discarded);
        let trace = match backend_reason {
            Some(reason) => trace.with_reason(reason),
            None => trace,
        };
        let _ = self.system.record_event(trace);
        let mut events = Vec::new();
        if let Some(conn) = self.connections.get_mut(&connection) {
            conn.event_id += 1;
            events.push(WireMessage {
                message: Message::Discarded(Discarded {
                    event_id: conn.event_id,
                    frame_id,
                    snapshot_id: frame.snapshot_id,
                    reason,
                    request_complete: false,
                }),
                request_id: frame.request_id,
                generation: conn.generation,
            });
            conn.queue.retain(|queued| *queued != frame_id);
            conn.frames.remove(&frame_id);
            if let Some(buffer) = conn.buffers.get_mut(&frame.buffer_id) {
                buffer.current_frame = None;
            }
            if all_readers_released {
                conn.event_id += 1;
                events.push(WireMessage {
                    message: Message::BufferReusable(BufferReusable {
                        event_id: conn.event_id,
                        frame_id,
                        snapshot_id: frame.snapshot_id,
                        buffer_id: frame.buffer_id,
                        buffer_generation: frame.buffer_generation,
                        ticket_id: frame.ticket_id,
                        reason: seatloom_protocol::ReuseReason::AllReadersReleased,
                        request_complete: true,
                    }),
                    request_id: frame.request_id,
                    generation: conn.generation,
                });
                conn.outstanding.remove(&frame.request_id);
            }
        }
        self.ledger.remove_frame(frame.snapshot_id);
        events
    }

    fn validate_damage(
        &self,
        submit: &SubmitBuffer,
        descriptor: &BufferDescriptor,
    ) -> Result<(), Reason> {
        if submit.damage.is_empty() || submit.damage.len() > self.cfg.max_damage_rects {
            return Err(Reason::ResyncRequired);
        }
        let area = (descriptor.width as u64) * (descriptor.height as u64);
        let mut total = 0u64;
        for rect in &submit.damage {
            if rect.x < 0 || rect.y < 0 || rect.width <= 0 || rect.height <= 0 {
                return Err(Reason::Invalid);
            }
            if rect.x as u64 + rect.width as u64 > descriptor.width as u64
                || rect.y as u64 + rect.height as u64 > descriptor.height as u64
            {
                return Err(Reason::Invalid);
            }
            total += rect.width as u64 * rect.height as u64;
        }
        for (index, a) in submit.damage.iter().enumerate() {
            for b in submit.damage.iter().skip(index + 1) {
                if overlaps(a, b) {
                    return Err(Reason::Invalid);
                }
            }
        }
        if total != area {
            return Err(Reason::ResyncRequired);
        }
        Ok(())
    }

    fn connection_phase(&self, connection: u64) -> Phase {
        self.connections
            .get(&connection)
            .map(|conn| conn.phase)
            .unwrap_or(Phase::Revoked)
    }

    pub fn connection_generation(&self, connection: u64) -> u32 {
        self.connections
            .get(&connection)
            .map(|conn| conn.generation)
            .unwrap_or(0)
    }

    fn connection_peer(&self, connection: u64) -> PeerIdentity {
        self.connections
            .get(&connection)
            .map(|conn| conn.peer)
            .unwrap_or(PeerIdentity {
                pid: 0,
                uid: 0,
                gid: 0,
                start_time: None,
            })
    }

    fn connection_has_buffer_capability(&self, connection: u64) -> bool {
        self.connections
            .get(&connection)
            .and_then(|conn| conn.negotiated.as_ref())
            .is_some_and(|negotiated| {
                negotiated
                    .capabilities
                    .iter()
                    .any(|capability| capability == SERVER_CAPABILITY)
            })
    }

    pub fn connection_input_capability(&self, connection: u64) -> bool {
        self.connections
            .get(&connection)
            .and_then(|conn| conn.negotiated.as_ref())
            .is_some_and(|negotiated| {
                negotiated
                    .capabilities
                    .iter()
                    .any(|capability| capability == INPUT_CAPABILITY)
            })
    }

    fn connection_producer(&self, connection: u64) -> Option<&ProducerState> {
        let producer_id = self
            .connections
            .get(&connection)
            .and_then(|conn| conn.producer_id)?;
        self.producers.get(&producer_id)
    }

    fn wire(&self, connection: u64, request_id: u64, message: Message) -> WireMessage {
        WireMessage {
            message,
            request_id,
            generation: self.connection_generation(connection),
        }
    }

    fn error_message(
        &self,
        connection: u64,
        request_id: u64,
        reason: Reason,
        detail: impl Into<String>,
        request_complete: bool,
    ) -> WireMessage {
        WireMessage {
            message: Message::Error(ProtocolError {
                reason,
                detail: Some(detail.into()),
                request_complete,
            }),
            request_id,
            generation: self.connection_generation(connection),
        }
    }

    fn conn_error(
        &mut self,
        connection: u64,
        reason: Reason,
        detail: impl Into<String>,
    ) -> HandleOutcome {
        HandleOutcome {
            out: vec![self.error_message(connection, 0, reason, detail, false)],
            close: true,
        }
    }

    /// Every rejection of an activation that carries no proof of validity
    /// returns the same reason, detail and closure, so no rejection path can
    /// reveal whether a credential was ever valid.
    fn unavailable_credential(&mut self, connection: u64) -> HandleOutcome {
        self.conn_error(connection, Reason::Unavailable, "credential unavailable")
    }

    fn request_error(
        &mut self,
        connection: u64,
        request_id: u64,
        reason: Reason,
        detail: impl Into<String>,
    ) -> HandleOutcome {
        HandleOutcome {
            out: vec![self.error_message(connection, request_id, reason, detail, true)],
            close: false,
        }
    }
}

/// A message received on a producer socket, including descriptors passed in
/// the same record.
#[derive(Debug)]
pub struct Inbound {
    pub message: Message,
    pub request_id: u64,
    pub generation: u32,
    pub fds: Vec<OwnedFd>,
}

/// The replies produced by one message and whether the socket must close.
#[derive(Debug)]
pub struct HandleOutcome {
    pub out: Vec<WireMessage>,
    pub close: bool,
}

fn empty_wire() -> WireMessage {
    WireMessage {
        message: Message::Error(ProtocolError {
            reason: Reason::Unavailable,
            detail: Some("connection gone".to_string()),
            request_complete: true,
        }),
        request_id: 0,
        generation: 0,
    }
}

/// Overlap check for two rectangles; a shared border is not overlapping.
fn overlaps(a: &Rect, b: &Rect) -> bool {
    let Rect {
        x: ax,
        y: ay,
        width: aw,
        height: ah,
    } = *a;
    let Rect {
        x: bx,
        y: by,
        width: bw,
        height: bh,
    } = *b;
    ax < bx + bw && bx < ax + aw && ay < by + bh && by < ay + ah
}

/// Poll a fence descriptor for readiness without waiting. Stage 0 treats the
/// descriptor as the protocol-level acquire fence.
fn buffer_has_open_tickets(conn: &Connection, ledger: &TicketLedger, buffer_id: u64) -> bool {
    let Some(buffer) = conn.buffers.get(&buffer_id) else {
        return false;
    };
    let Some(snapshot) = buffer.current_frame else {
        return false;
    };
    ledger.tickets_for_frame(snapshot).is_some_and(|tickets| {
        tickets
            .iter()
            .any(|ticket| ticket.status != TicketStatus::Released)
    })
}

fn fence_is_ready(fd: BorrowedFd<'_>) -> bool {
    seatloom_protocol::fence::is_readable(std::os::fd::AsRawFd::as_raw_fd(&fd))
}

fn fnv1a(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf29ce484222325u64;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::HeadlessBackend;
    use crate::credential::CredentialSigner;
    use crate::lifecycle::{FirstFrameProof, TransitionProof};
    use crate::model::{
        EngineConfig, LoginGrant, ManualClock, OutputConfig, SeatConfig, StaticProcessVerifier,
    };
    use crate::system::RouteFacts;
    use seatloom_protocol::VersionRange;
    use std::sync::Arc;

    fn engine() -> Engine {
        Engine::new(
            EngineConfig::new(SeatConfig {
                seat_id: 1,
                outputs: vec![OutputConfig::standard("primary", 640, 480)],
            }),
            Arc::new(ManualClock::new(1)),
            Arc::new(StaticProcessVerifier::new()),
            CredentialSigner::new([9u8; 32], 1),
            Box::new(HeadlessBackend::new(Arc::new(ManualClock::new(1)))),
        )
        .expect("engine")
    }

    #[test]
    fn device_input_uses_the_active_domain_authorization_generation() {
        let mut engine = engine();
        for domain in [1u64, 2u64] {
            engine
                .grant_login(LoginGrant {
                    login_instance: domain,
                    login_generation: 1,
                    domain,
                    seat: 1,
                    uid: 1000,
                    authorized_outputs: None,
                })
                .expect("grant");
        }
        engine
            .domains
            .get_mut(&1)
            .expect("domain 1")
            .active_producer = Some(70);
        // Another active Domain with a newer authorization epoch must not
        // override the Domain on the current route.
        {
            let domain2 = engine.domains.get_mut(&2).expect("domain 2");
            domain2.active_producer = Some(71);
            domain2.authorization_generation = 9;
        }
        engine.system_mut().bind_device(77, 1);
        engine.system_mut().producer_activated(true);
        engine.system_mut().first_frame_presented(
            FirstFrameProof::current(true, true, true, true, true),
            RouteFacts {
                domain: 1,
                producer_id: 70,
                authorization_generation: 1,
            },
        );
        match engine.route_device_event(
            1,
            &DeviceEvent::Input {
                device_id: 77,
                kind: InputKind::Keyboard,
                payload: None,
            },
        ) {
            Some(RouteDecision::Routed(RouteTarget::DomainProducer {
                authorization_generation,
                ..
            })) => assert_eq!(authorization_generation, 1),
            other => panic!("expected active domain route, got {other:?}"),
        }
        assert_eq!(engine.take_device_input_deliveries().len(), 1);
    }

    fn desktop_engine_with_two_domains() -> Engine {
        let mut engine = engine();
        for domain in [1u64, 2u64] {
            engine
                .grant_login(LoginGrant {
                    login_instance: domain,
                    login_generation: 1,
                    domain,
                    seat: 1,
                    uid: 1000,
                    authorized_outputs: None,
                })
                .expect("grant");
            engine
                .domains
                .get_mut(&domain)
                .expect("domain")
                .active_producer = Some(70 + domain);
            engine.producers.insert(
                70 + domain,
                ProducerState {
                    domain,
                    connection: domain,
                    revoked: false,
                    last_frame_id: 0,
                    renderer_generation: 1,
                },
            );
        }
        engine.system_mut().producer_activated(true);
        engine.system_mut().first_frame_presented(
            FirstFrameProof::current(true, true, true, true, true),
            RouteFacts {
                domain: 1,
                producer_id: 71,
                authorization_generation: 1,
            },
        );
        assert_eq!(
            engine.system().state(),
            crate::lifecycle::SeatState::Desktop
        );
        engine
    }

    #[test]
    fn renderer_loss_seals_only_its_domain_and_candidate_gate_is_separate() {
        let mut engine = desktop_engine_with_two_domains();
        assert_eq!(engine.system().active_route_producer(), Some((1, 71)));
        assert!(engine.system().candidate_rights_open(1));
        assert!(engine.system().candidate_rights_open(2));
        engine.renderer_lost(1, 2);
        assert!(!engine.system().candidate_rights_open(1));
        assert!(engine.system().candidate_rights_open(2));
        assert_eq!(engine.system().active_route_producer(), None);
        assert!(!engine.input_gate(1).ordinary_input_open);
        assert_eq!(engine.renderer_recovery_pending(1), Some(2));
        // The candidate gate is enforced before the trusted-layer gate.
        assert_eq!(
            engine.system().admit_frame(
                1,
                1,
                crate::presentation::PresentationPath::FullSystemComposition,
                1,
            ),
            Err(crate::write_gate::WriteGateError::CandidateRevoked)
        );
        // The protected recovery entry stays open only while recovery is
        // pending, so a replacement renderer can deliver its full frame. The
        // admission itself rejects a frame that does not carry the current
        // replacement generation or full coverage.
        let current = crate::system::RecoveryFrameFacts {
            expected_renderer_generation: 2,
            frame_renderer_generation: 2,
            source_authorized: true,
            full_coverage: true,
        };
        assert_eq!(
            engine.system().admit_recovery_frame(
                1,
                1,
                crate::presentation::PresentationPath::FullSystemComposition,
                &current,
            ),
            Ok(())
        );
        let old_source = crate::system::RecoveryFrameFacts {
            frame_renderer_generation: 1,
            ..current
        };
        assert_eq!(
            engine.system().admit_recovery_frame(
                1,
                1,
                crate::presentation::PresentationPath::FullSystemComposition,
                &old_source,
            ),
            Err(crate::write_gate::WriteGateError::CandidateRevoked)
        );
        let partial = crate::system::RecoveryFrameFacts {
            full_coverage: false,
            ..current
        };
        assert_eq!(
            engine.system().admit_recovery_frame(
                1,
                1,
                crate::presentation::PresentationPath::FullSystemComposition,
                &partial,
            ),
            Err(crate::write_gate::WriteGateError::CandidateRevoked)
        );
    }

    #[test]
    fn renderer_recovery_reopens_only_a_current_full_frame_in_desktop_state() {
        let mut engine = desktop_engine_with_two_domains();
        engine.renderer_lost(1, 2);
        assert!(!engine.can_reopen_after_renderer_recovery(1, 1, 3, 3));
        assert!(!engine.can_reopen_after_renderer_recovery(1, 2, 3, 4));
        assert!(!engine.can_reopen_after_renderer_recovery(1, 2, 0, 0));
        // A recovery request alone does not reopen the gate: a current full
        // frame must actually have been presented first.
        assert!(!engine.reopen_after_renderer_recovery(1, 2, 3, 3));
        assert!(!engine.system().candidate_rights_open(1));
        assert_eq!(engine.renderer_recovery_pending(1), Some(2));

        engine.renderer_lost(1, 3);
        engine
            .system_mut()
            .lock(TransitionProof::complete(true, true));
        assert_eq!(engine.system().state(), crate::lifecycle::SeatState::Locked);
        assert!(!engine.can_reopen_after_renderer_recovery(1, 3, 3, 3));
        assert!(!engine.reopen_after_renderer_recovery(1, 3, 3, 3));
        assert!(!engine.system().candidate_rights_open(1));
        assert_eq!(engine.renderer_recovery_pending(1), Some(3));
    }

    #[test]
    fn fallback_reader_registration_rejects_closed_frame_before_reading() {
        let meta = FrameMeta {
            frame_id: 1,
            snapshot_id: 1,
            output_id: 1,
            output_generation: 1,
            layout_generation: 1,
            producer_generation: 1,
            authorization_generation: 1,
            device_generation: 1,
            buffer_generation: 1,
            trusted_layer_ids: Vec::new(),
        };
        let mut open = TicketLedger::new();
        open.accept_frame(meta.clone(), &[ConsumerKind::Scanout], 10)
            .expect("accept");
        let added = register_path_readers(
            &mut open,
            1,
            &[ConsumerKind::Scanout],
            &[ConsumerKind::Copy, ConsumerKind::Scanout],
            11,
        )
        .expect("register copy reader");
        assert_eq!(added.len(), 1);
        assert_eq!(
            open.ticket(added[0]).expect("ticket").consumer_kind,
            ConsumerKind::Copy
        );

        let mut closed = TicketLedger::new();
        closed
            .accept_frame(meta, &[ConsumerKind::Scanout], 10)
            .expect("accept");
        assert!(matches!(
            closed.discard_unstarted(1, DiscardReason::Superseded),
            DiscardOutcome::Discarded { .. }
        ));
        assert!(register_path_readers(
            &mut closed,
            1,
            &[ConsumerKind::Scanout],
            &[ConsumerKind::Copy, ConsumerKind::Scanout],
            11,
        )
        .is_err());
        assert_eq!(closed.tickets_for_frame(1).expect("tickets").len(), 1);
    }

    #[test]
    fn credential_for_another_process_cannot_activate_the_peer() {
        let verifier = Arc::new(StaticProcessVerifier::new());
        verifier.add(100, 555, 1000);
        verifier.add(200, 666, 1000);
        let mut engine = Engine::new(
            EngineConfig::new(SeatConfig {
                seat_id: 1,
                outputs: vec![OutputConfig::standard("primary", 640, 480)],
            }),
            Arc::new(ManualClock::new(1)),
            verifier,
            CredentialSigner::new([9u8; 32], 1),
            Box::new(HeadlessBackend::new(Arc::new(ManualClock::new(1)))),
        )
        .expect("engine");
        engine
            .grant_login(LoginGrant {
                login_instance: 1,
                login_generation: 1,
                domain: 1,
                seat: 1,
                uid: 1000,
                authorized_outputs: None,
            })
            .expect("grant");
        let peer = |pid| PeerIdentity {
            pid,
            uid: 1000,
            gid: 1000,
            start_time: Some(if pid == 100 { 555 } else { 666 }),
        };
        let hello = Message::Hello(Hello {
            versions: vec![VersionRange {
                major: 1,
                minor_min: 0,
                minor_max: 2,
            }],
            required: vec!["buffer.v1".to_string()],
            optional: Vec::new(),
        });
        let first = engine.open_connection(peer(100));
        let welcome = engine.handle(
            first,
            Inbound {
                message: hello.clone(),
                request_id: 1,
                generation: 0,
                fds: Vec::new(),
            },
        );
        assert!(matches!(welcome.out[0].message, Message::Welcome(_)));
        let wrong = engine
            .issue_credential(IssueRequest {
                login_instance: 1,
                login_generation: 1,
                process_pid: 200,
                process_start_time: 666,
                role: 1,
                purpose: 1,
                domain: 1,
                seat: 1,
            })
            .expect("credential for another process");
        let rejected = engine.handle(
            first,
            Inbound {
                message: Message::ActivateProducer(ActivateProducer { credential: wrong }),
                request_id: 2,
                generation: 0,
                fds: Vec::new(),
            },
        );
        assert!(rejected.close, "another credential must be refused");
        assert!(matches!(rejected.out[0].message, Message::Error(_)));

        let second = engine.open_connection(peer(100));
        let welcome = engine.handle(
            second,
            Inbound {
                message: hello,
                request_id: 1,
                generation: 0,
                fds: Vec::new(),
            },
        );
        assert!(matches!(welcome.out[0].message, Message::Welcome(_)));
        let right = engine
            .issue_credential(IssueRequest {
                login_instance: 1,
                login_generation: 1,
                process_pid: 100,
                process_start_time: 555,
                role: 1,
                purpose: 1,
                domain: 1,
                seat: 1,
            })
            .expect("credential for the peer");
        let accepted = engine.handle(
            second,
            Inbound {
                message: Message::ActivateProducer(ActivateProducer { credential: right }),
                request_id: 2,
                generation: 0,
                fds: Vec::new(),
            },
        );
        assert!(!accepted.close);
        assert!(matches!(
            accepted.out[0].message,
            Message::ProducerActive(_)
        ));
    }

    fn removal_engine(clock: Arc<ManualClock>) -> Engine {
        Engine::new(
            EngineConfig::new(SeatConfig {
                seat_id: 1,
                outputs: vec![OutputConfig::standard("primary", 640, 480)],
            }),
            clock.clone(),
            Arc::new(StaticProcessVerifier::new()),
            CredentialSigner::new([9u8; 32], 1),
            Box::new(HeadlessBackend::new(clock)),
        )
        .expect("engine")
    }

    fn frame_meta() -> FrameMeta {
        FrameMeta {
            frame_id: 1,
            snapshot_id: 1,
            output_id: 1,
            output_generation: 1,
            layout_generation: 1,
            producer_generation: 1,
            authorization_generation: 1,
            device_generation: 1,
            buffer_generation: 1,
            trusted_layer_ids: Vec::new(),
        }
    }

    #[test]
    fn removal_seals_and_revokes_immediately_while_old_tickets_settle_once() {
        let clock = Arc::new(ManualClock::new(1));
        let mut engine = removal_engine(clock.clone());
        for domain in [1u64, 2u64] {
            engine
                .grant_login(LoginGrant {
                    login_instance: domain,
                    login_generation: 1,
                    domain,
                    seat: 1,
                    uid: 1000,
                    authorized_outputs: None,
                })
                .expect("grant");
            engine
                .domains
                .get_mut(&domain)
                .expect("domain")
                .active_producer = Some(70 + domain);
        }
        let tickets = engine
            .ledger
            .accept_frame(
                frame_meta(),
                &[ConsumerKind::Scanout, ConsumerKind::Copy],
                10,
            )
            .expect("tickets");

        let outcome = engine.remove_seat(RemovalSource::DeviceAuthority, Some(7));
        assert_eq!(outcome.acceptance, RemovalAcceptance::Accepted);
        assert_eq!(outcome.record.phase, RemovalPhase::Retiring);
        assert_eq!(
            engine.system().state(),
            crate::lifecycle::SeatState::Retiring
        );
        assert!(engine.effects_sealed());
        assert_eq!(
            engine.system().lifecycle().removal_phase(),
            Some(RemovalPhase::Retiring)
        );
        for domain in [1u64, 2u64] {
            let domain = engine.domains.get(&domain).expect("domain");
            assert_eq!(domain.authorization_generation, 2);
            assert!(domain.active_producer.is_none());
        }
        assert_eq!(
            engine
                .ledger
                .ticket(tickets[0].ticket_id)
                .expect("ticket")
                .status,
            TicketStatus::Open
        );

        // A repeat notification for the same discovery instance reuses the
        // record without a second revocation or state transition.
        let duplicate = engine.remove_seat(RemovalSource::DeviceAuthority, Some(7));
        assert_eq!(duplicate.acceptance, RemovalAcceptance::Duplicate);
        assert!(duplicate.deliveries.is_empty());
        assert_eq!(
            engine.removal_record().expect("record").phase,
            RemovalPhase::Retiring
        );
        // A late notification from a stale discovery instance only links the
        // old record and never starts a second removal.
        assert_eq!(
            engine
                .remove_seat(RemovalSource::DeviceAuthority, Some(8))
                .acceptance,
            RemovalAcceptance::Stale
        );

        assert!(engine.complete_ticket(tickets[0].ticket_id).is_empty());
        let settled_at = engine
            .ledger
            .ticket(tickets[0].ticket_id)
            .expect("ticket")
            .settled_at_ns;
        assert!(engine.complete_ticket(tickets[0].ticket_id).is_empty());
        assert_eq!(
            engine
                .ledger
                .ticket(tickets[0].ticket_id)
                .expect("ticket")
                .settled_at_ns,
            settled_at
        );
        assert_eq!(
            engine
                .ledger
                .ticket(tickets[0].ticket_id)
                .expect("ticket")
                .status,
            TicketStatus::Released
        );
        assert!(engine.complete_ticket(tickets[1].ticket_id).is_empty());
        assert!(engine.trace_json().contains("seat_removed"));
    }

    #[test]
    fn removal_budget_quarantines_at_five_hundred_ms_and_keeps_retiring_with_safety_proof() {
        let clock = Arc::new(ManualClock::new(1));
        let mut engine = removal_engine(clock.clone());
        engine.remove_seat(RemovalSource::DeviceAuthority, Some(1));
        assert_eq!(
            engine.removal_record().expect("record").deadline_ns,
            REMOVAL_SAFETY_BUDGET_NS
        );

        clock.advance(REMOVAL_SAFETY_BUDGET_NS - 1);
        assert_eq!(engine.poll_removal(), None);
        assert_eq!(
            engine.system().state(),
            crate::lifecycle::SeatState::Retiring
        );

        clock.advance(1);
        assert_eq!(engine.poll_removal(), Some(RemovalPhase::Quarantined));
        assert_eq!(
            engine.system().state(),
            crate::lifecycle::SeatState::Quarantined
        );
        assert_eq!(
            engine.removal_record().expect("record").phase,
            RemovalPhase::Quarantined
        );
    }

    #[test]
    fn removal_keeps_retiring_past_budget_with_safe_surface_and_quarantines_on_failure() {
        let clock = Arc::new(ManualClock::new(1));
        let mut engine = removal_engine(clock.clone());
        engine.remove_seat(RemovalSource::LogicalDeletion, None);
        let proof = RemovalClosureProof {
            safe_replacement: true,
            ..Default::default()
        };
        assert_eq!(
            engine.submit_removal_proof(1, proof, false),
            RemovalProgress::Pending(RemovalPhase::Retiring)
        );
        clock.advance(2 * REMOVAL_SAFETY_BUDGET_NS);
        assert_eq!(engine.poll_removal(), None);
        assert_eq!(
            engine.system().state(),
            crate::lifecycle::SeatState::Retiring
        );

        assert_eq!(
            engine.submit_removal_proof(1, RemovalClosureProof::default(), true),
            RemovalProgress::Pending(RemovalPhase::Quarantined)
        );
        assert_eq!(
            engine.system().state(),
            crate::lifecycle::SeatState::Quarantined
        );
        assert_eq!(
            engine.removal_record().expect("record").phase,
            RemovalPhase::Quarantined
        );
    }

    #[test]
    fn removal_reclaims_only_after_every_obligation_and_open_ticket_end() {
        let clock = Arc::new(ManualClock::new(1));
        let mut engine = removal_engine(clock.clone());
        let tickets = engine
            .ledger
            .accept_frame(frame_meta(), &[ConsumerKind::Scanout], 10)
            .expect("tickets");
        engine.remove_seat(RemovalSource::DeviceAuthority, Some(3));

        let mut proof = RemovalClosureProof::complete();
        proof.read_tickets_isolated = false;
        assert_eq!(
            engine.submit_removal_proof(1, proof, false),
            RemovalProgress::Pending(RemovalPhase::Retiring)
        );
        assert_eq!(
            engine.removal_record().expect("record").phase,
            RemovalPhase::Retiring
        );

        assert!(engine.complete_ticket(tickets[0].ticket_id).is_empty());
        assert_eq!(
            engine.removal_record().expect("record").phase,
            RemovalPhase::Reclaimed
        );
        assert_eq!(
            engine.system().lifecycle().removal_phase(),
            Some(RemovalPhase::Reclaimed)
        );
        assert_eq!(
            engine.submit_removal_proof(1, RemovalClosureProof::complete(), false),
            RemovalProgress::Reclaimed
        );
        assert_eq!(
            engine.submit_removal_proof(2, RemovalClosureProof::complete(), false),
            RemovalProgress::StaleGeneration
        );
    }

    #[test]
    fn removal_reports_the_live_read_ticket_ledger_while_tickets_are_open_and_after_they_settle() {
        let clock = Arc::new(ManualClock::new(1));
        let mut engine = removal_engine(clock.clone());
        let tickets = engine
            .ledger
            .accept_frame(frame_meta(), &[ConsumerKind::Scanout], 10)
            .expect("tickets");
        engine.remove_seat(RemovalSource::DeviceAuthority, Some(3));
        assert!(
            engine.has_open_tickets(),
            "the accepted frame opened a read ticket"
        );
        let mut proof = RemovalClosureProof::complete();
        proof.read_tickets_isolated = false;
        assert_eq!(
            engine.submit_removal_proof(1, proof, false),
            RemovalProgress::Pending(RemovalPhase::Retiring)
        );
        let open = engine.removal_record().expect("record");
        assert_eq!(
            open.closure
                .last_proven_stage(open.phase, engine.has_open_tickets()),
            "safety_surface_proven",
            "an in-flight read ticket keeps obligations_met unproven"
        );
        assert!(open
            .closure
            .unmet_obligations(engine.has_open_tickets())
            .contains(&"read_tickets_isolated"));
        assert!(engine.complete_ticket(tickets[0].ticket_id).is_empty());
        assert!(!engine.has_open_tickets(), "the reader released its ticket");
        let reclaimed = engine.removal_record().expect("record");
        assert_eq!(
            reclaimed
                .closure
                .last_proven_stage(reclaimed.phase, engine.has_open_tickets()),
            "reclaimed"
        );
        assert!(reclaimed
            .closure
            .unmet_obligations(engine.has_open_tickets())
            .is_empty());

        let mut released = removal_engine(Arc::new(ManualClock::new(1)));
        let tickets = released
            .ledger
            .accept_frame(frame_meta(), &[ConsumerKind::Copy], 10)
            .expect("tickets");
        released.remove_seat(RemovalSource::DeviceAuthority, Some(4));
        assert!(released.complete_ticket(tickets[0].ticket_id).is_empty());
        let account = released.removal_record().expect("record");
        assert!(
            !account
                .closure
                .unmet_obligations(released.has_open_tickets())
                .contains(&"read_tickets_isolated"),
            "a normally ended read ticket is not reported as an open obligation"
        );
        assert_eq!(
            account
                .closure
                .last_proven_stage(account.phase, released.has_open_tickets()),
            "sealed"
        );
    }

    fn engine_in_starting_state(state: crate::lifecycle::SeatState) -> Engine {
        match state {
            crate::lifecycle::SeatState::Checking => removal_engine(Arc::new(ManualClock::new(1))),
            crate::lifecycle::SeatState::Greeter => {
                let mut engine = removal_engine(Arc::new(ManualClock::new(1)));
                engine.display_manager_ready(true, true);
                engine
            }
            crate::lifecycle::SeatState::Authenticating => {
                let mut engine = removal_engine(Arc::new(ManualClock::new(1)));
                engine.display_manager_ready(true, true);
                assert!(engine.begin_authentication().is_some());
                engine
            }
            crate::lifecycle::SeatState::Preparing => {
                let mut engine = removal_engine(Arc::new(ManualClock::new(1)));
                engine.display_manager_ready(true, true);
                engine
                    .grant_login(LoginGrant {
                        login_instance: 1,
                        login_generation: 1,
                        domain: 1,
                        seat: 1,
                        uid: 1000,
                        authorized_outputs: None,
                    })
                    .expect("grant");
                engine
            }
            crate::lifecycle::SeatState::Desktop => desktop_engine_with_two_domains(),
            crate::lifecycle::SeatState::Locked => {
                let mut engine = desktop_engine_with_two_domains();
                engine
                    .system_mut()
                    .lock(TransitionProof::complete(true, true));
                engine
            }
            crate::lifecycle::SeatState::Recovering => {
                let mut engine = desktop_engine_with_two_domains();
                engine.system_mut().producer_lost(true);
                engine
            }
            crate::lifecycle::SeatState::Retiring => {
                let mut engine = desktop_engine_with_two_domains();
                engine
                    .system_mut()
                    .logout(TransitionProof::complete(false, false));
                engine
            }
            crate::lifecycle::SeatState::Paused => {
                let mut engine = desktop_engine_with_two_domains();
                engine.system_mut().suspend();
                engine
            }
            crate::lifecycle::SeatState::Quarantined => {
                let mut engine = desktop_engine_with_two_domains();
                engine.system_mut().quarantine();
                engine
            }
        }
    }

    #[test]
    fn removal_accepts_every_starting_state_and_seals_before_it_revokes() {
        let starting_states = [
            crate::lifecycle::SeatState::Checking,
            crate::lifecycle::SeatState::Greeter,
            crate::lifecycle::SeatState::Authenticating,
            crate::lifecycle::SeatState::Preparing,
            crate::lifecycle::SeatState::Desktop,
            crate::lifecycle::SeatState::Locked,
            crate::lifecycle::SeatState::Recovering,
            crate::lifecycle::SeatState::Retiring,
            crate::lifecycle::SeatState::Paused,
            crate::lifecycle::SeatState::Quarantined,
        ];
        for starting_state in starting_states {
            let mut engine = engine_in_starting_state(starting_state);
            assert_eq!(engine.system().state(), starting_state);
            let challenge_generation = engine.system().lifecycle().challenge_generation();
            let removal_domains: Vec<u64> = [1u64, 2u64]
                .into_iter()
                .filter(|domain| engine.has_domain(*domain))
                .collect();
            let tickets = engine
                .ledger
                .accept_frame(
                    frame_meta(),
                    &[ConsumerKind::Scanout, ConsumerKind::Copy],
                    10,
                )
                .expect("tickets");

            let outcome = engine.remove_seat(RemovalSource::DeviceAuthority, Some(11));
            assert_eq!(outcome.acceptance, RemovalAcceptance::Accepted);
            assert_eq!(outcome.record.seat_generation, 1);
            if starting_state == crate::lifecycle::SeatState::Quarantined {
                assert_eq!(outcome.record.phase, RemovalPhase::Quarantined);
                assert_eq!(
                    engine.system().state(),
                    crate::lifecycle::SeatState::Quarantined
                );
            } else {
                assert_eq!(outcome.record.phase, RemovalPhase::Retiring);
                assert_eq!(
                    engine.system().state(),
                    crate::lifecycle::SeatState::Retiring
                );
            }
            // AC-250: the barrier is sealed before any authorization is revoked.
            assert!(engine.effects_sealed());
            assert!(engine.system().is_normal_input_sealed());
            assert!(engine.system().lifecycle().authorized_login().is_none());
            assert!(engine.system().lifecycle().authorized_domain().is_none());
            assert!(engine.system().lifecycle().retire_target().is_none());
            // M-5: no old challenge survives acceptance, and no new challenge
            // is published for the removed Seat.
            assert!(engine.trusted_challenge().is_none());
            assert_eq!(
                engine.system().lifecycle().challenge_generation(),
                challenge_generation + 1
            );
            for domain in &removal_domains {
                let domain_state = engine.domains.get(domain).expect("domain");
                assert_eq!(domain_state.authorization_generation, 2);
                assert!(domain_state.active_producer.is_none());
            }
            // After acceptance no new effects are admitted.
            assert!(engine
                .grant_login(LoginGrant {
                    login_instance: 9,
                    login_generation: 1,
                    domain: 9,
                    seat: 1,
                    uid: 1000,
                    authorized_outputs: None,
                })
                .is_err());
            assert!(engine.begin_authentication().is_none());
            assert!(engine
                .issue_credential(IssueRequest {
                    login_instance: removal_domains.first().copied().unwrap_or(1),
                    login_generation: 1,
                    process_pid: std::process::id(),
                    process_start_time: 0,
                    role: ROLE_COMPOSITOR,
                    purpose: PURPOSE_DESKTOP,
                    domain: removal_domains.first().copied().unwrap_or(1),
                    seat: 1,
                })
                .is_err());
            assert!(matches!(
                engine.route_device_event(
                    1,
                    &DeviceEvent::Input {
                        device_id: 1,
                        kind: InputKind::Keyboard,
                        payload: None,
                    }
                ),
                Some(RouteDecision::Dropped(_))
            ));

            // Old irreversible submissions only enter accounting: the ticket
            // settles once, without producing wire output.
            assert_eq!(
                engine
                    .ledger
                    .ticket(tickets[0].ticket_id)
                    .expect("ticket")
                    .status,
                TicketStatus::Open
            );
            assert!(engine.complete_ticket(tickets[0].ticket_id).is_empty());
            assert_eq!(
                engine
                    .ledger
                    .ticket(tickets[0].ticket_id)
                    .expect("ticket")
                    .status,
                TicketStatus::Released
            );

            // A repeat notification reuses the record without a second
            // settlement, and a stale discovery instance only links the old
            // record.
            assert_eq!(
                engine
                    .remove_seat(RemovalSource::DeviceAuthority, Some(11))
                    .acceptance,
                RemovalAcceptance::Duplicate
            );
            assert_eq!(
                engine
                    .remove_seat(RemovalSource::DeviceAuthority, Some(12))
                    .acceptance,
                RemovalAcceptance::Stale
            );
            assert!(engine.trace_json().contains("seat_removed"));
        }
    }

    #[test]
    fn removal_keeps_live_login_identity_until_authorized_logout_or_login_end() {
        // A login that is confirmed live but still `preparing` keeps its login
        // and Domain identity; only this Seat's authorization is revoked.
        let mut preparing = engine_in_starting_state(crate::lifecycle::SeatState::Preparing);
        assert!(preparing.login_is_authorized(1, 1));
        let outcome = preparing.remove_seat(RemovalSource::DeviceAuthority, Some(21));
        assert_eq!(outcome.acceptance, RemovalAcceptance::Accepted);
        assert_eq!(preparing.login_count(), 1);
        assert!(preparing.has_domain(1));
        assert!(!preparing.login_is_authorized(1, 1));
        assert_eq!(
            preparing
                .domains
                .get(&1)
                .expect("domain")
                .authorization_generation,
            2
        );

        // A desktop login keeps its login and Domain identity while the old
        // Seat effects are rejected.
        let mut desktop = desktop_engine_with_two_domains();
        assert!(desktop.login_is_authorized(1, 1));
        // The lifecycle authorizes one login at a time; Domain 2 is a
        // recorded live identity, not the Seat's current authorization.
        assert!(!desktop.login_is_authorized(2, 2));
        let outcome = desktop.remove_seat(RemovalSource::DeviceAuthority, Some(22));
        assert_eq!(outcome.acceptance, RemovalAcceptance::Accepted);
        assert_eq!(desktop.login_count(), 2);
        assert!(desktop.has_domain(1));
        assert!(desktop.has_domain(2));
        assert!(!desktop.login_is_authorized(1, 1));
        assert!(!desktop.login_is_authorized(2, 2));
        // The removed Seat must not request a login-termination or a batch
        // process kill: no credential is issued and no login is removed.
        assert!(desktop
            .issue_credential(IssueRequest {
                login_instance: 1,
                login_generation: 1,
                process_pid: std::process::id(),
                process_start_time: 0,
                role: ROLE_COMPOSITOR,
                purpose: PURPOSE_DESKTOP,
                domain: 1,
                seat: 1,
            })
            .is_err());

        // An explicit logout by its own author revokes exactly that Domain's
        // usable identity and finishes its accounting.
        desktop.abandon_login(1, 1);
        assert!(!desktop.has_domain(1));
        assert_eq!(desktop.login_count(), 1);
        assert!(desktop.has_domain(2));

        // A login-end fact confirmed by the login authority revokes exactly
        // that Domain's usable identity.
        desktop.reclaim_login(2, 2);
        assert!(!desktop.has_domain(2));
        assert_eq!(desktop.login_count(), 0);
        // The removal record itself is untouched by the independent logouts.
        assert_eq!(desktop.removal_record().expect("record").seat_generation, 1);
    }

    #[test]
    fn removal_keeps_live_login_identity_through_authority_agent_and_switch_interleavings() {
        // Authority loss during retiring rejects new authorizations that depend
        // on the lost authority's liveness, without terminating the login.
        let mut authority_lost = engine_in_starting_state(crate::lifecycle::SeatState::Recovering);
        let outcome = authority_lost.remove_seat(RemovalSource::DeviceAuthority, Some(31));
        assert_eq!(outcome.acceptance, RemovalAcceptance::Accepted);
        authority_lost.system_mut().control_plane_lost(false);
        assert_eq!(
            authority_lost.system().state(),
            crate::lifecycle::SeatState::Quarantined
        );
        assert_eq!(
            authority_lost.removal_record().expect("record").phase,
            RemovalPhase::Quarantined
        );
        assert!(authority_lost
            .grant_login(LoginGrant {
                login_instance: 8,
                login_generation: 1,
                domain: 8,
                seat: 1,
                uid: 1000,
                authorized_outputs: None,
            })
            .is_err());
        assert!(authority_lost.login_count() > 0);

        // Agent exit (a producer connection closing) keeps the login and only
        // isolates the affected Seat when removal is already pending.
        let mut agent_exit = desktop_engine_with_two_domains();
        agent_exit.remove_seat(RemovalSource::DeviceAuthority, Some(32));
        assert!(agent_exit.login_count() == 2);
        agent_exit.disconnect(1);
        assert_eq!(
            agent_exit.system().state(),
            crate::lifecycle::SeatState::Retiring
        );
        assert_eq!(agent_exit.login_count(), 2);
        assert!(agent_exit.has_domain(2));

        // Producer loss during retiring seals input but keeps the login.
        let mut producer_lost = desktop_engine_with_two_domains();
        producer_lost.remove_seat(RemovalSource::DeviceAuthority, Some(33));
        producer_lost.system_mut().producer_lost(true);
        assert_eq!(
            producer_lost.system().state(),
            crate::lifecycle::SeatState::Retiring
        );
        assert_eq!(producer_lost.login_count(), 2);

        // A switch committed to an independent target before the removal
        // continues under the target's own authorization.
        let mut committed_switch = desktop_engine_with_two_domains();
        committed_switch
            .system_mut()
            .switch_user(TransitionProof::complete(true, true));
        assert_eq!(
            committed_switch.system().state(),
            crate::lifecycle::SeatState::Locked
        );
        let outcome = committed_switch.remove_seat(RemovalSource::DeviceAuthority, Some(34));
        assert_eq!(outcome.acceptance, RemovalAcceptance::Accepted);
        assert_eq!(
            committed_switch.removal_record().expect("record").phase,
            RemovalPhase::Retiring
        );

        // A switch that is still only a candidate when the removal seals the
        // gate is voided: the retirement target cannot be completed.
        let mut uncommitted_switch = desktop_engine_with_two_domains();
        uncommitted_switch
            .system_mut()
            .switch_user(TransitionProof::complete(false, false));
        assert_eq!(
            uncommitted_switch.system().state(),
            crate::lifecycle::SeatState::Retiring
        );
        assert!(uncommitted_switch
            .system()
            .lifecycle()
            .retire_target()
            .is_some());
        let outcome = uncommitted_switch.remove_seat(RemovalSource::DeviceAuthority, Some(35));
        assert_eq!(outcome.acceptance, RemovalAcceptance::Accepted);
        assert!(uncommitted_switch
            .system()
            .lifecycle()
            .retire_target()
            .is_none());
        uncommitted_switch
            .system_mut()
            .complete_retire(TransitionProof::complete(true, true));
        assert_eq!(
            uncommitted_switch.system().state(),
            crate::lifecycle::SeatState::Retiring
        );
        assert_eq!(
            uncommitted_switch.removal_record().expect("record").phase,
            RemovalPhase::Retiring
        );
    }

    #[test]
    fn reclaimed_removal_keeps_the_old_object_permanently_terminal() {
        let mut engine = desktop_engine_with_two_domains();
        engine.remove_seat(RemovalSource::DeviceAuthority, Some(41));
        assert_eq!(
            engine.submit_removal_proof(1, RemovalClosureProof::complete(), false),
            RemovalProgress::Reclaimed
        );
        assert!(!engine.removal_pending());
        assert!(engine.removal_terminal());
        assert_eq!(
            engine.system().lifecycle().removal_phase(),
            Some(RemovalPhase::Reclaimed)
        );

        // Recovery and control-plane restarts must not reopen a reclaimed
        // old object; they only record the refusal under the same Quarantined
        // state and keep the settlement record untouched.
        let recovered = engine.recover_from_quarantine(crate::lifecycle::AuthorityRecoveryProof {
            device_verified: true,
            login_verified: true,
            presentation_verified: true,
        });
        assert_eq!(recovered.state, crate::lifecycle::SeatState::Quarantined);
        let restored = engine.system_mut().control_plane_restored();
        assert_eq!(restored.state, crate::lifecycle::SeatState::Quarantined);
        let lost_safe = engine.system_mut().control_plane_lost(true);
        assert_eq!(lost_safe.state, crate::lifecycle::SeatState::Quarantined);
        assert_eq!(
            engine.system().lifecycle().removal_phase(),
            Some(RemovalPhase::Reclaimed)
        );
        assert!(engine.effects_sealed());
        assert!(engine
            .grant_login(LoginGrant {
                login_instance: 5,
                login_generation: 1,
                domain: 5,
                seat: 1,
                uid: 1000,
                authorized_outputs: None,
            })
            .is_err());
        assert!(engine.begin_authentication().is_none());
        assert!(engine
            .issue_credential(IssueRequest {
                login_instance: 5,
                login_generation: 1,
                process_pid: std::process::id(),
                process_start_time: 0,
                role: ROLE_COMPOSITOR,
                purpose: PURPOSE_DESKTOP,
                domain: 5,
                seat: 1,
            })
            .is_err());
    }
}
