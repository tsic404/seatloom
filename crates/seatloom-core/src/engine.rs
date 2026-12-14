//! Control-plane engine: admission, one-time credentials, output views,
//! buffer import and registration, frame submission with ticket settlement,
//! and control-plane revocation.
//!
//! The engine owns the authoritative state (Seat/Domain/Producer/Output
//! generations, buffer import references and the ticket ledger) and consumes
//! protocol messages, returning fully framed replies. It performs no socket
//! I/O, so the daemon stays a thin transport layer and these semantics are
//! testable deterministically.

use std::collections::{HashMap, HashSet, VecDeque};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};

use nix::poll::{poll, PollFd, PollFlags, PollTimeout};
use nix::sys::stat::fstat;
use seatloom_protocol::{
    Accepted, ActivateProducer, BufferDescriptor, BufferDestroyed, BufferRegistered, BufferRetired,
    BufferReusable, Capabilities, DiscardReason, Discarded, GetCapabilities, Hello, Message,
    OutputView, Outputs, ProducerActive, ProtocolError, Reason, Rect, ReleaseBuffer, Revoked,
    SubmitBuffer, Unsupported, Welcome,
};

use crate::backend::{BackendDecision, BackendFrame, PresentationBackend};
use crate::credential::{
    CredentialClaims, CredentialError, CredentialSigner, MAX_CREDENTIAL_TTL_NS, PURPOSE_DESKTOP,
    ROLE_COMPOSITOR,
};
use crate::model::{
    ConfigError, ControlError, DeliveredEvents, DomainId, EngineConfig, IssueRequest, LoginGrant,
    OutputState, PeerIdentity, ProcessVerifier, TicketId, WireMessage, FOURCC_AR24, FOURCC_XR24,
    SYNC_TYPE_FILE,
};

pub const SERVER_CAPABILITY: &str = "buffer.v1";
pub const MAX_CREDENTIAL_LEN: usize = 4096;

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

#[derive(Debug, Clone)]
struct TicketState {
    frame_id: u64,
    released: bool,
}

#[derive(Debug)]
struct BufferState {
    generation: u32,
    descriptor: BufferDescriptor,
    fds: Vec<OwnedFd>,
    phase: BufferPhase,
    current_frame: Option<u64>,
    release_request_id: Option<u64>,
    tickets: HashMap<TicketId, TicketState>,
}

impl BufferState {
    fn open_tickets(&self) -> bool {
        self.tickets.values().any(|ticket| !ticket.released)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FramePhase {
    Accepted,
    Presented,
}

#[derive(Debug, Clone)]
struct FrameState {
    frame_id: u64,
    snapshot_id: u64,
    output_id: u64,
    output_generation: u32,
    buffer_id: u64,
    buffer_generation: u32,
    request_id: u64,
    ticket_id: TicketId,
    phase: FramePhase,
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
    outstanding: HashMap<u64, Pending>,
    event_id: u64,
    buffers: HashMap<u64, BufferState>,
    frames: HashMap<u64, FrameState>,
    queue: VecDeque<u64>,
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
}

#[derive(Debug)]
struct QuarantinedBuffer {
    descriptor: BufferDescriptor,
    fds: Vec<OwnedFd>,
    ticket_ids: Vec<TicketId>,
}

/// The Seatloom control plane.
pub struct Engine {
    cfg: EngineConfig,
    clock: std::sync::Arc<dyn crate::model::Clock>,
    verifier: std::sync::Arc<dyn ProcessVerifier>,
    signer: CredentialSigner,
    backend: Box<dyn PresentationBackend>,
    seat: SeatState,
    logins: HashMap<u64, LoginState>,
    domains: HashMap<DomainId, DomainState>,
    producers: HashMap<u64, ProducerState>,
    connections: HashMap<u64, Connection>,
    consumed_credentials: HashSet<[u8; 16]>,
    quarantined: Vec<QuarantinedBuffer>,
    next_connection_id: u64,
    next_producer_id: u64,
    next_buffer_id: u64,
    next_ticket_id: u64,
    next_snapshot_id: u64,
    next_barrier_id: u64,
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
        Ok(Engine {
            cfg,
            clock,
            verifier,
            signer,
            backend,
            seat: SeatState {
                seat_id,
                outputs,
                output_revision: 1,
                layout_generation: 1,
            },
            logins: HashMap::new(),
            domains: HashMap::new(),
            producers: HashMap::new(),
            connections: HashMap::new(),
            consumed_credentials: HashSet::new(),
            quarantined: Vec::new(),
            next_connection_id: 1,
            next_producer_id: 1,
            next_buffer_id: 1,
            next_ticket_id: 1,
            next_snapshot_id: 1,
            next_barrier_id: 1,
        })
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

    pub fn issuer_generation(&self) -> u32 {
        self.signer.issuer_generation()
    }

    pub fn credential_signer(&self) -> &CredentialSigner {
        &self.signer
    }

    pub fn ticket_for_frame(&self, connection: u64, frame_id: u64) -> Option<TicketId> {
        self.connections
            .get(&connection)?
            .frames
            .get(&frame_id)
            .map(|frame| frame.ticket_id)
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
                outstanding: HashMap::new(),
                event_id: 0,
                buffers: HashMap::new(),
                frames: HashMap::new(),
                queue: VecDeque::new(),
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
        if let Some(producer_id) = conn.producer_id {
            if let Some(producer) = self.producers.remove(&producer_id) {
                if producer.connection == connection
                    && self
                        .domains
                        .get_mut(&producer.domain)
                        .is_some_and(|domain| domain.active_producer == Some(producer_id))
                {
                    if let Some(domain) = self.domains.get_mut(&producer.domain) {
                        domain.active_producer = None;
                    }
                }
            }
        }
        for buffer in conn.buffers.values_mut() {
            if buffer.open_tickets() {
                self.quarantined.push(QuarantinedBuffer {
                    descriptor: buffer.descriptor.clone(),
                    fds: std::mem::take(&mut buffer.fds),
                    ticket_ids: buffer.tickets.keys().copied().collect(),
                });
            }
        }
    }

    /// Record a login grant from the login authority.
    pub fn grant_login(&mut self, grant: LoginGrant) -> Result<(), ControlError> {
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
        Ok(())
    }

    /// Issue a one-time credential for a verified launch. The credential binds
    /// the login instance, process instance, role/purpose, domain, seat,
    /// issuer generation and issuance/expiry time.
    pub fn issue_credential(&mut self, request: IssueRequest) -> Result<Vec<u8>, ControlError> {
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
        let Some(domain_state) = self.domains.get_mut(&domain) else {
            return Err(ControlError::Unavailable);
        };
        domain_state.authorization_generation += 1;
        let authorization_generation = domain_state.authorization_generation;
        let producer_id = domain_state.active_producer.take();
        let barrier_id = self.next_barrier_id;
        self.next_barrier_id += 1;
        let Some(producer_id) = producer_id else {
            return Ok(Vec::new());
        };
        let Some(producer) = self.producers.get_mut(&producer_id) else {
            return Ok(Vec::new());
        };
        producer.revoked = true;
        let connection = producer.connection;
        let Some(conn) = self.connections.get_mut(&connection) else {
            return Ok(Vec::new());
        };
        conn.phase = Phase::Revoked;
        let events = vec![WireMessage {
            message: Message::Revoked(Revoked {
                event_id: {
                    conn.event_id += 1;
                    conn.event_id
                },
                domain_id: domain,
                authorization_generation,
                barrier_id,
                reason,
            }),
            request_id: 0,
            generation: conn.generation,
        }];
        let frame_ids: Vec<u64> = conn
            .frames
            .values()
            .filter(|frame| frame.phase == FramePhase::Accepted)
            .map(|frame| frame.frame_id)
            .collect();
        let mut events = events;
        for frame_id in frame_ids {
            let Some(frame) = conn.frames.get(&frame_id).cloned() else {
                continue;
            };
            let event_id = {
                conn.event_id += 1;
                conn.event_id
            };
            events.push(WireMessage {
                message: Message::Discarded(Discarded {
                    event_id,
                    frame_id,
                    snapshot_id: frame.snapshot_id,
                    reason: DiscardReason::Revoked,
                    request_complete: false,
                }),
                request_id: frame.request_id,
                generation: conn.generation,
            });
            conn.queue.retain(|queued| *queued != frame_id);
            conn.frames.remove(&frame_id);
            if let Some(buffer) = conn.buffers.get_mut(&frame.buffer_id) {
                buffer.current_frame = None;
                if let Some(ticket) = buffer.tickets.get_mut(&frame.ticket_id) {
                    ticket.released = true;
                }
            }
            events.push(WireMessage {
                message: Message::BufferReusable(BufferReusable {
                    event_id: {
                        conn.event_id += 1;
                        conn.event_id
                    },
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
        Ok(vec![DeliveredEvents { connection, events }])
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

    /// Force presentation of a queued frame with caller-supplied presentation
    /// evidence. Used when the backend reported `Queued`.
    pub fn present_queued_frame(
        &mut self,
        connection: u64,
        frame_id: u64,
        output_frame_id: u64,
        monotonic_time_ns: u64,
    ) -> Vec<WireMessage> {
        let Some(conn) = self.connections.get_mut(&connection) else {
            return Vec::new();
        };
        let Some(frame) = conn.frames.get_mut(&frame_id) else {
            return Vec::new();
        };
        if frame.phase != FramePhase::Accepted {
            return Vec::new();
        }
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
        vec![WireMessage {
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
        }]
    }

    /// Complete one reader ticket. When the frame's last ticket settles, the
    /// submit request completes and a reusable (or destroyed) event follows.
    pub fn complete_ticket(&mut self, ticket_id: TicketId) -> Vec<WireMessage> {
        let Some((connection, buffer_id)) = self.connection_with_buffer_ticket(ticket_id) else {
            return Vec::new();
        };
        let Some(conn) = self.connections.get_mut(&connection) else {
            return Vec::new();
        };
        let release_info = {
            let Some(buffer) = conn.buffers.get_mut(&buffer_id) else {
                return Vec::new();
            };
            let Some(ticket) = buffer.tickets.get_mut(&ticket_id) else {
                return Vec::new();
            };
            if ticket.released {
                return Vec::new();
            }
            ticket.released = true;
            let frame_id = ticket.frame_id;
            let last_ticket = buffer.tickets.values().all(|ticket| ticket.released);
            let frame = conn.frames.get(&frame_id).cloned();
            let buffer_phase = buffer.phase;
            let buffer_generation = buffer.generation;
            (
                frame_id,
                last_ticket,
                frame,
                buffer_phase,
                buffer_generation,
            )
        };
        let (frame_id, last_ticket, frame, buffer_phase, buffer_generation) = release_info;
        if !last_ticket {
            return Vec::new();
        }
        let Some(frame) = frame else {
            return Vec::new();
        };
        let mut events = Vec::new();
        if frame.phase == FramePhase::Presented {
            let event_id = {
                conn.event_id += 1;
                conn.event_id
            };
            if let Some(buffer) = conn.buffers.get_mut(&buffer_id) {
                buffer.current_frame = None;
            }
            events.push(WireMessage {
                message: Message::BufferReusable(BufferReusable {
                    event_id,
                    frame_id,
                    snapshot_id: frame.snapshot_id,
                    buffer_id,
                    buffer_generation: frame.buffer_generation,
                    ticket_id,
                    reason: seatloom_protocol::ReuseReason::AllReadersReleased,
                    request_complete: true,
                }),
                request_id: frame.request_id,
                generation: conn.generation,
            });
            conn.outstanding.remove(&frame.request_id);
            conn.frames.remove(&frame_id);
        }
        if buffer_phase == BufferPhase::Retiring {
            let event_id = {
                conn.event_id += 1;
                conn.event_id
            };
            let Some(buffer) = conn.buffers.get_mut(&buffer_id) else {
                return events;
            };
            if buffer.open_tickets() {
                return events;
            }
            let release_request_id = buffer.release_request_id.take().unwrap_or(0);
            buffer.phase = BufferPhase::Destroyed;
            buffer.fds.clear();
            events.push(WireMessage {
                message: Message::BufferDestroyed(BufferDestroyed {
                    event_id,
                    buffer_id,
                    buffer_generation,
                    request_complete: true,
                }),
                request_id: release_request_id,
                generation: conn.generation,
            });
            if release_request_id != 0 {
                conn.outstanding.remove(&release_request_id);
            }
        }
        events
    }

    fn connection_with_buffer_ticket(&self, ticket_id: TicketId) -> Option<(u64, u64)> {
        for (connection, conn) in self.connections.iter() {
            for (buffer_id, buffer) in conn.buffers.iter() {
                if buffer.tickets.contains_key(&ticket_id) {
                    return Some((*connection, *buffer_id));
                }
            }
        }
        None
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
            if required != SERVER_CAPABILITY {
                return HandleOutcome {
                    out: vec![self.wire(
                        connection,
                        0,
                        Message::Unsupported(Unsupported {
                            reason: Reason::Unsupported,
                            detail: Some(format!("unsupported capability {required}")),
                        }),
                    )],
                    close: true,
                };
            }
        }
        let offered = hello
            .required
            .iter()
            .chain(hello.optional.iter())
            .any(|capability| capability == SERVER_CAPABILITY);
        let capabilities = if offered {
            vec![SERVER_CAPABILITY.to_string()]
        } else {
            Vec::new()
        };
        let generation = self.connection_generation(connection);
        if let Some(conn) = self.connections.get_mut(&connection) {
            conn.phase = Phase::Negotiated;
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
                    capability_generation: 1,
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
            },
        );
        if let Some(domain) = self.domains.get_mut(&claims.domain) {
            domain.active_producer = Some(producer_id);
        }
        let generation = self.connection_generation(connection);
        if let Some(conn) = self.connections.get_mut(&connection) {
            conn.phase = Phase::Active;
            conn.producer_id = Some(producer_id);
        }
        HandleOutcome {
            out: vec![WireMessage {
                message: Message::ProducerActive(ProducerActive {
                    producer_id,
                    domain_id: claims.domain,
                    seat_id: claims.seat,
                    connection_generation: generation,
                    authorization_generation,
                }),
                request_id,
                generation,
            }],
            close: false,
        }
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
        Ok(Message::Capabilities(Capabilities {
            output_id: output.output_id,
            output_generation: output.generation,
            capability_generation: output.capability_generation,
            formats: output.config.formats.clone(),
            sync_types: output.config.sync_types.clone(),
            modes: output.config.modes.clone(),
            budget: output.config.budget,
            effects: output.config.effects.clone(),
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
                    tickets: HashMap::new(),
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
        let outcome: Result<Vec<WireMessage>, (Reason, &'static str)> = {
            let Some(conn) = self.connections.get_mut(&connection) else {
                return HandleOutcome {
                    out: Vec::new(),
                    close: true,
                };
            };
            (|| {
                if conn.outstanding.contains_key(&request_id) {
                    return Err((Reason::Conflict, "request in flight"));
                }
                if conn.outstanding.len() >= max_outstanding {
                    return Err((Reason::Backpressure, "too many requests"));
                }
                let Some(buffer) = conn.buffers.get_mut(&release.buffer_id) else {
                    return Err((Reason::Unavailable, "buffer unavailable"));
                };
                if buffer.generation != release.buffer_generation {
                    return Err((Reason::Unavailable, "buffer generation stale"));
                }
                match buffer.phase {
                    BufferPhase::Destroyed => {
                        return Err((Reason::Unavailable, "buffer destroyed"))
                    }
                    BufferPhase::Retiring => return Err((Reason::Conflict, "already retiring")),
                    BufferPhase::Active => {}
                }
                buffer.phase = BufferPhase::Retiring;
                buffer.release_request_id = Some(request_id);
                conn.outstanding
                    .insert(request_id, Pending::Release(release.buffer_id));
                let mut events = vec![WireMessage {
                    message: Message::BufferRetired(BufferRetired {
                        event_id: {
                            conn.event_id += 1;
                            conn.event_id
                        },
                        buffer_id: release.buffer_id,
                        buffer_generation: buffer.generation,
                        request_complete: false,
                    }),
                    request_id,
                    generation: conn.generation,
                }];
                if !buffer.open_tickets() {
                    buffer.phase = BufferPhase::Destroyed;
                    buffer.fds.clear();
                    conn.outstanding.remove(&request_id);
                    events.push(WireMessage {
                        message: Message::BufferDestroyed(BufferDestroyed {
                            event_id: {
                                conn.event_id += 1;
                                conn.event_id
                            },
                            buffer_id: release.buffer_id,
                            buffer_generation: buffer.generation,
                            request_complete: true,
                        }),
                        request_id,
                        generation: conn.generation,
                    });
                }
                Ok(events)
            })()
        };
        match outcome {
            Ok(events) => HandleOutcome {
                out: events,
                close: false,
            },
            Err((reason, detail)) => self.request_error(connection, request_id, reason, detail),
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

    fn handle_submit(
        &mut self,
        connection: u64,
        request_id: u64,
        submit: SubmitBuffer,
        fds: Vec<OwnedFd>,
    ) -> HandleOutcome {
        let validated: Result<(), (Reason, &'static str)> = {
            let Some(conn) = self.connections.get(&connection) else {
                return HandleOutcome {
                    out: Vec::new(),
                    close: true,
                };
            };
            (|| {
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
                if let Err(reason) = self.validate_damage(&submit, &buffer.descriptor) {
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
                Ok(())
            })()
        };
        let Err((reason, detail)) = validated else {
            let frame_id = submit.frame_id;
            let descriptor_width = self
                .connection_buffer_width(connection, submit.buffer_id)
                .unwrap_or(0);
            let descriptor_height = self
                .connection_buffer_height(connection, submit.buffer_id)
                .unwrap_or(0);
            let snapshot_id = self.next_snapshot_id;
            self.next_snapshot_id += 1;
            let ticket_id = self.next_ticket_id;
            self.next_ticket_id += 1;
            let decision = self.backend.submit(&BackendFrame {
                frame_id,
                snapshot_id,
                output_id: submit.output_id,
                output_generation: submit.output_generation,
                buffer_id: submit.buffer_id,
                buffer_generation: submit.buffer_generation,
                width: descriptor_width,
                height: descriptor_height,
                content_revision: submit.content_revision,
            });
            match decision {
                BackendDecision::Rejected(reason) => {
                    return self.request_error(
                        connection,
                        request_id,
                        reason,
                        "backend rejected frame",
                    );
                }
                BackendDecision::Queued => {
                    return HandleOutcome {
                        out: self.accept_frame(
                            connection,
                            request_id,
                            submit,
                            snapshot_id,
                            ticket_id,
                        ),
                        close: false,
                    };
                }
                BackendDecision::Presented {
                    output_frame_id,
                    monotonic_time_ns,
                } => {
                    let mut events =
                        self.accept_frame(connection, request_id, submit, snapshot_id, ticket_id);
                    let presented = self.emit_presented(
                        connection,
                        frame_id,
                        output_frame_id,
                        monotonic_time_ns,
                    );
                    events.push(presented);
                    events.extend(self.complete_ticket(ticket_id));
                    return HandleOutcome {
                        out: events,
                        close: false,
                    };
                }
            }
        };
        self.request_error(connection, request_id, reason, detail)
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
        submit: SubmitBuffer,
        snapshot_id: u64,
        ticket_id: TicketId,
    ) -> Vec<WireMessage> {
        let producer_id = self
            .connections
            .get(&connection)
            .and_then(|conn| conn.producer_id)
            .unwrap_or(0);
        if let Some(producer) = self.producers.get_mut(&producer_id) {
            producer.last_frame_id = submit.frame_id;
        }
        let Some(conn) = self.connections.get_mut(&connection) else {
            return Vec::new();
        };
        if let Some(buffer) = conn.buffers.get_mut(&submit.buffer_id) {
            buffer.current_frame = Some(submit.frame_id);
            buffer.tickets.insert(
                ticket_id,
                TicketState {
                    frame_id: submit.frame_id,
                    released: false,
                },
            );
        }
        conn.frames.insert(
            submit.frame_id,
            FrameState {
                frame_id: submit.frame_id,
                snapshot_id,
                output_id: submit.output_id,
                output_generation: submit.output_generation,
                buffer_id: submit.buffer_id,
                buffer_generation: submit.buffer_generation,
                request_id,
                ticket_id,
                phase: FramePhase::Accepted,
            },
        );
        conn.outstanding
            .insert(request_id, Pending::Submit(submit.frame_id));
        conn.queue.push_back(submit.frame_id);
        vec![WireMessage {
            message: Message::Accepted(Accepted {
                event_id: {
                    conn.event_id += 1;
                    conn.event_id
                },
                frame_id: submit.frame_id,
                snapshot_id,
                request_complete: false,
            }),
            request_id,
            generation: conn.generation,
        }]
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

    fn connection_generation(&self, connection: u64) -> u32 {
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
fn fence_is_ready(fd: BorrowedFd<'_>) -> bool {
    let mut pollfds = [PollFd::new(fd, PollFlags::POLLIN)];
    match poll(&mut pollfds, PollTimeout::ZERO) {
        Ok(ready) => ready > 0,
        Err(_) => false,
    }
}
