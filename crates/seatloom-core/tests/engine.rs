use std::collections::HashMap;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::sync::Arc;

use nix::unistd::{pipe, write};
use seatloom_core::credential::CredentialSigner;
use seatloom_core::{
    BackendDecision, BackendError, BackendFrame, CommitError, CommitGate, CommitMode, Engine,
    EngineConfig, FlipEvidence, HandleOutcome, HeadlessBackend, Inbound, IssueRequest, LoginGrant,
    ManualClock, OutputConfig, PeerIdentity, PresentationBackend, PresentationPath, QueuedBackend,
    SeatConfig, StaticProcessVerifier, WireMessage, FOURCC_XR24,
};
use seatloom_protocol::{
    Accepted, BufferDescriptor, BufferRegistered, DiscardReason, Message, PlaneDesc,
    ProducerActive, Reason, Rect, ReleaseBuffer, SubmitBuffer,
};

const SEAT: u64 = 1;
const LOGIN: u64 = 42;
const LOGIN_GEN: u32 = 1;
const DOMAIN: u64 = 7;
const PID: u32 = 100;
const START: u64 = 555;
const UID: u32 = 1000;
const NOW: u64 = 1_000_000_000_000;
const WIDTH: u32 = 1920;
const HEIGHT: u32 = 1080;
const STRIDE: u32 = WIDTH * 4;

fn seat_config() -> SeatConfig {
    SeatConfig {
        seat_id: SEAT,
        outputs: vec![
            OutputConfig::standard("primary", WIDTH, HEIGHT),
            OutputConfig::standard("secondary", 1280, 720),
        ],
    }
}

fn peer() -> PeerIdentity {
    PeerIdentity {
        pid: PID,
        uid: UID,
        gid: UID,
        start_time: Some(START),
    }
}

fn hello_message(required: &[&str], optional: &[&str]) -> Message {
    let _ = optional;
    Message::Hello(seatloom_protocol::Hello {
        versions: vec![seatloom_protocol::VersionRange {
            major: 1,
            minor_min: 0,
            minor_max: 2,
        }],
        required: required.iter().map(|value| value.to_string()).collect(),
        optional: optional.iter().map(|value| value.to_string()).collect(),
    })
}

struct Harness {
    engine: Engine,
    clock: Arc<ManualClock>,
    verifier: Arc<StaticProcessVerifier>,
    requests: HashMap<u64, u64>,
    conn: u64,
    domain: u64,
    login: u64,
}

impl Harness {
    fn new(backend: Box<dyn PresentationBackend>) -> Harness {
        Self::with_config(EngineConfig::new(seat_config()), backend)
    }

    fn with_config(cfg: EngineConfig, backend: Box<dyn PresentationBackend>) -> Harness {
        let clock = Arc::new(ManualClock::new(NOW));
        let verifier = Arc::new(StaticProcessVerifier::new());
        verifier.add(PID, START, UID);
        let signer = CredentialSigner::new([7u8; 32], 3);
        let mut engine = Engine::new(cfg, clock.clone(), verifier.clone(), signer, backend)
            .expect("engine config is valid");
        engine
            .grant_login(LoginGrant {
                login_instance: LOGIN,
                login_generation: LOGIN_GEN,
                domain: DOMAIN,
                seat: SEAT,
                uid: UID,
                authorized_outputs: None,
            })
            .expect("grant login");
        let conn = engine.open_connection(peer());
        Harness {
            engine,
            clock,
            verifier,
            requests: HashMap::new(),
            conn,
            domain: DOMAIN,
            login: LOGIN,
        }
    }

    fn next_request(&mut self, conn: u64) -> u64 {
        let entry = self.requests.entry(conn).or_insert(0);
        *entry += 1;
        *entry
    }

    fn peek_request(&self, conn: u64) -> u64 {
        self.requests.get(&conn).copied().unwrap_or(0) + 1
    }

    fn activate_current(&mut self) -> u64 {
        let conn = self.conn;
        let credential = self.credential_for(PID, START, self.domain);
        let outcome = self.activate_on(conn, credential);
        assert!(!outcome.close, "activation must not close");
        assert!(matches!(outcome.out[0].message, Message::ProducerActive(_)));
        conn
    }

    fn send_on(&mut self, conn: u64, message: Message) -> HandleOutcome {
        let request_id = self.next_request(conn);
        self.send_on_with_id(conn, request_id, message, Vec::new())
    }

    fn send_on_with_id(
        &mut self,
        conn: u64,
        request_id: u64,
        message: Message,
        fds: Vec<OwnedFd>,
    ) -> HandleOutcome {
        self.engine.handle(
            conn,
            Inbound {
                message,
                request_id,
                generation: 0,
                fds,
            },
        )
    }

    fn send(&mut self, message: Message) -> HandleOutcome {
        let conn = self.conn;
        self.send_on(conn, message)
    }

    fn send_fds(&mut self, message: Message, fds: Vec<OwnedFd>) -> HandleOutcome {
        let conn = self.conn;
        let request_id = self.next_request(conn);
        self.send_on_with_id(conn, request_id, message, fds)
    }

    fn hello_on(&mut self, conn: u64) -> WireMessage {
        let outcome = self.send_on(conn, hello_message(&["buffer.v1"], &[]));
        assert!(!outcome.close, "hello must not close the connection");
        assert_eq!(outcome.out.len(), 1);
        outcome.out.into_iter().next().expect("welcome")
    }

    fn hello(&mut self) -> WireMessage {
        let conn = self.conn;
        self.hello_on(conn)
    }

    fn credential_for(&mut self, pid: u32, start: u64, domain: u64) -> Vec<u8> {
        self.engine
            .issue_credential(IssueRequest {
                login_instance: self.login,
                login_generation: LOGIN_GEN,
                process_pid: pid,
                process_start_time: start,
                role: 1,
                purpose: 1,
                domain,
                seat: SEAT,
            })
            .expect("credential issued")
    }

    fn activate_on(&mut self, conn: u64, credential: Vec<u8>) -> HandleOutcome {
        self.send_on(
            conn,
            Message::ActivateProducer(seatloom_protocol::ActivateProducer { credential }),
        )
    }

    fn connect_and_activate(&mut self) -> (u64, ProducerActive) {
        let conn = self.engine.open_connection(peer());
        let welcome = self.hello_on(conn);
        assert!(matches!(welcome.message, Message::Welcome(_)));
        let credential = self.credential_for(PID, START, self.domain);
        let outcome = self.activate_on(conn, credential);
        assert!(!outcome.close, "activation must not close");
        let message = outcome.out.into_iter().next().expect("producer active");
        match message.message {
            Message::ProducerActive(active) => (conn, active),
            other => panic!("expected producer active, got {other:?}"),
        }
    }

    fn register_buffer_on(&mut self, conn: u64) -> (u64, u32) {
        let file = tempfile::tempfile().expect("temp file");
        file.set_len((STRIDE as u64) * (HEIGHT as u64))
            .expect("size file");
        let fd: OwnedFd = file.into();
        let request_id = self.next_request(conn);
        let outcome = self.send_on_with_id(
            conn,
            request_id,
            Message::RegisterBuffer(BufferDescriptor {
                width: WIDTH,
                height: HEIGHT,
                fourcc: FOURCC_XR24,
                modifier: 0,
                planes: vec![PlaneDesc {
                    fd_slot: 0,
                    offset: 0,
                    stride: STRIDE,
                }],
                sync_type: 1,
            }),
            vec![fd],
        );
        assert!(!outcome.close);
        match outcome.out.into_iter().next().expect("response").message {
            Message::BufferRegistered(BufferRegistered {
                buffer_id,
                buffer_generation,
            }) => (buffer_id, buffer_generation),
            other => panic!("expected buffer registered, got {other:?}"),
        }
    }

    fn submit_message(
        &self,
        frame_id: u64,
        buffer_id: u64,
        buffer_generation: u32,
        capability_generation: u32,
    ) -> Message {
        Message::SubmitBuffer(SubmitBuffer {
            frame_id,
            output_id: 1,
            output_generation: 1,
            capability_generation,
            buffer_id,
            buffer_generation,
            content_revision: frame_id,
            damage: vec![Rect {
                x: 0,
                y: 0,
                width: WIDTH as i32,
                height: HEIGHT as i32,
            }],
            desired_present_time_ns: None,
            acquire_fence_slot: 0,
            color_space: Some("srgb".to_string()),
            transfer_function: Some("srgb".to_string()),
            transform: Some(0),
            host_generation: None,
            launch_id: None,
            window: None,
            view: None,
            host_hit_revision: None,
        })
    }

    fn submit_on(
        &mut self,
        conn: u64,
        frame_id: u64,
        buffer_id: u64,
        generation: u32,
    ) -> HandleOutcome {
        let fence = ready_fence();
        let request_id = self.next_request(conn);
        let message = self.submit_message(frame_id, buffer_id, generation, 1);
        self.send_on_with_id(conn, request_id, message, vec![fence])
    }
}

fn ready_fence() -> OwnedFd {
    let (read, write_end) = pipe().expect("pipe");
    write(write_end.as_fd(), b"x").expect("signal fence");
    drop(write_end);
    read
}

#[derive(Default)]
struct PendingCompletionBackend {
    pending: Option<(PresentationPath, Vec<u64>, u64)>,
}

impl PresentationBackend for PendingCompletionBackend {
    fn submit(&mut self, _frame: &BackendFrame, _storage: &[BorrowedFd<'_>]) -> BackendDecision {
        BackendDecision::Queued
    }

    fn submit_with_gate(
        &mut self,
        frame: &BackendFrame,
        _storage: &[BorrowedFd<'_>],
        gate: &dyn CommitGate,
        mode: CommitMode,
    ) -> BackendDecision {
        if gate.run_commit(mode, &mut || Ok(())).is_err() {
            return BackendDecision::Rejected(Reason::Unavailable);
        }
        self.pending = Some((
            frame.path,
            frame
                .trusted_layers
                .iter()
                .map(|layer| layer.layer_id)
                .collect(),
            frame.snapshot_id,
        ));
        BackendDecision::Queued
    }

    fn has_pending_commit(&self) -> bool {
        self.pending.is_some()
    }

    fn complete_pending_commit(&mut self) -> Option<BackendDecision> {
        let (path, layer_ids, submission_sequence) = self.pending.take()?;
        Some(BackendDecision::Presented(FlipEvidence::FlipConfirmed {
            path,
            output_frame_id: 900,
            monotonic_time_ns: 12345,
            scanout_complete: false,
            copy_complete: true,
            layer_ids,
            submission_sequence,
        }))
    }
}

struct RecordingGate {
    commits: std::sync::atomic::AtomicUsize,
}

impl CommitGate for RecordingGate {
    fn run_commit(
        &self,
        _mode: CommitMode,
        commit: &mut dyn FnMut() -> Result<(), BackendError>,
    ) -> Result<(), CommitError> {
        self.commits
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        commit().map_err(CommitError::Backend)
    }
}

#[test]
fn admitted_submit_pumps_a_queued_commit_completion() {
    let mut h = Harness::new(Box::new(PendingCompletionBackend::default()));
    h.hello();
    let conn = h.activate_current();
    let (buffer_id, generation) = h.register_buffer_on(conn);
    let request_id = h.next_request(conn);
    let message = h.submit_message(1, buffer_id, generation, 1);
    let fence = ready_fence();
    let gate = RecordingGate {
        commits: std::sync::atomic::AtomicUsize::new(0),
    };
    let outcome = h.engine.handle_admitted(
        conn,
        Inbound {
            message,
            request_id,
            generation: 0,
            fds: vec![fence],
        },
        || true,
        Some(&gate),
    );
    assert!(!outcome.close);
    assert!(
        outcome
            .out
            .iter()
            .any(|reply| matches!(reply.message, Message::Presented(_))),
        "the engine completion pump must turn a committed queued receipt into PRESENTED: {:?}",
        outcome.out
    );
    assert_eq!(
        gate.commits.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the completion pump must run outside the commit gate"
    );
}

fn not_ready_fence() -> (OwnedFd, OwnedFd) {
    pipe().expect("pipe")
}

fn requests(outcome: &HandleOutcome) -> Vec<u64> {
    outcome
        .out
        .iter()
        .map(|message| message.request_id)
        .collect()
}

fn error_reason(outcome: &HandleOutcome) -> Option<Reason> {
    match &outcome.out.first()?.message {
        Message::Error(error) => Some(error.reason),
        _ => None,
    }
}

fn rejection_signature(outcome: &HandleOutcome) -> (u64, Option<Reason>, Option<String>, bool) {
    let first = &outcome.out.first().expect("reply").message;
    let detail = match first {
        Message::Error(error) => error.detail.clone(),
        _ => None,
    };
    (
        outcome.out[0].request_id,
        error_reason(outcome),
        detail,
        outcome.close,
    )
}

#[test]
fn hello_negotiation_rejections_disclose_nothing() {
    let mut h = Harness::new(Box::new(HeadlessBackend::new(Arc::new(ManualClock::new(
        NOW,
    )))));
    let no_common = Message::Hello(seatloom_protocol::Hello {
        versions: vec![seatloom_protocol::VersionRange {
            major: 2,
            minor_min: 0,
            minor_max: 4,
        }],
        required: vec!["buffer.v1".to_string()],
        optional: Vec::new(),
    });
    let outcome = h.send(no_common);
    assert!(outcome.close);
    match &outcome.out[0].message {
        Message::Unsupported(unsupported) => {
            assert_eq!(unsupported.reason, Reason::Unsupported);
            let encoded = seatloom_protocol::encode_record(&outcome.out[0].message, 0, 1, 0)
                .expect("encode unsupported");
            let text = String::from_utf8_lossy(&encoded);
            assert!(!text.contains("primary"));
            assert!(!text.contains("domain"));
        }
        other => panic!("expected unsupported, got {other:?}"),
    }
    assert_eq!(
        outcome.out[0].request_id, 0,
        "connection-level error uses request id zero"
    );

    let mut h = Harness::new(Box::new(QueuedBackend));
    let outcome = h.send(hello_message(&["scene.v1"], &[]));
    assert!(outcome.close);
    match &outcome.out[0].message {
        Message::Unsupported(unsupported) => assert_eq!(unsupported.reason, Reason::Unsupported),
        other => panic!("expected unsupported, got {other:?}"),
    }

    let mut h = Harness::new(Box::new(QueuedBackend));
    let welcome = h.hello();
    match welcome.message {
        Message::Welcome(welcome) => {
            assert_eq!(welcome.version_major, 1);
            assert_eq!(welcome.version_minor, 0);
            assert_eq!(welcome.capabilities, vec!["buffer.v1".to_string()]);
        }
        other => panic!("expected welcome, got {other:?}"),
    }

    let mut h = Harness::new(Box::new(QueuedBackend));
    let outcome = h.send(hello_message(&[], &["buffer.v1", "unknown-capability"]));
    assert!(!outcome.close);
    match &outcome.out[0].message {
        Message::Welcome(welcome) => {
            assert_eq!(welcome.capabilities, vec!["buffer.v1".to_string()])
        }
        other => panic!("expected welcome, got {other:?}"),
    }

    // Offering no buffer capability yields an empty intersection.
    let mut h = Harness::new(Box::new(QueuedBackend));
    let outcome = h.send(hello_message(&[], &["unknown-capability"]));
    match &outcome.out[0].message {
        Message::Welcome(welcome) => assert!(welcome.capabilities.is_empty()),
        other => panic!("expected welcome, got {other:?}"),
    }
}

#[test]
fn activation_requires_matching_one_time_credential() {
    let mut h = Harness::new(Box::new(QueuedBackend));
    // Requests other than HELLO are rejected before negotiation.
    let outcome = h.send(Message::GetOutputs);
    assert!(outcome.close);
    assert_eq!(error_reason(&outcome), Some(Reason::Invalid));

    let mut h = Harness::new(Box::new(QueuedBackend));
    h.hello();
    let outcome = h.send(Message::GetOutputs);
    assert!(!outcome.close);
    assert_eq!(error_reason(&outcome), Some(Reason::Unavailable));
    let outcome = h.send(Message::GetCapabilities(
        seatloom_protocol::GetCapabilities {
            output_id: 1,
            output_generation: 1,
        },
    ));
    assert_eq!(error_reason(&outcome), Some(Reason::Unavailable));

    // Valid credential activates exactly once.
    let credential = h.credential_for(PID, START, DOMAIN);
    let outcome = h.activate_on(h.conn, credential.clone());
    assert!(!outcome.close);
    match &outcome.out[0].message {
        Message::ProducerActive(active) => {
            assert_eq!(active.domain_id, DOMAIN);
            assert_eq!(active.seat_id, SEAT);
            assert!(active.producer_id > 0);
            assert_eq!(active.authorization_generation, 1);
        }
        other => panic!("expected producer active, got {other:?}"),
    }

    // Duplicate activation on the same connection is a conflict.
    let outcome = h.activate_on(h.conn, credential.clone());
    assert_eq!(error_reason(&outcome), Some(Reason::Conflict));
    assert!(!outcome.close);

    // Replay on a new connection is indistinguishable from an unknown
    // credential: the same reason, detail and closure as every other
    // rejection that proves nothing about validity.
    let second = h.engine.open_connection(peer());
    h.hello_on(second);
    let outcome = h.activate_on(second, credential.clone());
    assert_eq!(
        rejection_signature(&outcome),
        (
            0,
            Some(Reason::Unavailable),
            Some("credential unavailable".to_string()),
            true
        )
    );
    assert!(h.engine.active_producer(DOMAIN).is_some());

    // A second producer with a fresh credential cannot replace the active one.
    let mut h2 = Harness::new(Box::new(QueuedBackend));
    h2.hello();
    let first = h2.credential_for(PID, START, DOMAIN);
    // Issue a second credential before the first activates.
    let second_credential = h2.credential_for(PID, START, DOMAIN);
    let first_conn = h2.conn;
    let outcome = h2.activate_on(first_conn, first);
    assert!(!outcome.close);
    let second_conn = h2.engine.open_connection(peer());
    h2.hello_on(second_conn);
    let outcome = h2.activate_on(second_conn, second_credential);
    assert_eq!(
        rejection_signature(&outcome),
        (
            0,
            Some(Reason::Unavailable),
            Some("credential unavailable".to_string()),
            true
        )
    );
    let first_producer = h2
        .engine
        .active_producer(DOMAIN)
        .expect("first producer remains active");
    assert!(first_producer > 0);
}

#[test]
fn activation_rejects_expiry_bad_binding_and_bad_signature() {
    let expected = (
        0u64,
        Some(Reason::Unavailable),
        Some("credential unavailable".to_string()),
        true,
    );

    // Expired credential (clock past the 30s cap).
    let mut h = Harness::new(Box::new(QueuedBackend));
    h.hello();
    let credential = h.credential_for(PID, START, DOMAIN);
    h.clock.advance(30_000_000_001);
    let outcome = h.activate_on(h.conn, credential);
    assert_eq!(rejection_signature(&outcome), expected);
    assert!(h.engine.active_producer(DOMAIN).is_none());

    // Replay of a consumed credential.
    let mut h = Harness::new(Box::new(QueuedBackend));
    h.hello();
    let credential = h.credential_for(PID, START, DOMAIN);
    let activated = h.activate_on(h.conn, credential.clone());
    assert!(!activated.close);
    let replay = h.engine.open_connection(peer());
    h.hello_on(replay);
    let outcome = h.activate_on(replay, credential);
    assert_eq!(rejection_signature(&outcome), expected);
    assert!(h.engine.active_producer(DOMAIN).is_some());

    // Malformed credential format is invalid, also closing with a fixed detail.
    let mut h = Harness::new(Box::new(QueuedBackend));
    h.hello();
    let outcome = h.activate_on(h.conn, vec![1, 2, 3]);
    assert_eq!(
        rejection_signature(&outcome),
        (
            0,
            Some(Reason::Invalid),
            Some("invalid credential".to_string()),
            true
        )
    );

    // Bad signature.
    let mut h = Harness::new(Box::new(QueuedBackend));
    h.hello();
    let mut credential = h.credential_for(PID, START, DOMAIN);
    let last = credential.len() - 1;
    credential[last] ^= 1;
    let outcome = h.activate_on(h.conn, credential);
    assert_eq!(rejection_signature(&outcome), expected);

    // Wrong peer.
    let mut h = Harness::new(Box::new(QueuedBackend));
    let good = h.credential_for(PID, START, DOMAIN);
    let stranger = h.engine.open_connection(PeerIdentity {
        pid: PID + 1,
        uid: UID,
        gid: UID,
        start_time: Some(START),
    });
    h.hello_on(stranger);
    let outcome = h.activate_on(stranger, good);
    assert_eq!(rejection_signature(&outcome), expected);

    // Invalidated launch proof.
    let mut h = Harness::new(Box::new(QueuedBackend));
    h.hello();
    let credential = h.credential_for(PID, START, DOMAIN);
    h.verifier.remove(PID);
    let outcome = h.activate_on(h.conn, credential);
    assert_eq!(rejection_signature(&outcome), expected);
    assert!(h.engine.active_producer(DOMAIN).is_none());

    fn crafted(
        h: &Harness,
        overrides: impl FnOnce(&mut seatloom_core::CredentialClaims),
    ) -> Vec<u8> {
        let mut claims = seatloom_core::CredentialClaims {
            issuer_generation: h.engine.issuer_generation(),
            login_instance: LOGIN,
            login_generation: LOGIN_GEN,
            process_pid: PID,
            process_start_time: START,
            uid: UID,
            role: 1,
            purpose: 1,
            domain: DOMAIN,
            seat: SEAT,
            issued_at_ns: NOW,
            expires_at_ns: NOW + 30_000_000_000,
            nonce: [9u8; 16],
            renderer_generation: 1,
        };
        overrides(&mut claims);
        h.engine
            .credential_signer()
            .issue(&claims)
            .expect("crafted credential")
    }

    // Wrong domain binding.
    let mut h = Harness::new(Box::new(QueuedBackend));
    h.hello();
    let credential = crafted(&h, |claims| claims.domain = DOMAIN + 100);
    let outcome = h.activate_on(h.conn, credential);
    assert_eq!(rejection_signature(&outcome), expected);

    // Wrong issuer generation.
    let mut h = Harness::new(Box::new(QueuedBackend));
    h.hello();
    let credential = crafted(&h, |claims| claims.issuer_generation += 1);
    let outcome = h.activate_on(h.conn, credential);
    assert_eq!(rejection_signature(&outcome), expected);

    // Credential not yet valid.
    let mut h = Harness::new(Box::new(QueuedBackend));
    h.hello();
    let credential = crafted(&h, |claims| {
        claims.issued_at_ns = NOW + 1;
        claims.expires_at_ns = NOW + 30_000_000_000;
    });
    let outcome = h.activate_on(h.conn, credential);
    assert_eq!(rejection_signature(&outcome), expected);
}

#[test]
fn output_view_only_lists_authorized_outputs() {
    let mut h = Harness::new(Box::new(QueuedBackend));
    h.engine
        .grant_login(LoginGrant {
            login_instance: 50,
            login_generation: 1,
            domain: 9,
            seat: SEAT,
            uid: UID,
            authorized_outputs: Some(vec!["secondary".to_string()]),
        })
        .expect("narrow grant");
    let credential = h
        .engine
        .issue_credential(IssueRequest {
            login_instance: 50,
            login_generation: 1,
            process_pid: PID,
            process_start_time: START,
            role: 1,
            purpose: 1,
            domain: 9,
            seat: SEAT,
        })
        .expect("credential");
    let conn = h.engine.open_connection(peer());
    h.hello_on(conn);
    assert!(!h.activate_on(conn, credential).close);
    let outcome = h.send_on(conn, Message::GetOutputs);
    match &outcome.out[0].message {
        Message::Outputs(outputs) => {
            assert_eq!(outputs.outputs.len(), 1);
            assert_eq!(outputs.outputs[0].alias, "secondary");
            assert_eq!(outputs.outputs[0].width, 1280);
        }
        other => panic!("expected outputs, got {other:?}"),
    }
    // Unauthorized output cannot be queried even with a correct generation.
    let outcome = h.send_on(
        conn,
        Message::GetCapabilities(seatloom_protocol::GetCapabilities {
            output_id: 1,
            output_generation: 1,
        }),
    );
    assert_eq!(error_reason(&outcome), Some(Reason::Unavailable));
    let outcome = h.send_on(
        conn,
        Message::GetCapabilities(seatloom_protocol::GetCapabilities {
            output_id: 2,
            output_generation: 1,
        }),
    );
    match &outcome.out[0].message {
        Message::Capabilities(caps) => {
            assert_eq!(caps.output_id, 2);
            assert_eq!(caps.capability_generation, 1);
            assert_eq!(caps.formats[0].fourcc, FOURCC_XR24);
        }
        other => panic!("expected capabilities, got {other:?}"),
    }
}

#[test]
fn register_buffer_validates_descriptor_and_storage() {
    let mut h = Harness::new(Box::new(QueuedBackend));
    h.hello();
    // Not active yet.
    let file = tempfile::tempfile().expect("temp file");
    file.set_len((STRIDE as u64) * (HEIGHT as u64))
        .expect("size");
    let outcome = h.send_fds(
        Message::RegisterBuffer(BufferDescriptor {
            width: WIDTH,
            height: HEIGHT,
            fourcc: FOURCC_XR24,
            modifier: 0,
            planes: vec![PlaneDesc {
                fd_slot: 0,
                offset: 0,
                stride: STRIDE,
            }],
            sync_type: 1,
        }),
        vec![file.into()],
    );
    assert_eq!(error_reason(&outcome), Some(Reason::Unavailable));

    let conn = h.activate_current();

    // Missing descriptor fd is invalid.
    let outcome = h.send_on(
        conn,
        Message::RegisterBuffer(BufferDescriptor {
            width: WIDTH,
            height: HEIGHT,
            fourcc: FOURCC_XR24,
            modifier: 0,
            planes: vec![PlaneDesc {
                fd_slot: 0,
                offset: 0,
                stride: STRIDE,
            }],
            sync_type: 1,
        }),
    );
    assert_eq!(error_reason(&outcome), Some(Reason::Invalid));

    // Storage smaller than the plane is invalid.
    let file = tempfile::tempfile().expect("temp file");
    file.set_len(1024).expect("small file");
    let outcome = h.send_fds(
        Message::RegisterBuffer(BufferDescriptor {
            width: WIDTH,
            height: HEIGHT,
            fourcc: FOURCC_XR24,
            modifier: 0,
            planes: vec![PlaneDesc {
                fd_slot: 0,
                offset: 0,
                stride: STRIDE,
            }],
            sync_type: 1,
        }),
        vec![file.into()],
    );
    assert_eq!(error_reason(&outcome), Some(Reason::Invalid));

    // Unsupported format and sync type are rejected as unsupported.
    let file = tempfile::tempfile().expect("temp file");
    file.set_len((STRIDE as u64) * (HEIGHT as u64))
        .expect("size");
    let outcome = h.send_fds(
        Message::RegisterBuffer(BufferDescriptor {
            width: WIDTH,
            height: HEIGHT,
            fourcc: 0x5653_5531,
            modifier: 0,
            planes: vec![PlaneDesc {
                fd_slot: 0,
                offset: 0,
                stride: STRIDE,
            }],
            sync_type: 1,
        }),
        vec![file.into()],
    );
    assert_eq!(error_reason(&outcome), Some(Reason::Unsupported));

    let file = tempfile::tempfile().expect("temp file");
    file.set_len((STRIDE as u64) * (HEIGHT as u64))
        .expect("size");
    let outcome = h.send_fds(
        Message::RegisterBuffer(BufferDescriptor {
            width: WIDTH,
            height: HEIGHT,
            fourcc: FOURCC_XR24,
            modifier: 0,
            planes: vec![PlaneDesc {
                fd_slot: 0,
                offset: 0,
                stride: STRIDE,
            }],
            sync_type: 9,
        }),
        vec![file.into()],
    );
    assert_eq!(error_reason(&outcome), Some(Reason::Unsupported));

    // Valid registration returns an id and generation.
    let (buffer_id, generation) = h.register_buffer_on(conn);
    assert!(buffer_id > 0);
    assert_eq!(generation, 1);
}

#[test]
fn submit_presents_and_releases_buffer_after_ticket_settlement() {
    let clock = Arc::new(ManualClock::new(NOW));
    let mut h = Harness::new(Box::new(HeadlessBackend::new(clock)));
    h.hello();
    let conn = h.activate_current();
    let (buffer_id, generation) = h.register_buffer_on(conn);
    let request_id = h.peek_request(conn);
    let outcome = h.submit_on(conn, 1, buffer_id, generation);
    assert!(!outcome.close);
    let events = &outcome.out;
    assert_eq!(
        events.len(),
        3,
        "accepted, presented, reusable: {:?}",
        events
    );
    assert_eq!(requests(&outcome), vec![request_id, request_id, request_id]);

    let mut event_ids = Vec::new();
    match &events[0].message {
        Message::Accepted(Accepted {
            event_id,
            frame_id,
            snapshot_id,
            request_complete,
        }) => {
            assert_eq!(*frame_id, 1);
            assert!(*snapshot_id > 0);
            assert!(!request_complete);
            event_ids.push(*event_id);
        }
        other => panic!("expected accepted, got {other:?}"),
    }
    match &events[1].message {
        Message::Presented(presented) => {
            assert_eq!(presented.frame_id, 1);
            assert_eq!(presented.monotonic_time_ns, 0);
            assert!(!presented.request_complete);
            event_ids.push(presented.event_id);
        }
        other => panic!("expected presented, got {other:?}"),
    }
    match &events[2].message {
        Message::BufferReusable(reusable) => {
            assert_eq!(reusable.buffer_id, buffer_id);
            assert_eq!(reusable.buffer_generation, generation);
            assert!(
                reusable.request_complete,
                "last ticket settlement completes the request"
            );
            assert_eq!(
                reusable.reason,
                seatloom_protocol::ReuseReason::AllReadersReleased
            );
            event_ids.push(reusable.event_id);
        }
        other => panic!("expected reusable, got {other:?}"),
    }
    assert!(event_ids.windows(2).all(|pair| pair[0] < pair[1]));

    // Buffer is reusable again for a later frame.
    let outcome = h.submit_on(conn, 2, buffer_id, generation);
    assert_eq!(outcome.out.len(), 3);
    assert_eq!(
        error_reason(&h.submit_on(conn, 2, buffer_id, generation)),
        Some(Reason::Conflict)
    );
}

#[test]
fn sealed_effects_refuse_new_frames_and_activations() {
    let clock = Arc::new(ManualClock::new(NOW));
    let mut h = Harness::new(Box::new(HeadlessBackend::new(clock)));
    h.hello();
    let conn = h.activate_current();
    let (buffer_id, buffer_generation) = h.register_buffer_on(conn);

    let pause_generation = h.engine.seal_effects();
    assert!(pause_generation > 0);
    assert!(h.engine.effects_sealed());

    let outcome = h.submit_on(conn, 1, buffer_id, buffer_generation);
    assert_eq!(error_reason(&outcome), Some(Reason::Unavailable));
    assert_eq!(outcome.out.len(), 1, "a sealed frame is refused once");
    assert!(matches!(outcome.out[0].message, Message::Error(_)));

    // A freshly negotiated connection with a valid credential also cannot
    // activate while effects remain sealed.
    let clock_two = Arc::new(ManualClock::new(NOW));
    let mut h_two = Harness::new(Box::new(HeadlessBackend::new(clock_two)));
    h_two.hello();
    let credential = h_two.credential_for(PID, START, DOMAIN);
    h_two.engine.seal_effects();
    let activated = h_two.activate_on(h_two.conn, credential);
    assert_eq!(error_reason(&activated), Some(Reason::Unavailable));
    assert!(activated.close, "sealed activation closes the connection");
    assert!(matches!(activated.out[0].message, Message::Error(_)));
}

#[test]
fn submit_validates_generations_damage_fence_and_queue() {
    let clock = Arc::new(ManualClock::new(NOW));
    let mut h = Harness::new(Box::new(HeadlessBackend::new(clock)));
    h.hello();
    let conn = h.activate_current();
    let (buffer_id, generation) = h.register_buffer_on(conn);

    // Stale capability generation.
    let fence = ready_fence();
    let request_id = h.next_request(conn);
    let mut stale = match h.submit_message(1, buffer_id, generation, 1) {
        Message::SubmitBuffer(submit) => submit,
        _ => unreachable!(),
    };
    stale.capability_generation = 99;
    let outcome = h.send_on_with_id(conn, request_id, Message::SubmitBuffer(stale), vec![fence]);
    assert_eq!(error_reason(&outcome), Some(Reason::Unavailable));

    // Partial damage without known baseline requires resync.
    let fence = ready_fence();
    let request_id = h.next_request(conn);
    let mut partial = match h.submit_message(1, buffer_id, generation, 1) {
        Message::SubmitBuffer(submit) => submit,
        _ => unreachable!(),
    };
    partial.damage = vec![Rect {
        x: 0,
        y: 0,
        width: 10,
        height: 10,
    }];
    let outcome = h.send_on_with_id(
        conn,
        request_id,
        Message::SubmitBuffer(partial),
        vec![fence],
    );
    assert_eq!(error_reason(&outcome), Some(Reason::ResyncRequired));

    // Overlapping damage rects are invalid.
    let fence = ready_fence();
    let request_id = h.next_request(conn);
    let mut overlap = match h.submit_message(1, buffer_id, generation, 1) {
        Message::SubmitBuffer(submit) => submit,
        _ => unreachable!(),
    };
    overlap.damage = vec![
        Rect {
            x: 0,
            y: 0,
            width: 100,
            height: 100,
        },
        Rect {
            x: 50,
            y: 50,
            width: WIDTH as i32 - 50,
            height: HEIGHT as i32 - 50,
        },
    ];
    let outcome = h.send_on_with_id(
        conn,
        request_id,
        Message::SubmitBuffer(overlap),
        vec![fence],
    );
    assert_eq!(error_reason(&outcome), Some(Reason::Invalid));

    // Unsignaled acquire fence is not ready and is consumed (not presented).
    let (read, write_end) = not_ready_fence();
    let request_id = h.next_request(conn);
    let message = h.submit_message(1, buffer_id, generation, 1);
    let outcome = h.send_on_with_id(conn, request_id, message, vec![read]);
    assert_eq!(error_reason(&outcome), Some(Reason::NotReady));
    drop(write_end);

    // Missing fence slot is invalid.
    let request_id = h.next_request(conn);
    let message = h.submit_message(1, buffer_id, generation, 1);
    let outcome = h.send_on_with_id(conn, request_id, message, Vec::new());
    assert_eq!(error_reason(&outcome), Some(Reason::Invalid));

    // After the request completes, its id may be reused.
    let fence = ready_fence();
    let request_id = h.next_request(conn);
    let message = h.submit_message(1, buffer_id, generation, 1);
    let outcome = h.send_on_with_id(conn, request_id, message, vec![fence]);
    assert_eq!(outcome.out.len(), 3);
    assert!(matches!(outcome.out[2].message, Message::BufferReusable(_)));
    let fence = ready_fence();
    let message = h.submit_message(2, buffer_id, generation, 1);
    let outcome = h.send_on_with_id(conn, request_id, message, vec![fence]);
    assert_eq!(outcome.out.len(), 3, "completed request id is reusable");
    assert!(outcome
        .out
        .iter()
        .all(|reply| reply.request_id == request_id));
    assert!(matches!(outcome.out[0].message, Message::Accepted(_)));
    assert!(matches!(outcome.out[2].message, Message::BufferReusable(_)));

    // Queue limit backpressure with a queued backend.
    let mut q = Harness::with_config(EngineConfig::new(seat_config()), Box::new(QueuedBackend));
    q.hello();
    let conn = q.activate_current();
    let (buffer_a, generation_a) = q.register_buffer_on(conn);
    let (buffer_b, generation_b) = q.register_buffer_on(conn);
    let (buffer_c, generation_c) = q.register_buffer_on(conn);
    let pending_request = q.peek_request(conn);
    let outcome = q.submit_on(conn, 1, buffer_a, generation_a);
    assert!(matches!(outcome.out[0].message, Message::Accepted(_)));
    // Reusing an in-flight request id conflicts and sends no frame.
    let fence = ready_fence();
    let message = q.submit_message(2, buffer_b, generation_b, 1);
    let duplicate = q.send_on_with_id(conn, pending_request, message, vec![fence]);
    assert_eq!(error_reason(&duplicate), Some(Reason::Conflict));
    assert!(!duplicate.close);
    assert_eq!(duplicate.out.len(), 1);
    assert_eq!(q.engine.ticket_for_frame(conn, 2), None);
    // Same buffer while in flight conflicts.
    let outcome = q.submit_on(conn, 2, buffer_a, generation_a);
    assert_eq!(error_reason(&outcome), Some(Reason::Conflict));
    let outcome = q.submit_on(conn, 2, buffer_b, generation_b);
    assert_eq!(outcome.out.len(), 1);
    assert!(matches!(outcome.out[0].message, Message::Accepted(_)));
    // Non-monotonic frame id conflicts.
    let outcome = q.submit_on(conn, 1, buffer_c, generation_c);
    assert_eq!(error_reason(&outcome), Some(Reason::Conflict));
    // Queue full -> backpressure.
    let outcome = q.submit_on(conn, 3, buffer_c, generation_c);
    assert_eq!(error_reason(&outcome), Some(Reason::Backpressure));
}

#[test]
fn queued_frames_settle_each_ticket_before_release_and_destroy() {
    let mut h = Harness::with_config(EngineConfig::new(seat_config()), Box::new(QueuedBackend));
    h.hello();
    let conn = h.activate_current();
    let (buffer_id, generation) = h.register_buffer_on(conn);

    let submit_req = h.peek_request(conn);
    let outcome = h.submit_on(conn, 1, buffer_id, generation);
    assert_eq!(outcome.out.len(), 1);
    assert!(matches!(outcome.out[0].message, Message::Accepted(_)));
    let ticket_id = h.engine.ticket_for_frame(conn, 1).expect("ticket opened");

    // Presentation alone does not make the buffer reusable while the scanout
    // ticket is open.
    let presented = h.engine.present_queued_frame(conn, 1, 900, 12345);
    assert_eq!(presented.len(), 1);
    match &presented[0].message {
        Message::Presented(presented) => {
            assert_eq!(presented.output_frame_id, 900);
            assert_eq!(presented.monotonic_time_ns, 12345);
        }
        other => panic!("expected presented, got {other:?}"),
    }
    assert_eq!(presented[0].request_id, submit_req);

    let none = h.engine.complete_ticket(ticket_id);
    assert_eq!(none.len(), 1);
    match &none[0].message {
        Message::BufferReusable(reusable) => {
            assert_eq!(reusable.ticket_id, ticket_id);
            assert!(reusable.request_complete);
            assert_eq!(none[0].request_id, submit_req);
        }
        other => panic!("expected reusable, got {other:?}"),
    }
    // Duplicate ticket completion is a no-op.
    assert!(h.engine.complete_ticket(ticket_id).is_empty());

    // Second frame, release while scanout ticket is open, then settle.
    let outcome = h.submit_on(conn, 2, buffer_id, generation);
    assert_eq!(outcome.out.len(), 1);
    let ticket_two = h.engine.ticket_for_frame(conn, 2).expect("ticket opened");
    let release_req = h.peek_request(conn);
    let release = h.send_on(
        conn,
        Message::ReleaseBuffer(ReleaseBuffer {
            buffer_id,
            buffer_generation: generation,
        }),
    );
    assert_eq!(release.out.len(), 1);
    match &release.out[0].message {
        Message::BufferRetired(retired) => {
            assert_eq!(retired.buffer_id, buffer_id);
            assert!(!retired.request_complete);
            assert_eq!(release.out[0].request_id, release_req);
        }
        other => panic!("expected retired, got {other:?}"),
    }
    // Now presented, ticket still open: no destroyed yet.
    let presented = h.engine.present_queued_frame(conn, 2, 901, 22222);
    assert_eq!(presented.len(), 1);
    let events = h.engine.complete_ticket(ticket_two);
    let kinds: Vec<&Message> = events.iter().map(|event| &event.message).collect();
    assert!(kinds
        .iter()
        .any(|message| matches!(message, Message::BufferDestroyed(_))));
    let destroyed = events
        .iter()
        .find_map(|event| match &event.message {
            Message::BufferDestroyed(destroyed) => Some((event, destroyed)),
            _ => None,
        })
        .expect("destroyed event");
    assert_eq!(destroyed.0.request_id, release_req);
    assert!(destroyed.1.request_complete);
}

#[test]
fn close_reports_busy_until_requests_and_buffers_settle() {
    let clock = Arc::new(ManualClock::new(NOW));
    let mut h = Harness::new(Box::new(HeadlessBackend::new(clock)));
    h.hello();
    let conn = h.activate_current();
    let (buffer_id, generation) = h.register_buffer_on(conn);

    let outcome = h.send_on(conn, Message::Close);
    assert_eq!(error_reason(&outcome), Some(Reason::Busy));
    assert!(!outcome.close);

    let outcome = h.submit_on(conn, 1, buffer_id, generation);
    assert_eq!(outcome.out.len(), 3);

    // Active buffer blocks close even with no outstanding requests.
    let outcome = h.send_on(conn, Message::Close);
    assert_eq!(error_reason(&outcome), Some(Reason::Busy));

    let release = h.send_on(
        conn,
        Message::ReleaseBuffer(ReleaseBuffer {
            buffer_id,
            buffer_generation: generation,
        }),
    );
    assert_eq!(release.out.len(), 2);
    let outcome = h.send_on(conn, Message::Close);
    assert!(outcome.close);
    assert!(matches!(outcome.out[0].message, Message::CloseAck));
}

#[test]
fn revoke_seals_new_submits_and_settles_old_accounts_only() {
    let mut h = Harness::with_config(EngineConfig::new(seat_config()), Box::new(QueuedBackend));
    h.hello();
    let conn = h.activate_current();
    let (buffer_one, generation_one) = h.register_buffer_on(conn);
    let (buffer_two, generation_two) = h.register_buffer_on(conn);

    // Frame 1 presented with its ticket still open; frame 2 queued.
    let submit_one = h.peek_request(conn);
    let outcome = h.submit_on(conn, 1, buffer_one, generation_one);
    assert_eq!(outcome.out.len(), 1);
    let ticket_one = h.engine.ticket_for_frame(conn, 1).expect("ticket one");
    let presented = h.engine.present_queued_frame(conn, 1, 100, 1000);
    assert_eq!(presented[0].request_id, submit_one);
    let submit_two = h.peek_request(conn);
    let outcome = h.submit_on(conn, 2, buffer_two, generation_two);
    assert_eq!(outcome.out.len(), 1);

    let revoked_events = h
        .engine
        .revoke_domain(DOMAIN, Reason::Unavailable)
        .expect("revoke");
    assert_eq!(revoked_events.len(), 1);
    let events = revoked_events[0].events.clone();
    assert_eq!(
        events[0].request_id, 0,
        "revoked is a connection-level event"
    );
    match &events[0].message {
        Message::Revoked(revoked) => {
            assert_eq!(revoked.domain_id, DOMAIN);
            assert!(revoked.authorization_generation > 1);
            assert!(revoked.barrier_id > 0);
        }
        other => panic!("expected revoked, got {other:?}"),
    }
    let discarded = events
        .iter()
        .find_map(|event| match &event.message {
            Message::Discarded(discarded) => Some((event, discarded)),
            _ => None,
        })
        .expect("discarded for queued frame");
    assert_eq!(discarded.0.request_id, submit_two);
    assert_eq!(discarded.1.frame_id, 2);
    assert_eq!(discarded.1.reason, DiscardReason::Revoked);
    assert!(!discarded.1.request_complete);
    assert!(
        !events
            .iter()
            .any(|event| matches!(event.message, Message::BufferReusable(_))),
        "a frame handed to the backend must stay isolated, never reusable"
    );
    // Its reader ticket is quarantined, so the completion settles nothing.
    let ticket_two = h.engine.ticket_for_frame(conn, 2).expect("ticket two");
    assert!(h.engine.complete_ticket(ticket_two).is_empty());
    // A frame from the old authorization cannot present after revocation.
    assert!(h.engine.present_queued_frame(conn, 2, 101, 1001).is_empty());
    assert!(!events
        .iter()
        .any(|event| event.request_id == submit_one
            && matches!(event.message, Message::Discarded(_))));

    // New submits are sealed.
    let outcome = h.submit_on(conn, 3, buffer_one, generation_one);
    assert_eq!(error_reason(&outcome), Some(Reason::Unavailable));

    // Old presented ticket still settles on its old account.
    let settled = h.engine.complete_ticket(ticket_one);
    assert_eq!(settled.len(), 1);
    match &settled[0].message {
        Message::BufferReusable(reusable) => {
            assert_eq!(reusable.frame_id, 1);
            assert!(reusable.request_complete);
            assert_eq!(settled[0].request_id, submit_one);
        }
        other => panic!("expected reusable, got {other:?}"),
    }

    // A new grant is not needed; the control plane can issue a new credential
    // now that the old generation is sealed, and a new connection activates.
    let credential = h.credential_for(PID, START, DOMAIN);
    let new_conn = h.engine.open_connection(peer());
    h.hello_on(new_conn);
    let outcome = h.activate_on(new_conn, credential);
    assert!(!outcome.close);
    match &outcome.out[0].message {
        Message::ProducerActive(active) => {
            assert_eq!(active.authorization_generation, 2);
        }
        other => panic!("expected producer active, got {other:?}"),
    }
}

#[test]
fn disconnect_isolates_open_storage_without_reusable_events() {
    let mut h = Harness::with_config(EngineConfig::new(seat_config()), Box::new(QueuedBackend));
    h.hello();
    let conn = h.activate_current();
    let (buffer_id, generation) = h.register_buffer_on(conn);
    let _ = h.submit_on(conn, 1, buffer_id, generation);
    let ticket_id = h.engine.ticket_for_frame(conn, 1).expect("ticket");
    let presented = h.engine.present_queued_frame(conn, 1, 100, 1000);
    assert_eq!(presented.len(), 1);

    h.engine.disconnect(conn);
    assert_eq!(h.engine.quarantined_count(), 1);
    assert!(h.engine.active_producer(DOMAIN).is_none());
    assert!(
        h.engine.complete_ticket(ticket_id).is_empty(),
        "no events after disconnect"
    );
    assert_eq!(
        h.engine.quarantined_ticket_ids(),
        Vec::<u64>::new(),
        "storage isolation must not quarantine the open ticket accounts"
    );

    // A new producer can be granted and activated for the same domain.
    let credential = h.credential_for(PID, START, DOMAIN);
    let new_conn = h.engine.open_connection(peer());
    h.hello_on(new_conn);
    let outcome = h.activate_on(new_conn, credential);
    assert!(!outcome.close);
    assert!(h.engine.active_producer(DOMAIN).is_some());
}

#[test]
fn credential_issuance_requires_proof_role_and_no_active_producer() {
    let mut h = Harness::new(Box::new(QueuedBackend));

    // Unknown process instance.
    let bad_proof = h.engine.issue_credential(IssueRequest {
        login_instance: LOGIN,
        login_generation: LOGIN_GEN,
        process_pid: PID,
        process_start_time: START + 1,
        role: 1,
        purpose: 1,
        domain: DOMAIN,
        seat: SEAT,
    });
    assert!(bad_proof.is_err());

    // Unknown login instance.
    let bad_login = h.engine.issue_credential(IssueRequest {
        login_instance: 12345,
        login_generation: LOGIN_GEN,
        process_pid: PID,
        process_start_time: START,
        role: 1,
        purpose: 1,
        domain: DOMAIN,
        seat: SEAT,
    });
    assert!(bad_login.is_err());

    // Wrong role is invalid.
    let bad_role = h.engine.issue_credential(IssueRequest {
        login_instance: LOGIN,
        login_generation: LOGIN_GEN,
        process_pid: PID,
        process_start_time: START,
        role: 9,
        purpose: 1,
        domain: DOMAIN,
        seat: SEAT,
    });
    assert_eq!(bad_role.unwrap_err(), seatloom_core::ControlError::Invalid);

    // Grant validation.
    let mut h = Harness::new(Box::new(QueuedBackend));
    assert!(h
        .engine
        .grant_login(LoginGrant {
            login_instance: 5,
            login_generation: 1,
            domain: 6,
            seat: SEAT,
            uid: UID,
            authorized_outputs: Some(vec!["missing".to_string()]),
        })
        .is_err());
    assert!(h
        .engine
        .grant_login(LoginGrant {
            login_instance: 5,
            login_generation: 1,
            domain: 6,
            seat: SEAT + 1,
            uid: UID,
            authorized_outputs: None,
        })
        .is_err());

    // Once a producer is active no new credential is issued until revoked.
    let (conn, _) = h.connect_and_activate();
    let request = IssueRequest {
        login_instance: LOGIN,
        login_generation: LOGIN_GEN,
        process_pid: PID,
        process_start_time: START,
        role: 1,
        purpose: 1,
        domain: DOMAIN,
        seat: SEAT,
    };
    assert!(h.engine.issue_credential(request.clone()).is_err());
    h.engine
        .revoke_domain(DOMAIN, Reason::Unavailable)
        .expect("revoke");
    assert!(h.engine.issue_credential(request).is_ok());
    let _ = conn;
}

#[test]
fn engine_config_is_validated() {
    let empty = SeatConfig {
        seat_id: SEAT,
        outputs: Vec::new(),
    };
    let clock = Arc::new(ManualClock::new(NOW));
    let verifier = Arc::new(StaticProcessVerifier::new());
    let signer = CredentialSigner::new([1u8; 32], 1);
    assert!(Engine::new(
        EngineConfig::new(empty),
        clock.clone(),
        verifier.clone(),
        signer.clone(),
        Box::new(QueuedBackend)
    )
    .is_err());

    let duplicate = SeatConfig {
        seat_id: SEAT,
        outputs: vec![
            OutputConfig::standard("primary", WIDTH, HEIGHT),
            OutputConfig::standard("primary", 640, 480),
        ],
    };
    assert!(Engine::new(
        EngineConfig::new(duplicate),
        clock.clone(),
        verifier.clone(),
        signer.clone(),
        Box::new(QueuedBackend)
    )
    .is_err());

    let mut cfg = EngineConfig::new(seat_config());
    cfg.credential_ttl_ns = 31_000_000_000;
    assert!(Engine::new(cfg, clock, verifier, signer, Box::new(QueuedBackend)).is_err());
}

#[test]
fn non_fd_requests_reject_attached_descriptors() {
    // HELLO cannot carry descriptors.
    let mut h = Harness::new(Box::new(QueuedBackend));
    let fence = ready_fence();
    let conn = h.conn;
    let request_id = h.next_request(conn);
    let outcome = h.send_on_with_id(
        conn,
        request_id,
        hello_message(&["buffer.v1"], &[]),
        vec![fence],
    );
    assert_eq!(error_reason(&outcome), Some(Reason::Invalid));
    assert!(outcome.close);

    // Activation with a descriptor attached is invalid and closes.
    let mut h = Harness::new(Box::new(QueuedBackend));
    h.hello();
    let credential = h.credential_for(PID, START, DOMAIN);
    let fence = ready_fence();
    let outcome = h.send_fds(
        Message::ActivateProducer(seatloom_protocol::ActivateProducer { credential }),
        vec![fence],
    );
    assert_eq!(error_reason(&outcome), Some(Reason::Invalid));
    assert!(outcome.close);

    // Output queries, release and close cannot carry descriptors either.
    let mut h = Harness::new(Box::new(QueuedBackend));
    h.hello();
    let conn = h.activate_current();
    for message in [
        Message::GetOutputs,
        Message::GetCapabilities(seatloom_protocol::GetCapabilities {
            output_id: 1,
            output_generation: 1,
        }),
        Message::ReleaseBuffer(ReleaseBuffer {
            buffer_id: 1,
            buffer_generation: 1,
        }),
        Message::Close,
    ] {
        let fence = ready_fence();
        let label = format!("{message:?}");
        let outcome = h.send_on_with_id(conn, 50, message, vec![fence]);
        assert_eq!(error_reason(&outcome), Some(Reason::Invalid), "{label}");
        assert!(outcome.close, "{label}");
    }
}

#[test]
fn damage_overlap_rejects_non_adjacent_rectangles() {
    let clock = Arc::new(ManualClock::new(NOW));
    let mut h = Harness::new(Box::new(HeadlessBackend::new(clock)));
    h.hello();
    let conn = h.activate_current();
    let (buffer_id, generation) = h.register_buffer_on(conn);

    // A (0..1000), B (1812..1820) and C (900..1812) cover the full frame
    // exactly in total area, but A and C are non-adjacent and overlap.
    let mut submit = match h.submit_message(1, buffer_id, generation, 1) {
        Message::SubmitBuffer(submit) => submit,
        _ => unreachable!(),
    };
    submit.damage = vec![
        Rect {
            x: 0,
            y: 0,
            width: 1000,
            height: HEIGHT as i32,
        },
        Rect {
            x: 1812,
            y: 0,
            width: 8,
            height: HEIGHT as i32,
        },
        Rect {
            x: 900,
            y: 0,
            width: 912,
            height: HEIGHT as i32,
        },
    ];
    let fence = ready_fence();
    let request_id = h.next_request(conn);
    let outcome = h.send_on_with_id(conn, request_id, Message::SubmitBuffer(submit), vec![fence]);
    assert_eq!(error_reason(&outcome), Some(Reason::Invalid));
    assert!(!outcome.close);
}

#[test]
fn standard_output_advertises_no_unverified_refresh_range() {
    let output = OutputConfig::standard("primary", 640, 480);
    assert_eq!(output.refresh_min_mhz, 0);
    assert_eq!(output.refresh_max_mhz, 0);
}

#[test]
fn input_change_notifies_only_affected_mixed_producers_in_one_engine() {
    let mut h = Harness::new(Box::new(QueuedBackend));
    h.engine.set_input_enabled(true);

    // Affected producer: Buffer plus optional input.
    let input_conn = h.engine.open_connection(peer());
    let outcome = h.send_on(input_conn, hello_message(&["buffer.v1"], &["input.v1"]));
    assert!(!outcome.close);
    match &outcome.out[0].message {
        Message::Welcome(welcome) => assert!(
            welcome.capabilities.iter().any(|cap| cap == "input.v1"),
            "input.v1 must negotiate while routing is effective"
        ),
        other => panic!("expected welcome, got {other:?}"),
    }
    let credential = h.credential_for(PID, START, h.domain);
    assert!(!h.activate_on(input_conn, credential).close);
    assert!(h.engine.connection_input_capability(input_conn));

    // Buffer-only producer on its own login/domain in the same Engine.
    h.engine
        .grant_login(LoginGrant {
            login_instance: 2,
            login_generation: 1,
            domain: 2,
            seat: SEAT,
            uid: UID,
            authorized_outputs: None,
        })
        .expect("second login");
    let buffer_conn = h.engine.open_connection(peer());
    assert!(
        !h.send_on(buffer_conn, hello_message(&["buffer.v1"], &[]))
            .close
    );
    let credential = h
        .engine
        .issue_credential(IssueRequest {
            login_instance: 2,
            login_generation: 1,
            process_pid: PID,
            process_start_time: START,
            role: 1,
            purpose: 1,
            domain: 2,
            seat: SEAT,
        })
        .expect("credential");
    assert!(!h.activate_on(buffer_conn, credential).close);

    let outputs: Vec<(u64, u32, u32)> = h
        .engine
        .support_report()
        .outputs
        .iter()
        .map(|output| {
            (
                output.output_id,
                output.generation,
                output.capability_generation,
            )
        })
        .collect();

    // Withdrawal reaches only the affected connection; the output capability
    // generation stays valid for everyone.
    let deliveries = h.engine.set_input_enabled(false);
    assert_eq!(
        deliveries.len(),
        1,
        "Buffer-only producer must not be notified"
    );
    assert_eq!(deliveries[0].connection, input_conn);
    assert!(!h.engine.connection_input_capability(input_conn));
    assert_eq!(
        deliveries[0].events.len(),
        outputs.len(),
        "one event per authorized output"
    );
    let mut seen_outputs = Vec::new();
    for event in &deliveries[0].events {
        assert_eq!(event.request_id, 0, "capability events carry no request");
        match &event.message {
            Message::CapabilitiesChanged(changed) => {
                seen_outputs.push(changed.output_id);
                assert_eq!(
                    changed.capabilities,
                    vec!["buffer.v1".to_string()],
                    "the event must carry the new effective set"
                );
                assert_eq!(
                    changed.negotiated_generation, 2,
                    "the effective set advances its own generation"
                );
                let expected = outputs
                    .iter()
                    .find(|(id, _, _)| *id == changed.output_id)
                    .expect("authorized output");
                assert_eq!(changed.output_generation, expected.1);
            }
            other => panic!("expected capabilities_changed, got {other:?}"),
        }
    }
    assert_eq!(
        seen_outputs,
        outputs.iter().map(|(id, _, _)| *id).collect::<Vec<_>>()
    );

    // Buffer-only producer keeps submitting with its unchanged snapshot.
    let (buffer_id, generation) = h.register_buffer_on(buffer_conn);
    let outcome = h.submit_on(buffer_conn, 1, buffer_id, generation);
    assert!(
        matches!(outcome.out[0].message, Message::Accepted(_)),
        "a Buffer-only producer must keep submitting: {:?}",
        outcome.out[0].message
    );
    assert_eq!(
        h.engine.support_report().outputs[0].capability_generation,
        outputs[0].2,
        "the output-scoped generation must not move with input routing"
    );

    // The affected producer re-queries, sees input.v1 gone and submits.
    let outcome = h.send_on(
        input_conn,
        Message::GetCapabilities(seatloom_protocol::GetCapabilities {
            output_id: 1,
            output_generation: 1,
        }),
    );
    match &outcome.out[0].message {
        Message::Capabilities(caps) => assert_eq!(
            caps.capabilities,
            vec!["buffer.v1".to_string()],
            "a re-query must reveal the withdrawal"
        ),
        other => panic!("expected capabilities, got {other:?}"),
    }
    let (buffer_id, generation) = h.register_buffer_on(input_conn);
    let outcome = h.submit_on(input_conn, 1, buffer_id, generation);
    assert!(matches!(outcome.out[0].message, Message::Accepted(_)));

    // Recovery: the affected producer learns the new set and keeps submitting.
    let deliveries = h.engine.set_input_enabled(true);
    assert_eq!(deliveries.len(), 1);
    assert_eq!(deliveries[0].connection, input_conn);
    assert_eq!(deliveries[0].events.len(), outputs.len());
    assert!(h.engine.connection_input_capability(input_conn));
    for event in &deliveries[0].events {
        assert_eq!(event.request_id, 0, "capability events carry no request");
        match &event.message {
            Message::CapabilitiesChanged(changed) => {
                assert_eq!(
                    changed.capabilities,
                    vec!["buffer.v1".to_string(), "input.v1".to_string()]
                );
                assert_eq!(
                    changed.negotiated_generation, 3,
                    "each real change advances the connection generation"
                );
            }
            other => panic!("expected capabilities_changed, got {other:?}"),
        }
    }
    let (buffer_id, generation) = h.register_buffer_on(input_conn);
    let outcome = h.submit_on(input_conn, 2, buffer_id, generation);
    assert!(matches!(outcome.out[0].message, Message::Accepted(_)));

    // Unrelated output generations never moved.
    let after: Vec<(u64, u32, u32)> = h
        .engine
        .support_report()
        .outputs
        .iter()
        .map(|output| {
            (
                output.output_id,
                output.generation,
                output.capability_generation,
            )
        })
        .collect();
    assert_eq!(after, outputs);
}

#[test]
fn activation_replays_a_capability_change_that_happened_while_negotiating() {
    let mut h = Harness::new(Box::new(QueuedBackend));
    h.engine.set_input_enabled(true);
    let conn = h.engine.open_connection(peer());
    let outcome = h.send_on(conn, hello_message(&["buffer.v1"], &["input.v1"]));
    assert!(!outcome.close);
    match &outcome.out[0].message {
        Message::Welcome(welcome) => assert!(welcome
            .capabilities
            .iter()
            .any(|capability| capability == "input.v1")),
        other => panic!("expected welcome, got {other:?}"),
    }

    // Optional input is withdrawn while the connection is still negotiating:
    // this produces no event (it was not active), so activation must replay it.
    h.engine.set_input_enabled(false);
    let credential = h.credential_for(PID, START, h.domain);
    let outcome = h.activate_on(conn, credential);
    assert!(!outcome.close, "optional loss must not refuse activation");
    assert!(matches!(outcome.out[0].message, Message::ProducerActive(_)));
    let outputs = h.engine.support_report().outputs.len();
    assert_eq!(
        outcome.out.len(),
        1 + outputs,
        "one catch-up event per authorized output"
    );
    for event in &outcome.out[1..] {
        assert_eq!(event.request_id, 0);
        match &event.message {
            Message::CapabilitiesChanged(changed) => {
                assert_eq!(changed.capabilities, vec!["buffer.v1".to_string()]);
                assert_eq!(changed.negotiated_generation, 2);
            }
            other => panic!("expected capabilities_changed, got {other:?}"),
        }
    }
    assert!(!h.engine.connection_input_capability(conn));

    // The producer starts from the replayed set and submits Buffer normally.
    let (buffer_id, generation) = h.register_buffer_on(conn);
    let outcome = h.submit_on(conn, 1, buffer_id, generation);
    assert!(matches!(outcome.out[0].message, Message::Accepted(_)));
}

#[test]
fn required_input_withdrawn_between_welcome_and_activate_is_refused() {
    let mut h = Harness::new(Box::new(QueuedBackend));
    h.engine.set_input_enabled(true);
    let conn = h.engine.open_connection(peer());
    let outcome = h.send_on(conn, hello_message(&["buffer.v1", "input.v1"], &[]));
    assert!(!outcome.close);
    match &outcome.out[0].message {
        Message::Welcome(welcome) => assert!(welcome
            .capabilities
            .iter()
            .any(|capability| capability == "input.v1")),
        other => panic!("expected welcome, got {other:?}"),
    }

    h.engine.set_input_enabled(false);
    let credential = h.credential_for(PID, START, h.domain);
    let outcome = h.activate_on(conn, credential);
    assert!(outcome.close, "activation must not succeed silently");
    assert_eq!(error_reason(&outcome), Some(Reason::Unsupported));
    assert!(h
        .engine
        .support_report()
        .refused
        .iter()
        .any(|entry| entry.wire == "input.v1"));
}
