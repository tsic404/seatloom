use std::collections::HashMap;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::FileExt;
use std::sync::{Arc, Mutex};

use nix::unistd::{pipe, write};
use seatloom_core::credential::CredentialSigner;
use seatloom_core::{
    BackendDecision, BackendFrame, DeviceEvent, DeviceResumeProof, Engine, EngineConfig,
    EvidenceBackend, FlipEvidence, HandleOutcome, HeadlessBackend, HostRecoveryError,
    HostWindowBinding, Inbound, InputEvent, InputKind, InputTrust, IssueRequest, LoginGrant,
    ManualClock, OutputConfig, PeerIdentity, PresentationBackend, QueuedBackend, ResumeTarget,
    RouteDecision, RouteTarget, ScanoutStopEvidence, SeatConfig, SeatState, StaticProcessVerifier,
    TransitionProof, TrustedLayerKind, FOURCC_XR24,
};
use seatloom_protocol::{
    pixel_content_digest, BufferDescriptor, BufferRegistered, DiscardReason, Message, PlaneDesc,
    Reason, Rect, ReleaseBuffer, SubmitBuffer,
};

const SEAT: u64 = 1;
const LOGIN: u64 = 42;
const DOMAIN: u64 = 7;
const PID: u32 = 100;
const START: u64 = 555;
const PID2: u32 = 101;
const START2: u64 = 556;
const PID3: u32 = 102;
const START3: u64 = 557;
const UID: u32 = 1000;
const WIDTH: u32 = 640;
const HEIGHT: u32 = 480;
const STRIDE: u32 = WIDTH * 4;

fn zero_buffer_digest() -> u64 {
    let file = tempfile::tempfile().expect("digest file");
    let len = u64::from(STRIDE) * u64::from(HEIGHT);
    file.set_len(len).expect("digest size");
    pixel_content_digest(file.as_fd(), 0, len).expect("zero digest")
}

fn output(configure: impl FnOnce(&mut OutputConfig)) -> SeatConfig {
    let mut primary = OutputConfig::standard("primary", WIDTH, HEIGHT);
    configure(&mut primary);
    SeatConfig {
        seat_id: SEAT,
        outputs: vec![primary],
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

fn peer_instance(pid: u32, start_time: u64) -> PeerIdentity {
    PeerIdentity {
        pid,
        uid: UID,
        gid: UID,
        start_time: Some(start_time),
    }
}

fn ready_fence() -> OwnedFd {
    let (read, write_end) = pipe().expect("pipe");
    write(write_end.as_fd(), b"x").expect("signal fence");
    drop(write_end);
    read
}

struct Harness {
    engine: Engine,
    clock: Arc<ManualClock>,
    requests: HashMap<u64, u64>,
    conn: u64,
}

#[derive(Clone, Copy)]
struct HostFrameIdentity {
    host_generation: [u8; 16],
    launch_id: [u8; 16],
    window: u64,
    view: u64,
    host_hit_revision: u64,
}

impl Harness {
    fn new(
        configure: impl FnOnce(&mut OutputConfig),
        backend: Box<dyn PresentationBackend>,
    ) -> Self {
        let mut harness = Self::base(configure, backend);
        let credential = harness
            .engine
            .issue_credential(IssueRequest {
                login_instance: LOGIN,
                login_generation: 1,
                process_pid: PID,
                process_start_time: START,
                role: 1,
                purpose: 1,
                domain: DOMAIN,
                seat: SEAT,
            })
            .expect("credential");
        let outcome = harness.send(Message::ActivateProducer(
            seatloom_protocol::ActivateProducer { credential },
        ));
        assert!(matches!(outcome.out[0].message, Message::ProducerActive(_)));
        harness
    }

    fn base(
        configure: impl FnOnce(&mut OutputConfig),
        backend: Box<dyn PresentationBackend>,
    ) -> Self {
        let clock = Arc::new(ManualClock::new(1_000_000_000));
        let verifier = Arc::new(StaticProcessVerifier::new());
        verifier.add(PID, START, UID);
        verifier.add(PID2, START2, UID);
        verifier.add(PID3, START3, UID);
        let mut engine = Engine::new(
            EngineConfig::new(output(configure)),
            clock.clone(),
            verifier,
            CredentialSigner::new([7u8; 32], 3),
            backend,
        )
        .expect("engine");
        engine
            .grant_login(LoginGrant {
                login_instance: LOGIN,
                login_generation: 1,
                domain: DOMAIN,
                seat: SEAT,
                uid: UID,
                authorized_outputs: None,
            })
            .expect("grant");
        let conn = engine.open_connection(peer());
        let mut harness = Harness {
            engine,
            clock,
            requests: HashMap::new(),
            conn,
        };
        harness.hello();
        harness
    }

    fn next_request_on(&mut self, connection: u64) -> u64 {
        let entry = self.requests.entry(connection).or_insert(0);
        *entry += 1;
        *entry
    }

    fn send_on(&mut self, connection: u64, message: Message, fds: Vec<OwnedFd>) -> HandleOutcome {
        let request_id = self.next_request_on(connection);
        self.engine.handle(
            connection,
            Inbound {
                message,
                request_id,
                generation: 0,
                fds,
            },
        )
    }

    fn send_with(&mut self, message: Message, fds: Vec<OwnedFd>) -> HandleOutcome {
        self.send_on(self.conn, message, fds)
    }

    fn send(&mut self, message: Message) -> HandleOutcome {
        self.send_with(message, Vec::new())
    }

    /// Open a bypassed connection and negotiate it; no producer activates.
    fn open_hello(&mut self) -> u64 {
        let conn = self.engine.open_connection(peer());
        let outcome = self.engine.handle(
            conn,
            Inbound {
                message: Message::Hello(seatloom_protocol::Hello {
                    versions: vec![seatloom_protocol::VersionRange {
                        major: 1,
                        minor_min: 0,
                        minor_max: 2,
                    }],
                    required: vec!["buffer.v1".to_string()],
                    optional: Vec::new(),
                }),
                request_id: 1,
                generation: 0,
                fds: Vec::new(),
            },
        );
        assert!(matches!(outcome.out[0].message, Message::Welcome(_)));
        conn
    }

    fn hello(&mut self) {
        let outcome = self.send(Message::Hello(seatloom_protocol::Hello {
            versions: vec![seatloom_protocol::VersionRange {
                major: 1,
                minor_min: 0,
                minor_max: 2,
            }],
            required: vec!["buffer.v1".to_string()],
            optional: Vec::new(),
        }));
        assert!(matches!(outcome.out[0].message, Message::Welcome(_)));
    }

    fn register_buffer(&mut self) -> (u64, u32) {
        self.register_buffer_on(self.conn)
    }

    fn register_buffer_on(&mut self, connection: u64) -> (u64, u32) {
        self.register_buffer_with_mark_on(connection, None)
    }

    fn register_buffer_with_mark_on(&mut self, connection: u64, mark: Option<u8>) -> (u64, u32) {
        let file = tempfile::tempfile().expect("temp file");
        file.set_len((STRIDE as u64) * (HEIGHT as u64))
            .expect("size");
        if let Some(mark) = mark {
            file.write_at(&[mark], 0).expect("mark pixels");
        }
        let outcome = self.send_on(
            connection,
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
        match outcome.out[0].message.clone() {
            Message::BufferRegistered(BufferRegistered {
                buffer_id,
                buffer_generation,
            }) => (buffer_id, buffer_generation),
            other => panic!("expected buffer registered, got {other:?}"),
        }
    }

    fn submit(
        &mut self,
        frame_id: u64,
        buffer_id: u64,
        buffer_generation: u32,
        output_generation: u32,
        capability_generation: u32,
    ) -> HandleOutcome {
        self.submit_on(
            self.conn,
            frame_id,
            buffer_id,
            buffer_generation,
            output_generation,
            capability_generation,
        )
    }

    fn submit_on(
        &mut self,
        connection: u64,
        frame_id: u64,
        buffer_id: u64,
        buffer_generation: u32,
        output_generation: u32,
        capability_generation: u32,
    ) -> HandleOutcome {
        self.send_on(
            connection,
            Message::SubmitBuffer(SubmitBuffer {
                frame_id,
                output_id: 1,
                output_generation,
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
            }),
            vec![ready_fence()],
        )
    }

    /// Open a new connection for a distinct, verified renderer instance and
    /// activate it with a fresh credential.
    fn connect_producer_instance(&mut self, pid: u32, start_time: u64) -> u64 {
        let credential = self
            .engine
            .issue_credential(IssueRequest {
                login_instance: LOGIN,
                login_generation: 1,
                process_pid: pid,
                process_start_time: start_time,
                role: 1,
                purpose: 1,
                domain: DOMAIN,
                seat: SEAT,
            })
            .expect("replacement credential");
        self.connect_producer_with_credential(pid, start_time, credential)
    }

    fn connect_producer_with_credential(
        &mut self,
        pid: u32,
        start_time: u64,
        credential: Vec<u8>,
    ) -> u64 {
        let (connection, outcome) = self.activate_with_credential(pid, start_time, credential);
        assert!(matches!(outcome.out[0].message, Message::ProducerActive(_)));
        connection
    }

    fn activate_with_credential(
        &mut self,
        pid: u32,
        start_time: u64,
        credential: Vec<u8>,
    ) -> (u64, HandleOutcome) {
        let connection = self.engine.open_connection(peer_instance(pid, start_time));
        let hello = self.engine.handle(
            connection,
            Inbound {
                message: Message::Hello(seatloom_protocol::Hello {
                    versions: vec![seatloom_protocol::VersionRange {
                        major: 1,
                        minor_min: 0,
                        minor_max: 2,
                    }],
                    required: vec!["buffer.v1".to_string()],
                    optional: Vec::new(),
                }),
                request_id: 1,
                generation: 0,
                fds: Vec::new(),
            },
        );
        assert!(matches!(hello.out[0].message, Message::Welcome(_)));
        let outcome = self.engine.handle(
            connection,
            Inbound {
                message: Message::ActivateProducer(seatloom_protocol::ActivateProducer {
                    credential,
                }),
                request_id: 2,
                generation: 0,
                fds: Vec::new(),
            },
        );
        (connection, outcome)
    }

    fn submit_with_host_identity(
        &mut self,
        connection: u64,
        frame_id: u64,
        buffer_id: u64,
        buffer_generation: u32,
        identity: HostFrameIdentity,
    ) -> HandleOutcome {
        self.send_on(
            connection,
            Message::SubmitBuffer(SubmitBuffer {
                frame_id,
                output_id: 1,
                output_generation: 1,
                capability_generation: 1,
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
                host_generation: Some(identity.host_generation),
                launch_id: Some(identity.launch_id),
                window: Some(identity.window),
                view: Some(identity.view),
                host_hit_revision: Some(identity.host_hit_revision),
            }),
            vec![ready_fence()],
        )
    }
}

fn error_reason(outcome: &HandleOutcome) -> Option<Reason> {
    match &outcome.out.first()?.message {
        Message::Error(error) => Some(error.reason),
        _ => None,
    }
}

fn kinds(outcome: &HandleOutcome) -> Vec<&'static str> {
    outcome
        .out
        .iter()
        .map(|wire| match &wire.message {
            Message::Accepted(_) => "accepted",
            Message::Presented(_) => "presented",
            Message::Discarded(_) => "discarded",
            Message::BufferReusable(_) => "reusable",
            Message::Error(_) => "error",
            _ => "other",
        })
        .collect()
}

#[test]
fn trusted_layer_blocks_direct_scanout_and_quarantines_output() {
    let mut h = Harness::new(
        |_| {},
        Box::new(HeadlessBackend::new(Arc::new(ManualClock::new(0)))),
    );
    let (buffer_id, buffer_generation) = h.register_buffer();
    h.engine
        .show_trusted_layer(1, TrustedLayerKind::Greeter, 1, true, true)
        .expect("greeter layer");

    let outcome = h.submit(1, buffer_id, buffer_generation, 1, 1);
    assert_eq!(error_reason(&outcome), Some(Reason::Unavailable));
    assert!(h.engine.is_output_quarantined(1));
    assert!(h.engine.system().is_normal_input_sealed());
    assert!(h
        .engine
        .trace()
        .events()
        .iter()
        .any(|event| event.event_name == seatloom_core::TraceName::OutputQuarantined));

    // Only a new output generation leaves quarantine; old generation stays
    // isolated and old frames cannot present.
    assert!(h.engine.reprobe_output(1, 2));
    assert!(!h.engine.is_output_quarantined(1));
    assert!(!h.engine.reprobe_output(1, 2));
}

#[test]
fn full_system_composition_presents_then_releases_after_all_readers() {
    let mut h = Harness::new(
        |output| {
            output.direct_scanout = true;
            output.plane_composition = false;
            output.full_system_composition = true;
        },
        Box::new(DeferredCopyBackend),
    );
    let (buffer_id, buffer_generation) = h.register_buffer();
    h.engine
        .show_trusted_layer(1, TrustedLayerKind::LockScreen, 1, true, true)
        .expect("lock layer");

    let outcome = h.submit(1, buffer_id, buffer_generation, 1, 1);
    assert_eq!(kinds(&outcome), vec!["accepted", "presented"]);
    // Trusted coverage is proven only after the actual flip.
    assert!(h.engine.system().trusted_coverage_proven(1, 1));

    let tickets = h.engine.tickets_for_frame(h.conn, 1);
    let copy = tickets
        .iter()
        .find(|(_, kind)| *kind == seatloom_core::ConsumerKind::Copy)
        .map(|(id, _)| *id)
        .expect("copy reader ticket");
    // The scanout reader settled on flip; the copy reader is still open, so
    // storage is not reusable yet.
    let settled = h.engine.complete_ticket(copy);
    assert_eq!(settled.len(), 1);
    assert!(matches!(settled[0].message, Message::BufferReusable(_)));
    assert!(h
        .engine
        .trace()
        .events()
        .iter()
        .any(|event| event.event_name == seatloom_core::TraceName::BufferReusable));

    // A lock with both proofs completes; the missing stop-scan proof does not.
    let step = h
        .engine
        .system_mut()
        .lock(seatloom_core::TransitionProof::complete(true, true));
    assert_eq!(step.state, seatloom_core::SeatState::Locked);
    assert!(h.engine.system().is_normal_input_sealed());
}

#[test]
fn headless_full_composition_settles_all_readers_and_reuses_storage() {
    let mut h = Harness::new(
        |output| {
            output.direct_scanout = false;
            output.plane_composition = false;
            output.full_system_composition = true;
        },
        Box::new(HeadlessBackend::new(Arc::new(ManualClock::new(0)))),
    );
    let (buffer_id, buffer_generation) = h.register_buffer();
    h.engine
        .show_trusted_layer(1, TrustedLayerKind::LockScreen, 1, true, true)
        .expect("lock layer");
    let outcome = h.submit(1, buffer_id, buffer_generation, 1, 1);
    assert_eq!(kinds(&outcome), vec!["accepted", "presented", "reusable"]);
}

#[test]
fn plane_composition_is_selected_when_verified() {
    let mut h = Harness::new(
        |output| {
            output.direct_scanout = true;
            output.plane_composition = true;
            output.full_system_composition = false;
        },
        Box::new(HeadlessBackend::new(Arc::new(ManualClock::new(0)))),
    );
    let (buffer_id, buffer_generation) = h.register_buffer();
    h.engine
        .show_trusted_layer(1, TrustedLayerKind::SafetyBase, 1, true, true)
        .expect("safety base");
    let outcome = h.submit(1, buffer_id, buffer_generation, 1, 1);
    assert_eq!(kinds(&outcome), vec!["accepted", "presented", "reusable"]);
}

#[test]
fn non_flip_evidence_never_reports_presented() {
    for evidence in [
        FlipEvidence::TestOnlyCommit,
        FlipEvidence::WorkerComplete,
        FlipEvidence::ProtocolAck,
    ] {
        let mut h = Harness::new(|_| {}, Box::new(EvidenceBackend::new(evidence.clone())));
        let (buffer_id, buffer_generation) = h.register_buffer();
        let outcome = h.submit(1, buffer_id, buffer_generation, 1, 1);
        let kinds = kinds(&outcome);
        assert!(
            !kinds.contains(&"presented"),
            "evidence {evidence:?} must not present: {kinds:?}"
        );
        assert!(kinds.contains(&"accepted"));
        assert!(kinds.contains(&"discarded"));
        assert!(h
            .engine
            .trace()
            .events()
            .iter()
            .all(|event| event.event_name != seatloom_core::TraceName::FramePresented));
        let discarded = outcome
            .out
            .iter()
            .find_map(|wire| match &wire.message {
                Message::Discarded(discarded) => Some(discarded),
                _ => None,
            })
            .expect("discarded event");
        assert_eq!(discarded.reason, DiscardReason::Rejected);
    }
}

#[test]
fn stale_flip_after_output_reprobe_cannot_present_or_reuse() {
    let mut h = Harness::new(|_| {}, Box::new(QueuedBackend));
    let (buffer_id, buffer_generation) = h.register_buffer();
    let outcome = h.submit(1, buffer_id, buffer_generation, 1, 1);
    assert_eq!(kinds(&outcome), vec!["accepted"]);
    let ticket = h.engine.ticket_for_frame(h.conn, 1).expect("ticket");
    assert!(h.engine.reprobe_output(1, 2));
    let rejected = h.engine.present_queued_frame(h.conn, 1, 900, 1234);
    assert_eq!(rejected.len(), 1);
    assert!(matches!(rejected[0].message, Message::Discarded(_)));
    assert!(h.engine.complete_ticket(ticket).is_empty());
    assert!(h
        .engine
        .trace()
        .events()
        .iter()
        .all(|event| event.event_name != seatloom_core::TraceName::FramePresented));

    // Old output generation references are refused for new submissions.
    let outcome = h.submit(2, buffer_id, buffer_generation, 1, 1);
    assert_eq!(error_reason(&outcome), Some(Reason::Unavailable));
    // The frame on the old generation was released but never presented: it
    // must not become reusable.
    assert!(h
        .engine
        .trace()
        .events()
        .iter()
        .all(|event| event.event_name != seatloom_core::TraceName::BufferReusable));
}

#[test]
fn disconnect_isolates_inflight_storage_without_reusable_events() {
    let mut h = Harness::new(|_| {}, Box::new(QueuedBackend));
    let (buffer_id, buffer_generation) = h.register_buffer();
    let outcome = h.submit(1, buffer_id, buffer_generation, 1, 1);
    assert_eq!(kinds(&outcome), vec!["accepted"]);
    let ticket = h.engine.ticket_for_frame(h.conn, 1).expect("ticket");
    assert_eq!(h.engine.present_queued_frame(h.conn, 1, 900, 1234).len(), 1);
    h.engine.disconnect(h.conn);
    assert!(h.engine.complete_ticket(ticket).is_empty());
    assert!(h
        .engine
        .trace()
        .events()
        .iter()
        .all(|event| event.event_name != seatloom_core::TraceName::BufferReusable));
}

#[test]
fn input_routes_to_active_domain_and_stale_generation_is_dropped_after_revoke() {
    let mut h = Harness::new(
        |_| {},
        Box::new(HeadlessBackend::new(Arc::new(ManualClock::new(0)))),
    );
    let (buffer_id, buffer_generation) = h.register_buffer();
    h.engine.system_mut().bind_device(10, 1);
    let outcome = h.submit(1, buffer_id, buffer_generation, 1, 1);
    assert!(kinds(&outcome).contains(&"presented"));
    assert_eq!(h.engine.system().state(), seatloom_core::SeatState::Desktop);
    let producer_id = h.engine.active_producer(DOMAIN).expect("active producer");
    let route_generation = h.engine.system().route_generation();
    let seat_generation = h.engine.system().lifecycle().seat_generation();
    let input = InputEvent {
        device_id: 10,
        device_generation: 1,
        seat_id: SEAT,
        seat_generation,
        route_generation,
        authorization_generation: 1,
        trust: InputTrust::Ordinary,
        kind: InputKind::Keyboard,
        challenge_id: None,
        challenge_generation: None,
    };
    match h.engine.system_mut().route_input(&input) {
        RouteDecision::Routed(RouteTarget::DomainProducer {
            domain,
            producer_id: target,
            ..
        }) => {
            assert_eq!(domain, DOMAIN);
            assert_eq!(target, producer_id);
        }
        other => panic!("expected domain producer route, got {other:?}"),
    }

    h.engine
        .revoke_domain(DOMAIN, Reason::Unavailable)
        .expect("revoke");
    assert!(h.engine.system().is_normal_input_sealed());
    assert!(matches!(
        h.engine.system_mut().route_input(&input),
        RouteDecision::Dropped(seatloom_core::DropReason::StaleRouteGeneration)
    ));
}

#[test]
fn trace_chain_links_frame_stages_and_reports_missing_reusable_stage() {
    let mut h = Harness::new(
        |output| {
            output.full_system_composition = true;
        },
        Box::new(DeferredCopyBackend),
    );
    let (buffer_id, buffer_generation) = h.register_buffer();
    h.engine
        .show_trusted_layer(1, TrustedLayerKind::LockScreen, 1, true, true)
        .expect("lock layer");
    let outcome = h.submit(1, buffer_id, buffer_generation, 1, 1);
    assert_eq!(kinds(&outcome), vec!["accepted", "presented"]);

    let events = h.engine.trace().events_for_frame(1);
    assert!(events.len() >= 4);
    let trace_id = events[0].trace_id;
    assert!(events.iter().all(|event| event.trace_id == trace_id));
    assert!(events
        .iter()
        .all(|event| event.output_id == Some(1) && event.output_generation == Some(1)));
    assert!(events.iter().any(|event| event.event_name
        == seatloom_core::TraceName::FramePresented
        && event.evidence_kind == Some(seatloom_core::EvidenceKind::HardwareFlip)));

    let required = [
        seatloom_core::TraceStage::Accepted,
        seatloom_core::TraceStage::Queued,
        seatloom_core::TraceStage::Executing,
        seatloom_core::TraceStage::Presented,
        seatloom_core::TraceStage::ReadersSettled,
        seatloom_core::TraceStage::Reusable,
    ];
    let missing = h.engine.trace().missing_stages(trace_id, 1, &required);
    assert_eq!(
        missing,
        vec![
            seatloom_core::TraceStage::ReadersSettled,
            seatloom_core::TraceStage::Reusable
        ],
        "one open copy reader must leave both stages as missing evidence"
    );

    let copy = h
        .engine
        .tickets_for_frame(h.conn, 1)
        .into_iter()
        .find(|(_, kind)| *kind == seatloom_core::ConsumerKind::Copy)
        .map(|(id, _)| id)
        .expect("copy ticket");
    let settled = h.engine.complete_ticket(copy);
    assert!(matches!(settled[0].message, Message::BufferReusable(_)));
    assert!(h
        .engine
        .trace()
        .missing_stages(trace_id, 1, &required)
        .is_empty());
    // Redacted trace carries no credentials, fd paths, titles or pixels.
    let json = h.engine.trace_json();
    for forbidden in [
        "credential",
        "/dev/",
        "/proc/",
        "password",
        "shader",
        "window_title",
        "app_args",
    ] {
        assert!(
            !json.contains(forbidden),
            "trace leaked {forbidden}: {json}"
        );
    }
}

#[test]
fn close_busy_and_release_wait_for_all_reader_tickets() {
    let mut h = Harness::new(
        |output| {
            output.full_system_composition = true;
        },
        Box::new(QueuedBackend),
    );
    let (buffer_id, buffer_generation) = h.register_buffer();
    h.engine
        .show_trusted_layer(1, TrustedLayerKind::SafetyBase, 1, true, true)
        .expect("base");
    let outcome = h.submit(1, buffer_id, buffer_generation, 1, 1);
    assert_eq!(kinds(&outcome), vec!["accepted"]);
    assert_eq!(h.engine.present_queued_frame(h.conn, 1, 700, 55).len(), 1);
    let tickets = h.engine.tickets_for_frame(h.conn, 1);
    assert_eq!(tickets.len(), 2);
    // Release while both readers are open: retired, not destroyed.
    let release = h.send(Message::ReleaseBuffer(ReleaseBuffer {
        buffer_id,
        buffer_generation,
    }));
    assert!(matches!(release.out[0].message, Message::BufferRetired(_)));
    let copy = tickets
        .iter()
        .find(|(_, kind)| *kind == seatloom_core::ConsumerKind::Copy)
        .map(|(id, _)| *id)
        .expect("copy ticket");
    let scanout = tickets
        .iter()
        .find(|(_, kind)| *kind == seatloom_core::ConsumerKind::Scanout)
        .map(|(id, _)| *id)
        .expect("scanout ticket");
    let first = h.engine.complete_ticket(copy);
    assert!(first.is_empty(), "still waiting for scanout reader");
    let last = h.engine.complete_ticket(scanout);
    assert!(last
        .iter()
        .any(|wire| matches!(wire.message, Message::BufferReusable(_))));
    assert!(last
        .iter()
        .any(|wire| matches!(wire.message, Message::BufferDestroyed(_))));
    assert!(h.engine.complete_ticket(scanout).is_empty());
    assert!(h
        .send(Message::Close)
        .out
        .iter()
        .any(|wire| matches!(wire.message, Message::CloseAck)));
}

struct FullCompositionBackend;

impl PresentationBackend for FullCompositionBackend {
    fn submit(&mut self, frame: &BackendFrame, _storage: &[BorrowedFd<'_>]) -> BackendDecision {
        BackendDecision::Presented(FlipEvidence::FlipConfirmed {
            path: frame.path,
            output_frame_id: frame.snapshot_id,
            monotonic_time_ns: frame.snapshot_id,
            scanout_complete: false,
            copy_complete: true,
            layer_ids: frame.trusted_layer_ids.clone(),
            submission_sequence: frame.snapshot_id,
        })
    }
}

#[test]
fn late_flip_of_a_pre_replacement_frame_cannot_prove_the_new_renderer_generation() {
    let mut h = Harness::new(|_| {}, Box::new(QueuedBackend));
    let old_connection = h.conn;
    let (first_buffer, first_generation) = h.register_buffer();
    let (second_buffer, second_generation) = h.register_buffer();
    assert_eq!(
        kinds(&h.submit(1, first_buffer, first_generation, 1, 1)),
        vec!["accepted"]
    );
    let first_presented = h.engine.present_queued_frame(old_connection, 1, 900, 1000);
    assert!(first_presented
        .iter()
        .any(|event| matches!(event.message, Message::Presented(_))));
    let before = h.engine.last_presentation(DOMAIN).expect("gen 1 receipt");
    assert_eq!(before.renderer_generation, 1);
    assert_eq!(before.frame_id, 1);

    // Accept the next frame under renderer generation 1, then replace the
    // renderer before its flip is confirmed.
    assert_eq!(
        kinds(&h.submit(2, second_buffer, second_generation, 1, 1)),
        vec!["accepted"]
    );
    h.engine.renderer_lost(DOMAIN, 2);
    assert!(h.engine.last_presentation(DOMAIN).is_none());
    // The old instance cannot submit again into the replacement's recovery
    // gate: it is bound to generation 1 and has been withdrawn.
    let old_buffer = h.register_buffer();
    let old_after_loss = h.submit(3, old_buffer.0, old_buffer.1, 1, 1);
    assert_eq!(error_reason(&old_after_loss), Some(Reason::Unavailable));
    assert_eq!(h.engine.proven_recovery_generation(DOMAIN), None);
    let stale = h.engine.present_queued_frame(old_connection, 2, 901, 2000);
    assert!(
        stale
            .iter()
            .all(|event| !matches!(event.message, Message::Presented(_))),
        "a flip of the old renderer generation must not be presented as current"
    );
    assert!(
        h.engine.last_presentation(DOMAIN).is_none(),
        "a late flip must not become evidence for the replacement renderer"
    );
    assert_eq!(h.engine.proven_recovery_generation(DOMAIN), None);
    assert!(!h.engine.can_reopen_after_renderer_recovery(DOMAIN, 2, 3, 3));

    // A distinct replacement instance is activated with its own verified
    // process identity and bound to generation 2 at activation; only its
    // current full frame proves recovery.
    let replacement = h.connect_producer_instance(PID2, START2);
    let (third_buffer, third_generation) = h.register_buffer_on(replacement);
    assert_eq!(
        kinds(&h.submit_on(replacement, 3, third_buffer, third_generation, 1, 1)),
        vec!["accepted"]
    );
    let second_presented = h.engine.present_queued_frame(replacement, 3, 902, 3000);
    assert!(second_presented
        .iter()
        .any(|event| matches!(event.message, Message::Presented(_))));
    let after = h.engine.last_presentation(DOMAIN).expect("gen 2 receipt");
    assert_eq!(after.renderer_generation, 2);
    assert_eq!(after.frame_id, 3);
    assert_eq!(h.engine.proven_recovery_generation(DOMAIN), Some(2));
}

#[test]
fn recovery_reopens_only_after_a_current_full_frame_and_stays_closed_when_locked() {
    let mut h = Harness::new(
        |_| {},
        Box::new(HeadlessBackend::new(Arc::new(ManualClock::new(0)))),
    );
    let old_connection = h.conn;
    let (buffer_id, buffer_generation) = h.register_buffer();
    let outcome = h.submit(1, buffer_id, buffer_generation, 1, 1);
    assert!(kinds(&outcome).contains(&"presented"));
    assert_eq!(h.engine.system().state(), SeatState::Desktop);
    let old_producer_id = h.engine.active_producer(DOMAIN).expect("active producer");

    h.engine.renderer_lost(DOMAIN, 2);
    assert_eq!(h.engine.renderer_recovery_pending(DOMAIN), Some(2));
    assert!(!h.engine.reopen_after_renderer_recovery(DOMAIN, 2, 3, 3));
    assert!(!h.engine.system().candidate_rights_open(DOMAIN));

    // The old instance is rejected at the submission entry after the loss.
    let (old_buffer, old_generation) = h.register_buffer();
    let old_submit = h.submit(2, old_buffer, old_generation, 1, 1);
    assert_eq!(error_reason(&old_submit), Some(Reason::Unavailable));
    assert_eq!(h.engine.proven_recovery_generation(DOMAIN), None);

    // A partial frame from the replacement instance cannot pass the recovery
    // admission, so it cannot prove recovery either.
    let replacement = h.connect_producer_instance(PID2, START2);
    let (partial_buffer, partial_generation) = h.register_buffer_on(replacement);
    let partial = h.send_on(
        replacement,
        Message::SubmitBuffer(SubmitBuffer {
            frame_id: 2,
            output_id: 1,
            output_generation: 1,
            capability_generation: 1,
            buffer_id: partial_buffer,
            buffer_generation: partial_generation,
            content_revision: 2,
            damage: vec![Rect {
                x: 0,
                y: 0,
                width: WIDTH as i32 / 2,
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
        }),
        vec![ready_fence()],
    );
    assert_eq!(error_reason(&partial), Some(Reason::ResyncRequired));
    assert!(!h.engine.system().candidate_rights_open(DOMAIN));
    assert_eq!(h.engine.proven_recovery_generation(DOMAIN), None);
    assert_eq!(h.engine.renderer_recovery_pending(DOMAIN), Some(2));

    // The replacement's current full frame is admitted and presented, then
    // the host geometry proof can reopen the ordinary gate.
    let (full_buffer, full_generation) = h.register_buffer_on(replacement);
    let outcome = h.submit_on(replacement, 3, full_buffer, full_generation, 1, 1);
    assert!(kinds(&outcome).contains(&"presented"));
    let receipt = h
        .engine
        .last_presentation(DOMAIN)
        .expect("replacement receipt");
    assert_eq!(receipt.renderer_generation, 2);
    assert_ne!(
        h.engine.active_producer(DOMAIN),
        Some(old_producer_id),
        "recovery runs on the replacement instance, not the lost one"
    );
    let new_producer_id = h
        .engine
        .active_producer(DOMAIN)
        .expect("replacement producer");
    assert_eq!(h.engine.proven_recovery_generation(DOMAIN), Some(2));
    assert!(!h.engine.can_reopen_after_renderer_recovery(DOMAIN, 2, 3, 4));
    assert!(h.engine.reopen_after_renderer_recovery(DOMAIN, 2, 3, 3));
    assert!(h.engine.system().candidate_rights_open(DOMAIN));
    assert!(h.engine.input_gate(DOMAIN).ordinary_input_open);
    assert_eq!(
        h.engine.system().active_route_producer(),
        Some((DOMAIN, new_producer_id))
    );
    // The old instance still cannot present or submit after recovery.
    let old_again = h.submit_on(old_connection, 4, old_buffer, old_generation, 1, 1);
    assert_eq!(error_reason(&old_again), Some(Reason::Unavailable));

    // The same recovery for a locked seat stays closed: admission and
    // reopening both refuse.
    h.engine.renderer_lost(DOMAIN, 3);
    h.engine
        .system_mut()
        .lock(seatloom_core::TransitionProof::complete(true, true));
    assert_eq!(h.engine.system().state(), SeatState::Locked);
    let locked_instance = h.connect_producer_instance(PID3, START3);
    let (locked_buffer, locked_generation) = h.register_buffer_on(locked_instance);
    let locked = h.submit_on(locked_instance, 4, locked_buffer, locked_generation, 1, 1);
    assert_eq!(error_reason(&locked), Some(Reason::Unavailable));
    assert!(!h.engine.system().candidate_rights_open(DOMAIN));
    assert!(!h.engine.reopen_after_renderer_recovery(DOMAIN, 3, 3, 3));
    assert_eq!(h.engine.renderer_recovery_pending(DOMAIN), Some(3));
}

struct DeferredCopyBackend;

impl PresentationBackend for DeferredCopyBackend {
    fn submit(&mut self, frame: &BackendFrame, _storage: &[BorrowedFd<'_>]) -> BackendDecision {
        BackendDecision::Presented(FlipEvidence::FlipConfirmed {
            path: frame.path,
            output_frame_id: frame.snapshot_id,
            monotonic_time_ns: frame.snapshot_id,
            scanout_complete: true,
            copy_complete: false,
            layer_ids: frame.trusted_layer_ids.clone(),
            submission_sequence: frame.snapshot_id,
        })
    }
}

struct DeferredScanoutBackend;

struct StopEvidenceBackend {
    evidence: ScanoutStopEvidence,
}

impl PresentationBackend for StopEvidenceBackend {
    fn submit(&mut self, frame: &BackendFrame, _storage: &[BorrowedFd<'_>]) -> BackendDecision {
        BackendDecision::Presented(FlipEvidence::FlipConfirmed {
            path: frame.path,
            output_frame_id: frame.snapshot_id,
            monotonic_time_ns: frame.snapshot_id,
            scanout_complete: false,
            copy_complete: false,
            layer_ids: frame.trusted_layer_ids.clone(),
            submission_sequence: frame.snapshot_id,
        })
    }

    fn stop_scanout(
        &mut self,
        _output_id: u64,
        _output_generation: u32,
    ) -> Result<ScanoutStopEvidence, seatloom_core::BackendError> {
        Ok(self.evidence.clone())
    }
}

impl PresentationBackend for DeferredScanoutBackend {
    fn submit(&mut self, frame: &BackendFrame, _storage: &[BorrowedFd<'_>]) -> BackendDecision {
        BackendDecision::Presented(FlipEvidence::FlipConfirmed {
            path: frame.path,
            output_frame_id: frame.snapshot_id,
            monotonic_time_ns: frame.snapshot_id,
            scanout_complete: false,
            copy_complete: false,
            layer_ids: frame.trusted_layer_ids.clone(),
            submission_sequence: frame.snapshot_id,
        })
    }
}

#[test]
fn full_composition_flip_settles_copy_then_next_flip_settles_scanout() {
    let mut h = Harness::new(
        |output| {
            output.direct_scanout = false;
            output.plane_composition = false;
            output.full_system_composition = true;
        },
        Box::new(FullCompositionBackend),
    );
    let (first_buffer, first_generation) = h.register_buffer();
    let (second_buffer, second_generation) = h.register_buffer();
    h.engine
        .show_trusted_layer(1, TrustedLayerKind::LockScreen, 1, true, true)
        .expect("lock layer");

    let first = h.submit(1, first_buffer, first_generation, 1, 1);
    assert_eq!(kinds(&first), vec!["accepted", "presented"]);
    let second = h.submit(2, second_buffer, second_generation, 1, 1);
    assert_eq!(kinds(&second), vec!["accepted", "presented", "reusable"]);
}

#[test]
fn next_flip_settles_the_previous_scanout_reader() {
    let mut h = Harness::new(|_| {}, Box::new(DeferredScanoutBackend));
    let (first_buffer, first_generation) = h.register_buffer();
    let (second_buffer, second_generation) = h.register_buffer();

    let first = h.submit(1, first_buffer, first_generation, 1, 1);
    assert_eq!(kinds(&first), vec!["accepted", "presented"]);
    let second = h.submit(2, second_buffer, second_generation, 1, 1);
    assert_eq!(kinds(&second), vec!["accepted", "presented", "reusable"]);
    let reusable = second
        .out
        .iter()
        .find_map(|wire| match &wire.message {
            Message::BufferReusable(reusable) => Some(reusable),
            _ => None,
        })
        .expect("previous scanout reader settles on the next flip");
    assert_eq!(reusable.frame_id, 1);
}

#[test]
fn stop_scanout_evidence_quarantines_unsettled_scanout_readers() {
    let evidence = ScanoutStopEvidence {
        output_id: 1,
        output_generation: 1,
        crtc_id: 37,
        crtc_active: false,
        planes: Vec::new(),
        observed_at_ns: 10,
    };
    let mut h = Harness::new(
        |_| {},
        Box::new(StopEvidenceBackend {
            evidence: evidence.clone(),
        }),
    );
    let (buffer_id, buffer_generation) = h.register_buffer();
    assert_eq!(
        kinds(&h.submit(1, buffer_id, buffer_generation, 1, 1)),
        vec!["accepted", "presented"]
    );
    let stop = h.engine.stop_output_scanout(1).expect("stop evidence");
    assert_eq!(stop, evidence);
    let scanout = h
        .engine
        .tickets_for_frame(h.conn, 1)
        .into_iter()
        .find(|(_, kind)| *kind == seatloom_core::ConsumerKind::Scanout)
        .map(|(id, _)| id)
        .expect("scanout ticket");
    assert!(h.engine.complete_ticket(scanout).is_empty());
}

#[test]
fn libinput_events_route_through_seat_and_trusted_challenge_gates() {
    let mut h = Harness::new(
        |_| {},
        Box::new(HeadlessBackend::new(Arc::new(ManualClock::new(0)))),
    );
    let (buffer_id, buffer_generation) = h.register_buffer();
    assert!(kinds(&h.submit(1, buffer_id, buffer_generation, 1, 1)).contains(&"presented"));
    assert_eq!(h.engine.system().state(), SeatState::Desktop);

    assert!(h
        .engine
        .route_device_event(SEAT, &DeviceEvent::Added { device_id: 77 })
        .is_none());
    match h.engine.route_device_event(
        SEAT,
        &DeviceEvent::Input {
            device_id: 77,
            kind: InputKind::Keyboard,
            payload: Some(seatloom_core::InputPayload::Key {
                code: 30,
                pressed: true,
            }),
        },
    ) {
        Some(RouteDecision::Routed(RouteTarget::DomainProducer { producer_id, .. })) => {
            assert_eq!(
                h.engine.take_producer_input(producer_id),
                vec![seatloom_core::DeviceInputDelivery::Producer {
                    producer_id,
                    device_id: 77,
                    kind: InputKind::Keyboard,
                    payload: Some(seatloom_core::InputPayload::Key {
                        code: 30,
                        pressed: true,
                    }),
                }]
            );
        }
        other => panic!("expected desktop producer route, got {other:?}"),
    }
    match h.engine.take_device_input_deliveries().as_slice() {
        [seatloom_core::DeviceInputDelivery::Producer {
            device_id: 77,
            payload:
                Some(seatloom_core::InputPayload::Key {
                    code: 30,
                    pressed: true,
                }),
            ..
        }] => {}
        other => panic!("unexpected producer delivery: {other:?}"),
    }

    h.engine
        .system_mut()
        .lock(TransitionProof::complete(true, true));
    assert_eq!(h.engine.system().state(), SeatState::Locked);
    match h.engine.route_device_event(
        SEAT,
        &DeviceEvent::Input {
            device_id: 77,
            kind: InputKind::Keyboard,
            payload: Some(seatloom_core::InputPayload::Key {
                code: 42,
                pressed: false,
            }),
        },
    ) {
        Some(RouteDecision::Routed(RouteTarget::TrustedChallenge {
            challenge_id,
            challenge_generation,
            ..
        })) => {
            assert_eq!(
                h.engine.take_trusted_input(),
                vec![seatloom_core::DeviceInputDelivery::TrustedChallenge {
                    challenge_id,
                    challenge_generation,
                    device_id: 77,
                    kind: InputKind::Keyboard,
                    payload: Some(seatloom_core::InputPayload::Key {
                        code: 42,
                        pressed: false,
                    }),
                }]
            );
        }
        other => panic!("expected trusted challenge route, got {other:?}"),
    }
    match h.engine.take_device_input_deliveries().as_slice() {
        [seatloom_core::DeviceInputDelivery::TrustedChallenge {
            device_id: 77,
            payload:
                Some(seatloom_core::InputPayload::Key {
                    code: 42,
                    pressed: false,
                }),
            ..
        }] => {}
        other => panic!("unexpected trusted delivery: {other:?}"),
    }

    h.engine.system_mut().unlock_authenticated(true);
    assert_eq!(h.engine.system().state(), SeatState::Preparing);
    assert!(matches!(
        h.engine.route_device_event(
            SEAT,
            &DeviceEvent::Input {
                device_id: 77,
                kind: InputKind::Keyboard,
                payload: None,
            },
        ),
        Some(RouteDecision::Dropped(_))
    ));
}

#[test]
fn trusted_capability_is_probed_not_control_reported() {
    let mut h = Harness::new(|_| {}, Box::new(QueuedBackend));
    let (buffer_id, buffer_generation) = h.register_buffer();
    // The standard output advertises no plane or full-system composition.
    h.engine
        .show_trusted_layer(1, TrustedLayerKind::LockScreen, 1, true, true)
        .expect("layer spec is accepted");
    let outcome = h.submit(1, buffer_id, buffer_generation, 1, 1);
    assert_eq!(error_reason(&outcome), Some(Reason::Unavailable));
    assert!(h.engine.is_output_quarantined(1));
    assert!(!h.engine.system().trusted_coverage_proven(1, 1));
}

#[test]
fn flip_must_include_the_approved_trusted_layer_set() {
    let mut h = Harness::new(
        |output| output.full_system_composition = true,
        Box::new(QueuedBackend),
    );
    let (buffer_id, buffer_generation) = h.register_buffer();
    h.engine
        .show_trusted_layer(1, TrustedLayerKind::LockScreen, 1, true, true)
        .expect("lock layer");
    let outcome = h.submit(1, buffer_id, buffer_generation, 1, 1);
    assert_eq!(kinds(&outcome), vec!["accepted"]);

    // The backend reports a flip that omitted the trusted layer entirely.
    let rejected = h
        .engine
        .present_queued_frame_with_evidence(h.conn, 1, 700, 55, Vec::new(), 1);
    assert_eq!(rejected.len(), 1);
    assert!(matches!(rejected[0].message, Message::Discarded(_)));
    assert!(!h.engine.system().trusted_coverage_proven(1, 1));
    assert!(h
        .engine
        .trace()
        .events()
        .iter()
        .all(|event| event.event_name != seatloom_core::TraceName::FramePresented));
}

#[test]
fn flip_with_wrong_commit_sequence_is_rejected() {
    let mut h = Harness::new(
        |output| output.full_system_composition = true,
        Box::new(QueuedBackend),
    );
    let (buffer_id, buffer_generation) = h.register_buffer();
    let layer = h
        .engine
        .show_trusted_layer(1, TrustedLayerKind::LockScreen, 1, true, true)
        .expect("lock layer");
    let outcome = h.submit(1, buffer_id, buffer_generation, 1, 1);
    assert_eq!(kinds(&outcome), vec!["accepted"]);

    let rejected =
        h.engine
            .present_queued_frame_with_evidence(h.conn, 1, 702, 57, vec![layer.layer_id], 999);
    assert_eq!(rejected.len(), 1);
    assert!(matches!(rejected[0].message, Message::Discarded(_)));
    assert!(!h.engine.system().trusted_coverage_proven(1, 1));
}

#[test]
fn trusted_layer_shown_after_accept_cannot_be_reached_by_the_old_frame() {
    let mut h = Harness::new(
        |output| output.full_system_composition = true,
        Box::new(QueuedBackend),
    );
    let (buffer_id, buffer_generation) = h.register_buffer();
    let outcome = h.submit(1, buffer_id, buffer_generation, 1, 1);
    assert_eq!(kinds(&outcome), vec!["accepted"]);
    h.engine
        .show_trusted_layer(1, TrustedLayerKind::LockScreen, 1, true, true)
        .expect("late lock layer");

    let rejected = h.engine.present_queued_frame(h.conn, 1, 701, 56);
    assert_eq!(rejected.len(), 1);
    assert!(matches!(rejected[0].message, Message::Discarded(_)));
    assert!(!h.engine.system().trusted_coverage_proven(1, 1));
}

#[test]
fn lifecycle_generations_invalidate_queued_frames() {
    // Hotplug advances the layout and output capabilities.
    let mut h = Harness::new(
        |output| output.full_system_composition = true,
        Box::new(QueuedBackend),
    );
    let (buffer_id, buffer_generation) = h.register_buffer();
    assert_eq!(
        kinds(&h.submit(1, buffer_id, buffer_generation, 1, 1)),
        vec!["accepted"]
    );
    let step = h.engine.hotplug(2);
    assert_eq!(step.state, SeatState::Recovering);
    assert!(h.engine.output_generation(1).is_some());
    let rejected = h.engine.present_queued_frame(h.conn, 1, 710, 10);
    assert_eq!(rejected.len(), 1);
    assert!(matches!(rejected[0].message, Message::Discarded(_)));
    let stale = h.submit(2, buffer_id, buffer_generation, 1, 1);
    assert_eq!(error_reason(&stale), Some(Reason::Unavailable));

    // GPU reset quarantines the current output and changes device generation.
    let mut h = Harness::new(
        |output| output.full_system_composition = true,
        Box::new(QueuedBackend),
    );
    let (buffer_id, buffer_generation) = h.register_buffer();
    assert_eq!(
        kinds(&h.submit(1, buffer_id, buffer_generation, 1, 1)),
        vec!["accepted"]
    );
    h.engine.gpu_reset();
    assert!(h.engine.is_output_quarantined(1));
    let rejected = h.engine.present_queued_frame(h.conn, 1, 711, 11);
    assert_eq!(rejected.len(), 1);
    assert!(matches!(rejected[0].message, Message::Discarded(_)));

    // VT resume advances output generations for the new device epoch.
    let mut h = Harness::new(
        |output| output.full_system_composition = true,
        Box::new(QueuedBackend),
    );
    let (buffer_id, buffer_generation) = h.register_buffer();
    assert_eq!(
        kinds(&h.submit(1, buffer_id, buffer_generation, 1, 1)),
        vec!["accepted"]
    );
    h.engine
        .system_mut()
        .vt_yield(TransitionProof::complete(true, true));
    let step = h.engine.vt_resume(
        DeviceResumeProof {
            device_reprobed: true,
            new_device_generation: 2,
        },
        ResumeTarget::Greeter,
    );
    assert_eq!(step.state, SeatState::Greeter);
    assert_eq!(h.engine.output_generation(1), Some(2));
    let rejected = h.engine.present_queued_frame(h.conn, 1, 712, 12);
    assert_eq!(rejected.len(), 1);
    assert!(matches!(rejected[0].message, Message::Discarded(_)));
}

#[test]
fn disconnect_of_a_bypass_connection_does_not_disturb_desktop() {
    let mut h = Harness::new(
        |_| {},
        Box::new(HeadlessBackend::new(Arc::new(ManualClock::new(0)))),
    );
    let (buffer_id, buffer_generation) = h.register_buffer();
    assert!(kinds(&h.submit(1, buffer_id, buffer_generation, 1, 1)).contains(&"presented"));
    assert_eq!(h.engine.system().state(), SeatState::Desktop);
    assert!(!h.engine.system().is_normal_input_sealed());

    let bypass = h.open_hello();
    h.engine.disconnect(bypass);
    assert_eq!(
        h.engine.system().state(),
        SeatState::Desktop,
        "closing an unactivated connection must not change the Seat"
    );
    assert!(!h.engine.system().is_normal_input_sealed());

    // The active producer is different: its loss must still enter recovery.
    h.engine.disconnect(h.conn);
    assert_eq!(h.engine.system().state(), SeatState::Recovering);
    assert!(h.engine.system().is_normal_input_sealed());
}

#[test]
fn frame_color_and_transform_come_from_frame_metadata() {
    let mut h = Harness::new(|_| {}, Box::new(QueuedBackend));
    let (buffer_id, buffer_generation) = h.register_buffer();

    let submission =
        |frame_id: u64, color: Option<&str>, transfer: Option<&str>, transform: Option<u16>| {
            SubmitBuffer {
                frame_id,
                output_id: 1,
                output_generation: 1,
                capability_generation: 1,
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
                color_space: color.map(str::to_string),
                transfer_function: transfer.map(str::to_string),
                transform,
                host_generation: None,
                launch_id: None,
                window: None,
                view: None,
                host_hit_revision: None,
            }
        };

    for (frame_id, color, transfer, transform) in [
        (1, None, Some("srgb"), Some(0)),
        (2, Some("srgb"), None, Some(0)),
        (3, Some("bt2020"), Some("srgb"), Some(0)),
        (4, Some("srgb"), Some("srgb"), Some(1)),
    ] {
        let outcome = h.send_with(
            Message::SubmitBuffer(submission(frame_id, color, transfer, transform)),
            vec![ready_fence()],
        );
        assert_eq!(
            error_reason(&outcome),
            Some(Reason::Unsupported),
            "frame {frame_id} must be rejected from its own metadata"
        );
    }
}

struct DirectRejectingFallbackBackend {
    calls: Arc<std::sync::Mutex<Vec<seatloom_core::PresentationPath>>>,
}

impl PresentationBackend for DirectRejectingFallbackBackend {
    fn submit(&mut self, frame: &BackendFrame, _storage: &[BorrowedFd<'_>]) -> BackendDecision {
        self.calls.lock().expect("calls").push(frame.path);
        match frame.path {
            seatloom_core::PresentationPath::DirectScanout
            | seatloom_core::PresentationPath::PlaneComposition => {
                BackendDecision::Rejected(Reason::Unsupported)
            }
            seatloom_core::PresentationPath::FullSystemComposition => {
                BackendDecision::Presented(FlipEvidence::FlipConfirmed {
                    path: seatloom_core::PresentationPath::FullSystemComposition,
                    output_frame_id: frame.snapshot_id,
                    monotonic_time_ns: frame.snapshot_id,
                    scanout_complete: false,
                    copy_complete: true,
                    layer_ids: frame.trusted_layer_ids.clone(),
                    submission_sequence: frame.snapshot_id,
                })
            }
        }
    }
}

struct DirectPresentsBackend {
    calls: Arc<std::sync::Mutex<Vec<seatloom_core::PresentationPath>>>,
}

impl PresentationBackend for DirectPresentsBackend {
    fn submit(&mut self, frame: &BackendFrame, _storage: &[BorrowedFd<'_>]) -> BackendDecision {
        self.calls.lock().expect("calls").push(frame.path);
        BackendDecision::Presented(FlipEvidence::FlipConfirmed {
            path: frame.path,
            output_frame_id: frame.snapshot_id,
            monotonic_time_ns: frame.snapshot_id,
            scanout_complete: false,
            copy_complete: false,
            layer_ids: frame.trusted_layer_ids.clone(),
            submission_sequence: frame.snapshot_id,
        })
    }
}

struct UncertainBackend {
    calls: Arc<std::sync::Mutex<usize>>,
}

impl PresentationBackend for UncertainBackend {
    fn submit(&mut self, _frame: &BackendFrame, _storage: &[BorrowedFd<'_>]) -> BackendDecision {
        *self.calls.lock().expect("calls") += 1;
        BackendDecision::Uncertain(Reason::Unavailable)
    }
}

#[test]
fn direct_rejection_redraws_same_snapshot_through_full_composition() {
    let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut h = Harness::new(
        |output| {
            output.direct_scanout = true;
            output.plane_composition = false;
            output.full_system_composition = true;
        },
        Box::new(DirectRejectingFallbackBackend {
            calls: calls.clone(),
        }),
    );
    let (first_buffer, first_generation) = h.register_buffer();
    let first = h.submit(1, first_buffer, first_generation, 1, 1);
    assert_eq!(kinds(&first), vec!["accepted", "presented"]);
    assert_eq!(
        *calls.lock().expect("calls"),
        vec![
            seatloom_core::PresentationPath::DirectScanout,
            seatloom_core::PresentationPath::FullSystemComposition,
        ]
    );
    let snapshot = first
        .out
        .iter()
        .find_map(|wire| match &wire.message {
            Message::Accepted(accepted) if accepted.frame_id == 1 => Some(accepted.snapshot_id),
            _ => None,
        })
        .expect("accepted snapshot");
    let tickets = h.engine.tickets_for_frame(h.conn, 1);
    let ticket_kinds: Vec<_> = tickets.iter().map(|(_, kind)| *kind).collect();
    assert_eq!(ticket_kinds.len(), 2);
    assert!(ticket_kinds.contains(&seatloom_core::ConsumerKind::Copy));
    assert!(ticket_kinds.contains(&seatloom_core::ConsumerKind::Scanout));

    let trace = h.engine.trace().events();
    assert!(trace.iter().any(|event| {
        event.event_name == seatloom_core::TraceName::FrameExecuting
            && event.frame_id == Some(1)
            && event.snapshot_id == Some(snapshot)
            && event.transition.as_deref() == Some("full_system_composition")
    }));
    assert!(!trace.iter().any(|event| {
        event.event_name == seatloom_core::TraceName::FrameExecuting
            && event.frame_id == Some(1)
            && event.transition.as_deref() == Some("direct_scanout")
    }));
    assert!(trace.iter().any(|event| {
        event.event_name == seatloom_core::TraceName::FramePresented
            && event.frame_id == Some(1)
            && event.snapshot_id == Some(snapshot)
    }));
    let released: Vec<_> = trace
        .iter()
        .filter(|event| {
            event.event_name == seatloom_core::TraceName::TicketReleased
                && event.frame_id == Some(1)
        })
        .filter_map(|event| event.consumer_kind)
        .collect();
    assert_eq!(released, vec![seatloom_core::ConsumerKind::Copy]);
    let copy_release = trace
        .iter()
        .find(|event| {
            event.event_name == seatloom_core::TraceName::TicketReleased
                && event.frame_id == Some(1)
                && event.consumer_kind == Some(seatloom_core::ConsumerKind::Copy)
        })
        .expect("copy completion event");
    assert_eq!(
        copy_release.evidence_kind,
        Some(seatloom_core::EvidenceKind::CopyComplete)
    );
    assert!(!trace.iter().any(|event| {
        event.event_name == seatloom_core::TraceName::TicketReleased
            && event.frame_id == Some(1)
            && event.evidence_kind == Some(seatloom_core::EvidenceKind::GpuFence)
    }));
    let measured = seatloom_core::frames_from_events(h.engine.trace().events());
    let frame = measured
        .iter()
        .find(|frame| frame.frame_id == 1)
        .expect("measured frame");
    assert_eq!(
        frame.path,
        Some(seatloom_core::PresentationPath::FullSystemComposition)
    );

    let (second_buffer, second_generation) = h.register_buffer();
    let second = h.submit(2, second_buffer, second_generation, 1, 1);
    assert_eq!(kinds(&second), vec!["accepted", "presented", "reusable"]);
    assert!(second.out.iter().any(
        |wire| matches!(&wire.message, Message::BufferReusable(reusable) if reusable.frame_id == 1)
    ));
}

#[test]
fn plane_rejection_redraws_same_snapshot_with_copy_and_scanout_tickets() {
    let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut h = Harness::new(
        |output| {
            output.direct_scanout = false;
            output.plane_composition = true;
            output.full_system_composition = true;
        },
        Box::new(DirectRejectingFallbackBackend {
            calls: calls.clone(),
        }),
    );
    h.engine
        .show_trusted_layer(1, TrustedLayerKind::SafetyBase, 1, true, true)
        .expect("safety base");
    let (first_buffer, first_generation) = h.register_buffer();
    let first = h.submit(1, first_buffer, first_generation, 1, 1);
    assert_eq!(kinds(&first), vec!["accepted", "presented"]);
    assert_eq!(
        *calls.lock().expect("calls"),
        vec![
            seatloom_core::PresentationPath::PlaneComposition,
            seatloom_core::PresentationPath::FullSystemComposition,
        ]
    );
    let tickets = h.engine.tickets_for_frame(h.conn, 1);
    let ticket_kinds: Vec<_> = tickets.iter().map(|(_, kind)| *kind).collect();
    assert_eq!(ticket_kinds.len(), 2);
    assert!(ticket_kinds.contains(&seatloom_core::ConsumerKind::Copy));
    assert!(ticket_kinds.contains(&seatloom_core::ConsumerKind::Scanout));
    assert!(h.engine.trace().events().iter().any(|event| {
        event.event_name == seatloom_core::TraceName::FrameExecuting
            && event.frame_id == Some(1)
            && event.transition.as_deref() == Some("full_system_composition")
    }));
    let trace = h.engine.trace().events();
    let released: Vec<_> = trace
        .iter()
        .filter(|event| {
            event.event_name == seatloom_core::TraceName::TicketReleased
                && event.frame_id == Some(1)
        })
        .map(|event| (event.consumer_kind, event.evidence_kind))
        .collect();
    assert_eq!(
        released,
        vec![(
            Some(seatloom_core::ConsumerKind::Copy),
            Some(seatloom_core::EvidenceKind::CopyComplete)
        )]
    );
    let (second_buffer, second_generation) = h.register_buffer();
    let second = h.submit(2, second_buffer, second_generation, 1, 1);
    assert_eq!(kinds(&second), vec!["accepted", "presented", "reusable"]);
    assert!(second.out.iter().any(
        |wire| matches!(&wire.message, Message::BufferReusable(reusable) if reusable.frame_id == 1)
    ));
}

#[test]
fn qualified_direct_scanout_keeps_direct_path_and_single_scanout_ticket() {
    let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut h = Harness::new(
        |output| {
            output.direct_scanout = true;
            output.plane_composition = false;
            output.full_system_composition = true;
        },
        Box::new(DirectPresentsBackend {
            calls: calls.clone(),
        }),
    );
    let (first_buffer, first_generation) = h.register_buffer();
    let first = h.submit(1, first_buffer, first_generation, 1, 1);
    assert_eq!(kinds(&first), vec!["accepted", "presented"]);
    assert_eq!(
        *calls.lock().expect("calls"),
        vec![seatloom_core::PresentationPath::DirectScanout]
    );
    let tickets = h.engine.tickets_for_frame(h.conn, 1);
    assert_eq!(tickets.len(), 1);
    assert_eq!(tickets[0].1, seatloom_core::ConsumerKind::Scanout);
    assert!(h.engine.trace().events().iter().any(|event| {
        event.event_name == seatloom_core::TraceName::FrameExecuting
            && event.frame_id == Some(1)
            && event.transition.as_deref() == Some("direct_scanout")
    }));
    let measured = seatloom_core::frames_from_events(h.engine.trace().events());
    let frame = measured
        .iter()
        .find(|frame| frame.frame_id == 1)
        .expect("measured frame");
    assert_eq!(
        frame.path,
        Some(seatloom_core::PresentationPath::DirectScanout)
    );
    let (second_buffer, second_generation) = h.register_buffer();
    let second = h.submit(2, second_buffer, second_generation, 1, 1);
    assert_eq!(kinds(&second), vec!["accepted", "presented", "reusable"]);
}

#[test]
fn direct_rejection_without_verified_composition_does_not_fallback() {
    let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut h = Harness::new(
        |output| {
            output.direct_scanout = true;
            output.plane_composition = false;
            output.full_system_composition = false;
        },
        Box::new(DirectRejectingFallbackBackend {
            calls: calls.clone(),
        }),
    );
    let (buffer_id, buffer_generation) = h.register_buffer();
    let outcome = h.submit(1, buffer_id, buffer_generation, 1, 1);
    assert_eq!(kinds(&outcome), vec!["accepted", "discarded", "reusable"]);
    assert_eq!(
        *calls.lock().expect("calls"),
        vec![seatloom_core::PresentationPath::DirectScanout]
    );
}

#[test]
fn uncertain_commit_quarantines_output_and_blocks_same_generation_until_reprobe() {
    let calls = Arc::new(std::sync::Mutex::new(0usize));
    let mut h = Harness::new(
        |output| {
            output.direct_scanout = true;
            output.plane_composition = false;
            output.full_system_composition = true;
        },
        Box::new(UncertainBackend {
            calls: calls.clone(),
        }),
    );
    let (first_buffer, first_generation) = h.register_buffer();
    let outcome = h.submit(1, first_buffer, first_generation, 1, 1);
    assert_eq!(kinds(&outcome), vec!["accepted", "discarded"]);
    assert_eq!(*calls.lock().expect("calls"), 1, "no fallback retry");
    let tickets = h.engine.tickets_for_frame(h.conn, 1);
    assert_eq!(tickets.len(), 1, "no fallback source ticket was opened");
    let first_ticket = tickets[0].0;
    assert!(h.engine.complete_ticket(first_ticket).is_empty());

    // A valid second buffer on the same output generation must not reach the
    // backend, replace active framebuffers or release the quarantined ticket.
    let (second_buffer, second_generation) = h.register_buffer();
    let blocked = h.submit(2, second_buffer, second_generation, 1, 1);
    assert_eq!(error_reason(&blocked), Some(Reason::Unavailable));
    assert_eq!(
        *calls.lock().expect("calls"),
        1,
        "second frame must not submit"
    );
    assert!(h.engine.ticket_for_frame(h.conn, 2).is_none());
    assert!(h.engine.complete_ticket(first_ticket).is_empty());
    assert!(h.engine.is_output_quarantined(1));
    assert!(h.engine.system().is_normal_input_sealed());
    assert_eq!(
        h.engine.system().quarantine_reason(1, 1),
        Some(seatloom_core::QuarantineReason::UnknownCommitOutcome)
    );
    assert_eq!(h.engine.support_report().seat.quarantined_outputs, vec![1]);
    assert!(h
        .engine
        .trace()
        .events()
        .iter()
        .all(|event| event.event_name != seatloom_core::TraceName::BufferReusable));

    let trace = h.engine.trace().events();
    assert!(trace.iter().any(|event| {
        event.event_name == seatloom_core::TraceName::FrameDiscarded
            && event.frame_id == Some(1)
            && event.result == Some(seatloom_core::TraceResult::Quarantined)
    }));
    assert!(trace.iter().any(|event| {
        event.event_name == seatloom_core::TraceName::OutputQuarantined
            && event.output_id == Some(1)
            && event.output_generation == Some(1)
    }));
    assert!(!trace
        .iter()
        .any(|event| event.event_name == seatloom_core::TraceName::FramePresented));

    // Only a new output generation re-admits submissions.
    assert!(h.engine.reprobe_output(1, 2));
    assert!(!h.engine.is_output_quarantined(1));
    let admitted = h.submit(3, second_buffer, second_generation, 2, 2);
    assert_eq!(error_reason(&admitted), None);
    assert_eq!(*calls.lock().expect("calls"), 2, "new generation admitted");
    assert!(kinds(&admitted).contains(&"accepted"));
}

#[test]
fn presentation_receipt_carries_the_host_reported_window_identity() {
    let mut h = Harness::new(|_| {}, Box::new(QueuedBackend));
    let host_generation = [7u8; 16];
    let launch_id = [9u8; 16];
    h.engine.record_host_window_fact(
        DOMAIN,
        HostWindowBinding {
            host_generation,
            launch_id,
            window: 77,
            view: 88,
            revision: 5,
            content_revision: 1,
            width: WIDTH,
            height: HEIGHT,
            content_digest: zero_buffer_digest(),
        },
    );
    let (buffer, generation) = h.register_buffer();
    assert_eq!(
        kinds(&h.submit_with_host_identity(
            h.conn,
            1,
            buffer,
            generation,
            HostFrameIdentity {
                host_generation,
                launch_id,
                window: 77,
                view: 88,
                host_hit_revision: 5,
            },
        )),
        vec!["accepted"]
    );
    let presented = h.engine.present_queued_frame(h.conn, 1, 900, 1_000);
    assert!(presented
        .iter()
        .any(|event| matches!(event.message, Message::Presented(_))));
    let receipt = h.engine.last_presentation(DOMAIN).expect("receipt");
    assert_eq!(receipt.host_generation, host_generation);
    assert_eq!(receipt.launch_id, launch_id);
    assert_eq!(receipt.window, 77);
    assert_eq!(receipt.view, 88);
    assert_eq!(receipt.host_hit_revision, 5);
    assert_eq!(receipt.content_digest, zero_buffer_digest());
    assert_eq!(receipt.layout_generation, h.engine.layout_generation());
}

#[test]
fn presented_pixels_must_match_the_host_window_fact() {
    let mut h = Harness::new(|_| {}, Box::new(QueuedBackend));
    let host_generation = [7u8; 16];
    let launch_id = [9u8; 16];
    let digest = zero_buffer_digest();
    let fact = |revision: u64, content_revision: u64| HostWindowBinding {
        host_generation,
        launch_id,
        window: 77,
        view: 88,
        revision,
        content_revision,
        width: WIDTH,
        height: HEIGHT,
        content_digest: digest,
    };
    h.engine.record_host_window_fact(DOMAIN, fact(5, 1));
    let (marked, marked_generation) = h.register_buffer_with_mark_on(h.conn, Some(0x7f));
    let refused = h.submit_with_host_identity(
        h.conn,
        1,
        marked,
        marked_generation,
        HostFrameIdentity {
            host_generation,
            launch_id,
            window: 77,
            view: 88,
            host_hit_revision: 5,
        },
    );
    assert_eq!(error_reason(&refused), Some(Reason::Invalid));
    assert!(h.engine.tickets_for_frame(h.conn, 1).is_empty());
    assert!(h.engine.last_presentation(DOMAIN).is_none());

    // The same identity is admitted only when the presented buffer carries
    // the pixels the host actually observed from the application.
    h.engine.record_host_window_fact(DOMAIN, fact(6, 2));
    let (buffer, generation) = h.register_buffer();
    let accepted = h.submit_with_host_identity(
        h.conn,
        2,
        buffer,
        generation,
        HostFrameIdentity {
            host_generation,
            launch_id,
            window: 77,
            view: 88,
            host_hit_revision: 6,
        },
    );
    assert_eq!(kinds(&accepted), vec!["accepted"]);
    let presented = h.engine.present_queued_frame(h.conn, 2, 900, 1_000);
    assert!(presented
        .iter()
        .any(|event| matches!(event.message, Message::Presented(_))));
    let receipt = h.engine.last_presentation(DOMAIN).expect("receipt");
    assert_eq!(receipt.content_digest, digest);
}

#[test]
fn host_identity_without_a_recorded_host_window_fact_is_refused() {
    let mut h = Harness::new(|_| {}, Box::new(QueuedBackend));
    let (buffer, generation) = h.register_buffer();
    let identity = HostFrameIdentity {
        host_generation: [7u8; 16],
        launch_id: [9u8; 16],
        window: 77,
        view: 88,
        host_hit_revision: 5,
    };
    let outcome = h.submit_with_host_identity(h.conn, 1, buffer, generation, identity);
    assert_eq!(error_reason(&outcome), Some(Reason::Invalid));
    assert!(h.engine.tickets_for_frame(h.conn, 1).is_empty());
    assert!(h.engine.last_presentation(DOMAIN).is_none());

    // A recorded fact for one window cannot authorise a different window or
    // revision that claims the same host generation and launch.
    h.engine.record_host_window_fact(
        DOMAIN,
        HostWindowBinding {
            host_generation: [7u8; 16],
            launch_id: [9u8; 16],
            window: 77,
            view: 88,
            revision: 5,
            content_revision: 1,
            width: WIDTH,
            height: HEIGHT,
            content_digest: zero_buffer_digest(),
        },
    );
    let (other_buffer, other_generation) = h.register_buffer();
    let other = h.submit_with_host_identity(
        h.conn,
        1,
        other_buffer,
        other_generation,
        HostFrameIdentity {
            window: 99,
            ..identity
        },
    );
    assert_eq!(error_reason(&other), Some(Reason::Invalid));
    assert!(h.engine.tickets_for_frame(h.conn, 1).is_empty());
    assert!(h.engine.last_presentation(DOMAIN).is_none());
}

#[test]
fn host_replacement_reopens_only_after_its_current_full_frame_and_stays_closed_when_locked() {
    let mut h = Harness::new(|_| {}, Box::new(QueuedBackend));
    let old_host_generation = [1u8; 16];
    let new_host_generation = [2u8; 16];
    let launch_id = [9u8; 16];
    h.engine.record_host_window_fact(
        DOMAIN,
        HostWindowBinding {
            host_generation: old_host_generation,
            launch_id,
            window: 77,
            view: 88,
            revision: 5,
            content_revision: 1,
            width: WIDTH,
            height: HEIGHT,
            content_digest: zero_buffer_digest(),
        },
    );
    let (first_buffer, first_generation) = h.register_buffer();
    assert_eq!(
        kinds(&h.submit_with_host_identity(
            h.conn,
            1,
            first_buffer,
            first_generation,
            HostFrameIdentity {
                host_generation: old_host_generation,
                launch_id,
                window: 77,
                view: 88,
                host_hit_revision: 5,
            },
        )),
        vec!["accepted"]
    );
    let first_presented = h.engine.present_queued_frame(h.conn, 1, 900, 1_000);
    assert!(first_presented
        .iter()
        .any(|event| matches!(event.message, Message::Presented(_))));
    assert_eq!(h.engine.system().state(), SeatState::Desktop);

    // C-R9 host loss seals candidates and the route; the old host generation
    // is withdrawn and only a replacement generation can enter recovery.
    let old_connection = h.conn;
    h.engine.host_lost(DOMAIN);
    assert_eq!(h.engine.host_recovery_pending(DOMAIN), Some([0u8; 16]));
    assert!(!h.engine.system().candidate_rights_open(DOMAIN));
    assert!(!h.engine.input_gate(DOMAIN).ordinary_input_open);
    assert!(h.engine.last_presentation(DOMAIN).is_none());
    h.engine
        .host_replacement_started(DOMAIN, new_host_generation);
    assert_eq!(
        h.engine.host_recovery_pending(DOMAIN),
        Some(new_host_generation)
    );

    let replacement = h.connect_producer_instance(PID2, START2);
    h.engine.record_host_window_fact(
        DOMAIN,
        HostWindowBinding {
            host_generation: new_host_generation,
            launch_id,
            window: 77,
            view: 88,
            revision: 5,
            content_revision: 2,
            width: WIDTH,
            height: HEIGHT,
            content_digest: zero_buffer_digest(),
        },
    );

    // The old producer and a frame without the replacement host's own marker
    // cannot enter recovery admission.
    let old_submit = h.submit_on(old_connection, 2, first_buffer, first_generation, 1, 1);
    assert_eq!(error_reason(&old_submit), Some(Reason::Unavailable));
    let (unbound_buffer, unbound_generation) = h.register_buffer_on(replacement);
    let unbound = h.submit_on(replacement, 1, unbound_buffer, unbound_generation, 1, 1);
    assert_eq!(error_reason(&unbound), Some(Reason::Unavailable));
    assert!(!h
        .engine
        .can_reopen_after_host_recovery(DOMAIN, new_host_generation, 5, 5));

    // The replacement host generation's own full frame is admitted and
    // presented, and only then may the ordinary route reopen.
    let (buffer, generation) = h.register_buffer_on(replacement);
    let outcome = h.submit_with_host_identity(
        replacement,
        2,
        buffer,
        generation,
        HostFrameIdentity {
            host_generation: new_host_generation,
            launch_id,
            window: 77,
            view: 88,
            host_hit_revision: 5,
        },
    );
    assert!(
        kinds(&outcome).contains(&"accepted"),
        "outcome: {outcome:?}"
    );
    let presented = h.engine.present_queued_frame(replacement, 2, 901, 2_000);
    assert!(presented
        .iter()
        .any(|event| matches!(event.message, Message::Presented(_))));
    let receipt = h
        .engine
        .last_presentation(DOMAIN)
        .expect("replacement receipt");
    assert_eq!(receipt.host_generation, new_host_generation);
    assert_eq!(receipt.host_hit_revision, 5);
    assert!(!h
        .engine
        .can_reopen_after_host_recovery(DOMAIN, new_host_generation, 5, 6));
    assert!(!h
        .engine
        .can_reopen_after_host_recovery(DOMAIN, old_host_generation, 5, 5));
    assert!(h
        .engine
        .can_reopen_after_host_recovery(DOMAIN, new_host_generation, 5, 5));
    assert!(h
        .engine
        .reopen_after_host_recovery(DOMAIN, new_host_generation, 5, 5));
    assert!(h.engine.system().candidate_rights_open(DOMAIN));
    assert!(h.engine.input_gate(DOMAIN).ordinary_input_open);
    assert_eq!(h.engine.host_recovery_pending(DOMAIN), None);
    assert_eq!(
        h.engine.system().active_route_producer(),
        Some((DOMAIN, h.engine.active_producer(DOMAIN).expect("producer")))
    );

    // A locked seat never admits or reopens a replacement host's frame.
    h.engine.host_lost(DOMAIN);
    h.engine.host_replacement_started(DOMAIN, [3u8; 16]);
    h.engine
        .system_mut()
        .lock(seatloom_core::TransitionProof::complete(true, true));
    assert_eq!(h.engine.system().state(), SeatState::Locked);
    let locked = h.connect_producer_instance(PID3, START3);
    h.engine.record_host_window_fact(
        DOMAIN,
        HostWindowBinding {
            host_generation: [3u8; 16],
            launch_id,
            window: 77,
            view: 88,
            revision: 5,
            content_revision: 1,
            width: WIDTH,
            height: HEIGHT,
            content_digest: zero_buffer_digest(),
        },
    );
    let (locked_buffer, locked_generation) = h.register_buffer_on(locked);
    let locked_submit = h.submit_with_host_identity(
        locked,
        1,
        locked_buffer,
        locked_generation,
        HostFrameIdentity {
            host_generation: [3u8; 16],
            launch_id,
            window: 77,
            view: 88,
            host_hit_revision: 5,
        },
    );
    assert_eq!(error_reason(&locked_submit), Some(Reason::Unavailable));
    assert!(!h.engine.system().candidate_rights_open(DOMAIN));
    assert!(!h
        .engine
        .can_reopen_after_host_recovery(DOMAIN, [3u8; 16], 5, 5));
}

#[test]
fn unconsumed_old_renderer_credential_cannot_prove_the_replacement() {
    let mut h = Harness::new(|_| {}, Box::new(QueuedBackend));
    let (first_buffer, first_generation) = h.register_buffer();
    assert_eq!(
        kinds(&h.submit(1, first_buffer, first_generation, 1, 1)),
        vec!["accepted"]
    );
    let first_presented = h.engine.present_queued_frame(h.conn, 1, 900, 1_000);
    assert!(first_presented
        .iter()
        .any(|event| matches!(event.message, Message::Presented(_))));
    assert_eq!(h.engine.system().state(), SeatState::Desktop);

    // A replacement credential is issued through the real issuance path for
    // generation 2 but never activated; a second loss moves the domain to
    // generation 3 before that credential is consumed.
    h.engine.renderer_lost(DOMAIN, 2);
    let old_credential = h
        .engine
        .issue_credential(IssueRequest {
            login_instance: LOGIN,
            login_generation: 1,
            process_pid: PID2,
            process_start_time: START2,
            role: 1,
            purpose: 1,
            domain: DOMAIN,
            seat: SEAT,
        })
        .expect("generation-2 credential");
    h.engine.renderer_lost(DOMAIN, 3);
    assert_eq!(h.engine.renderer_recovery_pending(DOMAIN), Some(3));
    let (_connection, outcome) = h.activate_with_credential(PID2, START2, old_credential);
    assert_eq!(error_reason(&outcome), Some(Reason::Unavailable));
    assert_eq!(
        h.engine.active_producer(DOMAIN),
        None,
        "a refused old credential must not occupy the producer slot"
    );

    // The legitimate replacement can still be issued and activated, then
    // prove recovery by presenting a current full frame.
    let replacement = h.connect_producer_instance(PID2, START2);
    let (buffer, generation) = h.register_buffer_on(replacement);
    assert_eq!(
        kinds(&h.submit_on(replacement, 1, buffer, generation, 1, 1)),
        vec!["accepted"]
    );
    let flipped = h.engine.present_queued_frame(replacement, 1, 900, 2_000);
    assert!(flipped
        .iter()
        .any(|event| matches!(event.message, Message::Presented(_))));
    let receipt = h.engine.last_presentation(DOMAIN).expect("receipt");
    assert_eq!(receipt.renderer_generation, 3);
    assert_eq!(h.engine.proven_recovery_generation(DOMAIN), Some(3));
}

#[test]
fn credential_without_a_renderer_binding_cannot_prove_recovery() {
    let mut h = Harness::new(|_| {}, Box::new(QueuedBackend));
    let (first_buffer, first_generation) = h.register_buffer();
    assert_eq!(
        kinds(&h.submit(1, first_buffer, first_generation, 1, 1)),
        vec!["accepted"]
    );
    let first_presented = h.engine.present_queued_frame(h.conn, 1, 900, 1_000);
    assert!(first_presented
        .iter()
        .any(|event| matches!(event.message, Message::Presented(_))));
    assert_eq!(h.engine.system().state(), SeatState::Desktop);

    // No renderer generation is bound while the credential is issued through
    // the real issuance path; the domain then moves to generation 2.
    h.engine.renderer_lost(DOMAIN, 0);
    let unbound = h
        .engine
        .issue_credential(IssueRequest {
            login_instance: LOGIN,
            login_generation: 1,
            process_pid: PID2,
            process_start_time: START2,
            role: 1,
            purpose: 1,
            domain: DOMAIN,
            seat: SEAT,
        })
        .expect("unbound credential");
    h.engine.renderer_lost(DOMAIN, 2);
    let (_connection, outcome) = h.activate_with_credential(PID2, START2, unbound);
    assert_eq!(error_reason(&outcome), Some(Reason::Unavailable));
    assert_eq!(
        h.engine.active_producer(DOMAIN),
        None,
        "a credential without a renderer binding must not occupy the slot"
    );

    let replacement = h.connect_producer_instance(PID2, START2);
    let (buffer, generation) = h.register_buffer_on(replacement);
    assert_eq!(
        kinds(&h.submit_on(replacement, 1, buffer, generation, 1, 1)),
        vec!["accepted"]
    );
    let flipped = h.engine.present_queued_frame(replacement, 1, 900, 2_000);
    assert!(flipped
        .iter()
        .any(|event| matches!(event.message, Message::Presented(_))));
    let receipt = h.engine.last_presentation(DOMAIN).expect("receipt");
    assert_eq!(receipt.renderer_generation, 2);
    assert_eq!(h.engine.proven_recovery_generation(DOMAIN), Some(2));
}

struct RecoveryProbeBackend {
    scanout_complete: bool,
    copy_complete: bool,
    stop: Option<ScanoutStopEvidence>,
}

impl PresentationBackend for RecoveryProbeBackend {
    fn submit(&mut self, frame: &BackendFrame, _storage: &[BorrowedFd<'_>]) -> BackendDecision {
        BackendDecision::Presented(FlipEvidence::FlipConfirmed {
            path: frame.path,
            output_frame_id: frame.snapshot_id,
            monotonic_time_ns: frame.snapshot_id,
            scanout_complete: self.scanout_complete,
            copy_complete: self.copy_complete,
            layer_ids: frame.trusted_layer_ids.clone(),
            submission_sequence: frame.snapshot_id,
        })
    }

    fn stop_scanout(
        &mut self,
        _output_id: u64,
        _output_generation: u32,
    ) -> Result<ScanoutStopEvidence, seatloom_core::BackendError> {
        self.stop.clone().ok_or_else(|| {
            seatloom_core::BackendError::Unsupported("stop scanout unavailable".to_string())
        })
    }
}

/// Recovery probe that records every hardware scanout stop it receives, so
/// tests can prove an old generation's obligation never touches a current
/// owner's scanout.
struct RecordingRecoveryProbeBackend {
    stop: Option<ScanoutStopEvidence>,
    stop_calls: Arc<Mutex<Vec<(u64, u32)>>>,
}

impl PresentationBackend for RecordingRecoveryProbeBackend {
    fn submit(&mut self, frame: &BackendFrame, _storage: &[BorrowedFd<'_>]) -> BackendDecision {
        BackendDecision::Presented(FlipEvidence::FlipConfirmed {
            path: frame.path,
            output_frame_id: frame.snapshot_id,
            monotonic_time_ns: frame.snapshot_id,
            scanout_complete: true,
            copy_complete: true,
            layer_ids: frame.trusted_layer_ids.clone(),
            submission_sequence: frame.snapshot_id,
        })
    }

    fn stop_scanout(
        &mut self,
        output_id: u64,
        output_generation: u32,
    ) -> Result<ScanoutStopEvidence, seatloom_core::BackendError> {
        self.stop_calls
            .lock()
            .expect("stop calls")
            .push((output_id, output_generation));
        self.stop.clone().ok_or_else(|| {
            seatloom_core::BackendError::Unsupported("stop scanout unavailable".to_string())
        })
    }
}

fn stopped_scanout_evidence() -> ScanoutStopEvidence {
    ScanoutStopEvidence {
        output_id: 1,
        output_generation: 1,
        crtc_id: 37,
        crtc_active: false,
        planes: Vec::new(),
        observed_at_ns: 10,
    }
}

#[test]
fn host_recovery_refuses_unproven_media_and_late_copy_only_settles_the_old_account() {
    let mut h = Harness::new(
        |output| {
            output.direct_scanout = false;
            output.plane_composition = false;
            output.full_system_composition = true;
        },
        Box::new(RecoveryProbeBackend {
            scanout_complete: true,
            copy_complete: false,
            stop: Some(stopped_scanout_evidence()),
        }),
    );
    let (buffer_id, buffer_generation) = h.register_buffer();
    assert_eq!(
        kinds(&h.submit(1, buffer_id, buffer_generation, 1, 1)),
        vec!["accepted", "presented"]
    );
    let copy_ticket = h
        .engine
        .tickets_for_frame(h.conn, 1)
        .into_iter()
        .find(|(_, kind)| *kind == seatloom_core::ConsumerKind::Copy)
        .map(|(id, _)| id)
        .expect("copy reader ticket");

    h.engine.host_lost(DOMAIN);
    assert_eq!(
        h.engine.prepare_host_recovery(DOMAIN, LOGIN, 1, SEAT, UID),
        Err(HostRecoveryError::MediaUnsettled),
        "an open media reader must refuse host rebuild even when scanout stop is proven"
    );
    assert_eq!(h.engine.host_recovery_pending(DOMAIN), Some([0u8; 16]));
    assert!(!h.engine.input_gate(DOMAIN).ordinary_input_open);
    assert!(!h.engine.system().candidate_rights_open(DOMAIN));

    // The late completion settles only the old frame's account. Its storage
    // remains isolated, so it never emits a reusable event.
    let late = h.engine.complete_ticket(copy_ticket);
    assert!(
        late.is_empty(),
        "late media must not become reusable: {late:?}"
    );
    let proof = h
        .engine
        .prepare_host_recovery(DOMAIN, LOGIN, 1, SEAT, UID)
        .expect("after the old media reader settles, the gate can prove recovery");
    assert_eq!(proof.renderer_generation, 1);
}

#[test]
fn host_recovery_refuses_unproven_scanout_stop_and_accepts_actual_trusted_replacement() {
    let mut refused = Harness::new(
        |output| {
            output.direct_scanout = true;
            output.plane_composition = false;
            output.full_system_composition = true;
        },
        Box::new(RecoveryProbeBackend {
            scanout_complete: true,
            copy_complete: true,
            stop: None,
        }),
    );
    let (buffer_id, buffer_generation) = refused.register_buffer();
    assert_eq!(
        kinds(&refused.submit(1, buffer_id, buffer_generation, 1, 1)),
        vec!["accepted", "presented", "reusable"]
    );
    refused.engine.host_lost(DOMAIN);
    assert_eq!(
        refused
            .engine
            .prepare_host_recovery(DOMAIN, LOGIN, 1, SEAT, UID),
        Err(HostRecoveryError::ScanoutStopUnproven)
    );

    // A trusted layer that was actually presented proves replacement, even
    // when the backend cannot report a scanout stop.
    let mut replaced = Harness::new(
        |output| {
            output.direct_scanout = false;
            output.plane_composition = false;
            output.full_system_composition = true;
        },
        Box::new(RecoveryProbeBackend {
            scanout_complete: true,
            copy_complete: true,
            stop: None,
        }),
    );
    let (buffer_id, buffer_generation) = replaced.register_buffer();
    replaced
        .engine
        .show_trusted_layer(1, TrustedLayerKind::LockScreen, 1, true, true)
        .expect("lock layer");
    assert_eq!(
        kinds(&replaced.submit(1, buffer_id, buffer_generation, 1, 1)),
        vec!["accepted", "presented", "reusable"]
    );
    assert!(replaced.engine.system().trusted_coverage_proven(1, 1));
    replaced.engine.host_lost(DOMAIN);
    let proof = replaced
        .engine
        .prepare_host_recovery(DOMAIN, LOGIN, 1, SEAT, UID)
        .expect("actual trusted replacement proves recovery");
    assert_eq!(proof.renderer_generation, 1);
}

#[test]
fn host_recovery_settles_an_old_generation_without_stopping_the_current_scanout_owner() {
    const LOGIN_B: u64 = LOGIN + 100;
    const DOMAIN_B: u64 = DOMAIN + 100;

    let stop_calls = Arc::new(Mutex::new(Vec::new()));
    let mut h = Harness::new(
        |output| {
            output.direct_scanout = true;
            output.plane_composition = false;
            output.full_system_composition = true;
        },
        Box::new(RecordingRecoveryProbeBackend {
            stop: Some(stopped_scanout_evidence()),
            stop_calls: stop_calls.clone(),
        }),
    );
    let (buffer_id, buffer_generation) = h.register_buffer();
    assert_eq!(
        kinds(&h.submit(1, buffer_id, buffer_generation, 1, 1)),
        vec!["accepted", "presented", "reusable"]
    );

    // The output is re-probed into a new generation; B becomes its current
    // owner and presents on that generation.
    assert!(h.engine.reprobe_output(1, 2));
    assert_eq!(h.engine.output_generation(1), Some(2));
    h.engine
        .grant_login(LoginGrant {
            login_instance: LOGIN_B,
            login_generation: 1,
            domain: DOMAIN_B,
            seat: SEAT,
            uid: UID,
            authorized_outputs: None,
        })
        .expect("grant B");
    let credential_b = h
        .engine
        .issue_credential(IssueRequest {
            login_instance: LOGIN_B,
            login_generation: 1,
            process_pid: PID2,
            process_start_time: START2,
            role: 1,
            purpose: 1,
            domain: DOMAIN_B,
            seat: SEAT,
        })
        .expect("credential B");
    let (conn_b, activated) = h.activate_with_credential(PID2, START2, credential_b);
    assert!(matches!(
        activated.out[0].message,
        Message::ProducerActive(_)
    ));
    let (buffer_b, generation_b) = h.register_buffer_on(conn_b);
    let first_b = h.submit_on(conn_b, 1, buffer_b, generation_b, 2, 2);
    assert!(
        kinds(&first_b).contains(&"presented"),
        "B's frame must present on the new generation: {first_b:?}"
    );
    let sequence_b = h
        .engine
        .last_presentation(DOMAIN_B)
        .expect("B receipt")
        .presentation_sequence;

    // A loses its host: its old generation's submission is still recorded
    // against output 1, generation 1.
    h.engine.host_lost(DOMAIN);
    assert_eq!(h.engine.host_recovery_pending(DOMAIN), Some([0u8; 16]));
    let proof = h
        .engine
        .prepare_host_recovery(DOMAIN, LOGIN, 1, SEAT, UID)
        .expect("a re-probed output settles the old obligation without stopping it");
    assert_eq!(proof.renderer_generation, 1);
    assert!(
        stop_calls.lock().expect("stop calls").is_empty(),
        "an old generation must never stop the current scanout owner: {:?}",
        stop_calls.lock().expect("stop calls")
    );
    assert_eq!(
        h.engine
            .last_presentation(DOMAIN_B)
            .expect("B receipt")
            .presentation_sequence,
        sequence_b,
        "B's current scanout stays untouched"
    );

    // Control: while the affected generation is still current, the same
    // backend is actually asked to stop its scanout.
    let stop_calls = Arc::new(Mutex::new(Vec::new()));
    let mut current = Harness::new(
        |output| {
            output.direct_scanout = true;
            output.plane_composition = false;
            output.full_system_composition = true;
        },
        Box::new(RecordingRecoveryProbeBackend {
            stop: Some(stopped_scanout_evidence()),
            stop_calls: stop_calls.clone(),
        }),
    );
    let (buffer_id, buffer_generation) = current.register_buffer();
    assert_eq!(
        kinds(&current.submit(1, buffer_id, buffer_generation, 1, 1)),
        vec!["accepted", "presented", "reusable"]
    );
    current.engine.host_lost(DOMAIN);
    current
        .engine
        .prepare_host_recovery(DOMAIN, LOGIN, 1, SEAT, UID)
        .expect("stopping the still-current scanout proves recovery");
    assert_eq!(*stop_calls.lock().expect("stop calls"), vec![(1, 1)]);
}

#[test]
fn host_recovery_in_the_same_generation_keeps_the_newer_domains_scanout_owner() {
    const LOGIN_B: u64 = LOGIN + 100;
    const DOMAIN_B: u64 = DOMAIN + 100;

    let stop_calls = Arc::new(Mutex::new(Vec::new()));
    let mut h = Harness::new(
        |output| {
            output.direct_scanout = true;
            output.plane_composition = false;
            output.full_system_composition = true;
        },
        Box::new(RecordingRecoveryProbeBackend {
            stop: Some(stopped_scanout_evidence()),
            stop_calls: stop_calls.clone(),
        }),
    );
    let (buffer_id, buffer_generation) = h.register_buffer();
    assert_eq!(
        kinds(&h.submit(1, buffer_id, buffer_generation, 1, 1)),
        vec!["accepted", "presented", "reusable"]
    );

    // B presents on the same output and the same output generation, taking
    // over the scanout from A without an output reprobe.
    h.engine
        .grant_login(LoginGrant {
            login_instance: LOGIN_B,
            login_generation: 1,
            domain: DOMAIN_B,
            seat: SEAT,
            uid: UID,
            authorized_outputs: None,
        })
        .expect("grant B");
    let credential_b = h
        .engine
        .issue_credential(IssueRequest {
            login_instance: LOGIN_B,
            login_generation: 1,
            process_pid: PID2,
            process_start_time: START2,
            role: 1,
            purpose: 1,
            domain: DOMAIN_B,
            seat: SEAT,
        })
        .expect("credential B");
    let (conn_b, activated) = h.activate_with_credential(PID2, START2, credential_b);
    assert!(matches!(
        activated.out[0].message,
        Message::ProducerActive(_)
    ));
    let (buffer_b, generation_b) = h.register_buffer_on(conn_b);
    let first_b = h.submit_on(conn_b, 1, buffer_b, generation_b, 1, 1);
    assert!(
        kinds(&first_b).contains(&"presented"),
        "B's frame must present on the same generation: {first_b:?}"
    );
    let sequence_b = h
        .engine
        .last_presentation(DOMAIN_B)
        .expect("B receipt")
        .presentation_sequence;

    // A's historical submission has been superseded by B's actual scanout on
    // the same (output, generation); A's recovery must not stop B.
    h.engine.host_lost(DOMAIN);
    let proof = h
        .engine
        .prepare_host_recovery(DOMAIN, LOGIN, 1, SEAT, UID)
        .expect("a same-generation handover settles A without stopping B");
    assert_eq!(proof.renderer_generation, 1);
    assert!(
        stop_calls.lock().expect("stop calls").is_empty(),
        "A's recovery must not stop B's current scanout: {:?}",
        stop_calls.lock().expect("stop calls")
    );
    assert_eq!(
        h.engine
            .last_presentation(DOMAIN_B)
            .expect("B receipt")
            .presentation_sequence,
        sequence_b
    );
    // A's route was sealed when its host was lost; B's domain state and its
    // receipt are untouched by A's recovery.
    assert!(h.engine.active_producer_for(DOMAIN_B));

    // Control: in the same generation, while A still owns the scanout, its
    // recovery is actually allowed to stop that scanout.
    let stop_calls = Arc::new(Mutex::new(Vec::new()));
    let mut current = Harness::new(
        |output| {
            output.direct_scanout = true;
            output.plane_composition = false;
            output.full_system_composition = true;
        },
        Box::new(RecordingRecoveryProbeBackend {
            stop: Some(stopped_scanout_evidence()),
            stop_calls: stop_calls.clone(),
        }),
    );
    let (buffer_id, buffer_generation) = current.register_buffer();
    assert_eq!(
        kinds(&current.submit(1, buffer_id, buffer_generation, 1, 1)),
        vec!["accepted", "presented", "reusable"]
    );
    current.engine.host_lost(DOMAIN);
    current
        .engine
        .prepare_host_recovery(DOMAIN, LOGIN, 1, SEAT, UID)
        .expect("stopping A's own still-current scanout proves recovery");
    assert_eq!(*stop_calls.lock().expect("stop calls"), vec![(1, 1)]);
}

#[test]
fn host_recovery_refuses_when_the_current_attachment_or_authorization_is_gone() {
    let mut h = Harness::new(|_| {}, Box::new(QueuedBackend));
    h.engine.host_lost(DOMAIN);
    let proof = h
        .engine
        .prepare_host_recovery(DOMAIN, LOGIN, 1, SEAT, UID)
        .expect("baseline attachment is current");
    assert_eq!(proof.renderer_generation, 1);
    assert_eq!(
        h.engine.prepare_host_recovery(DOMAIN, LOGIN, 2, SEAT, UID),
        Err(HostRecoveryError::NotAttached)
    );
    assert_eq!(
        h.engine
            .prepare_host_recovery(DOMAIN, LOGIN, 1, SEAT, UID + 1),
        Err(HostRecoveryError::NotAttached)
    );
    assert_eq!(
        h.engine
            .prepare_host_recovery(DOMAIN, LOGIN, 1, SEAT + 1, UID),
        Err(HostRecoveryError::NotAttached)
    );
    h.engine.set_authorization_deadline(DOMAIN, 0);
    h.clock.advance(1);
    assert_eq!(
        h.engine.prepare_host_recovery(DOMAIN, LOGIN, 1, SEAT, UID),
        Err(HostRecoveryError::NotAttached)
    );
    h.engine.system_mut().withdraw_authorization();
    assert_eq!(
        h.engine.prepare_host_recovery(DOMAIN, LOGIN, 1, SEAT, UID),
        Err(HostRecoveryError::NotAttached)
    );
}

struct WithheldScanoutBackend {
    stop: Arc<Mutex<Option<ScanoutStopEvidence>>>,
}

impl PresentationBackend for WithheldScanoutBackend {
    fn submit(&mut self, _frame: &BackendFrame, _storage: &[BorrowedFd<'_>]) -> BackendDecision {
        BackendDecision::Queued
    }

    fn stop_scanout(
        &mut self,
        _output_id: u64,
        _output_generation: u32,
    ) -> Result<ScanoutStopEvidence, seatloom_core::BackendError> {
        self.stop
            .lock()
            .expect("stop evidence")
            .clone()
            .ok_or_else(|| {
                seatloom_core::BackendError::Unsupported("stop scanout unavailable".to_string())
            })
    }
}

#[test]
fn host_recovery_refuses_disconnected_producer_until_the_old_copy_settles() {
    let mut h = Harness::new(
        |output| {
            output.direct_scanout = false;
            output.plane_composition = false;
            output.full_system_composition = true;
        },
        Box::new(RecoveryProbeBackend {
            scanout_complete: true,
            copy_complete: false,
            stop: Some(stopped_scanout_evidence()),
        }),
    );
    let (buffer_id, buffer_generation) = h.register_buffer();
    assert_eq!(
        kinds(&h.submit(1, buffer_id, buffer_generation, 1, 1)),
        vec!["accepted", "presented"]
    );
    let copy_ticket = h
        .engine
        .tickets_for_frame(h.conn, 1)
        .into_iter()
        .find(|(_, kind)| *kind == seatloom_core::ConsumerKind::Copy)
        .map(|(id, _)| id)
        .expect("copy reader ticket");

    // The producer connection ends before the host is lost. The old copy
    // obligation must survive the disconnect and still block the rebuild.
    h.engine.disconnect(h.conn);
    h.engine.host_lost(DOMAIN);
    assert_eq!(
        h.engine.prepare_host_recovery(DOMAIN, LOGIN, 1, SEAT, UID),
        Err(HostRecoveryError::MediaUnsettled),
        "a copy reader left open by a disconnected producer still blocks rebuild"
    );
    // The storage stays isolated, but the old copy's late completion settles
    // the lost account and lets the scanout-proven rebuild proceed.
    assert!(h.engine.complete_ticket(copy_ticket).is_empty());
    let proof = h
        .engine
        .prepare_host_recovery(DOMAIN, LOGIN, 1, SEAT, UID)
        .expect("a settled old copy obligation must not block the rebuild");
    assert_eq!(proof.renderer_generation, 1);
    assert!(
        h.engine.last_presentation(DOMAIN).is_none(),
        "a late old-frame completion or loss must not leave a new receipt"
    );
}

#[test]
fn host_recovery_refuses_withheld_scanout_flip_until_evidence_and_rejects_a_late_receipt() {
    let stop = Arc::new(Mutex::new(None));
    let mut h = Harness::new(
        |output| {
            output.direct_scanout = true;
            output.plane_composition = false;
            output.full_system_composition = true;
        },
        Box::new(WithheldScanoutBackend { stop: stop.clone() }),
    );
    let (buffer_id, buffer_generation) = h.register_buffer();
    assert_eq!(
        kinds(&h.submit(1, buffer_id, buffer_generation, 1, 1)),
        vec!["accepted"]
    );
    assert!(h.engine.last_presentation(DOMAIN).is_none());

    // The direct-scanout frame was submitted to the backend but its flip was
    // never returned, so the old receipt is absent; the actual submission
    // target must still require scanout stop evidence.
    h.engine.host_lost(DOMAIN);
    assert_eq!(
        h.engine.prepare_host_recovery(DOMAIN, LOGIN, 1, SEAT, UID),
        Err(HostRecoveryError::ScanoutStopUnproven)
    );
    let late = h.engine.present_queued_frame(h.conn, 1, 900, 1_000);
    assert!(
        !late
            .iter()
            .any(|wire| matches!(wire.message, Message::Presented(_))),
        "a late flip of the old frame must not become a receipt: {late:?}"
    );
    assert!(h.engine.last_presentation(DOMAIN).is_none());

    *stop.lock().expect("stop evidence") = Some(stopped_scanout_evidence());
    let proof = h
        .engine
        .prepare_host_recovery(DOMAIN, LOGIN, 1, SEAT, UID)
        .expect("actual scanout stop evidence proves recovery");
    assert_eq!(proof.renderer_generation, 1);
}

#[test]
fn host_recovery_refuses_while_effects_are_sealed_and_when_detached_before_install() {
    let mut h = Harness::new(
        |_| {},
        Box::new(HeadlessBackend::new(Arc::new(ManualClock::new(0)))),
    );
    let (buffer_id, buffer_generation) = h.register_buffer();
    assert!(kinds(&h.submit(1, buffer_id, buffer_generation, 1, 1)).contains(&"presented"));
    assert_eq!(h.engine.system().state(), SeatState::Desktop);

    // Effects were sealed without publishing Paused: the old attachment is
    // no longer a current proof, for preparation and for installation.
    h.engine.host_lost(DOMAIN);
    let proof = h
        .engine
        .prepare_host_recovery(DOMAIN, LOGIN, 1, SEAT, UID)
        .expect("proof before the seal");
    h.engine.system_mut().seal_effects();
    assert_eq!(h.engine.system().state(), SeatState::Desktop);
    assert_eq!(
        h.engine.prepare_host_recovery(DOMAIN, LOGIN, 1, SEAT, UID),
        Err(HostRecoveryError::EffectsSealed)
    );
    assert_eq!(
        h.engine.confirm_host_recovery_install(DOMAIN, &proof),
        Err(HostRecoveryError::EffectsSealed)
    );

    // A detach after the proof was obtained but before the install must
    // refuse the installation under the old authorization.
    let mut detached = Harness::new(
        |_| {},
        Box::new(HeadlessBackend::new(Arc::new(ManualClock::new(0)))),
    );
    let (buffer_id, buffer_generation) = detached.register_buffer();
    assert!(kinds(&detached.submit(1, buffer_id, buffer_generation, 1, 1)).contains(&"presented"));
    detached.engine.host_lost(DOMAIN);
    let proof = detached
        .engine
        .prepare_host_recovery(DOMAIN, LOGIN, 1, SEAT, UID)
        .expect("proof before the detach");
    assert!(detached
        .engine
        .revoke_domain(DOMAIN, Reason::Unavailable)
        .is_ok());
    assert_eq!(
        detached
            .engine
            .confirm_host_recovery_install(DOMAIN, &proof),
        Err(HostRecoveryError::NotRecovering)
    );
    assert_eq!(
        detached
            .engine
            .prepare_host_recovery(DOMAIN, LOGIN, 1, SEAT, UID),
        Err(HostRecoveryError::NotRecovering)
    );
}

#[test]
fn other_domain_keeps_its_output_and_input_route_while_a_host_recovers() {
    const LOGIN_B: u64 = LOGIN + 100;
    const DOMAIN_B: u64 = DOMAIN + 100;

    struct DeferredFlipBackend;
    impl PresentationBackend for DeferredFlipBackend {
        fn submit(&mut self, frame: &BackendFrame, _storage: &[BorrowedFd<'_>]) -> BackendDecision {
            BackendDecision::Presented(FlipEvidence::FlipConfirmed {
                path: frame.path,
                output_frame_id: frame.snapshot_id,
                monotonic_time_ns: frame.snapshot_id,
                scanout_complete: false,
                copy_complete: false,
                layer_ids: frame.trusted_layer_ids.clone(),
                submission_sequence: frame.snapshot_id,
            })
        }
    }

    let mut h = Harness::base(
        |output| {
            output.direct_scanout = false;
            output.plane_composition = false;
            output.full_system_composition = true;
        },
        Box::new(DeferredFlipBackend),
    );
    h.engine
        .grant_login(LoginGrant {
            login_instance: LOGIN_B,
            login_generation: 1,
            domain: DOMAIN_B,
            seat: SEAT,
            uid: UID,
            authorized_outputs: None,
        })
        .expect("grant B");
    let credential_b = h
        .engine
        .issue_credential(IssueRequest {
            login_instance: LOGIN_B,
            login_generation: 1,
            process_pid: PID2,
            process_start_time: START2,
            role: 1,
            purpose: 1,
            domain: DOMAIN_B,
            seat: SEAT,
        })
        .expect("credential B");
    let (conn_b, activated) = h.activate_with_credential(PID2, START2, credential_b);
    assert!(matches!(
        activated.out[0].message,
        Message::ProducerActive(_)
    ));
    let (buffer_b, generation_b) = h.register_buffer_on(conn_b);
    let first_b = h.submit_on(conn_b, 1, buffer_b, generation_b, 1, 1);
    assert!(
        kinds(&first_b).contains(&"presented"),
        "B's first frame must present: {first_b:?}"
    );
    assert_eq!(h.engine.system().state(), SeatState::Desktop);
    let producer_b = h.engine.active_producer(DOMAIN_B).expect("B producer");
    assert_eq!(
        h.engine.system().active_route_producer(),
        Some((DOMAIN_B, producer_b))
    );
    assert!(h.engine.input_gate(DOMAIN_B).ordinary_input_open);
    let sequence_b = h
        .engine
        .last_presentation(DOMAIN_B)
        .expect("B receipt")
        .presentation_sequence;

    // A loses its host. B's output receipt and input route must stay live.
    h.engine.host_lost(DOMAIN);
    assert_eq!(h.engine.host_recovery_pending(DOMAIN), Some([0u8; 16]));
    assert!(!h.engine.system().candidate_rights_open(DOMAIN));
    assert!(h.engine.system().candidate_rights_open(DOMAIN_B));
    assert_eq!(
        h.engine.system().active_route_producer(),
        Some((DOMAIN_B, producer_b))
    );
    assert!(h.engine.input_gate(DOMAIN_B).ordinary_input_open);
    assert_eq!(
        h.engine
            .last_presentation(DOMAIN_B)
            .expect("B receipt")
            .presentation_sequence,
        sequence_b
    );

    let (second_buffer_b, second_generation_b) = h.register_buffer_on(conn_b);
    let second_b = h.submit_on(conn_b, 2, second_buffer_b, second_generation_b, 1, 1);
    assert!(
        kinds(&second_b).contains(&"presented"),
        "B must still present while A recovers: {second_b:?}"
    );
    assert!(
        h.engine
            .last_presentation(DOMAIN_B)
            .expect("B receipt updated")
            .presentation_sequence
            > sequence_b
    );

    assert!(h
        .engine
        .route_device_event(SEAT, &DeviceEvent::Added { device_id: 77 })
        .is_none());
    match h.engine.route_device_event(
        SEAT,
        &DeviceEvent::Input {
            device_id: 77,
            kind: InputKind::Keyboard,
            payload: Some(seatloom_core::InputPayload::Key {
                code: 30,
                pressed: true,
            }),
        },
    ) {
        Some(RouteDecision::Routed(RouteTarget::DomainProducer {
            domain,
            producer_id,
            ..
        })) => {
            assert_eq!(domain, DOMAIN_B);
            assert_eq!(producer_id, producer_b);
        }
        other => panic!("B's input route must stay open while A recovers, got {other:?}"),
    }
}
