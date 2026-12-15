use std::collections::HashMap;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::sync::Arc;

use nix::unistd::{pipe, write};
use seatloom_core::credential::CredentialSigner;
use seatloom_core::{
    BackendDecision, BackendFrame, DeviceEvent, DeviceResumeProof, Engine, EngineConfig,
    EvidenceBackend, FlipEvidence, HandleOutcome, HeadlessBackend, Inbound, InputEvent, InputKind,
    InputTrust, IssueRequest, LoginGrant, ManualClock, OutputConfig, PeerIdentity,
    PresentationBackend, QueuedBackend, ResumeTarget, RouteDecision, RouteTarget,
    ScanoutStopEvidence, SeatConfig, SeatState, StaticProcessVerifier, TransitionProof,
    TrustedLayerKind, FOURCC_XR24,
};
use seatloom_protocol::{
    BufferDescriptor, BufferRegistered, DiscardReason, Message, PlaneDesc, Reason, Rect,
    ReleaseBuffer, SubmitBuffer,
};

const SEAT: u64 = 1;
const LOGIN: u64 = 42;
const DOMAIN: u64 = 7;
const PID: u32 = 100;
const START: u64 = 555;
const UID: u32 = 1000;
const WIDTH: u32 = 640;
const HEIGHT: u32 = 480;
const STRIDE: u32 = WIDTH * 4;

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

fn ready_fence() -> OwnedFd {
    let (read, write_end) = pipe().expect("pipe");
    write(write_end.as_fd(), b"x").expect("signal fence");
    drop(write_end);
    read
}

struct Harness {
    engine: Engine,
    requests: HashMap<u64, u64>,
    conn: u64,
}

impl Harness {
    fn new(
        configure: impl FnOnce(&mut OutputConfig),
        backend: Box<dyn PresentationBackend>,
    ) -> Self {
        let clock = Arc::new(ManualClock::new(1_000_000_000));
        let verifier = Arc::new(StaticProcessVerifier::new());
        verifier.add(PID, START, UID);
        let mut engine = Engine::new(
            EngineConfig::new(output(configure)),
            clock,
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
            requests: HashMap::new(),
            conn,
        };
        harness.hello();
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

    fn next_request(&mut self) -> u64 {
        let entry = self.requests.entry(self.conn).or_insert(0);
        *entry += 1;
        *entry
    }

    fn send_with(&mut self, message: Message, fds: Vec<OwnedFd>) -> HandleOutcome {
        let request_id = self.next_request();
        self.engine.handle(
            self.conn,
            Inbound {
                message,
                request_id,
                generation: 0,
                fds,
            },
        )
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
        let file = tempfile::tempfile().expect("temp file");
        file.set_len((STRIDE as u64) * (HEIGHT as u64))
            .expect("size");
        let outcome = self.send_with(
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
        self.send_with(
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
        Box::new(DeferredGpuBackend),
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
    let gpu = tickets
        .iter()
        .find(|(_, kind)| *kind == seatloom_core::ConsumerKind::Gpu)
        .map(|(id, _)| *id)
        .expect("gpu reader ticket");
    // The scanout reader settled on flip; the GPU reader is still open, so
    // storage is not reusable yet.
    let settled = h.engine.complete_ticket(gpu);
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
fn disconnect_quarantines_inflight_readers_without_reusable_events() {
    let mut h = Harness::new(|_| {}, Box::new(QueuedBackend));
    let (buffer_id, buffer_generation) = h.register_buffer();
    let outcome = h.submit(1, buffer_id, buffer_generation, 1, 1);
    assert_eq!(kinds(&outcome), vec!["accepted"]);
    let ticket = h.engine.ticket_for_frame(h.conn, 1).expect("ticket");
    assert_eq!(h.engine.present_queued_frame(h.conn, 1, 900, 1234).len(), 1);
    h.engine.disconnect(h.conn);
    assert!(h.engine.complete_ticket(ticket).is_empty());
    assert_eq!(h.engine.quarantined_ticket_ids(), vec![ticket]);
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
        Box::new(DeferredGpuBackend),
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
        "one open GPU reader must leave both stages as missing evidence"
    );

    let gpu = h
        .engine
        .tickets_for_frame(h.conn, 1)
        .into_iter()
        .find(|(_, kind)| *kind == seatloom_core::ConsumerKind::Gpu)
        .map(|(id, _)| id)
        .expect("gpu ticket");
    let settled = h.engine.complete_ticket(gpu);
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
    let gpu = tickets
        .iter()
        .find(|(_, kind)| *kind == seatloom_core::ConsumerKind::Gpu)
        .map(|(id, _)| *id)
        .expect("gpu ticket");
    let scanout = tickets
        .iter()
        .find(|(_, kind)| *kind == seatloom_core::ConsumerKind::Scanout)
        .map(|(id, _)| *id)
        .expect("scanout ticket");
    let first = h.engine.complete_ticket(gpu);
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
            output_frame_id: frame.snapshot_id,
            monotonic_time_ns: frame.snapshot_id,
            scanout_complete: false,
            gpu_complete: true,
            layer_ids: frame.trusted_layer_ids.clone(),
            submission_sequence: frame.snapshot_id,
        })
    }
}

struct DeferredGpuBackend;

impl PresentationBackend for DeferredGpuBackend {
    fn submit(&mut self, frame: &BackendFrame, _storage: &[BorrowedFd<'_>]) -> BackendDecision {
        BackendDecision::Presented(FlipEvidence::FlipConfirmed {
            output_frame_id: frame.snapshot_id,
            monotonic_time_ns: frame.snapshot_id,
            scanout_complete: true,
            gpu_complete: false,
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
            output_frame_id: frame.snapshot_id,
            monotonic_time_ns: frame.snapshot_id,
            scanout_complete: false,
            gpu_complete: false,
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
            output_frame_id: frame.snapshot_id,
            monotonic_time_ns: frame.snapshot_id,
            scanout_complete: false,
            gpu_complete: false,
            layer_ids: frame.trusted_layer_ids.clone(),
            submission_sequence: frame.snapshot_id,
        })
    }
}

#[test]
fn full_composition_flip_settles_gpu_then_next_flip_settles_scanout() {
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
