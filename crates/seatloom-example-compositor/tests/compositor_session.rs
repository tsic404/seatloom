use std::os::unix::net::UnixStream;
use std::process;
use std::time::{Duration, Instant};

use nix::unistd::getuid;
use seatloom_core::{
    OutputConfig, PresentationBackend, QueuedBackend, RejectingBackend, SeatConfig, TraceName,
};
use seatloom_example_compositor::{
    Admission, CompositorSession, Refusal, SessionError, StoragePattern, Tier, TierAttempt,
};
use seatloom_protocol::{DiscardReason, Reason};
use seatloom_sdk::{ConnectOptions, EventKind, SdkError};
use seatloomd::control::{read_response, write_request, ControlRequest, ControlResponse};
use seatloomd::{start, start_with_backend, DaemonConfig, DaemonHandle};
use tempfile::TempDir;

const LOGIN: u64 = 1;
const DOMAIN: u64 = 1;
const SEAT: u64 = 1;

fn standard(alias: &str, width: u32, height: u32) -> OutputConfig {
    OutputConfig::standard(alias, width, height)
}

fn measured(alias: &str, width: u32, height: u32, min_mhz: u32, max_mhz: u32) -> OutputConfig {
    let mut output = OutputConfig::standard(alias, width, height);
    output.refresh_min_mhz = min_mhz;
    output.refresh_max_mhz = max_mhz;
    output
}

struct Harness {
    dir: TempDir,
    outputs: Vec<OutputConfig>,
    handle: DaemonHandle,
}

impl Harness {
    fn with_outputs(outputs: &[(&str, u32, u32)]) -> Self {
        let outputs = outputs
            .iter()
            .map(|(alias, width, height)| standard(alias, *width, *height))
            .collect();
        Self::new(outputs, None)
    }

    fn with_output_configs(outputs: Vec<OutputConfig>) -> Self {
        Self::new(outputs, None)
    }

    fn with_backend(outputs: &[(&str, u32, u32)], backend: Box<dyn PresentationBackend>) -> Self {
        let outputs = outputs
            .iter()
            .map(|(alias, width, height)| standard(alias, *width, *height))
            .collect();
        Self::new(outputs, Some(backend))
    }

    fn new(outputs: Vec<OutputConfig>, backend: Option<Box<dyn PresentationBackend>>) -> Self {
        let dir = tempfile::tempdir().expect("temp dir");
        let handle = start_daemon(&dir, &outputs, backend);
        let harness = Harness {
            dir,
            outputs,
            handle,
        };
        harness.grant_login();
        harness
    }

    fn config(&self) -> DaemonConfig {
        DaemonConfig {
            producer_socket: self.dir.path().join("producer.sock"),
            control_socket: self.dir.path().join("control.sock"),
            seat: SeatConfig {
                seat_id: SEAT,
                outputs: self.outputs.clone(),
            },
            authority_uid: getuid().as_raw(),
            trusted_supervisor: None,
        }
    }

    /// Restart the daemon with a fresh engine. The new epoch uses the default
    /// headless backend regardless of the previous run's backend.
    fn restart(&mut self) {
        let config = self.config();
        self.handle.stop();
        self.handle = start(config).expect("daemon restarts");
        self.grant_login();
    }

    fn grant_login(&self) {
        self.handle
            .engine()
            .lock()
            .expect("engine")
            .grant_login(seatloom_core::LoginGrant {
                login_instance: LOGIN,
                login_generation: 1,
                domain: DOMAIN,
                seat: SEAT,
                uid: getuid().as_raw(),
                authorized_outputs: None,
            })
            .expect("grant login");
    }

    fn stop(&mut self) {
        self.handle.stop();
    }

    fn credential(&self) -> Vec<u8> {
        let pid = process::id();
        let start_time = seatloomd::proc::process_start_time(pid).expect("process start time");
        self.handle
            .engine()
            .lock()
            .expect("engine")
            .issue_credential(seatloom_core::IssueRequest {
                login_instance: LOGIN,
                login_generation: 1,
                process_pid: pid,
                process_start_time: start_time,
                role: 1,
                purpose: 1,
                domain: DOMAIN,
                seat: SEAT,
            })
            .expect("credential")
    }

    fn options(&self) -> ConnectOptions {
        let mut options = ConnectOptions::new(self.handle.producer_path(), self.credential());
        options.request_timeout = Duration::from_secs(2);
        options.required_capabilities = vec!["buffer.v1".to_string()];
        options.optional_capabilities = vec![
            "input.v1".to_string(),
            "scene.v1".to_string(),
            "graph.v1".to_string(),
            "shader.v1".to_string(),
        ];
        options
    }

    fn session(&self) -> CompositorSession {
        let mut session = CompositorSession::open(self.options()).expect("connect");
        session.announce().expect("announce");
        session
    }

    fn control(&self, request: ControlRequest) -> ControlResponse {
        let mut stream = UnixStream::connect(self.handle.control_path()).expect("control connect");
        write_request(&mut stream, &request).expect("write request");
        read_response(&mut stream)
            .expect("read response")
            .expect("response")
    }

    fn accepted_frames(&self) -> Vec<(Option<u64>, Option<u64>, Option<u32>)> {
        let engine = self.handle.engine();
        let engine = engine.lock().expect("engine");
        engine
            .trace()
            .events()
            .iter()
            .filter(|event| event.event_name == TraceName::FrameAccepted)
            .map(|event| (event.request_id, event.output_id, event.output_generation))
            .collect()
    }

    fn wait_until_disconnected(&self, session: &CompositorSession) {
        let deadline = Instant::now() + Duration::from_secs(3);
        while !session.is_disconnected() {
            assert!(
                Instant::now() < deadline,
                "client did not observe disconnect"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

fn start_daemon(
    dir: &TempDir,
    outputs: &[OutputConfig],
    backend: Option<Box<dyn PresentationBackend>>,
) -> DaemonHandle {
    let config = DaemonConfig {
        producer_socket: dir.path().join("producer.sock"),
        control_socket: dir.path().join("control.sock"),
        seat: SeatConfig {
            seat_id: SEAT,
            outputs: outputs.to_vec(),
        },
        authority_uid: getuid().as_raw(),
        trusted_supervisor: None,
    };
    match backend {
        Some(backend) => start_with_backend(config, backend).expect("daemon starts"),
        None => start(config).expect("daemon starts"),
    }
}

fn kind_name(event: &seatloom_sdk::Event) -> &'static str {
    match &event.kind {
        EventKind::Accepted { .. } => "accepted",
        EventKind::Presented { .. } => "presented",
        EventKind::Discarded { .. } => "discarded",
        EventKind::BufferReusable { .. } => "buffer_reusable",
        EventKind::BufferRetired { .. } => "buffer_retired",
        EventKind::BufferDestroyed { .. } => "buffer_destroyed",
        EventKind::OutputsChanged { .. } => "outputs_changed",
        EventKind::CapabilitiesChanged { .. } => "capabilities_changed",
        EventKind::Revoked { .. } => "revoked",
        EventKind::Input { .. } => "input",
        EventKind::Error { .. } => "error",
    }
}

#[test]
fn a_frame_settles_every_stage_with_matching_identifiers() {
    let harness = Harness::with_outputs(&[("primary", 320, 240)]);
    let mut session = harness.session();
    let snapshot = session.outputs()[0].clone();
    let frame = session
        .import(0, &StoragePattern::default())
        .expect("import");
    assert_eq!(frame.storage_len(), 320 * 240 * 4);

    let request = session.submit(&frame, None).expect("submit");
    let timeout = Duration::from_secs(2);

    let accepted = session
        .next_event(timeout)
        .expect("event")
        .expect("accepted");
    let snapshot_id = match &accepted.kind {
        EventKind::Accepted {
            frame_id,
            snapshot_id,
            request_complete,
        } => {
            assert_eq!(*frame_id, 1, "ACCEPTED must carry the submitted frame");
            assert!(!*request_complete, "ACCEPTED must not complete the request");
            *snapshot_id
        }
        other => panic!("expected ACCEPTED, got {other:?}"),
    };
    assert!(
        session.is_pending(request),
        "the request is pending after ACCEPTED"
    );

    let presented = session
        .next_event(timeout)
        .expect("event")
        .expect("presented");
    match &presented.kind {
        EventKind::Presented {
            frame_id,
            snapshot_id: event_snapshot,
            output_id,
            output_generation,
            request_complete,
            ..
        } => {
            assert_eq!(*frame_id, 1);
            assert_eq!(*event_snapshot, snapshot_id);
            assert_eq!(*output_id, snapshot.view.output_id);
            assert_eq!(*output_generation, snapshot.view.output_generation);
            assert!(
                !*request_complete,
                "PRESENTED must not complete the request"
            );
        }
        other => panic!("expected PRESENTED, got {other:?}"),
    }
    assert!(
        session.is_pending(request),
        "the request is still pending after PRESENTED, before the last ticket"
    );

    let reusable = session
        .next_event(timeout)
        .expect("event")
        .expect("reusable");
    match &reusable.kind {
        EventKind::BufferReusable {
            frame_id,
            snapshot_id: event_snapshot,
            buffer_id,
            buffer_generation,
            ticket_id,
            request_complete,
            ..
        } => {
            assert_eq!(*frame_id, 1);
            assert_eq!(*event_snapshot, snapshot_id);
            assert_eq!(*buffer_id, frame.buffer.id);
            assert_eq!(*buffer_generation, frame.buffer.generation);
            assert_eq!(*ticket_id, 1);
            assert!(*request_complete, "the last ticket completes the request");
        }
        other => panic!("expected BUFFER_REUSABLE, got {other:?}"),
    }
    assert!(
        !session.is_pending(request),
        "the request completes once the final ticket is consumed"
    );

    let settlement = session.settlement(request).expect("tracked");
    assert!(settlement.completed);
    assert!(settlement.presented());
    assert!(settlement.reusable());
    assert_eq!(settlement.snapshot_id, Some(snapshot_id));
    assert_eq!(settlement.tickets.len(), 1);
    assert_eq!(session.duplicates(), 0);

    // The same buffer is reusable only now, after its completing receipt.
    let reused = session
        .submit(&frame, None)
        .expect("reuse after settlement");
    session.pump(Duration::from_secs(2)).expect("second frame");
    assert!(session
        .settlement(reused)
        .is_some_and(|value| value.presented()));

    let release = session.release(&frame).expect("release");
    session
        .pump(Duration::from_secs(2))
        .expect("release events");
    assert!(session
        .settlement(release)
        .is_some_and(|value| value.completed));
    session.close().expect("clean disconnect");
}

#[test]
fn a_buffer_cannot_be_resubmitted_while_its_request_is_pending() {
    let harness = Harness::with_outputs(&[("primary", 320, 240)]);
    let mut session = harness.session();
    let frame = session
        .import(0, &StoragePattern::default())
        .expect("import");
    let request = session.submit(&frame, None).expect("submit");
    assert!(session.is_pending(request));
    let refused = session.submit(&frame, None);
    assert!(
        matches!(refused, Err(SessionError::BufferBusy { .. })),
        "reuse before the completing receipt must be refused: {refused:?}"
    );
    session.pump(Duration::from_secs(2)).expect("settlement");
    assert!(session
        .settlement(request)
        .is_some_and(|value| value.completed));
    session
        .submit(&frame, None)
        .expect("settled buffer is reusable again");
}

#[test]
fn a_discarded_frame_with_its_final_receipt_is_reusable() {
    let harness = Harness::with_backend(
        &[("primary", 320, 240)],
        Box::new(RejectingBackend::new(Reason::Unsupported)),
    );
    let mut session = harness.session();
    let frame = session
        .import(0, &StoragePattern::default())
        .expect("import");
    let request = session.submit(&frame, None).expect("submit");
    let events = session
        .pump(Duration::from_secs(2))
        .expect("settlement events");
    let ordered: Vec<&str> = events
        .iter()
        .filter(|event| event.request_id == request)
        .map(kind_name)
        .collect();
    assert_eq!(
        ordered,
        ["accepted", "discarded", "buffer_reusable"],
        "a rejected frame still settles its reader ticket"
    );
    let settlement = session.settlement(request).expect("tracked");
    assert!(settlement.completed);
    assert!(!settlement.presented(), "a discarded frame did not present");
    assert!(
        settlement.reusable(),
        "storage reuse follows the final receipt, not the presentation outcome"
    );

    // The receipt makes the storage usable again for the same connection.
    session
        .submit(&frame, None)
        .expect("discarded storage is reusable after its final receipt");
}

#[test]
fn a_revoked_frame_keeps_its_storage_isolated() {
    let harness = Harness::with_backend(&[("primary", 320, 240)], Box::new(QueuedBackend));
    let mut session = harness.session();
    let frame = session
        .import(0, &StoragePattern::default())
        .expect("import");
    let request = session.submit(&frame, None).expect("submit");
    let events = session
        .pump(Duration::from_millis(300))
        .expect("accepted event");
    assert!(events
        .iter()
        .any(|event| matches!(event.kind, EventKind::Accepted { .. })));
    assert!(session.is_pending(request));

    let response = harness.control(ControlRequest::RevokeDomain {
        domain: DOMAIN,
        reason: "unavailable".to_string(),
    });
    assert!(
        matches!(response, ControlResponse::Ok { .. }),
        "{response:?}"
    );

    let mut notices = Vec::new();
    while let Some(event) = session
        .next_event(Duration::from_millis(300))
        .expect("notice")
    {
        notices.push(event);
    }
    let revoked = notices
        .iter()
        .find(|event| matches!(event.kind, EventKind::Revoked { .. }))
        .expect("revocation notice");
    assert_eq!(revoked.request_id, 0, "revocation is connection-level");
    assert!(
        notices.iter().any(|event| event.request_id == request
            && matches!(
                event.kind,
                EventKind::Discarded {
                    reason: DiscardReason::Revoked,
                    ..
                }
            )),
        "the live frame must be discarded: {notices:?}"
    );
    assert!(
        notices.iter().all(|event| !(event.request_id == request
            && matches!(event.kind, EventKind::BufferReusable { .. }))),
        "a revoked frame must not report reusable storage"
    );
    let settlement = session.settlement(request).expect("tracked");
    assert!(!settlement.completed);
    assert!(!settlement.reusable());
    assert!(settlement.tickets.is_empty());

    // The buffer stays unusable and new submissions are sealed.
    assert!(matches!(
        session.submit(&frame, None),
        Err(SessionError::BufferBusy { .. })
    ));
    assert!(session.import(0, &StoragePattern::default()).is_err());
    assert!(matches!(
        session.close(),
        Err(SessionError::Sdk(SdkError::Busy))
    ));
    assert!(
        !session.is_disconnected(),
        "a Busy close must keep the connection usable"
    );
    assert!(
        !session.is_closed(),
        "a Busy close must not tear the connection down"
    );
}

#[test]
fn every_output_is_presented_with_its_own_generation() {
    let harness = Harness::with_outputs(&[("primary", 320, 240), ("secondary", 160, 120)]);
    let mut session = harness.session();
    assert_eq!(session.outputs().len(), 2);
    for snapshot in session.outputs() {
        assert_eq!(snapshot.capabilities.output_id, snapshot.view.output_id);
        assert_eq!(
            snapshot.capabilities.output_generation,
            snapshot.view.output_generation
        );
    }
    assert_ne!(
        session.outputs()[0].view.output_id,
        session.outputs()[1].view.output_id
    );

    let mut requests = Vec::new();
    for index in 0..session.outputs().len() {
        let frame = session
            .import(index, &StoragePattern::default())
            .expect("import");
        let request = session.submit(&frame, None).expect("submit");
        requests.push((request, index));
    }
    let events = session
        .pump(Duration::from_secs(2))
        .expect("settlement events");
    for (request, index) in requests {
        assert!(session
            .settlement(request)
            .is_some_and(|value| value.presented()));
        let presented = events
            .iter()
            .find_map(|event| match &event.kind {
                EventKind::Presented {
                    output_id,
                    output_generation,
                    ..
                } if event.request_id == request => Some((*output_id, *output_generation)),
                _ => None,
            })
            .expect("presented event for the request");
        assert_eq!(presented.0, session.outputs()[index].view.output_id);
        assert_eq!(presented.1, session.outputs()[index].view.output_generation);
    }
}

#[test]
fn a_refused_tier_never_reaches_the_daemon() {
    let harness = Harness::with_outputs(&[("primary", 320, 240)]);
    let mut session = harness.session();
    let frames_before = harness.accepted_frames().len();
    let imports_before = session.imports();
    for tier in [
        Tier::X11Dri3,
        Tier::X11Glx,
        Tier::GuestWindowExport,
        Tier::SecondSeat,
    ] {
        let outcome = session.submit_tier(0, tier, &StoragePattern::default());
        assert!(
            matches!(
                outcome,
                Err(SessionError::Refused(Refusal::NotRepresentable))
            ),
            "{tier:?} must be refused before any import: {outcome:?}"
        );
    }
    assert_eq!(
        session.imports(),
        imports_before,
        "a refused tier must not import a buffer"
    );
    assert_eq!(
        harness.accepted_frames().len(),
        frames_before,
        "a refused tier must not reach the daemon as a frame"
    );
    assert!(session.unsettled().is_empty());
}

#[test]
fn a_fallback_tier_settles_the_same_attempt_on_the_buffer_path() {
    let harness = Harness::with_outputs(&[("primary", 320, 240), ("secondary", 160, 120)]);
    let mut session = harness.session();
    let output_id = session.outputs()[1].view.output_id;
    let response = harness.control(ControlRequest::ReprobeOutput {
        output_id,
        generation: 2,
    });
    assert!(
        matches!(response, ControlResponse::Ok { .. }),
        "{response:?}"
    );
    session.announce().expect("re-announce after re-probe");
    let snapshot = session.outputs()[1].clone();
    assert_eq!(snapshot.view.output_generation, 2, "non-default generation");
    assert_ne!(
        snapshot.view.output_id,
        session.outputs()[0].view.output_id,
        "non-default output"
    );

    let before = harness.accepted_frames().len();
    let attempt = session
        .submit_tier(1, Tier::Scene, &StoragePattern::default())
        .expect("fallback submits");
    let request = attempt.request();
    assert_eq!(attempt.fallback_reason(), Some(Refusal::NotAnnounced));
    assert!(
        matches!(attempt, TierAttempt::Fallback { .. }),
        "scene must fall back on the same attempt"
    );

    session.pump(Duration::from_secs(2)).expect("settlement");
    assert!(
        session
            .settlement(request)
            .is_some_and(|value| value.presented()),
        "{:?}",
        session.settlement(request)
    );

    let after = harness.accepted_frames();
    assert_eq!(
        after.len(),
        before + 1,
        "the attempt must add exactly one accepted frame"
    );
    let (accepted_request, accepted_output, accepted_generation) = after.last().expect("frame");
    assert_eq!(*accepted_request, Some(request));
    assert_eq!(*accepted_output, Some(snapshot.view.output_id));
    assert_eq!(*accepted_generation, Some(snapshot.view.output_generation));

    // The attempt hands back the imported frame: retire it to BUFFER_DESTROYED
    // and close the connection normally.
    let release = session.release(attempt.frame()).expect("release");
    session
        .pump(Duration::from_secs(2))
        .expect("release events");
    assert!(
        session
            .settlement(release)
            .is_some_and(|value| value.completed),
        "the fallback attempt must be retirable: {:?}",
        session.settlement(release)
    );
    assert_eq!(session.settled_releases(), 1);
    session
        .close()
        .expect("clean close after the fallback lifecycle");
}

#[test]
fn a_failed_submission_returns_its_import_for_cleanup() {
    let harness = Harness::with_backend(
        &[("primary", 320, 240)],
        Box::new(RejectingBackend::new(Reason::Unsupported)),
    );
    let mut session = harness.session();
    let pattern = StoragePattern::default();
    let mut queued = Vec::new();
    for _ in 0..64 {
        let frame = session.import(0, &pattern).expect("import");
        session.submit(&frame, None).expect("submit within limit");
        queued.push(frame);
    }
    assert_eq!(session.imports(), 64);

    let outcome = session.submit_tier(0, Tier::Buffer, &pattern);
    let Err(SessionError::SubmitFailed { frame, source }) = outcome else {
        panic!("the 65th submit must fail locally: {outcome:?}");
    };
    assert!(
        matches!(*source, SessionError::Sdk(SdkError::Backpressure)),
        "{source:?}"
    );
    assert_eq!(
        session.imports(),
        65,
        "the failed attempt imported a buffer before the submit failed"
    );
    assert!(
        queued
            .iter()
            .all(|queued| queued.buffer.id != frame.buffer.id),
        "the failed attempt must hand back its own imported buffer"
    );

    // The returned handle still retires once the outstanding requests settle.
    session.pump(Duration::from_secs(2)).expect("drain");
    let release = session
        .release(&frame)
        .expect("retire the import returned by the failure");
    session
        .pump(Duration::from_secs(2))
        .expect("release events");
    assert!(session
        .settlement(release)
        .is_some_and(|value| value.completed));
    for queued in &queued {
        session.release(queued).expect("retire the queued import");
    }
    session
        .pump(Duration::from_secs(2))
        .expect("release events");
    assert_eq!(session.settled_releases(), 65);
    session
        .close()
        .expect("clean close after the failure cleanup");
}

#[test]
fn a_rejected_release_does_not_count_as_a_retirement() {
    let harness = Harness::with_outputs(&[("primary", 320, 240)]);
    let mut session = harness.session();
    let frame = session
        .import(0, &StoragePattern::default())
        .expect("import");
    let release = session.release(&frame).expect("release");
    session
        .pump(Duration::from_secs(2))
        .expect("release events");
    assert!(
        session
            .settlement(release)
            .is_some_and(|value| value.destroyed),
        "a real BUFFER_DESTROYED marks the retirement"
    );
    assert_eq!(session.settled_releases(), 1);

    // Releasing the destroyed buffer again reaches the server, which rejects
    // it; that completion must not be counted as a retirement.
    let rejected = session
        .release(&frame)
        .expect("the release request is sent");
    session.pump(Duration::from_millis(500)).expect("rejection");
    let settlement = session.settlement(rejected).expect("tracked");
    assert_eq!(
        settlement.terminal,
        Some(seatloom_example_compositor::Terminal::Rejected {
            reason: Reason::Unavailable
        }),
        "the daemon reports the buffer as unavailable"
    );
    assert!(settlement.completed);
    assert!(!settlement.destroyed);
    assert_eq!(
        session.settled_releases(),
        1,
        "a rejected release must not count as a destroyed buffer"
    );
}

#[test]
fn a_busy_close_keeps_the_connection_usable() {
    let harness = Harness::with_outputs(&[("primary", 320, 240)]);
    let mut session = harness.session();
    let frame = session
        .import(0, &StoragePattern::default())
        .expect("import");
    let request = session.submit(&frame, None).expect("submit");
    assert!(session.is_pending(request));

    assert!(matches!(
        session.close(),
        Err(SessionError::Sdk(SdkError::Busy))
    ));
    assert!(!session.is_disconnected());
    assert!(
        !session.is_closed(),
        "a Busy close must not tear the connection down"
    );

    // The same connection still settles, retires and closes.
    let events = session
        .pump(Duration::from_secs(2))
        .expect("settlement events");
    assert!(events
        .iter()
        .any(|event| event.request_id == request
            && matches!(event.kind, EventKind::Presented { .. })));
    assert!(session
        .settlement(request)
        .is_some_and(|value| value.reusable()));
    let release = session.release(&frame).expect("release");
    session
        .pump(Duration::from_secs(2))
        .expect("release events");
    assert!(session
        .settlement(release)
        .is_some_and(|value| value.completed));
    session
        .close()
        .expect("close succeeds once the connection is settled");
}

#[test]
fn a_configured_refresh_interval_never_authorises_a_claim() {
    let harness = Harness::with_output_configs(vec![
        measured("primary", 320, 240, 59_000, 144_000),
        standard("secondary", 160, 120),
    ]);
    let mut session = harness.session();
    // The window is timing information only. No `refresh.<rate>` tier is
    // negotiated, so every claim is refused and the caller keeps Buffer.
    assert_eq!(
        session.plan_present_time(0, Some(60)),
        Err(Refusal::UnmeasuredRefresh),
        "an advertised 59-144 Hz window alone must not authorise a claim"
    );
    assert_eq!(
        session.plan_present_time(0, Some(144)),
        Err(Refusal::UnmeasuredRefresh)
    );
    assert_eq!(
        session.plan_present_time(0, Some(240)),
        Err(Refusal::UnmeasuredRefresh)
    );
    assert_eq!(
        session.plan_present_time(1, Some(60)),
        Err(Refusal::UnmeasuredRefresh)
    );
    assert_eq!(session.plan_present_time(1, None), Ok(None));

    // The decision is read from the requested output, not always index zero.
    session.announce().expect("re-announce");
}

#[test]
fn unannounced_tiers_are_refused_or_fall_back_before_any_submission() {
    let harness = Harness::with_outputs(&[("primary", 320, 240)]);
    let mut session = harness.session();
    for tier in [Tier::Scene, Tier::Graph, Tier::Shader] {
        assert_eq!(
            session.admit(0, tier, false),
            Admission::FallbackToBuffer(Refusal::NotAnnounced)
        );
        assert_eq!(
            session.admit(0, tier, true),
            Admission::Refused(Refusal::NotAnnounced)
        );
    }
    for tier in [
        Tier::X11Dri3,
        Tier::X11Glx,
        Tier::GuestWindowExport,
        Tier::SecondSeat,
    ] {
        assert_eq!(
            session.admit(0, tier, false),
            Admission::Refused(Refusal::NotRepresentable)
        );
    }
    assert_eq!(
        session.admit(0, Tier::CrossGpuZeroCopy, false),
        Admission::FallbackToBuffer(Refusal::UnverifiedCopy)
    );

    // A format or modifier the snapshot does not carry is refused locally.
    let refused = session.import_with(0, 0x3231_564e, 0, 1, &StoragePattern::default());
    assert!(
        matches!(refused, Err(SessionError::Refused(Refusal::NotAnnounced))),
        "{refused:?}"
    );
    let refused = session.import_with(0, 0x3432_5258, 2, 1, &StoragePattern::default());
    assert!(
        matches!(refused, Err(SessionError::Refused(Refusal::NotAnnounced))),
        "{refused:?}"
    );
}

#[test]
fn reconnect_starts_a_new_epoch_and_rejects_old_objects() {
    let mut harness = Harness::with_outputs(&[("primary", 320, 240)]);
    let mut session = harness.session();
    let frame = session
        .import(0, &StoragePattern::default())
        .expect("import");
    let request = session.submit(&frame, None).expect("submit");
    session.pump(Duration::from_secs(2)).expect("settlement");
    assert!(session
        .settlement(request)
        .is_some_and(|value| value.presented()));

    harness.stop();
    harness.wait_until_disconnected(&session);

    harness.restart();
    let mut session = session.reconnect(harness.options()).expect("reconnect");
    assert_eq!(session.epoch(), 1);
    assert!(
        session.settlement(request).is_none(),
        "the previous epoch's settlement is gone"
    );
    let stale = session.submit(&frame, None);
    assert!(
        matches!(stale, Err(SessionError::StaleObject)),
        "old identifiers must not be reused: {stale:?}"
    );

    session.announce().expect("announce on the new connection");
    let frame = session
        .import(0, &StoragePattern::default())
        .expect("re-import");
    let request = session.submit(&frame, None).expect("submit");
    session.pump(Duration::from_secs(2)).expect("settlement");
    assert!(
        session
            .settlement(request)
            .is_some_and(|value| value.presented()),
        "{:?}",
        session.settlement(request)
    );
    let release = session.release(&frame).expect("release");
    session
        .pump(Duration::from_secs(2))
        .expect("release events");
    assert!(session
        .settlement(release)
        .is_some_and(|value| value.completed));
    session.close().expect("clean disconnect");
}

#[test]
fn an_in_flight_frame_does_not_survive_a_disconnect() {
    let mut harness = Harness::with_backend(&[("primary", 320, 240)], Box::new(QueuedBackend));
    let mut session = harness.session();
    let frame = session
        .import(0, &StoragePattern::default())
        .expect("import");
    let request = session.submit(&frame, None).expect("submit");
    let events = session
        .pump(Duration::from_millis(300))
        .expect("accepted event");
    assert!(events
        .iter()
        .any(|event| matches!(event.kind, EventKind::Accepted { .. })));
    assert!(session.is_pending(request));

    harness.stop();
    harness.wait_until_disconnected(&session);
    let settlement = session.settlement(request).expect("tracked");
    assert!(
        !settlement.completed,
        "an unexpected disconnect never completes the request"
    );
    assert!(
        !settlement.reusable(),
        "a frame whose readers never settled must not report reusable storage"
    );
    assert!(matches!(
        session.next_event(Duration::from_millis(50)),
        Err(SessionError::Sdk(SdkError::Disconnected))
    ));

    harness.restart();
    let mut session = session.reconnect(harness.options()).expect("reconnect");
    session.announce().expect("announce on the new epoch");
    let fresh = session
        .import(0, &StoragePattern::default())
        .expect("re-import");
    let request = session.submit(&fresh, None).expect("submit");
    session.pump(Duration::from_secs(2)).expect("settlement");
    assert!(
        session
            .settlement(request)
            .is_some_and(|value| value.presented()),
        "a fresh buffer on the new epoch must present: {:?}",
        session.settlement(request)
    );
}

#[test]
fn a_generation_change_requires_a_fresh_snapshot_before_presenting() {
    let harness = Harness::with_outputs(&[("primary", 320, 240)]);
    let mut session = harness.session();
    let first = session
        .import(0, &StoragePattern::default())
        .expect("import");
    let request = session.submit(&first, None).expect("submit");
    session.pump(Duration::from_secs(2)).expect("settlement");
    assert!(session
        .settlement(request)
        .is_some_and(|value| value.presented()));

    let output_id = session.outputs()[0].view.output_id;
    let response = harness.control(ControlRequest::QuarantineOutput {
        output_id,
        reason: "stop_scan_unproven".to_string(),
    });
    assert!(
        matches!(response, ControlResponse::Ok { .. }),
        "{response:?}"
    );

    let quarantined = session
        .import(0, &StoragePattern::default())
        .expect("import");
    let request = session.submit(&quarantined, None).expect("submit");
    session.pump(Duration::from_secs(2)).expect("rejection");
    let settlement = session.settlement(request).expect("tracked");
    assert_eq!(
        settlement.terminal,
        Some(seatloom_example_compositor::Terminal::Rejected {
            reason: Reason::Unavailable
        }),
        "a quarantined output must not present"
    );

    let response = harness.control(ControlRequest::ReprobeOutput {
        output_id,
        generation: 2,
    });
    assert!(
        matches!(response, ControlResponse::Ok { .. }),
        "{response:?}"
    );

    // The snapshot from before the re-probe is stale.
    let stale = session
        .import(0, &StoragePattern::default())
        .expect("import");
    let request = session.submit(&stale, None).expect("submit");
    session.pump(Duration::from_secs(2)).expect("rejection");
    assert_eq!(
        session.settlement(request).and_then(|value| value.terminal),
        Some(seatloom_example_compositor::Terminal::Rejected {
            reason: Reason::Unavailable
        }),
        "an old output generation must not be submitted"
    );

    session.announce().expect("re-query the new generation");
    assert_eq!(session.outputs()[0].view.output_generation, 2);
    let frame = session
        .import(0, &StoragePattern::default())
        .expect("import");
    let request = session.submit(&frame, None).expect("submit");
    session.pump(Duration::from_secs(2)).expect("settlement");
    assert!(session
        .settlement(request)
        .is_some_and(|value| value.presented()));
}
