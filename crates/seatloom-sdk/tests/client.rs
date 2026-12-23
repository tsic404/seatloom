use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::process;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use nix::sys::socket::{
    accept, bind, listen, recvmsg, sendmsg, AddressFamily, Backlog, ControlMessageOwned, MsgFlags,
    SockFlag, SockType, UnixAddr,
};
use nix::unistd::{getuid, pipe, write};
use seatloom_core::{IssueRequest, LoginGrant, OutputConfig, PresentationBackend, SeatConfig};
use seatloom_protocol::{
    encode_record, parse_record, Accepted, ActivateProducer, BufferDescriptor, BufferReusable,
    CapabilitiesChanged, Header, Kind, Message, PlaneDesc, Presented, ProducerActive,
    ProtocolError, Reason, ReuseReason, SubmitBuffer, Tlv, TlvWriter, Value, VersionRange, Welcome,
    HEADER_LEN, MAX_FDS, MAX_PAYLOAD,
};
use seatloom_sdk::{BufferHandle, Client, ConnectOptions, Event, EventKind, EventMode, SdkError};
use seatloomd::{start, start_with_backend, DaemonConfig, DaemonHandle};
use tempfile::TempDir;

const WIDTH: u32 = 320;
const HEIGHT: u32 = 240;
const FOURCC_XR24: u32 = 0x3432_5258;

struct TestDaemon {
    _dir: TempDir,
    handle: DaemonHandle,
    login: u64,
    domain: u64,
    pid: u32,
    start_time: u64,
}

impl TestDaemon {
    fn new(backend: Option<Box<dyn PresentationBackend>>) -> TestDaemon {
        let dir = tempfile::tempdir().expect("temp dir");
        let producer_socket = dir.path().join("producer.sock");
        let control_socket = dir.path().join("control.sock");
        let seat = SeatConfig {
            seat_id: 1,
            outputs: vec![OutputConfig::standard("primary", WIDTH, HEIGHT)],
        };
        let config = DaemonConfig {
            producer_socket,
            control_socket,
            seat,
            authority_uid: getuid().as_raw(),
            trusted_supervisor: None,
        };
        let handle = match backend {
            Some(backend) => start_with_backend(config, backend),
            None => start(config),
        }
        .expect("daemon starts");
        let uid = getuid().as_raw();
        let pid = process::id();
        let start_time = seatloomd::proc::process_start_time(pid).expect("process start time");
        handle
            .engine()
            .lock()
            .expect("engine")
            .grant_login(LoginGrant {
                login_instance: 1,
                login_generation: 1,
                domain: 1,
                seat: 1,
                uid,
                authorized_outputs: None,
            })
            .expect("grant login");
        // Model a deployment with effective input routing so the fixture can
        // negotiate input.v1; a daemon that never enables input advertises
        // buffer.v1 alone.
        handle
            .engine()
            .lock()
            .expect("engine")
            .set_input_enabled(true);
        TestDaemon {
            _dir: dir,
            handle,
            login: 1,
            domain: 1,
            pid,
            start_time,
        }
    }

    fn credential(&self) -> Vec<u8> {
        self.handle
            .engine()
            .lock()
            .expect("engine")
            .issue_credential(IssueRequest {
                login_instance: self.login,
                login_generation: 1,
                process_pid: self.pid,
                process_start_time: self.start_time,
                role: 1,
                purpose: 1,
                domain: self.domain,
                seat: 1,
            })
            .expect("credential")
    }

    fn options(&self, mode: EventMode) -> ConnectOptions {
        let mut options = ConnectOptions::new(self.handle.producer_path(), self.credential());
        options.event_mode = mode;
        options.request_timeout = Duration::from_secs(2);
        options.version = VersionRange {
            major: 1,
            minor_min: 0,
            minor_max: 2,
        };
        options
    }

    fn connect(&self) -> Client {
        Client::connect(self.options(EventMode::Queue)).expect("connect")
    }

    fn restart(&mut self) {
        self.handle.stop();
        let config = DaemonConfig {
            producer_socket: self.handle.producer_path().to_path_buf(),
            control_socket: self.handle.control_path().to_path_buf(),
            seat: SeatConfig {
                seat_id: 1,
                outputs: vec![OutputConfig::standard("primary", WIDTH, HEIGHT)],
            },
            authority_uid: getuid().as_raw(),
            trusted_supervisor: None,
        };
        let handle = start(config).expect("daemon restarts");
        handle
            .engine()
            .lock()
            .expect("engine")
            .grant_login(LoginGrant {
                login_instance: 1,
                login_generation: 1,
                domain: 1,
                seat: 1,
                uid: getuid().as_raw(),
                authorized_outputs: None,
            })
            .expect("grant login");
        self.handle = handle;
    }
}

fn ready_fence() -> OwnedFd {
    let (read, write_end) = pipe().expect("pipe");
    write(write_end.as_fd(), b"x").expect("signal");
    drop(write_end);
    read
}

struct Frame {
    buffer: BufferHandle,
    output_id: u64,
    output_generation: u32,
    capability_generation: u32,
}

fn prepare_frame(client: &Client) -> Frame {
    let file = tempfile::tempfile().expect("temp file");
    file.set_len((WIDTH as u64) * 4 * HEIGHT as u64)
        .expect("size");
    let descriptor = BufferDescriptor {
        width: WIDTH,
        height: HEIGHT,
        fourcc: FOURCC_XR24,
        modifier: 0,
        planes: vec![PlaneDesc {
            fd_slot: 0,
            offset: 0,
            stride: WIDTH * 4,
        }],
        sync_type: 1,
    };
    let buffer = client
        .register_buffer(&descriptor, &[file.as_fd()])
        .expect("register buffer");
    let outputs = client.outputs().expect("outputs");
    let output = &outputs.outputs[0];
    let capabilities = client
        .capabilities(output.output_id, output.output_generation)
        .expect("capabilities");
    Frame {
        buffer,
        output_id: output.output_id,
        output_generation: output.output_generation,
        capability_generation: capabilities.capability_generation,
    }
}

fn submission(frame: &Frame, frame_id: u64) -> SubmitBuffer {
    SubmitBuffer {
        frame_id,
        output_id: frame.output_id,
        output_generation: frame.output_generation,
        capability_generation: frame.capability_generation,
        buffer_id: frame.buffer.id,
        buffer_generation: frame.buffer.generation,
        content_revision: frame_id,
        damage: vec![seatloom_protocol::Rect {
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
    }
}

fn drain_until_complete(client: &Client, request: u64) -> Vec<Event> {
    let mut events = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(3);
    while client.request_pending(request) {
        assert!(
            Instant::now() < deadline,
            "request {request} did not complete"
        );
        events.push(
            client
                .next_event(Some(Duration::from_millis(500)))
                .expect("event"),
        );
    }
    events
}

#[test]
fn capability_change_refreshes_the_sdk_view_and_the_wire_query() {
    let daemon = TestDaemon::new(None);
    let client = daemon.connect();
    assert!(client
        .negotiated_capabilities()
        .iter()
        .any(|capability| capability == "input.v1"));
    let outputs = client.outputs().expect("outputs");
    let output = &outputs.outputs[0];
    let before = client
        .capabilities(output.output_id, output.output_generation)
        .expect("capabilities");
    assert!(before
        .capabilities
        .iter()
        .any(|capability| capability == "input.v1"));

    daemon.handle.device_input().set_input_enabled(false);

    let changed = loop {
        match client
            .next_event(Some(Duration::from_secs(2)))
            .expect("event")
        {
            event if matches!(event.kind, EventKind::CapabilitiesChanged { .. }) => break event,
            _ => continue,
        }
    };
    let EventKind::CapabilitiesChanged { capabilities, .. } = changed.kind else {
        unreachable!()
    };
    assert_eq!(capabilities, vec!["buffer.v1".to_string()]);
    assert!(
        !client
            .negotiated_capabilities()
            .iter()
            .any(|capability| capability == "input.v1"),
        "the SDK must not keep the WELCOME cache"
    );
    let after = client
        .capabilities(output.output_id, output.output_generation)
        .expect("capabilities");
    assert_eq!(
        after.capabilities,
        vec!["buffer.v1".to_string()],
        "the wire query must expose the current effective set"
    );
    assert_eq!(
        after.capability_generation, before.capability_generation,
        "the output-scoped generation must not move with input routing"
    );
    client.disconnect().expect("disconnect");
}

#[test]
fn connect_reads_outputs_and_capabilities() {
    let daemon = TestDaemon::new(None);
    let client = daemon.connect();
    assert_eq!(client.producer().domain_id, 1);
    assert_eq!(client.producer().seat_id, 1);
    assert!(client.producer().producer_id > 0);
    assert_eq!(client.version(), (1, 0));
    assert_eq!(
        client.negotiated_capabilities(),
        ["buffer.v1".to_string(), "input.v1".to_string()]
    );
    let outputs = client.outputs().expect("outputs");
    assert_eq!(outputs.outputs.len(), 1);
    assert_eq!(outputs.outputs[0].alias, "primary");
    assert_eq!(outputs.outputs[0].width, WIDTH);
    let capabilities = client
        .capabilities(
            outputs.outputs[0].output_id,
            outputs.outputs[0].output_generation,
        )
        .expect("capabilities");
    assert_eq!(capabilities.capability_generation, 1);
    assert_eq!(capabilities.formats[0].fourcc, FOURCC_XR24);
    client.disconnect().expect("disconnect");
}

#[test]
fn submit_presents_then_releases_after_ticket_settlement() {
    let daemon = TestDaemon::new(None);
    let client = daemon.connect();
    let frame = prepare_frame(&client);
    let fence = ready_fence();
    let request = client
        .submit(submission(&frame, 1), fence.as_fd())
        .expect("submit");
    assert!(client.request_pending(request));
    let events = drain_until_complete(&client, request);
    let kinds: Vec<&EventKind> = events.iter().map(|event| &event.kind).collect();
    assert!(matches!(kinds[0], EventKind::Accepted { .. }));
    assert!(matches!(kinds[1], EventKind::Presented { .. }));
    assert!(matches!(kinds[2], EventKind::BufferReusable { .. }));
    assert!(events.iter().all(|event| event.request_id == request));
    assert!(events
        .windows(2)
        .all(|pair| pair[0].event_id < pair[1].event_id));
    assert!(events.last().expect("last").request_complete());

    let release = client.release_buffer(&frame.buffer).expect("release");
    let events = drain_until_complete(&client, release);
    assert!(events
        .iter()
        .any(|event| matches!(event.kind, EventKind::BufferDestroyed { .. })));
    client.disconnect().expect("disconnect");
}

#[test]
fn callback_mode_delivers_ordered_events_once() {
    let daemon = TestDaemon::new(None);
    let seen: Arc<Mutex<Vec<Event>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_callback = seen.clone();
    let mode = EventMode::Callback(Arc::new(move |event| {
        seen_callback.lock().expect("events").push(event);
    }));
    let client = Client::connect(daemon.options(mode)).expect("connect");
    assert!(matches!(client.next_event(None), Err(SdkError::Invalid)));
    let frame = prepare_frame(&client);
    let fence = ready_fence();
    let request = client
        .submit(submission(&frame, 1), fence.as_fd())
        .expect("submit");
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if seen
            .lock()
            .expect("events")
            .iter()
            .any(|event| event.request_id == request && event.request_complete())
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "callback did not complete request"
        );
        thread::sleep(Duration::from_millis(10));
    }
    let events = seen.lock().expect("events").clone();
    assert!(events
        .windows(2)
        .all(|pair| pair[0].event_id < pair[1].event_id));
    let release = client.release_buffer(&frame.buffer).expect("release");
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if seen.lock().expect("events").iter().any(|event| {
            event.request_id == release && matches!(event.kind, EventKind::BufferDestroyed { .. })
        }) {
            break;
        }
        assert!(Instant::now() < deadline, "destroyed event missing");
        thread::sleep(Duration::from_millis(10));
    }
    client.disconnect().expect("disconnect");
}

#[test]
fn disconnect_is_busy_until_events_and_buffers_clear() {
    let daemon = TestDaemon::new(None);
    let client = daemon.connect();
    let frame = prepare_frame(&client);
    assert!(matches!(client.disconnect(), Err(SdkError::Busy)));
    let release = client.release_buffer(&frame.buffer).expect("release");
    let _ = drain_until_complete(&client, release);
    client.disconnect().expect("disconnect after cleanup");
}

#[test]
fn negotiation_and_activation_failures_are_stable() {
    let daemon = TestDaemon::new(None);
    let mut options = daemon.options(EventMode::Queue);
    options.required_capabilities = vec!["scene.v1".to_string()];
    assert!(matches!(
        Client::connect(options),
        Err(SdkError::Unsupported)
    ));

    let mut options = daemon.options(EventMode::Queue);
    options.credential = vec![1, 2, 3];
    assert!(matches!(Client::connect(options), Err(SdkError::Invalid)));
}

#[test]
fn unexpected_disconnect_reports_disconnected_without_synthetic_events() {
    let daemon = TestDaemon::new(None);
    let client = daemon.connect();
    daemon.handle.stop();
    let deadline = Instant::now() + Duration::from_secs(3);
    while !client.is_disconnected() {
        assert!(
            Instant::now() < deadline,
            "client did not observe disconnect"
        );
        thread::sleep(Duration::from_millis(10));
    }
    assert!(matches!(
        client.next_event(Some(Duration::from_millis(50))),
        Err(SdkError::Disconnected)
    ));
    assert!(matches!(client.disconnect(), Err(SdkError::Disconnected)));
    let mut options = daemon.options(EventMode::Queue);
    options.endpoint = PathBuf::from("/nonexistent/seatloom.sock");
    assert!(client.reconnect(options).is_err());
}

#[test]
fn local_backpressure_blocks_the_65th_outstanding_request() {
    let dir = tempfile::tempdir().expect("temp dir");
    let socket = dir.path().join("fake.sock");
    let received = Arc::new(AtomicU64::new(0));
    let received_server = received.clone();
    let listener = bind_fake(&socket);
    let server = thread::spawn(move || fake_server(listener, received_server));

    let mut options = ConnectOptions::new(&socket, vec![7u8; 16]);
    options.request_timeout = Duration::from_secs(2);
    let client = Client::connect(options).expect("connect to fake server");
    for frame_id in 1..=64u64 {
        let fence = ready_fence();
        client
            .submit(
                SubmitBuffer {
                    frame_id,
                    output_id: 1,
                    output_generation: 1,
                    capability_generation: 1,
                    buffer_id: 1,
                    buffer_generation: 1,
                    content_revision: frame_id,
                    damage: vec![seatloom_protocol::Rect {
                        x: 0,
                        y: 0,
                        width: 1,
                        height: 1,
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
                },
                fence.as_fd(),
            )
            .expect("submit within limit");
    }
    let deadline = Instant::now() + Duration::from_secs(3);
    while received.load(Ordering::SeqCst) < 64 {
        assert!(
            Instant::now() < deadline,
            "fake server did not receive 64 submits"
        );
        thread::sleep(Duration::from_millis(10));
    }
    let fence = ready_fence();
    let outcome = client.submit(
        SubmitBuffer {
            frame_id: 65,
            output_id: 1,
            output_generation: 1,
            capability_generation: 1,
            buffer_id: 1,
            buffer_generation: 1,
            content_revision: 65,
            damage: vec![seatloom_protocol::Rect {
                x: 0,
                y: 0,
                width: 1,
                height: 1,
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
        },
        fence.as_fd(),
    );
    assert!(matches!(outcome, Err(SdkError::Backpressure)));
    thread::sleep(Duration::from_millis(50));
    assert_eq!(received.load(Ordering::SeqCst), 64);
    drop(client);
    let _ = server.join();
}

#[test]
fn queue_completion_waits_for_the_final_event_to_be_consumed() {
    let daemon = TestDaemon::new(None);
    let client = daemon.connect();
    let frame = prepare_frame(&client);
    let fence = ready_fence();
    let request = client
        .submit(submission(&frame, 1), fence.as_fd())
        .expect("submit");
    // Let the reader enqueue every event before checking the request state.
    thread::sleep(Duration::from_millis(100));
    assert!(
        client.request_pending(request),
        "request completes only when its final event is consumed"
    );
    let mut events = Vec::new();
    while client.request_pending(request) {
        events.push(
            client
                .next_event(Some(Duration::from_secs(2)))
                .expect("event"),
        );
    }
    assert_eq!(events.len(), 3);
    assert!(events.last().expect("last").request_complete());
    assert!(
        matches!(
            client.next_event(Some(Duration::from_millis(50))),
            Err(SdkError::Timeout)
        ),
        "no event was skipped by the completion race"
    );
    let release = client.release_buffer(&frame.buffer).expect("release");
    let _ = drain_until_complete(&client, release);
    client.disconnect().expect("disconnect");
}

#[test]
fn callback_mode_reports_busy_while_a_callback_is_running() {
    let daemon = TestDaemon::new(None);
    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let release_rx = Arc::new(Mutex::new(release_rx));
    let mode = EventMode::Callback(Arc::new(move |_event| {
        let _ = started_tx.send(());
        let _ = release_rx.lock().expect("release lock").recv();
        let _ = done_tx.send(());
    }));
    let client = Client::connect(daemon.options(mode)).expect("connect");
    let control = std::os::unix::net::UnixStream::connect(daemon.handle.control_path())
        .expect("control connect");
    let revoke = thread::spawn(move || {
        let mut control = control;
        seatloomd::control::write_request(
            &mut control,
            &seatloomd::control::ControlRequest::RevokeDomain {
                domain: 1,
                reason: "unavailable".to_string(),
            },
        )
        .expect("write revoke");
        seatloomd::control::read_response(&mut control)
            .expect("read revoke")
            .expect("revoke response")
    });
    started_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("callback started on revoked event");
    assert!(matches!(
        revoke.join().expect("revoke thread"),
        seatloomd::control::ControlResponse::Ok { .. }
    ));
    // The revoked event carries no pending request; the busy state must come
    // from the callback that is still running.
    assert!(matches!(client.disconnect(), Err(SdkError::Busy)));
    release_tx.send(()).expect("release callback");
    done_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("callback finished");
    // The callback accounting settles right after the callback returns;
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match client.disconnect() {
            Ok(()) => break,
            Err(SdkError::Busy) if Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(5));
            }
            other => panic!("disconnect after callback: {other:?}"),
        }
    }
}

#[test]
fn reconnect_after_disconnect_rejects_old_object_generations() {
    let mut daemon = TestDaemon::new(None);
    let client = daemon.connect();
    let frame = prepare_frame(&client);
    daemon.handle.stop();
    let deadline = Instant::now() + Duration::from_secs(3);
    while !client.is_disconnected() {
        assert!(
            Instant::now() < deadline,
            "client did not observe disconnect"
        );
        thread::sleep(Duration::from_millis(10));
    }
    daemon.restart();
    let options = daemon.options(EventMode::Queue);
    let new_client = client.reconnect(options).expect("reconnect");
    let fence = ready_fence();
    let old_submission = SubmitBuffer {
        frame_id: 1,
        output_id: frame.output_id,
        output_generation: frame.output_generation,
        capability_generation: frame.capability_generation,
        buffer_id: frame.buffer.id,
        buffer_generation: frame.buffer.generation,
        content_revision: 1,
        damage: vec![seatloom_protocol::Rect {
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
    };
    let request = new_client
        .submit(old_submission, fence.as_fd())
        .expect("submit old object");
    let events = drain_until_complete(&new_client, request);
    assert!(
        events.iter().any(|event| matches!(
            event.kind,
            EventKind::Error {
                reason: Reason::Unavailable,
                ..
            }
        )),
        "old object generation must be rejected: {events:?}"
    );
    new_client.disconnect().expect("disconnect");
}

#[derive(Clone, Copy)]
enum FakeScript {
    DuplicateEvents,
    SyncConflict,
    AsyncIncompleteError,
    /// Sends a capability change before the activation reply and answers the
    /// next `GET_CAPABILITIES` with a snapshot taken before that change.
    HandshakeRace,
    /// Behaves like a 1.0 daemon: its `CAPABILITIES` reply has no capability
    /// set or negotiated generation at all.
    LegacyCapabilitiesReply,
}

fn start_scripted(script: FakeScript) -> (TempDir, Client, std::thread::JoinHandle<()>) {
    let dir = tempfile::tempdir().expect("temp dir");
    let socket = dir.path().join("fake.sock");
    let listener = bind_fake(&socket);
    let server = thread::spawn(move || scripted_server(listener, script));
    let mut options = ConnectOptions::new(&socket, vec![7u8; 16]);
    options.request_timeout = Duration::from_secs(2);
    let client = Client::connect(options).expect("connect to scripted server");
    (dir, client, server)
}

fn dummy_submission(frame_id: u64) -> SubmitBuffer {
    SubmitBuffer {
        frame_id,
        output_id: 1,
        output_generation: 1,
        capability_generation: 1,
        buffer_id: 1,
        buffer_generation: 1,
        content_revision: frame_id,
        damage: vec![seatloom_protocol::Rect {
            x: 0,
            y: 0,
            width: 1,
            height: 1,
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
    }
}

/// A 1.0 daemon omits the capability set and the negotiated generation. That
/// absence is "no information", never "the effective set is empty", so the
/// negotiated `buffer.v1` must survive the query and Buffer keeps working.
#[test]
fn a_legacy_capabilities_reply_does_not_clear_the_negotiated_set() {
    let (_dir, client, server) = start_scripted(FakeScript::LegacyCapabilitiesReply);
    assert_eq!(
        client.negotiated_capabilities(),
        vec!["buffer.v1".to_string()]
    );

    let reply = client.capabilities(1, 1).expect("capabilities");
    assert!(
        reply.capabilities.is_empty(),
        "a 1.0 reply carries no capability set"
    );
    assert_eq!(reply.negotiated_generation, 0);
    assert_eq!(
        client.negotiated_capabilities(),
        vec!["buffer.v1".to_string()],
        "a reply without the field must not clear the negotiated set"
    );
    assert_eq!(
        client.capability_generation(),
        1,
        "the handshake generation must be kept"
    );

    // The Buffer path still works after the legacy reply.
    let fence = ready_fence();
    let request = client
        .submit(dummy_submission(1), fence.as_fd())
        .expect("submit");
    let events = drain_until_complete(&client, request);
    assert!(events
        .iter()
        .any(|event| matches!(event.kind, EventKind::Presented { .. })));

    client.disconnect().expect("disconnect");
    drop(client);
    let _ = server.join();
}

/// The activation reply can be preceded by a capability change, and a query
/// reply snapshotted before such a change can arrive after it. Neither may
/// fail the handshake nor roll the cached set back.
#[test]
fn capability_change_races_the_handshake_and_stale_replies_do_not_roll_back() {
    let (_dir, client, server) = start_scripted(FakeScript::HandshakeRace);

    // connect() succeeded even though the change arrived before PRODUCER_ACTIVE,
    // and the set is already settled when it returns.
    assert_eq!(
        client.negotiated_capabilities(),
        vec!["buffer.v1".to_string()]
    );
    assert_eq!(client.capability_generation(), 2);

    // The change is also delivered as an event, not swallowed by the handshake.
    let event = client
        .next_event(Some(Duration::from_secs(2)))
        .expect("early capability event");
    match event.kind {
        EventKind::CapabilitiesChanged { capabilities, .. } => {
            assert_eq!(capabilities, vec!["buffer.v1".to_string()])
        }
        other => panic!("expected capabilities change, got {other:?}"),
    }

    // A reply snapshotted before the change still reports its stale content and
    // its older generation, but must not replace the newer cached set.
    let stale = client.capabilities(1, 1).expect("capabilities");
    assert_eq!(stale.negotiated_generation, 1);
    assert!(stale
        .capabilities
        .iter()
        .any(|capability| capability == "input.v1"));
    assert_eq!(
        client.negotiated_capabilities(),
        vec!["buffer.v1".to_string()],
        "a stale query reply must not roll the cached set back"
    );
    assert_eq!(client.capability_generation(), 2);

    client.disconnect().expect("disconnect");
    drop(client);
    let _ = server.join();
}

#[test]
fn duplicate_event_ids_are_ignored() {
    let (_dir, client, server) = start_scripted(FakeScript::DuplicateEvents);
    let fence = ready_fence();
    let request = client
        .submit(dummy_submission(1), fence.as_fd())
        .expect("submit");
    let events = drain_until_complete(&client, request);
    assert_eq!(events.len(), 3);
    assert_eq!(
        events
            .iter()
            .map(|event| event.event_id)
            .collect::<Vec<_>>(),
        vec![10, 11, 12]
    );
    assert_eq!(
        events
            .iter()
            .filter(|event| matches!(event.kind, EventKind::Presented { .. }))
            .count(),
        1
    );
    client.disconnect().expect("disconnect");
    drop(client);
    let _ = server.join();
}

#[test]
fn error_mapping_covers_conflict_and_compile_failed() {
    let (_dir, client, server) = start_scripted(FakeScript::SyncConflict);
    assert!(matches!(client.outputs(), Err(SdkError::Conflict)));
    assert!(matches!(
        SdkError::from_reason(Reason::CompileFailed),
        SdkError::CompileFailed
    ));
    client.disconnect().expect("disconnect");
    drop(client);
    let _ = server.join();
}

#[test]
fn async_incomplete_error_releases_the_outstanding_quota() {
    let (_dir, client, server) = start_scripted(FakeScript::AsyncIncompleteError);
    let fence = ready_fence();
    let request = client
        .submit(dummy_submission(1), fence.as_fd())
        .expect("submit");
    let event = client
        .next_event(Some(Duration::from_secs(2)))
        .expect("error event");
    assert_eq!(event.request_id, request);
    assert!(matches!(
        event.kind,
        EventKind::Error {
            reason: Reason::Conflict,
            ..
        }
    ));
    assert!(!client.request_pending(request));
    client
        .disconnect()
        .expect("disconnect must not report leaked quota");
    drop(client);
    let _ = server.join();
}

fn scripted_server(listener: OwnedFd, script: FakeScript) {
    let raw = accept(listener.as_raw_fd()).expect("accept");
    // SAFETY: accept returned an owned descriptor.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    if !fake_handshake_scripted(&fd, script) {
        return;
    }
    while let Some((bytes, fds)) = fake_recv(&fd) {
        let fd_count = fds.len();
        drop(fds);
        let Ok((header, payload)) = parse_record(&bytes, fd_count) else {
            return;
        };
        let Ok(message) = Message::decode_payload(header.kind, payload) else {
            return;
        };
        match (script, message) {
            (_, Message::Close) => {
                fake_send(&fd, &Message::CloseAck, header.request_id, 1);
            }
            (FakeScript::LegacyCapabilitiesReply, Message::GetCapabilities(_)) => {
                // A 1.0 payload: tags 1..8 only, no capability set or
                // negotiated generation.
                let mut writer = TlvWriter::new();
                writer.u64(1, 1);
                writer.u32(2, 1);
                writer.u32(3, 1);
                writer.list(
                    4,
                    vec![vec![
                        Tlv {
                            tag: 1,
                            required: true,
                            value: Value::U32(FOURCC_XR24),
                        },
                        Tlv {
                            tag: 2,
                            required: true,
                            value: Value::U64(0),
                        },
                    ]],
                );
                writer.list(
                    5,
                    vec![vec![Tlv {
                        tag: 1,
                        required: true,
                        value: Value::U16(1),
                    }]],
                );
                writer.list(
                    6,
                    vec![vec![Tlv {
                        tag: 1,
                        required: true,
                        value: Value::Utf8("buffer".to_string()),
                    }]],
                );
                writer.u64(7, 0);
                writer.list(8, Vec::new());
                fake_send_payload(
                    &fd,
                    Kind::Capabilities,
                    &writer.finish(),
                    header.request_id,
                    1,
                );
            }
            (FakeScript::LegacyCapabilitiesReply, Message::SubmitBuffer(_)) => {
                let request_id = header.request_id;
                let accepted = Message::Accepted(Accepted {
                    event_id: 10,
                    frame_id: 1,
                    snapshot_id: 1,
                    request_complete: false,
                });
                let presented = Message::Presented(Presented {
                    event_id: 11,
                    frame_id: 1,
                    snapshot_id: 1,
                    output_id: 1,
                    output_generation: 1,
                    output_frame_id: 7,
                    monotonic_time_ns: 9,
                    request_complete: false,
                });
                let reusable = Message::BufferReusable(BufferReusable {
                    event_id: 12,
                    frame_id: 1,
                    snapshot_id: 1,
                    buffer_id: 1,
                    buffer_generation: 1,
                    ticket_id: 3,
                    reason: ReuseReason::AllReadersReleased,
                    request_complete: true,
                });
                fake_send(&fd, &accepted, request_id, 1);
                fake_send(&fd, &presented, request_id, 1);
                fake_send(&fd, &reusable, request_id, 1);
            }
            (FakeScript::HandshakeRace, Message::GetCapabilities(_)) => {
                // The reply was snapshotted before the withdrawal: stale
                // content with the older negotiated generation.
                let stale = Message::Capabilities(seatloom_protocol::Capabilities {
                    output_id: 1,
                    output_generation: 1,
                    capability_generation: 1,
                    formats: Vec::new(),
                    sync_types: Vec::new(),
                    modes: Vec::new(),
                    budget: 0,
                    effects: Vec::new(),
                    capabilities: vec!["buffer.v1".to_string(), "input.v1".to_string()],
                    negotiated_generation: 1,
                });
                fake_send(&fd, &stale, header.request_id, 1);
            }
            (FakeScript::SyncConflict, Message::GetOutputs) => {
                let error = Message::Error(ProtocolError {
                    reason: Reason::Conflict,
                    detail: None,
                    request_complete: true,
                });
                fake_send(&fd, &error, header.request_id, 1);
            }
            (FakeScript::AsyncIncompleteError, Message::SubmitBuffer(_)) => {
                let error = Message::Error(ProtocolError {
                    reason: Reason::Conflict,
                    detail: None,
                    request_complete: false,
                });
                fake_send(&fd, &error, header.request_id, 1);
            }
            (FakeScript::DuplicateEvents, Message::SubmitBuffer(_)) => {
                let request_id = header.request_id;
                let accepted = Message::Accepted(Accepted {
                    event_id: 10,
                    frame_id: 1,
                    snapshot_id: 1,
                    request_complete: false,
                });
                let presented = Message::Presented(Presented {
                    event_id: 11,
                    frame_id: 1,
                    snapshot_id: 1,
                    output_id: 1,
                    output_generation: 1,
                    output_frame_id: 7,
                    monotonic_time_ns: 9,
                    request_complete: false,
                });
                fake_send(&fd, &accepted, request_id, 1);
                fake_send(&fd, &presented, request_id, 1);
                fake_send(&fd, &presented, request_id, 1);
                let reusable = Message::BufferReusable(BufferReusable {
                    event_id: 12,
                    frame_id: 1,
                    snapshot_id: 1,
                    buffer_id: 1,
                    buffer_generation: 1,
                    ticket_id: 3,
                    reason: ReuseReason::AllReadersReleased,
                    request_complete: true,
                });
                fake_send(&fd, &reusable, request_id, 1);
            }
            _ => {}
        }
    }
}

fn handshake_capabilities(script: FakeScript) -> Vec<String> {
    match script {
        FakeScript::HandshakeRace => vec!["buffer.v1".to_string(), "input.v1".to_string()],
        _ => vec!["buffer.v1".to_string()],
    }
}

fn fake_handshake_scripted(fd: &OwnedFd, script: FakeScript) -> bool {
    let Some((hello_bytes, hello_fds)) = fake_recv(fd) else {
        return false;
    };
    let hello_fd_count = hello_fds.len();
    drop(hello_fds);
    let Ok((hello_header, hello_payload)) = parse_record(&hello_bytes, hello_fd_count) else {
        return false;
    };
    assert_eq!(hello_header.kind, seatloom_protocol::Kind::Hello);
    assert!(Message::decode_payload(hello_header.kind, hello_payload).is_ok());
    let welcome = Message::Welcome(Welcome {
        version_major: 1,
        version_minor: 0,
        capabilities: handshake_capabilities(script),
        capability_generation: 1,
    });
    fake_send(fd, &welcome, 1, 1);

    let Some((activate_bytes, activate_fds)) = fake_recv(fd) else {
        return false;
    };
    let activate_fd_count = activate_fds.len();
    drop(activate_fds);
    let Ok((activate_header, activate_payload)) = parse_record(&activate_bytes, activate_fd_count)
    else {
        return false;
    };
    assert!(matches!(
        Message::decode_payload(activate_header.kind, activate_payload),
        Ok(Message::ActivateProducer(ActivateProducer { .. }))
    ));
    if matches!(script, FakeScript::HandshakeRace) {
        // The withdrawal lands between HELLO and ACTIVATE: the event is sent
        // before the activation reply on purpose.
        let changed = Message::CapabilitiesChanged(CapabilitiesChanged {
            event_id: 1,
            output_id: 1,
            output_generation: 1,
            capability_generation: 1,
            capabilities: vec!["buffer.v1".to_string()],
            negotiated_generation: 2,
        });
        fake_send(fd, &changed, 0, 1);
    }
    let active = Message::ProducerActive(ProducerActive {
        producer_id: 1,
        domain_id: 1,
        seat_id: 1,
        connection_generation: 1,
        authorization_generation: 1,
    });
    fake_send(fd, &active, 2, 1);
    true
}
fn bind_fake(path: &Path) -> OwnedFd {
    let fd = nix::sys::socket::socket(
        AddressFamily::Unix,
        SockType::SeqPacket,
        SockFlag::SOCK_CLOEXEC,
        None,
    )
    .expect("socket");
    let address = UnixAddr::new(path).expect("address");
    bind(fd.as_raw_fd(), &address).expect("bind");
    listen(&fd, Backlog::new(4).expect("backlog")).expect("listen");
    fd
}

fn fake_server(listener: OwnedFd, received: Arc<AtomicU64>) {
    let raw = accept(listener.as_raw_fd()).expect("accept");
    // SAFETY: accept returned an owned descriptor.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    if !fake_handshake_scripted(&fd, FakeScript::SyncConflict) {
        return;
    }
    while let Some((bytes, fds)) = fake_recv(&fd) {
        let fd_count = fds.len();
        drop(fds);
        let Ok((header, payload)) = parse_record(&bytes, fd_count) else {
            return;
        };
        if matches!(
            Message::decode_payload(header.kind, payload),
            Ok(Message::SubmitBuffer(_))
        ) {
            received.fetch_add(1, Ordering::SeqCst);
        }
        if matches!(
            Message::decode_payload(header.kind, payload),
            Ok(Message::Close)
        ) {
            fake_send(&fd, &Message::CloseAck, header.request_id, 1);
        }
    }
}

fn fake_send(fd: &OwnedFd, message: &Message, request_id: u64, generation: u32) {
    let bytes = encode_record(message, request_id, generation, 0).expect("encode");
    let iov = [std::io::IoSlice::new(&bytes)];
    sendmsg::<()>(fd.as_raw_fd(), &iov, &[], MsgFlags::MSG_NOSIGNAL, None).expect("send");
}

/// Send a hand-built payload, so a test can produce the exact bytes a 1.0 peer
/// would write instead of the current encoder's output.
fn fake_send_payload(fd: &OwnedFd, kind: Kind, payload: &[u8], request_id: u64, generation: u32) {
    let header = Header::new(kind, request_id, generation, payload.len(), 0);
    let mut bytes = header.encode().to_vec();
    bytes.extend_from_slice(payload);
    let iov = [std::io::IoSlice::new(&bytes)];
    sendmsg::<()>(fd.as_raw_fd(), &iov, &[], MsgFlags::MSG_NOSIGNAL, None).expect("send");
}

fn fake_recv(fd: &OwnedFd) -> Option<(Vec<u8>, Vec<OwnedFd>)> {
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
        .ok()?;
        let mut fds = Vec::new();
        for cmsg in msg.cmsgs().ok()? {
            if let ControlMessageOwned::ScmRights(list) = cmsg {
                for raw in list {
                    // SAFETY: SCM_RIGHTS descriptors are owned by this process.
                    fds.push(unsafe { OwnedFd::from_raw_fd(raw) });
                }
            }
        }
        (msg.bytes, msg.flags.contains(MsgFlags::MSG_TRUNC), fds)
    };
    if bytes_received == 0 || truncated {
        return None;
    }
    Some((buf[..bytes_received].to_vec(), fds))
}
