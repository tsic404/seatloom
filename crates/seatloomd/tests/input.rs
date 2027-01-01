use std::collections::VecDeque;
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::process;
use std::time::{Duration, Instant};

use nix::unistd::getuid;
use seatloom_core::{
    pointer_absolute_event, pointer_relative_event, touch_event, BackendError, DeviceEvent,
    InputKind, InputPayload, InputSource, OutputConfig, SeatConfig, TouchPhase, FOURCC_XR24,
};
use seatloom_protocol::{
    BufferDescriptor, InputEventKind, PlaneDesc, Rect, SubmitBuffer, TouchPhase as WireTouchPhase,
};
use seatloom_sdk::{Client, ConnectOptions, EventKind, SdkError};
use seatloomd::control::{read_response, write_request, ControlRequest, ControlResponse};
use seatloomd::proc::process_start_time;
use seatloomd::starter::StartGate;
use seatloomd::{
    apply_input_startup, input_startup_for_devices, pump_input, start, DaemonConfig, DaemonHandle,
    InputStartup,
};
use tempfile::TempDir;

struct Fixture {
    _dir: TempDir,
    handle: DaemonHandle,
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().expect("temp dir");
    let seat = SeatConfig {
        seat_id: 1,
        outputs: vec![OutputConfig::standard("primary", 320, 240)],
    };
    let handle = start(DaemonConfig {
        producer_socket: dir.path().join("producer.sock"),
        control_socket: dir.path().join("control.sock"),
        seat,
        authority_uid: getuid().as_raw(),
        trusted_supervisor: None,
    })
    .expect("daemon starts");
    Fixture { _dir: dir, handle }
}

fn control_call(stream: &mut UnixStream, request: ControlRequest) -> ControlResponse {
    write_request(stream, &request).expect("write request");
    read_response(stream)
        .expect("read response")
        .expect("response")
}

fn grant_and_issue(fixture: &Fixture) -> Vec<u8> {
    let mut stream = UnixStream::connect(fixture.handle.control_path()).expect("control connect");
    let response = control_call(
        &mut stream,
        ControlRequest::GrantLogin {
            login_instance: 1,
            login_generation: 1,
            domain: 1,
            seat: 1,
            uid: getuid().as_raw(),
            authorized_outputs: None,
        },
    );
    assert!(matches!(response, ControlResponse::Ok { .. }));
    let pid = process::id();
    let response = control_call(
        &mut stream,
        ControlRequest::IssueCredential {
            login_instance: 1,
            login_generation: 1,
            process_pid: pid,
            process_start_time: process_start_time(pid).expect("start time"),
            role: 1,
            purpose: 1,
            domain: 1,
            seat: 1,
        },
    );
    match response {
        ControlResponse::Ok { credential } => credential.expect("credential"),
        ControlResponse::Err { error } => panic!("issue failed: {error}"),
        other => panic!("unexpected response: {other:?}"),
    }
}

/// Present one frame through the real producer socket so the Seat reaches
/// `desktop` and the ordinary producer route opens.
fn present_first_frame(client: &Client) {
    let outputs = client.outputs().expect("outputs");
    let output = outputs
        .outputs
        .iter()
        .find(|output| output.alias == "primary")
        .expect("primary output");
    let capabilities = client
        .capabilities(output.output_id, output.output_generation)
        .expect("capabilities");
    let width = 320u32;
    let height = 240u32;
    let stride = width * 4;
    let file = tempfile::tempfile().expect("temp file");
    file.set_len(u64::from(stride) * u64::from(height))
        .expect("size");
    let descriptor = BufferDescriptor {
        width,
        height,
        fourcc: FOURCC_XR24,
        modifier: 0,
        planes: vec![PlaneDesc {
            fd_slot: 0,
            offset: 0,
            stride,
        }],
        sync_type: 1,
    };
    let buffer = client
        .register_buffer(&descriptor, &[file.as_fd()])
        .expect("buffer registered");
    let (fence_read, fence_write) = nix::unistd::pipe().expect("fence pipe");
    nix::unistd::write(fence_write.as_fd(), b"x").expect("signal fence");
    drop(fence_write);
    let submission = SubmitBuffer {
        frame_id: 1,
        output_id: output.output_id,
        output_generation: output.output_generation,
        capability_generation: capabilities.capability_generation,
        buffer_id: buffer.id,
        buffer_generation: buffer.generation,
        content_revision: 1,
        damage: vec![Rect {
            x: 0,
            y: 0,
            width: width as i32,
            height: height as i32,
        }],
        desired_present_time_ns: None,
        acquire_fence_slot: 0,
        color_space: output.color_spaces.first().cloned(),
        transfer_function: output.transfer_functions.first().cloned(),
        transform: Some(output.transform),
        host_generation: None,
        launch_id: None,
        window: None,
        view: None,
        host_hit_revision: None,
    };
    let request = client
        .submit(submission, fence_read.as_fd())
        .expect("frame submitted");
    loop {
        match client.next_event(Some(Duration::from_secs(5))) {
            Ok(event) if event.request_id == request => match event.kind {
                EventKind::Presented { .. } => return,
                EventKind::Accepted { .. } | EventKind::BufferReusable { .. } => continue,
                other => panic!("unexpected submission event: {other:?}"),
            },
            Ok(_) => continue,
            Err(err) => panic!("no presented event: {err}"),
        }
    }
}

fn connect_client(fixture: &Fixture, legacy: bool) -> Client {
    let credential = grant_and_issue(fixture);
    let mut options = ConnectOptions::new(fixture.handle.producer_path(), credential);
    if legacy {
        // The frozen 1.0 client only asked for buffer.v1.
        options.optional_capabilities = Vec::new();
        options.required_capabilities = vec!["buffer.v1".to_string()];
    }
    Client::connect(options).expect("producer connects")
}

#[test]
fn auto_input_unavailable_is_visible_in_ready_file_and_status() {
    let fixture = fixture();
    let ready = fixture._dir.path().join("ready");

    apply_input_startup(
        &fixture.handle,
        InputStartup::Disabled,
        Some(ready.as_path()),
    )
    .expect("publish disabled input");
    assert_eq!(
        std::fs::read_to_string(&ready).expect("ready file"),
        "ready\ninput=disabled\n"
    );
    let mut stream = UnixStream::connect(fixture.handle.control_path()).expect("control connect");
    match control_call(&mut stream, ControlRequest::InputStatus) {
        ControlResponse::Input { enabled } => assert!(!enabled),
        other => panic!("expected input status, got {other:?}"),
    }

    apply_input_startup(
        &fixture.handle,
        InputStartup::Enabled,
        Some(ready.as_path()),
    )
    .expect("publish enabled input");
    assert_eq!(
        std::fs::read_to_string(&ready).expect("ready file"),
        "ready\ninput=enabled\n"
    );
    match control_call(&mut stream, ControlRequest::InputStatus) {
        ControlResponse::Input { enabled } => assert!(enabled),
        other => panic!("expected input status, got {other:?}"),
    }
}

#[test]
fn sealed_effect_latch_refuses_producer_requests_and_input_readiness() {
    let fixture = fixture();
    let client = connect_client(&fixture, false);
    let gate = std::sync::Arc::new(StartGate::new());
    fixture.handle.set_effect_gate(gate.clone());
    let (layers_before, challenge_before) = {
        let engine = fixture.handle.engine();
        let engine = engine.lock().expect("engine");
        (
            engine.system().trusted_layers(1).len(),
            engine.system().trusted_challenge(),
        )
    };
    gate.seal_effect_latch();

    // The producer reader's terminal gate rejects the request before the
    // Engine sees it; the Engine commits no requested effect.
    assert!(
        client.outputs().is_err(),
        "a sealed latch must refuse the request at the terminal gate"
    );
    {
        let engine = fixture.handle.engine();
        let engine = engine.lock().expect("engine");
        assert_eq!(engine.system().trusted_layers(1).len(), layers_before);
        assert_eq!(engine.system().trusted_challenge(), challenge_before);
    }

    // Input readiness is a terminal publication and must not report enabled
    // while the latch is sealed.
    assert!(!fixture.handle.device_input().set_input_enabled(true));
    let mut stream = UnixStream::connect(fixture.handle.control_path()).expect("control connect");
    assert!(!input_status(&mut stream));
    // The sealed terminal gate is local to the producer reader; the separate
    // read-only control socket still answers its queries.
    assert!(matches!(
        control_call(&mut stream, ControlRequest::SupportInfo),
        ControlResponse::Support { .. }
    ));
}

#[test]
fn routed_device_input_reaches_producer_with_ordered_events_and_sequence_ids() {
    let fixture = fixture();
    // Negotation happens at HELLO: input.v1 is only announced (and therefore
    // negotiated) while input routing is effective, so enable it first.
    apply_input_startup(&fixture.handle, InputStartup::Enabled, None).expect("input enabled");
    let client = connect_client(&fixture, false);
    present_first_frame(&client);
    let producer_id = client.producer().producer_id;
    let sink = fixture.handle.device_input();
    assert!(sink
        .deliver(1, &DeviceEvent::Added { device_id: 77 })
        .is_none());

    let events = [
        DeviceEvent::Input {
            device_id: 77,
            kind: InputKind::Keyboard,
            payload: Some(InputPayload::Key {
                code: 30,
                pressed: true,
            }),
        },
        DeviceEvent::Input {
            device_id: 77,
            kind: InputKind::Pointer,
            payload: Some(InputPayload::Button {
                button: 272,
                pressed: true,
            }),
        },
        pointer_relative_event(77, 12.0, -4.0),
        pointer_absolute_event(77, 100.0, 200.0),
        touch_event(77, 5, TouchPhase::Down, 160.0, 120.0),
        touch_event(77, 5, TouchPhase::Motion, 161.0, 121.0),
        touch_event(77, 5, TouchPhase::Up, 162.0, 122.0),
        touch_event(77, 6, TouchPhase::Cancel, 10.0, 20.0),
    ];
    for event in &events {
        let decision = sink.deliver(1, event).expect("routed input");
        assert!(matches!(
            decision,
            seatloom_core::RouteDecision::Routed(seatloom_core::RouteTarget::DomainProducer { .. })
        ));
    }
    let mut received = Vec::new();
    let mut sequence = Vec::new();
    while received.len() < events.len() {
        match client.next_event(Some(Duration::from_secs(5))) {
            Ok(event) => {
                assert!(
                    event.event_id > 0,
                    "input-phase asynchronous event must carry a sequence id"
                );
                sequence.push(event.event_id);
                if matches!(event.kind, EventKind::Input { .. }) {
                    received.push(event);
                }
            }
            Err(err) => panic!("input receive failed: {err}"),
        }
    }
    let ids = sequence;
    for pair in ids.windows(2) {
        assert_eq!(
            pair[1],
            pair[0] + 1,
            "input-phase asynchronous events must use consecutive ids"
        );
    }
    let kinds: Vec<EventKind> = received.into_iter().map(|event| event.kind).collect();
    assert_eq!(
        kinds,
        vec![
            EventKind::Input {
                device_id: 77,
                kind: InputEventKind::Key,
                code: 30,
                pressed: true,
                x: 0,
                y: 0,
                contact_id: 0,
                phase: WireTouchPhase::None,
            },
            EventKind::Input {
                device_id: 77,
                kind: InputEventKind::Button,
                code: 272,
                pressed: true,
                x: 0,
                y: 0,
                contact_id: 0,
                phase: WireTouchPhase::None,
            },
            EventKind::Input {
                device_id: 77,
                kind: InputEventKind::Motion,
                code: 0,
                pressed: false,
                x: 12,
                y: -4,
                contact_id: 0,
                phase: WireTouchPhase::None,
            },
            EventKind::Input {
                device_id: 77,
                kind: InputEventKind::MotionAbsolute,
                code: 0,
                pressed: false,
                x: 100,
                y: 200,
                contact_id: 0,
                phase: WireTouchPhase::None,
            },
            EventKind::Input {
                device_id: 77,
                kind: InputEventKind::Touch,
                code: 0,
                pressed: false,
                x: 160,
                y: 120,
                contact_id: 5,
                phase: WireTouchPhase::Down,
            },
            EventKind::Input {
                device_id: 77,
                kind: InputEventKind::Touch,
                code: 0,
                pressed: false,
                x: 161,
                y: 121,
                contact_id: 5,
                phase: WireTouchPhase::Motion,
            },
            EventKind::Input {
                device_id: 77,
                kind: InputEventKind::Touch,
                code: 0,
                pressed: false,
                x: 162,
                y: 122,
                contact_id: 5,
                phase: WireTouchPhase::Up,
            },
            EventKind::Input {
                device_id: 77,
                kind: InputEventKind::Touch,
                code: 0,
                pressed: false,
                x: 10,
                y: 20,
                contact_id: 6,
                phase: WireTouchPhase::Cancel,
            },
        ]
    );
    {
        let engine = fixture.handle.engine();
        let mut engine = engine.lock().expect("engine lock");
        assert!(
            engine.take_producer_input(producer_id).is_empty(),
            "producer input queue must be consumed"
        );
        assert!(engine.take_device_input_deliveries().is_empty());
        assert!(engine.take_trusted_input().is_empty());
    }

    // Every asynchronous receipt between the last input and Revoked is kept
    // in arrival order; the connection-wide sequence must not skip an id.
    let last_input_id = *ids.last().expect("input ids");
    let mut stream = UnixStream::connect(fixture.handle.control_path()).expect("control connect");
    let response = control_call(
        &mut stream,
        ControlRequest::RevokeDomain {
            domain: 1,
            reason: "unavailable".to_string(),
        },
    );
    assert!(matches!(response, ControlResponse::Ok { .. }));
    let mut tail = vec![last_input_id];
    loop {
        match client.next_event(Some(Duration::from_secs(5))) {
            Ok(event) => {
                assert!(
                    event.event_id > 0,
                    "asynchronous receipt must carry a sequence id"
                );
                tail.push(event.event_id);
                if matches!(event.kind, EventKind::Revoked { .. }) {
                    break;
                }
            }
            Err(err) => panic!("no revoked event after input: {err}"),
        }
    }
    for pair in tail.windows(2) {
        assert_eq!(
            pair[1],
            pair[0] + 1,
            "asynchronous receipts on the connection must be consecutive"
        );
    }
}

#[test]
fn seal_winning_the_commit_gate_delivers_no_producer_input() {
    let fixture = fixture();
    apply_input_startup(&fixture.handle, InputStartup::Enabled, None).expect("input enabled");
    let client = connect_client(&fixture, false);
    present_first_frame(&client);
    let sink = fixture.handle.device_input();
    assert!(sink
        .deliver(1, &DeviceEvent::Added { device_id: 77 })
        .is_none());
    let press = DeviceEvent::Input {
        device_id: 77,
        kind: InputKind::Keyboard,
        payload: Some(InputPayload::Key {
            code: 30,
            pressed: true,
        }),
    };
    // The route is live before the seal; this press reaches the producer.
    let decision = sink.deliver(1, &press).expect("baseline decision");
    assert!(matches!(
        decision,
        seatloom_core::RouteDecision::Routed(seatloom_core::RouteTarget::DomainProducer { .. })
    ));
    assert!(
        next_input_event(&client, Duration::from_secs(5)).is_some(),
        "baseline input must reach the live producer"
    );

    let gate = std::sync::Arc::new(StartGate::new());
    fixture.handle.set_effect_gate(gate.clone());
    let (seal_started_tx, seal_started_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let release_rx = std::sync::Mutex::new(release_rx);
    gate.set_before_seal_publish(move || {
        seal_started_tx.send(()).expect("seal started");
        release_rx
            .lock()
            .expect("release")
            .recv()
            .expect("release seal");
    });
    let seal_gate = gate.clone();
    let seal = std::thread::spawn(move || seal_gate.seal_effect_latch());
    seal_started_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("seal acquired the commit gate");

    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let deliver_sink = sink.clone();
    let delivery = std::thread::spawn(move || {
        let decision = deliver_sink.deliver(1, &press);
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
        Some(seatloom_core::RouteDecision::Dropped(
            seatloom_core::DropReason::Sealed
        ))
    ));
    assert!(
        next_input_event(&client, Duration::from_millis(200)).is_none(),
        "sealed input must not reach the producer"
    );
}

fn next_input_event(client: &Client, timeout: Duration) -> Option<EventKind> {
    let deadline = Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return None;
        }
        match client.next_event(Some(remaining)) {
            Ok(event) if matches!(event.kind, EventKind::Input { .. }) => return Some(event.kind),
            Ok(_) => continue,
            Err(_) => return None,
        }
    }
}

#[test]
fn legacy_client_negotiation_keeps_original_replies_without_input_frames() {
    let fixture = fixture();
    let client = connect_client(&fixture, true);
    present_first_frame(&client);
    let sink = fixture.handle.device_input();
    assert!(sink
        .deliver(1, &DeviceEvent::Added { device_id: 77 })
        .is_none());
    assert!(sink
        .deliver(
            1,
            &DeviceEvent::Input {
                device_id: 77,
                kind: InputKind::Keyboard,
                payload: Some(InputPayload::Key {
                    code: 30,
                    pressed: true,
                }),
            },
        )
        .is_some());
    {
        let engine = fixture.handle.engine();
        let mut engine = engine.lock().expect("engine lock");
        assert!(engine.take_device_input_deliveries().is_empty());
    }

    let mut stream = UnixStream::connect(fixture.handle.control_path()).expect("control connect");
    let response = control_call(
        &mut stream,
        ControlRequest::RevokeDomain {
            domain: 1,
            reason: "unavailable".to_string(),
        },
    );
    assert!(matches!(response, ControlResponse::Ok { .. }));
    let mut found_revoked = false;
    for _ in 0..20 {
        match client.next_event(Some(Duration::from_millis(300))) {
            Ok(event) => {
                assert!(
                    !matches!(event.kind, EventKind::Input { .. }),
                    "legacy client must not receive kind 26"
                );
                if matches!(event.kind, EventKind::Revoked { .. }) {
                    found_revoked = true;
                    break;
                }
            }
            Err(SdkError::Timeout) => break,
            Err(err) => panic!("legacy client read loop failed: {err}"),
        }
    }
    assert!(
        found_revoked,
        "legacy client must still receive original replies"
    );
}

#[test]
fn trusted_input_delivers_current_challenge_once_with_lifecycle_fields() {
    let fixture = fixture();
    let client = connect_client(&fixture, false);
    present_first_frame(&client);
    let sink = fixture.handle.device_input();
    assert!(sink
        .deliver(1, &DeviceEvent::Added { device_id: 77 })
        .is_none());
    let mut stream = UnixStream::connect(fixture.handle.control_path()).expect("control connect");
    let response = control_call(
        &mut stream,
        ControlRequest::SeatLock {
            trusted_coverage_proven: true,
            stop_scan_proven: true,
        },
    );
    match response {
        ControlResponse::Seat { state, .. } => assert_eq!(state, "locked"),
        other => panic!("expected locked seat, got {other:?}"),
    }
    let events = [
        pointer_absolute_event(77, 150.0, 90.0),
        touch_event(77, 3, TouchPhase::Down, 40.0, 50.0),
        touch_event(77, 3, TouchPhase::Cancel, 40.0, 50.0),
    ];
    for event in &events {
        let decision = sink.deliver(1, event).expect("trusted route");
        assert!(matches!(
            decision,
            seatloom_core::RouteDecision::Routed(
                seatloom_core::RouteTarget::TrustedChallenge { .. }
            )
        ));
    }
    match control_call(&mut stream, ControlRequest::TrustedInputPoll) {
        ControlResponse::TrustedInput { events } => {
            assert_eq!(events.len(), 3);
            assert_eq!(events[0].kind, "motion_absolute");
            assert_eq!((events[0].x, events[0].y), (150, 90));
            assert_eq!(events[1].kind, "touch");
            assert_eq!(events[1].contact_id, 3);
            assert_eq!(events[1].phase, "down");
            assert_eq!(events[2].kind, "touch");
            assert_eq!(events[2].contact_id, 3);
            assert_eq!(events[2].phase, "cancel");
            assert!(events[0].challenge_id > 0);
        }
        other => panic!("expected trusted input, got {other:?}"),
    }
    match control_call(&mut stream, ControlRequest::TrustedInputPoll) {
        ControlResponse::TrustedInput { events } => {
            assert!(events.is_empty(), "current challenge delivery happens once")
        }
        other => panic!("expected trusted input, got {other:?}"),
    }
    let engine = fixture.handle.engine();
    let mut engine = engine.lock().expect("engine lock");
    assert!(engine.take_trusted_input().is_empty());
    assert!(engine.take_device_input_deliveries().is_empty());
}

#[test]
fn revoked_or_replaced_challenges_never_release_queued_trusted_input() {
    #[derive(Clone, Copy)]
    enum Revocation {
        Unlock,
        Quarantine,
    }
    for revocation in [Revocation::Unlock, Revocation::Quarantine] {
        let fixture = fixture();
        let client = connect_client(&fixture, false);
        present_first_frame(&client);
        let sink = fixture.handle.device_input();
        assert!(sink
            .deliver(1, &DeviceEvent::Added { device_id: 77 })
            .is_none());
        let mut stream =
            UnixStream::connect(fixture.handle.control_path()).expect("control connect");
        let response = control_call(
            &mut stream,
            ControlRequest::SeatLock {
                trusted_coverage_proven: true,
                stop_scan_proven: true,
            },
        );
        assert!(matches!(response, ControlResponse::Seat { .. }));
        let key = DeviceEvent::Input {
            device_id: 77,
            kind: InputKind::Keyboard,
            payload: Some(InputPayload::Key {
                code: 50,
                pressed: true,
            }),
        };
        assert!(sink.deliver(1, &key).is_some());
        let response = match revocation {
            Revocation::Unlock => control_call(
                &mut stream,
                ControlRequest::SeatUnlock {
                    challenge_current: true,
                },
            ),
            Revocation::Quarantine => {
                let _ = control_call(&mut stream, ControlRequest::SeatGpuReset);
                control_call(&mut stream, ControlRequest::SeatStatus)
            }
        };
        assert!(matches!(
            response,
            ControlResponse::Seat { .. } | ControlResponse::Ok { .. }
        ));
        match control_call(&mut stream, ControlRequest::TrustedInputPoll) {
            ControlResponse::TrustedInput { events } => {
                assert!(
                    events.is_empty(),
                    "revoked challenge input must not be returned"
                );
            }
            other => panic!("expected trusted input, got {other:?}"),
        }
        let engine = fixture.handle.engine();
        let mut engine = engine.lock().expect("engine lock");
        assert!(engine.take_trusted_input().is_empty());
    }
}

struct ScriptedInput {
    steps: VecDeque<(Vec<DeviceEvent>, usize)>,
    devices: usize,
}

impl InputSource for ScriptedInput {
    fn poll(&mut self, _timeout: Duration) -> Result<Vec<DeviceEvent>, BackendError> {
        let (events, devices) = self.steps.pop_front().unwrap_or_default();
        self.devices = devices;
        Ok(events)
    }

    fn device_count(&self) -> usize {
        self.devices
    }
}

fn input_status(stream: &mut UnixStream) -> bool {
    match control_call(stream, ControlRequest::InputStatus) {
        ControlResponse::Input { enabled } => enabled,
        other => panic!("expected input status, got {other:?}"),
    }
}

#[test]
fn input_startup_publishes_the_devices_libinput_opened() {
    let fixture = fixture();
    let ready = fixture._dir.path().join("ready");
    let mut stream = UnixStream::connect(fixture.handle.control_path()).expect("control connect");

    // Loaded context, zero devices opened: both surfaces must say unavailable.
    let startup = input_startup_for_devices("auto", 0);
    assert_eq!(startup, InputStartup::Disabled);
    apply_input_startup(&fixture.handle, startup, Some(&ready)).expect("publish startup");
    assert_eq!(
        std::fs::read_to_string(&ready).expect("ready file"),
        "ready\ninput=disabled\n"
    );
    assert!(
        !input_status(&mut stream),
        "zero opened devices must publish disabled input"
    );

    // An actually opened device must publish enabled on both surfaces.
    let startup = input_startup_for_devices("auto", 1);
    assert_eq!(startup, InputStartup::Enabled);
    apply_input_startup(&fixture.handle, startup, Some(&ready)).expect("publish startup");
    assert_eq!(
        std::fs::read_to_string(&ready).expect("ready file"),
        "ready\ninput=enabled\n"
    );
    assert!(
        input_status(&mut stream),
        "an opened device must publish enabled input"
    );

    // Explicit libinput without a usable device fails instead of degrading.
    assert_eq!(
        input_startup_for_devices("libinput", 0),
        InputStartup::Fatal
    );
}

#[test]
fn input_worker_publishes_device_hotplug_and_last_removal() {
    let fixture = fixture();
    let mut source = ScriptedInput {
        steps: VecDeque::from(vec![
            (vec![DeviceEvent::Added { device_id: 7 }], 1),
            (vec![DeviceEvent::Removed { device_id: 7 }], 0),
        ]),
        devices: 0,
    };
    let sink = fixture.handle.device_input();
    let mut stream = UnixStream::connect(fixture.handle.control_path()).expect("control connect");
    assert!(!input_status(&mut stream), "input starts disabled");

    pump_input(&mut source, &sink, 1, Duration::ZERO).expect("first pump");
    assert!(
        input_status(&mut stream),
        "the first opened device must publish enabled input"
    );

    pump_input(&mut source, &sink, 1, Duration::ZERO).expect("second pump");
    assert!(
        !input_status(&mut stream),
        "removing the last device must publish disabled input"
    );
}

/// Mirrors `LibInputSource`'s fault contract: while dispatch keeps failing the
/// cached open-device count stays behind but the source reports no routable
/// device, and a later successful poll restores it.
struct FaultingInput {
    devices_open: usize,
    faulted: bool,
    failing: bool,
}

impl InputSource for FaultingInput {
    fn poll(&mut self, _timeout: Duration) -> Result<Vec<DeviceEvent>, BackendError> {
        if self.failing {
            self.faulted = true;
            return Err(BackendError::Io("libinput_dispatch failed".to_string()));
        }
        self.faulted = false;
        Ok(Vec::new())
    }

    fn device_count(&self) -> usize {
        if self.faulted {
            0
        } else {
            self.devices_open
        }
    }
}

#[test]
fn last_device_removal_notifies_the_connected_producer() {
    let fixture = fixture();
    apply_input_startup(&fixture.handle, InputStartup::Enabled, None).expect("input enabled");
    let client = connect_client(&fixture, false);
    present_first_frame(&client);
    let sink = fixture.handle.device_input();
    let mut source = ScriptedInput {
        steps: VecDeque::from(vec![(vec![DeviceEvent::Removed { device_id: 7 }], 0)]),
        devices: 1,
    };

    pump_input(&mut source, &sink, 1, Duration::ZERO).expect("pump");

    let mut capability_change = None;
    for _ in 0..8 {
        match client.next_event(Some(Duration::from_millis(500))) {
            Ok(event) => {
                if let EventKind::CapabilitiesChanged {
                    output_id,
                    capabilities,
                    ..
                } = event.kind
                {
                    capability_change = Some((output_id, capabilities));
                    break;
                }
            }
            Err(err) => panic!("no capability change after last device removal: {err}"),
        }
    }
    let (output_id, capabilities) =
        capability_change.expect("removal must notify the connected producer");
    assert_eq!(output_id, 1);
    assert_eq!(
        capabilities,
        vec!["buffer.v1".to_string()],
        "the event must carry the withdrawn effective set, not just a version"
    );
    assert!(
        !client
            .negotiated_capabilities()
            .iter()
            .any(|capability| capability == "input.v1"),
        "the SDK must not keep the WELCOME cache after the withdrawal"
    );
    assert!(!fixture
        .handle
        .engine()
        .lock()
        .expect("engine")
        .input_enabled());
}

/// One source across the three phases the reviewer named: healthy, sustained
/// dispatch failure while the cached count still says one device, and recovery.
/// The announcement and the connected producer's negotiated capability must
/// follow the real routing state, not the cached count.
#[test]
fn sustained_input_failure_withdraws_and_recovery_restores_the_routed_capability() {
    let fixture = fixture();
    apply_input_startup(&fixture.handle, InputStartup::Enabled, None).expect("input enabled");
    let client = connect_client(&fixture, false);
    present_first_frame(&client);
    let sink = fixture.handle.device_input();
    let mut stream = UnixStream::connect(fixture.handle.control_path()).expect("control connect");
    let mut source = FaultingInput {
        devices_open: 1,
        faulted: false,
        failing: false,
    };

    assert!(pump_input(&mut source, &sink, 1, Duration::ZERO).is_ok());
    assert!(input_status(&mut stream), "a healthy source is announced");

    // Sustained failure: the stale count still says one open device.
    source.failing = true;
    for _ in 0..2 {
        assert!(pump_input(&mut source, &sink, 1, Duration::ZERO).is_err());
        assert_eq!(source.devices_open, 1, "the cached count stays stale");
        assert!(
            !input_status(&mut stream),
            "a faulted source must withdraw the announced capability"
        );
    }
    let withdrawal = wait_for_capabilities(&client);
    assert!(
        !withdrawal.iter().any(|capability| capability == "input.v1"),
        "the connected producer must be told input is gone: {withdrawal:?}"
    );

    // Recovery restores the capability and tells the producer again.
    source.failing = false;
    assert!(pump_input(&mut source, &sink, 1, Duration::ZERO).is_ok());
    assert!(input_status(&mut stream), "recovery re-announces input");
    let recovery = wait_for_capabilities(&client);
    assert!(
        recovery.iter().any(|capability| capability == "input.v1"),
        "the producer must learn that input is back: {recovery:?}"
    );
    assert!(
        client
            .negotiated_capabilities()
            .iter()
            .any(|capability| capability == "input.v1"),
        "the SDK must not keep the WELCOME cache after recovery"
    );
}

fn wait_for_capabilities(client: &Client) -> Vec<String> {
    for _ in 0..16 {
        match client.next_event(Some(Duration::from_secs(2))) {
            Ok(event) => {
                if let EventKind::CapabilitiesChanged { capabilities, .. } = event.kind {
                    return capabilities;
                }
            }
            Err(err) => panic!("no capabilities change: {err}"),
        }
    }
    panic!("no capabilities change arrived");
}

/// A connection that requested no tier except `input.v1` negotiates an empty
/// additional set: WELCOME carries only `input.v1`, and withdrawing it makes the
/// real effective set empty with a non-zero generation. The SDK must apply that
/// empty set (it is not the "peer sent no information" case) and recover.
#[test]
fn withdrawing_the_only_negotiated_tier_empties_the_reported_set() {
    let fixture = fixture();
    apply_input_startup(&fixture.handle, InputStartup::Enabled, None).expect("input enabled");
    let credential = grant_and_issue(&fixture);
    let mut options = ConnectOptions::new(fixture.handle.producer_path(), credential);
    options.required_capabilities = Vec::new();
    options.optional_capabilities = vec!["input.v1".to_string()];
    let client = Client::connect(options).expect("connect with only input.v1");
    assert_eq!(
        client.negotiated_capabilities(),
        vec!["input.v1".to_string()]
    );
    assert_eq!(client.capability_generation(), 1);

    fixture.handle.device_input().set_input_enabled(false);
    let capabilities = wait_for_capabilities(&client);
    assert!(
        capabilities.is_empty(),
        "the withdrawal must announce the empty effective set: {capabilities:?}"
    );
    assert!(
        client.negotiated_capabilities().is_empty(),
        "an empty set with a generation is a real state and must be applied"
    );
    assert_eq!(
        client.capability_generation(),
        2,
        "the applied set must carry its generation"
    );

    fixture.handle.device_input().set_input_enabled(true);
    let capabilities = wait_for_capabilities(&client);
    assert_eq!(capabilities, vec!["input.v1".to_string()]);
    assert_eq!(
        client.negotiated_capabilities(),
        vec!["input.v1".to_string()]
    );
    assert_eq!(client.capability_generation(), 3);
}

/// Real Engine, real sockets: submit frames continuously while the input
/// capability is withdrawn and restored. Every withdrawal must reach the
/// client as a `CAPABILITIES_CHANGED` event in id order; a change event
/// enqueued after a larger-id frame event would be silently dropped by the
/// client's ordering guard.
#[test]
fn concurrent_frames_do_not_hide_a_capability_withdrawal() {
    use std::sync::atomic::AtomicU64;
    use std::sync::Arc;
    let fixture = fixture();
    apply_input_startup(&fixture.handle, InputStartup::Enabled, None).expect("input enabled");
    let client = Arc::new(connect_client(&fixture, false));
    let outputs = client.outputs().expect("outputs");
    let output_id = outputs
        .outputs
        .iter()
        .find(|output| output.alias == "primary")
        .expect("primary output")
        .output_id;
    let output_generation = outputs
        .outputs
        .iter()
        .find(|output| output.alias == "primary")
        .expect("primary output")
        .output_generation;
    let capability_generation = client
        .capabilities(output_id, output_generation)
        .expect("capabilities")
        .capability_generation;

    let mut buffers = Vec::new();
    for _ in 0..4 {
        let width = 320u32;
        let height = 240u32;
        let stride = width * 4;
        let file = tempfile::tempfile().expect("temp file");
        file.set_len(u64::from(stride) * u64::from(height))
            .expect("size");
        let descriptor = BufferDescriptor {
            width,
            height,
            fourcc: FOURCC_XR24,
            modifier: 0,
            planes: vec![PlaneDesc {
                fd_slot: 0,
                offset: 0,
                stride,
            }],
            sync_type: 1,
        };
        let buffer = client
            .register_buffer(&descriptor, &[file.as_fd()])
            .expect("buffer registered");
        buffers.push(buffer);
    }

    let submitted = Arc::new(AtomicU64::new(0));
    let submitter = {
        let client = client.clone();
        let buffers = buffers.clone();
        let submitted = submitted.clone();
        std::thread::spawn(move || {
            let mut frame_id = 1u64;
            loop {
                if client.is_closed() || client.is_disconnected() {
                    return;
                }
                let buffer = buffers[(frame_id as usize) % buffers.len()];
                let submission = SubmitBuffer {
                    frame_id,
                    output_id,
                    output_generation,
                    capability_generation,
                    buffer_id: buffer.id,
                    buffer_generation: buffer.generation,
                    content_revision: frame_id,
                    damage: vec![Rect {
                        x: 0,
                        y: 0,
                        width: 320,
                        height: 240,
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
                let (fence_read, fence_write) = nix::unistd::pipe().expect("fence");
                nix::unistd::write(fence_write.as_fd(), b"x").expect("signal");
                drop(fence_write);
                if client.submit(submission, fence_read.as_fd()).is_ok() {
                    submitted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
                frame_id += 1;
                if frame_id > 2000 {
                    return;
                }
            }
        })
    };

    let sink = fixture.handle.device_input();
    let toggles = 25u32;
    let mut withdrawals = 0u32;
    let mut recoveries = 0u32;
    let deadline = Instant::now() + Duration::from_secs(30);
    for _ in 0..toggles {
        assert!(Instant::now() < deadline, "the test did not finish");
        sink.set_input_enabled(false);
        withdrawals += wait_for_capabilities_until(&client, false, deadline);
        sink.set_input_enabled(true);
        recoveries += wait_for_capabilities_until(&client, true, deadline);
    }
    assert_eq!(
        withdrawals, toggles,
        "every withdrawal must be delivered, not dropped as out of order"
    );
    assert_eq!(
        recoveries, toggles,
        "every recovery must be delivered, not dropped as out of order"
    );
    assert!(
        client
            .negotiated_capabilities()
            .iter()
            .any(|capability| capability == "input.v1"),
        "the last state was a recovery, so the SDK must hold it"
    );
    submitter.join().expect("submitter");
    assert!(submitted.load(std::sync::atomic::Ordering::SeqCst) > toggles as u64);
    // Buffers and the last frames are still outstanding; dropping the client
    // closes the connection without pretending it settled.
}

fn wait_for_capabilities_until(client: &Client, expect_input: bool, deadline: Instant) -> u32 {
    let mut seen = 0;
    loop {
        assert!(
            Instant::now() < deadline,
            "no capability change before the deadline"
        );
        if let Ok(event) = client.next_event(Some(Duration::from_millis(200))) {
            if let EventKind::CapabilitiesChanged { capabilities, .. } = event.kind {
                let present = capabilities.iter().any(|c| c == "input.v1");
                if present == expect_input {
                    seen += 1;
                    return seen;
                }
            }
        }
    }
}
