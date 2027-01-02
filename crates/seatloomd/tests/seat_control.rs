use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{self, Child, ChildStdin, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use libseatloom::channel::{recv_packet, recv_packet_timeout, send_bind_ack_for, BindRejectReason};
use libseatloom::{
    ChannelError, ClientError, HostControlClient, HostInputChannel, HostLaunchContext,
};
use nix::sys::socket::{setsockopt, sockopt};
use nix::unistd::getuid;
use seatloom_core::{
    DeviceEvent, InputKind, InputPayload, OutputConfig, RouteDecision, RouteTarget, SeatConfig,
};
use seatloom_domain_host::SupervisorBinding;
use seatloom_protocol::cr2::{
    encode_u128, ChannelPacket, Cr2ErrorCode, HostInputChannelDescriptor, KeyCombination,
    KeyEventPacket, Meta, OpenHostInputChannelResult, Ref, SeatControlView, CONTROL_MAJOR,
    HANDLE_KIND_HOST_INPUT_CHANNEL, KIND_DOMAIN, KIND_HOST_GENERATION, KIND_HOST_INSTANCE,
    KIND_INPUT_ROUTE_GENERATION, KIND_KEYMAP_VERSION, KIND_LOGIN, KIND_RESERVED_SET_GENERATION,
    KIND_SEAT,
};
use seatloom_sdk::{Client, ConnectOptions, EventKind, SdkError};
use seatloomd::control::{read_response, write_request, ControlRequest, ControlResponse};
use seatloomd::domain::SUPERVISOR_GENERATION;
use seatloomd::proc::{process_group, process_start_time};
use seatloomd::{apply_input_startup, start, DaemonConfig, DaemonHandle, InputStartup};
use tempfile::TempDir;

struct Fixture {
    _dir: TempDir,
    handle: DaemonHandle,
    supervisor: UnixStream,
    seat_id: u64,
}

fn fixture() -> Fixture {
    fixture_for_seat(1)
}

fn fixture_for_seat(seat_id: u64) -> Fixture {
    let dir = tempfile::tempdir_in("/tmp").expect("temp dir");
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).expect("runtime dir mode");
    let seat = SeatConfig {
        seat_id,
        outputs: vec![OutputConfig::standard("primary", 320, 240)],
    };
    let handle = start(DaemonConfig {
        producer_socket: dir.path().join("producer.sock"),
        control_socket: dir.path().join("control.sock"),
        seat,
        authority_uid: getuid().as_raw(),
        trusted_supervisor: Some(SupervisorBinding {
            pid: process::id(),
            start_time: process_start_time(process::id()).expect("supervisor start"),
            uid: getuid().as_raw(),
        }),
    })
    .expect("daemon starts");
    let mut supervisor = UnixStream::connect(handle.control_path()).expect("supervisor connect");
    let response = control_call(
        &mut supervisor,
        ControlRequest::BindSupervisor {
            generation: SUPERVISOR_GENERATION,
        },
    );
    assert!(matches!(response, ControlResponse::Ok { .. }));
    Fixture {
        _dir: dir,
        handle,
        supervisor,
        seat_id,
    }
}

fn control_call(stream: &mut UnixStream, request: ControlRequest) -> ControlResponse {
    write_request(stream, &request).expect("write request");
    read_response(stream)
        .expect("read response")
        .expect("response")
}

fn grant_login(fixture: &mut Fixture) {
    grant_login_for(fixture, 1, 1);
}

fn grant_login_for(fixture: &mut Fixture, login_instance: u64, domain: u64) {
    let response = control_call(
        &mut fixture.supervisor,
        ControlRequest::GrantLogin {
            login_instance,
            login_generation: 1,
            domain,
            seat: fixture.seat_id,
            uid: getuid().as_raw(),
            authorized_outputs: None,
        },
    );
    assert!(
        matches!(response, ControlResponse::Ok { .. }),
        "grant login failed: {response:?}"
    );
}

fn start_domain_host(fixture: &mut Fixture) {
    start_domain_host_process(fixture, 1, process::id());
}

fn start_domain_host_process(fixture: &mut Fixture, domain: u64, pid: u32) {
    let response = control_call(
        &mut fixture.supervisor,
        ControlRequest::StartDomainHost {
            domain,
            process_pid: pid,
            process_start_time: process_start_time(pid).expect("host start"),
            process_uid: getuid().as_raw(),
            supervised_instance: process_group(pid).expect("process group"),
        },
    );
    assert!(
        matches!(response, ControlResponse::Host { .. }),
        "start host failed: {response:?}"
    );
}

fn open_ordinary_route(handle: &DaemonHandle) {
    reopen_route_for(handle, 1);
}

fn reopen_route_for(handle: &DaemonHandle, domain: u64) {
    handle
        .engine()
        .lock()
        .expect("engine lock")
        .system_mut()
        .reopen_normal_route(domain, 7, 1);
}

fn grant_and_start_host(fixture: &mut Fixture) {
    grant_login(fixture);
    start_domain_host(fixture);
}

fn seat_generation(handle: &DaemonHandle) -> u32 {
    handle
        .engine()
        .lock()
        .expect("engine lock")
        .system()
        .lifecycle()
        .seat_generation()
}

fn seat_ref(handle: &DaemonHandle) -> Ref {
    let seat_id = handle.engine().lock().expect("engine lock").seat_id();
    Ref::opaque(
        KIND_SEAT,
        u128::from(seat_id),
        u128::from(seat_generation(handle)),
    )
}

fn route_generation(handle: &DaemonHandle) -> u32 {
    handle
        .engine()
        .lock()
        .expect("engine lock")
        .system()
        .route_generation()
}

fn enable_pascred(fd: &impl AsFd) {
    setsockopt(fd, sockopt::PassCred, &true).expect("SO_PASSCRED on host end");
}

fn host_ready_fixture() -> Fixture {
    let mut fixture = fixture();
    grant_and_start_host(&mut fixture);
    open_ordinary_route(&fixture.handle);
    fixture
        .handle
        .device_input()
        .deliver(fixture.seat_id, &DeviceEvent::Added { device_id: 77 });
    fixture
}

fn negotiated_client(fixture: &Fixture) -> (HostControlClient, libseatloom::client::Negotiated) {
    let mut client = HostControlClient::connect(&fixture.handle.user_control_path())
        .expect("connect user endpoint");
    let negotiated = client.negotiate(CONTROL_MAJOR).expect("negotiate major 1");
    (client, negotiated)
}

fn refused<T>(result: Result<T, ClientError>) -> Cr2ErrorCode {
    match result.map(|_| ()) {
        Err(ClientError::Refused(code)) => code,
        Err(other) => panic!("expected C-R2 refusal, got {other:?}"),
        Ok(()) => panic!("expected C-R2 refusal, got success"),
    }
}

fn deliver_key(fixture: &Fixture, keycode: u32, pressed: bool) {
    let _ = deliver_key_target(fixture, keycode, pressed);
}

fn deliver_key_target(fixture: &Fixture, keycode: u32, pressed: bool) -> RouteTarget {
    let decision = fixture.handle.device_input().deliver(
        fixture.seat_id,
        &DeviceEvent::Input {
            device_id: 77,
            kind: InputKind::Keyboard,
            payload: Some(InputPayload::Key {
                code: keycode,
                pressed,
            }),
        },
    );
    assert!(
        matches!(
            decision,
            Some(RouteDecision::Routed(RouteTarget::DomainProducer { .. }))
        ),
        "keyboard input must route to the Domain producer, got {decision:?}"
    );
    match decision {
        Some(RouteDecision::Routed(target)) => target,
        other => panic!("expected routed keyboard input, got {other:?}"),
    }
}

fn wait_until(label: &str, mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if condition() {
            return;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    panic!("timed out waiting for {label}");
}

fn wait_channel_open(fixture: &Fixture, channel_id: &str) {
    wait_until("channel to become open", || {
        fixture.handle.seat_control().is_channel_open(channel_id)
    });
}

fn wait_channel_closed(fixture: &Fixture, channel_id: &str) {
    wait_until("channel to close", || {
        !fixture.handle.seat_control().is_channel_open(channel_id)
    });
}

fn issue_credential(fixture: &mut Fixture) -> Vec<u8> {
    let pid = process::id();
    let response = control_call(
        &mut fixture.supervisor,
        ControlRequest::IssueCredential {
            login_instance: 1,
            login_generation: 1,
            process_pid: pid,
            process_start_time: process_start_time(pid).expect("producer start"),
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

fn assert_no_producer_input(client: &Client, wait: Duration) {
    let deadline = Instant::now() + wait;
    while Instant::now() < deadline {
        match client.next_event(Some(Duration::from_millis(20))) {
            Ok(event) => assert!(
                !matches!(event.kind, EventKind::Input { .. }),
                "managed keyboard leaked to the legacy producer: {event:?}"
            ),
            Err(SdkError::Timeout) => {}
            Err(other) => panic!("producer event wait failed: {other:?}"),
        }
    }
}

fn read_view(client: &mut HostControlClient, seat: &Ref) -> SeatControlView {
    client
        .get_current_seat_control_view(seat)
        .expect("control view")
}

fn open_channel(
    fixture: &Fixture,
    client: &mut HostControlClient,
    negotiated: &libseatloom::client::Negotiated,
    view: &SeatControlView,
    seat: &Ref,
) -> (OpenHostInputChannelResult, HostInputChannel) {
    let request_id = client.reserve_request_id().expect("reserve request id");
    let meta = Meta {
        request_id,
        authority_generation: negotiated.authority_generation,
        context: view.context.clone(),
        expected_revision: view.revision,
    };
    let opened = client
        .open_host_input_channel(&meta, seat)
        .expect("open host input channel");
    let system = opened.authority;
    let result = opened.result.clone();
    let launch = HostLaunchContext::from_view(view, &result, system);
    let channel = opened.accept(&launch).expect("accept host input channel");
    wait_channel_open(fixture, &result.channel_id);
    (result, channel)
}

#[test]
fn control_view_returns_the_full_read_only_snapshot() {
    let fixture = host_ready_fixture();
    let (mut client, negotiated) = negotiated_client(&fixture);
    let seat = seat_ref(&fixture.handle);

    // A reserved request ID must survive the read-only view call untouched.
    let reserved = client.reserve_request_id().expect("reserve request id");
    let view = read_view(&mut client, &seat);

    assert_eq!(view.seat, seat);
    assert_eq!(view.context.seat, seat);
    assert_eq!(view.context.login.kind, KIND_LOGIN);
    assert_eq!(view.context.login.id, encode_u128(1));
    assert_eq!(view.context.login.generation, encode_u128(1));
    assert_eq!(view.context.domain.kind, KIND_DOMAIN);
    assert_eq!(view.context.domain.id, encode_u128(1));
    assert!(view.context.domain.numeric_generation().is_some());
    assert!(seatloom_protocol::cr2::decode_u128(&view.context.attachment_generation).is_some());
    assert_eq!(
        view.input_route_generation,
        Ref::opaque(
            KIND_INPUT_ROUTE_GENERATION,
            1,
            u128::from(route_generation(&fixture.handle))
        )
    );
    assert_eq!(view.keymap_version, Ref::opaque(KIND_KEYMAP_VERSION, 1, 1));
    assert_eq!(
        view.reserved_set_generation,
        Ref::opaque(KIND_RESERVED_SET_GENERATION, 1, 1)
    );
    assert!(view.combinations.is_empty());
    assert_eq!(view.revision, 1);
    assert!(view.is_valid_shape());

    let value = serde_json::to_value(&view).expect("view serializes");
    let object = value.as_object().expect("view object");
    let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "combinations",
            "context",
            "input_route_generation",
            "keymap_version",
            "reserved_set_generation",
            "revision",
            "seat",
        ]
    );
    assert!(object.get("authority_generation").is_none());
    assert!(object.get("meta").is_none());

    // The second read still observes one revision; no mutation happened.
    let second = read_view(&mut client, &seat);
    assert_eq!(second.revision, view.revision);
    assert_eq!(negotiated.major, CONTROL_MAJOR);

    // The reserved request ID was not consumed by either read.
    let meta = Meta {
        request_id: reserved,
        authority_generation: negotiated.authority_generation,
        context: view.context.clone(),
        expected_revision: view.revision,
    };
    let opened = client
        .open_host_input_channel(&meta, &seat)
        .expect("reserved request id survives view reads");
    drop(opened);
}

#[test]
fn control_view_rejects_malformed_unknown_and_stale_seat_refs() {
    let fixture = host_ready_fixture();
    let (mut client, _) = negotiated_client(&fixture);
    let valid_seat = seat_ref(&fixture.handle);

    let wrong_kind = Ref::opaque(KIND_LOGIN, 1, 1);
    assert_eq!(
        refused(client.get_current_seat_control_view(&wrong_kind)),
        Cr2ErrorCode::InvalidArgument
    );

    let uppercase = Ref {
        kind: KIND_SEAT.to_string(),
        id: encode_u128(0xab01).to_uppercase(),
        generation: valid_seat.generation.clone(),
    };
    assert_eq!(
        refused(client.get_current_seat_control_view(&uppercase)),
        Cr2ErrorCode::InvalidArgument
    );

    let short_hex = Ref {
        kind: KIND_SEAT.to_string(),
        id: "01".to_string(),
        generation: valid_seat.generation.clone(),
    };
    assert_eq!(
        refused(client.get_current_seat_control_view(&short_hex)),
        Cr2ErrorCode::InvalidArgument
    );

    let zero_generation = Ref {
        kind: KIND_SEAT.to_string(),
        id: valid_seat.id.clone(),
        generation: "0".repeat(32),
    };
    assert_eq!(
        refused(client.get_current_seat_control_view(&zero_generation)),
        Cr2ErrorCode::InvalidArgument
    );

    let unknown_seat = Ref::opaque(KIND_SEAT, 2, u128::from(seat_generation(&fixture.handle)));
    assert_eq!(
        refused(client.get_current_seat_control_view(&unknown_seat)),
        Cr2ErrorCode::NotAvailable
    );

    let stale_seat = Ref::opaque(
        KIND_SEAT,
        1,
        u128::from(seat_generation(&fixture.handle) + 1),
    );
    assert_eq!(
        refused(client.get_current_seat_control_view(&stale_seat)),
        Cr2ErrorCode::StaleGeneration
    );
}

#[test]
fn endpoint_requires_negotiation_and_rejects_unsupported_major() {
    let fixture = host_ready_fixture();
    let mut client = HostControlClient::connect(&fixture.handle.user_control_path())
        .expect("connect user endpoint");
    let seat = seat_ref(&fixture.handle);
    assert_eq!(
        refused(client.get_current_seat_control_view(&seat)),
        Cr2ErrorCode::ProtocolMismatch
    );
    assert_eq!(
        match client.negotiate(2) {
            Err(ClientError::Refused(code)) => code,
            Err(other) => panic!("expected protocol mismatch, got {other:?}"),
            Ok(_) => panic!("major 2 must not negotiate"),
        },
        Cr2ErrorCode::ProtocolMismatch
    );
    let negotiated = client.negotiate(CONTROL_MAJOR).expect("negotiate major 1");
    assert_eq!(negotiated.major, CONTROL_MAJOR);
    assert!(negotiated.authority_generation > 0);
    let view = read_view(&mut client, &seat);
    assert_eq!(view.revision, 1);
}

#[test]
fn control_view_distinguishes_unauthenticated_not_ready_unauthorized_and_unavailable() {
    // Before any current Host is bound, the peer is unauthenticated.
    let mut fixture = fixture();
    let (mut client, _) = negotiated_client(&fixture);
    let seat = seat_ref(&fixture.handle);
    assert_eq!(
        refused(client.get_current_seat_control_view(&seat)),
        Cr2ErrorCode::Unauthenticated
    );
    assert_eq!(
        refused(client.reserve_request_id()),
        Cr2ErrorCode::Unauthenticated
    );

    // Host bound but the ordinary route has not been opened yet => not_ready.
    grant_login(&mut fixture);
    start_domain_host(&mut fixture);
    assert_eq!(
        refused(client.get_current_seat_control_view(&seat)),
        Cr2ErrorCode::NotReady
    );

    // Opening the route makes the view ready.
    open_ordinary_route(&fixture.handle);
    let ready = read_view(&mut client, &seat);
    assert_eq!(ready.revision, 1);

    // Abandoning the login removes read authorization while the Host remains.
    fixture
        .handle
        .engine()
        .lock()
        .expect("engine lock")
        .abandon_login(1, 1);
    assert_eq!(
        refused(client.get_current_seat_control_view(&seat)),
        Cr2ErrorCode::NotAuthorized
    );

    // A lost control plane makes the authority unavailable.
    let mut fixture = host_ready_fixture();
    let (mut client, _) = negotiated_client(&fixture);
    let seat = seat_ref(&fixture.handle);
    let response = control_call(
        &mut fixture.supervisor,
        ControlRequest::SeatControlPlaneLost {
            safe_state_proven: true,
        },
    );
    assert!(
        !matches!(response, ControlResponse::Err { .. }),
        "control plane loss failed: {response:?}"
    );
    assert_eq!(
        refused(client.get_current_seat_control_view(&seat)),
        Cr2ErrorCode::AuthorityUnavailable
    );
}

#[test]
fn open_host_input_channel_rejects_bad_meta_without_creating_a_channel() {
    let fixture = host_ready_fixture();
    let (mut client, negotiated) = negotiated_client(&fixture);
    let seat = seat_ref(&fixture.handle);
    let view = read_view(&mut client, &seat);
    let base_meta = || Meta {
        request_id: String::new(),
        authority_generation: negotiated.authority_generation,
        context: view.context.clone(),
        expected_revision: view.revision,
    };

    // Unissued request ID.
    let mut meta = base_meta();
    meta.request_id = encode_u128(0xdead_beef);
    assert_eq!(
        refused(client.open_host_input_channel(&meta, &seat)),
        Cr2ErrorCode::RequestExpired
    );
    assert_eq!(fixture.handle.seat_control().channel_count(), 0);

    // Wrong authority generation.
    let mut meta = base_meta();
    meta.request_id = client.reserve_request_id().expect("reserve");
    meta.authority_generation += 1;
    assert_eq!(
        refused(client.open_host_input_channel(&meta, &seat)),
        Cr2ErrorCode::StaleGeneration
    );
    assert_eq!(fixture.handle.seat_control().channel_count(), 0);

    // Wrong context identity.
    let mut meta = base_meta();
    meta.request_id = client.reserve_request_id().expect("reserve");
    meta.context.login.id = encode_u128(2);
    assert_eq!(
        refused(client.open_host_input_channel(&meta, &seat)),
        Cr2ErrorCode::NotAuthorized
    );
    assert_eq!(fixture.handle.seat_control().channel_count(), 0);

    // Right identity, stale attachment generation.
    let mut meta = base_meta();
    meta.request_id = client.reserve_request_id().expect("reserve");
    meta.context.seat.generation = encode_u128(2);
    assert_eq!(
        refused(client.open_host_input_channel(&meta, &seat)),
        Cr2ErrorCode::StaleGeneration
    );
    assert_eq!(fixture.handle.seat_control().channel_count(), 0);

    // Stale expected revision.
    let mut meta = base_meta();
    meta.request_id = client.reserve_request_id().expect("reserve");
    meta.expected_revision += 1;
    assert_eq!(
        refused(client.open_host_input_channel(&meta, &seat)),
        Cr2ErrorCode::StaleRevision
    );
    assert_eq!(fixture.handle.seat_control().channel_count(), 0);

    // Unknown / stale seat refs keep their C-R2-L ordering.
    let unknown = Ref::opaque(KIND_SEAT, 2, u128::from(seat_generation(&fixture.handle)));
    let mut meta = base_meta();
    meta.request_id = client.reserve_request_id().expect("reserve");
    assert_eq!(
        refused(client.open_host_input_channel(&meta, &unknown)),
        Cr2ErrorCode::NotAvailable
    );
    let stale = Ref::opaque(
        KIND_SEAT,
        1,
        u128::from(seat_generation(&fixture.handle) + 1),
    );
    let mut meta = base_meta();
    meta.request_id = client.reserve_request_id().expect("reserve");
    assert_eq!(
        refused(client.open_host_input_channel(&meta, &stale)),
        Cr2ErrorCode::StaleGeneration
    );
    assert_eq!(fixture.handle.seat_control().channel_count(), 0);

    // A malformed seat ref is invalid_argument before any peer checks.
    let malformed = Ref {
        kind: KIND_SEAT.to_string(),
        id: "xyz".to_string(),
        generation: seat.generation.clone(),
    };
    let mut meta = base_meta();
    meta.request_id = client.reserve_request_id().expect("reserve");
    assert_eq!(
        refused(client.open_host_input_channel(&meta, &malformed)),
        Cr2ErrorCode::InvalidArgument
    );
}

#[test]
fn open_request_id_is_one_time_and_replay_has_no_second_descriptor() {
    let fixture = host_ready_fixture();
    let (mut client, negotiated) = negotiated_client(&fixture);
    let seat = seat_ref(&fixture.handle);
    let view = read_view(&mut client, &seat);
    let request_id = client.reserve_request_id().expect("reserve");
    let meta = Meta {
        request_id: request_id.clone(),
        authority_generation: negotiated.authority_generation,
        context: view.context.clone(),
        expected_revision: view.revision,
    };
    let opened = client
        .open_host_input_channel(&meta, &seat)
        .expect("first open");
    let channel_id = opened.result.channel_id.clone();
    let system = opened.authority;
    drop(opened);
    wait_channel_closed(&fixture, &channel_id);

    // Reusing the same request ID with the same parameters returns only the
    // stored receipt, never a second descriptor.
    match client.open_host_input_channel(&meta, &seat) {
        Err(ClientError::Protocol("missing channel descriptor")) => {}
        Err(other) => panic!("expected receipt replay without fd, got {other:?}"),
        Ok(_) => panic!("replay must not hand out a descriptor"),
    }
    assert_eq!(fixture.handle.seat_control().channel_count(), 0);

    // The same request ID with different parameters is a conflict.
    let mut changed = meta;
    changed.expected_revision += 1;
    assert_eq!(
        refused(client.open_host_input_channel(&changed, &seat)),
        Cr2ErrorCode::Conflict
    );
    assert!(system.verify());
}

#[test]
fn open_host_input_channel_passes_one_marked_fd_and_holds_events_until_bind_ack() {
    let fixture = host_ready_fixture();
    let (mut client, negotiated) = negotiated_client(&fixture);
    let seat = seat_ref(&fixture.handle);
    let view = read_view(&mut client, &seat);
    let request_id = client.reserve_request_id().expect("reserve");
    let meta = Meta {
        request_id,
        authority_generation: negotiated.authority_generation,
        context: view.context.clone(),
        expected_revision: view.revision,
    };
    let opened = client
        .open_host_input_channel(&meta, &seat)
        .expect("open host input channel");
    let result = opened.result.clone();
    let system = opened.authority;
    assert_eq!(result.first_sequence, 1);
    assert_eq!(result.seat, seat);
    assert_eq!(result.input_route_generation, view.input_route_generation);
    assert_eq!(result.keymap_version, view.keymap_version);
    assert_eq!(result.reserved_set_generation, view.reserved_set_generation);
    assert_eq!(result.host_generation.kind, KIND_HOST_GENERATION);
    assert_eq!(result.host_instance.kind, KIND_HOST_INSTANCE);
    let descriptor: &HostInputChannelDescriptor = &result.descriptor;
    assert_eq!(descriptor.handle_kind, HANDLE_KIND_HOST_INPUT_CHANNEL);
    assert_eq!(descriptor.channel_id, result.channel_id);
    assert_eq!(descriptor.seat, seat);
    assert_eq!(descriptor.host_generation, result.host_generation);
    assert_eq!(
        descriptor.input_route_generation,
        result.input_route_generation
    );

    let launch = HostLaunchContext::from_view(&view, &result, system);
    enable_pascred(&opened.fd);
    let raw_fd = opened.fd.as_raw_fd();
    let bind = recv_packet(raw_fd, &system).expect("bind packet");
    let ChannelPacket::Bind(bind) = bind else {
        panic!("first channel packet must be bind");
    };
    assert_eq!(bind.channel_id, result.channel_id);
    assert_eq!(bind.operation, "bind");
    assert_eq!(bind.first_sequence, 1);
    assert_eq!(bind.seat, seat);
    assert_eq!(bind.host_generation, result.host_generation);
    assert_eq!(bind.host_instance, result.host_instance);
    assert_eq!(bind.input_route_generation, view.input_route_generation);
    assert_eq!(bind.keymap_version, view.keymap_version);
    assert_eq!(bind.reserved_set_generation, view.reserved_set_generation);
    assert_eq!(bind.login, view.context.login);
    assert_eq!(bind.domain, view.context.domain);

    // No key event may be forwarded before the Host accepted the bind.
    deliver_key(&fixture, 30, true);
    assert!(matches!(
        recv_packet_timeout(raw_fd, &system, Duration::from_millis(50)),
        Ok(None)
    ));
    assert!(!fixture
        .handle
        .seat_control()
        .is_channel_open(&result.channel_id));

    send_bind_ack_for(raw_fd, &launch, true, None).expect("accepted bind_ack");
    wait_channel_open(&fixture, &result.channel_id);

    deliver_key(&fixture, 30, true);
    deliver_key(&fixture, 30, false);
    let first = recv_packet(raw_fd, &system).expect("first key event");
    let second = recv_packet(raw_fd, &system).expect("second key event");
    let ChannelPacket::KeyEvent(first) = first else {
        panic!("expected key_event");
    };
    let ChannelPacket::KeyEvent(second) = second else {
        panic!("expected key_event");
    };
    assert_eq!(first.channel_id, result.channel_id);
    assert_eq!(first.seat, seat);
    assert_eq!(first.input_route_generation, view.input_route_generation);
    assert_eq!(first.keymap_version, view.keymap_version);
    assert_eq!(first.reserved_set_generation, view.reserved_set_generation);
    assert_eq!(first.sequence, 1);
    assert_eq!(first.keycode, 30);
    assert_eq!(first.state, "pressed");
    assert!(first.time_monotonic_ns > 0);
    assert_eq!(second.sequence, 2);
    assert_eq!(second.keycode, 30);
    assert_eq!(second.state, "released");
}

#[test]
fn rejected_bind_ack_and_host_disconnect_close_the_channel() {
    // Rejected bind_ack closes the system end.
    let fixture = host_ready_fixture();
    let (mut client, negotiated) = negotiated_client(&fixture);
    let seat = seat_ref(&fixture.handle);
    let view = read_view(&mut client, &seat);
    let request_id = client.reserve_request_id().expect("reserve");
    let meta = Meta {
        request_id,
        authority_generation: negotiated.authority_generation,
        context: view.context.clone(),
        expected_revision: view.revision,
    };
    let opened = client
        .open_host_input_channel(&meta, &seat)
        .expect("open host input channel");
    let channel_id = opened.result.channel_id.clone();
    let system = opened.authority;
    let launch = HostLaunchContext::from_view(&view, &opened.result, system);
    enable_pascred(&opened.fd);
    let raw_fd = opened.fd.as_raw_fd();
    let _ = recv_packet(raw_fd, &system).expect("bind packet");
    send_bind_ack_for(raw_fd, &launch, false, Some(BindRejectReason::NotAvailable))
        .expect("rejected bind_ack");
    wait_channel_closed(&fixture, &channel_id);
    deliver_key(&fixture, 30, true);
    assert!(matches!(
        recv_packet_timeout(raw_fd, &system, Duration::from_millis(50)),
        Err(ChannelError::Closed) | Err(ChannelError::Io(_))
    ));
    drop(opened);

    // A Host-side disconnect closes the open channel.
    let fixture = host_ready_fixture();
    let (mut client, negotiated) = negotiated_client(&fixture);
    let seat = seat_ref(&fixture.handle);
    let view = read_view(&mut client, &seat);
    let (result, mut channel) = open_channel(&fixture, &mut client, &negotiated, &view, &seat);
    channel.close();
    wait_channel_closed(&fixture, &result.channel_id);
    deliver_key(&fixture, 31, true);
    assert!(matches!(channel.next_event(), Err(ChannelError::Closed)));
}

#[test]
fn published_keymap_and_reserved_set_update_view_and_close_old_channel() {
    let fixture = host_ready_fixture();
    let (mut client, negotiated) = negotiated_client(&fixture);
    let seat = seat_ref(&fixture.handle);
    let view = read_view(&mut client, &seat);
    let (first, mut channel) = open_channel(&fixture, &mut client, &negotiated, &view, &seat);
    deliver_key(&fixture, 30, true);
    let event = channel.next_event().expect("first event");
    assert_eq!(event.sequence, 1);
    assert_eq!(event.channel_id, first.channel_id);

    fixture
        .handle
        .seat_control()
        .publish_reserved_set(1, 2, vec![vec![33, 32, 33], vec![31], vec![31]])
        .expect("publish reserved set");
    wait_channel_closed(&fixture, &first.channel_id);
    assert!(matches!(
        channel.next_event_timeout(Duration::from_millis(50)),
        Err(ChannelError::Closed) | Err(ChannelError::Io(_))
    ));
    deliver_key(&fixture, 30, false);
    assert!(matches!(
        channel.next_event_timeout(Duration::from_millis(50)),
        Err(ChannelError::Closed) | Err(ChannelError::Io(_))
    ));

    let updated = read_view(&mut client, &seat);
    assert_eq!(updated.revision, view.revision + 1);
    assert_eq!(
        updated.reserved_set_generation,
        Ref::opaque(KIND_RESERVED_SET_GENERATION, 1, 2)
    );
    assert_eq!(
        updated.combinations,
        vec![
            KeyCombination { keycodes: vec![31] },
            KeyCombination {
                keycodes: vec![32, 33]
            }
        ]
    );
    // Opening with the stale revision is refused.
    let stale_id = client.reserve_request_id().expect("reserve");
    let stale_meta = Meta {
        request_id: stale_id,
        authority_generation: negotiated.authority_generation,
        context: updated.context.clone(),
        expected_revision: view.revision,
    };
    assert_eq!(
        refused(client.open_host_input_channel(&stale_meta, &seat)),
        Cr2ErrorCode::StaleRevision
    );
    // A fresh open gets a new channel ID and starts again from sequence 1.
    let (second, mut second_channel) =
        open_channel(&fixture, &mut client, &negotiated, &updated, &seat);
    assert_ne!(second.channel_id, first.channel_id);
    assert_eq!(
        second.reserved_set_generation,
        Ref::opaque(KIND_RESERVED_SET_GENERATION, 1, 2)
    );
    deliver_key(&fixture, 31, true);
    let event = second_channel.next_event().expect("sequence restarts at 1");
    assert_eq!(event.sequence, 1);
    assert_eq!(
        event.reserved_set_generation,
        second.reserved_set_generation
    );
    second_channel.close();

    // Publishing a new keymap version closes the channel and bumps revision.
    fixture
        .handle
        .seat_control()
        .publish_keymap_version(1, 2)
        .expect("publish keymap");
    wait_channel_closed(&fixture, &second.channel_id);
    let keymap_view = read_view(&mut client, &seat);
    assert_eq!(keymap_view.revision, updated.revision + 1);
    assert_eq!(
        keymap_view.keymap_version,
        Ref::opaque(KIND_KEYMAP_VERSION, 1, 2)
    );
    let (third, mut third_channel) =
        open_channel(&fixture, &mut client, &negotiated, &keymap_view, &seat);
    assert_ne!(third.channel_id, second.channel_id);
    deliver_key(&fixture, 31, false);
    let event = third_channel.next_event().expect("third channel event");
    assert_eq!(event.sequence, 1);
    assert_eq!(event.keymap_version, third.keymap_version);
    third_channel.close();
}

#[test]
fn route_generation_change_closes_old_channel_and_waits_for_new_bind_ack() {
    let fixture = host_ready_fixture();
    let (mut client, negotiated) = negotiated_client(&fixture);
    let seat = seat_ref(&fixture.handle);
    let view = read_view(&mut client, &seat);
    let (first, mut channel) = open_channel(&fixture, &mut client, &negotiated, &view, &seat);
    deliver_key(&fixture, 30, true);
    let event = channel.next_event().expect("first event");
    assert_eq!(event.sequence, 1);
    assert_eq!(event.input_route_generation, view.input_route_generation);

    // Sealing the domain route bumps the generation; the old channel closes
    // and no event for the old generation may be delivered.
    fixture
        .handle
        .engine()
        .lock()
        .expect("engine lock")
        .system_mut()
        .seal_domain_route(1);
    wait_channel_closed(&fixture, &first.channel_id);
    assert!(matches!(
        channel.next_event_timeout(Duration::from_millis(50)),
        Err(ChannelError::Closed) | Err(ChannelError::Io(_))
    ));

    // Reopen the ordinary route; the view carries the new generation and a
    // bumped revision.
    open_ordinary_route(&fixture.handle);
    let next_view = read_view(&mut client, &seat);
    assert_ne!(
        next_view.input_route_generation,
        view.input_route_generation
    );
    assert_eq!(
        next_view.input_route_generation,
        Ref::opaque(
            KIND_INPUT_ROUTE_GENERATION,
            1,
            u128::from(route_generation(&fixture.handle))
        )
    );
    assert!(next_view.revision > view.revision);

    let request_id = client.reserve_request_id().expect("reserve");
    let meta = Meta {
        request_id,
        authority_generation: negotiated.authority_generation,
        context: next_view.context.clone(),
        expected_revision: next_view.revision,
    };
    let opened = client
        .open_host_input_channel(&meta, &seat)
        .expect("open next-generation channel");
    let result = opened.result.clone();
    assert_ne!(result.channel_id, first.channel_id);
    let system = opened.authority;
    let launch = HostLaunchContext::from_view(&next_view, &result, system);
    enable_pascred(&opened.fd);
    let raw_fd = opened.fd.as_raw_fd();
    let ChannelPacket::Bind(bind) = recv_packet(raw_fd, &system).expect("bind") else {
        panic!("expected bind");
    };
    assert_eq!(
        bind.input_route_generation,
        next_view.input_route_generation
    );
    assert_eq!(bind.channel_id, result.channel_id);
    assert_eq!(bind.first_sequence, 1);

    // Ordinary input for the new generation stays closed until bind_ack.
    deliver_key(&fixture, 31, true);
    assert!(matches!(
        recv_packet_timeout(raw_fd, &system, Duration::from_millis(50)),
        Ok(None)
    ));

    send_bind_ack_for(raw_fd, &launch, true, None).expect("accepted bind_ack");
    wait_channel_open(&fixture, &result.channel_id);
    deliver_key(&fixture, 31, true);
    let ChannelPacket::KeyEvent(event) = recv_packet(raw_fd, &system).expect("event") else {
        panic!("expected key_event");
    };
    assert_eq!(event.sequence, 1);
    assert_eq!(event.channel_id, result.channel_id);
    assert_eq!(
        event.input_route_generation,
        next_view.input_route_generation
    );
    assert_eq!(event.keycode, 31);
}

#[test]
fn managed_keyboard_is_absent_from_producer_before_and_after_ack() {
    let mut fixture = fixture();
    grant_login(&mut fixture);
    start_domain_host(&mut fixture);
    apply_input_startup(&fixture.handle, InputStartup::Enabled, None).expect("input enabled");
    let credential = issue_credential(&mut fixture);
    let producer = Client::connect(ConnectOptions::new(
        fixture.handle.producer_path(),
        credential,
    ))
    .expect("producer connects");
    assert!(producer
        .negotiated_capabilities()
        .iter()
        .any(|capability| capability == "input.v1"));
    let producer_id = producer.producer().producer_id;
    fixture
        .handle
        .engine()
        .lock()
        .expect("engine lock")
        .system_mut()
        .reopen_normal_route(1, producer_id, 1);
    fixture
        .handle
        .device_input()
        .deliver(1, &DeviceEvent::Added { device_id: 77 });

    let (mut client, negotiated) = negotiated_client(&fixture);
    let seat = seat_ref(&fixture.handle);
    let view = read_view(&mut client, &seat);
    let request_id = client.reserve_request_id().expect("reserve request id");
    let meta = Meta {
        request_id,
        authority_generation: negotiated.authority_generation,
        context: view.context.clone(),
        expected_revision: view.revision,
    };
    let opened = client
        .open_host_input_channel(&meta, &seat)
        .expect("open host input channel");
    let result = opened.result.clone();
    let system = opened.authority;
    let launch = HostLaunchContext::from_view(&view, &result, system);

    // Before bind_ack, neither the legacy producer nor the private channel
    // may receive the ordinary key event.
    deliver_key(&fixture, 30, true);
    assert_no_producer_input(&producer, Duration::from_millis(120));
    assert!(!fixture
        .handle
        .seat_control()
        .is_channel_open(&result.channel_id));

    let mut channel = opened.accept(&launch).expect("accept private channel");
    wait_channel_open(&fixture, &result.channel_id);
    deliver_key(&fixture, 30, true);
    deliver_key(&fixture, 30, false);

    let press = channel
        .next_event_timeout(Duration::from_secs(1))
        .expect("press receive")
        .expect("press event");
    let release = channel
        .next_event_timeout(Duration::from_secs(1))
        .expect("release receive")
        .expect("release event");
    assert_eq!(
        (press.sequence, press.keycode, press.state.as_str()),
        (1, 30, "pressed")
    );
    assert_eq!(
        (release.sequence, release.keycode, release.state.as_str()),
        (2, 30, "released")
    );
    // After bind_ack the keyboard appears only on the private channel.
    assert_no_producer_input(&producer, Duration::from_millis(120));
}

#[test]
fn paused_host_receiver_backpressure_closes_channel_without_publish() {
    let fixture = host_ready_fixture();
    let (mut client, negotiated) = negotiated_client(&fixture);
    let seat = seat_ref(&fixture.handle);
    let view = read_view(&mut client, &seat);
    let (result, _paused_host_end) = open_channel(&fixture, &mut client, &negotiated, &view, &seat);
    let sink = fixture.handle.device_input();
    let control = fixture.handle.seat_control();
    let channel_id = result.channel_id.clone();

    let (deliver_tx, deliver_rx) = mpsc::channel();
    let deliver_control = control.clone();
    let deliver_channel = channel_id.clone();
    let deliver_thread = std::thread::spawn(move || {
        let mut delivered = 0u64;
        for index in 0..100_000u64 {
            let decision = sink.deliver(
                1,
                &DeviceEvent::Input {
                    device_id: 77,
                    kind: InputKind::Keyboard,
                    payload: Some(InputPayload::Key {
                        code: 30,
                        pressed: index % 2 == 0,
                    }),
                },
            );
            if !matches!(
                decision,
                Some(RouteDecision::Routed(RouteTarget::DomainProducer { .. }))
            ) {
                break;
            }
            delivered += 1;
            if !deliver_control.is_channel_open(&deliver_channel) {
                break;
            }
        }
        let closed = !deliver_control.is_channel_open(&deliver_channel);
        let _ = deliver_tx.send((delivered, closed));
    });
    let (delivered, closed) = deliver_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("send backpressure must close the channel without a generation publish");
    deliver_thread.join().expect("deliver thread");
    assert!(
        closed,
        "backpressure must close the channel, delivered {delivered} events"
    );
    assert_eq!(control.channel_count(), 0);
    let after = read_view(&mut client, &seat);
    assert_eq!(after.keymap_version, view.keymap_version);
    assert_eq!(after.revision, view.revision);
}

#[test]
fn paused_host_receiver_does_not_block_generation_publish() {
    let fixture = host_ready_fixture();
    let (mut client, negotiated) = negotiated_client(&fixture);
    let seat = seat_ref(&fixture.handle);
    let view = read_view(&mut client, &seat);
    let (result, _paused_host_end) = open_channel(&fixture, &mut client, &negotiated, &view, &seat);
    let sink = fixture.handle.device_input();
    let control = fixture.handle.seat_control();
    let channel_id = result.channel_id.clone();

    let (deliver_tx, deliver_rx) = mpsc::channel();
    let deliver_control = control.clone();
    let deliver_channel = channel_id.clone();
    let deliver_thread = std::thread::spawn(move || {
        let mut delivered = 0u64;
        for index in 0..100_000u64 {
            let decision = sink.deliver(
                1,
                &DeviceEvent::Input {
                    device_id: 77,
                    kind: InputKind::Keyboard,
                    payload: Some(InputPayload::Key {
                        code: 30,
                        pressed: index % 2 == 0,
                    }),
                },
            );
            if !matches!(
                decision,
                Some(RouteDecision::Routed(RouteTarget::DomainProducer { .. }))
            ) {
                break;
            }
            delivered += 1;
            if !deliver_control.is_channel_open(&deliver_channel) {
                break;
            }
        }
        let _ = deliver_tx.send(delivered);
    });
    std::thread::sleep(Duration::from_millis(100));

    let (publish_tx, publish_rx) = mpsc::channel();
    let publish_control = control.clone();
    let publish_thread = std::thread::spawn(move || {
        let result = publish_control.publish_keymap_version(1, 2);
        let _ = publish_tx.send(result);
    });
    publish_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("generation close must not block on a paused receiver")
        .expect("publish succeeds");
    publish_thread.join().expect("publish thread");
    deliver_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("input processing must stay bounded with a paused receiver");
    deliver_thread.join().expect("deliver thread");
    assert_eq!(control.channel_count(), 0);
    let after = read_view(&mut client, &seat);
    assert_eq!(after.keymap_version, Ref::opaque(KIND_KEYMAP_VERSION, 1, 2));
}

fn peer_open_channel(
    client: &mut HostControlClient,
    seat: &Ref,
) -> Result<(String, HostInputChannel), String> {
    let view = client
        .get_current_seat_control_view(seat)
        .map_err(|err| err.to_string())?;
    let negotiated = client
        .negotiated()
        .ok_or_else(|| "not negotiated".to_string())?;
    let request_id = client.reserve_request_id().map_err(|err| err.to_string())?;
    let meta = Meta {
        request_id,
        authority_generation: negotiated.authority_generation,
        context: view.context.clone(),
        expected_revision: view.revision,
    };
    let opened = client
        .open_host_input_channel(&meta, seat)
        .map_err(|err| err.to_string())?;
    let result = opened.result.clone();
    let system = opened.authority;
    let launch = HostLaunchContext::from_view(&view, &result, system);
    let channel = opened.accept(&launch).map_err(|err| err.to_string())?;
    Ok((result.channel_id, channel))
}

fn peer_print(line: &str) {
    println!("{line}");
    let _ = std::io::stdout().flush();
}

/// Child process entry point that behaves as one supervised Domain Host over
/// the real C-R2 user endpoint and private keyboard channel.
#[test]
fn host_channel_peer_entry() {
    let Ok(endpoint) = std::env::var("SEATLOOM_HOST_CHANNEL_ENDPOINT") else {
        return;
    };
    let label = std::env::var("SEATLOOM_HOST_CHANNEL_LABEL").unwrap_or_default();
    let seat_text = std::env::var("SEATLOOM_HOST_CHANNEL_SEAT").expect("seat ref env");
    let seat: Ref = serde_json::from_str(&seat_text).expect("seat ref json");
    let mut first = String::new();
    if std::io::stdin().lock().read_line(&mut first).is_err() || first.trim() != "start" {
        return;
    }
    let mut client = match HostControlClient::connect(Path::new(&endpoint)) {
        Ok(client) => client,
        Err(err) => {
            peer_print(&format!("@ERROR@ {label} connect: {err}"));
            return;
        }
    };
    if let Err(err) = client.negotiate(CONTROL_MAJOR) {
        peer_print(&format!("@ERROR@ {label} negotiate: {err}"));
        return;
    }
    let mut channel = match peer_open_channel(&mut client, &seat) {
        Ok((channel_id, channel)) => {
            peer_print(&format!("@OPEN@ {channel_id}"));
            Some((channel_id, channel))
        }
        Err(err) => {
            peer_print(&format!("@ERROR@ {label} open: {err}"));
            return;
        }
    };
    let (command_tx, command_rx) = mpsc::channel::<String>();
    std::thread::spawn(move || {
        for line in std::io::stdin().lock().lines() {
            let Ok(line) = line else {
                break;
            };
            if command_tx.send(line).is_err() {
                break;
            }
        }
    });
    loop {
        if let Some((channel_id, host_channel)) = channel.as_mut() {
            match host_channel.next_event_timeout(Duration::from_millis(20)) {
                Ok(Some(event)) => {
                    peer_print(&format!(
                        "@EVENT@ {}",
                        serde_json::to_string(&event).expect("key event json")
                    ));
                }
                Ok(None) => {}
                Err(_) => {
                    let closed = channel_id.clone();
                    peer_print(&format!("@CLOSED@ {closed}"));
                    channel = None;
                }
            }
        }
        let mut reopen = false;
        let mut quit = false;
        loop {
            match command_rx.try_recv() {
                Ok(command) => match command.trim() {
                    "reopen" => reopen = true,
                    "quit" => quit = true,
                    _ => {}
                },
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    quit = true;
                    break;
                }
            }
        }
        if quit {
            break;
        }
        if reopen {
            if let Some((_, mut old)) = channel.take() {
                old.close();
            }
            match peer_open_channel(&mut client, &seat) {
                Ok((channel_id, host_channel)) => {
                    peer_print(&format!("@OPEN@ {channel_id}"));
                    channel = Some((channel_id, host_channel));
                }
                Err(err) => peer_print(&format!("@ERROR@ reopen: {err}")),
            }
        }
        if channel.is_none() {
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

enum PeerMessage {
    Open(String),
    Closed(String),
    Key(Box<KeyEventPacket>),
    Error(String),
}

struct HostPeer {
    child: Child,
    stdin: ChildStdin,
    messages: mpsc::Receiver<PeerMessage>,
}

impl HostPeer {
    fn spawn(endpoint: &Path, seat: &Ref, label: &str) -> Self {
        let exe = std::env::current_exe().expect("test executable");
        let mut child = Command::new(exe)
            .args(["--exact", "host_channel_peer_entry", "--nocapture"])
            .env("SEATLOOM_HOST_CHANNEL_ENDPOINT", endpoint)
            .env("SEATLOOM_HOST_CHANNEL_LABEL", label)
            .env(
                "SEATLOOM_HOST_CHANNEL_SEAT",
                serde_json::to_string(seat).expect("seat ref serialize"),
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn host peer");
        let stdin = child.stdin.take().expect("peer stdin");
        let stdout = BufReader::new(child.stdout.take().expect("peer stdout"));
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            for line in stdout.lines() {
                let Ok(line) = line else {
                    break;
                };
                if let Some(rest) = line.strip_prefix("@OPEN@ ") {
                    let _ = tx.send(PeerMessage::Open(rest.trim().to_string()));
                } else if let Some(rest) = line.strip_prefix("@CLOSED@ ") {
                    let _ = tx.send(PeerMessage::Closed(rest.trim().to_string()));
                } else if let Some(rest) = line.strip_prefix("@EVENT@ ") {
                    let event: KeyEventPacket =
                        serde_json::from_str(rest.trim()).expect("key event json");
                    let _ = tx.send(PeerMessage::Key(Box::new(event)));
                } else if let Some(rest) = line.strip_prefix("@ERROR@ ") {
                    let _ = tx.send(PeerMessage::Error(rest.trim().to_string()));
                }
            }
        });
        Self {
            child,
            stdin,
            messages: rx,
        }
    }

    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn send(&mut self, command: &str) {
        writeln!(self.stdin, "{command}").expect("write peer command");
        self.stdin.flush().expect("flush peer command");
    }

    fn wait_open(&mut self) -> String {
        match self.messages.recv_timeout(Duration::from_secs(5)) {
            Ok(PeerMessage::Open(channel_id)) => channel_id,
            Ok(PeerMessage::Error(error)) => panic!("host peer error: {error}"),
            Ok(other) => panic!("unexpected peer message before open: {other:?}"),
            Err(error) => panic!("timed out waiting for peer open: {error:?}"),
        }
    }

    fn wait_closed(&mut self, expected: &str) {
        match self.messages.recv_timeout(Duration::from_secs(5)) {
            Ok(PeerMessage::Closed(channel_id)) => assert_eq!(channel_id, expected),
            Ok(PeerMessage::Key(event)) => {
                panic!("key event delivered after channel closure: {event:?}")
            }
            Ok(other) => panic!("unexpected peer message before close: {other:?}"),
            Err(error) => panic!("timed out waiting for peer close: {error:?}"),
        }
    }

    fn expect_key(&mut self) -> KeyEventPacket {
        match self.messages.recv_timeout(Duration::from_secs(5)) {
            Ok(PeerMessage::Key(event)) => *event,
            Ok(other) => panic!("unexpected peer message before key: {other:?}"),
            Err(error) => panic!("timed out waiting for peer key: {error:?}"),
        }
    }

    fn assert_silent(&mut self, wait: Duration) {
        let deadline = Instant::now() + wait;
        while Instant::now() < deadline {
            let remaining = deadline.saturating_duration_since(Instant::now());
            match self
                .messages
                .recv_timeout(remaining.min(Duration::from_millis(20)))
            {
                Ok(message) => panic!("peer received unexpected message: {message:?}"),
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => panic!("peer exited"),
            }
        }
    }
}

impl Drop for HostPeer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl std::fmt::Debug for PeerMessage {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PeerMessage::Open(id) => write!(formatter, "Open({id})"),
            PeerMessage::Closed(id) => write!(formatter, "Closed({id})"),
            PeerMessage::Key(event) => write!(formatter, "Key({event:?})"),
            PeerMessage::Error(error) => write!(formatter, "Error({error})"),
        }
    }
}

#[test]
fn two_host_channels_across_seats_stay_isolated_and_drop_late_release() {
    let mut fixture_a = fixture_for_seat(1);
    let mut fixture_b = fixture_for_seat(2);
    let seat_a = seat_ref(&fixture_a.handle);
    let seat_b = seat_ref(&fixture_b.handle);
    let mut host_a = HostPeer::spawn(&fixture_a.handle.user_control_path(), &seat_a, "A");
    let mut host_b = HostPeer::spawn(&fixture_b.handle.user_control_path(), &seat_b, "B");
    grant_login_for(&mut fixture_a, 1, 1);
    grant_login_for(&mut fixture_b, 2, 2);
    start_domain_host_process(&mut fixture_a, 1, host_a.pid());
    start_domain_host_process(&mut fixture_b, 2, host_b.pid());
    reopen_route_for(&fixture_a.handle, 1);
    reopen_route_for(&fixture_b.handle, 2);
    fixture_a
        .handle
        .device_input()
        .deliver(1, &DeviceEvent::Added { device_id: 77 });
    fixture_b
        .handle
        .device_input()
        .deliver(2, &DeviceEvent::Added { device_id: 77 });
    host_a.send("start");
    host_b.send("start");
    let channel_a = host_a.wait_open();
    wait_channel_open(&fixture_a, &channel_a);
    let channel_b = host_b.wait_open();
    wait_channel_open(&fixture_b, &channel_b);
    assert_ne!(channel_a, channel_b);

    // A's focused target receives A's ordinary key; B's channel gets nothing.
    let target = deliver_key_target(&fixture_a, 30, true);
    match target {
        RouteTarget::DomainProducer { domain, .. } => assert_eq!(domain, 1),
        other => panic!("expected domain 1 route, got {other:?}"),
    }
    let press = host_a.expect_key();
    assert_eq!(
        (press.sequence, press.keycode, press.state.as_str()),
        (1, 30, "pressed")
    );
    assert_eq!(press.channel_id, channel_a);
    host_b.assert_silent(Duration::from_millis(120));

    // Change A's route generation, then deliver the late release. A's old
    // channel closes and the release is dropped; B's channel is untouched.
    {
        let engine_handle = fixture_a.handle.engine();
        let mut engine = engine_handle.lock().expect("engine lock");
        engine.system_mut().seal_domain_route(1);
        engine.system_mut().reopen_normal_route(1, 7, 1);
    }
    let target = deliver_key_target(&fixture_a, 30, false);
    match target {
        RouteTarget::DomainProducer { domain, .. } => assert_eq!(domain, 1),
        other => panic!("expected domain 1 route, got {other:?}"),
    }
    host_a.wait_closed(&channel_a);

    // Reopen A: new channel id, fresh handshake, no replay of the release.
    host_a.send("reopen");
    let new_channel_a = host_a.wait_open();
    wait_channel_open(&fixture_a, &new_channel_a);
    assert_ne!(new_channel_a, channel_a);
    host_a.assert_silent(Duration::from_millis(150));

    // B remained open throughout A's generation change and receives only B.
    let target_b = deliver_key_target(&fixture_b, 31, true);
    match target_b {
        RouteTarget::DomainProducer { domain, .. } => assert_eq!(domain, 2),
        other => panic!("expected domain 2 route, got {other:?}"),
    }
    let press_b = host_b.expect_key();
    assert_eq!(
        (press_b.sequence, press_b.keycode, press_b.state.as_str()),
        (1, 31, "pressed")
    );
    assert_eq!(press_b.channel_id, channel_b);

    // A's new channel starts at sequence 1 and B never sees A's new event.
    deliver_key_target(&fixture_a, 32, true);
    let new_press_a = host_a.expect_key();
    assert_eq!(
        (
            new_press_a.sequence,
            new_press_a.keycode,
            new_press_a.state.as_str()
        ),
        (1, 32, "pressed")
    );
    assert_eq!(new_press_a.channel_id, new_channel_a);
    host_b.assert_silent(Duration::from_millis(120));
}
