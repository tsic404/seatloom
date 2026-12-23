use std::fs;
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{self, Child, Command, ExitStatus};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use nix::sys::signal::{kill, Signal};
use nix::unistd::{getuid, Pid};
use seatloom_core::{OutputConfig, SeatConfig, FOURCC_XR24};
use seatloom_domain_host::LaunchId;
use seatloom_domain_host::{
    layout_generation_token, read_x11_query_extension_reply, read_x11_setup_reply,
    read_xauthority_cookie, restricted_xauthority_path, x11_query_extension_request,
    x11_setup_request, x11_socket_path, BridgeState, BridgeStatus, EndpointState, EndpointView,
    HostGeneration, HostScope, HostStart, LaunchPhase, LaunchRequest, LaunchView, PreparedLaunch,
    PresentationCommit, ProcessIdentity, Protocol, RendererLoss, SessionBinding, SessionRole,
    SupervisorBinding, X11SetupReply,
};
use seatloom_protocol::{BufferDescriptor, PlaneDesc, Rect, SubmitBuffer};
use seatloom_sdk::{Client, ConnectOptions, EventKind};
use seatloomd::control::{read_response, write_request, ControlRequest, ControlResponse};
use seatloomd::domain::SUPERVISOR_GENERATION;
use seatloomd::proc::{process_group, process_start_time};
use seatloomd::{start, DaemonConfig, DaemonHandle};
use tempfile::TempDir;

static NEXT: AtomicU64 = AtomicU64::new(0);
static MANAGED_SEQ: AtomicU64 = AtomicU64::new(0);

struct Fixture {
    dir: TempDir,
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
        trusted_supervisor: Some(SupervisorBinding {
            pid: process::id(),
            start_time: process_start_time(process::id()).expect("supervisor start"),
            uid: getuid().as_raw(),
        }),
    })
    .expect("daemon starts");
    Fixture { dir, handle }
}

fn managed_fixture() -> Fixture {
    let sequence = MANAGED_SEQ.fetch_add(1, Ordering::SeqCst);
    let dir = tempfile::tempdir().expect("temp dir");
    let display_min = 35_000 + (sequence as u32) * 50;
    let seat = SeatConfig {
        seat_id: 1,
        outputs: vec![OutputConfig::standard("primary", 320, 240)],
    };
    let handle = seatloomd::server::start_with_domain_host_launch(
        DaemonConfig {
            producer_socket: dir.path().join("producer.sock"),
            control_socket: dir.path().join("control.sock"),
            seat,
            authority_uid: getuid().as_raw(),
            trusted_supervisor: Some(SupervisorBinding {
                pid: process::id(),
                start_time: process_start_time(process::id()).expect("supervisor start"),
                uid: getuid().as_raw(),
            }),
        },
        seatloomd::domain_supervision::DomainHostLaunch {
            executable: PathBuf::from(env!("CARGO_BIN_EXE_seatloom-domain-host")),
            display_min,
            display_max: display_min + 20,
            attach_timeout: Duration::from_secs(5),
            stop_timeout: Duration::from_secs(3),
        },
    )
    .expect("daemon starts");
    Fixture { dir, handle }
}

fn wait_ready_for(
    session: &mut UnixStream,
    login_instance: u64,
    domain: u64,
    session_instance: u64,
    exclude: Option<HostGeneration>,
) -> EndpointView {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let ControlResponse::Endpoints { json } = control_call(
            session,
            ControlRequest::GetEndpoints {
                session_instance,
                login_instance,
                login_generation: 1,
                domain,
            },
        ) {
            let view: EndpointView = serde_json::from_str(&json).expect("endpoints view");
            if view
                .endpoints
                .iter()
                .all(|endpoint| endpoint.state == EndpointState::Ready)
                && exclude.is_none_or(|generation| view.host_generation != generation)
            {
                return view;
            }
        }
        assert!(
            Instant::now() < deadline,
            "domain {domain} did not publish ready endpoints"
        );
        thread::sleep(Duration::from_millis(20));
    }
}

fn control_call(stream: &mut UnixStream, request: ControlRequest) -> ControlResponse {
    write_request(stream, &request).expect("write request");
    read_response(stream)
        .expect("read response")
        .expect("response")
}

fn json<T: serde::de::DeserializeOwned>(response: ControlResponse) -> T {
    let (ControlResponse::Host { json }
    | ControlResponse::Endpoints { json }
    | ControlResponse::Launch { json }) = response
    else {
        panic!("expected json response, got {response:?}");
    };
    serde_json::from_str(&json).expect("parse response")
}

fn err_code(response: ControlResponse) -> String {
    match response {
        ControlResponse::Err { error } => error,
        other => panic!("expected error, got {other:?}"),
    }
}

fn endpoints_call(stream: &mut UnixStream, domain: u64) -> ControlResponse {
    endpoints_call_for(stream, 1, 7, domain)
}

fn endpoints_call_for(
    stream: &mut UnixStream,
    login_instance: u64,
    session_instance: u64,
    domain: u64,
) -> ControlResponse {
    control_call(
        stream,
        ControlRequest::GetEndpoints {
            session_instance,
            login_instance,
            login_generation: 1,
            domain,
        },
    )
}

fn unique_domain_and_display() -> (u64, u32) {
    let sequence = NEXT.fetch_add(1, Ordering::SeqCst);
    let base = u64::from(process::id() % 20_000);
    let domain = 10_000 + base * 2 + sequence;
    let mut display = 10_000 + (base * 2 + sequence) % 50_000;
    while Path::new("/tmp/.X11-unix")
        .join(format!("X{display}"))
        .exists()
    {
        display += 1;
        if display > 65_535 {
            display = 10_000;
        }
    }
    (domain, display as u32)
}

struct RunningHost {
    supervisor: UnixStream,
    session: UnixStream,
    child: Child,
    domain: u64,
    login_instance: u64,
    session_instance: u64,
    host_generation: HostGeneration,
    protocol_epoch: u64,
    display_number: u32,
    wayland_socket: std::path::PathBuf,
    x11_socket: std::path::PathBuf,
    xauthority_path: String,
    scope: HostScope,
    cookie: Vec<u8>,
}

impl Drop for RunningHost {
    fn drop(&mut self) {
        if let Ok(None) = self.child.try_wait() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn start_running_host(fixture: &Fixture, domain: u64, display_number: u32) -> RunningHost {
    start_running_host_for_login(fixture, domain, display_number, 1, 7)
}

fn start_running_host_for_login(
    fixture: &Fixture,
    domain: u64,
    display_number: u32,
    login_instance: u64,
    session_instance: u64,
) -> RunningHost {
    let runtime = fixture.dir.path().join(format!("runtime-{domain}"));
    fs::create_dir_all(&runtime).expect("runtime dir");
    let wayland_socket = runtime.join("wayland-0");
    let cookie_file = runtime.join("cookie");
    let cookie = b"fedcba9876543210fedcba9876543210".to_vec();
    fs::write(&cookie_file, &cookie).expect("cookie");
    let child = spawn_host_process(
        domain,
        fixture.handle.host_control_path().as_path(),
        &wayland_socket,
        &cookie_file,
        display_number,
    );

    let mut supervisor =
        UnixStream::connect(fixture.handle.control_path()).expect("supervisor connect");
    assert!(matches!(
        control_call(
            &mut supervisor,
            ControlRequest::BindSupervisor {
                generation: SUPERVISOR_GENERATION,
            },
        ),
        ControlResponse::Ok { .. }
    ));
    assert!(matches!(
        control_call(
            &mut supervisor,
            ControlRequest::GrantLogin {
                login_instance,
                login_generation: 1,
                domain,
                seat: 1,
                uid: getuid().as_raw(),
                authorized_outputs: None,
            },
        ),
        ControlResponse::Ok { .. }
    ));
    let session =
        UnixStream::connect(fixture.handle.session_control_path()).expect("session connect");
    let session_pid = process::id();
    let session_group = process_group(session_pid).expect("session group");
    assert!(matches!(
        control_call(
            &mut supervisor,
            ControlRequest::BindSessionRole {
                binding: SessionBinding {
                    session_instance,
                    login_instance,
                    login_generation: 1,
                    domain,
                    uid: getuid().as_raw(),
                    role: SessionRole::SessionLauncher,
                    supervisor_instance: session_group,
                    pid: session_pid,
                    start_time: process_start_time(session_pid).expect("session start"),
                },
            },
        ),
        ControlResponse::Ok { .. }
    ));
    let child_pid = child.id();
    let child_start = process_start_time(child_pid).expect("child start");
    let child_group = process_group(child_pid).expect("child group");
    let start: HostStart = json(control_call(
        &mut supervisor,
        ControlRequest::StartDomainHost {
            domain,
            process_pid: child_pid,
            process_start_time: child_start,
            process_uid: getuid().as_raw(),
            supervised_instance: child_group,
        },
    ));
    let scope = HostScope {
        login_instance,
        login_generation: 1,
        domain,
        seat: 1,
        uid: getuid().as_raw(),
    };
    RunningHost {
        supervisor,
        session,
        child,
        domain,
        login_instance,
        session_instance,
        host_generation: start.host_generation,
        protocol_epoch: start.protocol_epoch,
        display_number,
        wayland_socket,
        x11_socket: x11_socket_path(Path::new("/tmp/.X11-unix"), display_number),
        xauthority_path: restricted_xauthority_path(&scope),
        scope,
        cookie,
    }
}

fn spawn_host_process(
    domain: u64,
    host_control_socket: &Path,
    wayland_socket: &Path,
    cookie_file: &Path,
    display_number: u32,
) -> Child {
    Command::new(env!("CARGO_BIN_EXE_seatloom-domain-host"))
        .arg("--domain")
        .arg(domain.to_string())
        .arg("--host-control-socket")
        .arg(host_control_socket)
        .arg("--wayland-socket")
        .arg(wayland_socket)
        .arg("--x11-display")
        .arg(format!(":{display_number}"))
        .arg("--cookie-file")
        .arg(cookie_file)
        .arg("--x07")
        .arg("--attach-timeout-ms")
        .arg("5000")
        .spawn()
        .expect("spawn host binary")
}

/// Spawn a separate real application process whose kernel identity is
/// confirmed as a launch, let it complete both real protocol handshakes, and
/// return it. In `hold` mode the child keeps the protocol connections open and
/// exits with code 42 once both observe a real EOF.
struct HostPeerTarget<'a> {
    supervisor: &'a mut UnixStream,
    session: &'a mut UnixStream,
    domain: u64,
    login_instance: u64,
    session_instance: u64,
    host_generation: HostGeneration,
    wayland_socket: PathBuf,
    display_number: u32,
    cookie: Vec<u8>,
}

impl<'a> HostPeerTarget<'a> {
    fn from_running_host(host: &'a mut RunningHost) -> Self {
        let domain = host.domain;
        let login_instance = host.login_instance;
        let session_instance = host.session_instance;
        let host_generation = host.host_generation;
        let wayland_socket = host.wayland_socket.clone();
        let display_number = host.display_number;
        let cookie = host.cookie.clone();
        HostPeerTarget {
            supervisor: &mut host.supervisor,
            session: &mut host.session,
            domain,
            login_instance,
            session_instance,
            host_generation,
            wayland_socket,
            display_number,
            cookie,
        }
    }
}

fn spawn_confirmed_app_peer(
    host: &mut RunningHost,
    view: &EndpointView,
    mode: &str,
) -> (Child, LaunchId, ProcessIdentity) {
    let mut target = HostPeerTarget::from_running_host(host);
    spawn_confirmed_app_peer_in(&mut target, view, mode)
}

fn spawn_confirmed_app_peer_in(
    target: &mut HostPeerTarget<'_>,
    view: &EndpointView,
    mode: &str,
) -> (Child, LaunchId, ProcessIdentity) {
    let dir = target
        .wayland_socket
        .parent()
        .expect("runtime dir")
        .to_path_buf();
    let gate = dir.join(format!("app-peer-gate-{mode}"));
    let ready = dir.join(format!("app-peer-ready-{mode}"));
    let continue_path = dir.join(format!("app-peer-continue-{mode}"));
    let continued = dir.join(format!("app-peer-continued-{mode}"));
    let _ = fs::remove_file(&gate);
    let _ = fs::remove_file(&ready);
    let _ = fs::remove_file(&continue_path);
    let _ = fs::remove_file(&continued);
    let cookie_hex: String = target
        .cookie
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let child = Command::new(std::env::current_exe().expect("test executable"))
        .args(["--exact", "protocol_app_peer_entry", "--nocapture"])
        .env("SEATLOOM_APP_PEER_MODE", mode)
        .env("SEATLOOM_APP_PEER_GATE", &gate)
        .env("SEATLOOM_APP_PEER_READY", &ready)
        .env("SEATLOOM_APP_PEER_CONTINUE", &continue_path)
        .env("SEATLOOM_APP_PEER_CONTINUED", &continued)
        .env(
            "SEATLOOM_APP_PEER_RESULT",
            dir.join(format!("app-peer-result-{mode}")),
        )
        .env("SEATLOOM_APP_PEER_WAYLAND", &target.wayland_socket)
        .env(
            "SEATLOOM_APP_PEER_DISPLAY",
            target.display_number.to_string(),
        )
        .env("SEATLOOM_APP_PEER_COOKIE", cookie_hex)
        .spawn()
        .expect("spawn app peer");
    let launch_id = LaunchId::random();
    let prepared: PreparedLaunch = json(control_call(
        target.session,
        ControlRequest::PrepareLaunch {
            session_instance: target.session_instance,
            request: LaunchRequest {
                login_instance: target.login_instance,
                login_generation: 1,
                domain: target.domain,
                launch_id,
                host_generation: target.host_generation,
                authority_generation: view.authority_generation,
                revision: view.revision,
                endpoint: None,
            },
        },
    ));
    let pid = child.id();
    let identity = ProcessIdentity {
        pid,
        start_time: process_start_time(pid).expect("launch start"),
        uid: getuid().as_raw(),
        supervised_instance: process_group(pid).expect("launch group"),
    };
    let response = control_call(
        target.supervisor,
        ControlRequest::ConfirmLaunch {
            slot: prepared.launch_slot,
            process_pid: identity.pid,
            process_start_time: identity.start_time,
            process_uid: identity.uid,
            supervised_instance: identity.supervised_instance,
        },
    );
    assert!(
        matches!(response, ControlResponse::Ok { .. }),
        "confirm launch failed: {response:?}"
    );
    fs::write(&gate, b"go").expect("open gate");
    let deadline = Instant::now() + Duration::from_secs(10);
    while !ready.exists() {
        assert!(
            Instant::now() < deadline,
            "confirmed application peer did not finish protocol handshakes"
        );
        thread::sleep(Duration::from_millis(10));
    }
    (child, launch_id, identity)
}

fn expect_app_peer_eof(mut child: Child) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(status) = child.try_wait().expect("try wait app peer") {
            assert_eq!(
                status.code(),
                Some(42),
                "application peer must observe real EOF on both protocols: {status}"
            );
            return;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("application peer did not observe protocol EOF");
        }
        thread::sleep(Duration::from_millis(20));
    }
}

/// Child entry point: connects as the confirmed application peer. Without
/// the env gate it is a no-op so the parent test run stays a single test.
#[test]
fn protocol_app_peer_entry() {
    let Ok(mode) = std::env::var("SEATLOOM_APP_PEER_MODE") else {
        return;
    };
    let gate = PathBuf::from(std::env::var("SEATLOOM_APP_PEER_GATE").expect("gate"));
    let deadline = Instant::now() + Duration::from_secs(10);
    while !gate.exists() {
        assert!(Instant::now() < deadline, "app peer gate timeout");
        thread::sleep(Duration::from_millis(5));
    }
    let wayland_socket =
        PathBuf::from(std::env::var("SEATLOOM_APP_PEER_WAYLAND").expect("wayland socket env"));
    let display: u32 = std::env::var("SEATLOOM_APP_PEER_DISPLAY")
        .expect("display env")
        .parse()
        .expect("display number");
    let cookie_hex = std::env::var("SEATLOOM_APP_PEER_COOKIE").expect("cookie env");
    let cookie: Vec<u8> = (0..cookie_hex.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&cookie_hex[index..index + 2], 16).expect("cookie byte"))
        .collect();
    let mut wayland = exercise_wayland(&wayland_socket).expect("real Wayland handshake");
    let wayland_commits = exercise_wayland_multi_frame(&mut wayland);
    let mut x11 = exercise_x11(display, &cookie).expect("authenticated X11 client");
    let refusal = assert_x11_setup_refused(display, &[0u8; 32]);
    let wayland_result = match &wayland_commits {
        Ok(()) => "wayland-commits: 2".to_string(),
        Err(error) => format!("wayland-commits-error: {error}"),
    };
    let x11_result = match &refusal {
        Ok(()) => "x11-bad-cookie: refused".to_string(),
        Err(error) => format!("x11-bad-cookie-error: {error}"),
    };
    fs::write(
        std::env::var("SEATLOOM_APP_PEER_RESULT").expect("result env"),
        format!("{wayland_result}; {x11_result}"),
    )
    .expect("write result");
    wayland_commits.expect("confirmed peer must commit two real Wayland frames");
    refusal.expect("confirmed peer must read an explicit X11 SetupFailed reply");
    fs::write(
        std::env::var("SEATLOOM_APP_PEER_READY").expect("ready env"),
        b"ready",
    )
    .expect("write ready");
    if mode == "interactive" {
        let continue_path =
            PathBuf::from(std::env::var("SEATLOOM_APP_PEER_CONTINUE").expect("continue env"));
        let deadline = Instant::now() + Duration::from_secs(20);
        while !continue_path.exists() {
            assert!(Instant::now() < deadline, "app peer continue timeout");
            thread::sleep(Duration::from_millis(5));
        }
        let result = exercise_wayland_continue(&mut wayland);
        fs::write(
            std::env::var("SEATLOOM_APP_PEER_CONTINUED").expect("continued env"),
            match &result {
                Ok(()) => "ok".to_string(),
                Err(error) => format!("error: {error}"),
            },
        )
        .expect("write continued");
        result.expect("continued same-window and second-window frames");
    }
    if mode == "hold" || mode == "interactive" {
        wayland
            .set_read_timeout(Some(Duration::from_secs(8)))
            .expect("timeout");
        x11.set_read_timeout(Some(Duration::from_secs(8)))
            .expect("timeout");
        let mut byte = [0u8; 1];
        let wayland_eof = matches!(wayland.read(&mut byte), Ok(0));
        let x11_eof = matches!(x11.read(&mut byte), Ok(0));
        assert!(wayland_eof, "Wayland peer must observe EOF");
        assert!(x11_eof, "X11 peer must observe EOF");
        process::exit(42);
    }
    thread::sleep(Duration::from_millis(800));
}

fn wait_ready(host: &mut RunningHost) -> EndpointView {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let ControlResponse::Endpoints { json } = endpoints_call_for(
            &mut host.session,
            host.login_instance,
            host.session_instance,
            host.domain,
        ) {
            let view: EndpointView = serde_json::from_str(&json).expect("view");
            if view
                .endpoints
                .iter()
                .all(|endpoint| endpoint.state == EndpointState::Ready)
            {
                return view;
            }
        }
        if let Some(status) = host.child.try_wait().expect("try wait") {
            panic!("host exited before publishing endpoints: {status}");
        }
        assert!(
            Instant::now() < deadline,
            "host binary did not publish ready endpoints"
        );
        thread::sleep(Duration::from_millis(20));
    }
}

fn wait_exit(child: &mut Child, timeout: Duration) -> ExitStatus {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait().expect("try wait") {
            return status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("host binary did not exit");
        }
        thread::sleep(Duration::from_millis(20));
    }
}

fn issue_domain_credential(stream: &mut UnixStream, domain: u64) -> Vec<u8> {
    issue_domain_credential_for(stream, 1, domain)
}

fn issue_domain_credential_for(
    stream: &mut UnixStream,
    login_instance: u64,
    domain: u64,
) -> Vec<u8> {
    let pid = process::id();
    match control_call(
        stream,
        ControlRequest::IssueCredential {
            login_instance,
            login_generation: 1,
            process_pid: pid,
            process_start_time: process_start_time(pid).expect("start time"),
            role: 1,
            purpose: 1,
            domain,
            seat: 1,
        },
    ) {
        ControlResponse::Ok { credential } => credential.expect("credential"),
        ControlResponse::Err { error } => panic!("issue failed: {error}"),
        other => panic!("unexpected response: {other:?}"),
    }
}

/// Host-verified window identity carried by a managed frame.
struct ManagedFrameIdentity {
    host_generation: HostGeneration,
    launch_id: LaunchId,
    window: u64,
    view: u64,
    host_hit_revision: u64,
}

fn present_first_frame(fixture: &Fixture, credential: Vec<u8>) -> Client {
    present_frame(fixture, credential, 320, 240, 1, None)
}

fn present_frame_with_identity(
    fixture: &Fixture,
    credential: Vec<u8>,
    width: u32,
    height: u32,
    content_revision: u64,
    identity: ManagedFrameIdentity,
) -> Client {
    present_frame(
        fixture,
        credential,
        width,
        height,
        content_revision,
        Some(identity),
    )
}

/// Drive one launch through real presentation and the current input gate,
/// deriving the frame identity from the window fact the real host binary
/// reported for its confirmed protocol peer.
fn present_and_interact_from_host_fact(
    fixture: &Fixture,
    host: &mut RunningHost,
    view: &EndpointView,
    launch_id: LaunchId,
    peer_identity: ProcessIdentity,
) -> LaunchView {
    let mut target = HostPeerTarget::from_running_host(host);
    present_and_interact_in(fixture, &mut target, view, launch_id, peer_identity)
}

fn present_and_interact_in(
    fixture: &Fixture,
    target: &mut HostPeerTarget<'_>,
    view: &EndpointView,
    launch_id: LaunchId,
    peer_identity: ProcessIdentity,
) -> LaunchView {
    let wayland = view
        .endpoints
        .iter()
        .find(|endpoint| endpoint.protocol == Protocol::Wayland)
        .expect("wayland endpoint");
    let credential =
        issue_domain_credential_for(target.supervisor, target.login_instance, target.domain);
    let fact = wait_host_window_fact(fixture, target.domain, launch_id, 2);
    let host_generation =
        HostGeneration::from_bytes(fact.host_generation).expect("host generation");
    let fact_launch = LaunchId::from_bytes(fact.launch_id).expect("launch id");
    assert_eq!(host_generation, target.host_generation);
    assert_eq!(fact_launch, launch_id);
    let _client = present_frame_with_identity(
        fixture,
        credential,
        fact.width,
        fact.height,
        fact.content_revision,
        ManagedFrameIdentity {
            host_generation,
            launch_id: fact_launch,
            window: fact.window,
            view: fact.view,
            host_hit_revision: fact.revision,
        },
    );
    let receipt = fixture
        .handle
        .engine()
        .lock()
        .expect("engine")
        .last_presentation(target.domain)
        .expect("presentation receipt");
    let renderer_generation = fixture
        .handle
        .domain_hosts()
        .lock()
        .expect("domain hosts")
        .current_host(target.domain)
        .expect("current domain host")
        .renderer_generation;
    assert_eq!(receipt.host_generation, fact.host_generation);
    assert_eq!(receipt.launch_id, fact.launch_id);
    let commit = PresentationCommit {
        launch_id: fact_launch,
        host_generation,
        renderer_generation,
        endpoint: wayland.endpoint,
        protocol: Protocol::Wayland,
        owner: peer_identity,
        window: fact.window,
        view: fact.view,
        layout_generation: layout_generation_token(receipt.layout_generation),
        frame_id: receipt.frame_id,
        presented_at_ns: receipt.presented_at_ns,
        frame_revision: fact.revision,
        host_hit_revision: fact.revision,
        output_id: receipt.output_id,
        output_generation: receipt.output_generation,
    };
    assert!(matches!(
        control_call(
            target.supervisor,
            ControlRequest::RecordPresented { commit },
        ),
        ControlResponse::Ok { .. }
    ));
    assert!(matches!(
        control_call(
            target.supervisor,
            ControlRequest::RecordInteractive { launch_id },
        ),
        ControlResponse::Ok { .. }
    ));
    json(control_call(
        target.supervisor,
        ControlRequest::GetLaunch {
            session_instance: target.session_instance,
            login_instance: target.login_instance,
            login_generation: 1,
            domain: target.domain,
            launch_id,
        },
    ))
}

/// Poll the Engine's authoritative Host window facts for the one the real
/// host binary observed on this launch. Tests derive frame identity from
/// this record instead of inventing window numbers.
fn wait_host_window_fact(
    fixture: &Fixture,
    domain: u64,
    launch_id: LaunchId,
    min_revision: u64,
) -> seatloom_core::HostWindowBinding {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let found = fixture
            .handle
            .engine()
            .lock()
            .expect("engine")
            .host_window_facts(domain)
            .iter()
            .copied()
            .find(|fact| fact.launch_id == launch_id.as_bytes() && fact.revision >= min_revision);
        if let Some(fact) = found {
            return fact;
        }
        assert!(
            Instant::now() < deadline,
            "the real host did not report a window fact for this launch"
        );
        thread::sleep(Duration::from_millis(10));
    }
}

/// Present one frame through the real producer socket so the Engine has an
/// active route and an open ordinary input gate before a host failure.
fn present_frame(
    fixture: &Fixture,
    credential: Vec<u8>,
    width: u32,
    height: u32,
    content_revision: u64,
    identity: Option<ManagedFrameIdentity>,
) -> Client {
    match submit_frame(
        fixture,
        credential,
        width,
        height,
        content_revision,
        identity,
    ) {
        (client, Ok(())) => client,
        (_, Err(error)) => panic!("no presented event: {error}"),
    }
}

fn submit_frame(
    fixture: &Fixture,
    credential: Vec<u8>,
    width: u32,
    height: u32,
    content_revision: u64,
    identity: Option<ManagedFrameIdentity>,
) -> (Client, Result<(), String>) {
    let client = Client::connect(ConnectOptions::new(
        fixture.handle.producer_path(),
        credential,
    ))
    .expect("producer connects");
    let outputs = client.outputs().expect("outputs");
    let output = outputs
        .outputs
        .iter()
        .find(|output| output.alias == "primary")
        .expect("primary output");
    let capabilities = client
        .capabilities(output.output_id, output.output_generation)
        .expect("capabilities");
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
        content_revision,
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
        host_generation: identity.as_ref().map(|id| id.host_generation.as_bytes()),
        launch_id: identity.as_ref().map(|id| id.launch_id.as_bytes()),
        window: identity.as_ref().map(|id| id.window),
        view: identity.as_ref().map(|id| id.view),
        host_hit_revision: identity.as_ref().map(|id| id.host_hit_revision),
    };
    let request = client
        .submit(submission, fence_read.as_fd())
        .expect("frame submitted");
    loop {
        match client.next_event(Some(Duration::from_secs(5))) {
            Ok(event) if event.request_id == request => match event.kind {
                EventKind::Presented { .. } => return (client, Ok(())),
                EventKind::Accepted { .. } | EventKind::BufferReusable { .. } => continue,
                EventKind::Error { reason, detail, .. } => {
                    return (client, Err(format!("{reason:?} {detail:?}")))
                }
                other => panic!("unexpected submission event: {other:?}"),
            },
            Ok(_) => continue,
            Err(err) => return (client, Err(err.to_string())),
        }
    }
}

fn wl_message(object: u32, opcode: u32, payload: &[u8]) -> Vec<u8> {
    let size = (8 + payload.len()) as u32;
    let mut out = Vec::with_capacity(size as usize);
    out.extend_from_slice(&object.to_ne_bytes());
    out.extend_from_slice(&((size << 16) | opcode).to_ne_bytes());
    out.extend_from_slice(payload);
    out
}

fn wl_string(value: &str) -> Vec<u8> {
    let bytes = value.as_bytes();
    let length = bytes.len() + 1;
    let mut out = Vec::new();
    out.extend_from_slice(&(length as u32).to_ne_bytes());
    out.extend_from_slice(bytes);
    out.push(0);
    while out.len() % 4 != 0 {
        out.push(0);
    }
    out
}

fn wl_u32(payload: &[u8], offset: usize) -> Option<u32> {
    let bytes = payload.get(offset..offset + 4)?;
    Some(u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn wl_string_at(payload: &[u8], offset: usize) -> Option<(String, usize)> {
    let length = wl_u32(payload, offset)? as usize;
    if length == 0 {
        return None;
    }
    let body_end = offset.checked_add(4)?.checked_add(length)?;
    let body = payload.get(offset + 4..body_end)?;
    if *body.last()? != 0 {
        return None;
    }
    let value = std::str::from_utf8(&body[..body.len() - 1])
        .ok()?
        .to_string();
    Some((value, offset + ((4 + length + 3) & !3)))
}

fn read_wl(stream: &mut UnixStream) -> io::Result<(u32, u32, Vec<u8>)> {
    let mut header = [0u8; 8];
    stream.read_exact(&mut header)?;
    let object = u32::from_ne_bytes([header[0], header[1], header[2], header[3]]);
    let word = u32::from_ne_bytes([header[4], header[5], header[6], header[7]]);
    let size = (word >> 16) as usize;
    let opcode = word & 0xffff;
    if !(8..=4096).contains(&size) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid Wayland message",
        ));
    }
    let mut payload = vec![0u8; size - 8];
    stream.read_exact(&mut payload)?;
    Ok((object, opcode, payload))
}

fn exercise_wayland(socket: &Path) -> io::Result<UnixStream> {
    let mut stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.set_write_timeout(Some(Duration::from_secs(3)))?;
    stream.write_all(&wl_message(1, 0, &2u32.to_ne_bytes()))?;
    let mut saw_done = false;
    let mut saw_delete = false;
    while !(saw_done && saw_delete) {
        let (object, opcode, payload) = read_wl(&mut stream)?;
        if object == 2 && opcode == 0 {
            assert!(wl_u32(&payload, 0).unwrap_or(0) != 0);
            saw_done = true;
        } else if object == 1 && opcode == 1 {
            saw_delete = true;
        }
    }
    stream.write_all(&wl_message(1, 1, &3u32.to_ne_bytes()))?;
    let (object, opcode, global) = read_wl(&mut stream)?;
    assert_eq!((object, opcode), (3, 0));
    let name = wl_u32(&global, 0).expect("global name");
    let (interface, next) = wl_string_at(&global, 4).expect("global interface");
    let version = wl_u32(&global, next).expect("global version");
    assert_eq!(interface, "wl_compositor");
    let mut bind = Vec::new();
    bind.extend_from_slice(&name.to_ne_bytes());
    bind.extend_from_slice(&wl_string(&interface));
    bind.extend_from_slice(&version.min(4).to_ne_bytes());
    bind.extend_from_slice(&4u32.to_ne_bytes());
    stream.write_all(&wl_message(3, 0, &bind))?;
    stream.write_all(&wl_message(4, 0, &5u32.to_ne_bytes()))?;
    stream.write_all(&wl_message(5, 3, &6u32.to_ne_bytes()))?;
    stream.write_all(&wl_message(5, 6, &[]))?;
    let mut callback_done = false;
    let mut callback_deleted = false;
    while !(callback_done && callback_deleted) {
        let (object, opcode, payload) = read_wl(&mut stream)?;
        if object == 6 && opcode == 0 {
            assert!(wl_u32(&payload, 0).unwrap_or(0) != 0);
            callback_done = true;
        } else if object == 1 && opcode == 1 {
            callback_deleted = true;
        }
    }
    Ok(stream)
}

fn wl_send_with_fd(
    stream: &mut UnixStream,
    object: u32,
    opcode: u32,
    payload: &[u8],
    fd: std::os::fd::RawFd,
) -> io::Result<()> {
    use nix::sys::socket::{sendmsg, ControlMessage, MsgFlags};
    use std::io::IoSlice;
    let message = wl_message(object, opcode, payload);
    let iov = [IoSlice::new(&message)];
    let cmsg = [ControlMessage::ScmRights(&[fd])];
    sendmsg::<()>(stream.as_raw_fd(), &iov, &cmsg, MsgFlags::empty(), None)
        .map_err(|error| io::Error::from_raw_os_error(error as i32))?;
    Ok(())
}

/// After the handshake, bind `wl_shm` over a fresh registry, create one real
/// memfd-backed pool and buffer, and commit the same surface twice.
fn exercise_wayland_multi_frame(stream: &mut UnixStream) -> io::Result<()> {
    stream.write_all(&wl_message(1, 1, &20u32.to_ne_bytes()))?;
    let mut shm_name = None;
    while shm_name.is_none() {
        let (object, opcode, payload) = read_wl(stream)?;
        if object == 20 && opcode == 0 {
            let name = wl_u32(&payload, 0)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "global name"))?;
            let (interface, _) = wl_string_at(&payload, 4)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "global interface"))?;
            if interface == "wl_shm" {
                shm_name = Some(name);
            }
        }
    }
    let shm_name = shm_name.expect("wl_shm global");
    let mut bind = Vec::new();
    bind.extend_from_slice(&shm_name.to_ne_bytes());
    bind.extend_from_slice(&wl_string("wl_shm"));
    bind.extend_from_slice(&1u32.to_ne_bytes());
    bind.extend_from_slice(&21u32.to_ne_bytes());
    stream.write_all(&wl_message(20, 0, &bind))?;

    let width = 320u32;
    let height = 240u32;
    let stride = width * 4;
    let file = tempfile::tempfile()?;
    file.set_len(u64::from(stride) * u64::from(height))?;
    let mut pool_payload = Vec::new();
    pool_payload.extend_from_slice(&22u32.to_ne_bytes());
    pool_payload.extend_from_slice(&(width * height * 4).to_ne_bytes());
    wl_send_with_fd(stream, 21, 0, &pool_payload, file.as_raw_fd())?;
    let mut buffer_payload = Vec::new();
    buffer_payload.extend_from_slice(&23u32.to_ne_bytes());
    buffer_payload.extend_from_slice(&0u32.to_ne_bytes());
    buffer_payload.extend_from_slice(&width.to_ne_bytes());
    buffer_payload.extend_from_slice(&height.to_ne_bytes());
    buffer_payload.extend_from_slice(&stride.to_ne_bytes());
    buffer_payload.extend_from_slice(&0u32.to_ne_bytes());
    stream.write_all(&wl_message(22, 0, &buffer_payload))?;

    for callback in [24u32, 25u32] {
        wayland_frame_commit(stream, 5, 23, callback)?;
    }
    Ok(())
}

fn wayland_frame_commit(
    stream: &mut UnixStream,
    surface: u32,
    buffer: u32,
    callback: u32,
) -> io::Result<()> {
    stream.write_all(&wl_message(surface, 3, &callback.to_ne_bytes()))?;
    stream.write_all(&wl_message(surface, 1, &buffer.to_ne_bytes()))?;
    stream.write_all(&wl_message(surface, 6, &[]))?;
    let mut done = false;
    let mut deleted = false;
    while !(done && deleted) {
        let (object, opcode, payload) = read_wl(stream)?;
        if object == callback && opcode == 0 {
            done = true;
        } else if object == 1 && opcode == 1 && wl_u32(&payload, 0) == Some(callback) {
            deleted = true;
        } else if object == 1 && opcode == 0 {
            return Err(io::Error::other(format!(
                "display error object={:?} code={:?}",
                wl_u32(&payload, 0),
                wl_u32(&payload, 4)
            )));
        }
    }
    Ok(())
}

fn exercise_wayland_continue(stream: &mut UnixStream) -> io::Result<()> {
    // Another frame on the first surface, then a frame on a second surface of
    // the same confirmed application.
    wayland_frame_commit(stream, 5, 23, 26)?;
    stream.write_all(&wl_message(4, 0, &30u32.to_ne_bytes()))?;
    wayland_frame_commit(stream, 30, 23, 27)?;
    Ok(())
}

fn exercise_x11(display_number: u32, cookie: &[u8]) -> io::Result<UnixStream> {
    let mut stream = authenticate_x11(display_number, cookie)?;
    for extension in ["XFIXES", "DAMAGE"] {
        stream.write_all(&x11_query_extension_request(extension))?;
        assert!(
            read_x11_query_extension_reply(&mut stream)?,
            "{extension} must be present"
        );
    }
    Ok(stream)
}

fn authenticate_x11(display_number: u32, cookie: &[u8]) -> io::Result<UnixStream> {
    let socket = x11_socket_path(Path::new("/tmp/.X11-unix"), display_number);
    let mut stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.set_write_timeout(Some(Duration::from_secs(3)))?;
    stream.write_all(&x11_setup_request(cookie))?;
    match read_x11_setup_reply(&mut stream)? {
        X11SetupReply::Success => Ok(stream),
        X11SetupReply::Failed { reason } => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("X11 setup refused: {reason}"),
        )),
    }
}

/// A confirmed app peer opening a second X11 connection with a wrong cookie
/// must read an explicit `SetupFailed` reply from the embedded X server, not
/// an EOF, timeout or host-side peer rejection.
fn assert_x11_setup_refused(display_number: u32, cookie: &[u8]) -> io::Result<()> {
    let socket = x11_socket_path(Path::new("/tmp/.X11-unix"), display_number);
    let mut stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.set_write_timeout(Some(Duration::from_secs(3)))?;
    stream.write_all(&x11_setup_request(cookie))?;
    match read_x11_setup_reply(&mut stream)? {
        X11SetupReply::Failed { reason } if reason == "invalid authorization data" => Ok(()),
        X11SetupReply::Failed { reason } => Err(io::Error::other(format!(
            "expected the invalid-cookie SetupFailed reason, got {reason:?}"
        ))),
        X11SetupReply::Success => Err(io::Error::other(
            "the embedded X server accepted an invalid cookie",
        )),
    }
}

fn assert_endpoint_evidence(host: &RunningHost, view: &EndpointView) {
    let wayland = view
        .endpoints
        .iter()
        .find(|endpoint| endpoint.protocol == seatloom_domain_host::Protocol::Wayland)
        .expect("wayland");
    assert_eq!(
        wayland.address.as_deref(),
        Some(host.wayland_socket.to_string_lossy().as_ref())
    );
    assert!(host.wayland_socket.exists());
    let x11 = view
        .endpoints
        .iter()
        .find(|endpoint| endpoint.protocol == seatloom_domain_host::Protocol::X11)
        .expect("x11");
    let expected_display = format!(":{}", host.display_number);
    assert_eq!(x11.address.as_deref(), Some(expected_display.as_str()));
    assert_eq!(
        x11.xauthority_path.as_deref(),
        Some(host.xauthority_path.as_str())
    );
    assert!(host.x11_socket.exists());
    let metadata = fs::metadata(&host.xauthority_path).expect("xauthority metadata");
    assert_eq!(metadata.uid(), host.scope.uid);
    assert_eq!(metadata.mode() & 0o777, 0o600);
    assert_eq!(
        read_xauthority_cookie(Path::new(&host.xauthority_path), host.display_number)
            .expect("xauthority cookie"),
        host.cookie
    );
}

#[test]
fn host_binary_serves_real_protocols_publishes_after_private_channel_and_settles_on_exit() {
    let fixture = fixture();
    let (domain, display_number) = unique_domain_and_display();
    let mut host = start_running_host(&fixture, domain, display_number);
    let view = wait_ready(&mut host);
    assert_eq!(view.host_generation, host.host_generation);
    assert_endpoint_evidence(&host, &view);

    let (mut app_peer, _, _) = spawn_confirmed_app_peer(&mut host, &view, "brief");
    let result_path = host
        .wayland_socket
        .parent()
        .expect("runtime dir")
        .join("app-peer-result-brief");
    let deadline = Instant::now() + Duration::from_secs(10);
    let result = loop {
        if let Ok(text) = fs::read_to_string(&result_path) {
            break text;
        }
        if let Some(status) = app_peer.try_wait().expect("try wait app peer") {
            panic!("confirmed application peer exited before the X11 refusal: {status}");
        }
        assert!(
            Instant::now() < deadline,
            "confirmed application peer did not report X11 setup observations"
        );
        thread::sleep(Duration::from_millis(10));
    };
    assert_eq!(
        result.trim(),
        "wayland-commits: 2; x11-bad-cookie: refused",
        "the confirmed peer must commit real Wayland frames and read an explicit X11 SetupFailed reply"
    );
    match host.child.try_wait().expect("try wait") {
        None => {}
        Some(status) => panic!("host exited early: {status}"),
    }

    // Production capabilities are honest: X07 cannot claim ready or announce
    // until every current binding and the two-layer evidence are proven.
    let bridge: BridgeStatus = json(control_call(
        &mut host.supervisor,
        ControlRequest::GetBridgeStatus {
            domain,
            host_generation: host.host_generation,
        },
    ));
    assert_eq!(bridge.state, BridgeState::Unavailable);
    assert_eq!(bridge.reason.as_deref(), Some("seat_authorization_missing"));
    assert!(!bridge.announces_x07);
    assert!(!bridge.announces_xi2_modern);

    kill(Pid::from_raw(host.child.id() as i32), Signal::SIGTERM).expect("terminate host");
    let status = wait_exit(&mut host.child, Duration::from_secs(5));
    assert!(status.success(), "host must settle cleanly: {status}");
    assert!(
        !host.wayland_socket.exists(),
        "wayland socket must be unlinked"
    );
    assert!(!host.x11_socket.exists(), "x11 socket must be unlinked");
    assert!(
        !Path::new(&host.xauthority_path).exists(),
        "xauthority must be unlinked"
    );
    assert_eq!(
        err_code(endpoints_call(&mut host.session, domain)),
        "not_ready"
    );
    {
        let hosts = fixture.handle.domain_hosts();
        let hosts = hosts.lock().expect("hosts");
        assert!(hosts.current_host(domain).is_none());
        assert!(!hosts
            .supervisor()
            .accepts_connection_epoch(domain, host.protocol_epoch));
    }
    let status = wait_exit(&mut app_peer, Duration::from_secs(5));
    assert!(
        status.success(),
        "application peer must exit cleanly: {status}"
    );
}

#[test]
fn legacy_revoke_domain_retires_the_real_host_and_all_ledgers() {
    let fixture = fixture();
    let (domain, display_number) = unique_domain_and_display();
    let mut host = start_running_host(&fixture, domain, display_number);
    let view = wait_ready(&mut host);
    assert_endpoint_evidence(&host, &view);
    let (app_peer, _, _) = spawn_confirmed_app_peer(&mut host, &view, "hold");

    // Make the Engine live first so the revocation below actually has an
    // active route to close.
    let credential = issue_domain_credential(&mut host.supervisor, domain);
    let _producer = present_first_frame(&fixture, credential);
    {
        let engine = fixture.handle.engine();
        let engine = engine.lock().expect("engine");
        assert!(engine.active_producer(domain).is_some());
        assert!(engine.system().candidate_rights_open(domain));
        assert!(engine.input_gate(domain).ordinary_input_open);
    }

    // A separate real process with authority UID that never called
    // BindSupervisor sends the legacy RevokeDomain request. The Host and
    // Session ledgers and the Engine must all retire together.
    let status = Command::new(std::env::current_exe().expect("test executable"))
        .args(["--exact", "legacy_revoke_helper_entry", "--nocapture"])
        .env(
            "SEATLOOM_LEGACY_REVOKE_SOCKET",
            fixture.handle.control_path(),
        )
        .env("SEATLOOM_LEGACY_REVOKE_DOMAIN", domain.to_string())
        .status()
        .expect("spawn legacy revoke helper");
    assert!(status.success(), "legacy revoke peer failed: {status}");

    let status = wait_exit(&mut host.child, Duration::from_secs(5));
    assert!(status.success(), "host must settle cleanly: {status}");
    assert!(
        !host.wayland_socket.exists(),
        "wayland socket must be unlinked"
    );
    assert!(!host.x11_socket.exists(), "x11 socket must be unlinked");
    assert!(!Path::new(&host.xauthority_path).exists());
    assert_eq!(
        err_code(endpoints_call(&mut host.session, domain)),
        "unauthenticated"
    );
    let mut second_session =
        UnixStream::connect(fixture.handle.session_control_path()).expect("second session");
    assert_eq!(
        err_code(endpoints_call(&mut second_session, domain)),
        "unauthenticated"
    );
    assert_eq!(
        err_code(control_call(
            &mut host.supervisor,
            ControlRequest::GetBridgeStatus {
                domain,
                host_generation: host.host_generation,
            },
        )),
        "not_ready"
    );
    {
        let hosts = fixture.handle.domain_hosts();
        let hosts = hosts.lock().expect("hosts");
        assert!(hosts.current_host(domain).is_none());
        assert!(hosts.supervisor().scope(domain).is_none());
    }
    {
        let engine = fixture.handle.engine();
        let engine = engine.lock().expect("engine");
        assert!(engine.active_producer(domain).is_none());
        assert!(!engine.system().candidate_rights_open(domain));
        assert!(!engine.input_gate(domain).ordinary_input_open);
        assert!(engine.last_presentation(domain).is_none());
    }
    expect_app_peer_eof(app_peer);
}

#[test]
fn legacy_revoke_helper_entry() {
    let Ok(socket) = std::env::var("SEATLOOM_LEGACY_REVOKE_SOCKET") else {
        return;
    };
    let domain: u64 = std::env::var("SEATLOOM_LEGACY_REVOKE_DOMAIN")
        .expect("domain env")
        .parse()
        .expect("numeric domain");
    let mut legacy = UnixStream::connect(socket).expect("legacy connect");
    let response = control_call(
        &mut legacy,
        ControlRequest::RevokeDomain {
            domain,
            reason: "unavailable".to_string(),
        },
    );
    assert!(
        matches!(response, ControlResponse::Ok { .. }),
        "legacy authority revoke must succeed: {response:?}"
    );
}

#[test]
fn supervisor_retire_domain_closes_the_running_host_and_its_sockets() {
    let fixture = fixture();
    let (domain, display_number) = unique_domain_and_display();
    let mut host = start_running_host(&fixture, domain, display_number);
    let view = wait_ready(&mut host);
    assert_endpoint_evidence(&host, &view);
    let (app_peer, _, _) = spawn_confirmed_app_peer(&mut host, &view, "hold");
    let response = control_call(
        &mut host.supervisor,
        ControlRequest::RetireDomain {
            domain,
            reason: "logout".to_string(),
        },
    );
    assert!(matches!(
        response,
        ControlResponse::Ok { .. } | ControlResponse::Host { .. }
    ));
    let status = wait_exit(&mut host.child, Duration::from_secs(5));
    assert!(status.success(), "host must settle cleanly: {status}");
    assert!(
        !host.wayland_socket.exists(),
        "wayland socket must be unlinked"
    );
    assert!(!host.x11_socket.exists(), "x11 socket must be unlinked");
    assert!(!Path::new(&host.xauthority_path).exists());
    assert_eq!(
        err_code(endpoints_call(&mut host.session, domain)),
        "unauthenticated"
    );
    expect_app_peer_eof(app_peer);
}

#[test]
fn host_channel_eof_seals_the_live_engine_domain_and_closes_protocol_peers() {
    let fixture = fixture();
    let (domain, display_number) = unique_domain_and_display();
    let mut host = start_running_host(&fixture, domain, display_number);
    let view = wait_ready(&mut host);
    let (app_peer, _, _) = spawn_confirmed_app_peer(&mut host, &view, "hold");

    // Make the Engine domain actually live first, so sealing on host loss is
    // observable rather than already true.
    let credential = issue_domain_credential(&mut host.supervisor, domain);
    let _producer = present_first_frame(&fixture, credential);
    {
        let engine = fixture.handle.engine();
        let engine = engine.lock().expect("engine");
        assert!(engine.active_producer(domain).is_some());
        assert!(engine.system().candidate_rights_open(domain));
        assert!(engine.input_gate(domain).ordinary_input_open);
    }

    // Kill the host without a DomainHostLost report: its private channel
    // reaching EOF is the failure signal.
    kill(Pid::from_raw(host.child.id() as i32), Signal::SIGKILL).expect("kill host");
    let _status = wait_exit(&mut host.child, Duration::from_secs(5));
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let ControlResponse::Err { error } = endpoints_call(&mut host.session, domain) {
            if error == "not_ready" {
                break;
            }
        }
        assert!(
            Instant::now() < deadline,
            "host channel EOF must retire the host ledger"
        );
        thread::sleep(Duration::from_millis(20));
    }
    {
        let engine = fixture.handle.engine();
        let engine = engine.lock().expect("engine");
        assert!(
            engine.active_producer(domain).is_none(),
            "host EOF must close the active Engine route for this domain"
        );
        assert!(!engine.system().candidate_rights_open(domain));
        assert!(!engine.input_gate(domain).ordinary_input_open);
        assert!(engine.last_presentation(domain).is_none());
    }

    // The old protocol peers observe real EOF, not a read timeout.
    expect_app_peer_eof(app_peer);

    let _ = fs::remove_file(&host.x11_socket);
    let _ = fs::remove_file(&host.wayland_socket);
    let _ = fs::remove_file(&host.xauthority_path);
}

#[test]
fn unbound_host_lane_and_killed_host_leave_the_successor_recovery_clean() {
    let fixture = fixture();
    let (domain, display_number) = unique_domain_and_display();
    let mut host = start_running_host(&fixture, domain, display_number);
    let view = wait_ready(&mut host);
    let (app_peer, _, _) = spawn_confirmed_app_peer(&mut host, &view, "hold");
    let credential = issue_domain_credential(&mut host.supervisor, domain);
    let _producer = present_first_frame(&fixture, credential);
    {
        let engine = fixture.handle.engine();
        let engine = engine.lock().expect("engine");
        assert!(engine.active_producer(domain).is_some());
        assert!(engine.system().candidate_rights_open(domain));
        assert!(engine.input_gate(domain).ordinary_input_open);
    }

    // A connection that was never bound to a host generation closes on the
    // host lane. It must not retire the current generation, seal the Engine
    // route, or disturb the running host.
    let unbound = UnixStream::connect(fixture.handle.host_control_path()).expect("unbound lane");
    drop(unbound);
    thread::sleep(Duration::from_millis(100));
    let after: EndpointView = match endpoints_call(&mut host.session, domain) {
        ControlResponse::Endpoints { json } => serde_json::from_str(&json).expect("endpoints view"),
        other => panic!("unbound host lane close disturbed the current host: {other:?}"),
    };
    assert_eq!(after.host_generation, host.host_generation);
    assert!(after
        .endpoints
        .iter()
        .all(|endpoint| endpoint.state == EndpointState::Ready));
    {
        let engine = fixture.handle.engine();
        let engine = engine.lock().expect("engine");
        assert!(engine.active_producer(domain).is_some());
        assert!(engine.input_gate(domain).ordinary_input_open);
    }
    assert!(
        host.child.try_wait().expect("try wait").is_none(),
        "the current host must stay running"
    );

    // Kill the current host: its lane EOF retires the generation and closes
    // the old protocol peers, without any explicit loss report.
    kill(Pid::from_raw(host.child.id() as i32), Signal::SIGKILL).expect("kill host");
    let _status = wait_exit(&mut host.child, Duration::from_secs(5));
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let ControlResponse::Err { error } = endpoints_call(&mut host.session, domain) {
            if error == "not_ready" {
                break;
            }
        }
        assert!(
            Instant::now() < deadline,
            "the killed host's channel EOF must retire its generation"
        );
        thread::sleep(Duration::from_millis(20));
    }
    expect_app_peer_eof(app_peer);

    // A successor host for the same domain gets a fresh generation on fresh
    // paths. It does not inherit the old Engine route or candidates, and the
    // old generation's endpoints stay retired.
    let (_, successor_display) = unique_domain_and_display();
    let runtime = fixture
        .dir
        .path()
        .join(format!("runtime-{domain}-successor"));
    fs::create_dir_all(&runtime).expect("successor runtime dir");
    let wayland_socket = runtime.join("wayland-0");
    let cookie_file = runtime.join("cookie");
    fs::write(&cookie_file, &host.cookie).expect("successor cookie");
    let mut successor = spawn_host_process(
        domain,
        fixture.handle.host_control_path().as_path(),
        &wayland_socket,
        &cookie_file,
        successor_display,
    );
    let successor_pid = successor.id();
    let successor_identity = ProcessIdentity {
        pid: successor_pid,
        start_time: process_start_time(successor_pid).expect("successor start"),
        uid: getuid().as_raw(),
        supervised_instance: process_group(successor_pid).expect("successor group"),
    };
    let successor_start: HostStart = json(control_call(
        &mut host.supervisor,
        ControlRequest::StartDomainHost {
            domain,
            process_pid: successor_identity.pid,
            process_start_time: successor_identity.start_time,
            process_uid: successor_identity.uid,
            supervised_instance: successor_identity.supervised_instance,
        },
    ));
    assert_ne!(successor_start.host_generation, host.host_generation);
    let deadline = Instant::now() + Duration::from_secs(10);
    let successor_view = loop {
        if let ControlResponse::Endpoints { json } = endpoints_call(&mut host.session, domain) {
            let view: EndpointView = serde_json::from_str(&json).expect("view");
            if view.host_generation == successor_start.host_generation
                && view
                    .endpoints
                    .iter()
                    .all(|endpoint| endpoint.state == EndpointState::Ready)
            {
                break view;
            }
        }
        if let Some(status) = successor.try_wait().expect("try wait successor") {
            panic!("successor host exited before publishing: {status}");
        }
        assert!(
            Instant::now() < deadline,
            "the successor host did not publish ready endpoints"
        );
        thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(
        successor_view.host_generation,
        successor_start.host_generation
    );
    {
        let engine = fixture.handle.engine();
        let engine = engine.lock().expect("engine");
        assert!(
            engine.active_producer(domain).is_none(),
            "a successor host must not inherit the old Engine route"
        );
        assert!(!engine.input_gate(domain).ordinary_input_open);
    }

    // Clean shutdown of the successor settles its generation and unlinks the
    // paths it created.
    kill(Pid::from_raw(successor_pid as i32), Signal::SIGTERM).expect("terminate successor");
    let status = wait_exit(&mut successor, Duration::from_secs(5));
    assert!(status.success(), "successor must settle cleanly: {status}");
    assert!(!wayland_socket.exists());
    let successor_scope = HostScope {
        login_instance: 1,
        login_generation: 1,
        domain,
        seat: 1,
        uid: getuid().as_raw(),
    };
    assert!(!Path::new(&restricted_xauthority_path(&successor_scope)).exists());
    let successor_x11 = x11_socket_path(Path::new("/tmp/.X11-unix"), successor_display);
    assert!(
        !successor_x11.exists(),
        "successor x11 socket must be unlinked"
    );

    // The killed host's own paths are not unlinked by the daemon: after an
    // abnormal exit, path cleanup belongs to the formal supervisor. This
    // fixture removes the stale files it caused.
    let _ = fs::remove_file(&host.x11_socket);
    let _ = fs::remove_file(&host.wayland_socket);
    let _ = fs::remove_file(&host.xauthority_path);
}

#[test]
fn interactive_launch_accepts_continuous_frames_without_killing_the_host() {
    let fixture = fixture();
    let (domain, display_number) = unique_domain_and_display();
    let mut host = start_running_host(&fixture, domain, display_number);
    let view = wait_ready(&mut host);
    let (app_peer, launch_id, peer_identity) =
        spawn_confirmed_app_peer(&mut host, &view, "interactive");
    let wayland = view
        .endpoints
        .iter()
        .find(|endpoint| endpoint.protocol == Protocol::Wayland)
        .expect("wayland endpoint");
    let credential = issue_domain_credential(&mut host.supervisor, domain);
    // The real host binary observed both app commits on the confirmed peer;
    // derive the frame identity from that authoritative record.
    let fact = wait_host_window_fact(&fixture, domain, launch_id, 2);
    let fact_host_generation =
        HostGeneration::from_bytes(fact.host_generation).expect("host generation");
    let fact_launch = LaunchId::from_bytes(fact.launch_id).expect("launch id");
    assert_eq!(fact_host_generation, host.host_generation);
    assert_eq!(fact_launch, launch_id);
    assert_eq!(fact.window, 5);
    assert_eq!(fact.view, 1);
    assert_eq!(fact.revision, 2);
    let _client = present_frame_with_identity(
        &fixture,
        credential,
        fact.width,
        fact.height,
        fact.content_revision,
        ManagedFrameIdentity {
            host_generation: fact_host_generation,
            launch_id: fact_launch,
            window: fact.window,
            view: fact.view,
            host_hit_revision: fact.revision,
        },
    );
    let receipt = fixture
        .handle
        .engine()
        .lock()
        .expect("engine")
        .last_presentation(domain)
        .expect("receipt");
    assert_eq!(receipt.host_generation, fact.host_generation);
    assert_eq!(receipt.window, fact.window);
    assert_eq!(receipt.view, fact.view);
    assert_eq!(receipt.host_hit_revision, fact.revision);
    let commit = PresentationCommit {
        launch_id: fact_launch,
        host_generation: fact_host_generation,
        renderer_generation: 1,
        endpoint: wayland.endpoint,
        protocol: Protocol::Wayland,
        owner: peer_identity,
        window: fact.window,
        view: fact.view,
        layout_generation: layout_generation_token(receipt.layout_generation),
        frame_id: receipt.frame_id,
        presented_at_ns: receipt.presented_at_ns,
        frame_revision: fact.revision,
        host_hit_revision: fact.revision,
        output_id: receipt.output_id,
        output_generation: receipt.output_generation,
    };
    // A non-zero layout copied from the presentation request that is not the
    // layout the frame actually flipped must be refused without publishing
    // the first-window fields.
    let mut wrong_layout = commit.clone();
    wrong_layout.layout_generation = layout_generation_token(receipt.layout_generation + 1);
    assert_eq!(
        err_code(control_call(
            &mut host.supervisor,
            ControlRequest::RecordPresented {
                commit: wrong_layout,
            },
        )),
        "invalid"
    );
    let still_dispatched: LaunchView = json(control_call(
        &mut host.supervisor,
        ControlRequest::GetLaunch {
            session_instance: 7,
            login_instance: 1,
            login_generation: 1,
            domain,
            launch_id,
        },
    ));
    assert_eq!(still_dispatched.phase, LaunchPhase::Dispatched);
    assert_eq!(still_dispatched.window, None);
    assert!(matches!(
        control_call(
            &mut host.supervisor,
            ControlRequest::RecordPresented { commit },
        ),
        ControlResponse::Ok { .. }
    ));
    assert!(matches!(
        control_call(
            &mut host.supervisor,
            ControlRequest::RecordInteractive { launch_id },
        ),
        ControlResponse::Ok { .. }
    ));
    let launched: LaunchView = json(control_call(
        &mut host.supervisor,
        ControlRequest::GetLaunch {
            session_instance: 7,
            login_instance: 1,
            login_generation: 1,
            domain,
            launch_id,
        },
    ));
    assert_eq!(launched.phase, LaunchPhase::Interactive);
    assert_eq!(launched.window, Some(5));
    assert_eq!(launched.view, Some(1));

    // The confirmed peer now commits another frame on the same surface and a
    // frame on a second surface. Neither may fail the host or rewrite the
    // settled first window.
    let runtime = host.wayland_socket.parent().expect("runtime dir");
    fs::write(runtime.join("app-peer-continue-interactive"), b"go").expect("continue peer");
    let continued = runtime.join("app-peer-continued-interactive");
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(text) = fs::read_to_string(&continued) {
            assert_eq!(text, "ok", "continuous frames failed: {text}");
            break;
        }
        assert!(
            Instant::now() < deadline,
            "confirmed peer did not finish continuous frames"
        );
        thread::sleep(Duration::from_millis(10));
    }
    thread::sleep(Duration::from_millis(250));
    match host.child.try_wait().expect("try wait") {
        None => {}
        Some(status) => panic!("host exited on continuous frames: {status}"),
    }
    assert!(matches!(
        endpoints_call(&mut host.session, domain),
        ControlResponse::Endpoints { .. }
    ));
    let after: LaunchView = json(control_call(
        &mut host.supervisor,
        ControlRequest::GetLaunch {
            session_instance: 7,
            login_instance: 1,
            login_generation: 1,
            domain,
            launch_id,
        },
    ));
    assert_eq!(after.phase, LaunchPhase::Interactive);
    assert_eq!(after.window, Some(5));
    assert_eq!(after.view, Some(1));

    kill(Pid::from_raw(host.child.id() as i32), Signal::SIGTERM).expect("terminate host");
    let status = wait_exit(&mut host.child, Duration::from_secs(5));
    assert!(status.success(), "host must settle cleanly: {status}");
    expect_app_peer_eof(app_peer);
    let _ = fs::remove_file(&host.x11_socket);
    let _ = fs::remove_file(&host.wayland_socket);
    let _ = fs::remove_file(&host.xauthority_path);
}

#[test]
fn two_real_windows_each_present_and_interact_from_their_host_facts() {
    let fixture = fixture();
    let (first_domain, first_display) = unique_domain_and_display();
    let (second_domain, second_display) = unique_domain_and_display();
    let mut first = start_running_host_for_login(&fixture, first_domain, first_display, 1, 7);
    let first_view = wait_ready(&mut first);
    let mut second = start_running_host_for_login(&fixture, second_domain, second_display, 2, 8);
    let second_view = wait_ready(&mut second);
    let (first_peer, first_launch, first_identity) =
        spawn_confirmed_app_peer(&mut first, &first_view, "hold");
    let (second_peer, second_launch, second_identity) =
        spawn_confirmed_app_peer(&mut second, &second_view, "hold");

    let first_launched = present_and_interact_from_host_fact(
        &fixture,
        &mut first,
        &first_view,
        first_launch,
        first_identity,
    );
    assert_eq!(first_launched.phase, LaunchPhase::Interactive);
    assert_eq!(first_launched.window, Some(5));
    let second_launched = present_and_interact_from_host_fact(
        &fixture,
        &mut second,
        &second_view,
        second_launch,
        second_identity,
    );
    assert_eq!(second_launched.phase, LaunchPhase::Interactive);
    assert_eq!(second_launched.window, Some(5));
    assert_ne!(first_launched.domain, second_launched.domain);
    assert_ne!(first_launched.launch_id, second_launched.launch_id);

    kill(Pid::from_raw(first.child.id() as i32), Signal::SIGTERM).expect("terminate first");
    let status = wait_exit(&mut first.child, Duration::from_secs(5));
    assert!(status.success(), "first host must settle cleanly: {status}");
    expect_app_peer_eof(first_peer);
    let _ = fs::remove_file(&first.x11_socket);
    let _ = fs::remove_file(&first.wayland_socket);
    let _ = fs::remove_file(&first.xauthority_path);

    kill(Pid::from_raw(second.child.id() as i32), Signal::SIGTERM).expect("terminate second");
    let status = wait_exit(&mut second.child, Duration::from_secs(5));
    assert!(
        status.success(),
        "second host must settle cleanly: {status}"
    );
    expect_app_peer_eof(second_peer);
    let _ = fs::remove_file(&second.x11_socket);
    let _ = fs::remove_file(&second.wayland_socket);
    let _ = fs::remove_file(&second.xauthority_path);
}

#[test]
fn frame_identity_the_host_never_reported_is_refused_without_presenting() {
    let fixture = fixture();
    let (domain, display_number) = unique_domain_and_display();
    let mut host = start_running_host(&fixture, domain, display_number);
    let view = wait_ready(&mut host);
    let (app_peer, launch_id, _) = spawn_confirmed_app_peer(&mut host, &view, "hold");
    let credential = issue_domain_credential(&mut host.supervisor, domain);
    let fact = wait_host_window_fact(&fixture, domain, launch_id, 2);
    // The only difference from the accepted identity is the hit revision the
    // host never observed for this window.
    let (_client, result) = submit_frame(
        &fixture,
        credential,
        fact.width,
        fact.height,
        fact.content_revision,
        Some(ManagedFrameIdentity {
            host_generation: host.host_generation,
            launch_id,
            window: fact.window,
            view: fact.view,
            host_hit_revision: fact.revision + 1,
        }),
    );
    assert!(
        result.is_err(),
        "a frame identity without a matching Host fact must be refused"
    );
    {
        let engine = fixture.handle.engine();
        let engine = engine.lock().expect("engine");
        assert!(engine.last_presentation(domain).is_none());
        assert!(engine.active_producer(domain).is_some());
    }
    let launched: LaunchView = json(control_call(
        &mut host.supervisor,
        ControlRequest::GetLaunch {
            session_instance: 7,
            login_instance: 1,
            login_generation: 1,
            domain,
            launch_id,
        },
    ));
    assert_eq!(launched.phase, LaunchPhase::Dispatched);
    assert_eq!(launched.window, None);

    kill(Pid::from_raw(host.child.id() as i32), Signal::SIGTERM).expect("terminate host");
    let status = wait_exit(&mut host.child, Duration::from_secs(5));
    assert!(status.success(), "host must settle cleanly: {status}");
    expect_app_peer_eof(app_peer);
    let _ = fs::remove_file(&host.x11_socket);
    let _ = fs::remove_file(&host.wayland_socket);
    let _ = fs::remove_file(&host.xauthority_path);
}

#[test]
fn retire_with_lost_response_still_closes_host_and_protocol_peers() {
    let fixture = fixture();
    let (domain, display_number) = unique_domain_and_display();
    let mut host = start_running_host(&fixture, domain, display_number);
    let view = wait_ready(&mut host);
    let (app_peer, _, _) = spawn_confirmed_app_peer(&mut host, &view, "hold");
    let credential = issue_domain_credential(&mut host.supervisor, domain);
    let _producer = present_first_frame(&fixture, credential);
    {
        let engine = fixture.handle.engine();
        let engine = engine.lock().expect("engine");
        assert!(engine.active_producer(domain).is_some());
    }

    // Send RetireDomain from the bound supervisor process and shut the read
    // half before the daemon writes its response, so the dispatch succeeds but
    // the response write fails.
    let mut raw =
        UnixStream::connect(fixture.handle.control_path()).expect("raw supervisor connect");
    write_request(
        &mut raw,
        &ControlRequest::RetireDomain {
            domain,
            reason: "logout".to_string(),
        },
    )
    .expect("write retire");
    raw.shutdown(std::net::Shutdown::Read)
        .expect("shutdown read");

    let status = wait_exit(&mut host.child, Duration::from_secs(5));
    assert!(status.success(), "host must settle cleanly: {status}");
    assert!(
        !host.wayland_socket.exists(),
        "wayland socket must be unlinked"
    );
    assert!(!host.x11_socket.exists(), "x11 socket must be unlinked");
    assert!(!Path::new(&host.xauthority_path).exists());
    assert_eq!(
        err_code(endpoints_call(&mut host.session, domain)),
        "unauthenticated"
    );
    {
        let hosts = fixture.handle.domain_hosts();
        let hosts = hosts.lock().expect("hosts");
        assert!(hosts.current_host(domain).is_none());
        assert!(hosts.supervisor().scope(domain).is_none());
    }
    {
        let engine = fixture.handle.engine();
        let engine = engine.lock().expect("engine");
        assert!(engine.active_producer(domain).is_none());
        assert!(!engine.input_gate(domain).ordinary_input_open);
    }
    expect_app_peer_eof(app_peer);
    drop(raw);
}

#[test]
fn retirement_closes_only_the_settled_generation_and_spares_the_successor_and_other_domain() {
    let fixture = fixture();
    let (domain, display_number) = unique_domain_and_display();
    let (other_domain, other_display) = unique_domain_and_display();
    let mut host = start_running_host(&fixture, domain, display_number);
    let _view = wait_ready(&mut host);

    // A second login owns an unrelated domain in the same daemon.
    let other_login = 2u64;
    let other_runtime = fixture.dir.path().join(format!("runtime-{other_domain}"));
    fs::create_dir_all(&other_runtime).expect("other runtime dir");
    let other_wayland = other_runtime.join("wayland-0");
    let other_cookie_file = other_runtime.join("cookie");
    let other_cookie = b"fedcba9876543210fedcba9876543210".to_vec();
    fs::write(&other_cookie_file, &other_cookie).expect("other cookie");
    let mut other_child = spawn_host_process(
        other_domain,
        fixture.handle.host_control_path().as_path(),
        &other_wayland,
        &other_cookie_file,
        other_display,
    );
    let mut other_supervisor =
        UnixStream::connect(fixture.handle.control_path()).expect("other supervisor connect");
    assert!(matches!(
        control_call(
            &mut other_supervisor,
            ControlRequest::BindSupervisor {
                generation: SUPERVISOR_GENERATION,
            },
        ),
        ControlResponse::Ok { .. }
    ));
    assert!(matches!(
        control_call(
            &mut other_supervisor,
            ControlRequest::GrantLogin {
                login_instance: other_login,
                login_generation: 1,
                domain: other_domain,
                seat: 1,
                uid: getuid().as_raw(),
                authorized_outputs: None,
            },
        ),
        ControlResponse::Ok { .. }
    ));
    let mut other_session =
        UnixStream::connect(fixture.handle.session_control_path()).expect("other session connect");
    let session_pid = process::id();
    let session_group = process_group(session_pid).expect("session group");
    assert!(matches!(
        control_call(
            &mut other_supervisor,
            ControlRequest::BindSessionRole {
                binding: SessionBinding {
                    session_instance: 8,
                    login_instance: other_login,
                    login_generation: 1,
                    domain: other_domain,
                    uid: getuid().as_raw(),
                    role: SessionRole::SessionLauncher,
                    supervisor_instance: session_group,
                    pid: session_pid,
                    start_time: process_start_time(session_pid).expect("other session start"),
                },
            },
        ),
        ControlResponse::Ok { .. }
    ));
    let other_pid = other_child.id();
    let other_start: HostStart = json(control_call(
        &mut other_supervisor,
        ControlRequest::StartDomainHost {
            domain: other_domain,
            process_pid: other_pid,
            process_start_time: process_start_time(other_pid).expect("other host start"),
            process_uid: getuid().as_raw(),
            supervised_instance: process_group(other_pid).expect("other host group"),
        },
    ));
    let other_endpoints = |session: &mut UnixStream| {
        control_call(
            session,
            ControlRequest::GetEndpoints {
                session_instance: 8,
                login_instance: other_login,
                login_generation: 1,
                domain: other_domain,
            },
        )
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let ControlResponse::Endpoints { json } = other_endpoints(&mut other_session) {
            let view: EndpointView = serde_json::from_str(&json).expect("other view");
            if view.host_generation == other_start.host_generation
                && view
                    .endpoints
                    .iter()
                    .all(|endpoint| endpoint.state == EndpointState::Ready)
            {
                break;
            }
        }
        if let Some(status) = other_child.try_wait().expect("try wait other") {
            panic!("other host exited before publishing: {status}");
        }
        assert!(Instant::now() < deadline, "other host did not publish");
        thread::sleep(Duration::from_millis(20));
    }

    // Report the old generation lost from a supervisor connection whose
    // response cannot be delivered; only that generation's host settles.
    let mut raw = UnixStream::connect(fixture.handle.control_path()).expect("raw supervisor");
    write_request(
        &mut raw,
        &ControlRequest::DomainHostLost {
            domain,
            lost_generation: host.host_generation,
        },
    )
    .expect("write host loss");
    raw.shutdown(std::net::Shutdown::Read)
        .expect("shutdown read");
    let status = wait_exit(&mut host.child, Duration::from_secs(5));
    assert!(status.success(), "lost host must settle cleanly: {status}");
    let _ = fs::remove_file(&host.x11_socket);
    let _ = fs::remove_file(&host.wayland_socket);
    let _ = fs::remove_file(&host.xauthority_path);
    drop(raw);

    assert!(
        other_child.try_wait().expect("try wait other").is_none(),
        "an unrelated domain host must survive another domain's loss"
    );
    match other_endpoints(&mut other_session) {
        ControlResponse::Endpoints { json } => {
            let view: EndpointView = serde_json::from_str(&json).expect("endpoints view");
            assert!(
                view.endpoints
                    .iter()
                    .all(|endpoint| endpoint.state == EndpointState::Ready),
                "the unrelated domain's endpoints must stay ready"
            );
        }
        other => panic!("the unrelated domain was disturbed: {other:?}"),
    }

    // A successor host takes the same domain's next generation on fresh
    // paths.
    let (_, successor_display) = unique_domain_and_display();
    let runtime = fixture
        .dir
        .path()
        .join(format!("runtime-{domain}-successor"));
    fs::create_dir_all(&runtime).expect("successor runtime dir");
    let wayland_socket = runtime.join("wayland-0");
    let cookie_file = runtime.join("cookie");
    fs::write(&cookie_file, &host.cookie).expect("successor cookie");
    let mut successor = spawn_host_process(
        domain,
        fixture.handle.host_control_path().as_path(),
        &wayland_socket,
        &cookie_file,
        successor_display,
    );
    let successor_pid = successor.id();
    let successor_identity = ProcessIdentity {
        pid: successor_pid,
        start_time: process_start_time(successor_pid).expect("successor start"),
        uid: getuid().as_raw(),
        supervised_instance: process_group(successor_pid).expect("successor group"),
    };
    let successor_start: HostStart = json(control_call(
        &mut host.supervisor,
        ControlRequest::StartDomainHost {
            domain,
            process_pid: successor_identity.pid,
            process_start_time: successor_identity.start_time,
            process_uid: successor_identity.uid,
            supervised_instance: successor_identity.supervised_instance,
        },
    ));
    let successor_view = loop {
        if let ControlResponse::Endpoints { json } = endpoints_call(&mut host.session, domain) {
            let view: EndpointView = serde_json::from_str(&json).expect("view");
            if view.host_generation == successor_start.host_generation
                && view
                    .endpoints
                    .iter()
                    .all(|endpoint| endpoint.state == EndpointState::Ready)
            {
                break view;
            }
        }
        if let Some(status) = successor.try_wait().expect("try wait successor") {
            panic!("successor host exited before publishing: {status}");
        }
        thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(
        successor_view.host_generation,
        successor_start.host_generation
    );

    // A late report for the already settled generation is refused and must
    // not close the live successor.
    assert_eq!(
        err_code(control_call(
            &mut host.supervisor,
            ControlRequest::DomainHostLost {
                domain,
                lost_generation: host.host_generation,
            },
        )),
        "stale_generation"
    );
    thread::sleep(Duration::from_millis(100));
    assert!(
        successor.try_wait().expect("try wait successor").is_none(),
        "a stale loss report must not close the successor host"
    );
    match endpoints_call(&mut host.session, domain) {
        ControlResponse::Endpoints { json } => {
            let view: EndpointView = serde_json::from_str(&json).expect("view");
            assert_eq!(view.host_generation, successor_start.host_generation);
            assert!(view
                .endpoints
                .iter()
                .all(|endpoint| endpoint.state == EndpointState::Ready));
        }
        other => panic!("successor endpoints were disturbed: {other:?}"),
    }

    // Retiring the successor with an undeliverable response still closes its
    // own host lane and leaves the unrelated domain running.
    let mut retire =
        UnixStream::connect(fixture.handle.control_path()).expect("raw supervisor retire");
    write_request(
        &mut retire,
        &ControlRequest::RetireDomain {
            domain,
            reason: "logout".to_string(),
        },
    )
    .expect("write retire");
    retire
        .shutdown(std::net::Shutdown::Read)
        .expect("shutdown read");
    let status = wait_exit(&mut successor, Duration::from_secs(5));
    assert!(status.success(), "successor must settle cleanly: {status}");
    assert!(
        other_child.try_wait().expect("try wait other").is_none(),
        "retiring one domain must not close another domain's host"
    );
    drop(retire);

    kill(Pid::from_raw(other_child.id() as i32), Signal::SIGTERM).expect("terminate other");
    let status = wait_exit(&mut other_child, Duration::from_secs(5));
    assert!(status.success(), "other host must settle cleanly: {status}");
    let other_x11 = x11_socket_path(Path::new("/tmp/.X11-unix"), other_display);
    let other_scope = HostScope {
        login_instance: other_login,
        login_generation: 1,
        domain: other_domain,
        seat: 1,
        uid: getuid().as_raw(),
    };
    let other_xauthority = restricted_xauthority_path(&other_scope);
    let _ = fs::remove_file(&other_x11);
    let _ = fs::remove_file(&other_wayland);
    let _ = fs::remove_file(&other_xauthority);
}

#[test]
fn renderer_replacement_then_host_loss_recovers_only_after_new_frame() {
    let fixture = managed_fixture();
    let mut supervisor =
        UnixStream::connect(fixture.handle.control_path()).expect("supervisor connect");
    assert!(matches!(
        control_call(
            &mut supervisor,
            ControlRequest::BindSupervisor {
                generation: SUPERVISOR_GENERATION,
            },
        ),
        ControlResponse::Ok { .. }
    ));
    let mut session =
        UnixStream::connect(fixture.handle.session_control_path()).expect("session connect");
    let sequence = NEXT.fetch_add(1, Ordering::SeqCst);
    let login_instance = 600_000 + sequence;
    let domain = 700_000 + sequence;
    let session_instance = 7;
    assert!(matches!(
        control_call(
            &mut supervisor,
            ControlRequest::GrantLogin {
                login_instance,
                login_generation: 1,
                domain,
                seat: 1,
                uid: getuid().as_raw(),
                authorized_outputs: None,
            },
        ),
        ControlResponse::Ok { .. }
    ));
    let pid = process::id();
    assert!(matches!(
        control_call(
            &mut supervisor,
            ControlRequest::BindSessionRole {
                binding: SessionBinding {
                    session_instance,
                    login_instance,
                    login_generation: 1,
                    domain,
                    uid: getuid().as_raw(),
                    role: SessionRole::SessionLauncher,
                    supervisor_instance: process_group(pid).expect("session group"),
                    pid,
                    start_time: process_start_time(pid).expect("session start"),
                },
            },
        ),
        ControlResponse::Ok { .. }
    ));
    let first = wait_ready_for(&mut session, login_instance, domain, session_instance, None);
    let scope = HostScope {
        login_instance,
        login_generation: 1,
        domain,
        seat: 1,
        uid: getuid().as_raw(),
    };
    let xauthority = restricted_xauthority_path(&scope);
    let first_display: u32 = first
        .endpoints
        .iter()
        .find(|endpoint| endpoint.protocol == Protocol::X11)
        .and_then(|endpoint| endpoint.address.clone())
        .expect("x11 address")
        .trim_start_matches(':')
        .parse()
        .expect("display number");
    let first_wayland = first
        .endpoints
        .iter()
        .find(|endpoint| endpoint.protocol == Protocol::Wayland)
        .and_then(|endpoint| endpoint.address.clone())
        .expect("wayland address");
    let first_cookie =
        read_xauthority_cookie(Path::new(&xauthority), first_display).expect("first cookie");
    let first_generation = first.host_generation;

    let old_peer = {
        let mut target = HostPeerTarget {
            supervisor: &mut supervisor,
            session: &mut session,
            domain,
            login_instance,
            session_instance,
            host_generation: first_generation,
            wayland_socket: PathBuf::from(&first_wayland),
            display_number: first_display,
            cookie: first_cookie,
        };
        let (old_peer, first_launch, first_identity) =
            spawn_confirmed_app_peer_in(&mut target, &first, "hold");
        let launched =
            present_and_interact_in(&fixture, &mut target, &first, first_launch, first_identity);
        assert_eq!(launched.phase, LaunchPhase::Interactive);
        assert_eq!(launched.host_generation, first_generation);
        old_peer
    };

    // C-R9 host loss: kill the real daemon-supervised host process. The old
    // application protocol connections must not survive and the daemon must
    // launch a replacement generation.
    let old_unused_credential =
        issue_domain_credential_for(&mut supervisor, login_instance, domain);
    let renderer_loss: RendererLoss = json(control_call(
        &mut supervisor,
        ControlRequest::DomainRendererLost {
            domain,
            host_generation: first_generation,
            renderer_generation: 1,
        },
    ));
    assert_eq!(renderer_loss.host_generation, first_generation);
    assert_eq!(renderer_loss.renderer_generation, 2);
    let after_renderer: EndpointView = json(endpoints_call_for(
        &mut session,
        login_instance,
        session_instance,
        domain,
    ));
    assert_eq!(after_renderer.host_generation, first_generation);
    assert_eq!(after_renderer.endpoints, first.endpoints);
    {
        let hosts = fixture.handle.domain_hosts();
        let guard = hosts.lock().expect("domain hosts");
        assert_eq!(
            guard
                .current_host(domain)
                .expect("renderer loss keeps host")
                .renderer_generation,
            2
        );
    }
    assert_eq!(
        fixture
            .handle
            .engine()
            .lock()
            .expect("engine")
            .renderer_generation_for(domain),
        2
    );

    let host_identity = {
        let hosts = fixture.handle.domain_hosts();
        let guard = hosts.lock().expect("domain hosts");
        guard
            .current_host(domain)
            .and_then(|record| record.process)
            .expect("daemon supervised host process")
    };
    kill(Pid::from_raw(host_identity.pid as i32), Signal::SIGKILL).expect("kill host");
    expect_app_peer_eof(old_peer);
    let second = wait_ready_for(
        &mut session,
        login_instance,
        domain,
        session_instance,
        Some(first_generation),
    );
    assert_ne!(second.host_generation, first_generation);

    let second_display: u32 = second
        .endpoints
        .iter()
        .find(|endpoint| endpoint.protocol == Protocol::X11)
        .and_then(|endpoint| endpoint.address.clone())
        .expect("x11 address")
        .trim_start_matches(':')
        .parse()
        .expect("display number");
    let second_wayland = second
        .endpoints
        .iter()
        .find(|endpoint| endpoint.protocol == Protocol::Wayland)
        .and_then(|endpoint| endpoint.address.clone())
        .expect("wayland address");
    assert_ne!(second_display, first_display);
    assert_ne!(second_wayland, first_wayland);
    let second_cookie =
        read_xauthority_cookie(Path::new(&xauthority), second_display).expect("replacement cookie");
    {
        let hosts = fixture.handle.domain_hosts();
        let guard = hosts.lock().expect("domain hosts");
        assert_eq!(
            guard
                .current_host(domain)
                .expect("replacement host")
                .renderer_generation,
            2,
            "the replacement host ledger must bind the current Renderer generation"
        );
    }
    let refused = Client::connect(ConnectOptions::new(
        fixture.handle.producer_path(),
        old_unused_credential.clone(),
    ));
    assert!(
        refused.is_err(),
        "a pre-renderer-replacement credential must remain refused"
    );

    let mut new_peer = {
        let mut target = HostPeerTarget {
            supervisor: &mut supervisor,
            session: &mut session,
            domain,
            login_instance,
            session_instance,
            host_generation: second.host_generation,
            wayland_socket: PathBuf::from(&second_wayland),
            display_number: second_display,
            cookie: second_cookie,
        };
        let (new_peer, second_launch, second_identity) =
            spawn_confirmed_app_peer_in(&mut target, &second, "hold");
        let launched = present_and_interact_in(
            &fixture,
            &mut target,
            &second,
            second_launch,
            second_identity,
        );
        assert_eq!(
            launched.phase,
            LaunchPhase::Interactive,
            "the replacement host must recover to interactive only after its own presented frame"
        );
        assert_eq!(launched.host_generation, second.host_generation);
        new_peer
    };
    assert_eq!(
        fixture
            .handle
            .engine()
            .lock()
            .expect("engine")
            .last_presentation(domain)
            .expect("replacement receipt")
            .renderer_generation,
        2
    );
    let refused_after = Client::connect(ConnectOptions::new(
        fixture.handle.producer_path(),
        old_unused_credential,
    ));
    assert!(
        refused_after.is_err(),
        "the old credential stays refused after the replacement host opens input"
    );
    let _ = new_peer.kill();
    let _ = new_peer.wait();
}
