use std::fs;
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd, FromRawFd};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{self, Child, Command, ExitStatus};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use nix::sys::signal::{kill, Signal};
use nix::unistd::{getgid, getuid, Pid};
use seatloom_core::{
    AuthDecision, AuthPermit, AuthRequest, AuthStage, Authenticator, GreeterPhase, OutputConfig,
    PendingAuthentication, SeatConfig, SeatState, UserIdentity, FOURCC_AR24, FOURCC_XR24,
};
use seatloom_domain_host::render_projection::{ProjectionError, SelectionOutcome};
use seatloom_domain_host::LaunchId;
use seatloom_domain_host::{
    layout_generation_token, read_x11_query_extension_reply, read_x11_setup_reply,
    read_xauthority_cookie, restricted_xauthority_path, x11_query_extension_request,
    x11_setup_request, x11_socket_path, BridgeState, BridgeStatus, EndpointState, EndpointView,
    HostGeneration, HostRenderError, HostScope, HostStart, LaunchPhase, LaunchRequest, LaunchSlot,
    LaunchView, PreparedLaunch, PresentationCommit, ProcessIdentity, Protocol, RendererLoss,
    SessionBinding, SessionRole, SupervisorBinding, X11SetupReply,
};
use seatloom_protocol::{pixel_bytes_digest, BufferDescriptor, PlaneDesc, Rect, SubmitBuffer};
use seatloom_sdk::{Client, ConnectOptions, EventKind};
use seatloomd::control::{read_response, write_request, ControlRequest, ControlResponse};
use seatloomd::display_manager::{DisplayManager, DisplayManagerConfig, DisplayOutput};
use seatloomd::domain::SUPERVISOR_GENERATION;
use seatloomd::frame_scheduling::{DeviceProfile, ProfileKey};
use seatloomd::gpu_workers::{ApiProof, FormatSupport, ProbeResult, RenderApi, RenderNode};
use seatloomd::host_render::{
    BackendSelectionModeWire, CapabilitySnapshotWire, SystemSnapshotWire, VisibleSizeWire,
};
use seatloomd::managed_session::DeviceNode;
use seatloomd::proc::{process_group, process_start_time};
use seatloomd::render_plane::{
    ManagedDeviceProfile, ProbeEvidence, RenderDeviceProvider, RenderPlane, SoftwareProbeRequest,
};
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
            settings_entry: None,
            display_min,
            display_max: display_min + 20,
            attach_timeout: Duration::from_secs(5),
            stop_timeout: Duration::from_secs(3),
        },
    )
    .expect("daemon starts");
    Fixture { dir, handle }
}

struct ControlledSoftwareProvider;

impl RenderDeviceProvider for ControlledSoftwareProvider {
    fn render_nodes(&self, _device: &DeviceNode) -> Vec<RenderNode> {
        Vec::new()
    }

    fn probe_software(&self, request: &SoftwareProbeRequest) -> Option<ProbeEvidence> {
        let proof = ApiProof {
            api: RenderApi::Software,
            fence_proven: true,
            acquire_proven: true,
            release_proven: true,
            formats: vec![
                FormatSupport {
                    fourcc: FOURCC_XR24,
                    modifier: 0,
                },
                FormatSupport {
                    fourcc: FOURCC_AR24,
                    modifier: 0,
                },
            ],
            sync_types: vec![1],
            max_width: 4096,
            max_height: 4096,
            effects: Vec::new(),
        };
        let profile = ManagedDeviceProfile {
            gpu_generation: 0,
            worker_generation: request.worker_generation,
            device_identity: request.device_identity.clone(),
            profile: DeviceProfile {
                key: ProfileKey {
                    gpu: 0,
                    api: "software".to_string(),
                    format: format!("{:08x}:{}", FOURCC_AR24, 0),
                    sync: "1".to_string(),
                },
                profile_version: 1,
                evidence_digest: "controlled-software-proof".to_string(),
                validated_at_ns: 1,
                submit_reserve_ns: 1_000_000,
                verified_cost_bound_ns: 1_000_000,
                target_ns: 10_000_000,
                max_queue_depth: 4,
            },
        };
        Some(ProbeEvidence {
            result: ProbeResult {
                proofs: Vec::new(),
                software: Some(proof),
            },
            profiles: vec![profile],
        })
    }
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
    // The host refreshes its confirmed-launch access once per loop turn, so a
    // peer that connects right after confirmation can be reset once before
    // the next refresh admits it; a real client reconnects the same way.
    let mut wayland = {
        let mut last_error = None;
        let mut connected = None;
        for _ in 0..40 {
            match exercise_wayland(&wayland_socket) {
                Ok(stream) => {
                    connected = Some(stream);
                    break;
                }
                Err(error) => {
                    last_error = Some(error);
                    thread::sleep(Duration::from_millis(25));
                }
            }
        }
        connected.unwrap_or_else(|| panic!("real Wayland handshake: {:?}", last_error))
    };
    if mode.starts_with("x11") {
        let (mut x11, resource_id_base) =
            exercise_x11(display, &cookie).expect("authenticated X11 client");
        assert_x11_setup_refused(display, &[0u8; 32])
            .expect("confirmed peer must read an explicit X11 SetupFailed reply");
        let window = resource_id_base | 2;
        x11.write_all(&x11_create_window_request(window, 320, 240))
            .expect("create X11 window");
        x11.write_all(&x11_map_window_request(window))
            .expect("map X11 window");
        fs::write(
            std::env::var("SEATLOOM_APP_PEER_RESULT").expect("result env"),
            format!("x11-window: {window}"),
        )
        .expect("write result");
        fs::write(
            std::env::var("SEATLOOM_APP_PEER_READY").expect("ready env"),
            b"ready",
        )
        .expect("write ready");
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
    let wayland_commits = exercise_wayland_multi_frame(&mut wayland);
    let (mut x11, _) = exercise_x11(display, &cookie).expect("authenticated X11 client");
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
    present_and_interact_in(
        fixture,
        &mut target,
        view,
        launch_id,
        peer_identity,
        Protocol::Wayland,
    )
}

fn present_and_interact_in(
    fixture: &Fixture,
    target: &mut HostPeerTarget<'_>,
    view: &EndpointView,
    launch_id: LaunchId,
    peer_identity: ProcessIdentity,
    protocol: Protocol,
) -> LaunchView {
    let endpoint = view
        .endpoints
        .iter()
        .find(|endpoint| endpoint.protocol == protocol)
        .expect("launch endpoint");
    wait_no_active_producer(fixture, target.domain);
    let credential =
        issue_domain_credential_for(target.supervisor, target.login_instance, target.domain);
    let min_revision = if protocol == Protocol::Wayland { 2 } else { 1 };
    let fact = wait_host_window_fact(fixture, target.domain, launch_id, min_revision);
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
        endpoint: endpoint.endpoint,
        protocol,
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

// The producer socket's EOF is observed asynchronously, so a launch that
// follows a previously presented one has to wait for the Engine route to
// clear before requesting a new credential.
fn wait_no_active_producer(fixture: &Fixture, domain: u64) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let clear = fixture
            .handle
            .engine()
            .lock()
            .expect("engine")
            .active_producer(domain)
            .is_none();
        if clear {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "the previous producer route stayed active for this domain"
        );
        thread::sleep(Duration::from_millis(10));
    }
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
    submit_frame_with_mark(
        fixture,
        credential,
        width,
        height,
        content_revision,
        identity,
        None,
    )
}

fn submit_frame_with_mark(
    fixture: &Fixture,
    credential: Vec<u8>,
    width: u32,
    height: u32,
    content_revision: u64,
    identity: Option<ManagedFrameIdentity>,
    mark: Option<u8>,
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
    if let Some(mark) = mark {
        use std::os::unix::fs::FileExt;
        file.write_at(&[mark], 0).expect("mark pixels");
    }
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
    let mut xdg_bind = Vec::new();
    xdg_bind.extend_from_slice(&3u32.to_ne_bytes());
    xdg_bind.extend_from_slice(&wl_string("xdg_wm_base"));
    xdg_bind.extend_from_slice(&1u32.to_ne_bytes());
    xdg_bind.extend_from_slice(&11u32.to_ne_bytes());
    stream.write_all(&wl_message(3, 0, &xdg_bind))?;
    let mut get_xdg_surface = Vec::new();
    get_xdg_surface.extend_from_slice(&12u32.to_ne_bytes());
    get_xdg_surface.extend_from_slice(&5u32.to_ne_bytes());
    stream.write_all(&wl_message(11, 2, &get_xdg_surface))?;
    stream.write_all(&wl_message(12, 1, &13u32.to_ne_bytes()))?;
    stream.write_all(&wl_message(5, 3, &6u32.to_ne_bytes()))?;
    stream.write_all(&wl_message(5, 6, &[]))?;
    let mut xdg_ready = false;
    let mut callback_done = false;
    let mut callback_deleted = false;
    while !(xdg_ready && callback_done && callback_deleted) {
        let (object, opcode, payload) = read_wl(&mut stream)?;
        if object == 12 && opcode == 0 {
            if !xdg_ready {
                let serial = wl_u32(&payload, 0).expect("configure serial");
                stream.write_all(&wl_message(12, 4, &serial.to_ne_bytes()))?;
                stream.write_all(&wl_message(5, 6, &[]))?;
                xdg_ready = true;
            }
        } else if object == 6 && opcode == 0 {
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

    let width = std::env::var("SEATLOOM_APP_PEER_WIDTH")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(320u32);
    let height = std::env::var("SEATLOOM_APP_PEER_HEIGHT")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(240u32);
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

fn exercise_x11(display_number: u32, cookie: &[u8]) -> io::Result<(UnixStream, u32)> {
    let (mut stream, resource_id_base) = authenticate_x11(display_number, cookie)?;
    for extension in ["XFIXES", "DAMAGE"] {
        stream.write_all(&x11_query_extension_request(extension))?;
        assert!(
            read_x11_query_extension_reply(&mut stream)?,
            "{extension} must be present"
        );
    }
    Ok((stream, resource_id_base))
}

fn authenticate_x11(display_number: u32, cookie: &[u8]) -> io::Result<(UnixStream, u32)> {
    let socket = x11_socket_path(Path::new("/tmp/.X11-unix"), display_number);
    let mut stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.set_write_timeout(Some(Duration::from_secs(3)))?;
    stream.write_all(&x11_setup_request(cookie))?;
    match read_x11_setup_reply(&mut stream)? {
        X11SetupReply::Success { resource_id_base } => Ok((stream, resource_id_base)),
        X11SetupReply::Failed { reason } => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("X11 setup refused: {reason}"),
        )),
    }
}

fn x11_wire_request(opcode: u8, data: u8, body: &[u8]) -> Vec<u8> {
    assert_eq!(body.len() % 4, 0, "X11 request bodies are word aligned");
    let units = ((body.len() + 4) / 4) as u16;
    let mut request = Vec::with_capacity(4 + body.len());
    request.push(opcode);
    request.push(data);
    request.extend_from_slice(&units.to_le_bytes());
    request.extend_from_slice(body);
    request
}

fn x11_create_window_request(window: u32, width: u16, height: u16) -> Vec<u8> {
    let mut body = Vec::with_capacity(32);
    body.extend_from_slice(&window.to_le_bytes());
    body.extend_from_slice(&0x25u32.to_le_bytes());
    body.extend_from_slice(&0i16.to_le_bytes());
    body.extend_from_slice(&0i16.to_le_bytes());
    body.extend_from_slice(&width.to_le_bytes());
    body.extend_from_slice(&height.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&1u16.to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes());
    x11_wire_request(1, 0, &body)
}

fn x11_map_window_request(window: u32) -> Vec<u8> {
    x11_wire_request(8, 0, &window.to_le_bytes())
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
        X11SetupReply::Success { .. } => Err(io::Error::other(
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
fn revoked_domain_host_opens_no_listener_before_the_install_fence() {
    let fixture = fixture();
    let (domain, display_number) = unique_domain_and_display();
    let runtime = fixture.dir.path().join(format!("runtime-{domain}"));
    fs::create_dir_all(&runtime).expect("runtime dir");
    let wayland_socket = runtime.join("wayland-0");
    let x11_socket = x11_socket_path(Path::new("/tmp/.X11-unix"), display_number);
    let cookie_file = runtime.join("cookie");
    fs::write(&cookie_file, b"fedcba9876543210fedcba9876543210").expect("cookie");

    let mut child = Command::new(env!("CARGO_BIN_EXE_seatloom-domain-host"))
        .arg("--domain")
        .arg(domain.to_string())
        .arg("--host-control-socket")
        .arg(fixture.handle.host_control_path())
        .arg("--wayland-socket")
        .arg(&wayland_socket)
        .arg("--x11-display")
        .arg(format!(":{display_number}"))
        .arg("--cookie-file")
        .arg(&cookie_file)
        .arg("--x07")
        .arg("--attach-timeout-ms")
        .arg("400")
        .spawn()
        .expect("spawn host binary");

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
                login_instance: 1,
                login_generation: 1,
                domain,
                seat: 1,
                uid: getuid().as_raw(),
                authorized_outputs: None,
            },
        ),
        ControlResponse::Ok { .. }
    ));
    // Revoke before the supervisor ever installs this process as the current
    // host: the child must never open an accepted-authentication listener.
    assert!(matches!(
        control_call(
            &mut supervisor,
            ControlRequest::RevokeDomain {
                domain,
                reason: "listener-fence".to_string(),
            },
        ),
        ControlResponse::Ok { .. }
    ));

    let xauthority_path = restricted_xauthority_path(&HostScope {
        login_instance: 1,
        login_generation: 1,
        domain,
        seat: 1,
        uid: getuid().as_raw(),
    });
    let deadline = Instant::now() + Duration::from_secs(5);
    while child.try_wait().expect("try wait").is_none() {
        assert!(
            !wayland_socket.exists(),
            "wayland listener opened before the install fence"
        );
        assert!(
            !x11_socket.exists(),
            "x11 listener opened before the install fence"
        );
        assert!(
            !Path::new(&xauthority_path).exists(),
            "xauthority opened before the install fence"
        );
        assert!(
            Instant::now() < deadline,
            "host did not time out on binding"
        );
        thread::sleep(Duration::from_millis(20));
    }
    let status = child.wait().expect("host wait");
    assert!(
        !status.success(),
        "a host that never bound must not report success: {status}"
    );
    assert!(!wayland_socket.exists(), "wayland socket was created");
    assert!(!x11_socket.exists(), "x11 socket was created");
    assert!(!Path::new(&xauthority_path).exists());
    {
        let hosts = fixture.handle.domain_hosts();
        let hosts = hosts.lock().expect("hosts");
        assert!(
            hosts.current_host(domain).is_none(),
            "a revoked generation must not be installed"
        );
    }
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
fn managed_daemon_reports_presentation_and_input_for_a_real_host_window() {
    let fixture = fixture();
    let (domain, display_number) = unique_domain_and_display();
    let mut host = start_running_host(&fixture, domain, display_number);
    let view = wait_ready(&mut host);
    let (mut app_peer, launch_id, _peer_identity) =
        spawn_confirmed_app_peer(&mut host, &view, "hold");
    let endpoint = view
        .endpoints
        .iter()
        .find(|endpoint| endpoint.protocol == Protocol::Wayland)
        .expect("wayland endpoint");
    let credential = issue_domain_credential_for(&mut host.supervisor, host.login_instance, domain);
    let fact = wait_host_window_fact(&fixture, domain, launch_id, 2);
    let host_generation =
        HostGeneration::from_bytes(fact.host_generation).expect("host generation");
    let _client = present_frame_with_identity(
        &fixture,
        credential,
        fact.width,
        fact.height,
        fact.content_revision,
        ManagedFrameIdentity {
            host_generation,
            launch_id,
            window: fact.window,
            view: fact.view,
            host_hit_revision: fact.revision,
        },
    );
    let mut manager = DisplayManager::with_authority(
        fixture.handle.engine(),
        vec![DisplayOutput {
            output_id: 1,
            width: 320,
            height: 240,
        }],
        DisplayManagerConfig {
            host_label: "managed-readback".to_string(),
            seat_name: "seat0".to_string(),
            pam_service: "seatloom".to_string(),
            session_command: None,
            session_args: Vec::new(),
            input_available: false,
            rescue_available: false,
            osk_available: false,
            preparation_timeout: Duration::from_secs(15),
            auth_timeout: Duration::from_secs(15),
            login_accept_timeout: Duration::from_secs(15),
            config_generation: "deployment".to_string(),
        },
        None,
        None,
        fixture.handle.trusted_input_handle(),
        Some(fixture.handle.display_commands()),
        fixture.handle.revocation_authority(),
    );
    manager.set_domain_hosts(fixture.handle.domain_hosts());
    let deadline = Instant::now() + Duration::from_secs(10);
    let launched = loop {
        manager.poll();
        let audit = fixture
            .handle
            .domain_hosts()
            .lock()
            .expect("domain hosts")
            .audit_launch(seatloomd::domain::self_peer(), launch_id)
            .expect("launch audit");
        if audit.phase == LaunchPhase::Interactive {
            break audit;
        }
        assert!(
            Instant::now() < deadline,
            "the managed daemon never read back the real window: {:?}",
            audit.phase
        );
        thread::sleep(Duration::from_millis(10));
    };
    assert_eq!(launched.phase, LaunchPhase::Interactive);
    assert_eq!(launched.window, Some(fact.window));
    assert_eq!(launched.view, Some(fact.view));
    assert_eq!(launched.endpoint, Some(endpoint.endpoint));
    assert_eq!(launched.protocol, Some(Protocol::Wayland));
    assert!(launched.frame_id.is_some());
    assert!(launched.presented_at_ns.is_some());
    assert!(launched.interactive);
    let _ = app_peer.kill();
    let _ = app_peer.wait();
}

#[test]
fn managed_render_sync_publishes_snapshot_and_host_reports_window_state() {
    let fixture = fixture();
    let (domain, display_number) = unique_domain_and_display();
    let mut host = start_running_host(&fixture, domain, display_number);
    let view = wait_ready(&mut host);
    let (mut app_peer, launch_id, _peer_identity) =
        spawn_confirmed_app_peer(&mut host, &view, "hold");
    let fact = wait_host_window_fact(&fixture, domain, launch_id, 2);
    let host_generation =
        HostGeneration::from_bytes(fact.host_generation).expect("host generation");
    thread::sleep(Duration::from_millis(100));
    assert!(
        host.child.try_wait().expect("try wait").is_none(),
        "the host binary exited after reporting window state"
    );
    let audit = fixture
        .handle
        .domain_hosts()
        .lock()
        .expect("domain hosts")
        .audit_launch(seatloomd::domain::self_peer(), launch_id)
        .expect("launch audit");
    assert_eq!(audit.phase, LaunchPhase::Dispatched);

    let mut plane = RenderPlane::with_provider(
        &[OutputConfig::standard("primary", 320, 240)],
        Arc::new(ControlledSoftwareProvider),
    );
    plane.login_domain(domain, 1);
    let device = DeviceNode {
        major: 226,
        minor: 0,
        rdev: 1,
        gpu_parent: Some(fixture.dir.path().join("gpu")),
        connectors: vec!["DP-1".to_string()],
    };
    let _ = plane.configure_managed_device(&device, &[1]);
    assert!(
        plane.render_path_available(),
        "the controlled software probe must establish a managed render path"
    );
    let plane = Arc::new(Mutex::new(plane));

    let hosts = fixture.handle.domain_hosts();
    let before = hosts
        .lock()
        .expect("domain hosts")
        .host_replay_device_projection(seatloomd::domain::self_peer(), domain, host_generation);
    assert!(
        matches!(before, Err(HostRenderError::DeviceNotActive)),
        "no device may be active before the managed snapshot reaches Host: {before:?}"
    );

    let mut manager = DisplayManager::with_authority(
        fixture.handle.engine(),
        vec![DisplayOutput {
            output_id: 1,
            width: 320,
            height: 240,
        }],
        DisplayManagerConfig {
            host_label: "managed-render".to_string(),
            seat_name: "seat0".to_string(),
            pam_service: "seatloom".to_string(),
            session_command: None,
            session_args: Vec::new(),
            input_available: false,
            rescue_available: false,
            osk_available: false,
            preparation_timeout: Duration::from_secs(15),
            auth_timeout: Duration::from_secs(15),
            login_accept_timeout: Duration::from_secs(15),
            config_generation: "deployment".to_string(),
        },
        None,
        None,
        fixture.handle.trusted_input_handle(),
        Some(fixture.handle.display_commands()),
        fixture.handle.revocation_authority(),
    );
    manager.set_domain_hosts(hosts.clone());
    manager.set_render_plane(plane.clone());
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        manager.poll();
        let replay = hosts
            .lock()
            .expect("domain hosts")
            .host_replay_device_projection(seatloomd::domain::self_peer(), domain, host_generation);
        if replay.is_ok() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the managed render snapshot never selected a device in Host: {replay:?}"
        );
        thread::sleep(Duration::from_millis(10));
    }

    let (candidates, topology_generation, current_generation) = {
        let plane = plane.lock().expect("render plane");
        (
            plane.render_host_candidates(domain, 1),
            plane.topology_generation(),
            plane.capability_revision(),
        )
    };
    assert!(
        !candidates.is_empty(),
        "the software path must publish a candidate"
    );
    let (output_generation, layout_generation) = {
        let engine = fixture.handle.engine();
        let engine = engine.lock().expect("engine");
        (
            u64::from(engine.output_generation(1).expect("output generation")),
            u64::from(engine.layout_generation()),
        )
    };
    let snapshot_wire = |candidates: Vec<seatloomd::host_render::SystemCandidateWire>,
                         generation: u64,
                         revision: u64| CapabilitySnapshotWire {
        snapshot: SystemSnapshotWire {
            schema_version: 1,
            capability_generation: generation,
            capability_revision: revision,
            topology_generation,
            candidates,
        },
        mode: BackendSelectionModeWire::Auto,
        output_id: 1,
        output_generation,
        layout_generation,
        visible_size: VisibleSizeWire {
            width: 320,
            height: 240,
        },
    };
    assert!(current_generation > 0, "capability generation must advance");
    let stale = snapshot_wire(candidates.clone(), current_generation - 1, 50_000);
    let stale_result = hosts
        .lock()
        .expect("domain hosts")
        .publish_capability_snapshot(seatloomd::domain::self_peer(), domain, stale.into_host());
    assert!(
        matches!(
            stale_result,
            Err(HostRenderError::Projection(
                ProjectionError::StaleGeneration
            ))
        ),
        "Host must reject a stale capability generation: {stale_result:?}"
    );

    let mut wrong_candidates = candidates;
    for candidate in &mut wrong_candidates {
        candidate.domain_bindings.clear();
    }
    let wrong = snapshot_wire(wrong_candidates, current_generation, 50_001);
    let outcome = hosts
        .lock()
        .expect("domain hosts")
        .publish_capability_snapshot(seatloomd::domain::self_peer(), domain, wrong.into_host())
        .expect("wrong-path snapshot is accepted but selects nothing");
    assert!(
        matches!(outcome, SelectionOutcome::Disabled { .. }),
        "a candidate bound to another domain must not be selectable: {outcome:?}"
    );
    let after_wrong = hosts
        .lock()
        .expect("domain hosts")
        .host_replay_device_projection(seatloomd::domain::self_peer(), domain, host_generation);
    assert!(
        matches!(after_wrong, Err(HostRenderError::DeviceNotActive)),
        "a wrong-path snapshot must leave no render device: {after_wrong:?}"
    );
    let _ = app_peer.kill();
    let _ = app_peer.wait();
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
fn x11_window_fact_advances_its_own_launch_only_after_presentation() {
    let fixture = fixture();
    let (domain, display_number) = unique_domain_and_display();
    let mut host = start_running_host(&fixture, domain, display_number);
    let view = wait_ready(&mut host);
    let (app_peer, launch_id, peer_identity) = spawn_confirmed_app_peer(&mut host, &view, "x11");
    let fact = wait_host_window_fact(&fixture, domain, launch_id, 1);
    assert_ne!(fact.window, 0);
    assert_ne!(fact.view, 0);
    assert_eq!(fact.width, 320);
    assert_eq!(fact.height, 240);
    assert_eq!(fact.revision, 1);
    assert_eq!(fact.content_revision, 1);
    assert_eq!(
        fact.content_digest,
        pixel_bytes_digest(&vec![0u8; 320 * 240 * 4]).expect("zero frame digest")
    );

    // The attributed window and artifact are not a presentation: the launch
    // stays dispatched until the system receipt matches this exact window.
    let before: LaunchView = json(control_call(
        &mut host.supervisor,
        ControlRequest::GetLaunch {
            session_instance: 7,
            login_instance: 1,
            login_generation: 1,
            domain,
            launch_id,
        },
    ));
    assert_eq!(before.phase, LaunchPhase::Dispatched);
    assert_eq!(before.window, None);

    let launched = {
        let mut target = HostPeerTarget::from_running_host(&mut host);
        present_and_interact_in(
            &fixture,
            &mut target,
            &view,
            launch_id,
            peer_identity,
            Protocol::X11,
        )
    };
    assert_eq!(launched.phase, LaunchPhase::Interactive);
    assert_eq!(launched.window, Some(fact.window));
    assert_eq!(launched.view, Some(fact.view));

    kill(Pid::from_raw(host.child.id() as i32), Signal::SIGTERM).expect("terminate host");
    let status = wait_exit(&mut host.child, Duration::from_secs(5));
    assert!(status.success(), "host must settle cleanly: {status}");
    expect_app_peer_eof(app_peer);
    let _ = fs::remove_file(&host.x11_socket);
    let _ = fs::remove_file(&host.wayland_socket);
    let _ = fs::remove_file(&host.xauthority_path);
}

#[test]
fn two_same_domain_x11_launches_cannot_settle_each_other() {
    let fixture = fixture();
    let (domain, display_number) = unique_domain_and_display();
    let mut host = start_running_host(&fixture, domain, display_number);
    let view = wait_ready(&mut host);
    let (first_peer, first_launch, first_identity) =
        spawn_confirmed_app_peer(&mut host, &view, "x11-first");
    let (second_peer, second_launch, second_identity) =
        spawn_confirmed_app_peer(&mut host, &view, "x11-second");
    let first_fact = wait_host_window_fact(&fixture, domain, first_launch, 1);
    let second_fact = wait_host_window_fact(&fixture, domain, second_launch, 1);
    assert_ne!(first_fact.window, second_fact.window);

    let first_launched = {
        let mut target = HostPeerTarget::from_running_host(&mut host);
        present_and_interact_in(
            &fixture,
            &mut target,
            &view,
            first_launch,
            first_identity,
            Protocol::X11,
        )
    };
    assert_eq!(first_launched.phase, LaunchPhase::Interactive);
    assert_eq!(first_launched.window, Some(first_fact.window));
    let second_before: LaunchView = json(control_call(
        &mut host.supervisor,
        ControlRequest::GetLaunch {
            session_instance: 7,
            login_instance: 1,
            login_generation: 1,
            domain,
            launch_id: second_launch,
        },
    ));
    assert_eq!(second_before.phase, LaunchPhase::Dispatched);
    assert_eq!(second_before.window, None);

    let second_launched = {
        let mut target = HostPeerTarget::from_running_host(&mut host);
        present_and_interact_in(
            &fixture,
            &mut target,
            &view,
            second_launch,
            second_identity,
            Protocol::X11,
        )
    };
    assert_eq!(second_launched.phase, LaunchPhase::Interactive);
    assert_eq!(second_launched.window, Some(second_fact.window));

    kill(Pid::from_raw(host.child.id() as i32), Signal::SIGTERM).expect("terminate host");
    let status = wait_exit(&mut host.child, Duration::from_secs(5));
    assert!(status.success(), "host must settle cleanly: {status}");
    expect_app_peer_eof(first_peer);
    expect_app_peer_eof(second_peer);
    let _ = fs::remove_file(&host.x11_socket);
    let _ = fs::remove_file(&host.wayland_socket);
    let _ = fs::remove_file(&host.xauthority_path);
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
fn committed_pixels_that_never_reach_the_output_do_not_present_the_first_window() {
    let fixture = fixture();
    let (domain, display_number) = unique_domain_and_display();
    let mut host = start_running_host(&fixture, domain, display_number);
    let view = wait_ready(&mut host);
    let (app_peer, launch_id, _) = spawn_confirmed_app_peer(&mut host, &view, "hold");
    let credential = issue_domain_credential(&mut host.supervisor, domain);
    // The host observed the app's committed frame, so the window fact exists;
    // the submitted pixels differ from the committed app buffer, so no frame
    // carrying those pixels actually reaches output presentation.
    let fact = wait_host_window_fact(&fixture, domain, launch_id, 2);
    let (_client, result) = submit_frame_with_mark(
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
            host_hit_revision: fact.revision,
        }),
        Some(0x7f),
    );
    assert!(
        result.is_err(),
        "a frame whose pixels never entered the output must not be presented"
    );
    {
        let engine = fixture.handle.engine();
        let engine = engine.lock().expect("engine");
        assert!(engine.last_presentation(domain).is_none());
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
    assert!(!launched.interactive);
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
        let launched = present_and_interact_in(
            &fixture,
            &mut target,
            &first,
            first_launch,
            first_identity,
            Protocol::Wayland,
        );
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
            Protocol::Wayland,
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

fn managed_readback_manager(fixture: &Fixture) -> DisplayManager {
    DisplayManager::with_authority(
        fixture.handle.engine(),
        vec![DisplayOutput {
            output_id: 1,
            width: 320,
            height: 240,
        }],
        DisplayManagerConfig {
            host_label: "managed-readback".to_string(),
            seat_name: "seat0".to_string(),
            pam_service: "seatloom".to_string(),
            session_command: None,
            session_args: Vec::new(),
            input_available: false,
            rescue_available: false,
            osk_available: false,
            preparation_timeout: Duration::from_secs(15),
            auth_timeout: Duration::from_secs(15),
            login_accept_timeout: Duration::from_secs(15),
            config_generation: "deployment".to_string(),
        },
        None,
        None,
        fixture.handle.trusted_input_handle(),
        Some(fixture.handle.display_commands()),
        fixture.handle.revocation_authority(),
    )
}

#[test]
fn managed_daemon_settles_each_launch_flip_confirmed_before_the_next_poll() {
    let fixture = fixture();
    let (domain, display_number) = unique_domain_and_display();
    let mut host = start_running_host(&fixture, domain, display_number);
    let view = wait_ready(&mut host);
    let (first_peer, first_launch, _first_identity) =
        spawn_confirmed_app_peer(&mut host, &view, "x11-first");
    let (second_peer, second_launch, _second_identity) =
        spawn_confirmed_app_peer(&mut host, &view, "x11-second");
    let first_fact = wait_host_window_fact(&fixture, domain, first_launch, 1);
    let second_fact = wait_host_window_fact(&fixture, domain, second_launch, 1);
    assert_ne!(first_fact.window, second_fact.window);

    // Launch A flips and its producer goes away without redrawing again.
    wait_no_active_producer(&fixture, domain);
    let first_credential =
        issue_domain_credential_for(&mut host.supervisor, host.login_instance, domain);
    let first_client = present_frame_with_identity(
        &fixture,
        first_credential,
        first_fact.width,
        first_fact.height,
        first_fact.content_revision,
        ManagedFrameIdentity {
            host_generation: host.host_generation,
            launch_id: first_launch,
            window: first_fact.window,
            view: first_fact.view,
            host_hit_revision: first_fact.revision,
        },
    );
    drop(first_client);
    wait_no_active_producer(&fixture, domain);

    // Launch B flips in the same domain before any poll reads A back.
    let second_credential =
        issue_domain_credential_for(&mut host.supervisor, host.login_instance, domain);
    let _second_client = present_frame_with_identity(
        &fixture,
        second_credential,
        second_fact.width,
        second_fact.height,
        second_fact.content_revision,
        ManagedFrameIdentity {
            host_generation: host.host_generation,
            launch_id: second_launch,
            window: second_fact.window,
            view: second_fact.view,
            host_hit_revision: second_fact.revision,
        },
    );
    assert_eq!(
        fixture
            .handle
            .engine()
            .lock()
            .expect("engine")
            .last_presentation(domain)
            .expect("newest receipt")
            .launch_id,
        second_launch.as_bytes()
    );

    let mut manager = managed_readback_manager(&fixture);
    manager.set_domain_hosts(fixture.handle.domain_hosts());
    let deadline = Instant::now() + Duration::from_secs(10);
    let second_launched = loop {
        manager.poll();
        let second = fixture
            .handle
            .domain_hosts()
            .lock()
            .expect("domain hosts")
            .audit_launch(seatloomd::domain::self_peer(), second_launch)
            .expect("second launch audit");
        if second.phase == LaunchPhase::Interactive {
            break second;
        }
        assert!(
            Instant::now() < deadline,
            "the later launch never reached interactive: {:?}",
            second.phase
        );
        thread::sleep(Duration::from_millis(10));
    };
    let first_launched = fixture
        .handle
        .domain_hosts()
        .lock()
        .expect("domain hosts")
        .audit_launch(seatloomd::domain::self_peer(), first_launch)
        .expect("first launch audit");
    assert!(
        !first_launched.interactive,
        "the domain input gate belongs to the later launch's frame"
    );
    assert_eq!(
        first_launched.phase,
        LaunchPhase::Presented,
        "the earlier launch's confirmed presentation must not be overwritten by the later one"
    );
    assert_eq!(first_launched.window, Some(first_fact.window));
    assert_eq!(first_launched.view, Some(first_fact.view));
    assert!(first_launched.frame_id.is_some());
    assert!(first_launched.presented_at_ns.is_some());
    assert_eq!(second_launched.phase, LaunchPhase::Interactive);
    assert_eq!(second_launched.window, Some(second_fact.window));
    assert_eq!(second_launched.view, Some(second_fact.view));
    assert!(second_launched.interactive);

    kill(Pid::from_raw(host.child.id() as i32), Signal::SIGTERM).expect("terminate host");
    let status = wait_exit(&mut host.child, Duration::from_secs(5));
    assert!(status.success(), "host must settle cleanly: {status}");
    expect_app_peer_eof(first_peer);
    expect_app_peer_eof(second_peer);
    let _ = fs::remove_file(&host.x11_socket);
    let _ = fs::remove_file(&host.wayland_socket);
    let _ = fs::remove_file(&host.xauthority_path);
}

#[test]
fn poll_yields_to_a_held_engine_lock_and_settles_the_pending_record_after_release() {
    let fixture = fixture();
    let (domain, display_number) = unique_domain_and_display();
    let mut host = start_running_host(&fixture, domain, display_number);
    let view = wait_ready(&mut host);
    let (mut app_peer, launch_id, _peer_identity) =
        spawn_confirmed_app_peer(&mut host, &view, "hold");
    let credential = issue_domain_credential_for(&mut host.supervisor, host.login_instance, domain);
    let fact = wait_host_window_fact(&fixture, domain, launch_id, 2);
    let host_generation =
        HostGeneration::from_bytes(fact.host_generation).expect("host generation");
    let _client = present_frame_with_identity(
        &fixture,
        credential,
        fact.width,
        fact.height,
        fact.content_revision,
        ManagedFrameIdentity {
            host_generation,
            launch_id,
            window: fact.window,
            view: fact.view,
            host_hit_revision: fact.revision,
        },
    );
    let mut manager = managed_readback_manager(&fixture);
    manager.set_domain_hosts(fixture.handle.domain_hosts());

    let engine_for_holder = fixture.handle.engine().clone();
    let (acquired_tx, acquired_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let holder = thread::spawn(move || {
        let _guard = engine_for_holder.lock().expect("engine held by holder");
        let _ = acquired_tx.send(());
        let _ = release_rx.recv_timeout(Duration::from_secs(5));
    });
    acquired_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("holder acquired the Engine lock");

    let poll_started = Instant::now();
    manager.poll();
    assert!(
        poll_started.elapsed() < Duration::from_millis(2000),
        "poll waited for the held Engine lock instead of yielding: {:?}",
        poll_started.elapsed()
    );
    let held_phase = fixture
        .handle
        .domain_hosts()
        .lock()
        .expect("domain hosts")
        .audit_launch(seatloomd::domain::self_peer(), launch_id)
        .expect("launch audit")
        .phase;
    assert_eq!(
        held_phase,
        LaunchPhase::Dispatched,
        "a held Engine lock must leave the pending receipt for the next poll"
    );

    let _ = release_tx.send(());
    holder.join().expect("holder");
    let deadline = Instant::now() + Duration::from_secs(10);
    let launched = loop {
        manager.poll();
        let audit = fixture
            .handle
            .domain_hosts()
            .lock()
            .expect("domain hosts")
            .audit_launch(seatloomd::domain::self_peer(), launch_id)
            .expect("launch audit");
        if audit.phase == LaunchPhase::Interactive {
            break audit;
        }
        assert!(
            Instant::now() < deadline,
            "the pending receipt was not settled after the Engine lock was released: {:?}",
            audit.phase
        );
        thread::sleep(Duration::from_millis(10));
    };
    assert_eq!(launched.phase, LaunchPhase::Interactive);
    assert!(launched.interactive);
    let _ = app_peer.kill();
    let _ = app_peer.wait();
}

fn launch_endpoints(view: &EndpointView) -> (u32, PathBuf) {
    let x11 = view
        .endpoints
        .iter()
        .find(|endpoint| endpoint.protocol == Protocol::X11)
        .and_then(|endpoint| endpoint.address.clone())
        .expect("x11 address");
    let display: u32 = x11.trim_start_matches(':').parse().expect("display number");
    let wayland = view
        .endpoints
        .iter()
        .find(|endpoint| endpoint.protocol == Protocol::Wayland)
        .and_then(|endpoint| endpoint.address.clone())
        .expect("wayland address");
    (display, PathBuf::from(wayland))
}

#[test]
fn host_recovery_settles_a_single_presented_frame_at_interactive() {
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
    let login_instance = 620_000 + sequence;
    let domain = 720_000 + sequence;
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
    let scope = HostScope {
        login_instance,
        login_generation: 1,
        domain,
        seat: 1,
        uid: getuid().as_raw(),
    };
    let xauthority = restricted_xauthority_path(&scope);
    let mut manager = managed_readback_manager(&fixture);
    manager.set_domain_hosts(fixture.handle.domain_hosts());

    let first = wait_ready_for(&mut session, login_instance, domain, session_instance, None);
    let first_generation = first.host_generation;
    let (first_display, first_wayland) = launch_endpoints(&first);
    let first_cookie =
        read_xauthority_cookie(Path::new(&xauthority), first_display).expect("first cookie");
    let (first_peer, _first_client) = {
        let mut target = HostPeerTarget {
            supervisor: &mut supervisor,
            session: &mut session,
            domain,
            login_instance,
            session_instance,
            host_generation: first_generation,
            wayland_socket: first_wayland,
            display_number: first_display,
            cookie: first_cookie,
        };
        let (peer, launch, _identity) = spawn_confirmed_app_peer_in(&mut target, &first, "hold");
        wait_no_active_producer(&fixture, domain);
        let credential = issue_domain_credential_for(target.supervisor, login_instance, domain);
        let fact = wait_host_window_fact(&fixture, domain, launch, 2);
        let host_generation =
            HostGeneration::from_bytes(fact.host_generation).expect("host generation");
        let client = present_frame_with_identity(
            &fixture,
            credential,
            fact.width,
            fact.height,
            fact.content_revision,
            ManagedFrameIdentity {
                host_generation,
                launch_id: launch,
                window: fact.window,
                view: fact.view,
                host_hit_revision: fact.revision,
            },
        );
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            manager.poll();
            let audit = fixture
                .handle
                .domain_hosts()
                .lock()
                .expect("domain hosts")
                .audit_launch(seatloomd::domain::self_peer(), launch)
                .expect("first launch audit");
            if audit.phase == LaunchPhase::Interactive {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "the first window never opened the ordinary route: {:?}",
                audit.phase
            );
            thread::sleep(Duration::from_millis(10));
        }
        (peer, client)
    };

    // C-R9 host loss: the replacement host generation has to reopen the
    // ordinary input route from its own first presented frame.
    let host_identity = {
        let hosts = fixture.handle.domain_hosts();
        let guard = hosts.lock().expect("domain hosts");
        guard
            .current_host(domain)
            .and_then(|record| record.process)
            .expect("daemon supervised host process")
    };
    kill(Pid::from_raw(host_identity.pid as i32), Signal::SIGKILL).expect("kill host");
    expect_app_peer_eof(first_peer);
    let second = wait_ready_for(
        &mut session,
        login_instance,
        domain,
        session_instance,
        Some(first_generation),
    );
    let second_generation = second.host_generation;
    let (second_display, second_wayland) = launch_endpoints(&second);
    let second_cookie =
        read_xauthority_cookie(Path::new(&xauthority), second_display).expect("second cookie");
    {
        let mut target = HostPeerTarget {
            supervisor: &mut supervisor,
            session: &mut session,
            domain,
            login_instance,
            session_instance,
            host_generation: second_generation,
            wayland_socket: second_wayland,
            display_number: second_display,
            cookie: second_cookie,
        };
        let (mut peer, launch, _identity) =
            spawn_confirmed_app_peer_in(&mut target, &second, "hold");
        wait_no_active_producer(&fixture, domain);
        let credential = issue_domain_credential_for(target.supervisor, login_instance, domain);
        let fact = wait_host_window_fact(&fixture, domain, launch, 2);
        let host_generation =
            HostGeneration::from_bytes(fact.host_generation).expect("host generation");
        assert_eq!(host_generation, second_generation);
        let _client = present_frame_with_identity(
            &fixture,
            credential,
            fact.width,
            fact.height,
            fact.content_revision,
            ManagedFrameIdentity {
                host_generation,
                launch_id: launch,
                window: fact.window,
                view: fact.view,
                host_hit_revision: fact.revision,
            },
        );
        let dispatched = fixture
            .handle
            .domain_hosts()
            .lock()
            .expect("domain hosts")
            .audit_launch(seatloomd::domain::self_peer(), launch)
            .expect("recovery launch audit");
        assert_eq!(
            dispatched.phase,
            LaunchPhase::Dispatched,
            "no external Record* may advance the recovery launch before the poll read-back"
        );
        let deadline = Instant::now() + Duration::from_secs(10);
        let launched = loop {
            manager.poll();
            let audit = fixture
                .handle
                .domain_hosts()
                .lock()
                .expect("domain hosts")
                .audit_launch(seatloomd::domain::self_peer(), launch)
                .expect("recovery launch audit");
            if audit.phase == LaunchPhase::Interactive {
                break audit;
            }
            assert!(
                Instant::now() < deadline,
                "one frame from the replacement host never reached interactive: {:?}",
                audit.phase
            );
            thread::sleep(Duration::from_millis(10));
        };
        assert!(launched.interactive);
        assert_eq!(launched.host_generation, second_generation);
        assert_eq!(launched.window, Some(fact.window));
        assert_eq!(launched.view, Some(fact.view));
        assert!(launched.frame_id.is_some());
        assert!(launched.presented_at_ns.is_some());
        let gate = fixture
            .handle
            .engine()
            .lock()
            .expect("engine")
            .input_gate(domain);
        assert!(
            gate.ordinary_input_open,
            "the recovery frame must reopen the ordinary input route"
        );
        assert_eq!(gate.domain, Some(domain));
        assert_eq!(gate.presented_frame_id, launched.frame_id);
        assert_eq!(
            gate.presentation_sequence,
            launched.presentation_sequence.unwrap_or(0)
        );
        let _ = peer.kill();
        let _ = peer.wait();
    }
}

fn formal_fixture() -> Fixture {
    let sequence = MANAGED_SEQ.fetch_add(1, Ordering::SeqCst);
    let dir = tempfile::tempdir().expect("temp dir");
    let display_min = 45_000 + (sequence as u32) * 50;
    let mut outputs = vec![OutputConfig::standard("primary", 640, 480)];
    seatloomd::apply_composition_mode(&mut outputs, seatloomd::DEFAULT_COMPOSITION_MODE)
        .expect("composition mode");
    let seat = SeatConfig {
        seat_id: 1,
        outputs,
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
            settings_entry: None,
            display_min,
            display_max: display_min + 20,
            attach_timeout: Duration::from_secs(5),
            stop_timeout: Duration::from_secs(3),
        },
    )
    .expect("daemon starts");
    Fixture { dir, handle }
}

/// What the formal session recorded after the daemon bound it and it prepared
/// its launch slot. External requesters use the same facts so their probes
/// reach the authorization checks instead of failing on stale inputs.
#[derive(serde::Serialize, serde::Deserialize)]
struct FormalLaunchRecord {
    launch_id: LaunchId,
    launch_slot: LaunchSlot,
    host_generation: HostGeneration,
    authority_generation: u32,
    revision: u64,
    login_instance: u64,
    login_generation: u32,
    domain: u64,
    session_instance: u64,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct ExternalRequestOutcome {
    bind_session_role: String,
    confirm_launch: String,
    get_endpoints: String,
    prepare_launch: String,
    launch_supervised: String,
    get_launch: String,
}

struct FormalLoginAuth {
    artifact_dir: PathBuf,
}

struct FormalPendingLogin {
    artifact_dir: PathBuf,
}

impl PendingAuthentication for FormalPendingLogin {
    fn finish(self: Box<Self>, permit: &mut dyn AuthPermit) -> AuthDecision {
        let mut opened = || 0;
        if permit.permit(AuthStage::Credentials, &mut opened).is_none()
            || permit.permit(AuthStage::Session, &mut opened).is_none()
        {
            return AuthDecision::Unavailable("attempt is no longer current".to_string());
        }
        AuthDecision::Success {
            identity: UserIdentity {
                name: "alice".to_string(),
                uid: getuid().as_raw(),
                gid: getgid().as_raw(),
                home: PathBuf::from("/"),
                shell: PathBuf::from("/bin/sh"),
                pam_env: vec![(
                    "SEATLOOM_TEST_ARTIFACT_DIR".to_string(),
                    self.artifact_dir.to_string_lossy().into_owned(),
                )],
            },
            session: None,
        }
    }
}

impl Authenticator for FormalLoginAuth {
    fn start(&self, _request: AuthRequest) -> Result<Box<dyn PendingAuthentication>, String> {
        Ok(Box::new(FormalPendingLogin {
            artifact_dir: self.artifact_dir.clone(),
        }))
    }
}

fn formal_key_code(character: char) -> Option<u32> {
    Some(match character {
        'a' => 30,
        'c' => 46,
        'e' => 18,
        'h' => 35,
        'i' => 23,
        'l' => 38,
        'n' => 49,
        'r' => 19,
        't' => 20,
        'u' => 22,
        '2' => 3,
        _ => return None,
    })
}

fn tap_formal_key(manager: &mut DisplayManager, code: u32) {
    let (challenge_id, challenge_generation) = manager
        .view()
        .challenge()
        .map(|challenge| (challenge.id, challenge.generation))
        .unwrap_or((0, 0));
    for pressed in [true, false] {
        manager.handle_event(&seatloomd::control::TrustedInputEvent {
            challenge_id,
            challenge_generation,
            device_id: 1,
            kind: "key".to_string(),
            code,
            pressed,
            x: 0,
            y: 0,
            contact_id: 0,
            phase: "none".to_string(),
        });
    }
}

fn type_formal_text(manager: &mut DisplayManager, text: &str) {
    for character in text.chars() {
        if let Some(code) = formal_key_code(character) {
            tap_formal_key(manager, code);
        }
    }
}

fn submit_formal_credentials(manager: &mut DisplayManager, account: &str) {
    type_formal_text(manager, account);
    tap_formal_key(manager, 28);
    type_formal_text(manager, "hunter2");
    tap_formal_key(manager, 28);
}

/// Child entry point: the real session process started by
/// `ProcessSessionLauncher` for the formal display-manager path. It completes
/// the credential handshake, then drives the launch protocol through the
/// session control socket the way a login session must.
#[test]
fn formal_session_agent_entry() {
    let Ok(artifact_dir) = std::env::var("SEATLOOM_TEST_ARTIFACT_DIR") else {
        return;
    };
    let artifact_dir = PathBuf::from(artifact_dir);
    let login_instance: u64 = std::env::var("SEATLOOM_LOGIN_INSTANCE")
        .expect("login instance")
        .parse()
        .expect("login instance number");
    let login_generation: u32 = std::env::var("SEATLOOM_LOGIN_GENERATION")
        .expect("login generation")
        .parse()
        .expect("login generation number");
    let domain: u64 = std::env::var("SEATLOOM_DOMAIN")
        .expect("domain")
        .parse()
        .expect("domain number");
    let session_instance: u64 = std::env::var("SEATLOOM_SESSION_INSTANCE")
        .expect("session instance")
        .parse()
        .expect("session instance number");
    let control_socket =
        PathBuf::from(std::env::var("SEATLOOM_SESSION_CONTROL_SOCKET").expect("control socket"));

    let mut handshake = unsafe { UnixStream::from_raw_fd(3) };
    let mut descendant = Command::new("/bin/sleep")
        .arg("60")
        .spawn()
        .expect("session descendant");
    writeln!(handshake, "{}", descendant.id()).expect("report session descendant");
    let mut credential = Vec::new();
    handshake
        .read_to_end(&mut credential)
        .expect("read session credential");
    assert!(
        !credential.is_empty(),
        "the session handshake must deliver a credential"
    );
    drop(handshake);

    let mut session = UnixStream::connect(&control_socket).expect("session control connect");
    let deadline = Instant::now() + Duration::from_secs(20);
    let view: EndpointView = loop {
        if let ControlResponse::Endpoints { json } = control_call(
            &mut session,
            ControlRequest::GetEndpoints {
                session_instance,
                login_instance,
                login_generation,
                domain,
            },
        ) {
            let view: EndpointView = serde_json::from_str(&json).expect("endpoints json");
            if view
                .endpoints
                .iter()
                .all(|endpoint| endpoint.state == EndpointState::Ready)
            {
                break view;
            }
        }
        assert!(
            Instant::now() < deadline,
            "the session never saw ready domain endpoints"
        );
        thread::sleep(Duration::from_millis(20));
    };

    let launch_id = LaunchId::random();
    let prepared: PreparedLaunch = json(control_call(
        &mut session,
        ControlRequest::PrepareLaunch {
            session_instance,
            request: LaunchRequest {
                login_instance,
                login_generation,
                domain,
                launch_id,
                host_generation: view.host_generation,
                authority_generation: view.authority_generation,
                revision: view.revision,
                endpoint: None,
            },
        },
    ));
    let record = FormalLaunchRecord {
        launch_id,
        launch_slot: prepared.launch_slot,
        host_generation: view.host_generation,
        authority_generation: view.authority_generation,
        revision: view.revision,
        login_instance,
        login_generation,
        domain,
        session_instance,
    };
    fs::write(
        artifact_dir.join("session-launch.json"),
        serde_json::to_vec(&record).expect("launch record json"),
    )
    .expect("write launch record");

    let (display_number, wayland_socket) = launch_endpoints(&view);
    let xauthority_path = view
        .endpoints
        .iter()
        .find(|endpoint| endpoint.protocol == Protocol::X11)
        .and_then(|endpoint| endpoint.xauthority_path.clone())
        .expect("x11 xauthority path");
    let cookie_deadline = Instant::now() + Duration::from_secs(10);
    let cookie = loop {
        match read_xauthority_cookie(Path::new(&xauthority_path), display_number) {
            Ok(cookie) if !cookie.is_empty() => break cookie,
            _ => {
                assert!(
                    Instant::now() < cookie_deadline,
                    "the host never published an X11 cookie"
                );
                thread::sleep(Duration::from_millis(10));
            }
        }
    };
    let cookie_hex: String = cookie.iter().map(|byte| format!("{byte:02x}")).collect();

    let executable = std::env::current_exe().expect("test executable");
    let environment = vec![
        ("SEATLOOM_APP_PEER_MODE".to_string(), "hold".to_string()),
        (
            "SEATLOOM_APP_PEER_GATE".to_string(),
            artifact_dir.join("app-gate").to_string_lossy().into_owned(),
        ),
        (
            "SEATLOOM_APP_PEER_READY".to_string(),
            artifact_dir
                .join("app-ready")
                .to_string_lossy()
                .into_owned(),
        ),
        (
            "SEATLOOM_APP_PEER_RESULT".to_string(),
            artifact_dir
                .join("app-result")
                .to_string_lossy()
                .into_owned(),
        ),
        (
            "SEATLOOM_APP_PEER_CONTINUE".to_string(),
            artifact_dir
                .join("app-continue")
                .to_string_lossy()
                .into_owned(),
        ),
        (
            "SEATLOOM_APP_PEER_CONTINUED".to_string(),
            artifact_dir
                .join("app-continued")
                .to_string_lossy()
                .into_owned(),
        ),
        (
            "SEATLOOM_APP_PEER_WAYLAND".to_string(),
            wayland_socket.to_string_lossy().into_owned(),
        ),
        (
            "SEATLOOM_APP_PEER_DISPLAY".to_string(),
            display_number.to_string(),
        ),
        ("SEATLOOM_APP_PEER_COOKIE".to_string(), cookie_hex),
        ("SEATLOOM_APP_PEER_WIDTH".to_string(), "640".to_string()),
        ("SEATLOOM_APP_PEER_HEIGHT".to_string(), "480".to_string()),
    ];
    match control_call(
        &mut session,
        ControlRequest::LaunchSupervised {
            session_instance,
            launch_id,
            slot: prepared.launch_slot,
            program: executable.to_string_lossy().into_owned(),
            args: vec![
                "--exact".to_string(),
                "protocol_app_peer_entry".to_string(),
                "--nocapture".to_string(),
            ],
            environment,
        },
    ) {
        ControlResponse::Ok { .. } => {}
        other => panic!("the supervised launch was refused: {other:?}"),
    }

    let deadline = Instant::now() + Duration::from_secs(60);
    let launched: LaunchView = loop {
        if let ControlResponse::Launch { json } = control_call(
            &mut session,
            ControlRequest::GetLaunch {
                session_instance,
                login_instance,
                login_generation,
                domain,
                launch_id,
            },
        ) {
            let launched: LaunchView = serde_json::from_str(&json).expect("launch view json");
            if launched.phase == LaunchPhase::Interactive && launched.interactive {
                break launched;
            }
        }
        assert!(
            Instant::now() < deadline,
            "the supervised launch never reached interactive"
        );
        thread::sleep(Duration::from_millis(20));
    };
    assert!(
        launched.window.is_some(),
        "an interactive launch must carry a host window"
    );
    fs::write(artifact_dir.join("session-interactive"), b"interactive")
        .expect("write session interactive");

    let stop = artifact_dir.join("session-stop");
    let deadline = Instant::now() + Duration::from_secs(60);
    while !stop.exists() {
        assert!(
            Instant::now() < deadline,
            "the session was never told to exit"
        );
        thread::sleep(Duration::from_millis(10));
    }
    let _ = kill(Pid::from_raw(descendant.id() as i32), Signal::SIGKILL);
    let _ = descendant.wait();
    let _ = session.shutdown(std::net::Shutdown::Both);
}

/// Child entry point: a separate same-UID process that is neither the trusted
/// supervisor nor the login session. Every launch-protocol entry must refuse
/// it, including the supervisor-only launch registration and confirmation.
#[test]
fn external_domain_requester_entry() {
    let Ok(dir) = std::env::var("SEATLOOM_EXTERNAL_DIR") else {
        return;
    };
    let dir = PathBuf::from(dir);
    let control_socket =
        PathBuf::from(std::env::var("SEATLOOM_EXTERNAL_CONTROL_SOCKET").expect("control socket"));
    let session_socket =
        PathBuf::from(std::env::var("SEATLOOM_EXTERNAL_SESSION_SOCKET").expect("session socket"));
    let record: FormalLaunchRecord =
        serde_json::from_slice(&fs::read(dir.join("session-launch.json")).expect("launch record"))
            .expect("launch record json");
    let pid = process::id();
    let start_time = process_start_time(pid).expect("start time");
    let group = process_group(pid).expect("process group");
    let uid = getuid().as_raw();

    let mut supervisor = UnixStream::connect(&control_socket).expect("control connect");
    let bind_session_role = err_code(control_call(
        &mut supervisor,
        ControlRequest::BindSessionRole {
            binding: SessionBinding {
                session_instance: record.session_instance,
                login_instance: record.login_instance,
                login_generation: record.login_generation,
                domain: record.domain,
                uid,
                role: SessionRole::SessionLauncher,
                supervisor_instance: group,
                pid,
                start_time,
            },
        },
    ));
    let confirm_launch = err_code(control_call(
        &mut supervisor,
        ControlRequest::ConfirmLaunch {
            slot: record.launch_slot,
            process_pid: pid,
            process_start_time: start_time,
            process_uid: uid,
            supervised_instance: group,
        },
    ));

    let mut session = UnixStream::connect(&session_socket).expect("session connect");
    let get_endpoints = err_code(control_call(
        &mut session,
        ControlRequest::GetEndpoints {
            session_instance: record.session_instance,
            login_instance: record.login_instance,
            login_generation: record.login_generation,
            domain: record.domain,
        },
    ));
    let prepare_launch = err_code(control_call(
        &mut session,
        ControlRequest::PrepareLaunch {
            session_instance: record.session_instance,
            request: LaunchRequest {
                login_instance: record.login_instance,
                login_generation: record.login_generation,
                domain: record.domain,
                launch_id: LaunchId::random(),
                host_generation: record.host_generation,
                authority_generation: record.authority_generation,
                revision: record.revision,
                endpoint: None,
            },
        },
    ));
    let launch_supervised = err_code(control_call(
        &mut session,
        ControlRequest::LaunchSupervised {
            session_instance: record.session_instance,
            launch_id: record.launch_id,
            slot: record.launch_slot,
            program: "/bin/true".to_string(),
            args: Vec::new(),
            environment: Vec::new(),
        },
    ));
    let get_launch = err_code(control_call(
        &mut session,
        ControlRequest::GetLaunch {
            session_instance: record.session_instance,
            login_instance: record.login_instance,
            login_generation: record.login_generation,
            domain: record.domain,
            launch_id: record.launch_id,
        },
    ));
    let outcome = ExternalRequestOutcome {
        bind_session_role,
        confirm_launch,
        get_endpoints,
        prepare_launch,
        launch_supervised,
        get_launch,
    };
    fs::write(
        dir.join("external-result.json"),
        serde_json::to_vec(&outcome).expect("external outcome json"),
    )
    .expect("write external outcome");
}

/// The formal display-manager entry starts a real session process, binds that
/// process as the login's `SessionLauncher`, and therefore makes the managed
/// launch chain reachable: the session registers a launch, the daemon
/// dispatches it, and a real window fact plus a presented frame settle it to
/// interactive. External processes stay refused at every step.
#[test]
fn formal_display_manager_binds_the_session_and_registers_a_supervised_launch() {
    let fixture = formal_fixture();
    let artifacts = tempfile::tempdir().expect("artifact dir");
    let artifact_dir = artifacts.path().to_path_buf();
    let executable = std::env::current_exe().expect("test executable");
    let mut manager = DisplayManager::with_authority(
        fixture.handle.engine(),
        vec![DisplayOutput {
            output_id: 1,
            width: 640,
            height: 480,
        }],
        DisplayManagerConfig {
            host_label: "formal-path".to_string(),
            seat_name: "seat0".to_string(),
            pam_service: "seatloom".to_string(),
            session_command: Some(executable.clone()),
            session_args: vec![
                "--exact".to_string(),
                "formal_session_agent_entry".to_string(),
                "--nocapture".to_string(),
            ],
            input_available: true,
            rescue_available: false,
            osk_available: false,
            preparation_timeout: Duration::from_secs(30),
            auth_timeout: Duration::from_secs(30),
            login_accept_timeout: Duration::from_secs(30),
            config_generation: "deployment".to_string(),
        },
        Some(Arc::new(FormalLoginAuth {
            artifact_dir: artifact_dir.clone(),
        }) as Arc<dyn Authenticator>),
        None,
        fixture.handle.trusted_input_handle(),
        Some(fixture.handle.display_commands()),
        fixture.handle.revocation_authority(),
    );
    manager.set_domain_hosts(fixture.handle.domain_hosts());
    manager.set_session_control_path(fixture.handle.session_control_path());
    manager.start().expect("display manager start");
    submit_formal_credentials(&mut manager, "alice");
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        manager.poll();
        if manager.greeter_phase() == GreeterPhase::Preparing && manager.active_session().is_some()
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the formal login never started a session: {:?}",
            manager.greeter_phase()
        );
        thread::sleep(Duration::from_millis(20));
    }

    let record_path = artifact_dir.join("session-launch.json");
    let deadline = Instant::now() + Duration::from_secs(30);
    while !record_path.exists() {
        manager.poll();
        assert!(
            Instant::now() < deadline,
            "the formal session never registered a launch"
        );
        thread::sleep(Duration::from_millis(20));
    }
    let record: FormalLaunchRecord =
        serde_json::from_slice(&fs::read(&record_path).expect("launch record"))
            .expect("launch record json");
    assert_eq!(record.login_instance, 1);
    assert_eq!(record.domain, 1);

    let deadline = Instant::now() + Duration::from_secs(20);
    let dispatched = loop {
        manager.poll();
        match fixture
            .handle
            .domain_hosts()
            .lock()
            .expect("domain hosts")
            .audit_launch(seatloomd::domain::self_peer(), record.launch_id)
        {
            Ok(view) if view.phase == LaunchPhase::Dispatched => break view,
            Ok(view)
                if view.phase != LaunchPhase::Registered
                    && view.phase != LaunchPhase::Dispatched =>
            {
                panic!("the formal launch skipped dispatch: {:?}", view.phase)
            }
            _ => {}
        }
        assert!(
            Instant::now() < deadline,
            "the formal path never dispatched a launch"
        );
        thread::sleep(Duration::from_millis(10));
    };
    assert_eq!(dispatched.phase, LaunchPhase::Dispatched);
    assert!(
        dispatched.frame_id.is_none() && dispatched.window.is_none(),
        "dispatch must precede any presented frame"
    );

    let mut external = Command::new(&executable)
        .args(["--exact", "external_domain_requester_entry", "--nocapture"])
        .env("SEATLOOM_EXTERNAL_DIR", &artifact_dir)
        .env(
            "SEATLOOM_EXTERNAL_CONTROL_SOCKET",
            fixture.handle.control_path(),
        )
        .env(
            "SEATLOOM_EXTERNAL_SESSION_SOCKET",
            fixture.handle.session_control_path(),
        )
        .spawn()
        .expect("spawn external requester");
    let status = wait_exit(&mut external, Duration::from_secs(20));
    assert!(status.success(), "external requester must finish: {status}");
    let outcome: ExternalRequestOutcome = serde_json::from_slice(
        &fs::read(artifact_dir.join("external-result.json")).expect("external outcome"),
    )
    .expect("external outcome json");
    assert_eq!(outcome.bind_session_role, "unauthenticated");
    assert_eq!(outcome.confirm_launch, "unauthenticated");
    assert_eq!(outcome.get_endpoints, "not_authorized");
    assert_eq!(outcome.prepare_launch, "not_authorized");
    assert_eq!(outcome.launch_supervised, "not_authorized");
    assert_eq!(outcome.get_launch, "not_authorized");

    fs::write(artifact_dir.join("app-gate"), b"go").expect("release app peer");
    let app_ready = artifact_dir.join("app-ready");
    let deadline = Instant::now() + Duration::from_secs(20);
    while !app_ready.exists() {
        manager.poll();
        assert!(
            Instant::now() < deadline,
            "the supervised app never reached a ready protocol state"
        );
        thread::sleep(Duration::from_millis(10));
    }

    let fact = wait_host_window_fact(&fixture, record.domain, record.launch_id, 2);
    let host_generation =
        HostGeneration::from_bytes(fact.host_generation).expect("host generation");
    assert_eq!(host_generation, record.host_generation);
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
    let credential =
        issue_domain_credential_for(&mut supervisor, record.login_instance, record.domain);
    let _client = present_frame_with_identity(
        &fixture,
        credential,
        fact.width,
        fact.height,
        fact.content_revision,
        ManagedFrameIdentity {
            host_generation,
            launch_id: record.launch_id,
            window: fact.window,
            view: fact.view,
            host_hit_revision: fact.revision,
        },
    );

    let deadline = Instant::now() + Duration::from_secs(20);
    let launched = loop {
        manager.poll();
        let audit = fixture
            .handle
            .domain_hosts()
            .lock()
            .expect("domain hosts")
            .audit_launch(seatloomd::domain::self_peer(), record.launch_id)
            .expect("launch audit");
        if audit.phase == LaunchPhase::Interactive {
            break audit;
        }
        assert!(
            Instant::now() < deadline,
            "the formal launch never settled to interactive: {:?}",
            audit.phase
        );
        thread::sleep(Duration::from_millis(10));
    };
    assert_eq!(launched.phase, LaunchPhase::Interactive);
    assert!(launched.interactive);
    assert_eq!(launched.window, Some(fact.window));
    assert_eq!(launched.view, Some(fact.view));
    assert_eq!(launched.protocol, Some(Protocol::Wayland));
    assert!(launched.endpoint.is_some());
    assert!(launched.frame_id.is_some());
    assert!(launched.presented_at_ns.is_some());
    assert!(launched.layout_generation.is_some());
    let gate = fixture
        .handle
        .engine()
        .lock()
        .expect("engine")
        .input_gate(record.domain);
    assert!(gate.ordinary_input_open);
    assert_eq!(gate.domain, Some(record.domain));
    assert_eq!(gate.presented_frame_id, launched.frame_id);
    assert_eq!(
        gate.presentation_sequence,
        launched.presentation_sequence.unwrap_or(0)
    );

    let deadline = Instant::now() + Duration::from_secs(20);
    while !artifact_dir.join("session-interactive").exists() {
        manager.poll();
        assert!(
            Instant::now() < deadline,
            "the formal session never observed its launch interactive"
        );
        thread::sleep(Duration::from_millis(10));
    }
    let app_result = fs::read_to_string(artifact_dir.join("app-result")).expect("app result");
    assert!(
        app_result.contains("wayland-commits: 2"),
        "the supervised app must commit real Wayland frames: {app_result}"
    );
    assert!(
        app_result.contains("x11-bad-cookie: refused"),
        "the supervised app must read an explicit X11 refusal: {app_result}"
    );

    fs::write(artifact_dir.join("session-stop"), b"stop").expect("stop the formal session");
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        manager.poll();
        let session_gone = manager.active_session().is_none();
        let host_gone = fixture
            .handle
            .domain_hosts()
            .lock()
            .expect("domain hosts")
            .current_host(record.domain)
            .is_none();
        if session_gone && host_gone {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "formal logout did not retire the domain (session gone: {session_gone}, host gone: {host_gone})"
        );
        thread::sleep(Duration::from_millis(20));
    }
}

/// Facts the session agent publishes before it completes the credential
/// handshake, so the test can claim the same launch-session slot first.
#[derive(serde::Serialize, serde::Deserialize)]
struct SessionAgentFacts {
    pid: u32,
    login_instance: u64,
    login_generation: u32,
    domain: u64,
    session_instance: u64,
}

/// Child entry point: a session agent that holds its credential handshake
/// open until the test has registered another launch-session binding for the
/// same login. The daemon's own binding must then be refused.
#[test]
fn conflicting_session_agent_entry() {
    let Ok(artifact_dir) = std::env::var("SEATLOOM_TEST_ARTIFACT_DIR") else {
        return;
    };
    let artifact_dir = PathBuf::from(artifact_dir);
    let facts = SessionAgentFacts {
        pid: process::id(),
        login_instance: std::env::var("SEATLOOM_LOGIN_INSTANCE")
            .expect("login instance")
            .parse()
            .expect("login instance number"),
        login_generation: std::env::var("SEATLOOM_LOGIN_GENERATION")
            .expect("login generation")
            .parse()
            .expect("login generation number"),
        domain: std::env::var("SEATLOOM_DOMAIN")
            .expect("domain")
            .parse()
            .expect("domain number"),
        session_instance: std::env::var("SEATLOOM_SESSION_INSTANCE")
            .expect("session instance")
            .parse()
            .expect("session instance number"),
    };
    fs::write(
        artifact_dir.join("session-agent.json"),
        serde_json::to_vec(&facts).expect("session agent json"),
    )
    .expect("write session agent facts");
    let gate = artifact_dir.join("session-handshake-gate");
    let deadline = Instant::now() + Duration::from_secs(4);
    while !gate.exists() {
        assert!(
            Instant::now() < deadline,
            "the test never released the session handshake"
        );
        thread::sleep(Duration::from_millis(10));
    }
    let mut handshake = unsafe { UnixStream::from_raw_fd(3) };
    let mut descendant = Command::new("/bin/sleep")
        .arg("60")
        .spawn()
        .expect("session descendant");
    writeln!(handshake, "{}", descendant.id()).expect("report session descendant");
    let mut credential = Vec::new();
    handshake
        .read_to_end(&mut credential)
        .expect("read session credential");
    assert!(
        !credential.is_empty(),
        "the session handshake must deliver a credential"
    );
    drop(handshake);
    fs::write(artifact_dir.join("session-handshake-complete"), b"complete")
        .expect("write handshake marker");
    let deadline = Instant::now() + Duration::from_secs(30);
    while !artifact_dir.join("session-stop").exists() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
    }
    let _ = kill(Pid::from_raw(descendant.id() as i32), Signal::SIGKILL);
    let _ = descendant.wait();
}

/// A managed login whose session process cannot be bound as its launch
/// session must fail closed: the Seat returns to the Greeter, the domain host
/// is retired, and the login and its session process are reclaimed.
#[test]
fn unbound_launch_session_is_fail_closed_and_reclaims_the_login() {
    let fixture = formal_fixture();
    let artifacts = tempfile::tempdir().expect("artifact dir");
    let artifact_dir = artifacts.path().to_path_buf();
    let executable = std::env::current_exe().expect("test executable");
    let mut manager = DisplayManager::with_authority(
        fixture.handle.engine(),
        vec![DisplayOutput {
            output_id: 1,
            width: 640,
            height: 480,
        }],
        DisplayManagerConfig {
            host_label: "unbound-session".to_string(),
            seat_name: "seat0".to_string(),
            pam_service: "seatloom".to_string(),
            session_command: Some(executable.clone()),
            session_args: vec![
                "--exact".to_string(),
                "conflicting_session_agent_entry".to_string(),
                "--nocapture".to_string(),
            ],
            input_available: true,
            rescue_available: false,
            osk_available: false,
            preparation_timeout: Duration::from_secs(30),
            auth_timeout: Duration::from_secs(30),
            login_accept_timeout: Duration::from_secs(30),
            config_generation: "deployment".to_string(),
        },
        Some(Arc::new(FormalLoginAuth {
            artifact_dir: artifact_dir.clone(),
        }) as Arc<dyn Authenticator>),
        None,
        fixture.handle.trusted_input_handle(),
        Some(fixture.handle.display_commands()),
        fixture.handle.revocation_authority(),
    );
    manager.set_domain_hosts(fixture.handle.domain_hosts());
    manager.set_session_control_path(fixture.handle.session_control_path());
    manager.start().expect("display manager start");
    submit_formal_credentials(&mut manager, "alice");

    let facts_path = artifact_dir.join("session-agent.json");
    let deadline = Instant::now() + Duration::from_secs(20);
    while !facts_path.exists() {
        manager.poll();
        assert!(
            Instant::now() < deadline,
            "the formal login never started its session agent"
        );
        thread::sleep(Duration::from_millis(10));
    }
    let facts: SessionAgentFacts =
        serde_json::from_slice(&fs::read(&facts_path).expect("session agent facts"))
            .expect("session agent json");
    assert_eq!(facts.session_instance, facts.login_instance);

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
    let conflicting = SessionBinding {
        session_instance: facts.session_instance,
        login_instance: facts.login_instance,
        login_generation: facts.login_generation,
        domain: facts.domain,
        uid: getuid().as_raw(),
        role: SessionRole::SessionLauncher,
        supervisor_instance: process_group(process::id()).expect("test process group"),
        pid: process::id(),
        start_time: process_start_time(process::id()).expect("test process start"),
    };
    assert!(matches!(
        control_call(
            &mut supervisor,
            ControlRequest::BindSessionRole {
                binding: conflicting.clone(),
            },
        ),
        ControlResponse::Ok { .. }
    ));
    fs::write(artifact_dir.join("session-handshake-gate"), b"go")
        .expect("release session handshake");
    let deadline = Instant::now() + Duration::from_secs(10);
    while !artifact_dir.join("session-handshake-complete").exists() {
        assert!(
            Instant::now() < deadline,
            "the session never completed its credential handshake"
        );
        thread::sleep(Duration::from_millis(10));
    }

    let deadline = Instant::now() + Duration::from_secs(20);
    let mut accepted = None;
    loop {
        manager.poll();
        let session = manager.active_session();
        let state = fixture
            .handle
            .engine()
            .lock()
            .expect("engine")
            .system()
            .state();
        let logins = fixture
            .handle
            .engine()
            .lock()
            .expect("engine")
            .login_count();
        let host_gone = fixture
            .handle
            .domain_hosts()
            .lock()
            .expect("domain hosts")
            .current_host(facts.domain)
            .is_none();
        let session_reaped = !Path::new(&format!("/proc/{}", facts.pid)).exists();
        if session.is_none()
            && state == SeatState::Greeter
            && logins == 0
            && host_gone
            && session_reaped
        {
            break;
        }
        if session.is_some() || logins > 0 || state != SeatState::Greeter {
            accepted = Some((session, state, logins, host_gone, session_reaped));
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the failed binding was not reclaimed (session: {session:?}, state: {state:?}, logins: {logins}, host gone: {host_gone}, session reaped: {session_reaped})"
        );
        thread::sleep(Duration::from_millis(20));
    }
    assert!(
        accepted.is_none(),
        "a login whose session could not be bound must not become active: {accepted:?}"
    );
    assert_eq!(
        manager.greeter_phase(),
        GreeterPhase::Failed,
        "the refused login must return the form to a failed state"
    );
    assert!(
        manager.view().challenge().is_some(),
        "the greeter must issue a fresh challenge after the refused login"
    );
    assert_eq!(
        err_code(control_call(
            &mut supervisor,
            ControlRequest::BindSessionRole {
                binding: conflicting
            },
        )),
        "not_available",
        "the retired domain scope must refuse the stale launch-session binding"
    );
}
