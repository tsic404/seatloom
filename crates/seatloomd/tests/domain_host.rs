use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{self, Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use nix::unistd::getuid;
use seatloom_core::{OutputConfig, SeatConfig, FOURCC_XR24};
use seatloom_domain_host::{
    layout_generation_token, restricted_xauthority_path, BridgePrerequisites, BridgeSettings,
    Endpoint, EndpointState, EndpointView, HostBinding, HostGeneration, HostLoss, HostScope,
    HostStart, HostWindowFact, LaunchError, LaunchId, LaunchPhase, LaunchRequest, LaunchSlot,
    LaunchView, LibraryCapabilities, PreparedLaunch, PresentationCommit, ProcessIdentity, Protocol,
    RendererLoss, SessionBinding, SessionRole, SupervisorBinding, X07,
};
use seatloom_protocol::{pixel_content_digest, BufferDescriptor, PlaneDesc, Rect, SubmitBuffer};
use seatloom_sdk::{Client, ConnectOptions, EventKind};
use seatloomd::control::{read_response, write_request, ControlRequest, ControlResponse};
use seatloomd::domain::SUPERVISOR_GENERATION;
use seatloomd::proc::{process_group, process_start_time, process_uid};
use seatloomd::{start, DaemonConfig, DaemonHandle};
use tempfile::TempDir;

struct Fixture {
    _dir: TempDir,
    handle: DaemonHandle,
    launch_child: Mutex<Child>,
    launch_pid: u32,
    launch_start: u64,
}

fn fixture() -> Fixture {
    // The test environment puts its sockets under a world-traversable
    // directory so an isolated foreign-UID peer can reach the `.host` and
    // `.session` sockets without widening any socket mode.
    let dir = tempfile::tempdir_in("/tmp").expect("temp dir");
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).expect("runtime dir mode");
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
    let child = Command::new("sleep")
        .arg("60")
        .spawn()
        .expect("launch child");
    let launch_pid = child.id();
    let launch_start = process_start_time(launch_pid).expect("launch start");
    Fixture {
        _dir: dir,
        handle,
        launch_child: Mutex::new(child),
        launch_pid,
        launch_start,
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Ok(mut child) = self.launch_child.lock() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Fixture {
    fn launch_identity(&self) -> ProcessIdentity {
        ProcessIdentity {
            pid: self.launch_pid,
            start_time: self.launch_start,
            uid: getuid().as_raw(),
            supervised_instance: group(),
        }
    }

    fn launch_identity_in(&self, supervised_instance: u64) -> ProcessIdentity {
        ProcessIdentity {
            supervised_instance,
            ..self.launch_identity()
        }
    }
}

struct Channels {
    supervisor: UnixStream,
    host: UnixStream,
    session: UnixStream,
}

fn channels(fixture: &Fixture) -> Channels {
    let mut supervisor =
        UnixStream::connect(fixture.handle.control_path()).expect("supervisor connect");
    let response = control_call(
        &mut supervisor,
        ControlRequest::BindSupervisor {
            generation: SUPERVISOR_GENERATION,
        },
    );
    assert!(matches!(response, ControlResponse::Ok { .. }));
    let host = UnixStream::connect(fixture.handle.host_control_path()).expect("host connect");
    let session =
        UnixStream::connect(fixture.handle.session_control_path()).expect("session connect");
    Channels {
        supervisor,
        host,
        session,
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

fn group() -> u64 {
    process_group(process::id()).expect("process group")
}

fn other_group() -> u64 {
    group() + 1
}

fn process_identity(supervised_instance: u64) -> ProcessIdentity {
    let pid = process::id();
    ProcessIdentity {
        pid,
        start_time: process_start_time(pid).expect("start time"),
        uid: getuid().as_raw(),
        supervised_instance,
    }
}

fn scope(domain: u64) -> HostScope {
    HostScope {
        login_instance: 1,
        login_generation: 1,
        domain,
        seat: 1,
        uid: getuid().as_raw(),
    }
}

fn binding(uid: u32, supervisor_instance: u64) -> SessionBinding {
    let pid = process::id();
    SessionBinding {
        session_instance: 7,
        login_instance: 1,
        login_generation: 1,
        domain: 1,
        uid,
        role: SessionRole::SessionLauncher,
        supervisor_instance,
        pid,
        start_time: process_start_time(pid).expect("start time"),
    }
}

fn ready_endpoints(domain: u64) -> Vec<Endpoint> {
    vec![
        Endpoint::ready_wayland("wayland-0").expect("wayland"),
        Endpoint::ready_x11(":1", restricted_xauthority_path(&scope(domain))).expect("x11"),
    ]
}

fn ready_endpoints_for(scope: HostScope) -> Vec<Endpoint> {
    vec![
        Endpoint::ready_wayland("wayland-0").expect("wayland"),
        Endpoint::ready_x11(":1", restricted_xauthority_path(&scope)).expect("x11"),
    ]
}

fn ready_x07() -> X07 {
    X07 {
        settings: BridgeSettings { enabled: true },
        capabilities: LibraryCapabilities::complete_v2_with_xi2(),
        prerequisites: BridgePrerequisites::all_current(),
        announcement: seatloom_domain_host::BridgeAnnouncement::proven(),
    }
}

fn grant_login(stream: &mut UnixStream, uid: u32) -> ControlResponse {
    control_call(
        stream,
        ControlRequest::GrantLogin {
            login_instance: 1,
            login_generation: 1,
            domain: 1,
            seat: 1,
            uid,
            authorized_outputs: None,
        },
    )
}

fn start_host(stream: &mut UnixStream, domain: u64, supervised_instance: u64) -> HostStart {
    let identity = process_identity(supervised_instance);
    json(control_call(
        stream,
        ControlRequest::StartDomainHost {
            domain,
            process_pid: identity.pid,
            process_start_time: identity.start_time,
            process_uid: identity.uid,
            supervised_instance: identity.supervised_instance,
        },
    ))
}

fn publish(stream: &mut UnixStream, domain: u64, host_generation: HostGeneration) {
    let response = control_call(
        stream,
        ControlRequest::PublishDomainEndpoints {
            domain,
            host_generation,
            endpoints: ready_endpoints(domain),
            x07: ready_x07(),
        },
    );
    assert!(matches!(response, ControlResponse::Ok { .. }));
}

fn bind_session(stream: &mut UnixStream, uid: u32, supervisor_instance: u64) {
    let response = control_call(
        stream,
        ControlRequest::BindSessionRole {
            binding: binding(uid, supervisor_instance),
        },
    );
    assert!(matches!(response, ControlResponse::Ok { .. }));
}

fn endpoints_response(stream: &mut UnixStream) -> ControlResponse {
    control_call(
        stream,
        ControlRequest::GetEndpoints {
            session_instance: 7,
            login_instance: 1,
            login_generation: 1,
            domain: 1,
        },
    )
}

fn get_endpoints(stream: &mut UnixStream) -> EndpointView {
    json(endpoints_response(stream))
}

fn prepare(
    stream: &mut UnixStream,
    launch_id: LaunchId,
    host_generation: HostGeneration,
) -> PreparedLaunch {
    let view = get_endpoints(stream);
    json(control_call(
        stream,
        ControlRequest::PrepareLaunch {
            session_instance: 7,
            request: LaunchRequest {
                login_instance: 1,
                login_generation: 1,
                domain: 1,
                launch_id,
                host_generation,
                authority_generation: view.authority_generation,
                revision: view.revision,
                endpoint: None,
            },
        },
    ))
}

fn confirm(
    stream: &mut UnixStream,
    slot: LaunchSlot,
    identity: ProcessIdentity,
) -> ControlResponse {
    control_call(
        stream,
        ControlRequest::ConfirmLaunch {
            slot,
            process_pid: identity.pid,
            process_start_time: identity.start_time,
            process_uid: identity.uid,
            supervised_instance: identity.supervised_instance,
        },
    )
}

fn report_window_fact(
    stream: &mut UnixStream,
    identity: ProcessIdentity,
    launch_id: LaunchId,
    host_generation: HostGeneration,
    endpoint: seatloom_domain_host::EndpointRef,
    window: u64,
    view: u64,
) {
    let response = control_call(
        stream,
        ControlRequest::ReportWindowFact {
            fact: HostWindowFact {
                domain: 1,
                host_generation,
                launch_id,
                endpoint,
                protocol: Protocol::Wayland,
                owner: identity,
                window,
                view,
                revision: 3,
                width: 320,
                height: 240,
                content_revision: 1,
                content_digest: zero_frame_digest(),
            },
        },
    );
    assert!(matches!(response, ControlResponse::Ok { .. }));
}

fn zero_frame_digest() -> u64 {
    let file = tempfile::tempfile().expect("digest file");
    let len = u64::from(320u32 * 4) * u64::from(240u32);
    file.set_len(len).expect("digest size");
    pixel_content_digest(file.as_fd(), 0, len).expect("zero digest")
}

fn get_launch(stream: &mut UnixStream, launch_id: LaunchId) -> ControlResponse {
    control_call(
        stream,
        ControlRequest::GetLaunch {
            session_instance: 7,
            login_instance: 1,
            login_generation: 1,
            domain: 1,
            launch_id,
        },
    )
}

fn grant_and_issue(fixture: &Fixture) -> Vec<u8> {
    let mut stream = UnixStream::connect(fixture.handle.control_path()).expect("control connect");
    assert!(matches!(
        grant_login(&mut stream, getuid().as_raw()),
        ControlResponse::Ok { .. }
    ));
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

/// Present one frame through the real producer socket so the engine commits a
/// real presentation and opens the ordinary input gate.
fn present_first_frame(
    fixture: &Fixture,
    credential: Vec<u8>,
    host_generation: HostGeneration,
    launch_id: LaunchId,
    window: u64,
    view: u64,
    host_hit_revision: u64,
) -> Client {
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
        host_generation: Some(host_generation.as_bytes()),
        launch_id: Some(launch_id.as_bytes()),
        window: Some(window),
        view: Some(view),
        host_hit_revision: Some(host_hit_revision),
    };
    let request = client
        .submit(submission, fence_read.as_fd())
        .expect("frame submitted");
    loop {
        match client.next_event(Some(Duration::from_secs(5))) {
            Ok(event) if event.request_id == request => match event.kind {
                EventKind::Presented { .. } => return client,
                EventKind::Accepted { .. } | EventKind::BufferReusable { .. } => continue,
                other => panic!("unexpected submission event: {other:?}"),
            },
            Ok(_) => continue,
            Err(err) => panic!("no presented event: {err}"),
        }
    }
}

fn drive_to_first_window(
    fixture: &Fixture,
    channels: &mut Channels,
) -> (HostGeneration, LaunchId, EndpointView) {
    assert!(matches!(
        grant_login(&mut channels.supervisor, getuid().as_raw()),
        ControlResponse::Ok { .. }
    ));
    bind_session(&mut channels.supervisor, getuid().as_raw(), group());
    let start = start_host(&mut channels.supervisor, 1, group());
    // Before publication, endpoints are preparing with a stable reason.
    let preparing = get_endpoints(&mut channels.session);
    assert_eq!(preparing.host_generation, start.host_generation);
    assert!(preparing
        .endpoints
        .iter()
        .all(|endpoint| endpoint.state == EndpointState::Preparing));
    assert!(preparing
        .endpoints
        .iter()
        .all(|endpoint| endpoint.reason.as_deref() == Some("starting")));
    publish(&mut channels.host, 1, start.host_generation);
    let view = get_endpoints(&mut channels.session);
    assert_eq!(view.host_generation, start.host_generation);
    assert_eq!(view.endpoints.len(), 2);
    let launch_id = LaunchId::random();
    let prepared = prepare(&mut channels.session, launch_id, start.host_generation);
    assert!(matches!(
        confirm(
            &mut channels.supervisor,
            prepared.launch_slot,
            fixture.launch_identity(),
        ),
        ControlResponse::Ok { .. }
    ));
    let _ = fixture;
    (start.host_generation, launch_id, view)
}

/// A live process that speaks the real control socket over stdin/stdout, so
/// the daemon authenticates a kernel peer identity instead of an in-test
/// `ControlPeer` value.
struct ControlPeerProcess {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    _staging: Option<TempDir>,
}

impl ControlPeerProcess {
    fn spawn(socket: &Path, foreign_uid: Option<u32>, group: Option<u64>) -> std::io::Result<Self> {
        let exe = std::env::current_exe().expect("test executable");
        let mut staging = None;
        let mut command = if let Some(uid) = foreign_uid {
            // The namespace maps uid 1 to a foreign kernel UID that cannot
            // traverse the private workspace checkout, so run a world-readable
            // copy of this test binary from a world-traversable directory.
            let dir = tempfile::tempdir_in("/tmp").expect("staging dir");
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755))
                .expect("staging dir mode");
            let staged = dir.path().join("control-peer");
            fs::copy(&exe, &staged).expect("stage peer executable");
            fs::set_permissions(&staged, fs::Permissions::from_mode(0o755))
                .expect("staged peer mode");
            staging = Some(dir);
            let mut command = Command::new("unshare");
            command
                .arg("--user")
                .arg(format!("--map-users=1:{uid}:1"))
                // Only the kernel UID is authenticated by the daemon. Mapping
                // or switching the GID calls setgroups, which restricted
                // container runners block even when a user namespace works.
                .args(["--setuid", "1"])
                .arg(&staged);
            command
        } else {
            Command::new(&exe)
        };
        command
            .args(["--exact", "control_peer_entry", "--nocapture"])
            .env("SEATLOOM_CONTROL_PEER_SOCKET", socket)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .process_group(i32::try_from(group.unwrap_or(0)).expect("process group id"));
        let mut child = command.spawn()?;
        let stdin = child.stdin.take().expect("child stdin");
        let stdout = BufReader::new(child.stdout.take().expect("child stdout"));
        Ok(Self {
            child,
            stdin,
            stdout,
            _staging: staging,
        })
    }

    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn identity(&self, uid: u32, supervised_instance: u64) -> ProcessIdentity {
        ProcessIdentity {
            pid: self.pid(),
            start_time: process_start_time(self.pid()).expect("peer start time"),
            uid,
            supervised_instance,
        }
    }

    fn request(&mut self, request: &ControlRequest) -> std::io::Result<ControlResponse> {
        let line = serde_json::to_string(request).expect("request json");
        writeln!(self.stdin, "{line}")?;
        self.stdin.flush()?;
        self.read_peer_response()
    }

    fn read_peer_response(&mut self) -> std::io::Result<ControlResponse> {
        let mut response = String::new();
        loop {
            response.clear();
            if self.stdout.read_line(&mut response)? == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "control peer exited",
                ));
            }
            if let Some(payload) = response.trim().strip_prefix("@PEER@ ") {
                return Ok(serde_json::from_str(payload).expect("control response json"));
            }
        }
    }

    fn wait_until_exited(&mut self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            if self.child.try_wait().expect("try wait").is_some() {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for ControlPeerProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn candidate_foreign_uid() -> u32 {
    let authority_uid = getuid().as_raw();
    if let Ok(text) = fs::read_to_string("/etc/subuid") {
        for line in text.lines() {
            let mut parts = line.split(':');
            let (Some(user), Some(start), Some(count)) = (parts.next(), parts.next(), parts.next())
            else {
                continue;
            };
            if user != std::env::var("USER").unwrap_or_default() {
                continue;
            }
            if let (Ok(start), Ok(count)) = (start.parse::<u32>(), count.parse::<u32>()) {
                if count > 0 && start != 0 && start != authority_uid {
                    return start;
                }
            }
        }
    }
    100_000
}

/// Report missing environment evidence on the real stderr so restricted CI
/// runners show it even though Rust test output capture hides passing logs.
fn report_missing_evidence(detail: &str) {
    use std::io::Write;
    let line = format!(
        "\nMISSING_EVIDENCE: control_peer_foreign_uid: {detail}\n\
         ::warning title=missing_evidence::foreign-UID control peer could not be created; \
         this run does not prove foreign-UID peer binding\n"
    );
    let _ = std::io::stderr().write_all(line.as_bytes());
}

/// Spawn a peer in an isolated user namespace so the daemon observes a real
/// kernel UID different from its authority UID. Returns the environment reason
/// only when this host cannot start such a process at all; that case is
/// recorded as missing evidence instead of being replaced by a same-UID or
/// static probe. Once the isolated process exists with the foreign UID, a
/// refusal by the daemon is a real failure, not missing evidence.
fn spawn_foreign_uid_peer(
    socket: &Path,
    authority_uid: u32,
) -> Result<(ControlPeerProcess, u32), String> {
    let candidate = candidate_foreign_uid();
    if candidate == authority_uid {
        return Err(format!("no foreign UID available besides {authority_uid}"));
    }
    let mut peer = ControlPeerProcess::spawn(socket, Some(candidate), None)
        .map_err(|error| format!("unshare spawn failed: {error}"))?;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(status) = peer.child.try_wait().expect("try wait") {
            if status.code() == Some(101) {
                panic!("the isolated foreign-UID peer could not reach the daemon: {status}");
            }
            return Err(format!(
                "isolated peer exited before authenticating: {status}"
            ));
        }
        if process_uid(peer.pid()) == Some(candidate) {
            return match peer.request(&ControlRequest::SeatStatus) {
                Ok(_) => Ok((peer, candidate)),
                Err(error) => panic!(
                    "the daemon refused a live foreign-UID control peer (uid={candidate}): {error}"
                ),
            };
        }
        if Instant::now() >= deadline {
            return Err("isolated peer never appeared with the foreign UID".to_string());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn spawn_sleep_in_group(group: Option<u64>) -> Child {
    let mut command = Command::new("sleep");
    command
        .arg("60")
        .process_group(i32::try_from(group.unwrap_or(0)).expect("process group id"));
    command.spawn().expect("sleep child")
}

/// Child entry point: forwards JSON control requests from stdin to one real
/// control socket and prints `@PEER@ <json>` response lines.
#[test]
fn control_peer_entry() {
    let Ok(socket) = std::env::var("SEATLOOM_CONTROL_PEER_SOCKET") else {
        return;
    };
    // A peer that cannot even open the socket must fail loudly so the parent
    // sees exit code 101 rather than an unexplained exit.
    let mut stream = match UnixStream::connect(&socket) {
        Ok(stream) => stream,
        Err(error) => {
            eprintln!("control peer could not connect to {socket}: {error}");
            std::process::exit(101);
        }
    };
    for line in std::io::stdin().lock().lines() {
        let line = line.expect("control command");
        if line.is_empty() {
            break;
        }
        let request: ControlRequest = serde_json::from_str(&line).expect("control request");
        write_request(&mut stream, &request).expect("write request");
        let response = read_response(&mut stream)
            .expect("read response")
            .expect("control response");
        let payload = serde_json::to_string(&response).expect("response json");
        println!("@PEER@ {payload}");
        std::io::stdout().flush().expect("flush response");
    }
}

#[test]
fn control_endpoint_query_and_launch_flow() {
    let fixture = fixture();
    let mut channels = channels(&fixture);
    let (host_generation, launch_id, view) = drive_to_first_window(&fixture, &mut channels);
    let wayland = view
        .endpoints
        .iter()
        .find(|endpoint| endpoint.protocol == seatloom_domain_host::Protocol::Wayland)
        .expect("wayland endpoint");
    let credential = grant_and_issue(&fixture);
    report_window_fact(
        &mut channels.host,
        fixture.launch_identity(),
        launch_id,
        host_generation,
        wayland.endpoint,
        5,
        6,
    );
    let _client = present_first_frame(&fixture, credential, host_generation, launch_id, 5, 6, 3);
    let receipt = fixture
        .handle
        .engine()
        .lock()
        .expect("engine")
        .last_presentation(1)
        .expect("real presentation receipt");
    let commit = PresentationCommit {
        launch_id,
        host_generation,
        renderer_generation: 1,
        endpoint: wayland.endpoint,
        protocol: seatloom_domain_host::Protocol::Wayland,
        owner: fixture.launch_identity(),
        window: 5,
        view: 6,
        layout_generation: layout_generation_token(receipt.layout_generation),
        frame_id: receipt.frame_id,
        presented_at_ns: receipt.presented_at_ns,
        frame_revision: 3,
        host_hit_revision: 3,
        output_id: receipt.output_id,
        output_generation: receipt.output_generation,
    };
    assert!(matches!(
        control_call(
            &mut channels.supervisor,
            ControlRequest::RecordPresented {
                commit: commit.clone(),
            },
        ),
        ControlResponse::Ok { .. }
    ));
    let view: LaunchView = json(get_launch(&mut channels.session, launch_id));
    assert_eq!(view.phase, LaunchPhase::Presented);
    assert_eq!(view.window, Some(5));
    assert_eq!(view.endpoint, Some(wayland.endpoint));
    assert!(matches!(
        control_call(
            &mut channels.supervisor,
            ControlRequest::RecordInteractive { launch_id },
        ),
        ControlResponse::Ok { .. }
    ));
    let view: LaunchView = json(get_launch(&mut channels.session, launch_id));
    assert_eq!(view.phase, LaunchPhase::Interactive);
    assert!(view.interactive);
}

#[test]
fn control_rejects_unknown_supervisor_other_group_and_cross_channel_admin() {
    let fixture = fixture();
    let mut supervisor =
        UnixStream::connect(fixture.handle.control_path()).expect("supervisor connect");
    let wrong = control_call(
        &mut supervisor,
        ControlRequest::BindSupervisor {
            generation: SUPERVISOR_GENERATION + 1,
        },
    );
    assert_eq!(err_code(wrong), "unauthenticated");
    assert!(matches!(
        control_call(
            &mut supervisor,
            ControlRequest::BindSupervisor {
                generation: SUPERVISOR_GENERATION,
            },
        ),
        ControlResponse::Ok { .. }
    ));
    let mut host = UnixStream::connect(fixture.handle.host_control_path()).expect("host connect");
    let mut session =
        UnixStream::connect(fixture.handle.session_control_path()).expect("session connect");
    // Admin control operations are not accepted on host or session lanes.
    assert_eq!(
        err_code(grant_login(&mut host, getuid().as_raw())),
        "unauthorized"
    );
    assert_eq!(
        err_code(grant_login(&mut session, getuid().as_raw())),
        "unauthorized"
    );
    assert!(matches!(
        grant_login(&mut supervisor, getuid().as_raw()),
        ControlResponse::Ok { .. }
    ));
    // The host process must be in the supervised group the supervisor reports.
    let identity = process_identity(other_group());
    let response = control_call(
        &mut supervisor,
        ControlRequest::StartDomainHost {
            domain: 1,
            process_pid: identity.pid,
            process_start_time: identity.start_time,
            process_uid: identity.uid,
            supervised_instance: identity.supervised_instance,
        },
    );
    assert_eq!(err_code(response), "not_authorized");
    let mut channels = Channels {
        supervisor,
        host,
        session,
    };
    let (_, launch_id, _) = drive_to_first_window(&fixture, &mut channels);
    let host_generation = get_endpoints(&mut channels.session).host_generation;
    let prepared = prepare(&mut channels.session, LaunchId::random(), host_generation);
    assert_eq!(
        err_code(confirm(
            &mut channels.supervisor,
            prepared.launch_slot,
            fixture.launch_identity_in(other_group()),
        )),
        "not_authorized"
    );
    let view: LaunchView = json(get_launch(&mut channels.session, launch_id));
    assert_eq!(view.phase, LaunchPhase::Dispatched);
}

#[test]
fn renderer_loss_seals_system_input_and_candidates_and_keeps_generation() {
    let fixture = fixture();
    let mut channels = channels(&fixture);
    let (host_generation, launch_id, before) = drive_to_first_window(&fixture, &mut channels);
    let credential = grant_and_issue(&fixture);
    let wayland = before
        .endpoints
        .iter()
        .find(|endpoint| endpoint.protocol == seatloom_domain_host::Protocol::Wayland)
        .expect("wayland endpoint")
        .endpoint;
    report_window_fact(
        &mut channels.host,
        fixture.launch_identity(),
        launch_id,
        host_generation,
        wayland,
        5,
        6,
    );
    let _client = present_first_frame(&fixture, credential, host_generation, launch_id, 5, 6, 3);
    let receipt = fixture
        .handle
        .engine()
        .lock()
        .expect("engine")
        .last_presentation(1)
        .expect("real presentation receipt");
    assert!(matches!(
        control_call(
            &mut channels.supervisor,
            ControlRequest::RecordPresented {
                commit: PresentationCommit {
                    launch_id,
                    host_generation,
                    renderer_generation: 1,
                    endpoint: wayland,
                    protocol: seatloom_domain_host::Protocol::Wayland,
                    owner: fixture.launch_identity(),
                    window: 5,
                    view: 6,
                    layout_generation: layout_generation_token(receipt.layout_generation),
                    frame_id: receipt.frame_id,
                    presented_at_ns: receipt.presented_at_ns,
                    frame_revision: 3,
                    host_hit_revision: 3,
                    output_id: receipt.output_id,
                    output_generation: receipt.output_generation,
                },
            },
        ),
        ControlResponse::Ok { .. }
    ));
    {
        let engine = fixture.handle.engine();
        let engine = engine.lock().expect("engine");
        let gate = engine.input_gate(1);
        assert!(gate.first_frame_proven);
        assert!(gate.ordinary_input_open);
        assert!(engine.system().candidate_rights_open(1));
    }
    let loss: RendererLoss = json(control_call(
        &mut channels.supervisor,
        ControlRequest::DomainRendererLost {
            domain: 1,
            host_generation,
            renderer_generation: 1,
        },
    ));
    assert_eq!(loss.host_generation, host_generation);
    assert_eq!(loss.renderer_generation, 2);
    assert!(!loss.ordinary_input_open);
    assert!(!loss.candidate_rights);
    assert!(loss
        .endpoints
        .endpoints()
        .iter()
        .all(|endpoint| endpoint.state == EndpointState::Ready));
    {
        let engine = fixture.handle.engine();
        let engine = engine.lock().expect("engine");
        let gate = engine.input_gate(1);
        // The real system gate is sealed, not just a ledger flag.
        assert!(!gate.ordinary_input_open);
        assert!(!engine.system().candidate_rights_open(1));
        assert!(engine.last_presentation(1).is_none());
        assert!(engine
            .system()
            .admit_frame(
                1,
                1,
                seatloom_core::PresentationPath::FullSystemComposition,
                1
            )
            .is_err());
    }
    let after = get_endpoints(&mut channels.session);
    assert_eq!(after.host_generation, before.host_generation);
    assert_eq!(after.endpoints, before.endpoints);
    let view: LaunchView = json(get_launch(&mut channels.session, launch_id));
    assert_eq!(view.phase, LaunchPhase::Presented);
}

#[test]
fn host_loss_stales_unconsumed_slot_and_stale_loss_does_not_revoke_successor() {
    let fixture = fixture();
    let mut channels = channels(&fixture);
    assert!(matches!(
        grant_login(&mut channels.supervisor, getuid().as_raw()),
        ControlResponse::Ok { .. }
    ));
    let start = start_host(&mut channels.supervisor, 1, group());
    publish(&mut channels.host, 1, start.host_generation);
    bind_session(&mut channels.supervisor, getuid().as_raw(), group());
    let prepared = prepare(
        &mut channels.session,
        LaunchId::random(),
        start.host_generation,
    );
    // The slot is unconsumed and unexpired when the host exits.
    let host_loss: HostLoss = json(control_call(
        &mut channels.host,
        ControlRequest::DomainHostLost {
            domain: 1,
            lost_generation: start.host_generation,
        },
    ));
    assert_eq!(host_loss.lost_generation, start.host_generation);
    assert!(host_loss.process.is_some());
    // The connection that reported its own host generation lost is settled
    // and closed; it cannot publish a replacement host generation.
    let mut closed = [0u8; 1];
    assert!(
        matches!(channels.host.read(&mut closed), Ok(0)),
        "the lost host lane must reach EOF after settling its generation"
    );
    assert_eq!(
        err_code(confirm(
            &mut channels.supervisor,
            prepared.launch_slot,
            fixture.launch_identity(),
        )),
        "stale_generation"
    );
    assert_eq!(
        err_code(confirm(
            &mut channels.supervisor,
            prepared.launch_slot,
            fixture.launch_identity(),
        )),
        "invalid"
    );
    // A replacement host gets a fresh generation and publishes fresh refs.
    let rebuilt = start_host(&mut channels.supervisor, 1, group());
    assert_ne!(rebuilt.host_generation, start.host_generation);
    let mut replacement_host =
        UnixStream::connect(fixture.handle.host_control_path()).expect("replacement host");
    publish(&mut replacement_host, 1, rebuilt.host_generation);
    let view = get_endpoints(&mut channels.session);
    assert_eq!(view.host_generation, rebuilt.host_generation);
    // A late report for the lost generation must not retire the successor.
    assert_eq!(
        err_code(control_call(
            &mut channels.supervisor,
            ControlRequest::DomainHostLost {
                domain: 1,
                lost_generation: start.host_generation,
            },
        )),
        "stale_generation"
    );
    // The replacement host channel itself cannot settle the old generation
    // either; its own binding stays on the successor generation.
    assert_eq!(
        err_code(control_call(
            &mut replacement_host,
            ControlRequest::DomainHostLost {
                domain: 1,
                lost_generation: start.host_generation,
            },
        )),
        "unauthenticated"
    );
    let after = get_endpoints(&mut channels.session);
    assert_eq!(after.host_generation, rebuilt.host_generation);
    assert!(after
        .endpoints
        .iter()
        .all(|endpoint| endpoint.state == EndpointState::Ready));
}

#[test]
fn revoke_domain_ends_host_and_session_queries() {
    let fixture = fixture();
    let mut channels = channels(&fixture);
    assert!(matches!(
        grant_login(&mut channels.supervisor, getuid().as_raw()),
        ControlResponse::Ok { .. }
    ));
    let start = start_host(&mut channels.supervisor, 1, group());
    publish(&mut channels.host, 1, start.host_generation);
    bind_session(&mut channels.supervisor, getuid().as_raw(), group());
    let response = control_call(
        &mut channels.supervisor,
        ControlRequest::RevokeDomain {
            domain: 1,
            reason: "unavailable".to_string(),
        },
    );
    assert!(matches!(response, ControlResponse::Ok { .. }));
    assert_eq!(
        err_code(endpoints_response(&mut channels.session)),
        "unauthenticated"
    );
}

#[test]
fn unbound_lane_close_does_not_settle_the_bound_generation() {
    let fixture = fixture();
    let mut channels = channels(&fixture);
    assert!(matches!(
        grant_login(&mut channels.supervisor, getuid().as_raw()),
        ControlResponse::Ok { .. }
    ));
    bind_session(&mut channels.supervisor, getuid().as_raw(), group());
    let start = start_host(&mut channels.supervisor, 1, group());
    publish(&mut channels.host, 1, start.host_generation);

    // The host process itself opens a second, unbound lane and closes it
    // without ever binding it to a generation. Its kernel identity alone does
    // not settle the generation; only the bound lane may do so.
    let extra = UnixStream::connect(fixture.handle.host_control_path()).expect("extra host lane");
    drop(extra);
    std::thread::sleep(Duration::from_millis(100));

    let view = get_endpoints(&mut channels.session);
    assert_eq!(
        view.host_generation, start.host_generation,
        "an unbound lane closing must not settle the bound generation"
    );
    assert!(view
        .endpoints
        .iter()
        .all(|endpoint| endpoint.state == EndpointState::Ready));
    assert!(matches!(
        control_call(
            &mut channels.host,
            ControlRequest::GetHostBinding { domain: 1 },
        ),
        ControlResponse::Host { .. }
    ));

    // The bound lane closing does settle the generation.
    drop(channels.host);
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let ControlResponse::Err { error } = endpoints_response(&mut channels.session) {
            if error == "not_ready" {
                break;
            }
        }
        assert!(
            Instant::now() < deadline,
            "the bound host lane EOF must settle its generation"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn publishing_for_a_stale_generation_is_rejected() {
    let fixture = fixture();
    let mut channels = channels(&fixture);
    assert!(matches!(
        grant_login(&mut channels.supervisor, getuid().as_raw()),
        ControlResponse::Ok { .. }
    ));
    let _start = start_host(&mut channels.supervisor, 1, group());
    let response = control_call(
        &mut channels.host,
        ControlRequest::PublishDomainEndpoints {
            domain: 1,
            host_generation: HostGeneration::random(),
            endpoints: ready_endpoints(1),
            x07: ready_x07(),
        },
    );
    assert_eq!(err_code(response), "stale_generation");
}

#[test]
fn launch_error_codes_are_stable() {
    assert_eq!(LaunchError::StaleGeneration.code(), "stale_generation");
    assert_eq!(LaunchError::NotReady.code(), "not_ready");
    assert_eq!(LaunchError::NotAuthorized.code(), "not_authorized");
}

#[test]
fn foreign_uid_host_and_session_peers_are_authenticated_on_their_channels() {
    let fixture = fixture();
    let authority_uid = getuid().as_raw();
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
    let (mut host_peer, foreign_uid) =
        match spawn_foreign_uid_peer(&fixture.handle.host_control_path(), authority_uid) {
            Ok(peer) => peer,
            Err(reason) => {
                report_missing_evidence(&format!("authority_uid={authority_uid} reason={reason}"));
                return;
            }
        };
    {
        use std::io::Write;
        let line = format!(
            "\nFOREIGN_UID_EVIDENCE: observed peer uid={foreign_uid} pid={} authority_uid={authority_uid}\n",
            host_peer.pid()
        );
        let _ = std::io::stderr().write_all(line.as_bytes());
    }
    assert_ne!(foreign_uid, authority_uid);
    assert_eq!(process_uid(host_peer.pid()), Some(foreign_uid));
    let host_start_time = process_start_time(host_peer.pid()).expect("host start");
    let host_group = process_group(host_peer.pid()).expect("host group");
    assert!(matches!(
        control_call(
            &mut supervisor,
            ControlRequest::GrantLogin {
                login_instance: 1,
                login_generation: 1,
                domain: 1,
                seat: 1,
                uid: foreign_uid,
                authorized_outputs: None,
            },
        ),
        ControlResponse::Ok { .. }
    ));
    let start: HostStart = json(control_call(
        &mut supervisor,
        ControlRequest::StartDomainHost {
            domain: 1,
            process_pid: host_peer.pid(),
            process_start_time: host_start_time,
            process_uid: foreign_uid,
            supervised_instance: host_group,
        },
    ));
    let binding: HostBinding = match host_peer
        .request(&ControlRequest::GetHostBinding { domain: 1 })
        .expect("host binding response")
    {
        ControlResponse::Host { json: body } => {
            serde_json::from_str(&body).expect("host binding json")
        }
        other => panic!("unexpected host binding response: {other:?}"),
    };
    assert_eq!(binding.host_generation, start.host_generation);
    assert_eq!(binding.scope.uid, foreign_uid);
    let foreign_scope = HostScope {
        login_instance: 1,
        login_generation: 1,
        domain: 1,
        seat: 1,
        uid: foreign_uid,
    };
    assert!(matches!(
        host_peer
            .request(&ControlRequest::PublishDomainEndpoints {
                domain: 1,
                host_generation: start.host_generation,
                endpoints: ready_endpoints_for(foreign_scope),
                x07: ready_x07(),
            })
            .expect("publish response"),
        ControlResponse::Ok { .. }
    ));

    let (mut session_peer, session_uid) =
        spawn_foreign_uid_peer(&fixture.handle.session_control_path(), authority_uid)
            .expect("the isolated environment provides a foreign session peer too");
    assert_eq!(session_uid, foreign_uid);
    let session_start_time = process_start_time(session_peer.pid()).expect("session start");
    let session_group = process_group(session_peer.pid()).expect("session group");
    let session_binding = SessionBinding {
        session_instance: 7,
        login_instance: 1,
        login_generation: 1,
        domain: 1,
        uid: foreign_uid,
        role: SessionRole::SessionLauncher,
        supervisor_instance: session_group,
        pid: session_peer.pid(),
        start_time: session_start_time,
    };
    assert!(matches!(
        control_call(
            &mut supervisor,
            ControlRequest::BindSessionRole {
                binding: session_binding,
            },
        ),
        ControlResponse::Ok { .. }
    ));
    let view: EndpointView = match session_peer
        .request(&ControlRequest::GetEndpoints {
            session_instance: 7,
            login_instance: 1,
            login_generation: 1,
            domain: 1,
        })
        .expect("endpoints response")
    {
        ControlResponse::Endpoints { json: body } => {
            serde_json::from_str(&body).expect("endpoints json")
        }
        other => panic!("unexpected endpoints response: {other:?}"),
    };
    assert_eq!(view.host_generation, start.host_generation);
    assert_eq!(view.endpoints.len(), 2);
    let launch_id = LaunchId::random();
    let prepared: PreparedLaunch = match session_peer
        .request(&ControlRequest::PrepareLaunch {
            session_instance: 7,
            request: LaunchRequest {
                login_instance: 1,
                login_generation: 1,
                domain: 1,
                launch_id,
                host_generation: start.host_generation,
                authority_generation: view.authority_generation,
                revision: view.revision,
                endpoint: None,
            },
        })
        .expect("prepare response")
    {
        ControlResponse::Launch { json: body } => {
            serde_json::from_str(&body).expect("prepared launch json")
        }
        other => panic!("unexpected prepare response: {other:?}"),
    };
    assert_eq!(prepared.launch_id, launch_id);
    assert_eq!(prepared.host_generation, start.host_generation);

    // A second live foreign-UID process that was never bound to a ledger
    // identity is refused on both protected channels.
    let (mut unbound_host, unbound_host_uid) =
        spawn_foreign_uid_peer(&fixture.handle.host_control_path(), authority_uid)
            .expect("second foreign host peer");
    assert_eq!(unbound_host_uid, foreign_uid);
    assert_eq!(
        err_code(
            unbound_host
                .request(&ControlRequest::GetHostBinding { domain: 1 })
                .expect("unbound foreign host binding")
        ),
        "not_authorized"
    );
    let (mut unbound_session, _) =
        spawn_foreign_uid_peer(&fixture.handle.session_control_path(), authority_uid)
            .expect("second foreign session peer");
    assert_eq!(
        err_code(
            unbound_session
                .request(&ControlRequest::GetEndpoints {
                    session_instance: 7,
                    login_instance: 1,
                    login_generation: 1,
                    domain: 1,
                })
                .expect("unbound foreign session endpoints")
        ),
        "not_authorized"
    );
}

#[test]
fn unbound_same_uid_peers_are_rejected_on_every_control_channel() {
    let fixture = fixture();
    let authority_uid = getuid().as_raw();
    let mut channels = channels(&fixture);
    assert!(matches!(
        grant_login(&mut channels.supervisor, authority_uid),
        ControlResponse::Ok { .. }
    ));
    bind_session(&mut channels.supervisor, authority_uid, group());
    let start = start_host(&mut channels.supervisor, 1, group());
    publish(&mut channels.host, 1, start.host_generation);

    // Positive controls on the three bound identities.
    assert!(matches!(
        control_call(
            &mut channels.supervisor,
            ControlRequest::GetBridgeStatus {
                domain: 1,
                host_generation: start.host_generation,
            },
        ),
        ControlResponse::Host { .. }
    ));
    assert!(matches!(
        control_call(
            &mut channels.host,
            ControlRequest::GetHostBinding { domain: 1 },
        ),
        ControlResponse::Host { .. }
    ));
    let before = get_endpoints(&mut channels.session);

    // A live same-UID process with no supervisor binding on the main channel.
    let mut main_peer =
        ControlPeerProcess::spawn(fixture.handle.control_path(), None, None).expect("main peer");
    assert_eq!(process_uid(main_peer.pid()), Some(authority_uid));
    assert_ne!(main_peer.pid(), process::id());
    let main_identity = main_peer.identity(
        authority_uid,
        process_group(main_peer.pid()).expect("main peer group"),
    );
    assert!(matches!(
        control_call(
            &mut channels.supervisor,
            ControlRequest::GrantLogin {
                login_instance: 2,
                login_generation: 1,
                domain: 2,
                seat: 1,
                uid: authority_uid,
                authorized_outputs: None,
            },
        ),
        ControlResponse::Ok { .. }
    ));
    assert_eq!(
        err_code(
            main_peer
                .request(&ControlRequest::StartDomainHost {
                    domain: 2,
                    process_pid: main_identity.pid,
                    process_start_time: main_identity.start_time,
                    process_uid: main_identity.uid,
                    supervised_instance: main_identity.supervised_instance,
                })
                .expect("unbound main response"),
        ),
        "unauthenticated"
    );
    assert!(
        fixture
            .handle
            .domain_hosts()
            .lock()
            .expect("hosts")
            .current_host(2)
            .is_none(),
        "an unbound main-channel peer must not start a host"
    );

    // The same live unbound process on the host channel.
    let mut host_peer = ControlPeerProcess::spawn(&fixture.handle.host_control_path(), None, None)
        .expect("host peer");
    assert_eq!(
        err_code(
            host_peer
                .request(&ControlRequest::GetHostBinding { domain: 1 })
                .expect("unbound host binding"),
        ),
        "not_authorized"
    );
    assert_eq!(
        err_code(
            host_peer
                .request(&ControlRequest::PublishDomainEndpoints {
                    domain: 1,
                    host_generation: start.host_generation,
                    endpoints: ready_endpoints(1),
                    x07: ready_x07(),
                })
                .expect("unbound publish"),
        ),
        "not_authorized"
    );

    // The same live unbound process on the session channel.
    let mut session_peer =
        ControlPeerProcess::spawn(&fixture.handle.session_control_path(), None, None)
            .expect("session peer");
    assert_eq!(
        err_code(
            session_peer
                .request(&ControlRequest::GetEndpoints {
                    session_instance: 7,
                    login_instance: 1,
                    login_generation: 1,
                    domain: 1,
                })
                .expect("unbound endpoints"),
        ),
        "not_authorized"
    );
    let unbound_launch = LaunchId::random();
    assert_eq!(
        err_code(
            session_peer
                .request(&ControlRequest::PrepareLaunch {
                    session_instance: 7,
                    request: LaunchRequest {
                        login_instance: 1,
                        login_generation: 1,
                        domain: 1,
                        launch_id: unbound_launch,
                        host_generation: start.host_generation,
                        authority_generation: before.authority_generation,
                        revision: before.revision,
                        endpoint: None,
                    },
                })
                .expect("unbound prepare"),
        ),
        "not_authorized"
    );
    assert_eq!(
        err_code(get_launch(&mut channels.supervisor, unbound_launch)),
        "not_available",
        "an unbound peer must not register a launch"
    );
    let after = get_endpoints(&mut channels.session);
    assert_eq!(after.revision, before.revision);
    assert_eq!(after.endpoints, before.endpoints);
    assert_eq!(after.host_generation, start.host_generation);
}

#[test]
fn confirm_launch_checks_the_actual_kernel_group_of_the_live_process() {
    let fixture = fixture();
    let mut channels = channels(&fixture);
    assert!(matches!(
        grant_login(&mut channels.supervisor, getuid().as_raw()),
        ControlResponse::Ok { .. }
    ));
    bind_session(&mut channels.supervisor, getuid().as_raw(), group());
    let start = start_host(&mut channels.supervisor, 1, group());
    publish(&mut channels.host, 1, start.host_generation);
    let launch_id = LaunchId::random();
    let prepared = prepare(&mut channels.session, launch_id, start.host_generation);

    // The report claims the expected supervised group while the live process
    // really belongs to another kernel group.
    let mut wrong = spawn_sleep_in_group(None);
    let wrong_pid = wrong.id();
    let wrong_start = process_start_time(wrong_pid).expect("start");
    let wrong_group = process_group(wrong_pid).expect("group");
    assert_ne!(wrong_group, group());
    assert_eq!(
        err_code(control_call(
            &mut channels.supervisor,
            ControlRequest::ConfirmLaunch {
                slot: prepared.launch_slot,
                process_pid: wrong_pid,
                process_start_time: wrong_start,
                process_uid: getuid().as_raw(),
                supervised_instance: group(),
            },
        )),
        "not_authorized"
    );
    let view: LaunchView = json(get_launch(&mut channels.session, launch_id));
    assert_eq!(
        view.phase,
        LaunchPhase::Registered,
        "a mismatched kernel group must not dispatch the slot"
    );

    // Positive control: a live process actually in the supervised group.
    let mut right = spawn_sleep_in_group(Some(group()));
    let right_pid = right.id();
    let right_start = process_start_time(right_pid).expect("start");
    assert_eq!(process_group(right_pid), Some(group()));
    assert!(matches!(
        confirm(
            &mut channels.supervisor,
            prepared.launch_slot,
            ProcessIdentity {
                pid: right_pid,
                start_time: right_start,
                uid: getuid().as_raw(),
                supervised_instance: group(),
            },
        ),
        ControlResponse::Ok { .. }
    ));
    let view: LaunchView = json(get_launch(&mut channels.session, launch_id));
    assert_eq!(view.phase, LaunchPhase::Dispatched);
    let _ = wrong.kill();
    let _ = wrong.wait();
    let _ = right.kill();
    let _ = right.wait();
}

#[test]
fn dead_session_cannot_confirm_and_live_replay_is_denied() {
    let fixture = fixture();
    let authority_uid = getuid().as_raw();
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
        grant_login(&mut supervisor, authority_uid),
        ControlResponse::Ok { .. }
    ));
    let start = start_host(&mut supervisor, 1, group());
    let mut host_stream =
        UnixStream::connect(fixture.handle.host_control_path()).expect("host connect");
    assert!(matches!(
        control_call(
            &mut host_stream,
            ControlRequest::PublishDomainEndpoints {
                domain: 1,
                host_generation: start.host_generation,
                endpoints: ready_endpoints(1),
                x07: ready_x07(),
            },
        ),
        ControlResponse::Ok { .. }
    ));

    let mut session = ControlPeerProcess::spawn(&fixture.handle.session_control_path(), None, None)
        .expect("session peer");
    let session_pid = session.pid();
    let session_binding = SessionBinding {
        session_instance: 7,
        login_instance: 1,
        login_generation: 1,
        domain: 1,
        uid: authority_uid,
        role: SessionRole::SessionLauncher,
        supervisor_instance: process_group(session_pid).expect("session group"),
        pid: session_pid,
        start_time: process_start_time(session_pid).expect("session start"),
    };
    assert!(matches!(
        control_call(
            &mut supervisor,
            ControlRequest::BindSessionRole {
                binding: session_binding.clone(),
            },
        ),
        ControlResponse::Ok { .. }
    ));
    let view: EndpointView = match session
        .request(&ControlRequest::GetEndpoints {
            session_instance: 7,
            login_instance: 1,
            login_generation: 1,
            domain: 1,
        })
        .expect("endpoints response")
    {
        ControlResponse::Endpoints { json: body } => {
            serde_json::from_str(&body).expect("endpoints json")
        }
        other => panic!("unexpected endpoints response: {other:?}"),
    };
    let launch_id = LaunchId::random();
    let prepared: PreparedLaunch = match session
        .request(&ControlRequest::PrepareLaunch {
            session_instance: 7,
            request: LaunchRequest {
                login_instance: 1,
                login_generation: 1,
                domain: 1,
                launch_id,
                host_generation: start.host_generation,
                authority_generation: view.authority_generation,
                revision: view.revision,
                endpoint: None,
            },
        })
        .expect("prepare response")
    {
        ControlResponse::Launch { json: body } => {
            serde_json::from_str(&body).expect("prepared launch json")
        }
        other => panic!("unexpected prepare response: {other:?}"),
    };

    // The original session process actually exits.
    let _ = session.child.kill();
    assert!(
        session.wait_until_exited(Duration::from_secs(5)),
        "original session must exit"
    );

    // Confirm for its slot fails with a fixed code even when the reported
    // group matches; the slot must never reach `Dispatched`.
    let mut live = spawn_sleep_in_group(None);
    let live_pid = live.id();
    assert_eq!(
        err_code(control_call(
            &mut supervisor,
            ControlRequest::ConfirmLaunch {
                slot: prepared.launch_slot,
                process_pid: live_pid,
                process_start_time: process_start_time(live_pid).expect("start"),
                process_uid: authority_uid,
                supervised_instance: session_binding.supervisor_instance,
            },
        )),
        "stale_generation"
    );
    let failed: LaunchView = json(control_call(
        &mut supervisor,
        ControlRequest::GetLaunch {
            session_instance: 7,
            login_instance: 1,
            login_generation: 1,
            domain: 1,
            launch_id,
        },
    ));
    assert_eq!(failed.phase, LaunchPhase::Failed);

    // Another live same-UID process can neither query nor register as the dead
    // session instance.
    let mut replay = ControlPeerProcess::spawn(&fixture.handle.session_control_path(), None, None)
        .expect("replay peer");
    assert_eq!(
        err_code(
            replay
                .request(&ControlRequest::GetEndpoints {
                    session_instance: 7,
                    login_instance: 1,
                    login_generation: 1,
                    domain: 1,
                })
                .expect("replay endpoints"),
        ),
        "not_authorized"
    );
    let replay_launch = LaunchId::random();
    assert_eq!(
        err_code(
            replay
                .request(&ControlRequest::PrepareLaunch {
                    session_instance: 7,
                    request: LaunchRequest {
                        login_instance: 1,
                        login_generation: 1,
                        domain: 1,
                        launch_id: replay_launch,
                        host_generation: start.host_generation,
                        authority_generation: view.authority_generation,
                        revision: view.revision,
                        endpoint: None,
                    },
                })
                .expect("replay prepare"),
        ),
        "not_authorized"
    );
    assert_eq!(
        err_code(control_call(
            &mut supervisor,
            ControlRequest::GetLaunch {
                session_instance: 7,
                login_instance: 1,
                login_generation: 1,
                domain: 1,
                launch_id: replay_launch,
            },
        )),
        "not_available"
    );

    // A fresh live session bound by the supervisor still works, and a replay
    // of its own prepare request is idempotent rather than a new slot.
    let mut fresh = ControlPeerProcess::spawn(&fixture.handle.session_control_path(), None, None)
        .expect("fresh session");
    let fresh_pid = fresh.pid();
    let fresh_binding = SessionBinding {
        session_instance: 8,
        login_instance: 1,
        login_generation: 1,
        domain: 1,
        uid: authority_uid,
        role: SessionRole::SessionLauncher,
        supervisor_instance: process_group(fresh_pid).expect("fresh group"),
        pid: fresh_pid,
        start_time: process_start_time(fresh_pid).expect("fresh start"),
    };
    assert!(matches!(
        control_call(
            &mut supervisor,
            ControlRequest::BindSessionRole {
                binding: fresh_binding,
            },
        ),
        ControlResponse::Ok { .. }
    ));
    let fresh_view: EndpointView = match fresh
        .request(&ControlRequest::GetEndpoints {
            session_instance: 8,
            login_instance: 1,
            login_generation: 1,
            domain: 1,
        })
        .expect("fresh endpoints")
    {
        ControlResponse::Endpoints { json: body } => {
            serde_json::from_str(&body).expect("fresh endpoints json")
        }
        other => panic!("unexpected fresh endpoints response: {other:?}"),
    };
    assert_eq!(fresh_view.host_generation, start.host_generation);
    let fresh_launch = LaunchId::random();
    let request = LaunchRequest {
        login_instance: 1,
        login_generation: 1,
        domain: 1,
        launch_id: fresh_launch,
        host_generation: start.host_generation,
        authority_generation: fresh_view.authority_generation,
        revision: fresh_view.revision,
        endpoint: None,
    };
    let first: PreparedLaunch = match fresh
        .request(&ControlRequest::PrepareLaunch {
            session_instance: 8,
            request: request.clone(),
        })
        .expect("fresh prepare")
    {
        ControlResponse::Launch { json: body } => {
            serde_json::from_str(&body).expect("fresh prepared json")
        }
        other => panic!("unexpected fresh prepare response: {other:?}"),
    };
    assert!(!first.already_registered);
    let second: PreparedLaunch = match fresh
        .request(&ControlRequest::PrepareLaunch {
            session_instance: 8,
            request,
        })
        .expect("fresh replay")
    {
        ControlResponse::Launch { json: body } => {
            serde_json::from_str(&body).expect("fresh replay json")
        }
        other => panic!("unexpected fresh replay response: {other:?}"),
    };
    assert!(second.already_registered);
    assert_eq!(second.launch_slot, first.launch_slot);

    let _ = live.kill();
    let _ = live.wait();
}

#[test]
fn configured_self_supervisor_binds_in_process_and_refuses_other_same_uid_peers() {
    let dir = tempfile::tempdir_in("/tmp").expect("temp dir");
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).expect("runtime dir mode");
    let seat = SeatConfig {
        seat_id: 1,
        outputs: vec![OutputConfig::standard("primary", 320, 240)],
    };
    let handle = start(DaemonConfig {
        producer_socket: dir.path().join("producer.sock"),
        control_socket: dir.path().join("control.sock"),
        seat,
        authority_uid: getuid().as_raw(),
        trusted_supervisor: Some(seatloomd::domain::self_binding()),
    })
    .expect("daemon starts");
    let mut supervisor = UnixStream::connect(handle.control_path()).expect("supervisor connect");
    let mut child = Command::new("sleep")
        .arg("60")
        .spawn()
        .expect("launch child");
    let pid = child.id();
    let identity = ProcessIdentity {
        pid,
        start_time: process_start_time(pid).expect("start time"),
        uid: getuid().as_raw(),
        supervised_instance: process_group(pid).expect("process group"),
    };
    // The daemon itself is the configured supervisor, so the production
    // control path works without a separate BindSupervisor handshake.
    assert!(matches!(
        grant_login(&mut supervisor, getuid().as_raw()),
        ControlResponse::Ok { .. }
    ));
    let start: HostStart = json(control_call(
        &mut supervisor,
        ControlRequest::StartDomainHost {
            domain: 1,
            process_pid: identity.pid,
            process_start_time: identity.start_time,
            process_uid: identity.uid,
            supervised_instance: identity.supervised_instance,
        },
    ));
    assert_eq!(start.endpoints.ready_protocols().len(), 0);
    // A different process with the same UID is not the configured supervisor.
    let mut other =
        ControlPeerProcess::spawn(handle.control_path(), None, None).expect("other peer");
    let response = other
        .request(&ControlRequest::StartDomainHost {
            domain: 1,
            process_pid: identity.pid,
            process_start_time: identity.start_time,
            process_uid: identity.uid,
            supervised_instance: identity.supervised_instance,
        })
        .expect("response");
    assert_eq!(err_code(response), "unauthenticated");
    let _ = child.kill();
    let _ = child.wait();
}
