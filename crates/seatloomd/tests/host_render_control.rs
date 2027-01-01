use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{self, Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use nix::unistd::getuid;
use seatloom_core::{LoginGrant, OutputConfig, SeatConfig, FOURCC_XR24};
use seatloom_domain_host::{
    layout_generation_token, restricted_xauthority_path, BridgeAnnouncement, BridgePrerequisites,
    BridgeSettings, Endpoint, EndpointView, HostGeneration, HostScope, HostStart, HostWindowFact,
    LaunchId, LaunchRequest, LibraryCapabilities, PresentationCommit, Protocol, SessionBinding,
    SessionRole, SupervisorBinding, X07,
};
use seatloom_protocol::{pixel_content_digest, BufferDescriptor, PlaneDesc, Rect, SubmitBuffer};
use seatloom_sdk::{Client, ConnectOptions, EventKind};
use seatloomd::control::{read_response, write_request, ControlRequest, ControlResponse};
use seatloomd::domain::SUPERVISOR_GENERATION;
use seatloomd::domain_supervision::DomainHostLaunch;
use seatloomd::host_render::{
    encode_hex, AcquireSyncWire, BackendFamilyWire, BackendSelectionModeWire,
    CandidateCapabilitiesWire, CapabilitySnapshotWire, CapabilityStateWire, CapabilityValueWire,
    DeviceLossWire, FormatSupportWire, FrameDescriptorWire, HostWindowStateReportWire,
    InstanceStateWire, LossStageWire, NodeKindWire, PlaneDescriptorWire, SelectionOutcomeWire,
    SettingsRequestWire, SettingsResponseWire, SubmitOutcomeWire, SyncSupportWire,
    SystemCandidateWire, SystemSnapshotWire, VisibleSizeWire, WindowStateWire,
};
use seatloomd::proc::{process_group, process_start_time};
use seatloomd::{DaemonConfig, DaemonHandle};
use serde::Deserialize;
use tempfile::TempDir;

const DOMAIN: u64 = 1;
const LOGIN: u64 = 1;
const LOGIN_GENERATION: u32 = 1;
const SESSION: u64 = 7;

struct Fixture {
    _dir: TempDir,
    handle: DaemonHandle,
    children: Mutex<Vec<Child>>,
}

impl Fixture {
    fn track(&self, child: Child) {
        self.children.lock().expect("children").push(child);
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::write(
            sidecar(self.handle.session_control_path(), ".settings-stop"),
            b"stop",
        );
        // The helper polls for the stop marker; keep the temporary directory
        // alive long enough for it to observe the marker before cleanup.
        thread::sleep(Duration::from_millis(50));
        if let Ok(mut children) = self.children.lock() {
            for mut child in children.drain(..) {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
}

fn sidecar(path: impl AsRef<Path>, suffix: &str) -> PathBuf {
    let mut name = path.as_ref().as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}

fn fixture(with_settings_entry: bool) -> Fixture {
    let dir = tempfile::tempdir().expect("temp dir");
    let settings_entry = if with_settings_entry {
        let script = dir.path().join("luwe-settings");
        let exe = std::env::current_exe().expect("test executable");
        let body = format!(
            "#!/bin/sh\nexec '{}' --exact settings_entry_helper --nocapture\n",
            exe.display()
        );
        fs::write(&script, body).expect("write settings entry");
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755))
            .expect("settings entry mode");
        Some(script)
    } else {
        None
    };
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
                start_time: process_start_time(process::id()).expect("start time"),
                uid: getuid().as_raw(),
            }),
        },
        DomainHostLaunch {
            executable: PathBuf::from(env!("CARGO_BIN_EXE_seatloom-domain-host")),
            settings_entry,
            display_min: 45_000,
            display_max: 45_020,
            attach_timeout: Duration::from_secs(3),
            stop_timeout: Duration::from_secs(2),
        },
    )
    .expect("daemon starts");
    Fixture {
        _dir: dir,
        handle,
        children: Mutex::new(Vec::new()),
    }
}

struct Channels {
    supervisor: UnixStream,
    host: HostProxy,
    session: UnixStream,
    host_generation: HostGeneration,
}

struct HostProxy {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl HostProxy {
    fn spawn(host_socket: &Path) -> Self {
        let exe = std::env::current_exe().expect("test executable");
        let group = process_group(process::id()).expect("process group");
        let mut child = Command::new(exe)
            .args(["--exact", "host_proxy_entry", "--nocapture"])
            .env("SEATLOOM_HOST_PROXY_SOCKET", host_socket)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .process_group(i32::try_from(group).expect("group id"))
            .spawn()
            .expect("host proxy");
        let stdin = child.stdin.take().expect("host proxy stdin");
        let stdout = BufReader::new(child.stdout.take().expect("host proxy stdout"));
        HostProxy {
            child,
            stdin,
            stdout,
        }
    }

    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn request(&mut self, request: &ControlRequest) -> ControlResponse {
        let line = serde_json::to_string(request).expect("host request json");
        writeln!(self.stdin, "{line}").expect("write host request");
        self.stdin.flush().expect("flush host request");
        loop {
            let mut line = String::new();
            let read = self
                .stdout
                .read_line(&mut line)
                .expect("read host response");
            assert!(read > 0, "host proxy exited");
            if let Some(payload) = line.trim().strip_prefix("@HOST@ ") {
                return serde_json::from_str(payload).expect("host response json");
            }
        }
    }
}

impl Drop for HostProxy {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

trait ControlChannelStream {
    fn exchange(&mut self, request: ControlRequest) -> ControlResponse;
}

impl ControlChannelStream for UnixStream {
    fn exchange(&mut self, request: ControlRequest) -> ControlResponse {
        write_request(self, &request).expect("write request");
        read_response(self)
            .expect("read response")
            .expect("response")
    }
}

impl ControlChannelStream for HostProxy {
    fn exchange(&mut self, request: ControlRequest) -> ControlResponse {
        self.request(&request)
    }
}

fn control_call(
    stream: &mut impl ControlChannelStream,
    request: ControlRequest,
) -> ControlResponse {
    stream.exchange(request)
}

fn json<T: for<'de> Deserialize<'de>>(response: ControlResponse) -> T {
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

fn ready_endpoints(scope: HostScope) -> Vec<Endpoint> {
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
        announcement: BridgeAnnouncement::proven(),
    }
}

fn setup(fixture: &Fixture) -> Channels {
    let uid = getuid().as_raw();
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
    fixture
        .handle
        .engine()
        .lock()
        .expect("engine lock")
        .grant_login(LoginGrant {
            login_instance: LOGIN,
            login_generation: LOGIN_GENERATION,
            domain: DOMAIN,
            seat: 1,
            uid,
            authorized_outputs: None,
        })
        .expect("engine grant login");
    let scope = HostScope {
        login_instance: LOGIN,
        login_generation: LOGIN_GENERATION,
        domain: DOMAIN,
        seat: 1,
        uid,
    };
    seatloomd::domain::register_login(&fixture.handle.domain_hosts(), scope).expect("register");
    let mut host = HostProxy::spawn(&fixture.handle.host_control_path());
    let pid = process::id();
    let start_time = process_start_time(pid).expect("start time");
    let group = process_group(pid).expect("process group");
    let host_pid = host.pid();
    let host_start = process_start_time(host_pid).expect("host start time");
    let host_group = process_group(host_pid).expect("host process group");
    let start: HostStart = json(control_call(
        &mut supervisor,
        ControlRequest::StartDomainHost {
            domain: DOMAIN,
            process_pid: host_pid,
            process_start_time: host_start,
            process_uid: uid,
            supervised_instance: host_group,
        },
    ));
    assert!(matches!(
        control_call(
            &mut host,
            ControlRequest::PublishDomainEndpoints {
                domain: DOMAIN,
                host_generation: start.host_generation,
                endpoints: ready_endpoints(scope),
                x07: ready_x07(),
            },
        ),
        ControlResponse::Ok { .. }
    ));
    let session =
        UnixStream::connect(fixture.handle.session_control_path()).expect("session connect");
    assert!(matches!(
        control_call(
            &mut supervisor,
            ControlRequest::BindSessionRole {
                binding: SessionBinding {
                    session_instance: SESSION,
                    login_instance: LOGIN,
                    login_generation: LOGIN_GENERATION,
                    domain: DOMAIN,
                    uid,
                    role: SessionRole::SessionLauncher,
                    supervisor_instance: group,
                    pid,
                    start_time,
                },
            },
        ),
        ControlResponse::Ok { .. }
    ));
    Channels {
        supervisor,
        host,
        session,
        host_generation: start.host_generation,
    }
}

fn endpoints(channels: &mut Channels) -> EndpointView {
    json(control_call(
        &mut channels.session,
        ControlRequest::GetEndpoints {
            session_instance: SESSION,
            login_instance: LOGIN,
            login_generation: LOGIN_GENERATION,
            domain: DOMAIN,
        },
    ))
}

fn zero_frame_digest() -> u64 {
    let file = tempfile::tempfile().expect("digest file");
    let len = u64::from(320u32 * 4) * u64::from(240u32);
    file.set_len(len).expect("digest size");
    pixel_content_digest(file.as_fd(), 0, len).expect("zero digest")
}

fn launch_window(
    channels: &mut Channels,
    fixture: &Fixture,
) -> (seatloom_domain_host::ProcessIdentity, LaunchId) {
    let view = endpoints(channels);
    let wayland = view
        .endpoints
        .iter()
        .find(|endpoint| endpoint.protocol == Protocol::Wayland)
        .expect("wayland endpoint");
    let launch_id = LaunchId::random();
    let prepared = json::<seatloom_domain_host::PreparedLaunch>(control_call(
        &mut channels.session,
        ControlRequest::PrepareLaunch {
            session_instance: SESSION,
            request: LaunchRequest {
                login_instance: LOGIN,
                login_generation: LOGIN_GENERATION,
                domain: DOMAIN,
                launch_id,
                host_generation: channels.host_generation,
                authority_generation: view.authority_generation,
                revision: view.revision,
                endpoint: None,
            },
        },
    ));
    let pid = process::id();
    let group = process_group(pid).expect("process group");
    let mut child = Command::new("sleep");
    child
        .arg("60")
        .process_group(i32::try_from(group).expect("group id"));
    let child = child.spawn().expect("launch child");
    let child_pid = child.id();
    fixture.track(child);
    let identity = seatloom_domain_host::ProcessIdentity {
        pid: child_pid,
        start_time: process_start_time(child_pid).expect("launch start"),
        uid: getuid().as_raw(),
        supervised_instance: process_group(child_pid).expect("launch group"),
    };
    assert!(matches!(
        control_call(
            &mut channels.supervisor,
            ControlRequest::ConfirmLaunch {
                slot: prepared.launch_slot,
                process_pid: identity.pid,
                process_start_time: identity.start_time,
                process_uid: identity.uid,
                supervised_instance: identity.supervised_instance,
            },
        ),
        ControlResponse::Ok { .. }
    ));
    assert!(matches!(
        control_call(
            &mut channels.host,
            ControlRequest::ReportWindowFact {
                fact: HostWindowFact {
                    domain: DOMAIN,
                    host_generation: channels.host_generation,
                    launch_id,
                    endpoint: wayland.endpoint,
                    protocol: Protocol::Wayland,
                    owner: identity,
                    window: 77,
                    view: 88,
                    revision: 3,
                    width: 320,
                    height: 240,
                    content_revision: 1,
                    content_digest: zero_frame_digest(),
                },
            },
        ),
        ControlResponse::Ok { .. }
    ));
    (identity, launch_id)
}

fn capability_snapshot() -> CapabilitySnapshotWire {
    CapabilitySnapshotWire {
        snapshot: SystemSnapshotWire {
            schema_version: 1,
            capability_generation: 1,
            capability_revision: 1,
            topology_generation: 1,
            candidates: vec![SystemCandidateWire {
                capability_id: 101,
                api: BackendFamilyWire::OpenGl,
                reachable: true,
                capabilities: CandidateCapabilitiesWire {
                    queue: CapabilityStateWire::Verified,
                    output_reachable: CapabilityStateWire::Verified,
                    formats: vec![FormatSupportWire {
                        format: "rgba8".to_string(),
                        modifier: "linear".to_string(),
                        import: CapabilityStateWire::Verified,
                        export: CapabilityStateWire::Verified,
                    }],
                    sync: vec![SyncSupportWire {
                        acquire: "explicit".to_string(),
                        release: "explicit".to_string(),
                        state: CapabilityStateWire::Verified,
                    }],
                    color: CapabilityStateWire::Verified,
                    alpha: CapabilityStateWire::Verified,
                    max_texture_size: CapabilityValueWire::Verified {
                        value: [8192, 8192],
                    },
                    max_inflight: CapabilityValueWire::Verified { value: 2 },
                    time_budget_ns: CapabilityValueWire::Verified { value: 8_000_000 },
                    storage_budget_bytes: CapabilityValueWire::Verified {
                        value: 64 * 1024 * 1024,
                    },
                    execution_budget: CapabilityValueWire::Verified { value: 1_000_000 },
                    effect_nodes: [
                        NodeKindWire::BackdropBlur,
                        NodeKindWire::Shadow,
                        NodeKindWire::RoundClip,
                        NodeKindWire::FocusOutline,
                    ]
                    .into_iter()
                    .collect(),
                },
                failure: None,
                driver_version: "driver-1.0".to_string(),
                device_id: "gpu-0001".to_string(),
                device_name: "Synthetic Render Device".to_string(),
                worker_generation: 7,
                domain_bindings: [DOMAIN].into_iter().collect(),
                probe_stage: None,
            }],
        },
        mode: BackendSelectionModeWire::Auto,
        output_id: 1,
        output_generation: 1,
        layout_generation: 1,
        visible_size: VisibleSizeWire {
            width: 320,
            height: 240,
        },
    }
}

fn publish_snapshot(channels: &mut Channels) -> SelectionOutcomeWire {
    json(control_call(
        &mut channels.supervisor,
        ControlRequest::PublishCapabilitySnapshot {
            domain: DOMAIN,
            snapshot: capability_snapshot(),
        },
    ))
}

fn report_window_state(channels: &mut Channels, launch_id: LaunchId) {
    assert!(matches!(
        control_call(
            &mut channels.host,
            ControlRequest::ReportHostWindowState {
                report: HostWindowStateReportWire {
                    domain: DOMAIN,
                    host_generation: channels.host_generation,
                    launch_id,
                    window: 77,
                    view: 88,
                    state: WindowStateWire {
                        maximized: false,
                        tiled: false,
                        fullscreen: false,
                        focused: true,
                    },
                },
            },
        ),
        ControlResponse::Ok { .. }
    ));
}

fn valid_frame_descriptor() -> FrameDescriptorWire {
    FrameDescriptorWire {
        frame_id: 9,
        source_id: 9,
        output_id: 1,
        output_generation: 1,
        capability_id: 101,
        capability_generation: 1,
        width: 320,
        height: 240,
        format: "rgba8".to_string(),
        modifier: "linear".to_string(),
        planes: vec![PlaneDescriptorWire {
            fd_generation: 1,
            offset: 0,
            stride: 320 * 4,
            size: 320 * 240 * 4,
        }],
        acquire: AcquireSyncWire::Explicit {
            fence_generation: 9,
        },
        sync_verified: true,
        damage: None,
    }
}

fn open_settings_entry(channels: &mut Channels) -> ControlResponse {
    control_call(
        &mut channels.session,
        ControlRequest::OpenSettingsEntry {
            session_instance: SESSION,
            login_instance: LOGIN,
            login_generation: LOGIN_GENERATION,
            domain: DOMAIN,
        },
    )
}

#[derive(Debug, Deserialize)]
struct SettingsEntryView {
    session_instance: u64,
    login_instance: u64,
    login_generation: u32,
    domain: u64,
    host_generation: HostGeneration,
    pid: u32,
    reused: bool,
}

fn settings_call(fixture: &Fixture, request: ControlRequest) -> ControlResponse {
    let socket = fixture.handle.session_control_path();
    let request_path = sidecar(&socket, ".settings-request");
    let response_path = sidecar(&socket, ".settings-response");
    let _ = fs::remove_file(&response_path);
    fs::write(
        &request_path,
        serde_json::to_string(&request).expect("request json"),
    )
    .expect("write settings request");
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(text) = fs::read_to_string(&response_path) {
            let _ = fs::remove_file(&response_path);
            return serde_json::from_str(&text).expect("settings response json");
        }
        assert!(Instant::now() < deadline, "settings helper did not answer");
        thread::sleep(Duration::from_millis(5));
    }
}

fn settings_request(fixture: &Fixture, request: SettingsRequestWire) -> ControlResponse {
    settings_call(fixture, ControlRequest::SettingsRequest { request })
}

fn wait_gone(pid: u32) {
    let deadline = Instant::now() + Duration::from_secs(5);
    let proc_entry = PathBuf::from(format!("/proc/{pid}"));
    while proc_entry.exists() {
        assert!(Instant::now() < deadline, "settings helper did not exit");
        thread::sleep(Duration::from_millis(5));
    }
}

fn teardown(channels: &mut Channels) {
    let _ = control_call(
        &mut channels.supervisor,
        ControlRequest::RetireDomain {
            domain: DOMAIN,
            reason: "test complete".to_string(),
        },
    );
}

/// Child entry point: a host-channel proxy that forwards JSON control requests
/// from the test process so Host-channel operations carry this child's real
/// process identity.
#[test]
fn host_proxy_entry() {
    let Ok(socket) = std::env::var("SEATLOOM_HOST_PROXY_SOCKET") else {
        return;
    };
    let mut stream = UnixStream::connect(&socket).expect("host proxy connect");
    for line in std::io::stdin().lock().lines() {
        let line = line.expect("host proxy line");
        if line.is_empty() {
            break;
        }
        let request: ControlRequest = serde_json::from_str(&line).expect("host proxy request");
        write_request(&mut stream, &request).expect("host proxy write request");
        let response = read_response(&mut stream)
            .expect("host proxy read response")
            .expect("host proxy response");
        println!(
            "@HOST@ {}",
            serde_json::to_string(&response).expect("host proxy response json")
        );
        std::io::stdout().flush().expect("host proxy flush");
    }
}

/// Child entry point: the supervised Settings process connects once to the
/// restricted session socket and forwards requests from the test driver. It
/// returns immediately when spawned as a normal test.
#[test]
fn settings_entry_helper() {
    let Ok(socket) = std::env::var("SEATLOOM_SESSION_CONTROL_SOCKET") else {
        return;
    };
    let socket_path = PathBuf::from(&socket);
    let request_path = PathBuf::from(format!("{socket}.settings-request"));
    let response_path = PathBuf::from(format!("{socket}.settings-response"));
    let response_tmp = PathBuf::from(format!("{socket}.settings-response.tmp"));
    let stop_path = PathBuf::from(format!("{socket}.settings-stop"));
    let mut stream = UnixStream::connect(&socket_path).expect("settings connects");
    loop {
        if stop_path.exists() {
            break;
        }
        if request_path.exists() {
            let Ok(text) = fs::read_to_string(&request_path) else {
                thread::sleep(Duration::from_millis(5));
                continue;
            };
            let request: ControlRequest = match serde_json::from_str(&text) {
                Ok(request) => request,
                Err(_) => {
                    thread::sleep(Duration::from_millis(5));
                    continue;
                }
            };
            write_request(&mut stream, &request).expect("settings write request");
            let response = read_response(&mut stream)
                .expect("settings read response")
                .expect("settings response");
            let payload = serde_json::to_string(&response).expect("settings response json");
            fs::write(&response_tmp, payload).expect("write settings response tmp");
            fs::rename(&response_tmp, &response_path).expect("rename settings response");
            let _ = fs::remove_file(&request_path);
        }
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn settings_entry_is_supervised_bound_and_reused_until_exit() {
    let fixture = fixture(true);
    let mut channels = setup(&fixture);
    let first: SettingsEntryView = json(open_settings_entry(&mut channels));
    assert!(!first.reused);
    assert!(first.pid > 0);
    assert_eq!(first.login_instance, LOGIN);
    assert_eq!(first.login_generation, LOGIN_GENERATION);
    assert_eq!(first.domain, DOMAIN);
    assert_eq!(first.host_generation, channels.host_generation);
    assert_ne!(first.session_instance, 0);

    let second: SettingsEntryView = json(open_settings_entry(&mut channels));
    assert!(second.reused);
    assert_eq!(second.pid, first.pid);
    assert_eq!(second.session_instance, first.session_instance);

    let publisher = match json::<SettingsResponseWire>(settings_request(
        &fixture,
        SettingsRequestWire::GetLocalPublisher,
    )) {
        SettingsResponseWire::LocalPublisher {
            publisher,
            login_instance,
            login_generation,
            domain,
            host_generation,
        } => {
            assert_eq!(login_instance, LOGIN);
            assert_eq!(login_generation, LOGIN_GENERATION);
            assert_eq!(domain, DOMAIN);
            assert_eq!(host_generation, channels.host_generation);
            publisher
        }
        other => panic!("expected local publisher, got {other:?}"),
    };
    assert_eq!(publisher.len(), 32);
    assert!(publisher
        .bytes()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)));

    match json::<SettingsResponseWire>(settings_request(&fixture, SettingsRequestWire::ListCatalog))
    {
        SettingsResponseWire::Catalog { entries } => {
            assert!(entries
                .iter()
                .any(|entry| entry.id == "window.rounded-corners" && entry.builtin));
            assert!(entries
                .iter()
                .any(|entry| entry.id == "window.shadow" && entry.builtin));
        }
        other => panic!("expected catalog, got {other:?}"),
    }

    assert_eq!(
        err_code(control_call(
            &mut channels.session,
            ControlRequest::SettingsRequest {
                request: SettingsRequestWire::ListCatalog,
            },
        )),
        "not_authorized"
    );
    assert_eq!(
        err_code(control_call(
            &mut channels.host,
            ControlRequest::OpenSettingsEntry {
                session_instance: SESSION,
                login_instance: LOGIN,
                login_generation: LOGIN_GENERATION,
                domain: DOMAIN,
            },
        )),
        "unauthenticated"
    );
    assert_eq!(
        err_code(control_call(
            &mut channels.session,
            ControlRequest::OpenSettingsEntry {
                session_instance: 999,
                login_instance: LOGIN,
                login_generation: LOGIN_GENERATION,
                domain: DOMAIN,
            },
        )),
        "unauthenticated"
    );

    fs::write(
        sidecar(fixture.handle.session_control_path(), ".settings-stop"),
        b"stop",
    )
    .expect("stop settings helper");
    wait_gone(first.pid);
    fs::remove_file(sidecar(
        fixture.handle.session_control_path(),
        ".settings-stop",
    ))
    .expect("clear stop marker");

    let respawned: SettingsEntryView = json(open_settings_entry(&mut channels));
    assert!(!respawned.reused);
    assert_ne!(respawned.pid, first.pid);
    assert_ne!(respawned.session_instance, first.session_instance);
    assert!(matches!(
        json::<SettingsResponseWire>(settings_request(
            &fixture,
            SettingsRequestWire::GetLocalPublisher,
        )),
        SettingsResponseWire::LocalPublisher { .. }
    ));
    teardown(&mut channels);
}

#[test]
fn settings_entry_is_closed_without_a_fixed_entry() {
    let fixture = fixture(false);
    let mut channels = setup(&fixture);
    assert_eq!(
        err_code(open_settings_entry(&mut channels)),
        "not_available"
    );
    teardown(&mut channels);
}

#[test]
fn settings_entry_reads_back_pending_then_ledger_effect_values() {
    let fixture = fixture(true);
    let mut channels = setup(&fixture);
    let view: SettingsEntryView = json(open_settings_entry(&mut channels));
    assert!(!view.reused);

    let policy = r#"{"format":1,"rules":[{"rule":"window-rule","priority":10,"match":{"app":"wayland:window-77"},"effects":[{"id":"window.rounded-corners","version":"1.0.0","op":"apply","params":{"radius_dp":6}}]}]}"#;
    match json::<SettingsResponseWire>(settings_request(
        &fixture,
        SettingsRequestWire::ReloadPolicy {
            bytes: encode_hex(policy.as_bytes()),
            expected_revision: 0,
        },
    )) {
        SettingsResponseWire::PolicyReloaded { revision } => assert_eq!(revision, 1),
        other => panic!("expected policy reload, got {other:?}"),
    }

    let (launch_owner, launch_id) = launch_window(&mut channels, &fixture);
    assert!(matches!(
        publish_snapshot(&mut channels),
        SelectionOutcomeWire::Selected {
            capability_id: 101,
            capability_generation: 1,
            api: BackendFamilyWire::OpenGl,
        }
    ));
    report_window_state(&mut channels, launch_id);

    let pin = match json::<SettingsResponseWire>(settings_request(
        &fixture,
        SettingsRequestWire::ListWindows,
    )) {
        SettingsResponseWire::Windows { windows } => {
            assert_eq!(windows.len(), 1);
            assert_eq!(windows[0].app, "wayland:window-77");
            windows[0].pin.clone()
        }
        other => panic!("expected windows, got {other:?}"),
    };

    // Before any frame matches the current revision the Host has no matching
    // receipt, so the window must explain as pending without actual values.
    match json::<SettingsResponseWire>(settings_request(
        &fixture,
        SettingsRequestWire::ExplainWindow {
            window: pin.clone(),
        },
    )) {
        SettingsResponseWire::Explain { snapshot } => {
            assert_eq!(snapshot.items.len(), 1);
            let item = &snapshot.items[0];
            assert_eq!(item.state, seatloomd::host_render::EffectStateWire::Pending);
            assert!(item.actual.is_none());
            assert!(item.frame_id.is_none());
        }
        other => panic!("expected explain, got {other:?}"),
    }

    let credential = match control_call(
        &mut channels.supervisor,
        ControlRequest::IssueCredential {
            login_instance: LOGIN,
            login_generation: LOGIN_GENERATION,
            process_pid: process::id(),
            process_start_time: process_start_time(process::id()).expect("start time"),
            role: 1,
            purpose: 1,
            domain: DOMAIN,
            seat: 1,
        },
    ) {
        ControlResponse::Ok { credential } => credential.expect("credential"),
        ControlResponse::Err { error } => panic!("issue credential failed: {error}"),
        other => panic!("unexpected response: {other:?}"),
    };
    let view = endpoints(&mut channels);
    let wayland = view
        .endpoints
        .iter()
        .find(|endpoint| endpoint.protocol == Protocol::Wayland)
        .expect("wayland endpoint");
    let _client = present_first_frame(&fixture, credential, channels.host_generation, launch_id);
    let receipt = fixture
        .handle
        .engine()
        .lock()
        .expect("engine lock")
        .last_presentation(DOMAIN)
        .expect("presentation receipt");
    let renderer_generation = fixture
        .handle
        .domain_hosts()
        .lock()
        .expect("domain hosts")
        .current_host(DOMAIN)
        .expect("current host")
        .renderer_generation;
    let commit = PresentationCommit {
        launch_id,
        host_generation: channels.host_generation,
        renderer_generation,
        endpoint: wayland.endpoint,
        protocol: Protocol::Wayland,
        owner: launch_owner,
        window: 77,
        view: 88,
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
            ControlRequest::RecordPresented { commit },
        ),
        ControlResponse::Ok { .. }
    ));

    match json::<SettingsResponseWire>(settings_request(
        &fixture,
        SettingsRequestWire::ExplainWindow { window: pin },
    )) {
        SettingsResponseWire::Explain { snapshot } => {
            // These values are the Host ledger read-back for the recorded
            // presented frame; they do not prove effect execution by a
            // renderer, which is tracked by the lower-layer evidence.
            assert_eq!(snapshot.policy_revision, 1);
            assert_eq!(snapshot.items.len(), 1);
            let item = &snapshot.items[0];
            assert_eq!(item.effect_id, "window.rounded-corners");
            assert_eq!(item.state, seatloomd::host_render::EffectStateWire::Applied);
            assert_eq!(item.backend, Some(BackendFamilyWire::OpenGl));
            assert!(matches!(
                item.actual.as_ref().and_then(|params| params.get("radius_dp")),
                Some(seatloomd::host_render::ParamValueWire::Number { value }) if (value - 6.0).abs() < 1e-9
            ));
        }
        other => panic!("expected explain, got {other:?}"),
    }
    teardown(&mut channels);
}

#[test]
fn settings_package_operations_are_refused_while_effect_tier_is_closed() {
    let fixture = fixture(true);
    let mut channels = setup(&fixture);
    let view: SettingsEntryView = json(open_settings_entry(&mut channels));
    assert!(!view.reused);
    assert!(!fixture
        .handle
        .engine()
        .lock()
        .expect("engine lock")
        .announced_capabilities()
        .contains(&"effect.v1"));

    let catalog_before = match json::<SettingsResponseWire>(settings_request(
        &fixture,
        SettingsRequestWire::ListCatalog,
    )) {
        SettingsResponseWire::Catalog { entries } => entries,
        other => panic!("expected catalog, got {other:?}"),
    };

    for request in [
        SettingsRequestWire::ListPackages,
        SettingsRequestWire::ValidatePackage {
            raw: encode_hex(b"not-a-package"),
            backend_results: Vec::new(),
        },
        SettingsRequestWire::RegisterPackage {
            token: 1,
            raw: encode_hex(b"not-a-package"),
        },
        SettingsRequestWire::SetPackageEnabled {
            effect_id: "window.rounded-corners".to_string(),
            version: "1.0.0".to_string(),
            digest: "0".repeat(64),
            enabled: true,
            validation: None,
        },
        SettingsRequestWire::WithdrawPackage {
            effect_id: "window.rounded-corners".to_string(),
            version: "1.0.0".to_string(),
            digest: "0".repeat(64),
        },
    ] {
        assert_eq!(
            err_code(settings_request(&fixture, request)),
            "not_announced"
        );
    }

    let catalog_after = match json::<SettingsResponseWire>(settings_request(
        &fixture,
        SettingsRequestWire::ListCatalog,
    )) {
        SettingsResponseWire::Catalog { entries } => entries,
        other => panic!("expected catalog, got {other:?}"),
    };
    assert_eq!(catalog_before, catalog_after);

    assert!(matches!(
        json::<SettingsResponseWire>(settings_request(
            &fixture,
            SettingsRequestWire::GetLocalPublisher,
        )),
        SettingsResponseWire::LocalPublisher { .. }
    ));
    teardown(&mut channels);
}

fn present_first_frame(
    fixture: &Fixture,
    credential: Vec<u8>,
    host_generation: HostGeneration,
    launch_id: LaunchId,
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
        window: Some(77),
        view: Some(88),
        host_hit_revision: Some(3),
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

#[test]
fn host_render_entries_require_the_matching_channel_and_validate_payloads() {
    let fixture = fixture(false);
    let mut channels = setup(&fixture);
    assert!(matches!(
        publish_snapshot(&mut channels),
        SelectionOutcomeWire::Selected {
            capability_id: 101,
            capability_generation: 1,
            api: BackendFamilyWire::OpenGl,
        }
    ));
    assert_eq!(
        err_code(control_call(
            &mut channels.host,
            ControlRequest::PublishCapabilitySnapshot {
                domain: DOMAIN,
                snapshot: capability_snapshot(),
            },
        )),
        "unauthenticated"
    );

    let (_, launch_id) = launch_window(&mut channels, &fixture);
    report_window_state(&mut channels, launch_id);
    assert_eq!(
        err_code(control_call(
            &mut channels.session,
            ControlRequest::ReportHostWindowState {
                report: HostWindowStateReportWire {
                    domain: DOMAIN,
                    host_generation: channels.host_generation,
                    launch_id,
                    window: 77,
                    view: 88,
                    state: WindowStateWire {
                        maximized: false,
                        tiled: false,
                        fullscreen: false,
                        focused: true,
                    },
                },
            },
        )),
        "unauthenticated"
    );

    let submitted: SubmitOutcomeWire = json(control_call(
        &mut channels.host,
        ControlRequest::SubmitHostFrame {
            domain: DOMAIN,
            host_generation: channels.host_generation,
            descriptor: valid_frame_descriptor(),
            expected_fd_generation: 1,
        },
    ));
    assert!(matches!(
        submitted,
        SubmitOutcomeWire::Started { frame_id: 9 }
    ));
    assert_eq!(
        err_code(control_call(
            &mut channels.host,
            ControlRequest::SubmitHostFrame {
                domain: DOMAIN,
                host_generation: channels.host_generation,
                descriptor: valid_frame_descriptor(),
                expected_fd_generation: 99,
            },
        )),
        "descriptor"
    );
    assert_eq!(
        err_code(control_call(
            &mut channels.session,
            ControlRequest::SubmitHostFrame {
                domain: DOMAIN,
                host_generation: channels.host_generation,
                descriptor: valid_frame_descriptor(),
                expected_fd_generation: 1,
            },
        )),
        "unauthenticated"
    );
    let completed: Option<FrameDescriptorWire> = json(control_call(
        &mut channels.host,
        ControlRequest::CompleteHostFrame {
            domain: DOMAIN,
            host_generation: channels.host_generation,
        },
    ));
    assert_eq!(completed.expect("completed frame").frame_id, 9);
    let empty: Option<FrameDescriptorWire> = json(control_call(
        &mut channels.host,
        ControlRequest::CompleteHostFrame {
            domain: DOMAIN,
            host_generation: channels.host_generation,
        },
    ));
    assert!(empty.is_none());

    let lost: InstanceStateWire = json(control_call(
        &mut channels.supervisor,
        ControlRequest::HostDeviceLost {
            domain: DOMAIN,
            host_generation: channels.host_generation,
            loss: DeviceLossWire {
                capability_id: 101,
                capability_generation: 1,
                stage: LossStageWire::Render,
            },
        },
    ));
    assert!(matches!(
        lost,
        InstanceStateWire::Lost {
            capability_generation: 1,
            stage: LossStageWire::Render,
        }
    ));
    assert_eq!(
        err_code(control_call(
            &mut channels.host,
            ControlRequest::HostDeviceLost {
                domain: DOMAIN,
                host_generation: channels.host_generation,
                loss: DeviceLossWire {
                    capability_id: 101,
                    capability_generation: 1,
                    stage: LossStageWire::Render,
                },
            },
        )),
        "unauthenticated"
    );
    assert!(matches!(
        control_call(
            &mut channels.supervisor,
            ControlRequest::HostBeginDeviceRecovery {
                domain: DOMAIN,
                host_generation: channels.host_generation,
            },
        ),
        ControlResponse::Ok { .. }
    ));
    assert_eq!(
        err_code(control_call(
            &mut channels.host,
            ControlRequest::HostBeginDeviceRecovery {
                domain: DOMAIN,
                host_generation: channels.host_generation,
            },
        )),
        "unauthenticated"
    );
    teardown(&mut channels);
}
