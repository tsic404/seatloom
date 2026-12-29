//! TC-R6 platform-contract round: run the production logind client against a
//! controlled logind D-Bus authority on an isolated test bus.

use std::collections::{BTreeMap, VecDeque};
use std::ffi::c_int;
use std::io::{BufRead, BufReader};
use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use seatloom_core::input_device::{DeviceOpener, InputSource};
use seatloom_core::{
    Authenticator, BackendDecision, BackendError, BackendFrame, DeviceEvent, DropReason,
    GreeterPhase, HeadlessBackend, InputKind, OutputConfig, PamRuntimeView, PresentationBackend,
    RouteDecision, RuntimeViewFile, ScanoutStopEvidence, SeatConfig, SessionLauncher, SystemClock,
};
use seatloomd::anchor::{
    pidfd_open, AnchorRequest, PeerCredentials, StartupRecord, StartupRegistry,
};
use seatloomd::authority::{
    AuthorityExecutable, ManagedAuthorityAuthenticator, ManagedSessionLauncher, SessionEntryGate,
};
use seatloomd::deployment::DeploymentConfig;
use seatloomd::display_manager::{
    DisplayCommandQueue, DisplayManagerConfig, DisplayOutput, SubmissionConfig,
};
use seatloomd::logind::{LogindClient, LogindEvent, PauseKind};
use seatloomd::managed::{
    handle_managed_event, managed_attempt_acceptance_probe, managed_authority_proof,
    managed_ready_file_content, spawn_managed_input_worker, ManagedInputOpener,
};
use seatloomd::managed_session::{
    ManagedEvent, ManagedSeatSession, PauseCompletion, SeatDevicePlan,
};
use seatloomd::multi_seat::{SeatRuntime, SeatSpec};
use seatloomd::starter::StartGate;
use sha2::{Digest, Sha256};
use zbus::interface;
use zbus::object_server::SignalEmitter;
use zbus::zvariant::{OwnedFd as ZOwnedFd, OwnedObjectPath};
use zbus::{connection::Builder as ConnectionBuilder, Connection};

const MANAGER_PATH: &str = "/org/freedesktop/login1";
const SESSION_PATH: &str = "/org/freedesktop/login1/session/c1";
const SEAT_PATH: &str = "/org/freedesktop/login1/seat/seat0";
const SESSION_ID: &str = "c1";
const SEAT_NAME: &str = "seat0";
const SERVICE_UID: u32 = 984;
const LEADER_PID: u32 = 4242;

struct TestBus {
    child: Child,
    _stdout: BufReader<ChildStdout>,
    address: String,
}

impl TestBus {
    fn start() -> Self {
        let mut child = Command::new("dbus-daemon")
            .args(["--session", "--nofork", "--print-address=1"])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("dbus-daemon is required for the logind platform-contract tests");
        let stdout = child.stdout.take().expect("dbus-daemon address pipe");
        let mut reader = BufReader::new(stdout);
        let mut address = String::new();
        reader
            .read_line(&mut address)
            .expect("read dbus-daemon address");
        let address = address.trim().to_string();
        assert!(!address.is_empty(), "dbus-daemon printed no address");
        TestBus {
            child,
            _stdout: reader,
            address,
        }
    }
}

impl Drop for TestBus {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[derive(Default)]
struct MockData {
    calls: Vec<String>,
    active: bool,
    uid: u32,
    leader_pid: u32,
    active_session: Option<(String, String)>,
    sessions: Vec<(String, String)>,
    seats: Vec<(String, String)>,
    pause_complete_at: Option<Instant>,
    device_paths: BTreeMap<(u32, u32), PathBuf>,
}

fn new_mock_data() -> Arc<Mutex<MockData>> {
    Arc::new(Mutex::new(MockData {
        active: true,
        uid: SERVICE_UID,
        leader_pid: LEADER_PID,
        active_session: Some((SESSION_ID.to_string(), SESSION_PATH.to_string())),
        sessions: vec![(SESSION_ID.to_string(), SESSION_PATH.to_string())],
        seats: vec![(SEAT_NAME.to_string(), SEAT_PATH.to_string())],
        ..MockData::default()
    }))
}

fn record(data: &Arc<Mutex<MockData>>, call: impl Into<String>) {
    data.lock().expect("mock data").calls.push(call.into());
}

fn calls(data: &Arc<Mutex<MockData>>) -> Vec<String> {
    data.lock().expect("mock data").calls.clone()
}

struct MockManager {
    data: Arc<Mutex<MockData>>,
}

struct MockSession {
    data: Arc<Mutex<MockData>>,
}

struct MockSeat {
    data: Arc<Mutex<MockData>>,
}

fn session_not_found(id: &str) -> zbus::fdo::Error {
    zbus::fdo::Error::Failed(format!("No session '{id}' known"))
}

#[interface(name = "org.freedesktop.login1.Manager")]
impl MockManager {
    #[zbus(name = "GetSessionByPID")]
    async fn get_session_by_pid(&self, pid: u32) -> zbus::fdo::Result<OwnedObjectPath> {
        record(&self.data, format!("GetSessionByPID({pid})"));
        let leader = self.data.lock().expect("mock data").leader_pid;
        if pid != leader {
            return Err(session_not_found(&pid.to_string()));
        }
        Ok(OwnedObjectPath::try_from(SESSION_PATH).expect("path"))
    }

    async fn get_session(&self, id: &str) -> zbus::fdo::Result<OwnedObjectPath> {
        record(&self.data, format!("GetSession({id})"));
        let data = self.data.lock().expect("mock data");
        match data.sessions.iter().find(|(known, _)| known == id) {
            Some((_, path)) => Ok(OwnedObjectPath::try_from(path.as_str()).expect("path")),
            None => Err(session_not_found(id)),
        }
    }

    async fn get_seat(&self, name: &str) -> zbus::fdo::Result<OwnedObjectPath> {
        record(&self.data, format!("GetSeat({name})"));
        let data = self.data.lock().expect("mock data");
        match data.seats.iter().find(|(known, _)| known == name) {
            Some((_, path)) => Ok(OwnedObjectPath::try_from(path.as_str()).expect("path")),
            None => Err(zbus::fdo::Error::Failed(format!("No seat '{name}' known"))),
        }
    }

    async fn list_seats(&self) -> Vec<(String, OwnedObjectPath)> {
        record(&self.data, "ListSeats()");
        let data = self.data.lock().expect("mock data");
        data.seats
            .iter()
            .map(|(name, path)| {
                (
                    name.clone(),
                    OwnedObjectPath::try_from(path.as_str()).expect("path"),
                )
            })
            .collect()
    }

    async fn terminate_session(&self, id: &str) -> zbus::fdo::Result<()> {
        record(&self.data, format!("TerminateSession({id})"));
        Ok(())
    }
}

#[interface(name = "org.freedesktop.login1.Session")]
impl MockSession {
    async fn take_control(&self, force: bool) -> zbus::fdo::Result<()> {
        record(&self.data, format!("TakeControl({force})"));
        if force {
            return Err(zbus::fdo::Error::Failed(
                "force control is not permitted".to_string(),
            ));
        }
        Ok(())
    }

    async fn release_control(&self) -> zbus::fdo::Result<()> {
        record(&self.data, "ReleaseControl()");
        Ok(())
    }

    async fn take_device(&self, major: u32, minor: u32) -> zbus::fdo::Result<(ZOwnedFd, bool)> {
        record(&self.data, format!("TakeDevice({major},{minor})"));
        let path = self
            .data
            .lock()
            .expect("mock data")
            .device_paths
            .get(&(major, minor))
            .cloned()
            .unwrap_or_else(|| PathBuf::from("/dev/null"));
        let file =
            std::fs::File::open(path).map_err(|err| zbus::fdo::Error::Failed(err.to_string()))?;
        let fd: OwnedFd = file.into();
        Ok((ZOwnedFd::from(fd), false))
    }

    async fn release_device(&self, major: u32, minor: u32) -> zbus::fdo::Result<()> {
        record(&self.data, format!("ReleaseDevice({major},{minor})"));
        Ok(())
    }

    async fn pause_device_complete(&self, major: u32, minor: u32) -> zbus::fdo::Result<()> {
        record(&self.data, format!("PauseDeviceComplete({major},{minor})"));
        self.data.lock().expect("mock data").pause_complete_at = Some(Instant::now());
        Ok(())
    }

    #[zbus(property, name = "Id")]
    fn id(&self) -> String {
        SESSION_ID.to_string()
    }

    #[zbus(property, name = "User")]
    fn user(&self) -> (u32, OwnedObjectPath) {
        let uid = self.data.lock().expect("mock data").uid;
        (
            uid,
            OwnedObjectPath::try_from("/org/freedesktop/login1/user/_984").expect("path"),
        )
    }

    #[zbus(property, name = "Seat")]
    fn seat(&self) -> (String, OwnedObjectPath) {
        (
            SEAT_NAME.to_string(),
            OwnedObjectPath::try_from(SEAT_PATH).expect("path"),
        )
    }

    #[zbus(property, name = "Class")]
    fn class(&self) -> String {
        "greeter".to_string()
    }

    #[zbus(property, name = "Leader")]
    fn leader(&self) -> u32 {
        self.data.lock().expect("mock data").leader_pid
    }

    #[zbus(property, name = "Active")]
    fn active(&self) -> bool {
        self.data.lock().expect("mock data").active
    }

    #[zbus(property, name = "VTNr")]
    fn vt_nr(&self) -> u32 {
        1
    }

    #[zbus(property, name = "State")]
    fn state(&self) -> String {
        "active".to_string()
    }

    #[zbus(property, name = "Type")]
    fn session_type(&self) -> String {
        "unspecified".to_string()
    }

    #[zbus(property, name = "Scope")]
    fn scope(&self) -> String {
        "session-c1.scope".to_string()
    }

    #[zbus(property, name = "TimestampMonotonic")]
    fn timestamp_monotonic(&self) -> u64 {
        0
    }

    #[zbus(signal)]
    async fn pause_device(
        emitter: &SignalEmitter<'_>,
        major: u32,
        minor: u32,
        kind: &str,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn resume_device(
        emitter: &SignalEmitter<'_>,
        major: u32,
        minor: u32,
        fd: ZOwnedFd,
    ) -> zbus::Result<()>;
}

#[interface(name = "org.freedesktop.login1.Seat")]
impl MockSeat {
    #[zbus(property, name = "Id")]
    fn seat_id(&self) -> String {
        SEAT_NAME.to_string()
    }

    #[zbus(property, name = "ActiveSession")]
    fn active_session(&self) -> (String, OwnedObjectPath) {
        let data = self.data.lock().expect("mock data");
        let (id, path) = data
            .active_session
            .clone()
            .unwrap_or_else(|| (String::new(), "/".to_string()));
        (id, OwnedObjectPath::try_from(path.as_str()).expect("path"))
    }
}

fn serve(
    runtime: &tokio::runtime::Runtime,
    address: &str,
    data: &Arc<Mutex<MockData>>,
) -> zbus::Result<Connection> {
    runtime.block_on(async {
        ConnectionBuilder::address(address)?
            .name("org.freedesktop.login1")?
            .serve_at(MANAGER_PATH, MockManager { data: data.clone() })?
            .serve_at(SESSION_PATH, MockSession { data: data.clone() })?
            .serve_at(SEAT_PATH, MockSeat { data: data.clone() })?
            .build()
            .await
    })
}

fn next_matching(
    receiver: &Receiver<LogindEvent>,
    predicate: impl Fn(&LogindEvent) -> bool,
) -> LogindEvent {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(
            !remaining.is_zero(),
            "timed out waiting for a matching logind event"
        );
        match receiver.recv_timeout(remaining) {
            Ok(event) if predicate(&event) => return event,
            Ok(_) => continue,
            Err(err) => panic!("logind event wait failed: {err}"),
        }
    }
}

fn unique_name_of(connection: &Connection) -> String {
    connection.unique_name().expect("unique name").to_string()
}

#[test]
fn client_binds_owner_session_properties_and_device_calls() {
    let bus = TestBus::start();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("runtime");
    let data = new_mock_data();
    let server = serve(&runtime, &bus.address, &data).expect("mock logind");
    let expected_owner = unique_name_of(&server);

    let client = LogindClient::connect_address(&bus.address, Duration::from_secs(2))
        .expect("client connection");
    let owner = client
        .current_owner()
        .expect("owner lookup")
        .expect("logind has an owner");
    assert_eq!(owner, expected_owner);

    assert_eq!(
        client.list_seats(&owner).expect("seats"),
        vec![(SEAT_NAME.to_string(), SEAT_PATH.to_string())]
    );
    assert_eq!(client.get_seat(&owner, SEAT_NAME).expect("seat"), SEAT_PATH);
    assert_eq!(
        client
            .get_session_by_pid(&owner, LEADER_PID)
            .expect("session by pid"),
        SESSION_PATH
    );
    assert_eq!(
        client.get_session(&owner, SESSION_ID).expect("session"),
        SESSION_PATH
    );

    let props = client
        .session_props(&owner, SESSION_PATH)
        .expect("session properties");
    assert_eq!(props.id, SESSION_ID);
    assert_eq!(props.path, SESSION_PATH);
    assert_eq!(props.uid, SERVICE_UID);
    assert_eq!(props.seat, SEAT_NAME);
    assert_eq!(props.seat_path, SEAT_PATH);
    assert_eq!(props.class, "greeter");
    assert_eq!(props.leader, LEADER_PID);
    assert!(props.active);
    assert_eq!(props.vtnr, 1);
    assert_eq!(props.state, "active");
    assert!(props.controller.is_none());
    assert_eq!(props.scope, "session-c1.scope");
    assert_eq!(props.timestamp_monotonic, 0);

    let active = client
        .seat_active_session(&owner, SEAT_PATH)
        .expect("active session");
    assert_eq!(active.id, SESSION_ID);
    assert_eq!(active.path, SESSION_PATH);

    client
        .take_control(&owner, SESSION_PATH, false)
        .expect("take control");
    let device = client
        .take_device(&owner, SESSION_PATH, 1, 3)
        .expect("take device");
    assert!(!device.paused);
    let stat = nix::sys::stat::fstat(device.fd.as_raw_fd()).expect("fstat");
    assert_eq!(stat.st_rdev, nix::sys::stat::makedev(1, 3));

    client
        .release_device(&owner, SESSION_PATH, 1, 3)
        .expect("release device");
    client
        .pause_device_complete(
            &owner,
            SESSION_PATH,
            1,
            3,
            Instant::now() + Duration::from_secs(2),
        )
        .expect("pause complete");
    client
        .release_control(&owner, SESSION_PATH)
        .expect("release control");
    client
        .terminate_session(&owner, SESSION_ID)
        .expect("terminate");

    let calls = calls(&data);
    let take_control = calls
        .iter()
        .position(|call| call == "TakeControl(false)")
        .expect("TakeControl(false) recorded");
    let take_device = calls
        .iter()
        .position(|call| call == "TakeDevice(1,3)")
        .expect("TakeDevice(1,3) recorded");
    assert!(
        take_control < take_device,
        "TakeDevice must follow TakeControl(false): {calls:?}"
    );
    for call in [
        "ReleaseDevice(1,3)",
        "PauseDeviceComplete(1,3)",
        "ReleaseControl()",
        "TerminateSession(c1)",
    ] {
        assert!(
            calls.iter().any(|seen| seen == call),
            "missing {call}: {calls:?}"
        );
    }

    assert!(
        client.get_session_by_pid(&owner, 9999).is_err(),
        "unknown pid must be refused, not defaulted"
    );
    assert!(
        client.take_control(&owner, SESSION_PATH, true).is_err(),
        "force control is never accepted by the platform contract mock"
    );

    runtime.block_on(server.close()).expect("close server");
    assert_eq!(
        client.current_owner().expect("owner lookup"),
        None,
        "a disappeared logind has no owner"
    );
}

#[test]
fn client_forwards_platform_signals_and_owner_changes() {
    let bus = TestBus::start();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("runtime");
    let data = new_mock_data();
    let server = serve(&runtime, &bus.address, &data).expect("mock logind");
    let first_owner = unique_name_of(&server);
    let client = LogindClient::connect_address(&bus.address, Duration::from_secs(2))
        .expect("client connection");
    let events = client.start_events().expect("event stream");

    let emitter = runtime.block_on(async {
        server
            .object_server()
            .interface::<_, MockSession>(SESSION_PATH)
            .await
            .expect("session interface")
            .signal_emitter()
            .clone()
    });
    for kind in ["pause", "force", "gone"] {
        runtime
            .block_on(MockSession::pause_device(&emitter, 226, 0, kind))
            .expect("emit pause");
        let event = next_matching(&events, |event| {
            matches!(
                event,
                LogindEvent::PauseDevice {
                    major: 226,
                    minor: 0,
                    ..
                }
            )
        });
        match event {
            LogindEvent::PauseDevice {
                sender,
                session_id,
                session_path,
                major,
                minor,
                kind: seen,
                ..
            } => {
                assert_eq!(sender.as_deref(), Some(first_owner.as_str()));
                assert_eq!(session_id, SESSION_ID);
                assert_eq!(session_path, SESSION_PATH);
                assert_eq!((major, minor), (226, 0));
                let expected = match kind {
                    "pause" => PauseKind::Pause,
                    "force" => PauseKind::Force,
                    _ => PauseKind::Gone,
                };
                assert_eq!(seen, expected);
            }
            other => panic!("unexpected event {other:?}"),
        }
    }
    runtime
        .block_on(MockSession::pause_device(&emitter, 226, 0, "bogus"))
        .expect("emit bogus pause");

    let file = std::fs::File::open("/dev/null").expect("open /dev/null");
    let fd: OwnedFd = file.into();
    runtime
        .block_on(MockSession::resume_device(
            &emitter,
            226,
            0,
            ZOwnedFd::from(fd),
        ))
        .expect("emit resume");
    let event = next_matching(&events, |event| {
        matches!(event, LogindEvent::ResumeDevice { .. })
    });
    match event {
        LogindEvent::ResumeDevice {
            sender,
            session_id,
            session_path,
            major,
            minor,
            fd,
            paused,
        } => {
            assert_eq!(sender.as_deref(), Some(first_owner.as_str()));
            assert_eq!(session_id, SESSION_ID);
            assert_eq!(session_path, SESSION_PATH);
            assert_eq!((major, minor), (226, 0));
            assert!(!paused);
            let fd = fd.expect("resume device fd");
            let stat = nix::sys::stat::fstat(fd.as_raw_fd()).expect("fstat");
            assert_eq!(stat.st_rdev, nix::sys::stat::makedev(1, 3));
        }
        other => panic!("unexpected event {other:?}"),
    }

    data.lock().expect("mock data").active = false;
    let session_ref = runtime.block_on(async {
        server
            .object_server()
            .interface::<_, MockSession>(SESSION_PATH)
            .await
            .expect("session interface")
    });
    runtime.block_on(async {
        let iface = session_ref.get_mut().await;
        iface
            .active_changed(session_ref.signal_emitter())
            .await
            .expect("emit Active change");
    });
    let event = next_matching(&events, |event| {
        matches!(event, LogindEvent::SessionChanged { .. })
    });
    match event {
        LogindEvent::SessionChanged {
            sender,
            session_path,
            active,
            ..
        } => {
            assert_eq!(sender.as_deref(), Some(first_owner.as_str()));
            assert_eq!(session_path, SESSION_PATH);
            assert_eq!(active, Some(false));
        }
        other => panic!("unexpected event {other:?}"),
    }

    data.lock().expect("mock data").active_session = None;
    let seat_ref = runtime.block_on(async {
        server
            .object_server()
            .interface::<_, MockSeat>(SEAT_PATH)
            .await
            .expect("seat interface")
    });
    runtime.block_on(async {
        let iface = seat_ref.get_mut().await;
        iface
            .active_session_changed(seat_ref.signal_emitter())
            .await
            .expect("emit ActiveSession change");
    });
    let event = next_matching(&events, |event| {
        matches!(event, LogindEvent::SeatChanged { .. })
    });
    match event {
        LogindEvent::SeatChanged {
            sender,
            seat_path,
            active_session,
        } => {
            assert_eq!(sender.as_deref(), Some(first_owner.as_str()));
            assert_eq!(seat_path, SEAT_PATH);
            assert!(
                active_session.is_none_or(|session| session.id.is_empty() && session.path == "/"),
                "an empty ActiveSession must never look active"
            );
        }
        other => panic!("unexpected event {other:?}"),
    }

    runtime.block_on(server.close()).expect("close first owner");
    let event = next_matching(&events, |event| {
        matches!(
            event,
            LogindEvent::OwnerChanged {
                old_owner: Some(old_owner),
                new_owner: None,
            } if old_owner == &first_owner
        )
    });
    assert!(matches!(event, LogindEvent::OwnerChanged { .. }));
    assert_eq!(client.current_owner().expect("owner lookup"), None);

    // A replacement authority gets a new unique name; late signals from the
    // old owner can never pass an owner check against the replacement.
    let replacement = serve(&runtime, &bus.address, &data).expect("replacement logind");
    let second_owner = unique_name_of(&replacement);
    assert_ne!(second_owner, first_owner);
    assert_eq!(
        client.current_owner().expect("owner lookup"),
        Some(second_owner.clone())
    );

    // A signal emitted by an unrelated connection is delivered with its own
    // sender so consumers can reject it before filling any evidence.
    let stray = runtime
        .block_on(async {
            ConnectionBuilder::address(bus.address.as_str())?
                .serve_at(SESSION_PATH, MockSession { data: data.clone() })?
                .build()
                .await
        })
        .expect("stray connection");
    let stray_name = unique_name_of(&stray);
    let stray_emitter = runtime.block_on(async {
        stray
            .object_server()
            .interface::<_, MockSession>(SESSION_PATH)
            .await
            .expect("stray interface")
            .signal_emitter()
            .clone()
    });
    runtime
        .block_on(MockSession::pause_device(&stray_emitter, 226, 0, "pause"))
        .expect("stray signal");
    let event = next_matching(
        &events,
        |event| matches!(event, LogindEvent::PauseDevice { sender: Some(sender), .. } if sender == &stray_name),
    );
    match event {
        LogindEvent::PauseDevice { sender, .. } => {
            assert_ne!(sender.as_deref(), Some(second_owner.as_str()));
        }
        other => panic!("unexpected event {other:?}"),
    }
    runtime.block_on(stray.close()).expect("close stray");
    runtime
        .block_on(replacement.close())
        .expect("close replacement");
}

#[test]
fn managed_session_round_trip_runs_over_controlled_logind_bus() {
    let bus = TestBus::start();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("runtime");
    let data = new_mock_data();
    let own_pid = std::process::id();
    let own_uid = nix::unistd::Uid::effective().as_raw();
    {
        let mut state = data.lock().expect("mock data");
        state.leader_pid = own_pid;
        state.uid = own_uid;
    }
    let server = serve(&runtime, &bus.address, &data).expect("mock logind");
    let owner = unique_name_of(&server);

    let mut registry = StartupRegistry::new(None, Duration::from_secs(5));
    registry.record(StartupRecord::new(
        "instance-managed".to_string(),
        3,
        7,
        1,
        SEAT_NAME.to_string(),
        own_uid,
        "seatloom".to_string(),
        Some(1),
    ));
    let registration = AnchorRequest::Register {
        startup_instance: "instance-managed".to_string(),
        service_generation: 3,
        seat_probe_generation: 7,
        system_seat: SEAT_NAME.to_string(),
        uid: own_uid,
        session_id: SESSION_ID.to_string(),
        anchor_pid: own_pid,
        anchor_start_time: seatloomd::proc::process_start_time(own_pid).expect("start time"),
    };
    let peer = PeerCredentials {
        pid: own_pid,
        uid: own_uid,
        gid: 0,
    };
    let anchor = registry
        .accept(
            &registration,
            &peer,
            Some(pidfd_open(own_pid).expect("pidfd")),
        )
        .expect("accepted anchor");
    let client =
        LogindClient::connect_address(&bus.address, Duration::from_secs(2)).expect("client");
    let events = client.start_events().expect("events");
    let mut session = ManagedSeatSession::open(
        Arc::new(client.clone()),
        &anchor,
        &SeatDevicePlan {
            service_uid: own_uid,
            card: PathBuf::from("/dev/null"),
            vt: Some(1),
            pause_timeout_ms: 500,
        },
    )
    .expect("managed session open");
    assert!(session.is_device_active());
    assert_eq!(session.owner(), owner);
    assert_eq!(session.session_id(), SESSION_ID);
    assert_eq!(session.device_generation(), 1);
    let recorded = calls(&data);
    let control = recorded
        .iter()
        .position(|call| call == "TakeControl(false)")
        .expect("TakeControl(false)");
    let device = recorded
        .iter()
        .position(|call| call == "TakeDevice(1,3)")
        .expect("TakeDevice(1,3)");
    assert!(control < device, "{recorded:?}");
    assert!(!recorded.iter().any(|call| call == "TakeControl(true)"));

    let emitter = runtime.block_on(async {
        server
            .object_server()
            .interface::<_, MockSession>(SESSION_PATH)
            .await
            .expect("session interface")
            .signal_emitter()
            .clone()
    });

    runtime
        .block_on(MockSession::pause_device(&emitter, 1, 3, "pause"))
        .expect("emit cooperative pause");
    let event = next_matching(&events, |event| {
        matches!(
            event,
            LogindEvent::PauseDevice {
                kind: PauseKind::Pause,
                ..
            }
        )
    });
    assert!(matches!(
        session.ingest(event),
        ManagedEvent::CooperativePause { .. }
    ));
    assert!(!session.is_device_active());
    assert_eq!(
        session.complete_cooperative_pause(true),
        PauseCompletion::Completed
    );

    let file = std::fs::File::open("/dev/null").expect("open /dev/null");
    let fd: OwnedFd = file.into();
    runtime
        .block_on(MockSession::resume_device(
            &emitter,
            1,
            3,
            ZOwnedFd::from(fd),
        ))
        .expect("emit resume");
    let event = next_matching(&events, |event| {
        matches!(event, LogindEvent::ResumeDevice { .. })
    });
    assert!(matches!(
        session.ingest(event),
        ManagedEvent::ResumeCandidate { generation: 2, .. }
    ));
    assert_eq!(session.device_generation(), 2);
    assert!(session.is_device_active());

    runtime
        .block_on(MockSession::pause_device(&emitter, 1, 3, "force"))
        .expect("emit forced pause");
    let event = next_matching(&events, |event| {
        matches!(
            event,
            LogindEvent::PauseDevice {
                kind: PauseKind::Force,
                ..
            }
        )
    });
    assert!(matches!(
        session.ingest(event),
        ManagedEvent::ForcedPause { .. }
    ));
    assert!(session.is_isolated());
    assert!(!session.is_device_active());
    let recorded = calls(&data);
    assert_eq!(
        recorded
            .iter()
            .filter(|call| *call == "PauseDeviceComplete(1,3)")
            .count(),
        1,
        "a forced pause must never be acknowledged: {recorded:?}"
    );
    assert!(recorded.iter().any(|call| call == "ReleaseDevice(1,3)"));
    assert!(recorded.iter().any(|call| call == "ReleaseControl()"));
    session.close();
    runtime.block_on(server.close()).expect("close server");
}

struct StubBackend {
    inner: HeadlessBackend,
}

impl StubBackend {
    fn new() -> Self {
        StubBackend {
            inner: HeadlessBackend::new(Arc::new(SystemClock)),
        }
    }
}

impl PresentationBackend for StubBackend {
    fn submit(&mut self, frame: &BackendFrame, storage: &[BorrowedFd<'_>]) -> BackendDecision {
        self.inner.submit(frame, storage)
    }

    fn submit_system(
        &mut self,
        output_id: u64,
        output_generation: u32,
        layers: &[seatloom_core::SystemLayer],
    ) -> BackendDecision {
        self.inner
            .submit_system(output_id, output_generation, layers)
    }

    fn stop_scanout(
        &mut self,
        output_id: u64,
        output_generation: u32,
    ) -> Result<ScanoutStopEvidence, BackendError> {
        Ok(ScanoutStopEvidence {
            output_id,
            output_generation,
            crtc_id: 1,
            crtc_active: false,
            planes: Vec::new(),
            observed_at_ns: 1,
        })
    }

    fn set_session_enabled(&mut self, _enabled: bool) -> Result<(), BackendError> {
        Ok(())
    }

    fn replace_device_fd(&mut self, _fd: BorrowedFd<'_>) -> Result<(), BackendError> {
        Ok(())
    }
}

type CountingGate = Arc<Mutex<Option<Arc<StartGate>>>>;
type CountingFrames = Arc<Mutex<Vec<(bool, bool)>>>;

struct CountingBackend {
    inner: StubBackend,
    gate: CountingGate,
    frames: CountingFrames,
    submissions: Arc<AtomicUsize>,
}

impl CountingBackend {
    fn new() -> (Self, CountingGate, CountingFrames, Arc<AtomicUsize>) {
        let gate = Arc::new(Mutex::new(None));
        let frames = Arc::new(Mutex::new(Vec::new()));
        let submissions = Arc::new(AtomicUsize::new(0));
        (
            CountingBackend {
                inner: StubBackend::new(),
                gate: gate.clone(),
                frames: frames.clone(),
                submissions: submissions.clone(),
            },
            gate,
            frames,
            submissions,
        )
    }
}

impl PresentationBackend for CountingBackend {
    fn submit(&mut self, frame: &BackendFrame, storage: &[BorrowedFd<'_>]) -> BackendDecision {
        self.inner.submit(frame, storage)
    }

    fn submit_system(
        &mut self,
        output_id: u64,
        output_generation: u32,
        layers: &[seatloom_core::SystemLayer],
    ) -> BackendDecision {
        let gate = self.gate.lock().expect("counting gate").clone();
        let sealed = gate
            .as_ref()
            .map(|gate| (gate.effect_latch_sealed(), gate.force_sealed()));
        if let Some(sealed) = sealed {
            self.frames.lock().expect("counting frames").push(sealed);
        }
        self.submissions.fetch_add(1, Ordering::SeqCst);
        self.inner
            .submit_system(output_id, output_generation, layers)
    }

    fn stop_scanout(
        &mut self,
        output_id: u64,
        output_generation: u32,
    ) -> Result<ScanoutStopEvidence, BackendError> {
        self.inner.stop_scanout(output_id, output_generation)
    }

    fn set_session_enabled(&mut self, enabled: bool) -> Result<(), BackendError> {
        self.inner.set_session_enabled(enabled)
    }

    fn replace_device_fd(&mut self, fd: BorrowedFd<'_>) -> Result<(), BackendError> {
        self.inner.replace_device_fd(fd)
    }
}

fn managed_pause_runtime(dir: &Path, uid: u32) -> SeatRuntime {
    managed_runtime(dir, uid, true, false)
}

fn managed_runtime(dir: &Path, uid: u32, auto_poll: bool, input_available: bool) -> SeatRuntime {
    managed_runtime_with_backend(
        dir,
        uid,
        auto_poll,
        input_available,
        Box::new(StubBackend::new()),
    )
}

fn managed_runtime_with_backend(
    dir: &Path,
    uid: u32,
    auto_poll: bool,
    input_available: bool,
    backend: Box<dyn PresentationBackend>,
) -> SeatRuntime {
    let display_config = DisplayManagerConfig {
        host_label: String::new(),
        seat_name: SEAT_NAME.to_string(),
        pam_service: "seatloom".to_string(),
        session_command: None,
        session_args: Vec::new(),
        input_available,
        rescue_available: false,
        osk_available: false,
        preparation_timeout: Duration::from_secs(5),
        auth_timeout: Duration::from_secs(5),
        login_accept_timeout: Duration::from_secs(5),
        config_generation: "test".to_string(),
    };
    SeatRuntime::start(
        SeatSpec {
            seat_id: 1,
            name: SEAT_NAME.to_string(),
        },
        SeatConfig {
            seat_id: 1,
            outputs: vec![OutputConfig::standard("primary", 640, 480)],
        },
        vec![DisplayOutput {
            output_id: 1,
            width: 640,
            height: 480,
        }],
        backend,
        dir.join("producer.sock"),
        dir.join("control.sock"),
        uid,
        true,
        Some((display_config, None, None, auto_poll, None)),
        false,
        None,
        None,
        None,
        None,
    )
    .expect("managed pause runtime")
}

fn open_proven_session(
    bus: &TestBus,
    runtime: &tokio::runtime::Runtime,
    data: &Arc<Mutex<MockData>>,
) -> (
    Arc<Mutex<ManagedSeatSession>>,
    Receiver<LogindEvent>,
    Connection,
) {
    let own_pid = std::process::id();
    let own_uid = nix::unistd::Uid::effective().as_raw();
    {
        let mut state = data.lock().expect("mock data");
        state.leader_pid = own_pid;
        state.uid = own_uid;
    }
    let server = serve(runtime, &bus.address, data).expect("mock logind");
    let mut registry = StartupRegistry::new(None, Duration::from_secs(5));
    registry.record(StartupRecord::new(
        "instance-pause".to_string(),
        3,
        7,
        1,
        SEAT_NAME.to_string(),
        own_uid,
        "seatloom".to_string(),
        Some(1),
    ));
    let registration = AnchorRequest::Register {
        startup_instance: "instance-pause".to_string(),
        service_generation: 3,
        seat_probe_generation: 7,
        system_seat: SEAT_NAME.to_string(),
        uid: own_uid,
        session_id: SESSION_ID.to_string(),
        anchor_pid: own_pid,
        anchor_start_time: seatloomd::proc::process_start_time(own_pid).expect("start time"),
    };
    let peer = PeerCredentials {
        pid: own_pid,
        uid: own_uid,
        gid: 0,
    };
    let anchor = registry
        .accept(
            &registration,
            &peer,
            Some(pidfd_open(own_pid).expect("pidfd")),
        )
        .expect("accepted anchor");
    let client =
        LogindClient::connect_address(&bus.address, Duration::from_secs(2)).expect("client");
    let events = client.start_events().expect("events");
    let session = ManagedSeatSession::open(
        Arc::new(client),
        &anchor,
        &SeatDevicePlan {
            service_uid: own_uid,
            card: PathBuf::from("/dev/null"),
            vt: Some(1),
            pause_timeout_ms: 500,
        },
    )
    .expect("managed session open");
    (Arc::new(Mutex::new(session)), events, server)
}

#[test]
fn cooperative_pause_seals_terminal_gates_and_answers_once_within_the_deadline() {
    let bus = TestBus::start();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("runtime");
    let data = new_mock_data();
    let (session, events, server) = open_proven_session(&bus, &runtime, &data);
    let identity = session.lock().expect("session").identity();
    let dir = tempfile::tempdir().expect("tempdir");
    let seat = managed_pause_runtime(dir.path(), nix::unistd::Uid::effective().as_raw());
    let gate = seat.gate().expect("display manager gate");
    let commands = seat.commands();
    let engine = seat.engine();

    let emitter = runtime.block_on(async {
        server
            .object_server()
            .interface::<_, MockSession>(SESSION_PATH)
            .await
            .expect("session interface")
            .signal_emitter()
            .clone()
    });
    let before_emit = Instant::now();
    runtime
        .block_on(MockSession::pause_device(&emitter, 1, 3, "pause"))
        .expect("emit cooperative pause");
    let event = next_matching(&events, |event| {
        matches!(
            event,
            LogindEvent::PauseDevice {
                kind: PauseKind::Pause,
                ..
            }
        )
    });
    let report = handle_managed_event(&engine, Some(&gate), &commands, &session, &identity, event)
        .expect("cooperative pause report");
    assert!(report.proven, "a stoppable device pause must be proven");
    assert!(report.terminal_at <= Instant::now());
    let ack_at = data
        .lock()
        .expect("mock data")
        .pause_complete_at
        .expect("PauseDeviceComplete timestamp");
    assert!(
        report.terminal_at <= ack_at,
        "terminal conclusion must precede the platform answer"
    );
    assert!(
        ack_at < before_emit + Duration::from_millis(500),
        "the single platform answer must land inside the original deadline"
    );
    assert_eq!(
        data.lock()
            .expect("mock data")
            .calls
            .iter()
            .filter(|call| *call == "PauseDeviceComplete(1,3)")
            .count(),
        1
    );
    assert!(gate.effect_latch_sealed());
    assert_eq!(
        engine.lock().expect("engine").system().state(),
        seatloom_core::SeatState::Paused
    );
    // Terminal gate: after the seal, a routed device event makes zero delivery
    // and readiness can no longer be published.
    let dropped = seat.input_sink().deliver(
        1,
        &DeviceEvent::Input {
            device_id: 1,
            kind: InputKind::Keyboard,
            payload: None,
        },
    );
    assert!(matches!(
        dropped,
        Some(RouteDecision::Dropped(DropReason::Sealed))
    ));
    assert!(seat.trusted_input().lock().expect("trusted").is_empty());
    assert!(!seat.input_sink().set_input_enabled(true));

    // A forced pause is never acknowledged cooperatively and isolates the Seat.
    runtime
        .block_on(MockSession::pause_device(&emitter, 1, 3, "force"))
        .expect("emit forced pause");
    let event = next_matching(&events, |event| {
        matches!(
            event,
            LogindEvent::PauseDevice {
                kind: PauseKind::Force,
                ..
            }
        )
    });
    assert!(
        handle_managed_event(&engine, Some(&gate), &commands, &session, &identity, event).is_none()
    );
    assert_eq!(
        data.lock()
            .expect("mock data")
            .calls
            .iter()
            .filter(|call| *call == "PauseDeviceComplete(1,3)")
            .count(),
        1,
        "a forced pause must add no cooperative answer"
    );
    assert!(session.lock().expect("session").is_isolated());
    assert!(matches!(
        engine.lock().expect("engine").system().state(),
        seatloom_core::SeatState::Quarantined
    ));
    session.lock().expect("session").close();
    runtime.block_on(server.close()).expect("close server");
}

#[test]
fn managed_cooperative_pause_then_resume_commits_safe_frame_before_reopen() {
    let bus = TestBus::start();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("runtime");
    let data = new_mock_data();
    let (session, events, server) = open_proven_session(&bus, &runtime, &data);
    let identity = session.lock().expect("session").identity();
    let dir = tempfile::tempdir().expect("tempdir");
    let (backend, gate_slot, frames, submissions) = CountingBackend::new();
    let mut seat = managed_runtime_with_backend(
        dir.path(),
        nix::unistd::Uid::effective().as_raw(),
        true,
        true,
        Box::new(backend),
    );
    let gate = seat.gate().expect("display manager gate");
    *gate_slot.lock().expect("counting gate slot") = Some(gate.clone());
    let commands = seat.commands();
    let engine = seat.engine();

    let emitter = runtime.block_on(async {
        server
            .object_server()
            .interface::<_, MockSession>(SESSION_PATH)
            .await
            .expect("session interface")
            .signal_emitter()
            .clone()
    });
    runtime
        .block_on(MockSession::pause_device(&emitter, 1, 3, "pause"))
        .expect("emit cooperative pause");
    let event = next_matching(&events, |event| {
        matches!(
            event,
            LogindEvent::PauseDevice {
                kind: PauseKind::Pause,
                ..
            }
        )
    });
    let report = handle_managed_event(&engine, Some(&gate), &commands, &session, &identity, event)
        .expect("cooperative pause report");
    assert!(report.proven);
    wait_until("managed pause committed", || {
        gate.effect_latch_sealed()
            && engine
                .try_lock()
                .map(|engine| engine.system().state() == seatloom_core::SeatState::Paused)
                .unwrap_or(false)
    });
    assert!(!gate.force_sealed());
    let frames_before = frames.lock().expect("frames").len();

    let replacement = std::fs::File::open("/dev/null").expect("open /dev/null");
    runtime
        .block_on(MockSession::resume_device(
            &emitter,
            1,
            3,
            ZOwnedFd::from(OwnedFd::from(replacement)),
        ))
        .expect("emit resume");
    let event = next_matching(&events, |event| {
        matches!(event, LogindEvent::ResumeDevice { .. })
    });
    assert!(
        handle_managed_event(&engine, Some(&gate), &commands, &session, &identity, event).is_none()
    );
    wait_until("managed resume committed", || {
        !gate.effect_latch_sealed()
            && !gate.force_sealed()
            && engine
                .try_lock()
                .map(|engine| engine.system().state() == seatloom_core::SeatState::Greeter)
                .unwrap_or(false)
    });

    let recorded = frames.lock().expect("frames");
    assert!(
        recorded.len() > frames_before,
        "the proven resume must publish a safe frame"
    );
    assert_eq!(
        recorded[frames_before],
        (true, false),
        "the safe frame must be submitted while the temporary pause latch is still sealed"
    );
    assert!(!gate.effect_latch_sealed());
    assert!(!gate.force_sealed());
    assert!(!gate.is_sealed());
    assert_eq!(
        seat.greeter_phase(),
        Some(seatloom_core::GreeterPhase::Ready)
    );
    assert!(submissions.load(Ordering::SeqCst) > 0);
    seat.stop();
    session.lock().expect("session").close();
    runtime.block_on(server.close()).expect("close server");
}

#[test]
fn permanent_force_seal_before_resume_publishes_no_frame_and_keeps_gate_closed() {
    let bus = TestBus::start();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("runtime");
    let data = new_mock_data();
    let (session, events, server) = open_proven_session(&bus, &runtime, &data);
    let identity = session.lock().expect("session").identity();
    let dir = tempfile::tempdir().expect("tempdir");
    let (backend, gate_slot, frames, submissions) = CountingBackend::new();
    let mut seat = managed_runtime_with_backend(
        dir.path(),
        nix::unistd::Uid::effective().as_raw(),
        true,
        true,
        Box::new(backend),
    );
    let gate = seat.gate().expect("display manager gate");
    *gate_slot.lock().expect("counting gate slot") = Some(gate.clone());
    let commands = seat.commands();
    let engine = seat.engine();

    let emitter = runtime.block_on(async {
        server
            .object_server()
            .interface::<_, MockSession>(SESSION_PATH)
            .await
            .expect("session interface")
            .signal_emitter()
            .clone()
    });
    runtime
        .block_on(MockSession::pause_device(&emitter, 1, 3, "pause"))
        .expect("emit cooperative pause");
    let event = next_matching(&events, |event| {
        matches!(
            event,
            LogindEvent::PauseDevice {
                kind: PauseKind::Pause,
                ..
            }
        )
    });
    let report = handle_managed_event(&engine, Some(&gate), &commands, &session, &identity, event)
        .expect("cooperative pause report");
    assert!(report.proven);
    wait_until("managed pause committed", || {
        gate.effect_latch_sealed()
            && engine
                .try_lock()
                .map(|engine| engine.system().state() == seatloom_core::SeatState::Paused)
                .unwrap_or(false)
    });

    gate.force_seal_without_wait();
    let frames_before = frames.lock().expect("frames").len();
    let submissions_before = submissions.load(Ordering::SeqCst);
    let replacement = std::fs::File::open("/dev/null").expect("open /dev/null");
    runtime
        .block_on(MockSession::resume_device(
            &emitter,
            1,
            3,
            ZOwnedFd::from(OwnedFd::from(replacement)),
        ))
        .expect("emit resume");
    let event = next_matching(&events, |event| {
        matches!(event, LogindEvent::ResumeDevice { .. })
    });
    assert!(
        handle_managed_event(&engine, Some(&gate), &commands, &session, &identity, event).is_none()
    );
    wait_until("resume command consumed", || commands.is_empty());
    std::thread::sleep(Duration::from_millis(150));

    assert_eq!(
        frames.lock().expect("frames").len(),
        frames_before,
        "permanent retirement that won first must publish zero resume frames"
    );
    assert_eq!(
        submissions.load(Ordering::SeqCst),
        submissions_before,
        "permanent retirement must make zero backend submissions"
    );
    assert!(gate.force_sealed());
    assert!(gate.effect_latch_sealed());
    assert!(gate.is_sealed());
    assert_eq!(
        engine.lock().expect("engine").system().state(),
        seatloom_core::SeatState::Paused
    );
    assert_ne!(
        seat.greeter_phase(),
        Some(seatloom_core::GreeterPhase::Ready)
    );
    seat.stop();
    session.lock().expect("session").close();
    runtime.block_on(server.close()).expect("close server");
}

#[test]
fn cooperative_pause_with_no_remaining_budget_still_answers_once() {
    let bus = TestBus::start();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("runtime");
    let data = new_mock_data();
    let (session, _events, server) = open_proven_session(&bus, &runtime, &data);
    let identity = session.lock().expect("session").identity();
    let dir = tempfile::tempdir().expect("tempdir");
    let seat = managed_pause_runtime(dir.path(), nix::unistd::Uid::effective().as_raw());
    let gate = seat.gate().expect("display manager gate");
    let commands = seat.commands();
    let engine = seat.engine();

    // The signal arrived before the previous 500 ms budget: no time remains.
    let event = LogindEvent::PauseDevice {
        sender: Some(identity.owner.clone()),
        session_id: identity.session_id.clone(),
        session_path: identity.session_path.clone(),
        major: 1,
        minor: 3,
        kind: PauseKind::Pause,
        received_at: Instant::now() - Duration::from_millis(600),
    };
    assert!(
        handle_managed_event(&engine, Some(&gate), &commands, &session, &identity, event).is_none()
    );
    assert!(session.lock().expect("session").is_isolated());
    assert_eq!(
        data.lock()
            .expect("mock data")
            .calls
            .iter()
            .filter(|call| *call == "PauseDeviceComplete(1,3)")
            .count(),
        1,
        "a zero-budget platform obligation must still be attempted exactly once"
    );
    session.lock().expect("session").close();
    runtime.block_on(server.close()).expect("close server");
}

#[test]
fn pause_entry_seals_the_effect_latch_before_waiting_for_the_session_lock() {
    let bus = TestBus::start();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("runtime");
    let data = new_mock_data();
    let (session, _events, server) = open_proven_session(&bus, &runtime, &data);
    let identity = session.lock().expect("session").identity();
    let dir = tempfile::tempdir().expect("tempdir");
    let seat = managed_pause_runtime(dir.path(), nix::unistd::Uid::effective().as_raw());
    let gate = seat.gate().expect("display manager gate");
    let commands = seat.commands();
    let engine = seat.engine();
    let event = LogindEvent::PauseDevice {
        sender: Some(identity.owner.clone()),
        session_id: identity.session_id.clone(),
        session_path: identity.session_path.clone(),
        major: 1,
        minor: 3,
        kind: PauseKind::Pause,
        received_at: Instant::now(),
    };

    // Keep the Session mutex held so the handler cannot ingest yet. The
    // lock-free terminal latch must still be sealed at the entry, before that
    // wait can block old-generation effects.
    let held = session.lock().expect("hold session");
    let worker_engine = engine.clone();
    let worker_gate = gate.clone();
    let worker_commands = commands.clone();
    let worker_session = session.clone();
    let worker_identity = identity.clone();
    let handle = std::thread::spawn(move || {
        handle_managed_event(
            &worker_engine,
            Some(&worker_gate),
            &worker_commands,
            &worker_session,
            &worker_identity,
            event,
        )
    });
    let deadline = Instant::now() + Duration::from_secs(2);
    while !gate.effect_latch_sealed() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(
        gate.effect_latch_sealed(),
        "the terminal latch must be sealed before waiting for the session lock"
    );
    drop(held);
    let _ = handle.join().expect("pause handler");
    session.lock().expect("session").close();
    runtime.block_on(server.close()).expect("close server");
}

struct ScriptedInputState {
    opener: Arc<ManagedInputOpener>,
    paths: Vec<PathBuf>,
    active: BTreeMap<PathBuf, (u64, Option<OwnedFd>)>,
    events: VecDeque<DeviceEvent>,
}

#[derive(Clone)]
struct ScriptedInputHandle {
    inner: Arc<Mutex<ScriptedInputState>>,
}

impl ScriptedInputHandle {
    fn new(opener: Arc<ManagedInputOpener>, paths: Vec<PathBuf>) -> Self {
        Self {
            inner: Arc::new(Mutex::new(ScriptedInputState {
                opener,
                paths,
                active: BTreeMap::new(),
                events: VecDeque::new(),
            })),
        }
    }

    fn source(&self) -> ScriptedInputSource {
        ScriptedInputSource {
            inner: self.inner.clone(),
        }
    }

    fn open_initial(&self) {
        self.resume();
    }

    fn resume(&self) {
        let (opener, paths) = {
            let state = self.inner.lock().expect("scripted input");
            (state.opener.clone(), state.paths.clone())
        };
        for path in paths {
            if let Ok((fd, id)) = opener.open_device_with_id(&path) {
                let id = id as u64;
                let mut state = self.inner.lock().expect("scripted input");
                state.active.insert(path, (id, Some(fd)));
                state.events.push_back(DeviceEvent::Added { device_id: id });
            }
        }
    }

    fn suspend(&self) {
        let (opener, active) = {
            let mut state = self.inner.lock().expect("scripted input");
            (state.opener.clone(), std::mem::take(&mut state.active))
        };
        for (_path, (id, fd)) in active {
            drop(fd);
            let _ = DeviceOpener::close_device(opener.as_ref(), id as c_int);
        }
    }

    fn push_key(&self, path: &Path, code: u32) -> bool {
        let mut state = self.inner.lock().expect("scripted input");
        let Some((id, _)) = state.active.get(path) else {
            return false;
        };
        let device_id = *id;
        state.events.push_back(DeviceEvent::Input {
            device_id,
            kind: InputKind::Keyboard,
            payload: Some(seatloom_core::InputPayload::Key {
                code,
                pressed: true,
            }),
        });
        true
    }

    fn active_id(&self, path: &Path) -> Option<u64> {
        self.inner
            .lock()
            .expect("scripted input")
            .active
            .get(path)
            .map(|(id, _)| *id)
    }

    fn pending_events(&self) -> usize {
        self.inner.lock().expect("scripted input").events.len()
    }
}

struct ScriptedInputSource {
    inner: Arc<Mutex<ScriptedInputState>>,
}

impl InputSource for ScriptedInputSource {
    fn poll(&mut self, timeout: Duration) -> Result<Vec<DeviceEvent>, BackendError> {
        let deadline = Instant::now() + timeout;
        loop {
            let events: Vec<DeviceEvent> = {
                let mut state = self.inner.lock().expect("scripted input");
                state.events.drain(..).collect()
            };
            if !events.is_empty() || Instant::now() >= deadline {
                return Ok(events);
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    fn device_count(&self) -> usize {
        self.inner.lock().expect("scripted input").active.len()
    }

    fn suspend(&mut self) {
        ScriptedInputHandle {
            inner: self.inner.clone(),
        }
        .suspend();
    }

    fn resume(&mut self) {
        ScriptedInputHandle {
            inner: self.inner.clone(),
        }
        .resume();
    }
}

fn wait_until(label: &str, mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(3);
    while !condition() {
        assert!(
            Instant::now() < deadline,
            "condition '{label}' was not reached in time"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn managed_input_worker_pauses_resumes_and_drops_stale_open_instances() {
    let bus = TestBus::start();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("runtime");
    let data = new_mock_data();
    data.lock()
        .expect("mock data")
        .device_paths
        .insert((1, 5), PathBuf::from("/dev/zero"));
    let (session, events, server) = open_proven_session(&bus, &runtime, &data);
    let identity = session.lock().expect("session").identity();
    let dir = tempfile::tempdir().expect("tempdir");
    let opener = Arc::new(ManagedInputOpener::new(session.clone()));
    let input = ScriptedInputHandle::new(opener.clone(), vec![PathBuf::from("/dev/zero")]);
    input.open_initial();
    assert!(session.lock().expect("session").input_shares_live());
    let seat = managed_runtime(
        dir.path(),
        nix::unistd::Uid::effective().as_raw(),
        false,
        true,
    );
    let engine = seat.engine();
    let gate = seat.gate().expect("display manager gate");
    let commands = seat.commands();
    let display = seat.display().expect("display manager");
    let ready = session.lock().expect("session").input_ready_flag();
    display
        .lock()
        .expect("display manager")
        .set_input_probe(Arc::new(move || ready.load(Ordering::SeqCst)));

    let admission = session.lock().expect("session").input_admission();
    let stop = Arc::new(AtomicBool::new(false));
    let worker = spawn_managed_input_worker(
        1,
        Box::new(input.source()),
        opener.clone(),
        seat.input_sink(),
        stop.clone(),
        session.clone(),
    );

    wait_until("input shares live", || {
        session.lock().expect("session").input_shares_live()
    });
    wait_until("initial added event drained", || {
        input.pending_events() == 0
    });
    wait_until("engine input enabled", || {
        engine.lock().expect("engine").input_enabled()
    });
    display.lock().expect("display manager").poll();
    let challenge = engine.lock().expect("engine").system().trusted_challenge();
    assert!(
        challenge.is_some(),
        "proven managed input must open the trusted form"
    );

    let path = Path::new("/dev/zero");
    let old_id = input.active_id(path).expect("opened input device id");
    let old_source = session
        .lock()
        .expect("session")
        .input_share_binding(old_id)
        .expect("input binding")
        .2;
    assert!(input.push_key(path, 30));
    wait_until("healthy input reaches the trusted queue", || {
        !seat.trusted_input().lock().expect("trusted").is_empty()
    });
    let first: Vec<_> = seat
        .trusted_input()
        .lock()
        .expect("trusted")
        .drain(..)
        .collect();
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].device_id, old_id);
    assert_eq!(first[0].code, 30);

    let emitter = runtime.block_on(async {
        server
            .object_server()
            .interface::<_, MockSession>(SESSION_PATH)
            .await
            .expect("session interface")
            .signal_emitter()
            .clone()
    });
    let before_pause = Instant::now();
    runtime
        .block_on(MockSession::pause_device(&emitter, 1, 5, "pause"))
        .expect("emit input cooperative pause");
    let event = next_matching(&events, |event| {
        matches!(
            event,
            LogindEvent::PauseDevice {
                major: 1,
                minor: 5,
                kind: PauseKind::Pause,
                ..
            }
        )
    });
    assert!(
        handle_managed_event(&engine, Some(&gate), &commands, &session, &identity, event).is_none()
    );
    wait_until("input readiness withdrawn by pause", || {
        !session.lock().expect("session").input_shares_live()
    });
    let ack = data
        .lock()
        .expect("mock data")
        .pause_complete_at
        .expect("input pause answer");
    assert!(ack >= before_pause);
    assert!(ack < before_pause + Duration::from_millis(500));
    assert_eq!(
        calls(&data)
            .iter()
            .filter(|call| *call == "PauseDeviceComplete(1,5)")
            .count(),
        1
    );
    let stale = seat.input_sink().deliver_admitted(
        1,
        &DeviceEvent::Input {
            device_id: old_id,
            kind: InputKind::Keyboard,
            payload: Some(seatloom_core::InputPayload::Key {
                code: 30,
                pressed: true,
            }),
        },
        Some(admission.as_ref()),
        Some(old_source),
    );
    assert!(
        stale.is_none(),
        "an event from the old open instance must not deliver after pause"
    );

    let replacement = std::fs::File::open("/dev/zero").expect("open /dev/zero");
    runtime
        .block_on(MockSession::resume_device(
            &emitter,
            1,
            5,
            ZOwnedFd::from(OwnedFd::from(replacement)),
        ))
        .expect("emit input resume");
    let event = next_matching(&events, |event| {
        matches!(
            event,
            LogindEvent::ResumeDevice {
                major: 1,
                minor: 5,
                ..
            }
        )
    });
    assert!(
        handle_managed_event(&engine, Some(&gate), &commands, &session, &identity, event).is_none()
    );
    assert!(
        !session.lock().expect("session").input_shares_live(),
        "a resume receipt alone must not restore readiness"
    );
    wait_until("resumed source installed", || {
        input.active_id(path).is_some_and(|id| id != old_id)
            && input.pending_events() == 0
            && session.lock().expect("session").input_shares_live()
    });
    let new_id = input.active_id(path).expect("reopened input device id");
    let new_source = session
        .lock()
        .expect("session")
        .input_share_binding(new_id)
        .expect("new input binding")
        .2;
    assert_ne!(new_source, old_source);
    assert_eq!(
        calls(&data)
            .iter()
            .filter(|call| *call == "TakeDevice(1,5)")
            .count(),
        1,
        "resume must consume the platform fd instead of taking another device"
    );
    let resumed_raw = input
        .inner
        .lock()
        .expect("scripted input")
        .active
        .get(path)
        .and_then(|(_, fd)| fd.as_ref())
        .map(AsRawFd::as_raw_fd)
        .expect("resumed fd is held by the source");
    let stat = nix::sys::stat::fstat(resumed_raw).expect("fstat resumed fd");
    assert_eq!(stat.st_rdev, nix::sys::stat::makedev(1, 5));
    assert!(seat
        .input_sink()
        .deliver_admitted(
            1,
            &DeviceEvent::Input {
                device_id: old_id,
                kind: InputKind::Keyboard,
                payload: None,
            },
            Some(admission.as_ref()),
            Some(old_source),
        )
        .is_none());
    assert!(input.push_key(path, 31));
    wait_until("replacement input reaches the trusted queue", || {
        seat.trusted_input()
            .lock()
            .expect("trusted")
            .iter()
            .any(|event| event.device_id == new_id && event.code == 31)
    });
    seat.trusted_input().lock().expect("trusted").clear();

    runtime
        .block_on(MockSession::pause_device(&emitter, 1, 5, "force"))
        .expect("emit forced input pause");
    let event = next_matching(&events, |event| {
        matches!(
            event,
            LogindEvent::PauseDevice {
                major: 1,
                minor: 5,
                kind: PauseKind::Force,
                ..
            }
        )
    });
    assert!(
        handle_managed_event(&engine, Some(&gate), &commands, &session, &identity, event).is_none()
    );
    assert!(!session.lock().expect("session").input_shares_live());
    assert_eq!(
        calls(&data)
            .iter()
            .filter(|call| *call == "PauseDeviceComplete(1,5)")
            .count(),
        1,
        "a forced input pause gets no cooperative answer"
    );

    stop.store(true, Ordering::SeqCst);
    let _ = worker.join();
    session.lock().expect("session").close();
    runtime.block_on(server.close()).expect("close server");
    drop(seat);
}

#[test]
fn managed_ready_file_publishes_proven_input_and_presented_greeter() {
    let bus = TestBus::start();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("runtime");
    let data = new_mock_data();
    data.lock()
        .expect("mock data")
        .device_paths
        .insert((1, 5), PathBuf::from("/dev/zero"));
    let (session, _events, server) = open_proven_session(&bus, &runtime, &data);
    let uid = nix::unistd::Uid::effective().as_raw();
    let dir = tempfile::tempdir().expect("tempdir");
    let ready = dir.path().join("ready");

    let mut unavailable = managed_runtime(dir.path(), uid, false, false);
    assert!(!session.lock().expect("session").input_shares_live());
    assert_eq!(unavailable.greeter_phase(), Some(GreeterPhase::Unavailable));
    std::fs::write(
        &ready,
        managed_ready_file_content(
            1,
            session.lock().expect("session").input_shares_live(),
            unavailable.greeter_phase() == Some(GreeterPhase::Ready),
        ),
    )
    .expect("write unavailable ready file");
    assert_eq!(
        std::fs::read_to_string(&ready).expect("ready file"),
        "ready\ninput=disabled\ngreeter=unavailable\nseats=1\nmanaged-sessions=proven\n"
    );
    unavailable.stop();

    let opener = Arc::new(ManagedInputOpener::new(session.clone()));
    let input = ScriptedInputHandle::new(opener.clone(), vec![PathBuf::from("/dev/zero")]);
    input.open_initial();
    assert!(session.lock().expect("session").input_shares_live());
    let ready_dir = tempfile::tempdir().expect("ready tempdir");
    let mut proven = managed_runtime(ready_dir.path(), uid, false, true);
    let ready_flag = session.lock().expect("session").input_ready_flag();
    let display = proven.display().expect("display manager");
    display
        .lock()
        .expect("display manager")
        .set_input_probe(Arc::new(move || ready_flag.load(Ordering::SeqCst)));
    display.lock().expect("display manager").poll();
    assert_eq!(proven.greeter_phase(), Some(GreeterPhase::Ready));
    std::fs::write(
        &ready,
        managed_ready_file_content(
            1,
            session.lock().expect("session").input_shares_live(),
            proven.greeter_phase() == Some(GreeterPhase::Ready),
        ),
    )
    .expect("write proven ready file");
    assert_eq!(
        std::fs::read_to_string(&ready).expect("ready file"),
        "ready\ninput=enabled\ngreeter=ready\nseats=1\nmanaged-sessions=proven\n"
    );
    proven.stop();
    session.lock().expect("session").close();
    runtime.block_on(server.close()).expect("close server");
}

#[test]
fn cooperative_pause_seals_and_answers_within_the_deadline_when_engine_is_contended() {
    let bus = TestBus::start();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("runtime");
    let data = new_mock_data();
    let (session, events, server) = open_proven_session(&bus, &runtime, &data);
    let identity = session.lock().expect("session").identity();
    let dir = tempfile::tempdir().expect("tempdir");
    let seat = managed_pause_runtime(dir.path(), nix::unistd::Uid::effective().as_raw());
    let gate = seat.gate().expect("display manager gate");
    let commands = seat.commands();
    let engine = seat.engine();
    let sink = seat.input_sink();
    let emitter = runtime.block_on(async {
        server
            .object_server()
            .interface::<_, MockSession>(SESSION_PATH)
            .await
            .expect("session interface")
            .signal_emitter()
            .clone()
    });
    let before_emit = Instant::now();
    runtime
        .block_on(MockSession::pause_device(&emitter, 1, 3, "pause"))
        .expect("emit cooperative pause");
    let event = next_matching(&events, |event| {
        matches!(
            event,
            LogindEvent::PauseDevice {
                kind: PauseKind::Pause,
                ..
            }
        )
    });

    let (sealed_tx, sealed_rx) = std::sync::mpsc::channel();
    gate.set_before_seal_publish(move || {
        let _ = sealed_tx.send(());
    });

    // Keep the Engine locked and let an input commit enter its commit path.
    // In the inverted order it would hold effect_commit while waiting here and
    // block the terminal seal past the pause deadline.
    let held_engine = engine.lock().expect("hold engine lock");
    let (commit_tx, commit_rx) = std::sync::mpsc::channel();
    let commit_sink = sink.clone();
    let commit = std::thread::spawn(move || {
        let _ = commit_tx.send(commit_sink.set_input_enabled(true));
    });
    let (deliver_tx, deliver_rx) = std::sync::mpsc::channel();
    let deliver_sink = sink.clone();
    let delivery = std::thread::spawn(move || {
        let decision = deliver_sink.deliver(
            1,
            &DeviceEvent::Input {
                device_id: 77,
                kind: InputKind::Keyboard,
                payload: None,
            },
        );
        let _ = deliver_tx.send(decision);
    });
    std::thread::sleep(Duration::from_millis(50));

    let pause_engine = engine.clone();
    let pause_gate = gate.clone();
    let pause_commands = commands.clone();
    let pause_session = session.clone();
    let pause_identity = identity.clone();
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let pause = std::thread::spawn(move || {
        let report = handle_managed_event(
            &pause_engine,
            Some(&pause_gate),
            &pause_commands,
            &pause_session,
            &pause_identity,
            event,
        );
        let _ = done_tx.send(report.is_some());
    });

    let sealed_before_release = sealed_rx.recv_timeout(Duration::from_millis(200)).is_ok();
    let answer_budget =
        (before_emit + Duration::from_millis(500)).saturating_duration_since(Instant::now());
    let answered_before_release = done_rx.recv_timeout(answer_budget).is_ok();
    let ack_before_release = data.lock().expect("mock data").pause_complete_at;

    drop(held_engine);
    pause.join().expect("pause handler");
    commit.join().expect("commit writer");
    delivery.join().expect("delivery writer");

    assert!(
        sealed_before_release,
        "the terminal latch must be sealed while the Engine lock is still held"
    );
    assert!(
        answered_before_release,
        "the cooperative pause must finish while the Engine lock is still held"
    );
    let ack_at = ack_before_release.expect("PauseDeviceComplete timestamp");
    assert!(
        ack_at < before_emit + Duration::from_millis(500),
        "the single platform answer must land inside the original deadline"
    );
    assert_eq!(
        data.lock()
            .expect("mock data")
            .calls
            .iter()
            .filter(|call| *call == "PauseDeviceComplete(1,3)")
            .count(),
        1,
        "Engine contention must still produce exactly one platform answer"
    );
    assert!(gate.effect_latch_sealed());
    let committed = commit_rx.recv_timeout(Duration::from_secs(1));
    assert_eq!(
        committed,
        Ok(false),
        "the gated commit must observe the seal and publish nothing"
    );
    assert!(matches!(
        deliver_rx.recv_timeout(Duration::from_secs(1)),
        Ok(Some(RouteDecision::Dropped(DropReason::Sealed)))
    ));
    assert!(seat.trusted_input().lock().expect("trusted").is_empty());
    assert!(!engine.lock().expect("engine").input_enabled());
    session.lock().expect("session").close();
    runtime.block_on(server.close()).expect("close server");
}

#[test]
fn cooperative_pause_with_a_contended_session_isolates_and_answers_within_the_deadline() {
    let bus = TestBus::start();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("runtime");
    let data = new_mock_data();
    let (session, events, server) = open_proven_session(&bus, &runtime, &data);
    let identity = session.lock().expect("session").identity();
    let dir = tempfile::tempdir().expect("tempdir");
    // Keep the Engine lock uncontended so only the held Session mutex is tested.
    let seat = managed_runtime(
        dir.path(),
        nix::unistd::Uid::effective().as_raw(),
        false,
        false,
    );
    let gate = seat.gate().expect("display manager gate");
    let commands = seat.commands();
    let engine = seat.engine();
    let emitter = runtime.block_on(async {
        server
            .object_server()
            .interface::<_, MockSession>(SESSION_PATH)
            .await
            .expect("session interface")
            .signal_emitter()
            .clone()
    });

    // Hold the Session mutex across the signal and the whole stop-scan
    // budget. The handler must still derive the answer binding without the
    // lock, publish isolation, and answer inside the original deadline.
    let held = session.lock().expect("hold session");
    let before_emit = Instant::now();
    runtime
        .block_on(MockSession::pause_device(&emitter, 1, 3, "pause"))
        .expect("emit cooperative pause");
    let event = next_matching(&events, |event| {
        matches!(
            event,
            LogindEvent::PauseDevice {
                kind: PauseKind::Pause,
                ..
            }
        )
    });
    let worker_engine = engine.clone();
    let worker_gate = gate.clone();
    let worker_commands = commands.clone();
    let worker_session = session.clone();
    let worker_identity = identity.clone();
    let handle = std::thread::spawn(move || {
        handle_managed_event(
            &worker_engine,
            Some(&worker_gate),
            &worker_commands,
            &worker_session,
            &worker_identity,
            event,
        )
    });
    assert!(handle.join().expect("pause handler").is_none());
    drop(held);

    let ack_at = data
        .lock()
        .expect("mock data")
        .pause_complete_at
        .expect("PauseDeviceComplete timestamp");
    assert!(
        ack_at < before_emit + Duration::from_millis(500),
        "the single platform answer must land inside the original deadline"
    );
    assert_eq!(
        data.lock()
            .expect("mock data")
            .calls
            .iter()
            .filter(|call| *call == "PauseDeviceComplete(1,3)")
            .count(),
        1,
        "a contended Session must still produce exactly one platform answer"
    );
    assert!(
        gate.effect_latch_sealed(),
        "a contended Session must still publish the lock-free isolation verdict"
    );
    assert!(matches!(
        engine.lock().expect("engine").system().state(),
        seatloom_core::SeatState::Quarantined
    ));
    assert!(!seat.input_sink().set_input_enabled(true));

    session.lock().expect("session").close();
    runtime.block_on(server.close()).expect("close server");
}

#[test]
fn cooperative_pause_without_a_stop_scan_ack_isolates_and_answers_within_the_deadline() {
    let bus = TestBus::start();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("runtime");
    let data = new_mock_data();
    let (session, events, server) = open_proven_session(&bus, &runtime, &data);
    let identity = session.lock().expect("session").identity();
    let dir = tempfile::tempdir().expect("tempdir");
    // Keep the Engine lock uncontended so only the missing stop-scan receipt is tested.
    let seat = managed_runtime(
        dir.path(),
        nix::unistd::Uid::effective().as_raw(),
        false,
        false,
    );
    let gate = seat.gate().expect("display manager gate");
    let engine = seat.engine();
    let commands = DisplayCommandQueue::new();
    let consumer = commands.register_consumer();

    let emitter = runtime.block_on(async {
        server
            .object_server()
            .interface::<_, MockSession>(SESSION_PATH)
            .await
            .expect("session interface")
            .signal_emitter()
            .clone()
    });
    let before_emit = Instant::now();
    runtime
        .block_on(MockSession::pause_device(&emitter, 1, 3, "pause"))
        .expect("emit cooperative pause");
    let event = next_matching(&events, |event| {
        matches!(
            event,
            LogindEvent::PauseDevice {
                kind: PauseKind::Pause,
                ..
            }
        )
    });
    assert!(
        handle_managed_event(&engine, Some(&gate), &commands, &session, &identity, event).is_none()
    );

    let ack_at = data
        .lock()
        .expect("mock data")
        .pause_complete_at
        .expect("PauseDeviceComplete timestamp");
    assert!(
        ack_at < before_emit + Duration::from_millis(500),
        "a missing stop-scan receipt must not push the answer past the deadline"
    );
    assert_eq!(
        data.lock()
            .expect("mock data")
            .calls
            .iter()
            .filter(|call| *call == "PauseDeviceComplete(1,3)")
            .count(),
        1,
        "a missing stop-scan receipt must still produce exactly one platform answer"
    );
    assert!(session.lock().expect("session").is_isolated());
    assert!(gate.effect_latch_sealed());
    assert!(matches!(
        engine.lock().expect("engine").system().state(),
        seatloom_core::SeatState::Quarantined
    ));
    commands.revoke_consumer(consumer);
    session.lock().expect("session").close();
    runtime.block_on(server.close()).expect("close server");
}

fn shared_pam_library() -> Option<PathBuf> {
    [
        "/usr/lib/libpam.so.0",
        "/lib/x86_64-linux-gnu/libpam.so.0",
        "/usr/lib/x86_64-linux-gnu/libpam.so.0",
        "/lib64/libpam.so.0",
        "/usr/lib64/libpam.so.0",
    ]
    .into_iter()
    .map(PathBuf::from)
    .find(|path| path.is_file())
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn rewrite_deployment_config(
    config_path: &Path,
    mutate: impl FnOnce(&mut serde_json::Value),
) -> DeploymentConfig {
    let mut value: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(config_path).expect("read config"))
            .expect("config json");
    mutate(&mut value);
    let text = value.to_string();
    std::fs::set_permissions(
        config_path,
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )
    .expect("config mode");
    std::fs::write(config_path, &text).expect("write config");
    std::fs::set_permissions(
        config_path,
        std::os::unix::fs::PermissionsExt::from_mode(0o400),
    )
    .expect("config mode");
    DeploymentConfig::parse(&text).expect("deployment config")
}

fn stub_pam_library_without_confdir(dir: &Path) -> Option<PathBuf> {
    let compiler = std::env::var("CC").unwrap_or_else(|_| "cc".to_string());
    let source = dir.join("stub_pam_no_confdir.c");
    let output = dir.join("libpam_no_confdir.so");
    std::fs::write(
        &source,
        r#"
#include <stddef.h>
typedef struct pam_handle pam_handle_t;
int pam_start(const char *s, const char *u, const void *c, pam_handle_t **h) { (void)s; (void)u; (void)c; *h = NULL; return 0; }
int pam_end(pam_handle_t *h, int s) { (void)h; (void)s; return 0; }
int pam_authenticate(pam_handle_t *h, int f) { (void)h; (void)f; return 0; }
int pam_acct_mgmt(pam_handle_t *h, int f) { (void)h; (void)f; return 0; }
int pam_setcred(pam_handle_t *h, int f) { (void)h; (void)f; return 0; }
int pam_open_session(pam_handle_t *h, int f) { (void)h; (void)f; return 0; }
int pam_close_session(pam_handle_t *h, int f) { (void)h; (void)f; return 0; }
"#,
    )
    .ok()?;
    let status = std::process::Command::new(compiler)
        .args(["-shared", "-fPIC", "-o"])
        .arg(&output)
        .arg(&source)
        .status()
        .ok()?;
    status.success().then_some(output)
}

fn formal_submission_deployment(
    dir: &Path,
) -> Option<(DeploymentConfig, PathBuf, PathBuf, PathBuf)> {
    let library = shared_pam_library()?;
    let library_bytes = std::fs::read(&library).expect("library bytes");
    let module = dir.join("pam_fixture.so");
    std::fs::write(&module, b"fixture module").expect("module");
    let policy = dir.join("seatloom");
    let policy_text = format!(
        "auth required {}\naccount required {}\n",
        module.display(),
        module.display()
    );
    std::fs::write(&policy, &policy_text).expect("policy");
    let entry = dir.join("luwe-session");
    std::fs::write(&entry, b"#!/bin/sh\nexit 0\n").expect("entry");
    std::fs::set_permissions(&entry, std::os::unix::fs::PermissionsExt::from_mode(0o755))
        .expect("entry mode");
    let service_uid = nix::unistd::Uid::effective().as_raw();
    let view = PamRuntimeView {
        library: RuntimeViewFile::new(&library, sha256_hex(&library_bytes)),
        service_policy: RuntimeViewFile::new(&policy, sha256_hex(policy_text.as_bytes())),
        included_policies: Vec::new(),
        modules: vec![RuntimeViewFile::new(&module, sha256_hex(b"fixture module"))],
    };
    let value = serde_json::json!({
        "generation": "gen-1",
        "anchor_executable": "/usr/local/bin/seatloomd",
        "anchor_entry": "session-bootstrap",
        "domain_host_executable": "/usr/libexec/seatloom-domain-host",
        "domain_host_display_min": 100,
        "domain_host_display_max": 999,
        "domain_host_attach_timeout_ms": 5000,
        "domain_host_stop_timeout_ms": 2000,
        "user_session_entry": entry.to_string_lossy(),
        "seat_unit_template": "seatloom-session-anchor@%i.service",
        "service_account": "seatloom",
        "service_uid": service_uid,
        "greeter_pam_service": "seatloom-greeter",
        "user_pam_service": "seatloom",
        "user_pam_runtime_view": serde_json::to_value(&view).expect("view"),
        "greeter_pam_runtime_view": {
            "library": {"path": "/usr/lib/libpam.so.0", "sha256": "0000000000000000000000000000000000000000000000000000000000000000"},
            "service_policy": {"path": "/etc/pam.d/seatloom-greeter", "sha256": "1111111111111111111111111111111111111111111111111111111111111111"},
            "included_policies": [],
            "modules": [{"path": "/usr/lib/security/pam_systemd.so", "sha256": "2222222222222222222222222222222222222222222222222222222222222222"}]
        },
        "greeter_pam_stack_verified": true,
        "channel_path": "/run/seatloom/runtime/anchor.sock",
        "channel_mode": 0o600,
        "systemd_version_min": 255,
        "logind_version_min": 255,
        "session_start_timeout_ms": 5000,
        "login_accept_timeout_ms": 3000,
        "take_control_timeout_ms": 1000,
        "avatar_authority": "org.freedesktop.Accounts",
        "avatar_formats": ["png"],
        "avatar_max_bytes": 262144,
        "avatar_max_pixels": 512,
        "release_tier": "managed",
        "seats": [
            {"logical_seat": "left", "system_seat": "seat-a", "card": "/dev/dri/card0"}
        ]
    });
    let config = DeploymentConfig::parse(&value.to_string()).expect("deployment config");
    let config_path = dir.join("deployment.json");
    std::fs::write(&config_path, value.to_string()).expect("write config");
    std::fs::set_permissions(
        &config_path,
        std::os::unix::fs::PermissionsExt::from_mode(0o400),
    )
    .expect("config mode");
    Some((config, config_path, entry, module))
}

struct FormalManagedSubmission {
    pam_starts: usize,
    secret_deliveries: usize,
    proof_attempts: usize,
    phase: GreeterPhase,
    challenge_before: Option<(u64, u32)>,
    challenge_after: Option<(u64, u32)>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FormalAuthorityFault {
    None,
    Removed,
    TamperedPolicy,
    RelativeModule,
    MissingCapability,
}

fn run_formal_managed_submission(fault: FormalAuthorityFault) -> FormalManagedSubmission {
    let bus = TestBus::start();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("runtime");
    let data = new_mock_data();
    data.lock()
        .expect("mock data")
        .device_paths
        .insert((1, 5), PathBuf::from("/dev/zero"));
    let dir = tempfile::tempdir().expect("tempdir");
    let Some((mut config, config_path, entry, module)) = formal_submission_deployment(dir.path())
    else {
        panic!("formal submitted path test requires libpam.so.0");
    };
    match fault {
        FormalAuthorityFault::RelativeModule => {
            let module_name = module
                .file_name()
                .and_then(|name| name.to_str())
                .expect("module name");
            let relative_text =
                format!("auth required {module_name}\naccount required {module_name}\n");
            let policy_path = dir.path().join("seatloom");
            std::fs::write(&policy_path, relative_text.as_bytes()).expect("relative policy");
            let digest = sha256_hex(relative_text.as_bytes());
            config = rewrite_deployment_config(&config_path, |value| {
                value["user_pam_runtime_view"]["service_policy"]["sha256"] =
                    serde_json::Value::String(digest);
            });
        }
        FormalAuthorityFault::MissingCapability => {
            let stub = stub_pam_library_without_confdir(dir.path())
                .expect("missing capability test requires a C compiler");
            let stub_bytes = std::fs::read(&stub).expect("stub bytes");
            let stub_path = stub.to_string_lossy().into_owned();
            let stub_digest = sha256_hex(&stub_bytes);
            config = rewrite_deployment_config(&config_path, |value| {
                value["user_pam_runtime_view"]["library"]["path"] =
                    serde_json::Value::String(stub_path);
                value["user_pam_runtime_view"]["library"]["sha256"] =
                    serde_json::Value::String(stub_digest);
            });
        }
        FormalAuthorityFault::None
        | FormalAuthorityFault::Removed
        | FormalAuthorityFault::TamperedPolicy => {}
    }
    let (session, _events, server) = open_proven_session(&bus, &runtime, &data);
    let opener = Arc::new(ManagedInputOpener::new(session.clone()));
    let input = ScriptedInputHandle::new(opener.clone(), vec![PathBuf::from("/dev/zero")]);
    input.open_initial();
    assert!(session.lock().expect("session").input_shares_live());
    let input_ready = session.lock().expect("session").input_ready_flag();

    let managed_auth = Arc::new(ManagedAuthorityAuthenticator::new(
        config_path.clone(),
        AuthorityExecutable::for_binary(env!("CARGO_BIN_EXE_seatloomd")),
        &config,
    ));
    let entry_gate = SessionEntryGate::new();
    let launcher = Arc::new(ManagedSessionLauncher::with_entry_gate(
        config_path.clone(),
        Vec::new(),
        entry_gate.clone(),
    ));
    let display_config = DisplayManagerConfig {
        host_label: "testhost".to_string(),
        seat_name: "left".to_string(),
        pam_service: config.user_pam_service.clone(),
        session_command: Some(entry.clone()),
        session_args: Vec::new(),
        input_available: true,
        rescue_available: false,
        osk_available: false,
        preparation_timeout: Duration::from_secs(5),
        auth_timeout: Duration::from_secs(5),
        login_accept_timeout: Duration::from_millis(config.login_accept_timeout_ms),
        config_generation: config.generation.clone(),
    };
    let mut seat = SeatRuntime::start(
        SeatSpec {
            seat_id: 1,
            name: "left".to_string(),
        },
        SeatConfig {
            seat_id: 1,
            outputs: vec![OutputConfig::standard("primary", 640, 480)],
        },
        vec![DisplayOutput {
            output_id: 1,
            width: 640,
            height: 480,
        }],
        Box::new(StubBackend::new()),
        dir.path().join("producer.sock"),
        dir.path().join("control.sock"),
        nix::unistd::Uid::effective().as_raw(),
        true,
        Some((
            display_config,
            Some(managed_auth.clone() as Arc<dyn Authenticator>),
            Some(launcher.clone() as Arc<dyn SessionLauncher>),
            true,
            None,
        )),
        false,
        None,
        None,
        None,
        None,
    )
    .expect("managed display runtime");
    let display = seat.display().expect("display manager");
    {
        let mut manager = display.lock().expect("display manager");
        let load_path = config_path.clone();
        manager.set_submission_config_source(Arc::new(move || {
            DeploymentConfig::load(&load_path)
                .ok()
                .map(|config| SubmissionConfig {
                    generation: config.generation,
                    login_accept_timeout: Duration::from_millis(config.login_accept_timeout_ms),
                    pam_service: config.user_pam_service,
                    user_session_entry: config.user_session_entry.to_string_lossy().into_owned(),
                    fixed_entry: config.user_session_entry.to_string_lossy().into_owned(),
                })
        }));
        manager.set_attempt_acceptance_probe(managed_attempt_acceptance_probe(
            config_path.clone(),
            entry.clone(),
            "left".to_string(),
            "seat-a".to_string(),
            entry_gate.clone(),
        ));
        manager.set_authority_proof(managed_authority_proof(Some(
            managed_auth.clone() as Arc<dyn Authenticator>
        )));
        let ready = input_ready.clone();
        manager.set_input_probe(Arc::new(move || ready.load(Ordering::SeqCst)));
    }
    let stop = Arc::new(AtomicBool::new(false));
    let worker = spawn_managed_input_worker(
        1,
        Box::new(input.source()),
        opener.clone(),
        seat.input_sink(),
        stop.clone(),
        session.clone(),
    );
    wait_until("input worker enabled input", || {
        seat.engine().lock().expect("engine").input_enabled()
    });
    wait_until("initial form challenge", || {
        display
            .lock()
            .expect("display manager")
            .view()
            .challenge()
            .is_some()
    });
    let challenge_before = seat
        .engine()
        .lock()
        .expect("engine")
        .system()
        .trusted_challenge();
    if fault == FormalAuthorityFault::Removed {
        std::fs::remove_file(&module).expect("remove authority runtime fact");
    }
    if fault == FormalAuthorityFault::TamperedPolicy {
        let policy = dir.path().join("seatloom");
        let tampered = format!(
            "auth required {}\naccount required {}\n# tampered runtime view\n",
            module.display(),
            module.display()
        );
        std::fs::write(&policy, tampered).expect("tamper authority runtime policy");
    }

    // Type the account and secret through the managed input worker and the
    // trusted-challenge route, then submit.
    let path = Path::new("/dev/zero");
    for code in [30u32, 38, 23, 46, 18, 28, 45, 28] {
        assert!(input.push_key(path, code));
    }
    wait_until("submission outcome", || {
        managed_auth.pam_starts() > 0
            || display.lock().expect("display manager").greeter_phase() == GreeterPhase::Unavailable
    });
    let phase = display.lock().expect("display manager").greeter_phase();
    let challenge_after = seat
        .engine()
        .lock()
        .expect("engine")
        .system()
        .trusted_challenge();
    let outcome = FormalManagedSubmission {
        pam_starts: managed_auth.pam_starts(),
        secret_deliveries: managed_auth.secret_deliveries(),
        proof_attempts: managed_auth.proof_attempts(),
        phase,
        challenge_before,
        challenge_after,
    };
    stop.store(true, Ordering::SeqCst);
    let _ = worker.join();
    seat.stop();
    session.lock().expect("session").close();
    runtime.block_on(server.close()).expect("close server");
    drop(seat);
    outcome
}

#[test]
fn formal_managed_path_submits_through_trusted_input_and_refuses_lost_authority() {
    let positive = run_formal_managed_submission(FormalAuthorityFault::None);
    assert_eq!(positive.pam_starts, 1);
    assert_eq!(positive.secret_deliveries, 1);
    assert!(positive.proof_attempts >= 1);
    let negative = run_formal_managed_submission(FormalAuthorityFault::Removed);
    assert_eq!(negative.pam_starts, 0);
    assert_eq!(negative.secret_deliveries, 0);
    assert!(negative.proof_attempts >= 1);
    assert_eq!(negative.phase, GreeterPhase::Unavailable);
    assert_eq!(
        negative.challenge_after, negative.challenge_before,
        "a missing authority fact must issue no new authentication challenge"
    );
}

#[test]
fn formal_managed_path_refuses_relative_module_resolution_before_challenge() {
    let negative = run_formal_managed_submission(FormalAuthorityFault::RelativeModule);
    assert_eq!(negative.pam_starts, 0);
    assert_eq!(negative.secret_deliveries, 0);
    assert!(negative.proof_attempts >= 1);
    assert_eq!(negative.phase, GreeterPhase::Unavailable);
    assert_eq!(
        negative.challenge_after, negative.challenge_before,
        "a relative module reference must issue no new authentication challenge"
    );
}

#[test]
fn formal_managed_path_refuses_missing_pam_start_capability_before_challenge() {
    let negative = run_formal_managed_submission(FormalAuthorityFault::MissingCapability);
    assert_eq!(negative.pam_starts, 0);
    assert_eq!(negative.secret_deliveries, 0);
    assert!(negative.proof_attempts >= 1);
    assert_eq!(negative.phase, GreeterPhase::Unavailable);
    assert_eq!(
        negative.challenge_after, negative.challenge_before,
        "missing PAM start capability must issue no new authentication challenge"
    );
}

#[test]
fn formal_managed_path_refuses_tampered_policy_view_before_challenge() {
    let negative = run_formal_managed_submission(FormalAuthorityFault::TamperedPolicy);
    assert_eq!(negative.pam_starts, 0);
    assert_eq!(negative.secret_deliveries, 0);
    assert!(negative.proof_attempts >= 1);
    assert_eq!(negative.phase, GreeterPhase::Unavailable);
    assert_eq!(
        negative.challenge_after, negative.challenge_before,
        "a tampered policy view must issue no new authentication challenge"
    );
}
