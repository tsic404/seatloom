//! TC-R6 platform-contract round: run the production logind client against a
//! controlled logind D-Bus authority on an isolated test bus.

use std::io::{BufRead, BufReader};
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::PathBuf;
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use seatloomd::anchor::{
    pidfd_open, AnchorRequest, PeerCredentials, StartupRecord, StartupRegistry,
};
use seatloomd::logind::{LogindClient, LogindEvent, PauseKind};
use seatloomd::managed_session::{
    ManagedEvent, ManagedSeatSession, PauseCompletion, SeatDevicePlan,
};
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
        let file = std::fs::File::open("/dev/null")
            .map_err(|err| zbus::fdo::Error::Failed(err.to_string()))?;
        let fd: OwnedFd = file.into();
        Ok((ZOwnedFd::from(fd), false))
    }

    async fn release_device(&self, major: u32, minor: u32) -> zbus::fdo::Result<()> {
        record(&self.data, format!("ReleaseDevice({major},{minor})"));
        Ok(())
    }

    async fn pause_device_complete(&self, major: u32, minor: u32) -> zbus::fdo::Result<()> {
        record(&self.data, format!("PauseDeviceComplete({major},{minor})"));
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
