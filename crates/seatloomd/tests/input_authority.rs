use std::io::{self, BufRead, BufReader, IoSlice, IoSliceMut, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{self, Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

use nix::sys::socket::{
    connect, recvmsg, sendmsg, socket, AddressFamily, ControlMessage, ControlMessageOwned,
    MsgFlags, SockFlag, SockType, UnixAddr,
};
use nix::time::{clock_gettime, ClockId};
use nix::unistd::getuid;
use seatloom_core::{OutputConfig, SeatConfig};
use seatloom_domain_host::{
    restricted_xauthority_path, BridgeAnnouncement, BridgePrerequisites, BridgeSettings,
    ControlChannel, ControlPeer, Endpoint, EndpointReport, HostGeneration, HostScope, LaunchId,
    LaunchRequest, LibraryCapabilities, ProcessIdentity, SessionBinding, SessionRole,
    SupervisorBinding, X07,
};
use seatloomd::anchor;
use seatloomd::domain;
use seatloomd::input_authority::{
    AuthorityHosts, Context, InputAuthority, InputAuthorityHandle, Ref,
};
use seatloomd::proc::{process_group, process_start_time};
use seatloomd::{start, DaemonConfig, DaemonHandle};
use serde_json::{json, Map, Value};
use tempfile::TempDir;

const HELPER_ENV: &str = "SEATLOOM_INPUT_AUTHORITY_HELPER";
const HELPER_SOCKET_ENV: &str = "SEATLOOM_INPUT_AUTHORITY_SOCKET";
const SCHEMA: &str = "org.luwe.shell.login-input";

#[derive(Debug)]
enum Outcome {
    Result(Value),
    Error(String),
    Closed,
}

impl Outcome {
    fn expect_result(self) -> Value {
        match self {
            Outcome::Result(value) => value,
            other => panic!("expected result, got {other:?}"),
        }
    }

    fn expect_error(self) -> String {
        match self {
            Outcome::Error(reason) => reason,
            other => panic!("expected error, got {other:?}"),
        }
    }
}

struct AuthorityClient {
    fd: OwnedFd,
    next_id: u64,
}

impl AuthorityClient {
    fn connect(path: &Path) -> Self {
        let mut client = Self::connect_unnegotiated(path);
        let value = client.call_ok(
            "negotiate",
            &json!({"schema": SCHEMA, "major": 1, "minor": 0}),
            &[],
        );
        assert_eq!(value["schema"], SCHEMA);
        assert_eq!(value["major"], 1);
        assert_eq!(value["minor"], 0);
        client
    }

    fn connect_unnegotiated(path: &Path) -> Self {
        let fd = socket(
            AddressFamily::Unix,
            SockType::SeqPacket,
            SockFlag::SOCK_CLOEXEC,
            None,
        )
        .expect("authority socket");
        let address = UnixAddr::new(path).expect("authority address");
        connect(fd.as_raw_fd(), &address).expect("authority connect");
        Self { fd, next_id: 0 }
    }

    fn send_raw(&self, bytes: &[u8], fds: &[RawFd]) {
        let iov = [IoSlice::new(bytes)];
        let cmsgs = if fds.is_empty() {
            Vec::new()
        } else {
            vec![ControlMessage::ScmRights(fds)]
        };
        let sent = sendmsg::<()>(
            self.fd.as_raw_fd(),
            &iov,
            &cmsgs,
            MsgFlags::MSG_NOSIGNAL,
            None,
        )
        .expect("send packet");
        assert_eq!(sent, bytes.len());
    }

    fn send_json(&mut self, op: &str, args: &Value, fds: &[RawFd]) -> String {
        self.next_id += 1;
        let id = format!("{:032x}", self.next_id);
        let envelope = json!({"type": "call", "id": id, "op": op, "args": args});
        self.send_raw(
            serde_json::to_vec(&envelope).expect("encode").as_slice(),
            fds,
        );
        id
    }

    fn recv_outcome(&mut self) -> Outcome {
        let mut buf = vec![0u8; 65_537];
        let mut cmsg_buf = vec![0u8; nix::sys::socket::cmsg_space::<RawFd>()];
        let bytes = {
            let mut iov = [IoSliceMut::new(&mut buf)];
            let msg = recvmsg::<()>(
                self.fd.as_raw_fd(),
                &mut iov,
                Some(&mut cmsg_buf),
                MsgFlags::MSG_CMSG_CLOEXEC,
            )
            .expect("receive reply");
            for cmsg in msg.cmsgs().expect("reply cmsgs") {
                if let ControlMessageOwned::ScmRights(rights) = cmsg {
                    for raw in rights {
                        // SAFETY: the kernel installed these descriptors in this process.
                        drop(unsafe { OwnedFd::from_raw_fd(raw) });
                    }
                }
            }
            msg.bytes
        };
        if bytes == 0 {
            return Outcome::Closed;
        }
        let value: Value = serde_json::from_slice(&buf[..bytes]).expect("reply JSON");
        if let Some(reason) = value.get("error").and_then(Value::as_str) {
            return Outcome::Error(reason.to_string());
        }
        if let Some(result) = value.get("result") {
            return Outcome::Result(result.clone());
        }
        panic!("unexpected reply {value}");
    }

    fn call(&mut self, op: &str, args: &Value, fds: &[RawFd]) -> Outcome {
        self.send_json(op, args, fds);
        self.recv_outcome()
    }

    fn call_ok(&mut self, op: &str, args: &Value, fds: &[RawFd]) -> Value {
        self.call(op, args, fds).expect_result()
    }

    fn call_err(&mut self, op: &str, args: &Value, fds: &[RawFd]) -> String {
        self.call(op, args, fds).expect_error()
    }
}

struct ServiceHelper {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    pid: u32,
}

impl ServiceHelper {
    fn spawn(socket: &Path) -> Self {
        let mut child = Command::new(std::env::current_exe().expect("test binary"))
            .args(["--exact", "authority_caller_helper_entry", "--nocapture"])
            .env(HELPER_ENV, "1")
            .env(HELPER_SOCKET_ENV, socket)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn helper");
        let pid = child.id();
        let stdin = child.stdin.take().expect("helper stdin");
        let stdout = BufReader::new(child.stdout.take().expect("helper stdout"));
        let mut helper = Self {
            child,
            stdin,
            stdout,
            pid,
        };
        loop {
            let mut line = String::new();
            let read = helper
                .stdout
                .read_line(&mut line)
                .expect("helper ready line");
            if read == 0 {
                panic!("helper exited before ready");
            }
            if line.contains("AUTHORITY_HELPER_READY") {
                break;
            }
        }
        helper
    }

    fn call(&mut self, op: &str, args: &Value, pids: &[u32]) -> Outcome {
        let request = json!({"op": op, "args": args, "pids": pids});
        writeln!(self.stdin, "{request}").expect("write helper request");
        self.stdin.flush().expect("flush helper request");
        loop {
            let mut line = String::new();
            let read = self.stdout.read_line(&mut line).expect("helper reply line");
            if read == 0 {
                return Outcome::Closed;
            }
            let Some(payload) = line.strip_prefix("AUTHORITY_REPLY ") else {
                continue;
            };
            let value: Value = serde_json::from_str(payload.trim()).expect("helper reply JSON");
            if value.get("closed").is_some() {
                return Outcome::Closed;
            }
            if let Some(reason) = value.get("error").and_then(Value::as_str) {
                return Outcome::Error(reason.to_string());
            }
            return Outcome::Result(value["result"].clone());
        }
    }

    fn call_ok(&mut self, op: &str, args: &Value, pids: &[u32]) -> Value {
        self.call(op, args, pids).expect_result()
    }

    fn call_err(&mut self, op: &str, args: &Value, pids: &[u32]) -> String {
        self.call(op, args, pids).expect_error()
    }
}

impl Drop for ServiceHelper {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct Target {
    child: Child,
    pid: u32,
}

impl Target {
    fn spawn() -> Self {
        let child = Command::new("sleep")
            .arg("60")
            .spawn()
            .expect("spawn target");
        let pid = child.id();
        Self { child, pid }
    }

    fn kill_and_wait(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for Target {
    fn drop(&mut self) {
        self.kill_and_wait();
    }
}

fn id(value: u64) -> String {
    format!("{value:032x}")
}

fn login_ref(value: u64) -> Ref {
    Ref {
        kind: "login".to_string(),
        id: id(value),
        generation: id(1),
    }
}

fn context(login: u64, domain: u64, attachment: u64) -> Context {
    Context {
        login: login_ref(login),
        domain: Ref {
            kind: "domain".to_string(),
            id: id(domain),
            generation: id(1),
        },
        seat: Ref {
            kind: "seat".to_string(),
            id: id(1),
            generation: id(1),
        },
        attachment_generation: id(attachment),
    }
}

fn now_ns() -> u64 {
    let time = clock_gettime(ClockId::CLOCK_MONOTONIC).expect("monotonic clock");
    (time.tv_sec() as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(time.tv_nsec() as u64)
}

fn future_ns() -> u64 {
    now_ns() + 60_000_000_000
}

fn ready_endpoints(scope: HostScope) -> Vec<Endpoint> {
    vec![
        Endpoint::ready_wayland("wayland-0").expect("wayland endpoint"),
        Endpoint::ready_x11(":1", restricted_xauthority_path(&scope)).expect("x11 endpoint"),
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

fn setup_domain(
    handle: &DaemonHandle,
    domain: u64,
    login_instance: u64,
    uid: u32,
    host_pid: u32,
    session_instance: u64,
) -> (HostScope, HostGeneration, LaunchId) {
    let host_start = process_start_time(host_pid).expect("host start");
    let host_group = process_group(host_pid).expect("host group");
    let scope = HostScope {
        login_instance,
        login_generation: 1,
        domain,
        seat: 1,
        uid,
    };
    let hosts = handle.domain_hosts();
    let mut service = hosts.lock().expect("domain hosts lock");
    service.register_login(scope).expect("register login");
    let identity = ProcessIdentity {
        pid: host_pid,
        start_time: host_start,
        uid,
        supervised_instance: host_group,
    };
    let start = service
        .start_host(domain::self_peer(), domain, identity)
        .expect("start host");
    let host_peer = ControlPeer {
        channel: ControlChannel::Host,
        pid: host_pid,
        start_time: host_start,
        uid,
    };
    service
        .publish_endpoints(
            host_peer,
            EndpointReport {
                domain,
                host_generation: start.host_generation,
                endpoints: ready_endpoints(scope),
                x07: ready_x07(),
            },
        )
        .expect("publish endpoints");
    let binding = SessionBinding {
        session_instance,
        login_instance,
        login_generation: 1,
        domain,
        uid,
        role: SessionRole::SessionLauncher,
        supervisor_instance: host_group,
        pid: host_pid,
        start_time: host_start,
    };
    service
        .bind_session_role(domain::self_peer(), binding)
        .expect("bind session role");
    let view = service.authority_view(domain);
    let launch_id = LaunchId::random();
    service
        .prepare_launch(
            ControlPeer {
                channel: ControlChannel::Session,
                pid: host_pid,
                start_time: host_start,
                uid,
            },
            session_instance,
            LaunchRequest {
                login_instance,
                login_generation: 1,
                domain,
                launch_id,
                host_generation: start.host_generation,
                authority_generation: view.authority_generation,
                revision: view.revision,
                endpoint: None,
            },
        )
        .expect("prepare launch");
    (scope, start.host_generation, launch_id)
}

fn role_args(
    login: &Ref,
    role: &str,
    launch_generation: &str,
    issuer_generation: &str,
    expires_at_ns: u64,
    launch_id: Option<&str>,
    session_generation: Option<&str>,
) -> Value {
    let mut args = Map::new();
    args.insert("login".to_string(), json!(login));
    args.insert("role".to_string(), json!(role));
    args.insert("launch_generation".to_string(), json!(launch_generation));
    args.insert("issuer_generation".to_string(), json!(issuer_generation));
    args.insert(
        "expires_at_ns".to_string(),
        json!(expires_at_ns.to_string()),
    );
    args.insert("handle_kind".to_string(), json!("process"));
    if let Some(value) = launch_id {
        args.insert("launch_id".to_string(), json!(value));
    }
    if let Some(value) = session_generation {
        args.insert("session_generation".to_string(), json!(value));
    }
    Value::Object(args)
}

fn check_args(context: &Context, role: &str) -> Value {
    json!({"context": context, "role": role, "handle_kind": "process"})
}

fn host_publish_args(
    context: &Context,
    host_generation: &str,
    control: &Path,
    panel: Option<&Path>,
) -> Value {
    host_publish_args_with_value_generation(
        context,
        host_generation,
        host_generation,
        control,
        panel,
    )
}

fn host_publish_args_with_value_generation(
    context: &Context,
    host_generation: &str,
    value_generation: &str,
    control: &Path,
    panel: Option<&Path>,
) -> Value {
    host_publish_args_with_endpoint_generations(
        context,
        host_generation,
        value_generation,
        control,
        &id(11),
        panel,
        &id(12),
    )
}

fn host_publish_args_with_endpoint_generations(
    context: &Context,
    host_generation: &str,
    value_generation: &str,
    control: &Path,
    control_generation: &str,
    panel: Option<&Path>,
    panel_generation: &str,
) -> Value {
    let panel = match panel {
        Some(path) => json!({
            "state": "bound",
            "value": {"socket_path": path.to_str().unwrap(), "generation": panel_generation},
        }),
        None => json!({"state": "unavailable", "reason": "not_available"}),
    };
    json!({
        "context": context,
        "host_generation": host_generation,
        "host": {
            "state": "bound",
            "value": {
                "control": {"socket_path": control.to_str().unwrap(), "generation": control_generation},
                "panel_wayland": panel,
                "host_generation": value_generation,
            },
        },
    })
}

struct Fixture {
    dir: TempDir,
    manager: AuthorityClient,
    host: AuthorityClient,
    _listeners: Vec<UnixListener>,
    authority: InputAuthorityHandle,
    _handle: DaemonHandle,
    _scope: HostScope,
    host_generation: HostGeneration,
    launch_id: LaunchId,
    context: Context,
    control_socket: PathBuf,
    panel_socket: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("temp dir");
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755))
            .expect("temp dir mode");
        let uid = getuid().as_raw();
        let seat = SeatConfig {
            seat_id: 1,
            outputs: vec![OutputConfig::standard("primary", 320, 240)],
        };
        let supervisor = SupervisorBinding {
            pid: process::id(),
            start_time: process_start_time(process::id()).expect("supervisor start"),
            uid,
        };
        let handle = start(DaemonConfig {
            producer_socket: dir.path().join("producer.sock"),
            control_socket: dir.path().join("control.sock"),
            seat,
            authority_uid: uid,
            trusted_supervisor: Some(supervisor),
        })
        .expect("daemon starts");
        let (scope, host_generation, launch_id) =
            setup_domain(&handle, 10, 7, uid, process::id(), 77);
        let authority = InputAuthority::start(
            &dir.path().join("authority.sock"),
            uid,
            Some(supervisor),
            AuthorityHosts::new(vec![handle.domain_hosts()]),
        )
        .expect("authority starts");
        let mut manager = AuthorityClient::connect(authority.path());
        let mut host = AuthorityClient::connect(authority.path());
        let control_socket = dir.path().join("host-control.sock");
        let panel_socket = dir.path().join("host-panel.sock");
        let listeners = vec![
            UnixListener::bind(&control_socket).expect("control listener"),
            UnixListener::bind(&panel_socket).expect("panel listener"),
        ];
        let context = context(7, 10, 1);
        let host_endpoint = json!({
            "state": "bound",
            "value": {
                "control": {"socket_path": control_socket.to_str().unwrap(), "generation": id(11)},
                "panel_wayland": {"state": "bound", "value": {"socket_path": panel_socket.to_str().unwrap(), "generation": id(12)}},
                "host_generation": host_generation.to_string(),
            },
        });
        let publish = json!({
            "context": context,
            "host_generation": host_generation.to_string(),
            "host": host_endpoint,
        });
        let value = host.call_ok("publish_input_host", &publish, &[]);
        assert_eq!(value, json!({}));
        let _ = &mut manager;
        Self {
            dir,
            manager,
            host,
            _listeners: listeners,
            authority,
            _handle: handle,
            _scope: scope,
            host_generation,
            launch_id,
            context,
            control_socket,
            panel_socket,
        }
    }

    fn swap(&self) -> AuthorityClient {
        AuthorityClient::connect(self.authority.path())
    }

    fn publish_role(client: &mut AuthorityClient, args: &Value, target_pid: u32) -> Outcome {
        let pidfd = anchor::pidfd_open(target_pid).expect("target pidfd");
        client.call("publish_input_role", args, &[pidfd.as_raw_fd()])
    }

    fn publish_shell(
        &mut self,
        target_pid: u32,
        launch_generation: &str,
        issuer_generation: &str,
    ) -> String {
        let launch_id = self.launch_id.to_string();
        let session_generation = id(31);
        let login = self.context.login.clone();
        let args = role_args(
            &login,
            "shell",
            launch_generation,
            issuer_generation,
            future_ns(),
            Some(&launch_id),
            Some(&session_generation),
        );
        let outcome = Self::publish_role(&mut self.manager, &args, target_pid);
        let value = outcome.expect_result();
        value["role_instance"]
            .as_str()
            .expect("role instance")
            .to_string()
    }

    fn publish_service(
        &mut self,
        role: &str,
        target_pid: u32,
        launch_generation: &str,
        issuer_generation: &str,
    ) -> String {
        let login = self.context.login.clone();
        let args = role_args(
            &login,
            role,
            launch_generation,
            issuer_generation,
            future_ns(),
            None,
            None,
        );
        let outcome = Self::publish_role(&mut self.manager, &args, target_pid);
        let value = outcome.expect_result();
        value["role_instance"]
            .as_str()
            .expect("role instance")
            .to_string()
    }

    fn host_check(&mut self, role: &str, target_pid: u32) -> Outcome {
        let pidfd = anchor::pidfd_open(target_pid).expect("target pidfd");
        let args = check_args(&self.context, role);
        self.host
            .call("check_input_role", &args, &[pidfd.as_raw_fd()])
    }

    fn wait_for_error(&mut self, role: &str, target_pid: u32, expected: &str) {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            match self.host_check(role, target_pid) {
                Outcome::Error(reason) if reason == expected => return,
                other if Instant::now() >= deadline => {
                    panic!("expected {expected}, got {other:?}")
                }
                _ => std::thread::sleep(Duration::from_millis(20)),
            }
        }
    }
}

#[test]
fn authority_caller_helper_entry() {
    if std::env::var_os(HELPER_ENV).is_none() {
        return;
    }
    let socket = std::env::var(HELPER_SOCKET_ENV).expect("helper socket path");
    let mut client = AuthorityClient::connect(Path::new(&socket));
    println!("AUTHORITY_HELPER_READY");
    io::stdout().flush().expect("flush ready");
    let stdin = io::stdin();
    for line in stdin.lock().lines() {
        let line = line.expect("read helper request");
        let request: Value = serde_json::from_str(&line).expect("helper request JSON");
        let op = request["op"].as_str().expect("helper op");
        let args = &request["args"];
        let pids: Vec<u32> = request["pids"]
            .as_array()
            .map(|values| {
                values
                    .iter()
                    .map(|value| value.as_u64().expect("pid") as u32)
                    .collect()
            })
            .unwrap_or_default();
        let pidfds: Vec<OwnedFd> = pids
            .iter()
            .map(|pid| anchor::pidfd_open(*pid).expect("helper pidfd"))
            .collect();
        let rawfds: Vec<RawFd> = pidfds.iter().map(AsRawFd::as_raw_fd).collect();
        let outcome = client.call(op, args, &rawfds);
        let encoded = match outcome {
            Outcome::Result(value) => json!({"result": value}),
            Outcome::Error(reason) => json!({"error": reason}),
            Outcome::Closed => json!({"closed": true}),
        };
        println!("AUTHORITY_REPLY {encoded}");
        io::stdout().flush().expect("flush reply");
        drop(pidfds);
    }
}

#[test]
fn protocol_negotiation_and_strict_envelopes() {
    let fixture = Fixture::new();
    let mut client = fixture.swap();
    assert_eq!(
        client.call_err("unknown_op", &json!({}), &[]),
        "unsupported"
    );

    let call_id = id(999);
    let duplicate = format!(
        r#"{{"type":"call","id":"{call_id}","op":"publish_input_host","args":{{}},"args":{{}}}}"#
    );
    client.send_raw(duplicate.as_bytes(), &[]);
    assert_eq!(client.recv_outcome().expect_error(), "invalid_argument");

    let mut raw = AuthorityClient::connect_unnegotiated(fixture.authority.path());
    assert_eq!(
        raw.call("publish_input_host", &json!({}), &[])
            .expect_error(),
        "protocol_mismatch"
    );
    assert!(matches!(raw.recv_outcome(), Outcome::Closed));

    let mut wrong = AuthorityClient::connect_unnegotiated(fixture.authority.path());
    assert_eq!(
        wrong
            .call(
                "negotiate",
                &json!({"schema": "org.other.schema", "major": 1, "minor": 0}),
                &[],
            )
            .expect_error(),
        "protocol_mismatch"
    );
    assert!(matches!(wrong.recv_outcome(), Outcome::Closed));

    let mut malformed = AuthorityClient::connect_unnegotiated(fixture.authority.path());
    malformed.send_raw(b"not json", &[]);
    assert!(matches!(malformed.recv_outcome(), Outcome::Closed));
}

#[test]
fn attached_descriptors_match_the_operation() {
    let mut fixture = Fixture::new();
    let target = Target::spawn();
    let launch_id = fixture.launch_id.to_string();
    let login = fixture.context.login.clone();
    let role = role_args(
        &login,
        "shell",
        &id(100),
        &id(200),
        future_ns(),
        Some(&launch_id),
        Some(&id(31)),
    );
    assert_eq!(
        fixture.manager.call_err("publish_input_role", &role, &[]),
        "invalid_argument"
    );
    let null_a = std::fs::File::open("/dev/null").expect("null fd");
    let null_b = std::fs::File::open("/dev/null").expect("null fd");
    assert_eq!(
        fixture.manager.call_err(
            "publish_input_role",
            &role,
            &[null_a.as_raw_fd(), null_b.as_raw_fd()],
        ),
        "invalid_argument"
    );
    assert_eq!(
        fixture.host.call_err(
            "check_input_role",
            &check_args(&fixture.context, "shell"),
            &[null_a.as_raw_fd()]
        ),
        "invalid_argument"
    );
    assert_eq!(
        fixture.host.call_err(
            "check_input_role",
            &check_args(&fixture.context, "shell"),
            &[]
        ),
        "invalid_argument"
    );
    let host_args = json!({
        "context": fixture.context,
        "host_generation": fixture.host_generation.to_string(),
        "host": {
            "state": "bound",
            "value": {
                "control": {"socket_path": fixture.control_socket.to_str().unwrap(), "generation": id(11)},
                "panel_wayland": {"state": "unavailable", "reason": "not_available"},
                "host_generation": fixture.host_generation.to_string(),
            },
        },
    });
    assert_eq!(
        fixture
            .host
            .call_err("publish_input_host", &host_args, &[null_a.as_raw_fd()]),
        "invalid_argument"
    );
    let _ = target;
}

#[test]
fn publish_input_role_enforces_role_shape_and_manager_identity() {
    let mut fixture = Fixture::new();
    let target = Target::spawn();
    let login = fixture.context.login.clone();
    let launch_id = fixture.launch_id.to_string();
    let pidfd = anchor::pidfd_open(target.pid).expect("target pidfd");

    let missing_launch = role_args(
        &login,
        "shell",
        &id(101),
        &id(201),
        future_ns(),
        None,
        Some(&id(31)),
    );
    assert_eq!(
        fixture
            .manager
            .call_err("publish_input_role", &missing_launch, &[pidfd.as_raw_fd()]),
        "invalid_argument"
    );
    let missing_session = role_args(
        &login,
        "shell",
        &id(101),
        &id(201),
        future_ns(),
        Some(&launch_id),
        None,
    );
    assert_eq!(
        fixture
            .manager
            .call_err("publish_input_role", &missing_session, &[pidfd.as_raw_fd()]),
        "invalid_argument"
    );
    let service_with_shell_fields = role_args(
        &login,
        "recorder",
        &id(101),
        &id(201),
        future_ns(),
        Some(&launch_id),
        Some(&id(31)),
    );
    assert_eq!(
        fixture.manager.call_err(
            "publish_input_role",
            &service_with_shell_fields,
            &[pidfd.as_raw_fd()]
        ),
        "invalid_argument"
    );
    let unknown_role = role_args(
        &login,
        "driver",
        &id(101),
        &id(201),
        future_ns(),
        None,
        None,
    );
    assert_eq!(
        fixture
            .manager
            .call_err("publish_input_role", &unknown_role, &[pidfd.as_raw_fd()]),
        "invalid_argument"
    );
    let unknown_launch = role_args(
        &login,
        "shell",
        &id(101),
        &id(201),
        future_ns(),
        Some(&id(555)),
        Some(&id(31)),
    );
    assert_eq!(
        fixture
            .manager
            .call_err("publish_input_role", &unknown_launch, &[pidfd.as_raw_fd()]),
        "not_available"
    );
    let expired = role_args(
        &login,
        "shell",
        &id(101),
        &id(201),
        now_ns(),
        Some(&launch_id),
        Some(&id(31)),
    );
    assert_eq!(
        fixture
            .manager
            .call_err("publish_input_role", &expired, &[pidfd.as_raw_fd()]),
        "request_expired"
    );
    let wrong_login = Ref {
        kind: "login".to_string(),
        id: id(8),
        generation: id(1),
    };
    let mismatched_login = role_args(
        &wrong_login,
        "shell",
        &id(101),
        &id(201),
        future_ns(),
        Some(&launch_id),
        Some(&id(31)),
    );
    assert_eq!(
        fixture.manager.call_err(
            "publish_input_role",
            &mismatched_login,
            &[pidfd.as_raw_fd()]
        ),
        "not_authorized"
    );
    let mut bad_counter = role_args(
        &login,
        "recorder",
        &id(101),
        &id(201),
        future_ns(),
        None,
        None,
    );
    bad_counter["expires_at_ns"] = json!("060000000000000");
    assert_eq!(
        fixture
            .manager
            .call_err("publish_input_role", &bad_counter, &[pidfd.as_raw_fd()]),
        "invalid_argument"
    );

    let mut helper = ServiceHelper::spawn(fixture.authority.path());
    let service_args = role_args(
        &login,
        "recorder",
        &id(102),
        &id(202),
        future_ns(),
        None,
        None,
    );
    assert_eq!(
        helper.call_err("publish_input_role", &service_args, &[target.pid]),
        "unauthenticated"
    );
}

#[test]
fn host_verifies_only_its_current_shell_process() {
    let mut fixture = Fixture::new();
    let shell = Target::spawn();
    let role_instance = fixture.publish_shell(shell.pid, &id(100), &id(200));
    let result = fixture.host_check("shell", shell.pid).expect_result();
    assert_eq!(result["role_instance"], json!(role_instance));
    assert_eq!(result["launch_generation"], json!(id(100)));
    assert_eq!(result["role_instance"].as_str().unwrap().len(), 32);
    let expires = result["expires_at_ns"]
        .as_str()
        .expect("expiry counter")
        .parse::<u64>()
        .expect("expiry number");
    assert!(expires > now_ns());

    assert_eq!(
        fixture.host_check("recorder", shell.pid).expect_error(),
        "not_authorized"
    );
    let dead_context = context(7, 10, 2);
    let other = Target::spawn();
    let pidfd = anchor::pidfd_open(other.pid).expect("target pidfd");
    assert_eq!(
        fixture.host.call_err(
            "check_input_role",
            &check_args(&dead_context, "shell"),
            &[pidfd.as_raw_fd()]
        ),
        "not_authorized"
    );
    assert_eq!(
        fixture.host_check("shell", other.pid).expect_error(),
        "not_authorized"
    );

    let stale = anchor::pidfd_open(shell.pid).expect("pidfd before exit");
    let mut shell = shell;
    shell.kill_and_wait();
    assert_eq!(
        fixture.host.call_err(
            "check_input_role",
            &check_args(&fixture.context, "shell"),
            &[stale.as_raw_fd()]
        ),
        "unauthenticated"
    );
}

#[test]
fn role_generations_expiry_and_disconnect_seal_old_entries() {
    let mut fixture = Fixture::new();
    let target = Target::spawn();
    let first = fixture.publish_shell(target.pid, &id(100), &id(200));
    let second = fixture.publish_shell(target.pid, &id(101), &id(200));
    assert_ne!(first, second);
    let result = fixture.host_check("shell", target.pid).expect_result();
    assert_eq!(result["role_instance"], json!(second));
    assert_eq!(result["launch_generation"], json!(id(101)));

    let login = fixture.context.login.clone();
    let launch_id = fixture.launch_id.to_string();
    let pidfd = anchor::pidfd_open(target.pid).expect("target pidfd");
    let retired_generation = role_args(
        &login,
        "shell",
        &id(100),
        &id(200),
        future_ns(),
        Some(&launch_id),
        Some(&id(31)),
    );
    assert_eq!(
        fixture.manager.call_err(
            "publish_input_role",
            &retired_generation,
            &[pidfd.as_raw_fd()]
        ),
        "stale_generation"
    );

    let third = fixture.publish_shell(target.pid, &id(102), &id(201));
    let result = fixture.host_check("shell", target.pid).expect_result();
    assert_eq!(result["role_instance"], json!(third));
    assert_eq!(result["launch_generation"], json!(id(102)));
    let previous_generation = role_args(
        &login,
        "shell",
        &id(101),
        &id(201),
        future_ns(),
        Some(&launch_id),
        Some(&id(31)),
    );
    assert_eq!(
        fixture.manager.call_err(
            "publish_input_role",
            &previous_generation,
            &[pidfd.as_raw_fd()]
        ),
        "stale_generation"
    );
    let retired_issuer = role_args(
        &login,
        "shell",
        &id(103),
        &id(200),
        future_ns(),
        Some(&launch_id),
        Some(&id(31)),
    );
    assert_eq!(
        fixture
            .manager
            .call_err("publish_input_role", &retired_issuer, &[pidfd.as_raw_fd()]),
        "stale_generation"
    );
    let changed_issuer_same_launch = role_args(
        &login,
        "shell",
        &id(102),
        &id(203),
        future_ns(),
        Some(&launch_id),
        Some(&id(31)),
    );
    assert_eq!(
        fixture.manager.call_err(
            "publish_input_role",
            &changed_issuer_same_launch,
            &[pidfd.as_raw_fd()]
        ),
        "stale_generation"
    );

    let short_lived = Target::spawn();
    let short_pidfd = anchor::pidfd_open(short_lived.pid).expect("short-lived pidfd");
    let expires = now_ns() + 150_000_000;
    let expiring = role_args(
        &login,
        "shell",
        &id(104),
        &id(201),
        expires,
        Some(&launch_id),
        Some(&id(31)),
    );
    fixture
        .manager
        .call_ok("publish_input_role", &expiring, &[short_pidfd.as_raw_fd()]);
    assert!(matches!(
        fixture.host_check("shell", short_lived.pid),
        Outcome::Result(_)
    ));
    fixture.wait_for_error("shell", short_lived.pid, "not_authorized");

    let ephemeral_target = Target::spawn();
    let ephemeral_pidfd = anchor::pidfd_open(ephemeral_target.pid).expect("ephemeral pidfd");
    let mut ephemeral = fixture.swap();
    let ephemeral_args = role_args(
        &login,
        "shell",
        &id(105),
        &id(201),
        future_ns(),
        Some(&launch_id),
        Some(&id(31)),
    );
    ephemeral.call_ok(
        "publish_input_role",
        &ephemeral_args,
        &[ephemeral_pidfd.as_raw_fd()],
    );
    drop(ephemeral);
    fixture.wait_for_error("shell", ephemeral_target.pid, "not_authorized");
}

#[test]
fn portal_and_recorder_verify_related_roles_and_designated_backend() {
    let mut fixture = Fixture::new();
    let shell = Target::spawn();
    let shell_role = fixture.publish_shell(shell.pid, &id(100), &id(200));
    let mut portal = ServiceHelper::spawn(fixture.authority.path());
    let portal_role = fixture.publish_service("portal_backend", portal.pid, &id(101), &id(200));
    let mut recorder = ServiceHelper::spawn(fixture.authority.path());
    let recorder_role = fixture.publish_service("recorder", recorder.pid, &id(102), &id(200));

    let result = portal.call_ok(
        "check_input_role",
        &check_args(&fixture.context, "recorder"),
        &[recorder.pid],
    );
    assert_eq!(result["role_instance"], json!(recorder_role));
    assert_eq!(result["launch_generation"], json!(id(102)));
    let result = portal.call_ok(
        "check_input_role",
        &check_args(&fixture.context, "shell"),
        &[shell.pid],
    );
    assert_eq!(result["role_instance"], json!(shell_role));
    let result = recorder.call_ok(
        "check_input_role",
        &check_args(&fixture.context, "shell"),
        &[shell.pid],
    );
    assert_eq!(result["role_instance"], json!(shell_role));

    assert_eq!(
        recorder.call_err(
            "check_input_role",
            &check_args(&fixture.context, "portal_backend"),
            &[portal.pid]
        ),
        "not_authorized"
    );
    fixture
        .authority
        .designate_screencast_backend(&fixture.context, &portal_role)
        .expect("designate backend");
    let result = recorder.call_ok(
        "check_input_role",
        &check_args(&fixture.context, "portal_backend"),
        &[portal.pid],
    );
    assert_eq!(result["role_instance"], json!(portal_role));

    let portal_alt = ServiceHelper::spawn(fixture.authority.path());
    let _portal_alt_role =
        fixture.publish_service("portal_backend", portal_alt.pid, &id(103), &id(200));
    assert_eq!(
        recorder.call_err(
            "check_input_role",
            &check_args(&fixture.context, "portal_backend"),
            &[portal_alt.pid]
        ),
        "not_authorized"
    );
    fixture.authority.clear_screencast_backend(&fixture.context);
    assert_eq!(
        recorder.call_err(
            "check_input_role",
            &check_args(&fixture.context, "portal_backend"),
            &[portal.pid]
        ),
        "not_authorized"
    );

    assert_eq!(
        portal.call_err(
            "check_input_role",
            &check_args(&fixture.context, "portal_backend"),
            &[portal.pid]
        ),
        "not_authorized"
    );
    assert_eq!(
        recorder.call_err(
            "check_input_role",
            &check_args(&fixture.context, "recorder"),
            &[recorder.pid]
        ),
        "not_authorized"
    );
    let unrelated = Target::spawn();
    assert_eq!(
        portal.call_err(
            "check_input_role",
            &check_args(&fixture.context, "recorder"),
            &[unrelated.pid]
        ),
        "not_authorized"
    );
    assert_eq!(
        portal.call_err(
            "check_input_role",
            &check_args(&context(7, 10, 2), "shell"),
            &[shell.pid]
        ),
        "not_authorized"
    );
}

#[test]
fn shell_caller_and_unknown_processes_cannot_query_roles() {
    let mut fixture = Fixture::new();
    let mut shell = ServiceHelper::spawn(fixture.authority.path());
    let login = fixture.context.login.clone();
    let launch_id = fixture.launch_id.to_string();
    let pidfd = anchor::pidfd_open(shell.pid).expect("shell pidfd");
    let shell_args = role_args(
        &login,
        "shell",
        &id(100),
        &id(200),
        future_ns(),
        Some(&launch_id),
        Some(&id(31)),
    );
    fixture
        .manager
        .call_ok("publish_input_role", &shell_args, &[pidfd.as_raw_fd()]);
    assert_eq!(
        shell.call_err(
            "check_input_role",
            &check_args(&fixture.context, "shell"),
            &[shell.pid]
        ),
        "not_authorized"
    );

    let mut stranger = ServiceHelper::spawn(fixture.authority.path());
    assert_eq!(
        stranger.call_err(
            "check_input_role",
            &check_args(&fixture.context, "shell"),
            &[shell.pid]
        ),
        "unauthenticated"
    );
    let missing = Target::spawn();
    assert_eq!(
        stranger.call_err(
            "check_input_role",
            &check_args(&fixture.context, "recorder"),
            &[missing.pid]
        ),
        "unauthenticated"
    );
}

#[test]
fn host_publication_checks_generation_listeners_and_context_changes() {
    let mut fixture = Fixture::new();
    let current = fixture.host_generation.to_string();
    let mut stranger = ServiceHelper::spawn(fixture.authority.path());
    let valid = host_publish_args(
        &fixture.context,
        &current,
        &fixture.control_socket,
        Some(&fixture.panel_socket),
    );
    assert_eq!(
        stranger.call_err("publish_input_host", &valid, &[]),
        "unauthenticated"
    );

    let mismatch = host_publish_args_with_value_generation(
        &fixture.context,
        &current,
        &id(123),
        &fixture.control_socket,
        Some(&fixture.panel_socket),
    );
    assert_eq!(
        fixture.host.call_err("publish_input_host", &mismatch, &[]),
        "invalid_argument"
    );
    let stale_generation = anchor::random_startup_instance().expect("random generation");
    let stale = host_publish_args(
        &fixture.context,
        &stale_generation,
        &fixture.control_socket,
        Some(&fixture.panel_socket),
    );
    assert_eq!(
        fixture.host.call_err("publish_input_host", &stale, &[]),
        "stale_generation"
    );

    let missing_socket = fixture.dir.path().join("missing.sock");
    let missing_control = host_publish_args(
        &fixture.context,
        &current,
        &missing_socket,
        Some(&fixture.panel_socket),
    );
    assert_eq!(
        fixture
            .host
            .call_err("publish_input_host", &missing_control, &[]),
        "not_ready"
    );
    let missing_panel = host_publish_args(
        &fixture.context,
        &current,
        &fixture.control_socket,
        Some(&missing_socket),
    );
    assert_eq!(
        fixture
            .host
            .call_err("publish_input_host", &missing_panel, &[]),
        "not_ready"
    );
    let stale_socket = fixture.dir.path().join("stale.sock");
    drop(UnixListener::bind(&stale_socket).expect("stale listener"));
    let stale_control = host_publish_args(
        &fixture.context,
        &current,
        &stale_socket,
        Some(&fixture.panel_socket),
    );
    assert_eq!(
        fixture
            .host
            .call_err("publish_input_host", &stale_control, &[]),
        "not_ready"
    );
    let panel_unavailable =
        host_publish_args(&fixture.context, &current, &fixture.control_socket, None);
    assert_eq!(
        fixture
            .host
            .call_ok("publish_input_host", &panel_unavailable, &[]),
        json!({})
    );

    let wrong_context = context(7, 10, 99);
    let bad_withdraw = json!({
        "context": wrong_context,
        "host_generation": current,
        "host": {"state": "unavailable", "reason": "not_available"},
    });
    assert_eq!(
        fixture
            .host
            .call_err("publish_input_host", &bad_withdraw, &[]),
        "invalid_argument"
    );

    let target = Target::spawn();
    let _role = fixture.publish_shell(target.pid, &id(100), &id(200));
    let new_context = context(7, 10, 2);
    let rebound = host_publish_args(
        &new_context,
        &current,
        &fixture.control_socket,
        Some(&fixture.panel_socket),
    );
    assert_eq!(
        fixture.host.call_ok("publish_input_host", &rebound, &[]),
        json!({})
    );
    assert_eq!(
        fixture.host_check("shell", target.pid).expect_error(),
        "not_authorized"
    );
    let login = fixture.context.login.clone();
    let launch_id = fixture.launch_id.to_string();
    let pidfd = anchor::pidfd_open(target.pid).expect("target pidfd");
    let retired = role_args(
        &login,
        "shell",
        &id(100),
        &id(200),
        future_ns(),
        Some(&launch_id),
        Some(&id(31)),
    );
    assert_eq!(
        fixture
            .manager
            .call_err("publish_input_role", &retired, &[pidfd.as_raw_fd()]),
        "stale_generation"
    );

    let changed_ref = Context {
        login: login_ref(8),
        ..new_context.clone()
    };
    let ref_change = host_publish_args(
        &changed_ref,
        &current,
        &fixture.control_socket,
        Some(&fixture.panel_socket),
    );
    assert_eq!(
        fixture
            .host
            .call_err("publish_input_host", &ref_change, &[]),
        "invalid_argument"
    );

    let withdraw = json!({
        "context": new_context,
        "host_generation": current,
        "host": {"state": "unavailable", "reason": "not_available"},
    });
    assert_eq!(
        fixture.host.call_ok("publish_input_host", &withdraw, &[]),
        json!({})
    );
    assert_eq!(
        fixture.host.call_err(
            "check_input_role",
            &check_args(&new_context, "shell"),
            &[pidfd.as_raw_fd()]
        ),
        "not_ready"
    );
}

#[test]
fn host_endpoint_generation_change_seals_roles_and_retires_old_launches() {
    let mut fixture = Fixture::new();
    let target = Target::spawn();
    let _role = fixture.publish_shell(target.pid, &id(100), &id(200));
    let current = fixture.host_generation.to_string();
    let changed = host_publish_args_with_endpoint_generations(
        &fixture.context,
        &current,
        &current,
        &fixture.control_socket,
        &id(21),
        Some(&fixture.panel_socket),
        &id(22),
    );
    assert_eq!(
        fixture.host.call_ok("publish_input_host", &changed, &[]),
        json!({})
    );
    assert_eq!(
        fixture.host_check("shell", target.pid).expect_error(),
        "not_authorized"
    );
    let login = fixture.context.login.clone();
    let launch_id = fixture.launch_id.to_string();
    let pidfd = anchor::pidfd_open(target.pid).expect("target pidfd");
    let old_launch = role_args(
        &login,
        "shell",
        &id(100),
        &id(200),
        future_ns(),
        Some(&launch_id),
        Some(&id(31)),
    );
    assert_eq!(
        fixture
            .manager
            .call_err("publish_input_role", &old_launch, &[pidfd.as_raw_fd()]),
        "stale_generation"
    );
}

#[test]
fn host_connection_loss_withdraws_publication_and_roles() {
    let mut fixture = Fixture::new();
    let target = Target::spawn();
    let _role = fixture.publish_shell(target.pid, &id(100), &id(200));
    let mut second_host = fixture.swap();
    let current = fixture.host_generation.to_string();
    let publish = host_publish_args(
        &fixture.context,
        &current,
        &fixture.control_socket,
        Some(&fixture.panel_socket),
    );
    assert_eq!(
        second_host.call_ok("publish_input_host", &publish, &[]),
        json!({})
    );
    assert!(matches!(
        fixture.host_check("shell", target.pid),
        Outcome::Result(_)
    ));
    drop(second_host);
    fixture.wait_for_error("shell", target.pid, "not_ready");
    let republish = host_publish_args(
        &fixture.context,
        &current,
        &fixture.control_socket,
        Some(&fixture.panel_socket),
    );
    assert_eq!(
        fixture.host.call_ok("publish_input_host", &republish, &[]),
        json!({})
    );
    let login = fixture.context.login.clone();
    let launch_id = fixture.launch_id.to_string();
    let pidfd = anchor::pidfd_open(target.pid).expect("target pidfd");
    let retired = role_args(
        &login,
        "shell",
        &id(100),
        &id(200),
        future_ns(),
        Some(&launch_id),
        Some(&id(31)),
    );
    assert_eq!(
        fixture
            .manager
            .call_err("publish_input_role", &retired, &[pidfd.as_raw_fd()]),
        "stale_generation"
    );
}
