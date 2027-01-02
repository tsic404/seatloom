//! System-side input role authority for the C-222 login-input protocol.
//!
//! Role registrations and host publications are kept in Seatloom private
//! memory only. Callers prove identity with kernel peer credentials plus a
//! live pidfd; nothing is transferable between connections.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io::{self, IoSlice, IoSliceMut};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use nix::sys::socket::{
    accept, bind, getsockopt, listen, recvmsg, sendmsg, socket, sockopt, AddressFamily, Backlog,
    ControlMessageOwned, MsgFlags, SockFlag, SockType, UnixAddr,
};
use nix::time::{clock_gettime, ClockId};
use seatloom_domain_host::{
    ControlChannel, ControlPeer, HostGeneration, HostScope, LaunchId, SupervisorBinding,
};
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::anchor;
use crate::domain::SharedDomainHosts;
use crate::proc::{self, PidfdObservation};

pub const INPUT_AUTHORITY_SCHEMA: &str = "org.luwe.shell.login-input";
pub const INPUT_AUTHORITY_SOCKET: &str = "/run/luwe/shell-input/authority.sock";

#[derive(Clone)]
pub struct AuthorityHosts {
    inner: Arc<Mutex<AuthorityHostsInner>>,
}

struct AuthorityHostsInner {
    next_id: u64,
    entries: Vec<(u64, SharedDomainHosts)>,
}

impl AuthorityHosts {
    pub fn new(hosts: Vec<SharedDomainHosts>) -> Self {
        let mut entries = Vec::with_capacity(hosts.len());
        let mut next_id = 0u64;
        for host in hosts {
            entries.push((next_id, host));
            next_id += 1;
        }
        Self {
            inner: Arc::new(Mutex::new(AuthorityHostsInner { next_id, entries })),
        }
    }

    pub fn replace(&self, hosts: Vec<SharedDomainHosts>) {
        let mut inner = self.inner.lock().expect("input authority hosts lock");
        let mut previous: HashMap<usize, u64> = inner
            .entries
            .iter()
            .map(|(id, host)| (host.identity(), *id))
            .collect();
        let mut entries = Vec::with_capacity(hosts.len());
        for host in hosts {
            let id = match previous.remove(&host.identity()) {
                Some(id) => id,
                None => {
                    let id = inner.next_id;
                    inner.next_id += 1;
                    id
                }
            };
            entries.push((id, host));
        }
        inner.entries = entries;
    }

    fn snapshot(&self) -> Vec<(u64, SharedDomainHosts)> {
        self.inner
            .lock()
            .expect("input authority hosts lock")
            .entries
            .clone()
    }

    fn find(&self, id: u64) -> Option<SharedDomainHosts> {
        self.inner
            .lock()
            .expect("input authority hosts lock")
            .entries
            .iter()
            .find(|(entry_id, _)| *entry_id == id)
            .map(|(_, host)| host.clone())
    }
}

const MAX_PACKET_BYTES: usize = 65_536;
const MAX_PACKET_FDS: usize = 8;
const RECV_BUFFER_BYTES: usize = MAX_PACKET_BYTES + 1;

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Ref {
    pub kind: String,
    pub id: String,
    pub generation: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Context {
    pub login: Ref,
    pub domain: Ref,
    pub seat: Ref,
    pub attachment_generation: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Endpoint {
    pub socket_path: String,
    pub generation: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Role {
    Shell,
    Recorder,
    PortalBackend,
}

impl Role {
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "shell" => Some(Role::Shell),
            "recorder" => Some(Role::Recorder),
            "portal_backend" => Some(Role::PortalBackend),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Role::Shell => "shell",
            Role::Recorder => "recorder",
            Role::PortalBackend => "portal_backend",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    ProtocolMismatch,
    InvalidArgument,
    Unsupported,
    Unauthenticated,
    AuthorityUnavailable,
    NotAvailable,
    NotAuthorized,
    NotReady,
    StaleGeneration,
    StaleRevision,
    RequestExpired,
    Revoked,
    Conflict,
    ResourceLimit,
    ResyncRequired,
}

impl Reason {
    pub fn as_str(self) -> &'static str {
        match self {
            Reason::ProtocolMismatch => "protocol_mismatch",
            Reason::InvalidArgument => "invalid_argument",
            Reason::Unsupported => "unsupported",
            Reason::Unauthenticated => "unauthenticated",
            Reason::AuthorityUnavailable => "authority_unavailable",
            Reason::NotAvailable => "not_available",
            Reason::NotAuthorized => "not_authorized",
            Reason::NotReady => "not_ready",
            Reason::StaleGeneration => "stale_generation",
            Reason::StaleRevision => "stale_revision",
            Reason::RequestExpired => "request_expired",
            Reason::Revoked => "revoked",
            Reason::Conflict => "conflict",
            Reason::ResourceLimit => "resource_limit",
            Reason::ResyncRequired => "resync_required",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "protocol_mismatch" => Reason::ProtocolMismatch,
            "invalid_argument" => Reason::InvalidArgument,
            "unsupported" => Reason::Unsupported,
            "unauthenticated" => Reason::Unauthenticated,
            "authority_unavailable" => Reason::AuthorityUnavailable,
            "not_available" => Reason::NotAvailable,
            "not_authorized" => Reason::NotAuthorized,
            "not_ready" => Reason::NotReady,
            "stale_generation" => Reason::StaleGeneration,
            "stale_revision" => Reason::StaleRevision,
            "request_expired" => Reason::RequestExpired,
            "revoked" => Reason::Revoked,
            "conflict" => Reason::Conflict,
            "resource_limit" => Reason::ResourceLimit,
            "resync_required" => Reason::ResyncRequired,
            _ => return None,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Availability<T> {
    Bound(T),
    Unavailable,
}

#[derive(Clone, Debug)]
struct HostEndpoint {
    control: Endpoint,
    panel_wayland: Availability<Endpoint>,
    host_generation: String,
}

#[derive(Clone, Debug)]
enum ParsedHost {
    Bound(HostEndpoint),
    Unavailable,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
struct HostKey {
    service: u64,
    domain: u64,
}

#[derive(Clone, PartialEq, Eq, Hash, Debug)]
struct RetiredLaunch {
    login: Ref,
    pid: u32,
    start_time: u64,
    role: Role,
    launch_generation: String,
}

#[derive(Clone)]
struct RoleRecord {
    role_instance: String,
    login: Ref,
    role: Role,
    launch_generation: String,
    issuer_generation: String,
    expires_at_ns: u64,
    launch_id: Option<String>,
    session_generation: Option<String>,
    pid: u32,
    start_time: u64,
    uid: u32,
    owner_connection: u64,
    shell_domain: Option<(u64, u64)>,
    shell_context: Option<Context>,
    shell_scope: Option<HostScope>,
}

#[derive(Clone)]
struct HostContextRecord {
    service: u64,
    domain: u64,
    context: Context,
    scope: HostScope,
    host_generation: String,
    control: Endpoint,
    panel_wayland: Availability<Endpoint>,
    owner_connection: u64,
}

struct AuthorityState {
    roles: HashMap<String, RoleRecord>,
    host_contexts: HashMap<HostKey, HostContextRecord>,
    designations: HashMap<Context, String>,
    login_issuers: HashMap<Ref, String>,
    retired_issuers: HashMap<Ref, HashSet<String>>,
    retired_launches: HashSet<RetiredLaunch>,
}

struct AuthorityShared {
    state: Mutex<AuthorityState>,
    hosts: AuthorityHosts,
    authority_uid: u32,
    trusted_supervisor: Option<SupervisorBinding>,
    next_connection: AtomicU64,
}

pub struct InputAuthorityHandle {
    path: PathBuf,
    shutdown: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    shared: Arc<AuthorityShared>,
}

impl InputAuthorityHandle {
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn stop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        let _ = std::fs::remove_file(&self.path);
    }

    /// Private route designation written by the ScreenCast route publisher.
    /// The wire operation that carries its arguments is outside this surface;
    /// this seam lets the recorder verify the currently designated portal
    /// backend instance without inventing a transferable ticket.
    pub fn designate_screencast_backend(
        &self,
        context: &Context,
        role_instance: &str,
    ) -> Result<(), Reason> {
        validate_context(context).map_err(|_| Reason::InvalidArgument)?;
        if !is_id(role_instance) {
            return Err(Reason::InvalidArgument);
        }
        let mut state = self.shared.state.lock().expect("authority state lock");
        let Some(role) = state.roles.get(role_instance).cloned() else {
            return Err(Reason::NotAuthorized);
        };
        if role.role != Role::PortalBackend || role.login != context.login {
            return Err(Reason::NotAuthorized);
        }
        if live_role(&mut state, &self.shared, role_instance).is_none() {
            return Err(Reason::NotAuthorized);
        }
        let current = state
            .host_contexts
            .values()
            .find(|record| record.context == *context && host_context_matches(&self.shared, record))
            .cloned();
        if current.is_none() {
            return Err(Reason::NotAuthorized);
        }
        state
            .designations
            .insert(context.clone(), role_instance.to_string());
        Ok(())
    }

    pub fn clear_screencast_backend(&self, context: &Context) {
        if let Ok(mut state) = self.shared.state.lock() {
            state.designations.remove(context);
        }
    }
}

impl Drop for InputAuthorityHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

pub struct InputAuthority;

impl InputAuthority {
    pub fn start(
        socket_path: &Path,
        authority_uid: u32,
        trusted_supervisor: Option<SupervisorBinding>,
        hosts: AuthorityHosts,
    ) -> io::Result<InputAuthorityHandle> {
        if let Some(parent) = socket_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let _ = std::fs::remove_file(socket_path);
        let listener = bind_seqpacket(socket_path)?;
        let shutdown = Arc::new(AtomicBool::new(false));
        let shared = Arc::new(AuthorityShared {
            state: Mutex::new(AuthorityState {
                roles: HashMap::new(),
                host_contexts: HashMap::new(),
                designations: HashMap::new(),
                login_issuers: HashMap::new(),
                retired_issuers: HashMap::new(),
                retired_launches: HashSet::new(),
            }),
            hosts,
            authority_uid,
            trusted_supervisor,
            next_connection: AtomicU64::new(0),
        });
        let thread_shared = shared.clone();
        let thread_shutdown = shutdown.clone();
        let thread = thread::Builder::new()
            .name("seatloom-input-authority".to_string())
            .spawn(move || accept_loop(listener, thread_shared, thread_shutdown))?;
        Ok(InputAuthorityHandle {
            path: socket_path.to_path_buf(),
            shutdown,
            thread: Some(thread),
            shared,
        })
    }
}

fn errno_io(errno: nix::errno::Errno) -> io::Error {
    io::Error::from_raw_os_error(errno as i32)
}

fn bind_seqpacket(path: &Path) -> io::Result<OwnedFd> {
    let fd = socket(
        AddressFamily::Unix,
        SockType::SeqPacket,
        SockFlag::SOCK_CLOEXEC,
        None,
    )
    .map_err(errno_io)?;
    let address = UnixAddr::new(path).map_err(errno_io)?;
    bind(fd.as_raw_fd(), &address).map_err(errno_io)?;
    listen(&fd, Backlog::new(64).map_err(errno_io)?).map_err(errno_io)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    nix::fcntl::fcntl(
        fd.as_raw_fd(),
        nix::fcntl::FcntlArg::F_SETFL(nix::fcntl::OFlag::O_NONBLOCK),
    )
    .map_err(errno_io)?;
    Ok(fd)
}

fn accept_loop(listener: OwnedFd, shared: Arc<AuthorityShared>, shutdown: Arc<AtomicBool>) {
    while !shutdown.load(Ordering::SeqCst) {
        match accept(listener.as_raw_fd()) {
            Ok(raw) => {
                // SAFETY: accept returned a new descriptor owned by this process.
                let fd = unsafe { OwnedFd::from_raw_fd(raw) };
                let _ = nix::fcntl::fcntl(
                    fd.as_raw_fd(),
                    nix::fcntl::FcntlArg::F_SETFD(nix::fcntl::FdFlag::FD_CLOEXEC),
                );
                let credentials = match getsockopt(&fd, sockopt::PeerCredentials) {
                    Ok(credentials) => credentials,
                    Err(_) => continue,
                };
                let pid = credentials.pid();
                if pid <= 0 {
                    continue;
                }
                let Some(start_time) = proc::process_start_time(pid as u32) else {
                    continue;
                };
                let peer = ConnPeer {
                    pid: pid as u32,
                    start_time,
                    uid: credentials.uid(),
                };
                let conn_id = shared.next_connection.fetch_add(1, Ordering::SeqCst) + 1;
                let connection_shared = shared.clone();
                let _ = thread::Builder::new()
                    .name(format!("seatloom-input-authority-{conn_id}"))
                    .spawn(move || connection_loop(fd, conn_id, peer, connection_shared));
            }
            Err(nix::errno::Errno::EAGAIN) | Err(nix::errno::Errno::EINTR) => {
                thread::sleep(Duration::from_millis(20));
            }
            Err(_) => {
                if shutdown.load(Ordering::SeqCst) {
                    break;
                }
                thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

#[derive(Clone, Copy)]
struct ConnPeer {
    pid: u32,
    start_time: u64,
    uid: u32,
}

fn connection_loop(fd: OwnedFd, conn_id: u64, peer: ConnPeer, shared: Arc<AuthorityShared>) {
    let mut negotiated = false;
    loop {
        let packet = match recv_packet(&fd) {
            Ok(Some(packet)) => packet,
            Ok(None) => break,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        };
        let (bytes, fds) = packet;
        let (reply, close) = handle_packet(&shared, conn_id, peer, &bytes, fds, &mut negotiated);
        if let Some(reply) = reply {
            if send_reply(&fd, &reply).is_err() {
                break;
            }
        }
        if close {
            break;
        }
    }
    cleanup_connection(&shared, conn_id);
}

fn cleanup_connection(shared: &AuthorityShared, conn_id: u64) {
    let mut state = shared.state.lock().expect("authority state lock");
    let removed_hosts: Vec<HostContextRecord> = state
        .host_contexts
        .values()
        .filter(|record| record.owner_connection == conn_id)
        .cloned()
        .collect();
    for record in removed_hosts {
        state.host_contexts.remove(&HostKey {
            service: record.service,
            domain: record.domain,
        });
        revoke_roles_for_context(&mut state, &record);
    }
    let removed_roles: Vec<String> = state
        .roles
        .iter()
        .filter(|(_, record)| record.owner_connection == conn_id)
        .map(|(id, _)| id.clone())
        .collect();
    for role_instance in removed_roles {
        if let Some(record) = state.roles.remove(&role_instance) {
            retire_role(&mut state, &record);
        }
    }
}

fn recv_packet(fd: &OwnedFd) -> io::Result<Option<(Vec<u8>, Vec<OwnedFd>)>> {
    let mut buf = vec![0u8; RECV_BUFFER_BYTES];
    let (bytes, fds) = {
        let mut cmsg_buf =
            Vec::with_capacity(nix::sys::socket::cmsg_space::<RawFd>() * MAX_PACKET_FDS);
        let mut iov = [IoSliceMut::new(&mut buf)];
        let msg = recvmsg::<()>(
            fd.as_raw_fd(),
            &mut iov,
            Some(&mut cmsg_buf),
            MsgFlags::MSG_CMSG_CLOEXEC,
        )
        .map_err(errno_io)?;
        if msg.bytes == 0 {
            return Ok(None);
        }
        if msg.flags.contains(MsgFlags::MSG_TRUNC) || msg.bytes > MAX_PACKET_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "packet exceeds the protocol limit",
            ));
        }
        if msg.flags.contains(MsgFlags::MSG_CTRUNC) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "control message was truncated",
            ));
        }
        let mut fds = Vec::new();
        for cmsg in msg.cmsgs().map_err(errno_io)? {
            if let ControlMessageOwned::ScmRights(list) = cmsg {
                for raw in list {
                    // SAFETY: SCM_RIGHTS descriptors are owned by this process.
                    fds.push(unsafe { OwnedFd::from_raw_fd(raw) });
                }
            }
        }
        (msg.bytes, fds)
    };
    Ok(Some((buf[..bytes].to_vec(), fds)))
}

fn send_reply(fd: &OwnedFd, value: &Value) -> io::Result<()> {
    let bytes =
        serde_json::to_vec(value).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    if bytes.len() > MAX_PACKET_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "reply exceeds the protocol limit",
        ));
    }
    let iov = [IoSlice::new(&bytes)];
    let sent =
        sendmsg::<()>(fd.as_raw_fd(), &iov, &[], MsgFlags::MSG_NOSIGNAL, None).map_err(errno_io)?;
    if sent != bytes.len() {
        return Err(io::Error::new(io::ErrorKind::WriteZero, "short send"));
    }
    Ok(())
}

fn error_reply(id: &str, reason: Reason) -> Value {
    json!({"type": "reply", "id": id, "error": reason.as_str()})
}

fn result_reply(id: &str, result: Value) -> Value {
    json!({"type": "reply", "id": id, "result": result})
}

struct StrictValue(Value);

impl<'de> Deserialize<'de> for StrictValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct StrictVisitor;

        impl<'de> Visitor<'de> for StrictVisitor {
            type Value = StrictValue;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON value")
            }

            fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::Bool(value)))
            }

            fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::Number(value.into())))
            }

            fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::Number(value.into())))
            }

            fn visit_f64<E>(self, value: f64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                serde_json::Number::from_f64(value)
                    .map(|number| StrictValue(Value::Number(number)))
                    .ok_or_else(|| E::custom("number is not finite"))
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::String(value.to_string())))
            }

            fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::String(value)))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::Null))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::Null))
            }

            fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
            where
                D: serde::Deserializer<'de>,
            {
                StrictValue::deserialize(deserializer)
            }

            fn visit_seq<A>(self, mut access: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut items = Vec::new();
                while let Some(StrictValue(value)) = access.next_element()? {
                    items.push(value);
                }
                Ok(StrictValue(Value::Array(items)))
            }

            fn visit_map<A>(self, mut access: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut object = Map::new();
                while let Some(key) = access.next_key::<String>()? {
                    if object.contains_key(&key) {
                        return Err(de::Error::custom("duplicate object key"));
                    }
                    let StrictValue(value) = access.next_value()?;
                    object.insert(key, value);
                }
                Ok(StrictValue(Value::Object(object)))
            }
        }

        deserializer.deserialize_any(StrictVisitor)
    }
}

enum PacketParseError {
    DuplicateKey(String),
    Close,
}

fn parse_packet(bytes: &[u8]) -> Result<Value, PacketParseError> {
    match serde_json::from_slice::<StrictValue>(bytes) {
        Ok(StrictValue(value)) => Ok(value),
        Err(_) => {
            // A duplicate key is still recoverable enough to name the call in
            // an invalid_argument reply; malformed JSON closes the connection.
            let lenient: Value =
                serde_json::from_slice(bytes).map_err(|_| PacketParseError::Close)?;
            let id = lenient
                .as_object()
                .and_then(|object| object.get("id"))
                .and_then(Value::as_str)
                .filter(|id| is_id(id))
                .ok_or(PacketParseError::Close)?;
            Err(PacketParseError::DuplicateKey(id.to_string()))
        }
    }
}

fn handle_packet(
    shared: &Arc<AuthorityShared>,
    conn_id: u64,
    peer: ConnPeer,
    bytes: &[u8],
    fds: Vec<OwnedFd>,
    negotiated: &mut bool,
) -> (Option<Value>, bool) {
    let packet = match parse_packet(bytes) {
        Ok(value) => value,
        Err(PacketParseError::DuplicateKey(id)) => {
            return (Some(error_reply(&id, Reason::InvalidArgument)), false)
        }
        Err(PacketParseError::Close) => return (None, true),
    };
    let Some(object) = packet.as_object() else {
        return (None, true);
    };
    let Some(id) = object.get("id").and_then(Value::as_str) else {
        return (None, true);
    };
    if !is_id(id) {
        return (None, true);
    }
    if object.get("type").and_then(Value::as_str) != Some("call") {
        return (None, true);
    }
    if !exact_keys(object, &["type", "id", "op", "args"], &[]) {
        return (Some(error_reply(id, Reason::InvalidArgument)), false);
    }
    let Some(op) = object.get("op").and_then(Value::as_str) else {
        return (Some(error_reply(id, Reason::InvalidArgument)), false);
    };
    let Some(args) = object.get("args").and_then(Value::as_object) else {
        return (Some(error_reply(id, Reason::InvalidArgument)), false);
    };
    let outcome = dispatch(shared, conn_id, peer, op, args, &fds, negotiated);
    match outcome {
        Ok(result) => (Some(result_reply(id, result)), false),
        Err((reason, close)) => (Some(error_reply(id, reason)), close),
    }
}

fn dispatch(
    shared: &Arc<AuthorityShared>,
    conn_id: u64,
    peer: ConnPeer,
    op: &str,
    args: &Map<String, Value>,
    fds: &[OwnedFd],
    negotiated: &mut bool,
) -> Result<Value, (Reason, bool)> {
    if !*negotiated && op != "negotiate" {
        return Err((Reason::ProtocolMismatch, true));
    }
    match op {
        "negotiate" => {
            if !fds.is_empty() {
                return Err((Reason::InvalidArgument, false));
            }
            if !exact_keys(args, &["schema", "major", "minor"], &[]) {
                return Err((Reason::InvalidArgument, false));
            }
            let schema = args.get("schema").and_then(Value::as_str);
            let major = args.get("major").and_then(Value::as_u64);
            let minor = args.get("minor").and_then(Value::as_u64);
            if schema != Some(INPUT_AUTHORITY_SCHEMA) || major != Some(1) || minor != Some(0) {
                return Err((Reason::ProtocolMismatch, true));
            }
            *negotiated = true;
            Ok(json!({"schema": INPUT_AUTHORITY_SCHEMA, "major": 1, "minor": 0}))
        }
        "publish_input_role" => publish_input_role(shared, conn_id, peer, args, fds),
        "check_input_role" => check_input_role(shared, peer, args, fds),
        "publish_input_host" => publish_input_host(shared, conn_id, peer, args, fds),
        _ => {
            if !fds.is_empty() {
                return Err((Reason::InvalidArgument, false));
            }
            Err((Reason::Unsupported, false))
        }
    }
}

fn publish_input_role(
    shared: &Arc<AuthorityShared>,
    conn_id: u64,
    peer: ConnPeer,
    args: &Map<String, Value>,
    fds: &[OwnedFd],
) -> Result<Value, (Reason, bool)> {
    if fds.len() != 1 {
        return Err((Reason::InvalidArgument, false));
    }
    if !exact_keys(
        args,
        &[
            "login",
            "role",
            "launch_generation",
            "issuer_generation",
            "expires_at_ns",
            "handle_kind",
        ],
        &["launch_id", "session_generation"],
    ) {
        return Err((Reason::InvalidArgument, false));
    }
    let login = parse_ref(args.get("login"), "login")?;
    let role = args
        .get("role")
        .and_then(Value::as_str)
        .and_then(Role::parse)
        .ok_or((Reason::InvalidArgument, false))?;
    let launch_generation = parse_id_arg(args.get("launch_generation"))?;
    let issuer_generation = parse_id_arg(args.get("issuer_generation"))?;
    let expires_at_ns = parse_counter_arg(args.get("expires_at_ns"))?;
    if args.get("handle_kind").and_then(Value::as_str) != Some("process") {
        return Err((Reason::InvalidArgument, false));
    }
    let launch_id = optional_id_arg(args, "launch_id")?;
    let session_generation = optional_id_arg(args, "session_generation")?;
    match role {
        Role::Shell => {
            if launch_id.is_none() || session_generation.is_none() {
                return Err((Reason::InvalidArgument, false));
            }
        }
        Role::Recorder | Role::PortalBackend => {
            if launch_id.is_some() || session_generation.is_some() {
                return Err((Reason::InvalidArgument, false));
            }
        }
    }

    let pidfd = verify_pidfd(fds[0].as_raw_fd());
    if matches!(pidfd, PidfdCheck::NotPidfd) {
        return Err((Reason::InvalidArgument, false));
    }
    if !manager_authenticated(shared, peer) {
        return Err((Reason::Unauthenticated, false));
    }
    let now = now_ns();
    if expires_at_ns <= now {
        return Err((Reason::RequestExpired, false));
    }
    let PidfdCheck::Valid {
        pid,
        start_time,
        uid,
    } = pidfd
    else {
        return Err((Reason::Unauthenticated, false));
    };

    let mut state = shared.state.lock().expect("authority state lock");
    if state
        .retired_issuers
        .get(&login)
        .is_some_and(|retired| retired.contains(&issuer_generation))
    {
        return Err((Reason::StaleGeneration, false));
    }
    let current_issuer = state.login_issuers.get(&login).cloned();

    let mut shell_domain = None;
    let mut shell_context = None;
    let mut shell_scope = None;
    match role {
        Role::Shell => {
            let launch_id_text = launch_id.as_deref().expect("shell launch id checked");
            let launch_bytes =
                parse_id_bytes(launch_id_text).ok_or((Reason::InvalidArgument, false))?;
            let launch_id_value =
                LaunchId::from_bytes(launch_bytes).ok_or((Reason::InvalidArgument, false))?;
            let Some((service, domain)) = find_launch_domain(shared, launch_id_value) else {
                return Err((Reason::NotAvailable, false));
            };
            let key = HostKey { service, domain };
            let Some(attachment) = state.host_contexts.get(&key).cloned() else {
                return Err((Reason::NotReady, false));
            };
            if attachment.context.login != login {
                return Err((Reason::NotAuthorized, false));
            }
            if !host_context_matches(shared, &attachment) {
                return Err((Reason::NotReady, false));
            }
            if uid != attachment.scope.uid {
                return Err((Reason::NotAuthorized, false));
            }
            if !launch_matches_host(shared, launch_id_value, service, domain, &attachment) {
                return Err((Reason::NotAuthorized, false));
            }
            shell_domain = Some((service, domain));
            shell_context = Some(attachment.context);
            shell_scope = Some(attachment.scope);
        }
        Role::Recorder | Role::PortalBackend => {
            let attachments: Vec<HostContextRecord> = state
                .host_contexts
                .values()
                .filter(|record| {
                    record.context.login == login
                        && !record.host_generation.is_empty()
                        && host_context_matches(shared, record)
                })
                .cloned()
                .collect();
            if attachments.is_empty() {
                return Err((Reason::NotReady, false));
            }
            if !attachments.iter().any(|record| record.scope.uid == uid) {
                return Err((Reason::NotAuthorized, false));
            }
        }
    }

    let same_process: Vec<(String, RoleRecord)> = state
        .roles
        .iter()
        .filter(|(_, record)| {
            record.login == login
                && record.pid == pid
                && record.start_time == start_time
                && record.role == role
        })
        .map(|(id, record)| (id.clone(), record.clone()))
        .collect();
    for (_, existing) in &same_process {
        if existing.launch_generation == launch_generation {
            if existing.issuer_generation != issuer_generation {
                return Err((Reason::StaleGeneration, false));
            }
            return Err((Reason::Conflict, false));
        }
    }
    let retired_key = RetiredLaunch {
        login: login.clone(),
        pid,
        start_time,
        role,
        launch_generation: launch_generation.clone(),
    };
    if state.retired_launches.contains(&retired_key) {
        return Err((Reason::StaleGeneration, false));
    }
    let role_instance = loop {
        let candidate =
            anchor::random_startup_instance().map_err(|_| (Reason::AuthorityUnavailable, false))?;
        if is_id(&candidate) && !state.roles.contains_key(&candidate) {
            break candidate;
        }
    };

    if let Some(current) = current_issuer {
        if current != issuer_generation {
            revoke_roles_for_login(&mut state, &login);
            state
                .retired_issuers
                .entry(login.clone())
                .or_default()
                .insert(current);
            state
                .login_issuers
                .insert(login.clone(), issuer_generation.clone());
        }
    } else {
        state
            .login_issuers
            .insert(login.clone(), issuer_generation.clone());
    }

    for (existing_id, existing) in same_process {
        state.roles.remove(&existing_id);
        retire_role(&mut state, &existing);
    }

    state.roles.insert(
        role_instance.clone(),
        RoleRecord {
            role_instance: role_instance.clone(),
            login,
            role,
            launch_generation,
            issuer_generation,
            expires_at_ns,
            launch_id,
            session_generation,
            pid,
            start_time,
            uid,
            owner_connection: conn_id,
            shell_domain,
            shell_context,
            shell_scope,
        },
    );
    Ok(json!({"role_instance": role_instance}))
}

fn check_input_role(
    shared: &Arc<AuthorityShared>,
    peer: ConnPeer,
    args: &Map<String, Value>,
    fds: &[OwnedFd],
) -> Result<Value, (Reason, bool)> {
    if fds.len() != 1 {
        return Err((Reason::InvalidArgument, false));
    }
    if !exact_keys(args, &["context", "role", "handle_kind"], &[]) {
        return Err((Reason::InvalidArgument, false));
    }
    let context = parse_context(args.get("context"))?;
    let requested_role = args
        .get("role")
        .and_then(Value::as_str)
        .and_then(Role::parse)
        .ok_or((Reason::InvalidArgument, false))?;
    if args.get("handle_kind").and_then(Value::as_str) != Some("process") {
        return Err((Reason::InvalidArgument, false));
    }

    let pidfd = verify_pidfd(fds[0].as_raw_fd());
    if matches!(pidfd, PidfdCheck::NotPidfd) {
        return Err((Reason::InvalidArgument, false));
    }
    let PidfdCheck::Valid {
        pid: target_pid,
        start_time: target_start,
        uid: target_uid,
    } = pidfd
    else {
        return Err((Reason::Unauthenticated, false));
    };

    let host = host_for_peer(shared, peer);
    let mut state = shared.state.lock().expect("authority state lock");
    let caller = match host {
        Some(host) => Caller::Host(host),
        None => {
            let candidate_ids: Vec<String> = state
                .roles
                .iter()
                .filter(|(_, record)| {
                    record.pid == peer.pid
                        && record.start_time == peer.start_time
                        && record.uid == peer.uid
                })
                .map(|(id, _)| id.clone())
                .collect();
            let mut live = Vec::new();
            for candidate in candidate_ids {
                if let Some(record) = live_role(&mut state, shared, &candidate) {
                    live.push(record);
                }
            }
            if live
                .iter()
                .any(|record| matches!(record.role, Role::Recorder | Role::PortalBackend))
            {
                Caller::Service(live)
            } else if live.iter().any(|record| record.role == Role::Shell) {
                return Err((Reason::NotAuthorized, false));
            } else {
                return Err((Reason::Unauthenticated, false));
            }
        }
    };

    let target = match caller {
        Caller::Host((service, host_scope, _host_generation)) => {
            if requested_role != Role::Shell {
                return Err((Reason::NotAuthorized, false));
            }
            let key = HostKey {
                service,
                domain: host_scope.domain,
            };
            let Some(attachment) = state.host_contexts.get(&key).cloned() else {
                return Err((Reason::NotReady, false));
            };
            if attachment.context != context || attachment.scope != host_scope {
                return Err((Reason::NotAuthorized, false));
            }
            if !host_context_matches(shared, &attachment) {
                return Err((Reason::NotReady, false));
            }
            find_target_role(
                &mut state,
                shared,
                &context,
                Role::Shell,
                (target_pid, target_start, target_uid),
                Some((service, host_scope.domain, host_scope)),
                None,
            )
        }
        Caller::Service(caller_roles) => {
            let matching_callers: Vec<&RoleRecord> = caller_roles
                .iter()
                .filter(|record| record.login == context.login)
                .collect();
            if matching_callers.is_empty() {
                return Err((Reason::NotAuthorized, false));
            }
            let allowed = match requested_role {
                Role::Shell => true,
                Role::Recorder => matching_callers
                    .iter()
                    .any(|record| record.role == Role::PortalBackend),
                Role::PortalBackend => matching_callers
                    .iter()
                    .any(|record| record.role == Role::Recorder),
            };
            if !allowed {
                return Err((Reason::NotAuthorized, false));
            }
            let attachment = state
                .host_contexts
                .values()
                .find(|record| record.context == context && host_context_matches(shared, record))
                .cloned();
            let Some(attachment) = attachment else {
                return Err((Reason::NotAuthorized, false));
            };
            let shell_binding = if requested_role == Role::Shell {
                Some((attachment.service, attachment.domain, attachment.scope))
            } else {
                None
            };
            let designation = if requested_role == Role::PortalBackend {
                state.designations.get(&context).cloned()
            } else {
                None
            };
            find_target_role(
                &mut state,
                shared,
                &context,
                requested_role,
                (target_pid, target_start, target_uid),
                shell_binding,
                designation.as_deref(),
            )
        }
    };
    let Some(target) = target else {
        return Err((Reason::NotAuthorized, false));
    };
    Ok(json!({
        "role_instance": target.role_instance,
        "launch_generation": target.launch_generation,
        "expires_at_ns": target.expires_at_ns.to_string(),
    }))
}

enum Caller {
    Host((u64, HostScope, HostGeneration)),
    Service(Vec<RoleRecord>),
}

fn find_target_role(
    state: &mut AuthorityState,
    shared: &AuthorityShared,
    context: &Context,
    role: Role,
    target: (u32, u64, u32),
    shell_binding: Option<(u64, u64, HostScope)>,
    designation: Option<&str>,
) -> Option<RoleRecord> {
    let candidates: Vec<String> = state
        .roles
        .iter()
        .filter(|(_, record)| {
            record.login == context.login
                && record.role == role
                && record.pid == target.0
                && record.start_time == target.1
                && record.uid == target.2
        })
        .map(|(id, _)| id.clone())
        .collect();
    for candidate in candidates {
        let Some(record) = live_role(state, shared, &candidate) else {
            continue;
        };
        match role {
            Role::Shell => {
                let Some((service, domain, scope)) = shell_binding else {
                    continue;
                };
                if record.shell_context.as_ref() != Some(context)
                    || record.shell_domain != Some((service, domain))
                    || record.shell_scope != Some(scope)
                {
                    continue;
                }
            }
            Role::PortalBackend => {
                if designation != Some(record.role_instance.as_str()) {
                    continue;
                }
            }
            Role::Recorder => {}
        }
        return Some(record);
    }
    None
}

fn publish_input_host(
    shared: &Arc<AuthorityShared>,
    conn_id: u64,
    peer: ConnPeer,
    args: &Map<String, Value>,
    fds: &[OwnedFd],
) -> Result<Value, (Reason, bool)> {
    if !fds.is_empty() {
        return Err((Reason::InvalidArgument, false));
    }
    if !exact_keys(args, &["context", "host_generation", "host"], &[]) {
        return Err((Reason::InvalidArgument, false));
    }
    let context = parse_context(args.get("context"))?;
    let host_generation = parse_id_arg(args.get("host_generation"))?;
    let parsed_host = parse_host_availability(args.get("host"))?;
    if let ParsedHost::Bound(endpoint) = &parsed_host {
        if endpoint.host_generation != host_generation {
            return Err((Reason::InvalidArgument, false));
        }
    }

    let generation_bytes =
        parse_id_bytes(&host_generation).ok_or((Reason::InvalidArgument, false))?;
    let generation =
        HostGeneration::from_bytes(generation_bytes).ok_or((Reason::InvalidArgument, false))?;
    let Some((service, scope, current_generation)) = host_for_peer(shared, peer) else {
        return Err((Reason::Unauthenticated, false));
    };
    if generation != current_generation {
        return Err((Reason::StaleGeneration, false));
    }

    let mut state = shared.state.lock().expect("authority state lock");
    let key = HostKey {
        service,
        domain: scope.domain,
    };
    let existing = state.host_contexts.get(&key).cloned();
    match parsed_host {
        ParsedHost::Unavailable => {
            if let Some(old) = existing {
                if old.context != context {
                    return Err((Reason::InvalidArgument, false));
                }
                state.host_contexts.remove(&key);
                revoke_roles_for_context(&mut state, &old);
            }
            Ok(json!({}))
        }
        ParsedHost::Bound(endpoint) => {
            if !listener_ready(&endpoint.control.socket_path) {
                return Err((Reason::NotReady, false));
            }
            if let Availability::Bound(panel) = &endpoint.panel_wayland {
                if !listener_ready(&panel.socket_path) {
                    return Err((Reason::NotReady, false));
                }
            }
            let mut listener_changed = false;
            if let Some(old) = &existing {
                let same_identity = old.scope.login_instance == scope.login_instance
                    && old.scope.login_generation == scope.login_generation
                    && old.scope.domain == scope.domain
                    && old.scope.seat == scope.seat;
                if same_identity
                    && old.context != context
                    && (old.context.login != context.login
                        || old.context.domain != context.domain
                        || old.context.seat != context.seat)
                {
                    return Err((Reason::InvalidArgument, false));
                }
                if old.context != context
                    || old.scope != scope
                    || old.host_generation != host_generation
                {
                    revoke_roles_for_context(&mut state, old);
                    state.host_contexts.remove(&key);
                } else if old.control != endpoint.control
                    || old.panel_wayland != endpoint.panel_wayland
                {
                    listener_changed = true;
                }
            }
            if listener_changed {
                if let Some(old) = state.host_contexts.get(&key).cloned() {
                    revoke_roles_for_context(&mut state, &old);
                }
            }
            state.host_contexts.insert(
                key,
                HostContextRecord {
                    service,
                    domain: scope.domain,
                    context,
                    scope,
                    host_generation,
                    control: endpoint.control,
                    panel_wayland: endpoint.panel_wayland,
                    owner_connection: conn_id,
                },
            );
            Ok(json!({}))
        }
    }
}

fn manager_authenticated(shared: &AuthorityShared, peer: ConnPeer) -> bool {
    if peer.uid != shared.authority_uid {
        return false;
    }
    let Some(binding) = shared.trusted_supervisor else {
        return false;
    };
    binding.pid == peer.pid
        && binding.start_time == peer.start_time
        && binding.uid == peer.uid
        && proc::verify_process_instance(peer.pid, peer.start_time, peer.uid)
}

fn host_for_peer(
    shared: &AuthorityShared,
    peer: ConnPeer,
) -> Option<(u64, HostScope, HostGeneration)> {
    for (id, host) in shared.hosts.snapshot() {
        let service = host.lock().expect("domain hosts lock");
        let control_peer = ControlPeer {
            channel: ControlChannel::Host,
            pid: peer.pid,
            start_time: peer.start_time,
            uid: peer.uid,
        };
        let Some((domain, generation)) = service.host_for_peer(control_peer) else {
            continue;
        };
        let Some(record) = service.current_host(domain) else {
            continue;
        };
        if record.generation == generation {
            return Some((id, record.scope, generation));
        }
    }
    None
}

fn find_launch_domain(shared: &AuthorityShared, launch_id: LaunchId) -> Option<(u64, u64)> {
    for (id, host) in shared.hosts.snapshot() {
        let service = host.lock().expect("domain hosts lock");
        if let Some(domain) = service.launch_domain(launch_id) {
            return Some((id, domain));
        }
    }
    None
}

fn launch_matches_host(
    shared: &AuthorityShared,
    launch_id: LaunchId,
    service_id: u64,
    domain: u64,
    attachment: &HostContextRecord,
) -> bool {
    let Some(host) = shared.hosts.find(service_id) else {
        return false;
    };
    let Some(generation) =
        parse_id_bytes(&attachment.host_generation).and_then(HostGeneration::from_bytes)
    else {
        return false;
    };
    let service = host.lock().expect("domain hosts lock");
    service.launch_matches_host(launch_id, domain, attachment.scope, generation)
}

fn host_context_matches(shared: &AuthorityShared, record: &HostContextRecord) -> bool {
    let Some(host) = shared.hosts.find(record.service) else {
        return false;
    };
    let service = host.lock().expect("domain hosts lock");
    let Some(current) = service.current_host(record.domain) else {
        return false;
    };
    current.generation.to_string() == record.host_generation && current.scope == record.scope
}

fn live_role(
    state: &mut AuthorityState,
    shared: &AuthorityShared,
    role_instance: &str,
) -> Option<RoleRecord> {
    let record = state.roles.get(role_instance)?.clone();
    let mut valid = true;
    if record.expires_at_ns <= now_ns() {
        valid = false;
    }
    if state.login_issuers.get(&record.login).map(String::as_str)
        != Some(record.issuer_generation.as_str())
    {
        valid = false;
    }
    if state
        .retired_issuers
        .get(&record.login)
        .is_some_and(|retired| retired.contains(&record.issuer_generation))
    {
        valid = false;
    }
    if !proc::verify_process_instance(record.pid, record.start_time, record.uid) {
        valid = false;
    }
    if valid {
        match record.role {
            Role::Shell => {
                let Some(context) = record.shell_context.as_ref() else {
                    valid = false;
                    return finish_live_role(state, role_instance, valid, record);
                };
                let Some((service, domain)) = record.shell_domain else {
                    valid = false;
                    return finish_live_role(state, role_instance, valid, record);
                };
                let key = HostKey { service, domain };
                let attachment = state.host_contexts.get(&key).cloned();
                match &attachment {
                    Some(attachment)
                        if attachment.context == *context
                            && record.shell_scope == Some(attachment.scope)
                            && host_context_matches(shared, attachment) => {}
                    _ => valid = false,
                }
                if valid {
                    let session_ok = record.session_generation.as_deref().is_some_and(is_id);
                    if !session_ok {
                        valid = false;
                    }
                    let launch_ok = record
                        .launch_id
                        .as_deref()
                        .and_then(|text| parse_id_bytes(text).and_then(LaunchId::from_bytes))
                        .is_some_and(|launch_id| {
                            attachment.as_ref().is_some_and(|attachment| {
                                launch_matches_host(shared, launch_id, service, domain, attachment)
                            })
                        });
                    if !launch_ok {
                        valid = false;
                    }
                }
            }
            Role::Recorder | Role::PortalBackend => {
                let has_attachment = state.host_contexts.values().any(|attachment| {
                    attachment.context.login == record.login
                        && host_context_matches(shared, attachment)
                });
                if !has_attachment {
                    valid = false;
                }
            }
        }
    }
    finish_live_role(state, role_instance, valid, record)
}

fn finish_live_role(
    state: &mut AuthorityState,
    role_instance: &str,
    valid: bool,
    record: RoleRecord,
) -> Option<RoleRecord> {
    if valid {
        return Some(record);
    }
    state.roles.remove(role_instance);
    retire_role(state, &record);
    None
}

fn retire_role(state: &mut AuthorityState, record: &RoleRecord) {
    state.retired_launches.insert(RetiredLaunch {
        login: record.login.clone(),
        pid: record.pid,
        start_time: record.start_time,
        role: record.role,
        launch_generation: record.launch_generation.clone(),
    });
    state
        .designations
        .retain(|_, designated| designated != &record.role_instance);
}

fn revoke_roles_for_login(state: &mut AuthorityState, login: &Ref) {
    let removed: Vec<RoleRecord> = state
        .roles
        .iter()
        .filter(|(_, record)| record.login == *login)
        .map(|(_, record)| record.clone())
        .collect();
    for record in removed {
        state.roles.remove(&record.role_instance);
        retire_role(state, &record);
    }
    state
        .designations
        .retain(|context, _| context.login != *login);
}

fn revoke_roles_for_context(state: &mut AuthorityState, old: &HostContextRecord) {
    let removed: Vec<RoleRecord> = state
        .roles
        .iter()
        .filter(|(_, record)| {
            record.login == old.context.login
                || record.shell_domain == Some((old.service, old.domain))
        })
        .map(|(_, record)| record.clone())
        .collect();
    for record in removed {
        state.roles.remove(&record.role_instance);
        retire_role(state, &record);
    }
    state
        .designations
        .retain(|context, _| context.login != old.context.login);
}

enum PidfdCheck {
    Valid { pid: u32, start_time: u64, uid: u32 },
    NotPidfd,
    NotLive,
}

fn verify_pidfd(rawfd: RawFd) -> PidfdCheck {
    let Ok(info) = std::fs::read_to_string(format!("/proc/self/fdinfo/{rawfd}")) else {
        return PidfdCheck::NotPidfd;
    };
    let Some(pid_text) = info.lines().find_map(|line| line.strip_prefix("Pid:")) else {
        return PidfdCheck::NotPidfd;
    };
    let Ok(pid) = pid_text.trim().parse::<u32>() else {
        return PidfdCheck::NotLive;
    };
    if pid == 0 {
        return PidfdCheck::NotLive;
    }
    if !matches!(proc::pidfd_observe(rawfd), PidfdObservation::Alive) {
        return PidfdCheck::NotLive;
    }
    let Some(start_time) = proc::process_start_time(pid) else {
        return PidfdCheck::NotLive;
    };
    let Some(uid) = proc::process_uid(pid) else {
        return PidfdCheck::NotLive;
    };
    if !proc::verify_process_instance(pid, start_time, uid) {
        return PidfdCheck::NotLive;
    }
    PidfdCheck::Valid {
        pid,
        start_time,
        uid,
    }
}

fn now_ns() -> u64 {
    let time = match clock_gettime(ClockId::CLOCK_MONOTONIC) {
        Ok(time) => time,
        // Monotonic time is always available on Linux; keep a fail-closed value if not.
        Err(_) => return 0,
    };
    (time.tv_sec() as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(time.tv_nsec() as u64)
}

fn listener_ready(path: &str) -> bool {
    let is_socket = std::fs::metadata(path)
        .map(|metadata| metadata.file_type().is_socket())
        .unwrap_or(false);
    if !is_socket {
        return false;
    }
    let Ok(table) = std::fs::read_to_string("/proc/net/unix") else {
        return false;
    };
    table.lines().any(|line| {
        let Some(prefix) = line.strip_suffix(path) else {
            return false;
        };
        if !prefix.ends_with(' ') {
            return false;
        }
        let Some(flags) = prefix.split_whitespace().nth(3) else {
            return false;
        };
        u32::from_str_radix(flags, 16)
            .map(|flags| flags & 0x0001_0000 != 0)
            .unwrap_or(false)
    })
}

fn is_id(text: &str) -> bool {
    text.len() == 32
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn parse_id_bytes(text: &str) -> Option<[u8; 16]> {
    if !is_id(text) {
        return None;
    }
    let mut bytes = [0u8; 16];
    for (index, slot) in bytes.iter_mut().enumerate() {
        let high = (text.as_bytes()[index * 2] as char).to_digit(16)? as u8;
        let low = (text.as_bytes()[index * 2 + 1] as char).to_digit(16)? as u8;
        *slot = (high << 4) | low;
    }
    Some(bytes)
}

fn parse_path(text: &str) -> bool {
    if text.is_empty() || text.len() > 107 || !text.starts_with('/') || text.contains('\0') {
        return false;
    }
    text.split('/')
        .all(|segment| segment != "." && segment != "..")
}

fn exact_keys(object: &Map<String, Value>, required: &[&str], optional: &[&str]) -> bool {
    for key in object.keys() {
        if !required.contains(&key.as_str()) && !optional.contains(&key.as_str()) {
            return false;
        }
    }
    required.iter().all(|key| object.contains_key(*key))
}

fn parse_id_arg(value: Option<&Value>) -> Result<String, (Reason, bool)> {
    let Some(text) = value.and_then(Value::as_str) else {
        return Err((Reason::InvalidArgument, false));
    };
    if !is_id(text) {
        return Err((Reason::InvalidArgument, false));
    }
    Ok(text.to_string())
}

fn optional_id_arg(args: &Map<String, Value>, key: &str) -> Result<Option<String>, (Reason, bool)> {
    match args.get(key) {
        None => Ok(None),
        Some(value) => {
            if value.is_null() {
                return Err((Reason::InvalidArgument, false));
            }
            Ok(Some(parse_id_arg(Some(value))?))
        }
    }
}

fn parse_counter_arg(value: Option<&Value>) -> Result<u64, (Reason, bool)> {
    let Some(text) = value.and_then(Value::as_str) else {
        return Err((Reason::InvalidArgument, false));
    };
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err((Reason::InvalidArgument, false));
    }
    if text.len() > 1 && text.starts_with('0') {
        return Err((Reason::InvalidArgument, false));
    }
    text.parse::<u64>()
        .map_err(|_| (Reason::InvalidArgument, false))
}

fn parse_ref(value: Option<&Value>, expected_kind: &str) -> Result<Ref, (Reason, bool)> {
    let Some(object) = value.and_then(Value::as_object) else {
        return Err((Reason::InvalidArgument, false));
    };
    if !exact_keys(object, &["kind", "id", "generation"], &[]) {
        return Err((Reason::InvalidArgument, false));
    }
    let kind = object
        .get("kind")
        .and_then(Value::as_str)
        .ok_or((Reason::InvalidArgument, false))?;
    if kind != expected_kind {
        return Err((Reason::InvalidArgument, false));
    }
    let id = parse_id_arg(object.get("id"))?;
    let generation = parse_id_arg(object.get("generation"))?;
    Ok(Ref {
        kind: kind.to_string(),
        id,
        generation,
    })
}

fn parse_context(value: Option<&Value>) -> Result<Context, (Reason, bool)> {
    let Some(object) = value.and_then(Value::as_object) else {
        return Err((Reason::InvalidArgument, false));
    };
    if !exact_keys(
        object,
        &["login", "domain", "seat", "attachment_generation"],
        &[],
    ) {
        return Err((Reason::InvalidArgument, false));
    }
    let login = parse_ref(object.get("login"), "login")?;
    let domain = parse_ref(object.get("domain"), "domain")?;
    let seat = parse_ref(object.get("seat"), "seat")?;
    let attachment_generation = parse_id_arg(object.get("attachment_generation"))?;
    Ok(Context {
        login,
        domain,
        seat,
        attachment_generation,
    })
}

fn validate_context(context: &Context) -> Result<(), ()> {
    if context.login.kind != "login"
        || context.domain.kind != "domain"
        || context.seat.kind != "seat"
        || !is_id(&context.login.id)
        || !is_id(&context.login.generation)
        || !is_id(&context.domain.id)
        || !is_id(&context.domain.generation)
        || !is_id(&context.seat.id)
        || !is_id(&context.seat.generation)
        || !is_id(&context.attachment_generation)
    {
        return Err(());
    }
    Ok(())
}

fn parse_endpoint(value: Option<&Value>) -> Result<Endpoint, (Reason, bool)> {
    let Some(object) = value.and_then(Value::as_object) else {
        return Err((Reason::InvalidArgument, false));
    };
    if !exact_keys(object, &["socket_path", "generation"], &[]) {
        return Err((Reason::InvalidArgument, false));
    }
    let socket_path = object
        .get("socket_path")
        .and_then(Value::as_str)
        .ok_or((Reason::InvalidArgument, false))?;
    if !parse_path(socket_path) {
        return Err((Reason::InvalidArgument, false));
    }
    let generation = parse_id_arg(object.get("generation"))?;
    Ok(Endpoint {
        socket_path: socket_path.to_string(),
        generation,
    })
}

fn parse_host_availability(value: Option<&Value>) -> Result<ParsedHost, (Reason, bool)> {
    let Some(object) = value.and_then(Value::as_object) else {
        return Err((Reason::InvalidArgument, false));
    };
    let state = object
        .get("state")
        .and_then(Value::as_str)
        .ok_or((Reason::InvalidArgument, false))?;
    match state {
        "bound" => {
            if !exact_keys(object, &["state", "value"], &[]) {
                return Err((Reason::InvalidArgument, false));
            }
            let Some(host) = object.get("value").and_then(Value::as_object) else {
                return Err((Reason::InvalidArgument, false));
            };
            if !exact_keys(host, &["control", "panel_wayland", "host_generation"], &[]) {
                return Err((Reason::InvalidArgument, false));
            }
            let control = parse_endpoint(host.get("control"))?;
            let panel_wayland = match host
                .get("panel_wayland")
                .and_then(Value::as_object)
                .and_then(|panel| panel.get("state"))
                .and_then(Value::as_str)
            {
                Some("bound") => {
                    let panel = host
                        .get("panel_wayland")
                        .and_then(Value::as_object)
                        .expect("checked panel object");
                    if !exact_keys(panel, &["state", "value"], &[]) {
                        return Err((Reason::InvalidArgument, false));
                    }
                    Availability::Bound(parse_endpoint(panel.get("value"))?)
                }
                Some("unavailable") => {
                    let panel = host
                        .get("panel_wayland")
                        .and_then(Value::as_object)
                        .expect("checked panel object");
                    if !exact_keys(panel, &["state", "reason"], &[]) {
                        return Err((Reason::InvalidArgument, false));
                    }
                    let reason = panel
                        .get("reason")
                        .and_then(Value::as_str)
                        .and_then(Reason::parse)
                        .ok_or((Reason::InvalidArgument, false))?;
                    let _ = reason;
                    Availability::Unavailable
                }
                _ => return Err((Reason::InvalidArgument, false)),
            };
            let host_generation = parse_id_arg(host.get("host_generation"))?;
            Ok(ParsedHost::Bound(HostEndpoint {
                control,
                panel_wayland,
                host_generation,
            }))
        }
        "unavailable" => {
            if !exact_keys(object, &["state", "reason"], &[]) {
                return Err((Reason::InvalidArgument, false));
            }
            let reason = object
                .get("reason")
                .and_then(Value::as_str)
                .and_then(Reason::parse)
                .ok_or((Reason::InvalidArgument, false))?;
            let _ = reason;
            Ok(ParsedHost::Unavailable)
        }
        _ => Err((Reason::InvalidArgument, false)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counter_rejects_leading_zero_and_overflow() {
        assert!(parse_counter_arg(json!({"x": 1}).get("x")).is_err());
        let leading = Value::String("01".to_string());
        assert!(parse_counter_arg(Some(&leading)).is_err());
        let overflow = Value::String(u64::MAX.to_string() + "0");
        assert!(parse_counter_arg(Some(&overflow)).is_err());
        let ok = Value::String(u64::MAX.to_string());
        assert_eq!(parse_counter_arg(Some(&ok)).unwrap(), u64::MAX);
    }

    #[test]
    fn path_validation_matches_protocol_limits() {
        assert!(parse_path("/run/luwe/a.sock"));
        assert!(!parse_path("relative.sock"));
        assert!(!parse_path("/run/../a.sock"));
        assert!(!parse_path("/run/./a.sock"));
        assert!(!parse_path(""));
        assert!(!parse_path(&format!("/{}", "a".repeat(108))));
    }

    #[test]
    fn role_names_are_closed_enum() {
        assert_eq!(Role::parse("shell"), Some(Role::Shell));
        assert_eq!(Role::parse("recorder"), Some(Role::Recorder));
        assert_eq!(Role::parse("portal_backend"), Some(Role::PortalBackend));
        assert_eq!(Role::parse("domain_host"), None);
        assert_eq!(Role::Shell.as_str(), "shell");
    }

    #[test]
    fn host_registry_keeps_ids_stable_and_never_reuses_retired_ids() {
        let first = crate::domain::new_service_with_supervision(None, None, PathBuf::new(), None);
        let second = crate::domain::new_service_with_supervision(None, None, PathBuf::new(), None);
        let registry = AuthorityHosts::new(vec![first.clone()]);
        assert_eq!(registry.snapshot()[0].0, 0);
        assert!(registry.find(0).is_some());
        assert!(registry.find(1).is_none());

        registry.replace(vec![first.clone(), second.clone()]);
        let ids: HashMap<usize, u64> = registry
            .snapshot()
            .into_iter()
            .map(|(id, host)| (host.identity(), id))
            .collect();
        assert_eq!(ids[&first.identity()], 0);
        assert_eq!(ids[&second.identity()], 1);

        registry.replace(vec![second.clone()]);
        assert!(registry.find(0).is_none());
        let second_id = registry
            .snapshot()
            .into_iter()
            .find(|(_, host)| host.identity() == second.identity())
            .map(|(id, _)| id)
            .expect("second host remains registered");
        assert_eq!(second_id, 1);

        registry.replace(vec![first.clone(), second]);
        let restored_first = registry
            .snapshot()
            .into_iter()
            .find(|(_, host)| host.identity() == first.identity())
            .map(|(id, _)| id)
            .expect("first host re-registered");
        assert_eq!(restored_first, 2);
    }
}
