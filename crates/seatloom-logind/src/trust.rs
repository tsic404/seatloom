//! Kernel and system-manager peer proofs shared by both receivers.
//!
//! A peer is accepted only when the kernel reports its PID/UID/GID on the
//! connected socket, a pidfd pins that live process, the fixed unit's current
//! InvocationID and MainPID from the system manager match it, and (when the
//! policy names it) the process executable and socket unit generation match.
//! Same-UID, same-path and wire claims are never sufficient.

use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::Path;
use std::time::Duration;

use nix::libc;
use nix::poll::{poll, PollFd, PollFlags, PollTimeout};
use nix::sys::socket::{
    connect, recvmsg, sendmsg, setsockopt, socket, sockopt, AddressFamily, ControlMessageOwned,
    MsgFlags, SockFlag, SockType, UnixAddr,
};

use crate::wire::{monotonic_now_ns, MAX_RECORD_BYTES, PROXY_ACCOUNT};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitState {
    pub unit: String,
    pub load_state: String,
    pub active_state: String,
    pub sub_state: String,
    pub invocation_id: Option<String>,
    pub main_pid: Option<u32>,
    pub fragment_path: Option<String>,
    /// Socket unit paths reported by the manager; empty when the manager does
    /// not expose listen addresses. A non-empty list is compared exactly.
    pub listen: Vec<String>,
    /// Units triggered by this socket unit when the manager reports them.
    pub triggers: Vec<String>,
}

impl UnitState {
    pub fn is_running_service(&self) -> bool {
        self.load_state == "loaded"
            && self.active_state == "active"
            && self.sub_state == "running"
            && self
                .invocation_id
                .as_deref()
                .is_some_and(|value| !value.is_empty())
            && self.main_pid.is_some_and(|pid| pid > 1)
    }

    pub fn is_listening_socket(&self) -> bool {
        self.load_state == "loaded"
            && self.active_state == "active"
            && (self.sub_state == "listening" || self.sub_state == "running")
            && self
                .invocation_id
                .as_deref()
                .is_some_and(|value| !value.is_empty())
    }
}

pub trait ServiceManager: Send + Sync {
    fn unit_state(&self, unit: &str) -> Result<Option<UnitState>, String>;

    /// Query a unit without allowing a fixed per-call timeout to extend the
    /// caller's absolute deadline.
    fn unit_state_until(
        &self,
        unit: &str,
        _deadline_monotonic_ns: u64,
    ) -> Result<Option<UnitState>, String> {
        self.unit_state(unit)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerPolicy {
    pub unit: String,
    pub uid: u32,
    pub gid: u32,
    /// Fixed executable path the kernel reports through `/proc/<pid>/exe`.
    pub executable: Option<String>,
    /// Socket unit whose current listen generation must accompany the peer.
    pub socket_unit: Option<String>,
    pub socket_path: Option<String>,
}

#[derive(Debug)]
pub struct VerifiedPeer {
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
    pub start_time: u64,
    pub invocation_id: String,
    pub socket_invocation_id: Option<String>,
    pidfd: OwnedFd,
}

impl VerifiedPeer {
    pub fn is_alive(&self) -> bool {
        let raw = self.pidfd.as_raw_fd();
        pidfd_is_alive(raw) && pidfd_process(raw).ok() == Some(self.pid)
    }

    pub fn credentials(&self) -> SenderCredentials {
        SenderCredentials {
            pid: self.pid,
            uid: self.uid,
            gid: self.gid,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SenderCredentials {
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
}

impl SenderCredentials {
    pub fn from_pid(pid: u32, uid: u32, gid: u32) -> Self {
        Self { pid, uid, gid }
    }
}

pub fn peer_credentials(fd: RawFd) -> io::Result<SenderCredentials> {
    // SAFETY: the fd is owned by the caller for the duration of the call.
    let borrowed = unsafe { BorrowedFd::borrow_raw(fd) };
    let credentials = nix::sys::socket::getsockopt(&borrowed, sockopt::PeerCredentials)
        .map_err(|err| io::Error::other(err.to_string()))?;
    let pid = u32::try_from(credentials.pid())
        .map_err(|_| io::Error::other("peer PID is not representable"))?;
    Ok(SenderCredentials {
        pid,
        uid: credentials.uid(),
        gid: credentials.gid(),
    })
}

fn pidfd_open(pid: u32) -> io::Result<OwnedFd> {
    let raw =
        unsafe { nix::libc::syscall(nix::libc::SYS_pidfd_open, pid as nix::libc::pid_t, 0u32) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the syscall returned a fresh owned descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(raw as RawFd) })
}

pub fn open_process_pidfd(pid: u32) -> Result<OwnedFd, String> {
    pidfd_open(pid).map_err(|err| format!("pidfd_open({pid}): {err}"))
}

pub fn process_pidfd_alive(pidfd: &OwnedFd, pid: u32) -> bool {
    let raw = pidfd.as_raw_fd();
    pidfd_is_alive(raw) && pidfd_process(raw).ok() == Some(pid)
}

fn pidfd_is_alive(pidfd: RawFd) -> bool {
    let mut fds = [PollFd::new(
        // SAFETY: caller keeps the pidfd alive during the poll.
        unsafe { BorrowedFd::borrow_raw(pidfd) },
        PollFlags::POLLIN,
    )];
    match poll(&mut fds, PollTimeout::ZERO) {
        Ok(ready) if ready > 0 => fds[0]
            .revents()
            .is_some_and(|flags| flags.intersects(PollFlags::POLLIN)),
        Ok(_) => true,
        Err(_) => false,
    }
}

fn pidfd_process(pidfd: RawFd) -> io::Result<u32> {
    let text = std::fs::read_to_string(format!("/proc/self/fdinfo/{pidfd}"))?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("Pid:") {
            return rest
                .trim()
                .parse()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid pidfd Pid"));
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "fd is not a pidfd",
    ))
}

pub fn process_start_time(pid: u32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let end = stat.rfind(')')?;
    let rest = &stat[end + 2..];
    let fields: Vec<&str> = rest.split_whitespace().collect();
    // Field 22 in /proc/pid/stat is starttime; after the comm field (field 2)
    // it is index 19 in the remaining split.
    fields.get(19)?.parse().ok()
}

fn process_executable(pid: u32) -> Option<String> {
    std::fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .and_then(|path| path.to_str().map(str::to_string))
}

fn verify_peer_executable(
    pid: u32,
    expected_entry: &str,
    policy: &PeerPolicy,
) -> Result<(), String> {
    let actual =
        process_executable(pid).ok_or_else(|| "peer executable unavailable".to_string())?;
    if actual.ends_with(" (deleted)") {
        return Err("peer executable was deleted".to_string());
    }
    let actual_canonical = std::fs::canonicalize(&actual)
        .map_err(|err| format!("peer executable {actual} canonicalize: {err}"))?;
    let entry_path = Path::new(expected_entry);
    let entry_meta = std::fs::symlink_metadata(entry_path)
        .map_err(|err| format!("installed entry {expected_entry}: {err}"))?;
    if !(entry_meta.file_type().is_symlink() || entry_meta.file_type().is_file()) {
        return Err(format!(
            "installed entry {expected_entry} is not a file or symlink"
        ));
    }
    if (!entry_meta.file_type().is_symlink() && entry_meta.mode() & 0o022 != 0)
        || (entry_meta.uid() != 0 && entry_meta.uid() != policy.uid)
    {
        return Err(format!("installed entry {expected_entry} is not protected"));
    }
    if let Some(parent) = entry_path.parent() {
        let parent_meta = std::fs::symlink_metadata(parent)
            .map_err(|err| format!("installed entry parent {}: {err}", parent.display()))?;
        if !parent_meta.file_type().is_dir()
            || parent_meta.mode() & 0o022 != 0
            || (parent_meta.uid() != 0 && parent_meta.uid() != policy.uid)
        {
            return Err(format!(
                "installed entry parent {} is not protected",
                parent.display()
            ));
        }
    }
    let entry_canonical = std::fs::canonicalize(entry_path)
        .map_err(|err| format!("installed entry {expected_entry} canonicalize: {err}"))?;
    let target_meta = std::fs::metadata(&entry_canonical).map_err(|err| {
        format!(
            "installed entry target {}: {err}",
            entry_canonical.display()
        )
    })?;
    if !target_meta.file_type().is_file()
        || target_meta.mode() & 0o111 == 0
        || target_meta.mode() & 0o022 != 0
        || (target_meta.uid() != 0 && target_meta.uid() != policy.uid)
    {
        return Err(format!(
            "installed entry target {} is not a protected executable",
            entry_canonical.display()
        ));
    }
    if actual_canonical != entry_canonical {
        return Err(format!(
            "peer executable {} does not match installed entry {expected_entry}",
            actual_canonical.display()
        ));
    }
    Ok(())
}

fn process_uid(pid: u32) -> Option<u32> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            return rest.split_whitespace().next()?.parse().ok();
        }
    }
    None
}

/// Verify the connected socket peer against the manager's current unit
/// generation and the kernel-provided process facts.
pub fn verify_connection_peer(
    fd: RawFd,
    manager: &dyn ServiceManager,
    policy: &PeerPolicy,
) -> Result<VerifiedPeer, String> {
    verify_connection_peer_until(fd, manager, policy, u64::MAX)
}

pub fn verify_connection_peer_until(
    fd: RawFd,
    manager: &dyn ServiceManager,
    policy: &PeerPolicy,
    deadline_monotonic_ns: u64,
) -> Result<VerifiedPeer, String> {
    let credentials = peer_credentials(fd).map_err(|err| format!("SO_PEERCRED: {err}"))?;
    verify_peer_credentials_until(credentials, manager, policy, deadline_monotonic_ns)
}

pub fn verify_peer_credentials(
    credentials: SenderCredentials,
    manager: &dyn ServiceManager,
    policy: &PeerPolicy,
) -> Result<VerifiedPeer, String> {
    verify_peer_credentials_until(credentials, manager, policy, u64::MAX)
}

pub fn verify_peer_credentials_until(
    credentials: SenderCredentials,
    manager: &dyn ServiceManager,
    policy: &PeerPolicy,
    deadline_monotonic_ns: u64,
) -> Result<VerifiedPeer, String> {
    if monotonic_now_ns() >= deadline_monotonic_ns {
        return Err("deadline passed before peer verification".to_string());
    }
    if credentials.pid <= 1 {
        return Err("peer PID is invalid".to_string());
    }
    if credentials.uid != policy.uid || credentials.gid != policy.gid {
        return Err(format!(
            "peer UID/GID {}:{} does not match {}:{}",
            credentials.uid, credentials.gid, policy.uid, policy.gid
        ));
    }
    let pidfd = pidfd_open(credentials.pid).map_err(|err| format!("peer pidfd_open: {err}"))?;
    let raw = pidfd.as_raw_fd();
    if !pidfd_is_alive(raw) || pidfd_process(raw).map_err(|err| err.to_string())? != credentials.pid
    {
        return Err("peer process is not alive or pidfd does not reference it".to_string());
    }
    let start_time = process_start_time(credentials.pid)
        .ok_or_else(|| "peer start time unavailable".to_string())?;
    if process_uid(credentials.pid) != Some(policy.uid) {
        return Err("peer process UID changed".to_string());
    }
    if let Some(expected_executable) = policy.executable.as_deref() {
        verify_peer_executable(credentials.pid, expected_executable, policy)?;
    }
    let state = manager
        .unit_state_until(&policy.unit, deadline_monotonic_ns)
        .map_err(|err| format!("system manager query for {}: {err}", policy.unit))?
        .ok_or_else(|| format!("unit {} is not loaded", policy.unit))?;
    if !state.is_running_service() {
        return Err(format!("unit {} is not active/running", policy.unit));
    }
    if state.main_pid != Some(credentials.pid) {
        return Err(format!(
            "peer PID {} is not {}'s current MainPID",
            credentials.pid, policy.unit
        ));
    }
    let invocation_id = state
        .invocation_id
        .clone()
        .ok_or_else(|| "unit has no InvocationID".to_string())?;
    let socket_invocation_id = if let (Some(socket_unit), Some(socket_path)) =
        (policy.socket_unit.as_deref(), policy.socket_path.as_deref())
    {
        let socket_state = verify_socket_generation_until(
            manager,
            socket_unit,
            socket_path,
            &policy.unit,
            deadline_monotonic_ns,
        )?;
        Some(
            socket_state
                .invocation_id
                .filter(|value| !value.is_empty())
                .ok_or_else(|| format!("socket unit {socket_unit} has no InvocationID"))?,
        )
    } else {
        None
    };
    if monotonic_now_ns() >= deadline_monotonic_ns {
        return Err("deadline passed during peer verification".to_string());
    }
    Ok(VerifiedPeer {
        pid: credentials.pid,
        uid: credentials.uid,
        gid: credentials.gid,
        start_time,
        invocation_id,
        socket_invocation_id,
        pidfd,
    })
}

/// Resolve the manager-reported current process of a unit within an absolute
/// deadline and pin it with a pidfd. This is the first-hop proof used when a
/// socket-activated connection's SO_PEERCRED names the listener creator rather
/// than the proxy that will answer.
pub fn resolve_current_unit_peer(
    manager: &dyn ServiceManager,
    policy: &PeerPolicy,
    deadline_monotonic_ns: u64,
) -> Result<VerifiedPeer, String> {
    loop {
        if monotonic_now_ns() >= deadline_monotonic_ns {
            return Err("deadline passed before the current unit process was proven".to_string());
        }
        let state = manager
            .unit_state_until(&policy.unit, deadline_monotonic_ns)
            .map_err(|err| format!("system manager query for {}: {err}", policy.unit))?;
        if let Some(state) = state.filter(|state| state.is_running_service()) {
            if let Some(pid) = state.main_pid {
                if let Ok(peer) = verify_peer_credentials_until(
                    SenderCredentials::from_pid(pid, policy.uid, policy.gid),
                    manager,
                    policy,
                    deadline_monotonic_ns,
                ) {
                    return Ok(peer);
                }
            }
        }
        let now = monotonic_now_ns();
        if now >= deadline_monotonic_ns {
            return Err("deadline passed before the current unit process was proven".to_string());
        }
        let wait = Duration::from_nanos(deadline_monotonic_ns - now).min(Duration::from_millis(10));
        std::thread::sleep(wait.max(Duration::from_millis(1)));
    }
}

/// Re-check a peer after a record arrives: the process must still be the same
/// live instance of the same unit generation.
pub fn peer_still_current(
    peer: &VerifiedPeer,
    manager: &dyn ServiceManager,
    policy: &PeerPolicy,
) -> Result<(), String> {
    peer_still_current_until(peer, manager, policy, u64::MAX)
}

pub fn peer_still_current_until(
    peer: &VerifiedPeer,
    manager: &dyn ServiceManager,
    policy: &PeerPolicy,
    deadline_monotonic_ns: u64,
) -> Result<(), String> {
    if monotonic_now_ns() >= deadline_monotonic_ns {
        return Err("deadline passed before peer recheck".to_string());
    }
    if !peer.is_alive() {
        return Err("peer process exited".to_string());
    }
    if process_start_time(peer.pid) != Some(peer.start_time) {
        return Err("peer PID was replaced".to_string());
    }
    let state = manager
        .unit_state_until(&policy.unit, deadline_monotonic_ns)
        .map_err(|err| format!("system manager query: {err}"))?
        .ok_or_else(|| "unit disappeared".to_string())?;
    if !state.is_running_service()
        || state.main_pid != Some(peer.pid)
        || state.invocation_id.as_deref() != Some(peer.invocation_id.as_str())
    {
        return Err("peer unit generation changed".to_string());
    }
    if let Some(socket_unit) = policy.socket_unit.as_deref() {
        let expected_path = policy
            .socket_path
            .as_deref()
            .ok_or_else(|| "socket path policy missing".to_string())?;
        let socket_state = verify_socket_generation_until(
            manager,
            socket_unit,
            expected_path,
            &policy.unit,
            deadline_monotonic_ns,
        )?;
        if peer.socket_invocation_id.as_deref() != socket_state.invocation_id.as_deref() {
            return Err("socket activation generation changed".to_string());
        }
    }
    if monotonic_now_ns() >= deadline_monotonic_ns {
        return Err("deadline passed during peer recheck".to_string());
    }
    Ok(())
}

/// Verify the socket unit's current listen generation, owner/mode and (when
/// the manager exposes it) activation relation to the proxy service.
pub fn verify_socket_generation(
    manager: &dyn ServiceManager,
    socket_unit: &str,
    socket_path: &str,
    triggered_service: &str,
) -> Result<UnitState, String> {
    verify_socket_generation_until(
        manager,
        socket_unit,
        socket_path,
        triggered_service,
        u64::MAX,
    )
}

pub fn verify_socket_generation_until(
    manager: &dyn ServiceManager,
    socket_unit: &str,
    socket_path: &str,
    triggered_service: &str,
    deadline_monotonic_ns: u64,
) -> Result<UnitState, String> {
    let state = manager
        .unit_state_until(socket_unit, deadline_monotonic_ns)
        .map_err(|err| format!("system manager query for {socket_unit}: {err}"))?
        .ok_or_else(|| format!("socket unit {socket_unit} is not loaded"))?;
    if !state.is_listening_socket() {
        return Err(format!("socket unit {socket_unit} is not active/listening"));
    }
    if state.listen.is_empty() || !state.listen.iter().any(|path| path == socket_path) {
        return Err(format!(
            "socket unit {socket_unit} does not listen on {socket_path}"
        ));
    }
    if state.triggers.is_empty() || !state.triggers.iter().any(|unit| unit == triggered_service) {
        return Err(format!(
            "socket unit {socket_unit} does not trigger {triggered_service}"
        ));
    }
    verify_socket_endpoint(Path::new(socket_path), None, None)?;
    Ok(state)
}

/// Check the filesystem endpoint's owner, group, mode and file type.
pub fn verify_socket_endpoint(
    path: &Path,
    expected_uid: Option<u32>,
    expected_gid: Option<u32>,
) -> Result<(), String> {
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|err| format!("socket endpoint {}: {err}", path.display()))?;
    if !metadata.file_type().is_socket() {
        return Err(format!("endpoint {} is not a UNIX socket", path.display()));
    }
    if let Some(uid) = expected_uid {
        if metadata.uid() != uid {
            return Err(format!(
                "endpoint {} is owned by UID {}, expected {uid}",
                path.display(),
                metadata.uid()
            ));
        }
    }
    if let Some(gid) = expected_gid {
        if metadata.gid() != gid {
            return Err(format!(
                "endpoint {} is owned by GID {}, expected {gid}",
                path.display(),
                metadata.gid()
            ));
        }
    }
    if metadata.mode() & 0o777 != 0o600 {
        return Err(format!(
            "endpoint {} mode {:04o} must be 0600",
            path.display(),
            metadata.mode() & 0o777
        ));
    }
    Ok(())
}

/// Open the fixed socket node itself (never a symlink or a replacement path)
/// after checking its owner, group and mode. Connecting through this descriptor
/// keeps the connection bound to the exact path object that was verified.
pub fn open_verified_socket_node(
    path: &Path,
    expected_uid: Option<u32>,
    expected_gid: Option<u32>,
) -> Result<OwnedFd, String> {
    verify_socket_endpoint(path, expected_uid, expected_gid)?;
    let node_raw = nix::fcntl::open(
        path,
        nix::fcntl::OFlag::O_PATH | nix::fcntl::OFlag::O_NOFOLLOW | nix::fcntl::OFlag::O_CLOEXEC,
        nix::sys::stat::Mode::empty(),
    )
    .map_err(|err| format!("open socket node {}: {err}", path.display()))?;
    // SAFETY: open returned a new descriptor owned by this function.
    let node = unsafe { OwnedFd::from_raw_fd(node_raw) };
    let stat = nix::sys::stat::fstat(node.as_raw_fd())
        .map_err(|err| format!("fstat socket node {}: {err}", path.display()))?;
    if stat.st_mode & libc::S_IFMT != libc::S_IFSOCK
        || expected_uid.is_some_and(|uid| stat.st_uid != uid)
        || expected_gid.is_some_and(|gid| stat.st_gid != gid)
        || stat.st_mode & 0o777 != 0o600
    {
        return Err(format!(
            "socket node {} changed while opening",
            path.display()
        ));
    }
    Ok(node)
}

/// Re-check that the fixed path still resolves to the opened node object.
pub fn path_object_matches_node(path: &Path, node_fd: RawFd) -> Result<(), String> {
    let path_stat = std::fs::symlink_metadata(path)
        .map_err(|err| format!("socket path {}: {err}", path.display()))?;
    let node_stat = nix::sys::stat::fstat(node_fd)
        .map_err(|err| format!("fstat socket node {}: {err}", path.display()))?;
    if !path_stat.file_type().is_socket()
        || path_stat.dev() != node_stat.st_dev
        || path_stat.ino() != node_stat.st_ino
    {
        return Err(format!(
            "socket path {} no longer names the verified node",
            path.display()
        ));
    }
    Ok(())
}

/// The runtime directory is root-owned and not writable by the service
/// account, so neither endpoint can be replaced by the proxy.
pub fn verify_runtime_directory(path: &Path) -> Result<(), String> {
    if path.file_name() == Some(std::ffi::OsStr::new("runtime"))
        || path.file_name() == Some(std::ffi::OsStr::new("managed-sessions"))
    {
        return Err(format!(
            "runtime directory {} cannot be a socket parent directory",
            path.display()
        ));
    }
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|err| format!("runtime directory {}: {err}", path.display()))?;
    if !metadata.file_type().is_dir() {
        return Err(format!(
            "runtime path {} is not a directory",
            path.display()
        ));
    }
    if metadata.uid() != 0 {
        return Err(format!(
            "runtime directory {} is owned by UID {}, expected root",
            path.display(),
            metadata.uid()
        ));
    }
    if metadata.mode() & 0o022 != 0 {
        return Err(format!(
            "runtime directory {} mode {:04o} is group/other writable",
            path.display(),
            metadata.mode() & 0o777
        ));
    }
    let fd = nix::fcntl::open(
        path,
        nix::fcntl::OFlag::O_RDONLY
            | nix::fcntl::OFlag::O_DIRECTORY
            | nix::fcntl::OFlag::O_NOFOLLOW
            | nix::fcntl::OFlag::O_CLOEXEC,
        nix::sys::stat::Mode::empty(),
    )
    .map_err(|err| format!("open runtime directory {}: {err}", path.display()))?;
    let stat = nix::sys::stat::fstat(fd.as_raw_fd())
        .map_err(|err| format!("stat runtime directory {}: {err}", path.display()))?;
    if stat.st_uid != 0
        || stat.st_mode & nix::libc::S_IFMT != nix::libc::S_IFDIR
        || stat.st_mode & 0o022 != 0
        || stat.st_dev != metadata.dev()
        || stat.st_ino != metadata.ino()
    {
        return Err(format!(
            "runtime directory {} changed during verification",
            path.display()
        ));
    }
    Ok(())
}

pub fn resolve_account_uid(account: &str) -> Result<u32, String> {
    let user = nix::unistd::User::from_name(account)
        .map_err(|err| format!("account lookup {account}: {err}"))?
        .ok_or_else(|| format!("account {account} does not exist"))?;
    if PROXY_ACCOUNT != account {
        return Err(format!(
            "account {account} is not the frozen {PROXY_ACCOUNT} service account"
        ));
    }
    Ok(user.uid.as_raw())
}

pub fn resolve_account_gid(account: &str) -> Result<u32, String> {
    let group = nix::unistd::Group::from_name(account)
        .map_err(|err| format!("group lookup {account}: {err}"))?
        .ok_or_else(|| format!("group {account} does not exist"))?;
    if PROXY_ACCOUNT != account {
        return Err(format!(
            "group {account} is not the frozen {PROXY_ACCOUNT} service group"
        ));
    }
    Ok(group.gid.as_raw())
}

/// Connected `AF_UNIX` `SOCK_SEQPACKET` endpoint with per-message kernel
/// sender credential checks.
pub struct SeqPacket {
    fd: OwnedFd,
}

#[derive(Debug, PartialEq, Eq)]
pub enum RecvOutcome {
    Message(Vec<u8>),
    Timeout,
    Closed,
}

#[derive(Debug)]
pub enum SeqPacketError {
    Protocol(String),
    Closed,
    Timeout,
}

impl SeqPacket {
    pub fn new(fd: OwnedFd) -> Result<Self, String> {
        setsockopt(&fd, sockopt::PassCred, &true).map_err(|err| format!("SO_PASSCRED: {err}"))?;
        Ok(Self { fd })
    }

    pub fn raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    pub fn into_fd(self) -> OwnedFd {
        self.fd
    }

    pub fn connect(path: &Path) -> Result<Self, String> {
        Self::connect_until(path, u64::MAX)
    }

    pub fn connect_until(path: &Path, deadline_monotonic_ns: u64) -> Result<Self, String> {
        if monotonic_now_ns() >= deadline_monotonic_ns {
            return Err("connect deadline passed".to_string());
        }
        let fd = socket(
            AddressFamily::Unix,
            SockType::SeqPacket,
            SockFlag::SOCK_CLOEXEC | SockFlag::SOCK_NONBLOCK,
            None,
        )
        .map_err(|err| format!("delegate socket: {err}"))?;
        let address = UnixAddr::new(path).map_err(|err| format!("delegate address: {err}"))?;
        match connect(fd.as_raw_fd(), &address) {
            Ok(()) => {}
            Err(nix::errno::Errno::EINPROGRESS | nix::errno::Errno::EAGAIN) => loop {
                let now = monotonic_now_ns();
                if now >= deadline_monotonic_ns {
                    return Err("delegate connect timed out".to_string());
                }
                let remaining = Duration::from_nanos(deadline_monotonic_ns - now);
                let mut fds = [PollFd::new(fd.as_fd(), PollFlags::POLLOUT)];
                let timeout = PollTimeout::from(
                    u16::try_from(remaining.as_millis().clamp(1, 50)).unwrap_or(50),
                );
                match poll(&mut fds, timeout) {
                    Ok(ready) if ready > 0 => break,
                    Ok(_) => continue,
                    Err(nix::errno::Errno::EINTR) => continue,
                    Err(err) => return Err(format!("delegate connect poll: {err}")),
                }
            },
            Err(err) => return Err(format!("delegate connect: {err}")),
        }
        let mut socket_error: libc::c_int = 0;
        let mut length = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: fd is open and the error buffer/size are valid for this call.
        let rc = unsafe {
            libc::getsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                &mut socket_error as *mut _ as *mut libc::c_void,
                &mut length,
            )
        };
        if rc != 0 || socket_error != 0 {
            return Err(format!(
                "delegate connect: {}",
                io::Error::from_raw_os_error(if rc != 0 {
                    io::Error::last_os_error().raw_os_error().unwrap_or(0)
                } else {
                    socket_error
                })
            ));
        }
        let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
        if flags < 0
            || unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags & !libc::O_NONBLOCK) } < 0
        {
            return Err(format!(
                "delegate connect nonblocking reset: {}",
                io::Error::last_os_error()
            ));
        }
        Self::new(fd)
    }

    /// Connect to an already opened socket node instead of resolving a
    /// replaceable path again between verification and connect.
    pub fn connect_path_object(node_fd: &OwnedFd) -> Result<Self, String> {
        let path = format!("/proc/self/fd/{}", node_fd.as_raw_fd());
        Self::connect(Path::new(&path))
    }

    pub fn connect_path_object_until(
        node_fd: &OwnedFd,
        deadline_monotonic_ns: u64,
    ) -> Result<Self, String> {
        let path = format!("/proc/self/fd/{}", node_fd.as_raw_fd());
        Self::connect_until(Path::new(&path), deadline_monotonic_ns)
    }

    pub fn send(&self, body: &[u8]) -> Result<(), SeqPacketError> {
        self.send_until(body, u64::MAX)
    }

    pub fn send_until(
        &self,
        body: &[u8],
        deadline_monotonic_ns: u64,
    ) -> Result<(), SeqPacketError> {
        if body.len() > MAX_RECORD_BYTES {
            return Err(SeqPacketError::Protocol(
                "record exceeds the wire size limit".to_string(),
            ));
        }
        let iov = [io::IoSlice::new(body)];
        let sent = loop {
            let now = monotonic_now_ns();
            if now >= deadline_monotonic_ns {
                return Err(SeqPacketError::Timeout);
            }
            match sendmsg::<()>(
                self.fd.as_raw_fd(),
                &iov,
                &[],
                MsgFlags::MSG_NOSIGNAL | MsgFlags::MSG_DONTWAIT,
                None,
            ) {
                Ok(sent) => break sent,
                Err(nix::errno::Errno::EINTR) => continue,
                Err(
                    nix::errno::Errno::EPIPE
                    | nix::errno::Errno::ECONNRESET
                    | nix::errno::Errno::ENOTCONN,
                ) => return Err(SeqPacketError::Closed),
                Err(nix::errno::Errno::EAGAIN) => {
                    let wait = Duration::from_nanos(deadline_monotonic_ns - now)
                        .min(Duration::from_millis(50));
                    let timeout = PollTimeout::from(
                        u16::try_from(wait.as_millis().clamp(1, 50)).unwrap_or(50),
                    );
                    let mut fds = [PollFd::new(self.fd.as_fd(), PollFlags::POLLOUT)];
                    match poll(&mut fds, timeout) {
                        Ok(_) => continue,
                        Err(nix::errno::Errno::EINTR) => continue,
                        Err(err) => {
                            return Err(SeqPacketError::Protocol(format!("send poll: {err}")))
                        }
                    }
                }
                Err(err) => return Err(SeqPacketError::Protocol(format!("sendmsg: {err}"))),
            }
        };
        if sent != body.len() {
            return Err(SeqPacketError::Protocol(
                "record send was truncated".to_string(),
            ));
        }
        if monotonic_now_ns() >= deadline_monotonic_ns {
            return Err(SeqPacketError::Timeout);
        }
        Ok(())
    }

    pub fn recv(
        &self,
        timeout: Option<Duration>,
        expected: SenderCredentials,
    ) -> Result<RecvOutcome, SeqPacketError> {
        match timeout {
            Some(duration) => {
                let now = monotonic_now_ns();
                let deadline =
                    now.saturating_add(duration.as_nanos().min(u128::from(u64::MAX)) as u64);
                self.recv_until(deadline, expected)
            }
            None => self.recv_until(u64::MAX, expected),
        }
    }

    pub fn recv_until(
        &self,
        deadline_monotonic_ns: u64,
        expected: SenderCredentials,
    ) -> Result<RecvOutcome, SeqPacketError> {
        loop {
            let now = monotonic_now_ns();
            if now >= deadline_monotonic_ns {
                return Ok(RecvOutcome::Timeout);
            }
            let wait =
                Duration::from_nanos(deadline_monotonic_ns - now).min(Duration::from_millis(50));
            let timeout_ms = u16::try_from(wait.as_millis().max(1)).unwrap_or(50);
            let mut fds = [PollFd::new(self.fd.as_fd(), PollFlags::POLLIN)];
            let ready = match poll(&mut fds, PollTimeout::from(timeout_ms)) {
                Ok(ready) => ready,
                Err(nix::errno::Errno::EINTR) => continue,
                Err(err) => return Err(SeqPacketError::Protocol(format!("poll: {err}"))),
            };
            if ready > 0 {
                break;
            }
        }

        let mut flags = PollFlags::POLLIN;
        {
            let mut fds = [PollFd::new(self.fd.as_fd(), PollFlags::POLLIN)];
            let _ = poll(&mut fds, PollTimeout::ZERO);
            if let Some(revents) = fds[0].revents() {
                flags = revents;
            }
        }
        if monotonic_now_ns() >= deadline_monotonic_ns {
            return Ok(RecvOutcome::Timeout);
        }
        if flags.contains(PollFlags::POLLNVAL) {
            return Ok(RecvOutcome::Closed);
        }
        if !flags.contains(PollFlags::POLLIN) {
            if flags.intersects(PollFlags::POLLHUP | PollFlags::POLLERR) {
                return Ok(RecvOutcome::Closed);
            }
            return Ok(RecvOutcome::Timeout);
        }

        let mut buffer = vec![0u8; MAX_RECORD_BYTES + 1];
        let mut cmsg_buffer = nix::cmsg_space!(nix::libc::ucred);
        let mut iov = [io::IoSliceMut::new(&mut buffer)];
        let (received, truncated, sender) = {
            let message = loop {
                match recvmsg::<()>(
                    self.fd.as_raw_fd(),
                    &mut iov,
                    Some(&mut cmsg_buffer),
                    MsgFlags::MSG_CMSG_CLOEXEC,
                ) {
                    Ok(message) => break message,
                    Err(nix::errno::Errno::EINTR) => continue,
                    Err(err) => return Err(SeqPacketError::Protocol(format!("recvmsg: {err}"))),
                }
            };
            let mut sender = None;
            for cmsg in message
                .cmsgs()
                .map_err(|err| SeqPacketError::Protocol(err.to_string()))?
            {
                if let ControlMessageOwned::ScmCredentials(credentials) = cmsg {
                    sender = Some(credentials);
                }
            }
            (
                message.bytes,
                message.flags.contains(MsgFlags::MSG_TRUNC),
                sender,
            )
        };
        if monotonic_now_ns() >= deadline_monotonic_ns {
            return Ok(RecvOutcome::Timeout);
        }
        if received == 0 {
            return Ok(RecvOutcome::Closed);
        }
        if truncated || received > MAX_RECORD_BYTES {
            return Err(SeqPacketError::Protocol(
                "record exceeds the wire size limit".to_string(),
            ));
        }
        let Some(sender) = sender else {
            return Err(SeqPacketError::Protocol(
                "record lacked kernel sender credentials".to_string(),
            ));
        };
        let pid = u32::try_from(sender.pid())
            .map_err(|_| SeqPacketError::Protocol("sender PID invalid".to_string()))?;
        if pid != expected.pid || sender.uid() != expected.uid || sender.gid() != expected.gid {
            return Err(SeqPacketError::Protocol(
                "SCM_CREDENTIALS sender does not match the verified peer".to_string(),
            ));
        }
        Ok(RecvOutcome::Message(buffer[..received].to_vec()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nix::sys::socket::{socketpair, AddressFamily, SockFlag, SockType};
    use std::time::Instant;

    #[test]
    fn send_until_is_bounded_by_the_absolute_deadline_without_blocking() {
        let (first, _second) = socketpair(
            AddressFamily::Unix,
            SockType::SeqPacket,
            None,
            SockFlag::SOCK_CLOEXEC,
        )
        .expect("socketpair");
        let sender = SeqPacket::new(first).expect("sender");
        let body = vec![7u8; MAX_RECORD_BYTES];
        let deadline = monotonic_now_ns() + 200_000_000;
        let started = Instant::now();
        let mut timed_out = false;
        for _ in 0..10_000 {
            match sender.send_until(&body, deadline) {
                Ok(()) => {}
                Err(SeqPacketError::Timeout) => {
                    timed_out = true;
                    break;
                }
                Err(other) => panic!("unexpected send error: {other:?}"),
            }
        }
        assert!(timed_out, "a full peer queue must time out at the deadline");
        assert!(started.elapsed() < Duration::from_secs(2));

        let started = Instant::now();
        assert!(matches!(
            sender.send_until(&body, monotonic_now_ns() + 1),
            Err(SeqPacketError::Timeout)
        ));
        assert!(started.elapsed() < Duration::from_millis(200));
    }
}
