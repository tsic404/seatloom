//! System-manager listener proof for the daemon's trusted start endpoint.
//!
//! The manager owns the fixed socket node and its listening descriptor. Every
//! enable of that socket unit publishes a proof that binds the fixed node
//! identity to the actual kernel listening object; both receivers verify the
//! proof against the manager, the path object and the kernel socket table
//! before accepting, connecting or consuming a reply.

use std::ffi::{CString, OsStr};
use std::io::{self, Read};
use std::mem;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use nix::libc;
use serde::{Deserialize, Serialize};

use crate::trust::{SeqPacket, ServiceManager, UnitState};
use crate::wire::{
    DELEGATE_LISTENER_PROOF_PATH, DELEGATE_SOCKET_PATH, DELEGATE_SOCKET_UNIT, MAX_STRING_BYTES,
    PEER_UNIT, RUNTIME_DIRECTORY,
};

const PROOF_VERSION: u32 = 1;
const PROOF_MAX_BYTES: usize = 4096;

const SO_TYPE: libc::c_int = 3;
const SO_ACCEPTCONN: libc::c_int = 30;
const SO_COOKIE: libc::c_int = 57;

const NETLINK_SOCK_DIAG: libc::c_int = 4;
const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_DUMP: u16 = 0x300;
const NLM_F_DUMP_INTR: u16 = 0x10;
const RENAME_NOREPLACE: libc::c_uint = 1;
const NLMSG_ERROR: u16 = 0x2;
const NLMSG_DONE: u16 = 0x3;
const NLMSG_OVERRUN: u16 = 0x4;
const UNIX_DIAG_MSG_TYPE: u16 = 20;
const UNIX_DIAG_NAME: u16 = 0;
const UNIX_DIAG_VFS: u16 = 1;
const AF_UNIX_FAMILY: u8 = 1;
const TCP_LISTEN_STATE: u32 = 1 << 10;
const UNIX_LISTEN_STATE: u8 = 10;
const SOCK_SEQPACKET_TYPE: u8 = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectoryPolicy {
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilePolicy {
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegateEndpointPolicy {
    pub runtime_directory: PathBuf,
    pub socket_path: PathBuf,
    pub proof_path: PathBuf,
    pub socket_unit: String,
    pub service_unit: String,
    pub directory: DirectoryPolicy,
    pub node: FilePolicy,
    pub proof: FilePolicy,
    pub service_uid: u32,
    pub service_gid: u32,
    pub service_executable: Option<String>,
}

impl DelegateEndpointPolicy {
    pub fn frozen(service_uid: u32, service_gid: u32) -> Self {
        Self {
            runtime_directory: PathBuf::from(RUNTIME_DIRECTORY),
            socket_path: PathBuf::from(DELEGATE_SOCKET_PATH),
            proof_path: PathBuf::from(DELEGATE_LISTENER_PROOF_PATH),
            socket_unit: DELEGATE_SOCKET_UNIT.to_string(),
            service_unit: PEER_UNIT.to_string(),
            directory: DirectoryPolicy {
                uid: 0,
                gid: 0,
                mode: 0o755,
            },
            node: FilePolicy {
                uid: 0,
                gid: service_gid,
                mode: 0o660,
            },
            proof: FilePolicy {
                uid: 0,
                gid: 0,
                mode: 0o644,
            },
            service_uid,
            service_gid,
            service_executable: None,
        }
    }

    pub fn for_runtime(
        runtime_directory: PathBuf,
        socket_path: PathBuf,
        proof_path: PathBuf,
        service_uid: u32,
        service_gid: u32,
    ) -> Self {
        Self {
            runtime_directory,
            socket_path,
            proof_path,
            socket_unit: DELEGATE_SOCKET_UNIT.to_string(),
            service_unit: PEER_UNIT.to_string(),
            directory: DirectoryPolicy {
                uid: service_uid,
                gid: service_gid,
                mode: 0o700,
            },
            node: FilePolicy {
                uid: service_uid,
                gid: service_gid,
                mode: 0o660,
            },
            proof: FilePolicy {
                uid: service_uid,
                gid: service_gid,
                mode: 0o644,
            },
            service_uid,
            service_gid,
            service_executable: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListenerProof {
    pub version: u32,
    pub boot_id: String,
    pub socket_unit: String,
    pub invocation_id: String,
    pub socket_path: String,
    pub node_dev: u64,
    pub node_ino: u64,
    pub socket_cookie: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenerGeneration {
    pub boot_id: String,
    pub socket_unit: String,
    pub invocation_id: String,
    pub socket_path: String,
    pub node_dev: u64,
    pub node_ino: u64,
    pub socket_cookie: u64,
}

impl From<&ListenerProof> for ListenerGeneration {
    fn from(proof: &ListenerProof) -> Self {
        Self {
            boot_id: proof.boot_id.clone(),
            socket_unit: proof.socket_unit.clone(),
            invocation_id: proof.invocation_id.clone(),
            socket_path: proof.socket_path.clone(),
            node_dev: proof.node_dev,
            node_ino: proof.node_ino,
            socket_cookie: proof.socket_cookie,
        }
    }
}

pub fn encode_listener_proof(proof: &ListenerProof) -> Result<String, String> {
    let mut encoded = serde_json::to_string(proof).map_err(|err| format!("proof encode: {err}"))?;
    encoded.push('\n');
    if encoded.len() > PROOF_MAX_BYTES {
        return Err("listener proof exceeds the size limit".to_string());
    }
    Ok(encoded)
}

pub fn parse_listener_proof(bytes: &[u8]) -> Result<ListenerProof, String> {
    if bytes.is_empty() || bytes.len() > PROOF_MAX_BYTES {
        return Err("listener proof size is invalid".to_string());
    }
    let proof: ListenerProof =
        serde_json::from_slice(bytes).map_err(|err| format!("listener proof format: {err}"))?;
    if proof.version != PROOF_VERSION {
        return Err(format!(
            "listener proof version {} is not {PROOF_VERSION}",
            proof.version
        ));
    }
    for (name, value) in [
        ("boot_id", proof.boot_id.as_str()),
        ("socket_unit", proof.socket_unit.as_str()),
        ("invocation_id", proof.invocation_id.as_str()),
        ("socket_path", proof.socket_path.as_str()),
    ] {
        if value.is_empty() || value.len() > MAX_STRING_BYTES {
            return Err(format!("listener proof field {name} has an invalid length"));
        }
    }
    Ok(proof)
}

pub fn read_boot_id() -> Result<String, String> {
    let text = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map_err(|err| format!("read boot ID: {err}"))?;
    let id = text.trim();
    if id.is_empty() {
        return Err("boot ID is empty".to_string());
    }
    Ok(id.to_string())
}

fn getsockopt_int(
    fd: RawFd,
    level: libc::c_int,
    option: libc::c_int,
) -> Result<libc::c_int, String> {
    let mut value: libc::c_int = 0;
    let mut length = mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: the option writes one integer into value.
    let result = unsafe {
        libc::getsockopt(
            fd,
            level,
            option,
            &mut value as *mut libc::c_int as *mut libc::c_void,
            &mut length,
        )
    };
    if result != 0 {
        return Err(format!(
            "getsockopt({option}): {}",
            io::Error::last_os_error()
        ));
    }
    Ok(value)
}

pub fn kernel_socket_cookie(fd: RawFd) -> Result<u64, String> {
    let mut value: u64 = 0;
    let mut length = mem::size_of::<u64>() as libc::socklen_t;
    // SAFETY: the kernel writes a u64 socket cookie into value.
    let result = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            SO_COOKIE,
            &mut value as *mut u64 as *mut libc::c_void,
            &mut length,
        )
    };
    if result != 0 {
        return Err(format!("socket cookie: {}", io::Error::last_os_error()));
    }
    Ok(value)
}

pub fn socket_listener_cookie(fd: RawFd) -> Result<u64, String> {
    let kind = getsockopt_int(fd, libc::SOL_SOCKET, SO_TYPE)?;
    if kind != libc::SOCK_SEQPACKET {
        return Err(format!("fd socket type {kind} is not SOCK_SEQPACKET"));
    }
    let listening = getsockopt_int(fd, libc::SOL_SOCKET, SO_ACCEPTCONN)?;
    if listening == 0 {
        return Err("fd is not a listening socket".to_string());
    }
    kernel_socket_cookie(fd)
}

fn open_dir_nofollow(path: &Path) -> Result<OwnedFd, io::Error> {
    let raw_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))?;
    // SAFETY: raw_path is a valid NUL-terminated path.
    let fd = unsafe {
        libc::open(
            raw_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: open returned a fresh descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn open_at(dir_fd: RawFd, name: &OsStr, flags: libc::c_int) -> Result<OwnedFd, io::Error> {
    let raw_name = CString::new(name.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "name contains NUL"))?;
    // SAFETY: dir_fd is open and raw_name is NUL-terminated.
    let fd = unsafe { libc::openat(dir_fd, raw_name.as_ptr(), flags | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openat returned a fresh descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn unlink_at(dir_fd: RawFd, name: &OsStr) -> Result<(), io::Error> {
    let raw_name = CString::new(name.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "name contains NUL"))?;
    // SAFETY: dir_fd is open and raw_name is NUL-terminated.
    let result = unsafe { libc::unlinkat(dir_fd, raw_name.as_ptr(), 0) };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn rename_at(dir_fd: RawFd, old: &OsStr, new: &OsStr) -> Result<(), io::Error> {
    let old_name = CString::new(old.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "name contains NUL"))?;
    let new_name = CString::new(new.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "name contains NUL"))?;
    // SAFETY: dir_fd is open and both names are NUL-terminated.
    let result = unsafe { libc::renameat(dir_fd, old_name.as_ptr(), dir_fd, new_name.as_ptr()) };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn rename_noreplace_at(dir_fd: RawFd, old: &OsStr, new: &OsStr) -> Result<(), io::Error> {
    let old_name = CString::new(old.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "name contains NUL"))?;
    let new_name = CString::new(new.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "name contains NUL"))?;
    // SAFETY: dir_fd is open and both names are NUL-terminated.
    let result = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            dir_fd,
            old_name.as_ptr(),
            dir_fd,
            new_name.as_ptr(),
            RENAME_NOREPLACE,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn fstat_fd(fd: RawFd) -> Result<libc::stat, String> {
    let mut stat: libc::stat = unsafe { mem::zeroed() };
    // SAFETY: fstat fills the stat buffer for the open fd.
    let result = unsafe { libc::fstat(fd, &mut stat) };
    if result != 0 {
        return Err(format!("fstat: {}", io::Error::last_os_error()));
    }
    Ok(stat)
}

fn stat_mode(stat: &libc::stat) -> u32 {
    stat.st_mode & 0o7777
}

fn file_kind(stat: &libc::stat) -> u32 {
    stat.st_mode & libc::S_IFMT
}

fn check_owned_mode(
    stat: &libc::stat,
    policy: &FilePolicy,
    label: &str,
    path: &Path,
) -> Result<(), String> {
    if stat.st_uid != policy.uid || stat.st_gid != policy.gid {
        return Err(format!(
            "{label} {} is owned by {}:{}, expected {}:{}",
            path.display(),
            stat.st_uid,
            stat.st_gid,
            policy.uid,
            policy.gid
        ));
    }
    if stat_mode(stat) != policy.mode {
        return Err(format!(
            "{label} {} mode {:04o} is not {:04o}",
            path.display(),
            stat_mode(stat),
            policy.mode
        ));
    }
    Ok(())
}

fn verify_directory(path: &Path, policy: &DirectoryPolicy) -> Result<OwnedFd, String> {
    if path.file_name() == Some(OsStr::new("runtime"))
        || path.file_name() == Some(OsStr::new("managed-sessions"))
    {
        return Err(format!(
            "directory {} cannot serve as the socket parent",
            path.display()
        ));
    }
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|err| format!("directory {}: {err}", path.display()))?;
    if !metadata.file_type().is_dir() {
        return Err(format!("{} is not a directory", path.display()));
    }
    if metadata.uid() != policy.uid || metadata.gid() != policy.gid {
        return Err(format!(
            "directory {} is owned by {}:{}, expected {}:{}",
            path.display(),
            metadata.uid(),
            metadata.gid(),
            policy.uid,
            policy.gid
        ));
    }
    if metadata.mode() & 0o7777 != policy.mode {
        return Err(format!(
            "directory {} mode {:04o} is not {:04o}",
            path.display(),
            metadata.mode() & 0o7777,
            policy.mode
        ));
    }
    let fd = open_dir_nofollow(path)
        .map_err(|err| format!("open directory {}: {err}", path.display()))?;
    let stat = fstat_fd(fd.as_raw_fd())?;
    if file_kind(&stat) != libc::S_IFDIR {
        return Err(format!("{} is not a directory", path.display()));
    }
    if stat.st_uid != policy.uid || stat.st_gid != policy.gid || stat_mode(&stat) != policy.mode {
        return Err(format!(
            "directory {} changed during verification",
            path.display()
        ));
    }
    if stat.st_dev != metadata.dev() || stat.st_ino != metadata.ino() {
        return Err(format!(
            "directory {} was replaced during verification",
            path.display()
        ));
    }
    Ok(fd)
}

fn verify_delegate_socket_unit_until(
    manager: &dyn ServiceManager,
    policy: &DelegateEndpointPolicy,
    deadline_monotonic_ns: u64,
) -> Result<UnitState, String> {
    let state = manager
        .unit_state_until(&policy.socket_unit, deadline_monotonic_ns)
        .map_err(|err| format!("system manager query for {}: {err}", policy.socket_unit))?
        .ok_or_else(|| format!("socket unit {} is not loaded", policy.socket_unit))?;
    if state.unit != policy.socket_unit {
        return Err(format!(
            "manager returned unit {} for {}",
            state.unit, policy.socket_unit
        ));
    }
    if !state.is_listening_socket() {
        return Err(format!(
            "socket unit {} is not active/listening",
            policy.socket_unit
        ));
    }
    let socket_path = policy
        .socket_path
        .to_str()
        .ok_or_else(|| "socket path is not UTF-8".to_string())?;
    if !state.listen.iter().any(|path| path == socket_path) {
        return Err(format!(
            "socket unit {} does not report listening on {socket_path}",
            policy.socket_unit
        ));
    }
    if !state
        .triggers
        .iter()
        .any(|unit| unit == &policy.service_unit)
    {
        return Err(format!(
            "socket unit {} does not trigger {}",
            policy.socket_unit, policy.service_unit
        ));
    }
    if state.invocation_id.as_deref().is_none_or(str::is_empty) {
        return Err(format!(
            "socket unit {} has no InvocationID",
            policy.socket_unit
        ));
    }
    Ok(state)
}

pub struct VerifiedDelegateListener {
    proof: ListenerProof,
    node_fd: OwnedFd,
    _dir_fd: OwnedFd,
}

impl VerifiedDelegateListener {
    pub fn generation(&self) -> ListenerGeneration {
        ListenerGeneration::from(&self.proof)
    }

    pub fn proof(&self) -> &ListenerProof {
        &self.proof
    }

    pub fn connect(&self) -> Result<SeqPacket, String> {
        SeqPacket::connect_path_object(&self.node_fd)
    }

    pub fn connect_until(&self, deadline_monotonic_ns: u64) -> Result<SeqPacket, String> {
        SeqPacket::connect_path_object_until(&self.node_fd, deadline_monotonic_ns)
    }
}

pub fn verify_delegate_listener(
    manager: &dyn ServiceManager,
    policy: &DelegateEndpointPolicy,
) -> Result<VerifiedDelegateListener, String> {
    verify_delegate_listener_until(manager, policy, u64::MAX)
}

pub fn verify_delegate_listener_until(
    manager: &dyn ServiceManager,
    policy: &DelegateEndpointPolicy,
    deadline_monotonic_ns: u64,
) -> Result<VerifiedDelegateListener, String> {
    let state = verify_delegate_socket_unit_until(manager, policy, deadline_monotonic_ns)?;
    let invocation_id = state
        .invocation_id
        .clone()
        .ok_or_else(|| "socket unit has no InvocationID".to_string())?;
    let socket_path = policy
        .socket_path
        .to_str()
        .ok_or_else(|| "socket path is not UTF-8".to_string())?
        .to_string();
    if policy.socket_path.parent() != Some(policy.runtime_directory.as_path())
        || policy.proof_path.parent() != Some(policy.runtime_directory.as_path())
    {
        return Err(
            "delegate endpoint is not directly hosted by the runtime directory".to_string(),
        );
    }
    let dir_fd = verify_directory(&policy.runtime_directory, &policy.directory)?;
    let socket_name = policy
        .socket_path
        .file_name()
        .ok_or_else(|| "socket path has no file name".to_string())?;
    let proof_name = policy
        .proof_path
        .file_name()
        .ok_or_else(|| "proof path has no file name".to_string())?;

    let node_fd = open_at(
        dir_fd.as_raw_fd(),
        socket_name,
        libc::O_PATH | libc::O_NOFOLLOW,
    )
    .map_err(|err| format!("open socket node {}: {err}", policy.socket_path.display()))?;
    let node_stat = fstat_fd(node_fd.as_raw_fd())?;
    if file_kind(&node_stat) != libc::S_IFSOCK {
        return Err(format!(
            "endpoint {} is not a UNIX socket node",
            policy.socket_path.display()
        ));
    }
    check_owned_mode(&node_stat, &policy.node, "socket node", &policy.socket_path)?;
    let node_dev = node_stat.st_dev;
    let node_ino = node_stat.st_ino;

    let proof_fd = open_at(
        dir_fd.as_raw_fd(),
        proof_name,
        libc::O_RDONLY | libc::O_NOFOLLOW,
    )
    .map_err(|err| format!("open listener proof {}: {err}", policy.proof_path.display()))?;
    let proof_stat = fstat_fd(proof_fd.as_raw_fd())?;
    if file_kind(&proof_stat) != libc::S_IFREG {
        return Err(format!(
            "listener proof {} is not a regular file",
            policy.proof_path.display()
        ));
    }
    check_owned_mode(
        &proof_stat,
        &policy.proof,
        "listener proof",
        &policy.proof_path,
    )?;
    if proof_stat.st_size <= 0 || proof_stat.st_size as usize > PROOF_MAX_BYTES {
        return Err("listener proof size is invalid".to_string());
    }
    let mut proof_file = std::fs::File::from(proof_fd);
    let mut bytes = Vec::new();
    proof_file
        .by_ref()
        .take((PROOF_MAX_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|err| format!("read listener proof: {err}"))?;
    if bytes.len() > PROOF_MAX_BYTES {
        return Err("listener proof exceeds the size limit".to_string());
    }
    let proof = parse_listener_proof(&bytes)?;
    if proof.boot_id != read_boot_id()? {
        return Err("listener proof boot ID does not match this boot".to_string());
    }
    if proof.socket_unit != policy.socket_unit {
        return Err("listener proof socket unit does not match the policy".to_string());
    }
    if proof.socket_path != socket_path {
        return Err("listener proof socket path does not match the policy".to_string());
    }
    if proof.invocation_id != invocation_id {
        return Err("listener proof InvocationID does not match the socket unit".to_string());
    }
    if proof.node_dev != node_dev || proof.node_ino != node_ino {
        return Err(
            "listener proof node identity does not match the fixed path object".to_string(),
        );
    }
    let kernel_cookie = listening_socket_cookie(node_dev, node_ino, &socket_path)?;
    if kernel_cookie != proof.socket_cookie {
        return Err(
            "listener proof socket identity does not match the kernel listener".to_string(),
        );
    }
    Ok(VerifiedDelegateListener {
        proof,
        node_fd,
        _dir_fd: dir_fd,
    })
}

pub fn verify_inherited_listener_fd(
    fd: RawFd,
    manager: &dyn ServiceManager,
    policy: &DelegateEndpointPolicy,
) -> Result<VerifiedDelegateListener, String> {
    let verified = verify_delegate_listener(manager, policy)?;
    let cookie = socket_listener_cookie(fd)?;
    if cookie != verified.proof.socket_cookie {
        return Err("inherited listener fd does not match the current listener proof".to_string());
    }
    Ok(verified)
}

pub fn listening_socket_cookie(
    node_dev: u64,
    node_ino: u64,
    socket_path: &str,
) -> Result<u64, String> {
    let node_ino_u32 = u32::try_from(node_ino)
        .map_err(|_| "socket node inode does not fit unix_diag".to_string())?;
    let node_dev_u32 = unix_diag_vfs_dev(node_dev);
    // unix_diag's VFS attribute carries the path object's inode and the
    // superblock device (`udiag_vfs_dev`), which together bind the listener to
    // the exact filesystem object the proof names.
    let entries = unix_diag_entries()?;
    let mut matches = Vec::new();
    for entry in entries {
        if entry.socket_type != SOCK_SEQPACKET_TYPE
            || entry.state != UNIX_LISTEN_STATE
            || entry.name.as_deref() != Some(socket_path.as_bytes())
            || entry.vfs_ino != node_ino_u32
            || entry.vfs_dev != node_dev_u32
        {
            continue;
        }
        matches.push(entry.cookie);
    }
    match matches.as_slice() {
        [cookie] => Ok(*cookie),
        [] => Err("no kernel listener matches the proven socket node".to_string()),
        _ => Err("multiple kernel listeners match the proven socket node".to_string()),
    }
}

fn unix_diag_vfs_dev(dev: u64) -> u32 {
    // unix_diag reports huge_encode_dev(s_dev): major in the high bits and
    // minor in the low 20 bits. Decode Linux's dev_t encoding first so this
    // matches both tmpfs and block-backed filesystems.
    let major = ((dev >> 8) & 0xfff) | ((dev >> 32) & 0xffff_f000);
    let minor = (dev & 0xff) | ((dev >> 12) & 0xffff_ff00);
    ((major << 20) | minor) as u32
}

#[derive(Debug)]
struct UnixDiagEntry {
    socket_type: u8,
    state: u8,
    cookie: u64,
    name: Option<Vec<u8>>,
    vfs_ino: u32,
    vfs_dev: u32,
}

fn unix_diag_entries() -> Result<Vec<UnixDiagEntry>, String> {
    // SAFETY: socket with a supported family/type returns a new descriptor.
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
            NETLINK_SOCK_DIAG,
        )
    };
    if fd < 0 {
        return Err(format!("unix diag socket: {}", io::Error::last_os_error()));
    }
    // SAFETY: fd is a fresh descriptor owned here.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut local: libc::sockaddr_nl = unsafe { mem::zeroed() };
    local.nl_family = libc::AF_NETLINK as u16;
    // SAFETY: local is a valid sockaddr_nl for the bound netlink socket.
    let bound = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            &local as *const libc::sockaddr_nl as *const libc::sockaddr,
            mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if bound != 0 {
        return Err(format!("unix diag bind: {}", io::Error::last_os_error()));
    }
    let mut request = Vec::with_capacity(48);
    request.extend_from_slice(&48u32.to_ne_bytes());
    request.extend_from_slice(&UNIX_DIAG_MSG_TYPE.to_ne_bytes());
    request.extend_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
    request.extend_from_slice(&0u32.to_ne_bytes());
    request.extend_from_slice(&0u32.to_ne_bytes());
    request.push(AF_UNIX_FAMILY);
    request.push(0);
    request.extend_from_slice(&[0, 0]);
    request.extend_from_slice(&TCP_LISTEN_STATE.to_ne_bytes());
    request.extend_from_slice(&0u32.to_ne_bytes());
    let show = (1u32 << UNIX_DIAG_NAME) | (1u32 << UNIX_DIAG_VFS);
    request.extend_from_slice(&show.to_ne_bytes());
    request.extend_from_slice(&u64::MAX.to_ne_bytes());
    request.extend_from_slice(&u64::MAX.to_ne_bytes());
    let mut kernel: libc::sockaddr_nl = unsafe { mem::zeroed() };
    kernel.nl_family = libc::AF_NETLINK as u16;
    // SAFETY: kernel is a valid destination sockaddr and request is initialized.
    let sent = unsafe {
        libc::sendto(
            fd.as_raw_fd(),
            request.as_ptr() as *const libc::c_void,
            request.len(),
            0,
            &kernel as *const libc::sockaddr_nl as *const libc::sockaddr,
            mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if sent < 0 || sent as usize != request.len() {
        return Err(format!("unix diag send: {}", io::Error::last_os_error()));
    }
    let mut entries = Vec::new();
    let mut done = false;
    while !done {
        let mut buffer = [0u8; 8192];
        // SAFETY: recv fills the stack buffer.
        let received = unsafe {
            libc::recv(
                fd.as_raw_fd(),
                buffer.as_mut_ptr() as *mut libc::c_void,
                buffer.len(),
                libc::MSG_TRUNC,
            )
        };
        if received < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(format!("unix diag recv: {err}"));
        }
        let received = received as usize;
        if received == 0 {
            return Err("unix diag dump ended without NLMSG_DONE".to_string());
        }
        if received > buffer.len() {
            return Err("unix diag dump message was truncated".to_string());
        }
        entries.extend(parse_unix_diag_messages(&buffer[..received], &mut done)?);
    }
    if !done {
        return Err("unix diag dump is incomplete".to_string());
    }
    Ok(entries)
}

fn parse_unix_diag_messages(buffer: &[u8], done: &mut bool) -> Result<Vec<UnixDiagEntry>, String> {
    let mut entries = Vec::new();
    let mut offset = 0;
    while offset + 16 <= buffer.len() {
        if *done {
            return Err("unix diag message followed NLMSG_DONE".to_string());
        }
        let length = u32::from_ne_bytes(
            buffer[offset..offset + 4]
                .try_into()
                .map_err(|_| "unix diag header".to_string())?,
        ) as usize;
        if length < 16 || offset + length > buffer.len() {
            return Err("unix diag message length is invalid".to_string());
        }
        let message_type = u16::from_ne_bytes(
            buffer[offset + 4..offset + 6]
                .try_into()
                .map_err(|_| "unix diag type".to_string())?,
        );
        let message_flags = u16::from_ne_bytes(
            buffer[offset + 6..offset + 8]
                .try_into()
                .map_err(|_| "unix diag flags".to_string())?,
        );
        if message_flags & NLM_F_DUMP_INTR != 0 {
            return Err("unix diag dump was interrupted and is incomplete".to_string());
        }
        let payload = &buffer[offset + 16..offset + length];
        match message_type {
            NLMSG_DONE => {
                if payload.len() < 4 {
                    return Err("unix diag done message is truncated".to_string());
                }
                let code = i32::from_ne_bytes(
                    payload[0..4]
                        .try_into()
                        .map_err(|_| "unix diag done status".to_string())?,
                );
                if code != 0 {
                    return Err(format!("unix diag dump failed with status {code}"));
                }
                *done = true;
            }
            NLMSG_ERROR => {
                if payload.len() < 4 {
                    return Err("unix diag error message is truncated".to_string());
                }
                let code = i32::from_ne_bytes(
                    payload[0..4]
                        .try_into()
                        .map_err(|_| "unix diag error code".to_string())?,
                );
                if code != 0 {
                    return Err(format!(
                        "unix diag request failed: {}",
                        io::Error::from_raw_os_error(-code)
                    ));
                }
            }
            UNIX_DIAG_MSG_TYPE => {
                if payload.len() < 16 {
                    return Err("unix diag entry is truncated".to_string());
                }
                let socket_type = payload[1];
                let state = payload[2];
                let cookie = u64::from_ne_bytes(
                    payload[8..16]
                        .try_into()
                        .map_err(|_| "unix diag cookie".to_string())?,
                );
                let mut name = None;
                let mut vfs_ino = 0;
                let mut vfs_dev = 0;
                let mut attr_offset = 16;
                while attr_offset + 4 <= payload.len() {
                    let attr_len = u16::from_ne_bytes(
                        payload[attr_offset..attr_offset + 2]
                            .try_into()
                            .map_err(|_| "unix diag attr length".to_string())?,
                    ) as usize;
                    let attr_type = u16::from_ne_bytes(
                        payload[attr_offset + 2..attr_offset + 4]
                            .try_into()
                            .map_err(|_| "unix diag attr type".to_string())?,
                    );
                    if attr_len < 4 || attr_offset + attr_len > payload.len() {
                        return Err("unix diag attribute length is invalid".to_string());
                    }
                    let attr_data = &payload[attr_offset + 4..attr_offset + attr_len];
                    match attr_type {
                        UNIX_DIAG_NAME => {
                            let mut value = attr_data.to_vec();
                            while value.last() == Some(&0) {
                                value.pop();
                            }
                            name = Some(value);
                        }
                        UNIX_DIAG_VFS if attr_data.len() == 8 => {
                            vfs_ino = u32::from_ne_bytes(
                                attr_data[0..4]
                                    .try_into()
                                    .map_err(|_| "unix diag vfs inode".to_string())?,
                            );
                            vfs_dev = u32::from_ne_bytes(
                                attr_data[4..8]
                                    .try_into()
                                    .map_err(|_| "unix diag vfs device".to_string())?,
                            );
                        }
                        _ => {}
                    }
                    attr_offset += (attr_len + 3) & !3;
                }
                entries.push(UnixDiagEntry {
                    socket_type,
                    state,
                    cookie,
                    name,
                    vfs_ino,
                    vfs_dev,
                });
            }
            NLMSG_OVERRUN => {
                return Err("unix diag dump overrun".to_string());
            }
            _ => {}
        }
        offset += (length + 3) & !3;
    }
    if offset != buffer.len() {
        return Err("unix diag dump had trailing bytes".to_string());
    }
    Ok(entries)
}

pub fn publish_listener_proof(
    policy: &DelegateEndpointPolicy,
    invocation_id: &str,
    listener_fd: Option<RawFd>,
) -> Result<ListenerProof, String> {
    publish_listener_proof_with_manager(policy, invocation_id, listener_fd, 1)
}

pub fn publish_listener_proof_with_manager(
    policy: &DelegateEndpointPolicy,
    invocation_id: &str,
    listener_fd: Option<RawFd>,
    manager_pid: u32,
) -> Result<ListenerProof, String> {
    if invocation_id.is_empty() || invocation_id.len() > MAX_STRING_BYTES {
        return Err("socket unit InvocationID is invalid".to_string());
    }
    if policy.socket_path.parent() != Some(policy.runtime_directory.as_path())
        || policy.proof_path.parent() != Some(policy.runtime_directory.as_path())
    {
        return Err(
            "delegate endpoint is not directly hosted by the runtime directory".to_string(),
        );
    }
    let dir_fd = verify_directory(&policy.runtime_directory, &policy.directory)?;
    let socket_name = policy
        .socket_path
        .file_name()
        .ok_or_else(|| "socket path has no file name".to_string())?;
    let proof_name = policy
        .proof_path
        .file_name()
        .ok_or_else(|| "proof path has no file name".to_string())?;
    let node_fd = open_at(
        dir_fd.as_raw_fd(),
        socket_name,
        libc::O_PATH | libc::O_NOFOLLOW,
    )
    .map_err(|err| format!("open socket node {}: {err}", policy.socket_path.display()))?;
    let node_stat = fstat_fd(node_fd.as_raw_fd())?;
    if file_kind(&node_stat) != libc::S_IFSOCK {
        return Err(format!(
            "endpoint {} is not a UNIX socket node",
            policy.socket_path.display()
        ));
    }
    check_owned_mode(&node_stat, &policy.node, "socket node", &policy.socket_path)?;
    let node_dev = node_stat.st_dev;
    let node_ino = node_stat.st_ino;
    let socket_path = policy
        .socket_path
        .to_str()
        .ok_or_else(|| "socket path is not UTF-8".to_string())?;
    let kernel_cookie = listening_socket_cookie(node_dev, node_ino, socket_path)?;
    if let Some(listener_fd) = listener_fd {
        // Only the descriptor the manager bound to this node may publish its
        // proof; kernel state is not trusted to match the just-bound node by
        // name or attributes alone when the manager can still pass the fd.
        if socket_listener_cookie(listener_fd)? != kernel_cookie {
            return Err(
                "delivered listener fd is not the listener bound to the fixed node".to_string(),
            );
        }
    } else {
        // systemd 255 cannot pass the listening fd to ExecStartPost. Prove
        // the manager still holds the exact kernel listener instead of
        // trusting a path-name or mode match.
        manager_holds_listener(manager_pid, kernel_cookie)?;
    }
    let proof = ListenerProof {
        version: PROOF_VERSION,
        boot_id: read_boot_id()?,
        socket_unit: policy.socket_unit.clone(),
        invocation_id: invocation_id.to_string(),
        socket_path: socket_path.to_string(),
        node_dev,
        node_ino,
        socket_cookie: kernel_cookie,
    };
    let bytes = encode_listener_proof(&proof)?;

    match open_at(
        dir_fd.as_raw_fd(),
        proof_name,
        libc::O_PATH | libc::O_NOFOLLOW,
    ) {
        Ok(existing) => {
            let existing_stat = fstat_fd(existing.as_raw_fd())?;
            if file_kind(&existing_stat) != libc::S_IFREG
                || existing_stat.st_uid != policy.proof.uid
                || existing_stat.st_gid != policy.proof.gid
            {
                return Err("existing listener proof is not a known regular file".to_string());
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(format!("existing listener proof: {err}")),
    }
    let temp_name = OsStr::new(".seatloomd-logind.listener.tmp");
    match unlink_at(dir_fd.as_raw_fd(), temp_name) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(format!("stale proof temp file: {err}")),
    }
    let temp_fd = open_at(
        dir_fd.as_raw_fd(),
        temp_name,
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW,
    )
    .map_err(|err| format!("create listener proof temp: {err}"))?;
    let publish_result = (|| -> Result<(), String> {
        // SAFETY: temp_fd is an open regular file created above.
        if unsafe { libc::fchmod(temp_fd.as_raw_fd(), policy.proof.mode as libc::mode_t) } != 0 {
            return Err(format!(
                "listener proof mode: {}",
                io::Error::last_os_error()
            ));
        }
        let stat = fstat_fd(temp_fd.as_raw_fd())?;
        if file_kind(&stat) != libc::S_IFREG
            || stat.st_uid != policy.proof.uid
            || stat.st_gid != policy.proof.gid
            || stat_mode(&stat) != policy.proof.mode
        {
            return Err("listener proof temp file ownership or mode is wrong".to_string());
        }
        let mut written = 0usize;
        while written < bytes.len() {
            // SAFETY: writes into the open temp fd from a valid slice.
            let count = unsafe {
                libc::write(
                    temp_fd.as_raw_fd(),
                    bytes[written..].as_ptr() as *const libc::c_void,
                    bytes.len() - written,
                )
            };
            if count < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(format!("write listener proof: {err}"));
            }
            written += count as usize;
        }
        // SAFETY: fsync on the open temp fd.
        if unsafe { libc::fsync(temp_fd.as_raw_fd()) } != 0 {
            return Err(format!(
                "sync listener proof: {}",
                io::Error::last_os_error()
            ));
        }
        rename_at(dir_fd.as_raw_fd(), temp_name, proof_name)
            .map_err(|err| format!("publish listener proof: {err}"))?;
        // SAFETY: fsync on the opened parent directory.
        if unsafe { libc::fsync(dir_fd.as_raw_fd()) } != 0 {
            return Err(format!("sync directory: {}", io::Error::last_os_error()));
        }
        Ok(())
    })();
    if publish_result.is_err() {
        let _ = unlink_at(dir_fd.as_raw_fd(), temp_name);
    }
    publish_result?;
    Ok(proof)
}

pub fn revoke_listener_proof(policy: &DelegateEndpointPolicy) -> Result<(), String> {
    let dir_fd = verify_directory(&policy.runtime_directory, &policy.directory)?;
    let proof_name = policy
        .proof_path
        .file_name()
        .ok_or_else(|| "proof path has no file name".to_string())?;
    let proof_fd = match open_at(
        dir_fd.as_raw_fd(),
        proof_name,
        libc::O_RDONLY | libc::O_NOFOLLOW,
    ) {
        Ok(fd) => fd,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(format!(
                "open listener proof {}: {err}",
                policy.proof_path.display()
            ))
        }
    };
    let stat = fstat_fd(proof_fd.as_raw_fd())?;
    if file_kind(&stat) != libc::S_IFREG {
        return Err("listener proof is not a known regular file".to_string());
    }
    check_owned_mode(&stat, &policy.proof, "listener proof", &policy.proof_path)?;
    unlink_at(dir_fd.as_raw_fd(), proof_name)
        .map_err(|err| format!("revoke listener proof: {err}"))?;
    // SAFETY: fsync on the opened parent directory.
    if unsafe { libc::fsync(dir_fd.as_raw_fd()) } != 0 {
        return Err(format!("sync directory: {}", io::Error::last_os_error()));
    }
    Ok(())
}

fn manager_holds_listener(manager_pid: u32, expected_cookie: u64) -> Result<(), String> {
    let fd_dir = format!("/proc/{manager_pid}/fd");
    let entries = std::fs::read_dir(&fd_dir)
        .map_err(|err| format!("manager {manager_pid} file descriptors: {err}"))?;
    // SAFETY: pidfd_open only observes the given pid.
    let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, manager_pid as libc::pid_t, 0u32) };
    if pidfd < 0 {
        return Err(format!(
            "manager {manager_pid} pidfd: {}",
            io::Error::last_os_error()
        ));
    }
    // SAFETY: pidfd_open returned a fresh descriptor.
    let pidfd = unsafe { OwnedFd::from_raw_fd(pidfd as RawFd) };
    let mut last_error = None;
    for entry in entries {
        let entry = entry.map_err(|err| format!("manager fd list: {err}"))?;
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if !name.bytes().all(|byte| byte.is_ascii_digit()) {
            continue;
        }
        // SAFETY: pidfd_getfd duplicates one manager descriptor into this
        // process; it never mutates the manager.
        let duplicated = unsafe {
            libc::syscall(
                libc::SYS_pidfd_getfd,
                pidfd.as_raw_fd(),
                name.parse::<libc::c_int>().unwrap_or(-1),
                0u32,
            )
        };
        if duplicated < 0 {
            last_error = Some(io::Error::last_os_error().to_string());
            continue;
        }
        // SAFETY: pidfd_getfd returned a fresh descriptor.
        let duplicate = unsafe { OwnedFd::from_raw_fd(duplicated as RawFd) };
        if socket_listener_cookie(duplicate.as_raw_fd()).ok() == Some(expected_cookie) {
            return Ok(());
        }
    }
    Err(format!(
        "manager {manager_pid} does not hold the just-bound listener{}",
        last_error
            .map(|error| format!(" (fd duplication failed: {error})"))
            .unwrap_or_default()
    ))
}

/// Reclaim the fixed socket node only when the proof names this stop
/// generation and the node is still that exact object. Unknown nodes, lookup
/// failures and replacements leave both node and proof intact.
pub fn reclaim_listener_endpoint(
    policy: &DelegateEndpointPolicy,
    expected_invocation: &str,
) -> Result<(), String> {
    if expected_invocation.is_empty() || expected_invocation.len() > MAX_STRING_BYTES {
        return Err("stop InvocationID is invalid".to_string());
    }
    let dir_fd = verify_directory(&policy.runtime_directory, &policy.directory)?;
    let proof_name = policy
        .proof_path
        .file_name()
        .ok_or_else(|| "proof path has no file name".to_string())?;
    let proof_fd = match open_at(
        dir_fd.as_raw_fd(),
        proof_name,
        libc::O_RDONLY | libc::O_NOFOLLOW,
    ) {
        Ok(fd) => fd,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(format!(
                "open listener proof {}: {err}",
                policy.proof_path.display()
            ))
        }
    };
    let proof_stat = fstat_fd(proof_fd.as_raw_fd())?;
    if file_kind(&proof_stat) != libc::S_IFREG {
        return Err("listener proof is not a known regular file".to_string());
    }
    check_owned_mode(
        &proof_stat,
        &policy.proof,
        "listener proof",
        &policy.proof_path,
    )?;
    let mut proof_file = std::fs::File::from(proof_fd);
    let mut bytes = Vec::new();
    proof_file
        .by_ref()
        .take((PROOF_MAX_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|err| format!("read listener proof: {err}"))?;
    let proof = parse_listener_proof(&bytes)?;
    let socket_path = policy
        .socket_path
        .to_str()
        .ok_or_else(|| "socket path is not UTF-8".to_string())?;
    if proof.socket_unit != policy.socket_unit
        || proof.socket_path != socket_path
        || proof.invocation_id != expected_invocation
        || proof.boot_id != read_boot_id()?
    {
        return Err(
            "listener proof does not match this stop generation; preserving node and proof"
                .to_string(),
        );
    }
    match listening_socket_cookie(proof.node_dev, proof.node_ino, socket_path) {
        Ok(cookie) if cookie == proof.socket_cookie => {}
        Ok(_) => {
            return Err(
                "current listener cookie does not match the proof; preserving node and proof"
                    .to_string(),
            )
        }
        Err(reason) if reason == "no kernel listener matches the proven socket node" => {}
        Err(reason) => {
            return Err(format!(
                "listener lookup failed; preserving node and proof: {reason}"
            ))
        }
    }
    let socket_name = policy
        .socket_path
        .file_name()
        .ok_or_else(|| "socket path has no file name".to_string())?;
    let quarantine = OsStr::new(".seatloomd-logind.reclaim.tmp");
    match open_at(
        dir_fd.as_raw_fd(),
        quarantine,
        libc::O_PATH | libc::O_NOFOLLOW,
    ) {
        Ok(_) => {
            return Err("reclaim quarantine already exists; preserving node and proof".to_string())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(format!(
                "check reclaim quarantine: {err}; preserving node and proof"
            ))
        }
    }
    rename_noreplace_at(dir_fd.as_raw_fd(), socket_name, quarantine)
        .map_err(|err| format!("quarantine listener node: {err}; preserving proof"))?;
    let quarantine_fd = match open_at(
        dir_fd.as_raw_fd(),
        quarantine,
        libc::O_PATH | libc::O_NOFOLLOW,
    ) {
        Ok(fd) => fd,
        Err(err) => {
            let _ = rename_noreplace_at(dir_fd.as_raw_fd(), quarantine, socket_name);
            return Err(format!("open quarantined listener node: {err}"));
        }
    };
    let stat = fstat_fd(quarantine_fd.as_raw_fd())?;
    if file_kind(&stat) != libc::S_IFSOCK
        || stat.st_dev != proof.node_dev
        || stat.st_ino != proof.node_ino
    {
        // Never overwrite a later object at the fixed name: restore only when
        // the name is still free; otherwise leave the unknown object quarantined.
        let _ = rename_noreplace_at(dir_fd.as_raw_fd(), quarantine, socket_name);
        return Err(
            "socket node changed during reclaim; restored replacement and preserved proof"
                .to_string(),
        );
    }
    unlink_at(dir_fd.as_raw_fd(), quarantine)
        .map_err(|err| format!("reclaim listener node: {err}"))?;
    // SAFETY: fsync on the opened parent directory.
    if unsafe { libc::fsync(dir_fd.as_raw_fd()) } != 0 {
        return Err(format!("sync directory: {}", io::Error::last_os_error()));
    }
    // Move the proof name to a private quarantine first so a concurrent proof
    // replacement at the fixed name is never unlinked. Only the exact opened
    // proof object may be removed.
    let proof_quarantine = OsStr::new(".seatloomd-logind.proof.reclaim.tmp");
    rename_noreplace_at(dir_fd.as_raw_fd(), proof_name, proof_quarantine)
        .map_err(|err| format!("quarantine listener proof: {err}; preserving proof"))?;
    let proof_quarantine_fd = match open_at(
        dir_fd.as_raw_fd(),
        proof_quarantine,
        libc::O_RDONLY | libc::O_NOFOLLOW,
    ) {
        Ok(fd) => fd,
        Err(err) => {
            let _ = rename_noreplace_at(dir_fd.as_raw_fd(), proof_quarantine, proof_name);
            return Err(format!("open quarantined listener proof: {err}"));
        }
    };
    let proof_quarantine_stat = fstat_fd(proof_quarantine_fd.as_raw_fd())?;
    if file_kind(&proof_quarantine_stat) != libc::S_IFREG
        || proof_quarantine_stat.st_dev != proof_stat.st_dev
        || proof_quarantine_stat.st_ino != proof_stat.st_ino
    {
        let _ = rename_noreplace_at(dir_fd.as_raw_fd(), proof_quarantine, proof_name);
        return Err(
            "listener proof changed during reclaim; restored replacement and preserved proof"
                .to_string(),
        );
    }
    unlink_at(dir_fd.as_raw_fd(), proof_quarantine)
        .map_err(|err| format!("revoke listener proof: {err}"))?;
    // SAFETY: fsync on the opened parent directory.
    if unsafe { libc::fsync(dir_fd.as_raw_fd()) } != 0 {
        return Err(format!("sync directory: {}", io::Error::last_os_error()));
    }
    Ok(())
}

pub fn systemd_listen_fd_named(expected_name: &str) -> Result<OwnedFd, String> {
    let listen_pid = std::env::var("LISTEN_PID").unwrap_or_default();
    if listen_pid != std::process::id().to_string() {
        return Err("LISTEN_PID does not name this process".to_string());
    }
    let listen_fds = std::env::var("LISTEN_FDS").unwrap_or_default();
    if listen_fds != "1" {
        return Err("expected exactly one manager-provided listener".to_string());
    }
    let names = std::env::var("LISTEN_FDNAMES").unwrap_or_default();
    if names != expected_name {
        return Err(format!(
            "manager-provided listener name {names:?} is not {expected_name:?}"
        ));
    }
    // SAFETY: fd 3 is the manager-provided descriptor in this process.
    let fd = unsafe { OwnedFd::from_raw_fd(3) };
    socket_listener_cookie(fd.as_raw_fd())?;
    Ok(fd)
}

#[cfg(test)]
mod tests {
    use super::{
        parse_unix_diag_messages, unix_diag_vfs_dev, NLMSG_DONE, NLMSG_ERROR, NLMSG_OVERRUN,
        UNIX_DIAG_MSG_TYPE,
    };

    fn netlink_message(message_type: u16, flags: u16, payload: &[u8]) -> Vec<u8> {
        let length = 16 + payload.len();
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&(length as u32).to_ne_bytes());
        bytes.extend_from_slice(&message_type.to_ne_bytes());
        bytes.extend_from_slice(&flags.to_ne_bytes());
        bytes.extend_from_slice(&0u32.to_ne_bytes());
        bytes.extend_from_slice(&0u32.to_ne_bytes());
        bytes.extend_from_slice(payload);
        while bytes.len() % 4 != 0 {
            bytes.push(0);
        }
        bytes
    }

    fn diag_entry_payload() -> Vec<u8> {
        let mut payload = vec![0u8; 16];
        payload[1] = 5;
        payload[2] = 10;
        payload[8..16].copy_from_slice(&0x1122_3344_5566_7788u64.to_ne_bytes());
        payload
    }

    #[test]
    fn unix_diag_encodes_superblock_device_as_huge_dev() {
        assert_eq!(unix_diag_vfs_dev(0xfe02), 0x0fe0_0002);
        assert_eq!(unix_diag_vfs_dev(46), 46);
    }

    #[test]
    fn unix_diag_parser_requires_terminal_status_and_rejects_incomplete_dumps() {
        let entry = netlink_message(UNIX_DIAG_MSG_TYPE, 0, &diag_entry_payload());
        let done = netlink_message(NLMSG_DONE, 0, &0i32.to_ne_bytes());

        let mut complete = Vec::new();
        complete.extend_from_slice(&entry);
        complete.extend_from_slice(&done);
        let mut finished = false;
        let entries = parse_unix_diag_messages(&complete, &mut finished).expect("complete dump");
        assert!(finished);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].socket_type, 5);
        assert_eq!(entries[0].state, 10);
        assert_eq!(entries[0].cookie >> 32, 0x1122_3344);
        assert_eq!(entries[0].cookie & u64::from(u32::MAX), 0x5566_7788);

        let mut unfinished = false;
        parse_unix_diag_messages(&entry, &mut unfinished).expect("entry before done");
        assert!(!unfinished, "a dump without NLMSG_DONE is not terminal");

        let mut state = false;
        let truncated_done = netlink_message(NLMSG_DONE, 0, &[]);
        let error = parse_unix_diag_messages(&truncated_done, &mut state)
            .expect_err("truncated NLMSG_DONE must not prove completion");
        assert!(error.contains("truncated"), "unexpected error: {error}");

        let mut state = false;
        let failed_done = netlink_message(NLMSG_DONE, 0, &(-5i32).to_ne_bytes());
        assert!(parse_unix_diag_messages(&failed_done, &mut state).is_err());

        let mut state = false;
        let interrupted = netlink_message(NLMSG_DONE, super::NLM_F_DUMP_INTR, &0i32.to_ne_bytes());
        let error = parse_unix_diag_messages(&interrupted, &mut state)
            .expect_err("interrupted dump must fail");
        assert!(error.contains("interrupted"), "unexpected error: {error}");

        let mut state = false;
        let overrun = netlink_message(NLMSG_OVERRUN, 0, &[]);
        assert!(parse_unix_diag_messages(&overrun, &mut state).is_err());

        let mut state = false;
        let after_done = [done.as_slice(), entry.as_slice()].concat();
        let error = parse_unix_diag_messages(&after_done, &mut state)
            .expect_err("messages after NLMSG_DONE are invalid");
        assert!(
            error.contains("followed NLMSG_DONE"),
            "unexpected error: {error}"
        );

        let mut state = false;
        let mut error_message = vec![0u8; 4];
        error_message.copy_from_slice(&(-22i32).to_ne_bytes());
        let netlink_error = netlink_message(NLMSG_ERROR, 0, &error_message);
        assert!(parse_unix_diag_messages(&netlink_error, &mut state).is_err());

        let mut state = false;
        let mut invalid = entry.clone();
        invalid[0] = 4;
        assert!(parse_unix_diag_messages(&invalid, &mut state).is_err());

        let mut state = false;
        let trailing = [done.as_slice(), &[1, 2, 3][..]].concat();
        assert!(parse_unix_diag_messages(&trailing, &mut state).is_err());
    }
}
