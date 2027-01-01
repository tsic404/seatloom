//! Real protocol primitives used by the managed-domain host: restricted
//! Xauthority records, X11 connection setup probing, and the minimal Wayland
//! core display/compositor/surface path needed to prove a live endpoint.

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

use nix::sys::socket::{getsockopt, sockopt};

use crate::endpoint::Protocol;
use crate::generation::{EndpointRef, LaunchId};
use crate::host::ProcessIdentity;
use crate::host::{restricted_xauthority_path, HostScope};
use crate::launch::{ConfirmedLaunchAccess, HostAppAccess};
use seatloom_protocol::pixel_content_digest;

pub const XAUTH_COOKIE_NAME: &str = "MIT-MAGIC-COOKIE-1";
const XAUTH_FAMILY_LOCAL: u16 = 256;
const WL_DISPLAY: u32 = 1;
const WL_COMPOSITOR: &str = "wl_compositor";
const WL_COMPOSITOR_VERSION: u32 = 4;
const WL_SHM: &str = "wl_shm";
const WL_SHM_VERSION: u32 = 1;
const WL_XDG_WM_BASE: &str = "xdg_wm_base";
const WL_XDG_WM_BASE_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ObjectKind {
    Display,
    Registry,
    Compositor,
    Surface,
    Region,
    Callback,
    Shm,
    ShmPool,
    Buffer,
    XdgWmBase,
    XdgSurface,
    XdgToplevel,
    XdgPopup,
    XdgPositioner,
}

/// Window observation produced by a real confirmed Wayland peer committing an
/// attached buffer. The empty self-probe commit never produces one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaylandWindowObservation {
    pub launch_id: LaunchId,
    pub endpoint: EndpointRef,
    pub owner: ProcessIdentity,
    pub window: u64,
    pub view: u64,
    pub revision: u64,
    pub width: u32,
    pub height: u32,
    pub content_revision: u64,
    /// Digest of the pixels the application committed, so the presented
    /// frame can only bind to the content this commit actually supplied.
    pub content_digest: u64,
}

/// A confirmed Wayland window that is no longer present on its endpoint. The
/// host uses this to retire the corresponding domain window when the client
/// destroys its surface/role or closes its connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaylandWindowRemoval {
    pub launch_id: LaunchId,
    pub endpoint: EndpointRef,
    pub owner: ProcessIdentity,
    pub window: u64,
}

/// One validated `wl_buffer` created from a real `wl_shm` pool. The buffer
/// keeps its own reference to the pool's descriptor, so destroying the pool
/// object does not release the backing memory while the buffer still exists.
#[derive(Debug)]
struct BufferObject {
    width: u32,
    height: u32,
    /// Offset of the buffer inside the pool backing.
    offset: u64,
    /// Row stride in bytes.
    stride: u64,
    /// End offset of the buffer inside the pool backing, checked against the
    /// descriptor size again when the buffer is committed.
    end: u64,
    backing: std::sync::Arc<std::os::fd::OwnedFd>,
}

/// A received `wl_shm` pool with the kernel descriptor backing it, the
/// declared size, and the actual descriptor size.
#[derive(Debug)]
struct ShmPool {
    size: u64,
    backing_size: u64,
    fd: std::sync::Arc<std::os::fd::OwnedFd>,
}

/// Convert a Wayland `wl_shm` format code to the RGBA byte width per pixel
/// the buffer range validation needs.
fn shm_format_bpp(format: u32) -> Option<u64> {
    match format {
        0 | 1 => Some(4),
        _ => None,
    }
}

/// Size of a usable `wl_shm` pool descriptor. The retained descriptor must be
/// exactly a regular file, cover the declared size, and actually be readable
/// and mappable by the compositor: file type and length alone admit
/// write-only or `O_PATH` descriptors that cannot back a product.
fn shm_backing_size(fd: &std::os::fd::OwnedFd) -> Option<u64> {
    use std::os::fd::AsRawFd;

    let raw = fd.as_raw_fd();
    let stat = nix::sys::stat::fstat(raw).ok()?;
    if (stat.st_mode & nix::libc::S_IFMT) != nix::libc::S_IFREG {
        return None;
    }
    if stat.st_size < 0 {
        return None;
    }
    let size = stat.st_size as u64;
    let flags = nix::fcntl::fcntl(raw, nix::fcntl::FcntlArg::F_GETFL).ok()?;
    if (flags & nix::libc::O_ACCMODE) == nix::libc::O_WRONLY {
        return None;
    }
    if size > 0 {
        let mut byte = 0u8;
        let read = unsafe { nix::libc::pread(raw, (&mut byte as *mut u8).cast(), 1, 0) };
        if read != 1 {
            return None;
        }
    }
    let probe_len = size.clamp(1, 4096) as usize;
    let mapping = unsafe {
        nix::libc::mmap(
            std::ptr::null_mut(),
            probe_len,
            nix::libc::PROT_READ,
            nix::libc::MAP_SHARED,
            raw,
            0,
        )
    };
    if mapping == nix::libc::MAP_FAILED {
        return None;
    }
    unsafe {
        nix::libc::munmap(mapping, probe_len);
    }
    Some(size)
}

/// Parse the display number from `:N` or `:N.S`.
pub fn parse_display_number(display: &str) -> io::Result<u32> {
    let Some(rest) = display.strip_prefix(':') else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "X11 DISPLAY must be a local `:N` display",
        ));
    };
    let number = rest.split('.').next().unwrap_or(rest);
    if number.is_empty() || !number.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "X11 DISPLAY must contain a numeric display",
        ));
    }
    let value: u32 = number.parse().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "X11 display number is too large",
        )
    })?;
    if value > u32::from(u16::MAX) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "X11 display number is out of range",
        ));
    }
    Ok(value)
}

/// Socket path Xlib resolves for a local `DISPLAY=:N`.
pub fn x11_socket_path(socket_dir: &Path, display_number: u32) -> PathBuf {
    socket_dir.join(format!("X{display_number}"))
}

fn local_hostname() -> String {
    fs::read_to_string("/etc/hostname")
        .ok()
        .map(|name| name.trim().to_string())
        .filter(|name| !name.is_empty())
        .or_else(|| std::env::var("HOSTNAME").ok())
        .unwrap_or_else(|| "localhost".to_string())
}

fn push_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn push_xauth_bytes(out: &mut Vec<u8>, value: &[u8]) {
    push_u16(out, value.len() as u16);
    out.extend_from_slice(value);
}

/// Encode one MIT-MAGIC-COOKIE-1 record in the Xauthority file format.
pub fn encode_xauthority_entry(display_number: u32, cookie: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    push_u16(&mut out, XAUTH_FAMILY_LOCAL);
    push_xauth_bytes(&mut out, local_hostname().as_bytes());
    push_xauth_bytes(&mut out, display_number.to_string().as_bytes());
    push_xauth_bytes(&mut out, XAUTH_COOKIE_NAME.as_bytes());
    push_xauth_bytes(&mut out, cookie);
    out
}

fn take_u16(data: &[u8], offset: &mut usize) -> Option<u16> {
    let bytes = data.get(*offset..offset.checked_add(2)?)?;
    *offset += 2;
    Some(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn take_bytes<'a>(data: &'a [u8], offset: &mut usize) -> Option<&'a [u8]> {
    let length = usize::from(take_u16(data, offset)?);
    let bytes = data.get(*offset..offset.checked_add(length)?)?;
    *offset += length;
    Some(bytes)
}

/// Read the cookie matching one display from an Xauthority file.
pub fn read_xauthority_cookie(path: &Path, display_number: u32) -> io::Result<Vec<u8>> {
    let data = fs::read(path)?;
    let display = display_number.to_string();
    let mut offset = 0;
    while offset < data.len() {
        let family = take_u16(&data, &mut offset);
        let address = take_bytes(&data, &mut offset);
        let number = take_bytes(&data, &mut offset);
        let name = take_bytes(&data, &mut offset);
        let cookie = take_bytes(&data, &mut offset);
        let (Some(family), Some(_), Some(number), Some(name), Some(cookie)) =
            (family, address, number, name, cookie)
        else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated Xauthority record",
            ));
        };
        if (family == XAUTH_FAMILY_LOCAL || family == u16::MAX)
            && number == display.as_bytes()
            && name == XAUTH_COOKIE_NAME.as_bytes()
            && !cookie.is_empty()
        {
            return Ok(cookie.to_vec());
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "no matching Xauthority cookie",
    ))
}

fn ensure_private_dir(path: &Path, uid: u32) -> io::Result<()> {
    let base = PathBuf::from(format!("/run/user/{uid}"));
    if !path.starts_with(&base) || !base.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "login runtime root is not available for this UID",
        ));
    }
    fs::create_dir_all(path)?;
    let mut current = path.to_path_buf();
    loop {
        let metadata = fs::symlink_metadata(&current)?;
        if !metadata.file_type().is_dir() || metadata.uid() != uid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "login runtime directory is not owned by the login UID",
            ));
        }
        if metadata.mode() & 0o077 != 0 {
            fs::set_permissions(&current, fs::Permissions::from_mode(0o700))?;
        }
        let metadata = fs::symlink_metadata(&current)?;
        if metadata.mode() & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "login runtime directory is not private to the login UID",
            ));
        }
        if current == base {
            break;
        }
        current = current
            .parent()
            .map(Path::to_path_buf)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid runtime path"))?;
    }
    Ok(())
}

/// Create the published Xauthority file with owner-only permissions and prove
/// that it belongs to this login's restricted runtime path.
pub fn prepare_restricted_xauthority(
    scope: &HostScope,
    display_number: u32,
    cookie: &[u8],
) -> io::Result<String> {
    if cookie.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "X11 cookie must not be empty",
        ));
    }
    let current_uid = fs::metadata("/proc/self")?.uid();
    if current_uid != scope.uid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "host UID does not match the login scope",
        ));
    }
    let path = PathBuf::from(restricted_xauthority_path(scope));
    let parent = path.parent().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "xauthority path has no parent")
    })?;
    ensure_private_dir(parent, scope.uid)?;
    if let Ok(metadata) = fs::symlink_metadata(&path) {
        if !metadata.file_type().is_file() || metadata.uid() != scope.uid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "existing xauthority path is not owned by the login UID",
            ));
        }
    }
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&path)?;
    file.write_all(&encode_xauthority_entry(display_number, cookie))?;
    file.sync_all()?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    let metadata = fs::symlink_metadata(&path)?;
    if !metadata.file_type().is_file()
        || metadata.uid() != scope.uid
        || metadata.mode() & 0o777 != 0o600
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "xauthority permissions were not restricted",
        ));
    }
    Ok(restricted_xauthority_path(scope))
}

/// Encode an X11 connection setup request carrying MIT-MAGIC-COOKIE-1.
pub fn x11_setup_request(cookie: &[u8]) -> Vec<u8> {
    let name = XAUTH_COOKIE_NAME.as_bytes();
    let padded_name = (name.len() + 3) & !3;
    let padded_cookie = (cookie.len() + 3) & !3;
    let mut out = Vec::with_capacity(12 + padded_name + padded_cookie);
    out.push(b'l');
    out.push(0);
    out.extend_from_slice(&11u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&(cookie.len() as u16).to_le_bytes());
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(name);
    out.resize(out.len() + (padded_name - name.len()), 0);
    out.extend_from_slice(cookie);
    out.resize(out.len() + (padded_cookie - cookie.len()), 0);
    out
}

/// Decoded X11 connection setup reply. The embedded server only answers with
/// success or a status-0 failure carrying a human-readable reason; an
/// `Authenticate` (status 2) or unknown status is a protocol error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum X11SetupReply {
    Success { resource_id_base: u32 },
    Failed { reason: String },
}

pub fn read_x11_setup_reply(stream: &mut UnixStream) -> io::Result<X11SetupReply> {
    let mut header = [0u8; 8];
    stream.read_exact(&mut header)?;
    let status = header[0];
    let reason_len = usize::from(header[1]);
    let extra_len = usize::from(u16::from_le_bytes([header[6], header[7]])) * 4;
    let total = extra_len;
    if status != 1 && reason_len > total {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "X11 setup failure reason exceeds additional data",
        ));
    }
    if total > 1_048_576 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "X11 setup reply is too large",
        ));
    }
    let mut body = vec![0u8; total];
    stream.read_exact(&mut body)?;
    match status {
        1 => {
            if body.len() < 12 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "X11 setup success reply is too short",
                ));
            }
            Ok(X11SetupReply::Success {
                resource_id_base: u32::from_le_bytes([body[4], body[5], body[6], body[7]]),
            })
        }
        0 => {
            if reason_len == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "X11 setup failure carries no reason",
                ));
            }
            let reason =
                String::from_utf8_lossy(body.get(..reason_len).unwrap_or_default()).into_owned();
            if reason.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "X11 setup failure carries an empty reason",
                ));
            }
            Ok(X11SetupReply::Failed { reason })
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected X11 setup status {other}"),
        )),
    }
}

/// Encode X11 `QueryExtension` for one extension name.
pub fn x11_query_extension_request(name: &str) -> Vec<u8> {
    let bytes = name.as_bytes();
    let padded = (bytes.len() + 3) & !3;
    let mut out = Vec::with_capacity(8 + padded);
    out.push(98);
    out.push(0);
    out.extend_from_slice(&((2 + padded / 4) as u16).to_le_bytes());
    out.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(bytes);
    out.resize(out.len() + (padded - bytes.len()), 0);
    out
}

/// Read a `QueryExtension` reply and return whether the extension is present.
pub fn read_x11_query_extension_reply(stream: &mut UnixStream) -> io::Result<bool> {
    let mut reply = [0u8; 32];
    stream.read_exact(&mut reply)?;
    if reply[0] != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected X11 QueryExtension reply",
        ));
    }
    Ok(reply[8] != 0)
}

#[derive(Debug, Default)]
struct SurfaceState {
    callbacks: Vec<u32>,
    pending_buffer: Option<u32>,
    committed: bool,
    /// Stable host window/view reference allocated the first time this
    /// confirmed surface commits a validated buffer, with the current content
    /// revision of that window.
    window: Option<(u64, u64)>,
    revision: u64,
    content_revision: u64,
    /// Toplevel role attached through `xdg_wm_base`, with the current
    /// configure serial and the serial the client has acknowledged.
    toplevel: bool,
    activated: bool,
    configure_serial: Option<u32>,
    acked_configure: Option<u32>,
}

#[derive(Debug)]
struct WaylandClient {
    stream: UnixStream,
    input: Vec<u8>,
    output: Vec<u8>,
    received_fds: Vec<std::os::fd::OwnedFd>,
    objects: HashMap<u32, ObjectKind>,
    surfaces: HashMap<u32, SurfaceState>,
    pools: HashMap<u32, ShmPool>,
    buffers: HashMap<u32, BufferObject>,
    xdg_surfaces: HashMap<u32, u32>,
    toplevel_of: HashMap<u32, u32>,
    probe: bool,
    launch: Option<ConfirmedLaunchAccess>,
}

impl WaylandClient {
    fn new(stream: UnixStream, probe: bool, launch: Option<ConfirmedLaunchAccess>) -> Self {
        let mut objects = HashMap::new();
        objects.insert(WL_DISPLAY, ObjectKind::Display);
        WaylandClient {
            stream,
            input: Vec::new(),
            output: Vec::new(),
            received_fds: Vec::new(),
            objects,
            surfaces: HashMap::new(),
            pools: HashMap::new(),
            buffers: HashMap::new(),
            xdg_surfaces: HashMap::new(),
            toplevel_of: HashMap::new(),
            probe,
            launch,
        }
    }

    fn send(&mut self, object: u32, opcode: u32, payload: &[u8]) {
        let size = (8 + payload.len()) as u32;
        self.output.extend_from_slice(&object.to_ne_bytes());
        self.output
            .extend_from_slice(&((size << 16) | opcode).to_ne_bytes());
        self.output.extend_from_slice(payload);
    }

    fn send_error(&mut self, object: u32, code: u32, message: &str) {
        let mut payload = Vec::new();
        payload.extend_from_slice(&object.to_ne_bytes());
        payload.extend_from_slice(&code.to_ne_bytes());
        payload.extend_from_slice(&wl_string(message));
        self.send(WL_DISPLAY, 0, &payload);
    }

    fn flush(&mut self) -> bool {
        let mut written = 0;
        while written < self.output.len() {
            match self.stream.write(&self.output[written..]) {
                Ok(0) => return false,
                Ok(count) => written += count,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return false,
            }
        }
        self.output.drain(..written);
        true
    }

    fn xdg_surface_of(&self, wl_surface: u32) -> Option<u32> {
        self.xdg_surfaces
            .iter()
            .find_map(|(xdg_surface, surface)| (*surface == wl_surface).then_some(*xdg_surface))
    }

    fn send_focus_configure(
        &mut self,
        xdg_surface: u32,
        toplevel: Option<u32>,
        serial: u32,
        activated: bool,
    ) {
        let mut surface_configure = Vec::new();
        surface_configure.extend_from_slice(&serial.to_ne_bytes());
        surface_configure.extend_from_slice(&0i32.to_ne_bytes());
        surface_configure.extend_from_slice(&0i32.to_ne_bytes());
        surface_configure.extend_from_slice(&0u32.to_ne_bytes());
        self.send(xdg_surface, 0, &surface_configure);
        if let Some(toplevel) = toplevel {
            let mut configure = Vec::new();
            configure.extend_from_slice(&0i32.to_ne_bytes());
            configure.extend_from_slice(&0i32.to_ne_bytes());
            if activated {
                configure.extend_from_slice(&1u32.to_ne_bytes());
                configure.extend_from_slice(&4u32.to_ne_bytes());
            } else {
                configure.extend_from_slice(&0u32.to_ne_bytes());
            }
            self.send(toplevel, 0, &configure);
        }
    }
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
    let bytes = payload.get(offset..offset.checked_add(4)?)?;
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
    let padded_end = offset + ((4 + length + 3) & !3);
    Some((value, padded_end))
}

fn process_start_time(pid: u32) -> Option<u64> {
    let text = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let close = text.rfind(')')?;
    let fields: Vec<&str> = text[close + 1..].split_whitespace().collect();
    fields.get(19)?.parse().ok()
}

/// Whether a recorded kernel identity still names the same live process.
pub fn process_identity_current(identity: &ProcessIdentity) -> bool {
    identity.pid != 0 && process_start_time(identity.pid) == Some(identity.start_time)
}

/// Kernel peer identity of a real protocol connection, including the process
/// start time that distinguishes a reused PID.
pub fn peer_process(stream: &UnixStream) -> Option<ProcessIdentity> {
    let credentials = getsockopt(stream, sockopt::PeerCredentials).ok()?;
    let pid = credentials.pid() as u32;
    if pid == 0 {
        return None;
    }
    Some(ProcessIdentity {
        pid,
        start_time: process_start_time(pid)?,
        uid: credentials.uid(),
        supervised_instance: 0,
    })
}

/// Match a real protocol peer against the supervisor-confirmed launch that
/// allows this endpoint generation. UID alone is never sufficient.
pub fn match_confirmed_launch<'a>(
    access: &'a HostAppAccess,
    endpoint: EndpointRef,
    protocol: Protocol,
    stream: &UnixStream,
) -> Option<&'a ConfirmedLaunchAccess> {
    if !access
        .endpoints
        .iter()
        .any(|candidate| candidate.endpoint == endpoint && candidate.protocol == protocol)
    {
        return None;
    }
    let peer = peer_process(stream)?;
    let mut matches = access.launches.iter().filter(|launch| {
        launch.process.pid == peer.pid
            && launch.process.start_time == peer.start_time
            && launch.process.uid == peer.uid
            && launch.endpoints.contains(&endpoint)
    });
    let launch = matches.next()?;
    if matches.next().is_some() {
        return None;
    }
    Some(launch)
}

/// Minimal in-domain Wayland display that handles registry discovery,
/// compositor bind, surface creation/frame callbacks and commit. It keeps
/// accepted connections alive until closed and closes them on revocation.
#[derive(Debug)]
pub struct WaylandEndpoint {
    clients: Vec<WaylandClient>,
    next_serial: u32,
    probe_commit_seen: bool,
    app_commit_ready: bool,
    protocol_messages: u64,
    endpoint: EndpointRef,
    probe_process: Option<ProcessIdentity>,
    window_facts: Vec<WaylandWindowObservation>,
    window_removals: Vec<WaylandWindowRemoval>,
    focused_window: Option<u64>,
    next_view: u64,
}

impl Default for WaylandEndpoint {
    fn default() -> Self {
        WaylandEndpoint {
            clients: Vec::new(),
            next_serial: 0,
            probe_commit_seen: false,
            app_commit_ready: false,
            protocol_messages: 0,
            endpoint: EndpointRef::random(),
            probe_process: None,
            window_facts: Vec::new(),
            window_removals: Vec::new(),
            focused_window: None,
            next_view: 0,
        }
    }
}

impl WaylandEndpoint {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_endpoint_ref(&mut self, endpoint: EndpointRef) {
        self.endpoint = endpoint;
    }

    /// Allow exactly one self-probe connection from the host process. The
    /// probe proves protocol handling; it is never an application peer and
    /// never produces app evidence.
    pub fn begin_probe(&mut self) -> io::Result<()> {
        let pid = std::process::id();
        let uid = fs::metadata("/proc/self")?.uid();
        self.probe_process = Some(ProcessIdentity {
            pid,
            start_time: process_start_time(pid)
                .ok_or_else(|| io::Error::other("missing self start time"))?,
            uid,
            supervised_instance: 0,
        });
        Ok(())
    }

    pub fn end_probe(&mut self) {
        self.probe_process = None;
    }

    /// Legacy probe-only accept: only the host process that began the probe.
    /// Any other same-UID peer is closed. Application peers enter through
    /// `admit_apps`, which checks the confirmed launch identity.
    pub fn accept_all(&mut self, listener: &UnixListener, expected_uid: u32) -> io::Result<usize> {
        let mut accepted = 0;
        loop {
            match listener.accept() {
                Ok((stream, _)) => {
                    let allowed = self.probe_process.as_ref().is_some_and(|probe| {
                        peer_process(&stream).is_some_and(|peer| {
                            peer.pid == probe.pid
                                && peer.start_time == probe.start_time
                                && peer.uid == probe.uid
                                && peer.uid == expected_uid
                        })
                    });
                    if !allowed {
                        let _ = stream.shutdown(std::net::Shutdown::Both);
                        continue;
                    }
                    stream.set_nonblocking(true)?;
                    self.clients.push(WaylandClient::new(stream, true, None));
                    accepted += 1;
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(accepted),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        }
    }

    /// Admit real application peers only when the kernel peer instance is the
    /// supervisor-confirmed launch for this endpoint generation.
    pub fn admit_apps(
        &mut self,
        listener: &UnixListener,
        access: &HostAppAccess,
    ) -> io::Result<usize> {
        let mut accepted = 0;
        loop {
            match listener.accept() {
                Ok((stream, _)) => {
                    let matched =
                        match_confirmed_launch(access, self.endpoint, Protocol::Wayland, &stream)
                            .cloned();
                    let Some(launch) = matched else {
                        let _ = stream.shutdown(std::net::Shutdown::Both);
                        continue;
                    };
                    stream.set_nonblocking(true)?;
                    self.clients
                        .push(WaylandClient::new(stream, false, Some(launch)));
                    accepted += 1;
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(accepted),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        }
    }

    pub fn service(&mut self) -> io::Result<usize> {
        let before = self.protocol_messages;
        let mut index = 0;
        while index < self.clients.len() {
            let keep = self.service_client(index)?;
            if keep {
                index += 1;
            } else {
                self.retire_client_windows(index);
                self.clients.remove(index);
            }
        }
        Ok((self.protocol_messages - before) as usize)
    }

    /// Number of protocol messages handled by the endpoint.
    pub fn protocol_messages(&self) -> u64 {
        self.protocol_messages
    }

    /// A real confirmed application peer attached a buffer and committed it.
    /// The empty self-probe commit never sets this.
    pub fn app_commit_ready(&self) -> bool {
        self.app_commit_ready
    }

    pub fn probe_commit_seen(&self) -> bool {
        self.probe_commit_seen
    }

    pub fn take_window_facts(&mut self) -> Vec<WaylandWindowObservation> {
        std::mem::take(&mut self.window_facts)
    }

    pub fn take_window_removals(&mut self) -> Vec<WaylandWindowRemoval> {
        std::mem::take(&mut self.window_removals)
    }

    pub fn active_connections(&self) -> usize {
        self.clients.len()
    }

    pub fn close_all(&mut self) {
        self.clients.clear();
        self.focused_window = None;
    }

    pub fn focused_window(&self) -> Option<u64> {
        self.focused_window
    }

    /// Terminal confirmation for the currently dispatched Wayland focus:
    /// every window surface matches the requested activation and has
    /// acknowledged its latest configure serial, and the target exists.
    pub fn focus_confirmed(&self, focused: Option<u64>) -> bool {
        if self.focused_window != focused {
            return false;
        }
        let mut saw_target = focused.is_none();
        for client in &self.clients {
            for state in client.surfaces.values() {
                if !state.toplevel {
                    continue;
                }
                let Some((window, _)) = state.window else {
                    continue;
                };
                let activated = focused == Some(window);
                if activated {
                    saw_target = true;
                }
                if state.activated != activated
                    || state.configure_serial.is_none()
                    || state.acked_configure != state.configure_serial
                {
                    return false;
                }
            }
        }
        saw_target
    }

    pub fn apply_focus(&mut self, focused: Option<u64>) -> usize {
        if self.focused_window == focused {
            return 0;
        }
        let mut pending = Vec::new();
        for (index, client) in self.clients.iter().enumerate() {
            for (surface, state) in &client.surfaces {
                let Some((window, _)) = state.window else {
                    continue;
                };
                let activated = focused == Some(window);
                if state.activated == activated {
                    continue;
                }
                let Some(xdg_surface) = client.xdg_surface_of(*surface) else {
                    continue;
                };
                let toplevel = client.toplevel_of.get(&xdg_surface).copied();
                pending.push((index, *surface, xdg_surface, toplevel, activated));
            }
        }
        for (index, surface, xdg_surface, toplevel, activated) in &pending {
            self.next_serial = self.next_serial.wrapping_add(1).max(1);
            let serial = self.next_serial;
            let client = &mut self.clients[*index];
            if let Some(state) = client.surfaces.get_mut(surface) {
                state.activated = *activated;
                state.configure_serial = Some(serial);
                state.acked_configure = None;
            }
            client.send_focus_configure(*xdg_surface, *toplevel, serial, *activated);
            client.flush();
        }
        self.focused_window = focused;
        pending.len()
    }

    fn record_window_removal(&mut self, index: usize, window: u64) {
        let launch = self
            .clients
            .get(index)
            .and_then(|client| client.launch.clone());
        if let Some(launch) = launch {
            self.window_removals.push(WaylandWindowRemoval {
                launch_id: launch.launch_id,
                endpoint: self.endpoint,
                owner: launch.process,
                window,
            });
        }
    }

    fn retire_client_windows(&mut self, index: usize) {
        let windows: Vec<u64> = self
            .clients
            .get(index)
            .into_iter()
            .flat_map(|client| client.surfaces.values())
            .filter_map(|surface| surface.window.map(|(window, _)| window))
            .collect();
        for window in windows {
            self.record_window_removal(index, window);
        }
    }

    fn service_client(&mut self, index: usize) -> io::Result<bool> {
        let mut saw_eof = false;
        loop {
            let (bytes, fds) = match receive_wayland_chunk(&self.clients[index].stream) {
                Ok(Some((bytes, fds))) => (bytes, fds),
                Ok(None) => {
                    saw_eof = true;
                    break;
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return Ok(false),
            };
            self.clients[index].input.extend_from_slice(&bytes);
            self.clients[index].received_fds.extend(fds);
        }
        let mut fatal = false;
        loop {
            let input = &self.clients[index].input;
            if input.len() < 8 {
                break;
            }
            let object = u32::from_ne_bytes([input[0], input[1], input[2], input[3]]);
            let word = u32::from_ne_bytes([input[4], input[5], input[6], input[7]]);
            let size = (word >> 16) as usize;
            let opcode = word & 0xffff;
            if size < 8 || size % 4 != 0 || size > 4096 || input.len() < size {
                if size < 8 || size % 4 != 0 || size > 4096 {
                    fatal = true;
                }
                break;
            }
            let payload = input[8..size].to_vec();
            self.clients[index].input.drain(..size);
            self.protocol_messages = self.protocol_messages.saturating_add(1);
            if !self.dispatch(index, object, opcode, &payload) {
                fatal = true;
                break;
            }
        }
        if fatal {
            self.clients[index].send_error(0, 1, "unsupported request");
        }
        let flushed = self.clients[index].flush();
        let send_failed = !flushed || self.clients[index].stream.take_error()?.is_some();
        if fatal {
            self.clients[index].flush();
        }
        Ok(!saw_eof && !send_failed && !fatal)
    }

    fn dispatch(&mut self, index: usize, object: u32, opcode: u32, payload: &[u8]) -> bool {
        let Some(kind) = self.clients[index].objects.get(&object).copied() else {
            return false;
        };
        match (kind, opcode) {
            (ObjectKind::Display, 0) => {
                let Some(callback) = wl_u32(payload, 0) else {
                    return false;
                };
                self.next_serial = self.next_serial.wrapping_add(1).max(1);
                let serial = self.next_serial;
                self.clients[index]
                    .objects
                    .insert(callback, ObjectKind::Callback);
                self.clients[index].send(callback, 0, &serial.to_ne_bytes());
                self.clients[index].send(WL_DISPLAY, 1, &callback.to_ne_bytes());
                true
            }
            (ObjectKind::Display, 1) => {
                let Some(registry) = wl_u32(payload, 0) else {
                    return false;
                };
                self.clients[index]
                    .objects
                    .insert(registry, ObjectKind::Registry);
                let mut global = Vec::new();
                global.extend_from_slice(&1u32.to_ne_bytes());
                global.extend_from_slice(&wl_string(WL_COMPOSITOR));
                global.extend_from_slice(&WL_COMPOSITOR_VERSION.to_ne_bytes());
                self.clients[index].send(registry, 0, &global);
                let mut shm = Vec::new();
                shm.extend_from_slice(&2u32.to_ne_bytes());
                shm.extend_from_slice(&wl_string(WL_SHM));
                shm.extend_from_slice(&WL_SHM_VERSION.to_ne_bytes());
                self.clients[index].send(registry, 0, &shm);
                let mut xdg = Vec::new();
                xdg.extend_from_slice(&3u32.to_ne_bytes());
                xdg.extend_from_slice(&wl_string(WL_XDG_WM_BASE));
                xdg.extend_from_slice(&WL_XDG_WM_BASE_VERSION.to_ne_bytes());
                self.clients[index].send(registry, 0, &xdg);
                true
            }
            (ObjectKind::Registry, 0) => {
                let Some(name) = wl_u32(payload, 0) else {
                    return false;
                };
                let Some((interface, next)) = wl_string_at(payload, 4) else {
                    return false;
                };
                let Some(_version) = wl_u32(payload, next) else {
                    return false;
                };
                let Some(new_id) = wl_u32(payload, next + 4) else {
                    return false;
                };
                let kind = match (name, interface.as_str()) {
                    (1, WL_COMPOSITOR) => ObjectKind::Compositor,
                    (2, WL_SHM) => ObjectKind::Shm,
                    (3, WL_XDG_WM_BASE) => ObjectKind::XdgWmBase,
                    _ => return false,
                };
                self.clients[index].objects.insert(new_id, kind);
                true
            }
            (ObjectKind::Compositor, 0) => {
                let Some(surface) = wl_u32(payload, 0) else {
                    return false;
                };
                self.clients[index]
                    .objects
                    .insert(surface, ObjectKind::Surface);
                self.clients[index]
                    .surfaces
                    .insert(surface, SurfaceState::default());
                true
            }
            (ObjectKind::Compositor, 1) => {
                let Some(region) = wl_u32(payload, 0) else {
                    return false;
                };
                self.clients[index]
                    .objects
                    .insert(region, ObjectKind::Region);
                true
            }
            (ObjectKind::Surface, 0) => {
                self.clients[index].objects.remove(&object);
                if let Some(surface) = self.clients[index].surfaces.remove(&object) {
                    if let Some((window, _)) = surface.window {
                        self.record_window_removal(index, window);
                    }
                }
                true
            }
            (ObjectKind::Surface, 3) => {
                let Some(callback) = wl_u32(payload, 0) else {
                    return false;
                };
                self.clients[index]
                    .objects
                    .insert(callback, ObjectKind::Callback);
                self.clients[index]
                    .surfaces
                    .entry(object)
                    .or_default()
                    .callbacks
                    .push(callback);
                true
            }
            (ObjectKind::Surface, 1) => {
                let Some(buffer) = wl_u32(payload, 0) else {
                    return false;
                };
                let Some(surface) = self.clients[index].surfaces.get_mut(&object) else {
                    return false;
                };
                surface.pending_buffer = (buffer != 0).then_some(buffer);
                true
            }
            (ObjectKind::Surface, 6) => {
                let committed_buffer =
                    self.clients[index]
                        .surfaces
                        .get_mut(&object)
                        .and_then(|surface| {
                            surface.committed = true;
                            surface.pending_buffer
                        });
                let probe = self.clients[index].probe;
                let launch = self.clients[index].launch.clone();
                // A toplevel surface is configured once, after its first
                // empty commit; xdg-shell only allows a buffer commit to
                // take effect after the client acknowledges that serial.
                let needs_configure = committed_buffer.is_none()
                    && self.clients[index]
                        .surfaces
                        .get(&object)
                        .is_some_and(|surface| {
                            surface.toplevel && surface.configure_serial.is_none()
                        });
                if needs_configure {
                    self.next_serial = self.next_serial.wrapping_add(1).max(1);
                    let serial = self.next_serial;
                    if let Some(surface) = self.clients[index].surfaces.get_mut(&object) {
                        surface.configure_serial = Some(serial);
                        surface.acked_configure = None;
                    }
                    let xdg_surface = self.clients[index]
                        .xdg_surfaces
                        .iter()
                        .find_map(|(xdg, wl)| (*wl == object).then_some(*xdg));
                    if let Some(xdg_surface) = xdg_surface {
                        let toplevel = self.clients[index].toplevel_of.get(&xdg_surface).copied();
                        let mut surface_configure = Vec::new();
                        surface_configure.extend_from_slice(&serial.to_ne_bytes());
                        surface_configure.extend_from_slice(&0i32.to_ne_bytes());
                        surface_configure.extend_from_slice(&0i32.to_ne_bytes());
                        surface_configure.extend_from_slice(&0u32.to_ne_bytes());
                        self.clients[index].send(xdg_surface, 0, &surface_configure);
                        if let Some(toplevel) = toplevel {
                            let mut toplevel_configure = Vec::new();
                            toplevel_configure.extend_from_slice(&0i32.to_ne_bytes());
                            toplevel_configure.extend_from_slice(&0i32.to_ne_bytes());
                            toplevel_configure.extend_from_slice(&0u32.to_ne_bytes());
                            self.clients[index].send(toplevel, 0, &toplevel_configure);
                        }
                    }
                }
                let configured = self.clients[index]
                    .surfaces
                    .get(&object)
                    .is_some_and(|surface| {
                        surface.toplevel
                            && surface.configure_serial.is_some()
                            && surface.acked_configure == surface.configure_serial
                    });
                let buffer_commit = committed_buffer.and_then(|buffer| {
                    let buffer = self.clients[index].buffers.get(&buffer)?;
                    if shm_backing_size(&buffer.backing).is_none_or(|size| size < buffer.end) {
                        return None;
                    }
                    let len = buffer.stride.checked_mul(u64::from(buffer.height))?;
                    let digest =
                        pixel_content_digest(buffer.backing.as_ref().as_fd(), buffer.offset, len)?;
                    Some((buffer.width, buffer.height, digest))
                });
                if probe {
                    self.probe_commit_seen = true;
                } else if configured {
                    if let (Some(launch), Some((width, height, content_digest))) =
                        (launch, buffer_commit)
                    {
                        // Only a confirmed application peer committing a validated
                        // attached buffer on an acknowledged xdg_toplevel role
                        // produces a window fact; an empty commit, an unvalidated
                        // buffer or a role-less surface is never evidence. The
                        // first commit allocates the stable window/view pair and
                        // every commit on it advances the content revision.
                        let surface = self.clients[index].surfaces.entry(object).or_default();
                        let (window, view) = match surface.window {
                            Some(pair) => pair,
                            None => {
                                self.next_view += 1;
                                let pair = (u64::from(object), self.next_view);
                                surface.window = Some(pair);
                                pair
                            }
                        };
                        surface.revision += 1;
                        let revision = surface.revision;
                        surface.content_revision = revision;
                        let content_revision = surface.content_revision;
                        self.app_commit_ready = true;
                        self.window_facts.push(WaylandWindowObservation {
                            launch_id: launch.launch_id,
                            endpoint: self.endpoint,
                            owner: launch.process,
                            window,
                            view,
                            revision,
                            width,
                            height,
                            content_revision,
                            content_digest,
                        });
                    }
                }
                self.next_serial = self.next_serial.wrapping_add(1).max(1);
                let serial = self.next_serial;
                let callbacks = self.clients[index]
                    .surfaces
                    .get_mut(&object)
                    .map(|surface| std::mem::take(&mut surface.callbacks))
                    .unwrap_or_default();
                for callback in callbacks {
                    self.clients[index].objects.remove(&callback);
                    self.clients[index].send(callback, 0, &serial.to_ne_bytes());
                    self.clients[index].send(WL_DISPLAY, 1, &callback.to_ne_bytes());
                }
                true
            }
            (ObjectKind::Shm, 0) => {
                // wl_shm.create_pool(id, fd, size): the descriptor arrives via
                // SCM_RIGHTS. Its real backing must be a regular file that
                // covers the declared size; a missing, short or non-file
                // descriptor is refused.
                let Some(pool) = wl_u32(payload, 0) else {
                    return false;
                };
                let Some(size) = wl_u32(payload, 4).map(u64::from) else {
                    return false;
                };
                if self.clients[index].received_fds.is_empty() {
                    return false;
                }
                let fd = self.clients[index].received_fds.remove(0);
                if size == 0 {
                    return false;
                }
                let Some(backing_size) = shm_backing_size(&fd) else {
                    return false;
                };
                if backing_size < size {
                    return false;
                }
                self.clients[index]
                    .objects
                    .insert(pool, ObjectKind::ShmPool);
                self.clients[index].pools.insert(
                    pool,
                    ShmPool {
                        size,
                        backing_size,
                        fd: std::sync::Arc::new(fd),
                    },
                );
                true
            }
            (ObjectKind::ShmPool, 0) => {
                // wl_shm_pool.create_buffer(id, offset, width, height,
                // stride, format): validate the buffer lies wholly within the
                // pool with a positive, consistent stride and a supported
                // pixel format.
                let Some(buffer) = wl_u32(payload, 0) else {
                    return false;
                };
                let Some(offset) = wl_u32(payload, 4).map(u64::from) else {
                    return false;
                };
                let Some(width) = wl_u32(payload, 8) else {
                    return false;
                };
                let Some(height) = wl_u32(payload, 12) else {
                    return false;
                };
                let Some(stride) = wl_u32(payload, 16).map(u64::from) else {
                    return false;
                };
                let Some(format) = wl_u32(payload, 20) else {
                    return false;
                };
                let Some(bpp) = shm_format_bpp(format) else {
                    return false;
                };
                let Some(pool) = self.clients[index].pools.get(&object) else {
                    return false;
                };
                if width == 0 || height == 0 {
                    return false;
                }
                let Some(min_stride) = u64::from(width).checked_mul(bpp) else {
                    return false;
                };
                if stride < min_stride || stride % bpp != 0 {
                    return false;
                }
                let Some(buffer_len) = stride.checked_mul(u64::from(height)) else {
                    return false;
                };
                let Some(end) = offset.checked_add(buffer_len) else {
                    return false;
                };
                if end == 0 || end > pool.size || end > pool.backing_size {
                    return false;
                }
                let backing = std::sync::Arc::clone(&pool.fd);
                self.clients[index]
                    .objects
                    .insert(buffer, ObjectKind::Buffer);
                self.clients[index].buffers.insert(
                    buffer,
                    BufferObject {
                        width,
                        height,
                        offset,
                        stride,
                        end,
                        backing,
                    },
                );
                true
            }
            (ObjectKind::ShmPool, 1) => {
                // wl_shm_pool.destroy: existing buffers keep their own
                // reference to the backing descriptor and remain usable.
                self.clients[index].objects.remove(&object);
                self.clients[index].pools.remove(&object);
                true
            }
            (ObjectKind::Buffer, 0) => {
                self.clients[index].objects.remove(&object);
                self.clients[index].buffers.remove(&object);
                true
            }
            (ObjectKind::Surface, 2 | 4 | 5 | 7 | 8 | 9 | 10) => true,
            (ObjectKind::Region, 0) => {
                self.clients[index].objects.remove(&object);
                true
            }
            (ObjectKind::XdgWmBase, 0) => {
                self.clients[index].objects.remove(&object);
                true
            }
            (ObjectKind::XdgWmBase, 1) => {
                let Some(positioner) = wl_u32(payload, 0) else {
                    return false;
                };
                self.clients[index]
                    .objects
                    .insert(positioner, ObjectKind::XdgPositioner);
                true
            }
            (ObjectKind::XdgWmBase, 2) => {
                let Some(xdg_surface) = wl_u32(payload, 0) else {
                    return false;
                };
                let Some(wl_surface) = wl_u32(payload, 4) else {
                    return false;
                };
                let valid_surface = self.clients[index]
                    .objects
                    .get(&wl_surface)
                    .is_some_and(|kind| *kind == ObjectKind::Surface)
                    && self.clients[index].surfaces.contains_key(&wl_surface)
                    && !self.clients[index]
                        .xdg_surfaces
                        .values()
                        .any(|existing| *existing == wl_surface);
                if !valid_surface {
                    return false;
                }
                self.clients[index]
                    .objects
                    .insert(xdg_surface, ObjectKind::XdgSurface);
                self.clients[index]
                    .xdg_surfaces
                    .insert(xdg_surface, wl_surface);
                true
            }
            (ObjectKind::XdgWmBase, 3) => true,
            (ObjectKind::XdgSurface, 0) => {
                self.clients[index].objects.remove(&object);
                let wl_surface = self.clients[index].xdg_surfaces.remove(&object);
                if let Some(toplevel) = self.clients[index].toplevel_of.remove(&object) {
                    self.clients[index].objects.remove(&toplevel);
                }
                if let Some(wl_surface) = wl_surface {
                    let removed =
                        self.clients[index]
                            .surfaces
                            .get_mut(&wl_surface)
                            .and_then(|surface| {
                                surface.toplevel = false;
                                surface.configure_serial = None;
                                surface.acked_configure = None;
                                surface.window.take()
                            });
                    if let Some((window, _)) = removed {
                        self.record_window_removal(index, window);
                    }
                }
                true
            }
            (ObjectKind::XdgSurface, 1) => {
                let Some(toplevel) = wl_u32(payload, 0) else {
                    return false;
                };
                let Some(wl_surface) = self.clients[index].xdg_surfaces.get(&object).copied()
                else {
                    return false;
                };
                if self.clients[index].toplevel_of.contains_key(&object)
                    || self.clients[index]
                        .surfaces
                        .get(&wl_surface)
                        .is_none_or(|surface| surface.toplevel)
                {
                    return false;
                }
                self.clients[index]
                    .objects
                    .insert(toplevel, ObjectKind::XdgToplevel);
                self.clients[index].toplevel_of.insert(object, toplevel);
                if let Some(surface) = self.clients[index].surfaces.get_mut(&wl_surface) {
                    surface.toplevel = true;
                }
                true
            }
            (ObjectKind::XdgSurface, 2) => {
                let Some(popup) = wl_u32(payload, 0) else {
                    return false;
                };
                if !self.clients[index].xdg_surfaces.contains_key(&object) {
                    return false;
                }
                self.clients[index]
                    .objects
                    .insert(popup, ObjectKind::XdgPopup);
                true
            }
            (ObjectKind::XdgSurface, 3) => true,
            (ObjectKind::XdgSurface, 4) => {
                let Some(serial) = wl_u32(payload, 0) else {
                    return false;
                };
                if let Some(wl_surface) = self.clients[index].xdg_surfaces.get(&object).copied() {
                    if let Some(surface) = self.clients[index].surfaces.get_mut(&wl_surface) {
                        if surface.toplevel && surface.configure_serial == Some(serial) {
                            surface.acked_configure = Some(serial);
                        }
                    }
                }
                true
            }
            (ObjectKind::XdgToplevel, 0) => {
                self.clients[index].objects.remove(&object);
                let xdg_surface = self.clients[index]
                    .toplevel_of
                    .iter()
                    .find_map(|(xdg, toplevel)| (*toplevel == object).then_some(*xdg));
                if let Some(xdg_surface) = xdg_surface {
                    self.clients[index].toplevel_of.remove(&xdg_surface);
                    if let Some(wl_surface) =
                        self.clients[index].xdg_surfaces.get(&xdg_surface).copied()
                    {
                        let removed =
                            self.clients[index]
                                .surfaces
                                .get_mut(&wl_surface)
                                .and_then(|surface| {
                                    surface.toplevel = false;
                                    surface.configure_serial = None;
                                    surface.acked_configure = None;
                                    surface.window.take()
                                });
                        if let Some((window, _)) = removed {
                            self.record_window_removal(index, window);
                        }
                    }
                }
                true
            }
            (ObjectKind::XdgToplevel, _) => true,
            (ObjectKind::XdgPopup, 0) => {
                self.clients[index].objects.remove(&object);
                true
            }
            (ObjectKind::XdgPopup, _) => true,
            (ObjectKind::XdgPositioner, 0) => {
                self.clients[index].objects.remove(&object);
                true
            }
            (ObjectKind::XdgPositioner, _) => true,
            _ => true,
        }
    }
}

/// Receive one datagram-like chunk from a Wayland stream together with any
/// `SCM_RIGHTS` descriptors. A non-blocking stream returns `Ok(None)` on EOF.
fn receive_wayland_chunk(
    stream: &UnixStream,
) -> io::Result<Option<(Vec<u8>, Vec<std::os::fd::OwnedFd>)>> {
    use nix::sys::socket::{recvmsg, ControlMessageOwned, MsgFlags};
    use std::os::fd::{FromRawFd, OwnedFd};

    let mut byte = vec![0u8; 4096];
    let mut cmsg_buf = Vec::with_capacity(nix::sys::socket::cmsg_space::<i32>() * 16);
    let mut fds = Vec::new();
    let (count, truncated) = {
        let mut iov = [std::io::IoSliceMut::new(&mut byte)];
        let message = recvmsg::<()>(
            stream.as_raw_fd(),
            &mut iov,
            Some(&mut cmsg_buf),
            MsgFlags::MSG_CMSG_CLOEXEC | MsgFlags::MSG_DONTWAIT,
        )
        .map_err(|error| io::Error::from_raw_os_error(error as i32))?;
        for cmsg in message
            .cmsgs()
            .map_err(|error| io::Error::from_raw_os_error(error as i32))?
        {
            if let ControlMessageOwned::ScmRights(rights) = cmsg {
                for raw in rights {
                    // SAFETY: the kernel installed this descriptor in our process.
                    fds.push(unsafe { OwnedFd::from_raw_fd(raw) });
                }
            }
        }
        (message.bytes, message.flags.contains(MsgFlags::MSG_CTRUNC))
    };
    if truncated {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "too many descriptors in one Wayland request",
        ));
    }
    if count == 0 {
        return Ok(None);
    }
    byte.truncate(count);
    Ok(Some((byte, fds)))
}

fn wayland_message(object: u32, opcode: u32, payload: &[u8]) -> Vec<u8> {
    let size = (8 + payload.len()) as u32;
    let mut out = Vec::with_capacity(size as usize);
    out.extend_from_slice(&object.to_ne_bytes());
    out.extend_from_slice(&((size << 16) | opcode).to_ne_bytes());
    out.extend_from_slice(payload);
    out
}

fn write_wayland(
    stream: &mut UnixStream,
    object: u32,
    opcode: u32,
    payload: &[u8],
) -> io::Result<()> {
    stream.write_all(&wayland_message(object, opcode, payload))
}

fn read_wayland(stream: &mut UnixStream) -> io::Result<(u32, u32, Vec<u8>)> {
    let mut header = [0u8; 8];
    stream.read_exact(&mut header)?;
    let object = u32::from_ne_bytes([header[0], header[1], header[2], header[3]]);
    let word = u32::from_ne_bytes([header[4], header[5], header[6], header[7]]);
    let size = (word >> 16) as usize;
    let opcode = word & 0xffff;
    if !(8..=4096).contains(&size) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid Wayland message size",
        ));
    }
    let mut payload = vec![0u8; size - 8];
    stream.read_exact(&mut payload)?;
    Ok((object, opcode, payload))
}

fn wayland_self_connect(
    listener: &UnixListener,
    socket: &Path,
    endpoint: &mut WaylandEndpoint,
) -> io::Result<UnixStream> {
    let uid = fs::metadata("/proc/self")?.uid();
    let client = UnixStream::connect(socket)?;
    client.set_read_timeout(Some(Duration::from_secs(2)))?;
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while endpoint.active_connections() == 0 {
        endpoint.accept_all(listener, uid)?;
        if endpoint.active_connections() == 0 {
            if std::time::Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Wayland self-probe was not accepted",
                ));
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }
    Ok(client)
}

/// Build a memfd-backed pool descriptor of `width * height * 4` bytes for
/// the minimum RGBA `wl_shm` probe buffer.
fn pool_descriptor(width: u32, height: u32) -> io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::FromRawFd;
    let name = std::ffi::CString::new("seatloom-wayland-probe").expect("cstring");
    let fd = unsafe { libc_memfd_create(name.as_ptr(), 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let file = unsafe { std::fs::File::from_raw_fd(fd) };
    let size = u64::from(width) * u64::from(height) * 4;
    file.set_len(size)?;
    Ok(file.into())
}

extern "C" {
    #[link_name = "memfd_create"]
    fn libc_memfd_create(name: *const std::ffi::c_char, flags: u32) -> i32;
}

/// `wl_shm.create_pool(id, fd, size)` payload; the descriptor travels in the
/// same `sendmsg` as the request.
fn shm_pool_request(pool: u32, size: u32) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&pool.to_ne_bytes());
    payload.extend_from_slice(&size.to_ne_bytes());
    payload
}

/// `wl_shm_pool.create_buffer(id, offset, width, height, stride, format)`
/// payload for a full RGBA buffer.
fn shm_buffer_request(buffer: u32, offset: u32, width: u32, height: u32, stride: u32) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&buffer.to_ne_bytes());
    payload.extend_from_slice(&offset.to_ne_bytes());
    payload.extend_from_slice(&width.to_ne_bytes());
    payload.extend_from_slice(&height.to_ne_bytes());
    payload.extend_from_slice(&stride.to_ne_bytes());
    payload.extend_from_slice(&0u32.to_ne_bytes());
    payload
}

fn write_wayland_with_fd(
    stream: &mut UnixStream,
    object: u32,
    opcode: u32,
    payload: &[u8],
    fd: std::os::fd::RawFd,
) -> io::Result<()> {
    use nix::sys::socket::{sendmsg, ControlMessage, MsgFlags};
    use std::io::IoSlice;

    let message = wayland_message(object, opcode, payload);
    let iov = [IoSlice::new(&message)];
    let cmsg = [ControlMessage::ScmRights(&[fd])];
    sendmsg::<()>(stream.as_raw_fd(), &iov, &cmsg, MsgFlags::empty(), None)
        .map_err(|error| io::Error::from_raw_os_error(error as i32))?;
    Ok(())
}

/// Prove the Wayland listener handles real registry discovery, compositor
/// bind, surface creation, frame callbacks and commit before it is published.
pub fn probe_wayland_listener(
    listener: &UnixListener,
    socket: &Path,
    endpoint: &mut WaylandEndpoint,
) -> io::Result<UnixStream> {
    endpoint.begin_probe()?;
    let mut client = match wayland_self_connect(listener, socket, endpoint) {
        Ok(client) => client,
        Err(error) => {
            endpoint.end_probe();
            return Err(error);
        }
    };
    // Sync proves request parsing and callback/delete_id replies.
    let mut sync = Vec::new();
    sync.extend_from_slice(&2u32.to_ne_bytes());
    write_wayland(&mut client, WL_DISPLAY, 0, &sync)?;
    endpoint.service()?;
    let mut saw_callback = false;
    let mut saw_delete = false;
    while !(saw_callback && saw_delete) {
        let (object, opcode, _) = read_wayland(&mut client)?;
        if object == 2 && opcode == 0 {
            saw_callback = true;
        } else if object == WL_DISPLAY && opcode == 1 {
            saw_delete = true;
        }
    }
    // Registry discovery and compositor bind. The registry also advertises
    // wl_shm; only the compositor global is bound by this probe.
    write_wayland(&mut client, WL_DISPLAY, 1, &3u32.to_ne_bytes())?;
    endpoint.service()?;
    let mut bound = None;
    while bound.is_none() {
        let (_, _, global) = read_wayland(&mut client)?;
        let name = wl_u32(&global, 0).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "missing Wayland global name")
        })?;
        let (interface, next) = wl_string_at(&global, 4).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "missing Wayland global interface",
            )
        })?;
        if name == 1 && interface == WL_COMPOSITOR {
            bound = Some((interface, wl_u32(&global, next).unwrap_or(1)));
        }
    }
    let (interface, version) = bound.unwrap();
    let mut bind = Vec::new();
    bind.extend_from_slice(&1u32.to_ne_bytes());
    bind.extend_from_slice(&wl_string(&interface));
    bind.extend_from_slice(&version.min(WL_COMPOSITOR_VERSION).to_ne_bytes());
    bind.extend_from_slice(&4u32.to_ne_bytes());
    write_wayland(&mut client, 3, 0, &bind)?;
    write_wayland(&mut client, 4, 0, &5u32.to_ne_bytes())?;
    // Bind xdg_wm_base and create a toplevel role; the probe must also prove
    // the configure/ack handshake a real application needs.
    let mut xdg_bind = Vec::new();
    xdg_bind.extend_from_slice(&3u32.to_ne_bytes());
    xdg_bind.extend_from_slice(&wl_string(WL_XDG_WM_BASE));
    xdg_bind.extend_from_slice(&1u32.to_ne_bytes());
    xdg_bind.extend_from_slice(&11u32.to_ne_bytes());
    write_wayland(&mut client, 3, 0, &xdg_bind)?;
    let mut get_xdg_surface = Vec::new();
    get_xdg_surface.extend_from_slice(&12u32.to_ne_bytes());
    get_xdg_surface.extend_from_slice(&5u32.to_ne_bytes());
    write_wayland(&mut client, 11, 2, &get_xdg_surface)?;
    write_wayland(&mut client, 12, 1, &13u32.to_ne_bytes())?;
    write_wayland(&mut client, 5, 6, &[])?;
    endpoint.service()?;
    let mut configure_serial = None;
    while configure_serial.is_none() {
        let (object, opcode, payload) = read_wayland(&mut client)?;
        if object == 12 && opcode == 0 {
            configure_serial = wl_u32(&payload, 0);
        }
    }
    write_wayland(&mut client, 12, 4, &configure_serial.unwrap().to_ne_bytes())?;
    // Bind the advertised wl_shm global, create a real memfd pool with an
    // SCM_RIGHTS descriptor and a 64x64 RGBA buffer, attach and commit it.
    let mut shm_bind = Vec::new();
    shm_bind.extend_from_slice(&2u32.to_ne_bytes());
    shm_bind.extend_from_slice(&wl_string("wl_shm"));
    shm_bind.extend_from_slice(&1u32.to_ne_bytes());
    shm_bind.extend_from_slice(&8u32.to_ne_bytes());
    write_wayland(&mut client, 3, 0, &shm_bind)?;
    let pool_fd = pool_descriptor(64, 64)
        .map_err(|error| io::Error::other(format!("Wayland probe pool descriptor: {error}")))?;
    write_wayland_with_fd(
        &mut client,
        8,
        0,
        &shm_pool_request(9, 64 * 64 * 4),
        pool_fd.as_raw_fd(),
    )?;
    write_wayland(
        &mut client,
        9,
        0,
        &shm_buffer_request(10, 0, 64, 64, 64 * 4),
    )?;
    write_wayland(&mut client, 5, 3, &6u32.to_ne_bytes())?;
    write_wayland(&mut client, 5, 1, &10u32.to_ne_bytes())?;
    write_wayland(&mut client, 5, 6, &[])?;
    endpoint.service()?;
    let mut callback_done = false;
    let mut callback_deleted = false;
    while !(callback_done && callback_deleted) {
        let (object, opcode, _) = read_wayland(&mut client)?;
        if object == 6 && opcode == 0 {
            callback_done = true;
        } else if object == WL_DISPLAY && opcode == 1 {
            callback_deleted = true;
        }
    }
    // A probe commit is never application evidence: the probe's own buffer
    // must not produce a window fact.
    if !endpoint.take_window_facts().is_empty() {
        endpoint.end_probe();
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "probe commit produced an application window fact",
        ));
    }
    if !endpoint.probe_commit_seen() || endpoint.app_commit_ready() {
        endpoint.end_probe();
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Wayland commit did not reach the endpoint state",
        ));
    }
    endpoint.end_probe();
    Ok(client)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::HostScope;
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(1);

    fn temp_path(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "seatloom-wire-{}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst),
            name
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    #[test]
    fn display_and_xauthority_round_trip() {
        assert_eq!(parse_display_number(":12.0").expect("display"), 12);
        assert!(parse_display_number("tcp:1").is_err());
        let cookie = vec![0x11, 0x22, 0x33, 0x44];
        let encoded = encode_xauthority_entry(7, &cookie);
        let path = temp_path("xauth").join("Xauthority");
        fs::write(&path, encoded).expect("write");
        assert_eq!(read_xauthority_cookie(&path, 7).expect("cookie"), cookie);
        assert!(read_xauthority_cookie(&path, 8).is_err());
    }

    #[test]
    fn restricted_xauthority_is_private_and_matches_scope() {
        let uid = fs::metadata("/proc/self").expect("proc self").uid();
        let scope = HostScope {
            login_instance: 1,
            login_generation: 1,
            domain: 99,
            seat: 1,
            uid,
        };
        let cookie = vec![0x5a; 32];
        let path = prepare_restricted_xauthority(&scope, 42, &cookie).expect("prepare");
        let metadata = fs::metadata(&path).expect("metadata");
        assert_eq!(metadata.uid(), uid);
        assert_eq!(metadata.mode() & 0o777, 0o600);
        assert_eq!(
            read_xauthority_cookie(Path::new(&path), 42).expect("read"),
            cookie
        );
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn scm_rights_fd_round_trip_through_stream() {
        use nix::sys::stat::fstat;
        use std::os::fd::AsRawFd;
        let (sender, receiver) = UnixStream::pair().expect("pair");
        sender.set_nonblocking(true).expect("nonblocking");
        let pool_fd = pool_descriptor(16, 16).expect("pool descriptor");
        write_wayland_with_fd(
            &mut sender.try_clone().unwrap(),
            5,
            0,
            &shm_pool_request(6, 16 * 16 * 4),
            pool_fd.as_raw_fd(),
        )
        .expect("send with fd");
        let mut total = 0;
        let mut fds = Vec::new();
        loop {
            match receive_wayland_chunk(&receiver) {
                Ok(Some((bytes, chunk_fds))) => {
                    total += bytes.len();
                    fds.extend(chunk_fds);
                }
                Ok(None) => break,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => panic!("recv: {error}"),
            }
        }
        assert_eq!(total, 16);
        assert_eq!(fds.len(), 1);
        let stat = fstat(fds[0].as_raw_fd()).expect("fstat");
        assert_eq!(stat.st_size, 16 * 16 * 4);
    }

    #[test]
    fn wayland_probe_handles_real_display_registry_surface_and_commit() {
        let dir = temp_path("wayland");
        let socket = dir.join("wayland-0");
        let listener = UnixListener::bind(&socket).expect("bind");
        listener.set_nonblocking(true).expect("nonblocking");
        let mut endpoint = WaylandEndpoint::new();
        let client = probe_wayland_listener(&listener, &socket, &mut endpoint).expect("probe");
        assert!(endpoint.probe_commit_seen());
        assert!(!endpoint.app_commit_ready());
        assert!(endpoint.take_window_facts().is_empty());
        assert!(endpoint.protocol_messages() >= 6);
        drop(client);
        endpoint.service().expect("service eof");
        assert_eq!(endpoint.active_connections(), 0);
        let _ = fs::remove_dir_all(dir);
    }

    fn confirmed_access(pid: u32, endpoint: EndpointRef) -> HostAppAccess {
        let uid = fs::metadata("/proc/self").expect("proc self").uid();
        let start_time = process_start_time(pid).expect("self start time");
        HostAppAccess {
            domain: 1,
            host_generation: crate::generation::HostGeneration::random(),
            endpoints: vec![crate::launch::HostEndpointAccess {
                endpoint,
                protocol: Protocol::Wayland,
            }],
            launches: vec![ConfirmedLaunchAccess {
                launch_id: LaunchId::random(),
                process: ProcessIdentity {
                    pid,
                    start_time,
                    uid,
                    supervised_instance: 0,
                },
                endpoints: vec![endpoint],
            }],
        }
    }

    #[test]
    fn confirmed_launch_matching_requires_the_kernel_peer_and_endpoint() {
        let endpoint = EndpointRef::random();
        let (server, _client) = UnixStream::pair().expect("pair");
        let pid = std::process::id();
        let access = confirmed_access(pid, endpoint);
        assert!(
            match_confirmed_launch(&access, endpoint, Protocol::Wayland, &server).is_some(),
            "the confirmed kernel peer on its endpoint must match"
        );
        assert!(
            match_confirmed_launch(&access, EndpointRef::random(), Protocol::Wayland, &server)
                .is_none(),
            "a different endpoint generation must not match"
        );
        assert!(
            match_confirmed_launch(&access, endpoint, Protocol::X11, &server).is_none(),
            "the same peer on another protocol must not match"
        );
        let mut wrong = access.clone();
        wrong.launches[0].process.pid = pid.wrapping_add(1);
        assert!(
            match_confirmed_launch(&wrong, endpoint, Protocol::Wayland, &server).is_none(),
            "same UID with a different kernel peer must not match"
        );
        let mut wrong_start = access.clone();
        wrong_start.launches[0].process.start_time += 1;
        assert!(
            match_confirmed_launch(&wrong_start, endpoint, Protocol::Wayland, &server).is_none(),
            "a reused PID with another start time must not match"
        );
    }

    fn wayland_app_pair() -> (WaylandEndpoint, UnixStream) {
        let endpoint_ref = EndpointRef::random();
        let (server, client) = UnixStream::pair().expect("pair");
        server.set_nonblocking(true).expect("nonblocking");
        let uid = fs::metadata("/proc/self").expect("proc self").uid();
        let pid = std::process::id();
        let launch = ConfirmedLaunchAccess {
            launch_id: LaunchId::random(),
            process: ProcessIdentity {
                pid,
                start_time: process_start_time(pid).expect("self start time"),
                uid,
                supervised_instance: 0,
            },
            endpoints: vec![endpoint_ref],
        };
        let mut endpoint = WaylandEndpoint::new();
        endpoint.set_endpoint_ref(endpoint_ref);
        endpoint
            .clients
            .push(WaylandClient::new(server, false, Some(launch)));
        (endpoint, client)
    }

    fn bind_wayland_app_objects(client: &mut UnixStream) {
        write_wayland(client, WL_DISPLAY, 1, &2u32.to_ne_bytes()).expect("get_registry");
        let mut bind = Vec::new();
        bind.extend_from_slice(&1u32.to_ne_bytes());
        bind.extend_from_slice(&wl_string("wl_compositor"));
        bind.extend_from_slice(&2u32.to_ne_bytes());
        bind.extend_from_slice(&3u32.to_ne_bytes());
        write_wayland(client, 2, 0, &bind).expect("bind compositor");
        write_wayland(client, 3, 0, &4u32.to_ne_bytes()).expect("create surface");
    }

    fn bind_wayland_toplevel_role(
        endpoint: &mut WaylandEndpoint,
        client: &mut UnixStream,
        surface: u32,
    ) {
        let mut bind = Vec::new();
        bind.extend_from_slice(&3u32.to_ne_bytes());
        bind.extend_from_slice(&wl_string(WL_XDG_WM_BASE));
        bind.extend_from_slice(&1u32.to_ne_bytes());
        bind.extend_from_slice(&20u32.to_ne_bytes());
        write_wayland(client, 2, 0, &bind).expect("bind xdg_wm_base");
        let mut get_xdg_surface = Vec::new();
        get_xdg_surface.extend_from_slice(&21u32.to_ne_bytes());
        get_xdg_surface.extend_from_slice(&surface.to_ne_bytes());
        write_wayland(client, 20, 2, &get_xdg_surface).expect("get xdg_surface");
        write_wayland(client, 21, 1, &22u32.to_ne_bytes()).expect("get toplevel");
        write_wayland(client, surface, 6, &[]).expect("initial commit");
        endpoint.service().expect("service configure");
        let serial = loop {
            let (object, opcode, payload) = read_wayland(client).expect("configure");
            if object == 21 && opcode == 0 {
                break wl_u32(&payload, 0).expect("configure serial");
            }
        };
        write_wayland(client, 21, 4, &serial.to_ne_bytes()).expect("ack configure");
    }

    fn bind_wayland_shm_objects(client: &mut UnixStream) -> std::os::fd::OwnedFd {
        let mut shm_bind = Vec::new();
        shm_bind.extend_from_slice(&2u32.to_ne_bytes());
        shm_bind.extend_from_slice(&wl_string("wl_shm"));
        shm_bind.extend_from_slice(&1u32.to_ne_bytes());
        shm_bind.extend_from_slice(&5u32.to_ne_bytes());
        write_wayland(client, 2, 0, &shm_bind).expect("bind shm");
        let pool_fd = pool_descriptor(16, 16).expect("pool descriptor");
        write_wayland_with_fd(
            client,
            5,
            0,
            &shm_pool_request(6, 16 * 16 * 4),
            pool_fd.as_raw_fd(),
        )
        .expect("create pool");
        write_wayland(client, 6, 0, &shm_buffer_request(7, 0, 16, 16, 16 * 4))
            .expect("create buffer");
        pool_fd
    }

    #[test]
    fn confirmed_wayland_commit_with_a_real_buffer_is_a_window_fact() {
        let (mut endpoint, mut client) = wayland_app_pair();
        bind_wayland_app_objects(&mut client);
        let _pool_fd = bind_wayland_shm_objects(&mut client);
        bind_wayland_toplevel_role(&mut endpoint, &mut client, 4);
        write_wayland(&mut client, 4, 1, &7u32.to_ne_bytes()).expect("attach");
        write_wayland(&mut client, 4, 6, &[]).expect("commit");
        endpoint.service().expect("service");
        assert!(endpoint.app_commit_ready());
        let facts = endpoint.take_window_facts();
        assert_eq!(facts.len(), 1);
        assert_eq!(facts[0].endpoint, endpoint.endpoint);
        assert_eq!(facts[0].window, 4);
        assert_eq!(facts[0].view, 1);
        assert_eq!(facts[0].revision, 1);
        assert_eq!(facts[0].width, 16);
        assert_eq!(facts[0].height, 16);
        assert_eq!(facts[0].owner.pid, std::process::id());
        assert_ne!(facts[0].content_digest, 0);
    }

    #[test]
    fn consecutive_wayland_commits_keep_window_and_view_and_advance_revision() {
        let (mut endpoint, mut client) = wayland_app_pair();
        bind_wayland_app_objects(&mut client);
        let _pool_fd = bind_wayland_shm_objects(&mut client);
        bind_wayland_toplevel_role(&mut endpoint, &mut client, 4);
        write_wayland(&mut client, 4, 1, &7u32.to_ne_bytes()).expect("attach");
        write_wayland(&mut client, 4, 6, &[]).expect("first commit");
        endpoint.service().expect("first service");
        write_wayland(&mut client, 4, 6, &[]).expect("second commit");
        endpoint.service().expect("second service");
        let facts = endpoint.take_window_facts();
        assert_eq!(facts.len(), 2, "both commits are observed, not a conflict");
        assert_eq!(facts[0].window, facts[1].window);
        assert_eq!(facts[0].view, facts[1].view);
        assert_eq!(facts[0].revision, 1);
        assert_eq!(facts[1].revision, 2);
        assert_eq!(
            endpoint.active_connections(),
            1,
            "host keeps serving the peer"
        );
    }

    #[test]
    fn destroying_a_wayland_surface_reports_its_window_for_retirement() {
        let (mut endpoint, mut client) = wayland_app_pair();
        bind_wayland_app_objects(&mut client);
        let _pool_fd = bind_wayland_shm_objects(&mut client);
        bind_wayland_toplevel_role(&mut endpoint, &mut client, 4);
        write_wayland(&mut client, 4, 1, &7u32.to_ne_bytes()).expect("attach");
        write_wayland(&mut client, 4, 6, &[]).expect("commit");
        endpoint.service().expect("service");
        let facts = endpoint.take_window_facts();
        assert_eq!(facts.len(), 1);
        write_wayland(&mut client, 4, 0, &[]).expect("destroy surface");
        endpoint.service().expect("service destroy");
        let removals = endpoint.take_window_removals();
        assert_eq!(removals.len(), 1);
        assert_eq!(removals[0].window, facts[0].window);
        assert_eq!(removals[0].launch_id, facts[0].launch_id);
        assert_eq!(removals[0].endpoint, facts[0].endpoint);
    }

    #[test]
    fn wayland_buffer_without_a_pool_fd_or_out_of_range_is_refused() {
        // A pool created without an SCM_RIGHTS descriptor is invalid.
        let (mut endpoint, mut client) = wayland_app_pair();
        bind_wayland_app_objects(&mut client);
        bind_wayland_toplevel_role(&mut endpoint, &mut client, 4);
        let mut shm_bind = Vec::new();
        shm_bind.extend_from_slice(&2u32.to_ne_bytes());
        shm_bind.extend_from_slice(&wl_string("wl_shm"));
        shm_bind.extend_from_slice(&1u32.to_ne_bytes());
        shm_bind.extend_from_slice(&5u32.to_ne_bytes());
        write_wayland(&mut client, 2, 0, &shm_bind).expect("bind shm");
        write_wayland(&mut client, 5, 0, &shm_pool_request(6, 4096)).expect("pool without fd");
        write_wayland(&mut client, 6, 0, &shm_buffer_request(7, 0, 16, 16, 64)).expect("buffer");
        write_wayland(&mut client, 4, 1, &7u32.to_ne_bytes()).expect("attach");
        write_wayland(&mut client, 4, 6, &[]).expect("commit");
        endpoint.service().expect("service");
        assert!(!endpoint.app_commit_ready());
        assert!(endpoint.take_window_facts().is_empty());

        // A real pool descriptor cannot back a buffer past its declared size
        // or with a stride smaller than one RGBA row.
        let (mut endpoint, mut client) = wayland_app_pair();
        bind_wayland_app_objects(&mut client);
        bind_wayland_toplevel_role(&mut endpoint, &mut client, 4);
        let mut shm_bind = Vec::new();
        shm_bind.extend_from_slice(&2u32.to_ne_bytes());
        shm_bind.extend_from_slice(&wl_string("wl_shm"));
        shm_bind.extend_from_slice(&1u32.to_ne_bytes());
        shm_bind.extend_from_slice(&5u32.to_ne_bytes());
        write_wayland(&mut client, 2, 0, &shm_bind).expect("bind shm");
        let pool_fd = pool_descriptor(16, 16).expect("pool descriptor");
        write_wayland_with_fd(
            &mut client,
            5,
            0,
            &shm_pool_request(6, 16 * 16 * 4),
            pool_fd.as_raw_fd(),
        )
        .expect("create pool");
        // Out-of-range offset.
        write_wayland(&mut client, 6, 0, &shm_buffer_request(7, 4096, 16, 16, 64))
            .expect("buffer out of range");
        // Below-minimum stride for width 16 RGBA.
        write_wayland(&mut client, 6, 0, &shm_buffer_request(8, 0, 16, 16, 8)).expect("bad stride");
        write_wayland(&mut client, 4, 1, &7u32.to_ne_bytes()).expect("attach");
        write_wayland(&mut client, 4, 6, &[]).expect("commit");
        endpoint.service().expect("service");
        assert!(!endpoint.app_commit_ready());
        assert!(endpoint.take_window_facts().is_empty());
    }

    #[test]
    fn confirmed_wayland_empty_commit_is_not_window_evidence() {
        let (mut endpoint, mut client) = wayland_app_pair();
        bind_wayland_app_objects(&mut client);
        bind_wayland_toplevel_role(&mut endpoint, &mut client, 4);
        write_wayland(&mut client, 4, 6, &[]).expect("empty commit");
        endpoint.service().expect("service");
        assert!(!endpoint.app_commit_ready());
        assert!(endpoint.take_window_facts().is_empty());
    }

    #[test]
    fn wayland_buffer_commit_without_an_acknowledged_toplevel_role_is_not_a_window_fact() {
        // A surface that never took a toplevel role has no supported window
        // role, so committing a buffer on it is not a window fact.
        let (mut endpoint, mut client) = wayland_app_pair();
        bind_wayland_app_objects(&mut client);
        let _pool_fd = bind_wayland_shm_objects(&mut client);
        write_wayland(&mut client, 4, 1, &7u32.to_ne_bytes()).expect("attach");
        write_wayland(&mut client, 4, 6, &[]).expect("commit");
        endpoint.service().expect("service");
        assert!(!endpoint.app_commit_ready());
        assert!(endpoint.take_window_facts().is_empty());

        // A toplevel role alone is not enough either: xdg-shell only
        // activates a buffer commit after the client acknowledges the
        // configure serial the host sent.
        let (mut endpoint, mut client) = wayland_app_pair();
        bind_wayland_app_objects(&mut client);
        let _pool_fd = bind_wayland_shm_objects(&mut client);
        let mut bind = Vec::new();
        bind.extend_from_slice(&3u32.to_ne_bytes());
        bind.extend_from_slice(&wl_string(WL_XDG_WM_BASE));
        bind.extend_from_slice(&1u32.to_ne_bytes());
        bind.extend_from_slice(&20u32.to_ne_bytes());
        write_wayland(&mut client, 2, 0, &bind).expect("bind xdg_wm_base");
        let mut get_xdg_surface = Vec::new();
        get_xdg_surface.extend_from_slice(&21u32.to_ne_bytes());
        get_xdg_surface.extend_from_slice(&4u32.to_ne_bytes());
        write_wayland(&mut client, 20, 2, &get_xdg_surface).expect("get xdg_surface");
        write_wayland(&mut client, 21, 1, &22u32.to_ne_bytes()).expect("get toplevel");
        write_wayland(&mut client, 4, 6, &[]).expect("initial commit");
        endpoint.service().expect("service configure");
        let serial = loop {
            let (object, opcode, payload) = read_wayland(&mut client).expect("configure");
            if object == 21 && opcode == 0 {
                break wl_u32(&payload, 0).expect("configure serial");
            }
        };
        // Commit before acknowledging the configure: no window fact.
        write_wayland(&mut client, 4, 1, &7u32.to_ne_bytes()).expect("attach unacked");
        write_wayland(&mut client, 4, 6, &[]).expect("commit unacked");
        endpoint.service().expect("service unacked");
        assert!(!endpoint.app_commit_ready());
        assert!(endpoint.take_window_facts().is_empty());
        // A stale serial does not acknowledge the current configure.
        write_wayland(&mut client, 21, 4, &serial.wrapping_add(99).to_ne_bytes())
            .expect("ack stale serial");
        write_wayland(&mut client, 4, 6, &[]).expect("commit stale ack");
        endpoint.service().expect("service stale ack");
        assert!(!endpoint.app_commit_ready());
        assert!(endpoint.take_window_facts().is_empty());
        // Acknowledging the configured serial activates the next commit.
        write_wayland(&mut client, 21, 4, &serial.to_ne_bytes()).expect("ack configure");
        write_wayland(&mut client, 4, 6, &[]).expect("commit acked");
        endpoint.service().expect("service acked");
        assert!(endpoint.app_commit_ready());
        let facts = endpoint.take_window_facts();
        assert_eq!(facts.len(), 1);
        assert_eq!(facts[0].window, 4);
        assert_eq!(facts[0].view, 1);
        assert_eq!(facts[0].width, 16);
        assert_eq!(facts[0].height, 16);
    }

    #[test]
    fn wayland_window_fact_advances_its_content_digest_with_the_committed_pixels() {
        let (mut endpoint, mut client) = wayland_app_pair();
        bind_wayland_app_objects(&mut client);
        let pool_fd = bind_wayland_shm_objects(&mut client);
        bind_wayland_toplevel_role(&mut endpoint, &mut client, 4);
        write_wayland(&mut client, 4, 1, &7u32.to_ne_bytes()).expect("attach");
        write_wayland(&mut client, 4, 6, &[]).expect("first commit");
        endpoint.service().expect("first service");
        let first = endpoint.take_window_facts();
        assert_eq!(first.len(), 1);
        assert_eq!(
            first[0].content_digest,
            pixel_content_digest(pool_fd.as_fd(), 0, 16 * 16 * 4).expect("digest")
        );

        let written =
            unsafe { nix::libc::pwrite(pool_fd.as_raw_fd(), [0x7fu8; 64].as_ptr().cast(), 64, 0) };
        assert_eq!(written, 64);
        write_wayland(&mut client, 4, 6, &[]).expect("second commit");
        endpoint.service().expect("second service");
        let second = endpoint.take_window_facts();
        assert_eq!(second.len(), 1);
        assert_ne!(second[0].content_digest, first[0].content_digest);
        assert_eq!(
            second[0].content_digest,
            pixel_content_digest(pool_fd.as_fd(), 0, 16 * 16 * 4).expect("digest")
        );
    }

    #[test]
    fn wayland_short_or_non_file_backing_does_not_produce_a_window_fact() {
        // A regular file shorter than the declared pool size is not usable
        // backing for the buffer range.
        let (mut endpoint, mut client) = wayland_app_pair();
        bind_wayland_app_objects(&mut client);
        bind_wayland_toplevel_role(&mut endpoint, &mut client, 4);
        let mut shm_bind = Vec::new();
        shm_bind.extend_from_slice(&2u32.to_ne_bytes());
        shm_bind.extend_from_slice(&wl_string("wl_shm"));
        shm_bind.extend_from_slice(&1u32.to_ne_bytes());
        shm_bind.extend_from_slice(&5u32.to_ne_bytes());
        write_wayland(&mut client, 2, 0, &shm_bind).expect("bind shm");
        let short = pool_descriptor(16, 16).expect("short backing");
        nix::unistd::ftruncate(&short, 64).expect("short size");
        write_wayland_with_fd(
            &mut client,
            5,
            0,
            &shm_pool_request(6, 4096),
            short.as_raw_fd(),
        )
        .expect("create short pool");
        write_wayland(&mut client, 6, 0, &shm_buffer_request(7, 0, 16, 16, 64))
            .expect("short buffer");
        write_wayland(&mut client, 4, 1, &7u32.to_ne_bytes()).expect("attach short");
        write_wayland(&mut client, 4, 6, &[]).expect("commit short");
        endpoint.service().expect("service short");
        assert!(!endpoint.app_commit_ready());
        assert!(endpoint.take_window_facts().is_empty());

        // A pipe is not a regular mmap-able backing even when the declared
        // size would otherwise fit.
        let (mut endpoint, mut client) = wayland_app_pair();
        bind_wayland_app_objects(&mut client);
        bind_wayland_toplevel_role(&mut endpoint, &mut client, 4);
        write_wayland(&mut client, 2, 0, &shm_bind).expect("bind shm");
        let (pipe_read, _pipe_write) = nix::unistd::pipe().expect("pipe backing");
        write_wayland_with_fd(
            &mut client,
            5,
            0,
            &shm_pool_request(6, 1024),
            pipe_read.as_raw_fd(),
        )
        .expect("create pipe pool");
        write_wayland(&mut client, 6, 0, &shm_buffer_request(7, 0, 16, 16, 64))
            .expect("pipe buffer");
        write_wayland(&mut client, 4, 1, &7u32.to_ne_bytes()).expect("attach pipe");
        write_wayland(&mut client, 4, 6, &[]).expect("commit pipe");
        endpoint.service().expect("service pipe");
        assert!(!endpoint.app_commit_ready());
        assert!(endpoint.take_window_facts().is_empty());

        // A valid buffer whose backing is truncated before the commit no
        // longer covers its range and must not become a window fact.
        let (mut endpoint, mut client) = wayland_app_pair();
        bind_wayland_app_objects(&mut client);
        bind_wayland_toplevel_role(&mut endpoint, &mut client, 4);
        write_wayland(&mut client, 2, 0, &shm_bind).expect("bind shm");
        let backing = pool_descriptor(16, 16).expect("backing");
        write_wayland_with_fd(
            &mut client,
            5,
            0,
            &shm_pool_request(6, 1024),
            backing.as_raw_fd(),
        )
        .expect("create pool");
        write_wayland(&mut client, 6, 0, &shm_buffer_request(7, 0, 16, 16, 64)).expect("buffer");
        endpoint.service().expect("service before truncate");
        nix::unistd::ftruncate(&backing, 16).expect("truncate backing");
        write_wayland(&mut client, 4, 1, &7u32.to_ne_bytes()).expect("attach truncated");
        write_wayland(&mut client, 4, 6, &[]).expect("commit truncated");
        endpoint.service().expect("service truncated");
        assert!(!endpoint.app_commit_ready());
        assert!(endpoint.take_window_facts().is_empty());
    }

    #[test]
    fn wayland_unreadable_or_unmappable_backing_does_not_produce_a_window_fact() {
        // A write-only regular file of sufficient length passes the type and
        // size checks but cannot back a product: the compositor cannot read
        // or map it.
        let (mut endpoint, mut client) = wayland_app_pair();
        bind_wayland_app_objects(&mut client);
        bind_wayland_toplevel_role(&mut endpoint, &mut client, 4);
        let mut shm_bind = Vec::new();
        shm_bind.extend_from_slice(&2u32.to_ne_bytes());
        shm_bind.extend_from_slice(&wl_string("wl_shm"));
        shm_bind.extend_from_slice(&1u32.to_ne_bytes());
        shm_bind.extend_from_slice(&5u32.to_ne_bytes());
        write_wayland(&mut client, 2, 0, &shm_bind).expect("bind shm");
        let path = temp_path("unreadable").join("pool");
        let write_only = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)
            .expect("write-only pool");
        write_only.set_len(4096).expect("pool size");
        write_wayland_with_fd(
            &mut client,
            5,
            0,
            &shm_pool_request(6, 4096),
            write_only.as_raw_fd(),
        )
        .expect("create unreadable pool");
        write_wayland(&mut client, 6, 0, &shm_buffer_request(7, 0, 16, 16, 64))
            .expect("unreadable buffer");
        write_wayland(&mut client, 4, 1, &7u32.to_ne_bytes()).expect("attach unreadable");
        write_wayland(&mut client, 4, 6, &[]).expect("commit unreadable");
        endpoint.service().expect("service unreadable");
        assert!(!endpoint.app_commit_ready());
        assert!(endpoint.take_window_facts().is_empty());
    }

    #[test]
    fn shm_backing_requires_an_exact_regular_readable_descriptor() {
        let path = temp_path("backing-type");
        let pool = path.join("pool");
        let write_only = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&pool)
            .expect("write-only file");
        write_only.set_len(4096).expect("size");
        assert_eq!(shm_backing_size(&write_only.into()), None);

        // A symlink is not a regular file even though its mode shares the
        // S_IFREG bits; its target length can satisfy the size check.
        let link = path.join("link");
        std::os::unix::fs::symlink("x".repeat(2000), &link).expect("symlink");
        let link_fd = nix::fcntl::open(
            &link,
            nix::fcntl::OFlag::O_PATH | nix::fcntl::OFlag::O_NOFOLLOW,
            nix::sys::stat::Mode::empty(),
        )
        .expect("symlink fd");
        let link_fd: std::os::fd::OwnedFd = unsafe { std::os::fd::FromRawFd::from_raw_fd(link_fd) };
        assert_eq!(shm_backing_size(&link_fd), None);

        let readable = pool_descriptor(16, 16).expect("memfd pool");
        assert_eq!(shm_backing_size(&readable), Some(1024));
    }

    #[test]
    fn wayland_buffer_survives_destroying_its_pool() {
        let (mut endpoint, mut client) = wayland_app_pair();
        bind_wayland_app_objects(&mut client);
        let pool_fd = bind_wayland_shm_objects(&mut client);
        bind_wayland_toplevel_role(&mut endpoint, &mut client, 4);
        // Destroy the pool object, then drop the client's descriptor copy:
        // the server's buffer must keep the backing alive on its own.
        write_wayland(&mut client, 6, 1, &[]).expect("destroy pool");
        drop(pool_fd);
        write_wayland(&mut client, 4, 1, &7u32.to_ne_bytes()).expect("attach");
        write_wayland(&mut client, 4, 6, &[]).expect("first commit");
        endpoint.service().expect("first service");
        write_wayland(&mut client, 4, 6, &[]).expect("second commit");
        endpoint.service().expect("second service");
        let facts = endpoint.take_window_facts();
        assert_eq!(facts.len(), 2, "the buffer stays usable after pool destroy");
        assert_eq!(facts[0].window, facts[1].window);
        assert_eq!(facts[0].view, facts[1].view);
        assert_eq!(facts[0].revision, 1);
        assert_eq!(facts[1].revision, 2);
        assert!(endpoint.app_commit_ready());
    }

    #[test]
    fn x11_setup_request_and_query_extension_have_real_wire_layout() {
        let setup = x11_setup_request(&[1, 2, 3, 4]);
        assert_eq!(setup[0], b'l');
        assert_eq!(&setup[2..4], &11u16.to_le_bytes());
        assert_eq!(&setup[6..8], &18u16.to_le_bytes());
        assert_eq!(&setup[8..10], &4u16.to_le_bytes());
        assert_eq!(&setup[10..12], &[0, 0]);
        let query = x11_query_extension_request("XFIXES");
        assert_eq!(query[0], 98);
        assert_eq!(&query[4..6], &6u16.to_le_bytes());
    }

    #[test]
    fn x11_setup_failure_reply_is_refused() {
        let (mut server, mut client) = UnixStream::pair().expect("socket pair");
        let mut reply = vec![0u8; 8];
        let reason = b"invalid authorization data";
        reply[1] = reason.len() as u8;
        reply[2..4].copy_from_slice(&11u16.to_le_bytes());
        reply[6..8].copy_from_slice(&((reason.len().div_ceil(4)) as u16).to_le_bytes());
        reply.extend_from_slice(reason);
        reply.resize(8 + reason.len().div_ceil(4) * 4, 0);
        server.write_all(&reply).expect("write reply");
        assert_eq!(
            read_x11_setup_reply(&mut client).expect("status 0 reply"),
            X11SetupReply::Failed {
                reason: "invalid authorization data".to_string()
            }
        );

        // A success reply carries the client's resource-id base so a real
        // peer can create a window the host can attribute to this launch.
        let (mut server, mut client) = UnixStream::pair().expect("socket pair");
        let mut success = vec![0u8; 8];
        success[0] = 1;
        success[6..8].copy_from_slice(&8u16.to_le_bytes());
        let mut body = vec![0u8; 32];
        body[4..8].copy_from_slice(&0x0040_0000u32.to_le_bytes());
        success.extend_from_slice(&body);
        server.write_all(&success).expect("write success");
        assert_eq!(
            read_x11_setup_reply(&mut client).expect("status 1 reply"),
            X11SetupReply::Success {
                resource_id_base: 0x0040_0000
            }
        );

        // Status 2 (Authenticate) and unknown statuses are protocol errors,
        // never a SetupFailed refusal.
        let (mut server, mut client) = UnixStream::pair().expect("socket pair");
        let mut authenticate = vec![0u8; 8];
        authenticate[0] = 2;
        server.write_all(&authenticate).expect("write authenticate");
        assert_eq!(
            read_x11_setup_reply(&mut client).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        // A status 0 failure without a reason is not a valid refusal.
        let (mut server, mut client) = UnixStream::pair().expect("socket pair");
        let reasonless = vec![0u8; 8];
        server.write_all(&reasonless).expect("write reasonless");
        assert_eq!(
            read_x11_setup_reply(&mut client).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}
