//! Capability probe and real in-process `libxserver` instance.
//!
//! The host process creates one ABI major 2 instance in the same process and
//! adopts connected X11 clients into it. Capability facts come from that
//! creation result: the requested profile mask is never copied back into the
//! reported capability unless the instance was actually created with it.
//! `xi2_modern` is ABI v2 profile bit 6 and is announced only when that bit was
//! created and the contemporary host input/keymap symbols resolve.

use std::fmt;
use std::os::fd::{BorrowedFd, FromRawFd, OwnedFd, RawFd};

use seatloom_protocol::{pixel_bytes_digest, pixel_content_digest};
use thiserror::Error;

use crate::bridge::{LibraryCapabilities, PROFILE_XI2_MODERN, REQUIRED_PROFILE_MASK};

/// The three ABI v2 connection-attribution entries the host needs before it
/// may attribute an X11 window fact to a confirmed launch. A library missing
/// any of them keeps the old fail-closed behaviour (no X11 window facts).
pub const ORIGIN_V2_SYMBOLS: [&str; 3] = [
    "xsv_adopt_application_ref_v2",
    "xsv_client_ref_state_v2",
    "xsv_next_event_origin_v2",
];
/// Lease return entry used to settle delivered `FRAME`/`BUFFER` snapshots.
pub const BUFFER_DONE_SYMBOL: &str = "xsv_buffer_done_v2";

const V2_OK: u32 = 0;
const V2_AGAIN: u32 = 1;
const V2_STALE: u32 = 4;
const BUFFER_PRESENTED: u32 = 1;
const BUFFER_DROPPED: u32 = 2;

pub const EVENT_TAG_SURFACE_UPSERT: u32 = 5;
pub const EVENT_TAG_SURFACE_HIDE: u32 = 6;
pub const EVENT_TAG_SURFACE_DESTROY: u32 = 7;
pub const EVENT_TAG_BUFFER: u32 = 8;
pub const EVENT_TAG_FRAME: u32 = 9;

const FRAME_FORMAT_BGRX8888: u32 = 1;
const FOURCC_XR24: u32 = 0x3432_5258;
const FOURCC_AR24: u32 = 0x3432_5241;

/// Contemporary host-input entry point in the public header. The removed
/// `xsv_submit_x05_input_v2` must not be substituted.
pub const HOST_INPUT_SYMBOL: &str = "xsv_submit_host_input_v2";
/// Contemporary host-keymap entry point in the public header.
pub const HOST_KEYMAP_SYMBOL: &str = "xsv_set_host_keymap_v2";
/// Symbols that prove an ABI major 2 instance can be created and drained.
pub const ABI_V2_SYMBOLS: [&str; 8] = [
    "xsv_abi_version_v2",
    "xsv_create_v2",
    "xsv_adopt_client_v2",
    "xsv_dispatch",
    "xsv_next_event_v2",
    "xsv_poll_fd",
    "xsv_stop",
    "xsv_destroy",
];

/// Resolver over the loaded library's exported symbols.
pub trait SymbolTable {
    fn resolve(&self, symbol: &str) -> bool;
}

/// Creates (and releases) one ABI v2 instance for capability probing.
pub trait InstanceFactory {
    /// Return the profile mask the library actually admitted, or `None` when
    /// no instance could be created.
    fn create_v2(&self, requested_profiles: u32) -> Option<u32>;
}

/// Probe the capabilities the host reports on its private channel.
///
/// A v1-only library or a failed instance creation never becomes ready. The
/// reported profile set is the mask the library actually admitted.
pub fn probe_library(
    symbols: &dyn SymbolTable,
    factory: &dyn InstanceFactory,
    requested_profiles: u32,
) -> LibraryCapabilities {
    if ABI_V2_SYMBOLS.iter().any(|symbol| !symbols.resolve(symbol)) {
        if symbols.resolve("xsv_create") {
            return LibraryCapabilities {
                library_present: true,
                abi_major: 1,
                ..LibraryCapabilities::default()
            };
        }
        return LibraryCapabilities::default();
    }
    let created_profiles = factory.create_v2(requested_profiles).unwrap_or(0);
    LibraryCapabilities {
        library_present: true,
        abi_major: 2,
        supported_profiles: created_profiles,
        submit_host_input_v2: symbols.resolve(HOST_INPUT_SYMBOL),
        set_host_keymap_v2: symbols.resolve(HOST_KEYMAP_SYMBOL),
        origin_attribution_v2: ORIGIN_V2_SYMBOLS
            .iter()
            .all(|symbol| symbols.resolve(symbol))
            && symbols.resolve(BUFFER_DONE_SYMBOL),
    }
}

/// Resolver for the statically linked `libxserver` ABI implementation.
#[derive(Debug, Default, Clone, Copy)]
pub struct LinkedLibrary;

impl SymbolTable for LinkedLibrary {
    fn resolve(&self, symbol: &str) -> bool {
        matches!(
            symbol,
            "xsv_abi_version_v2"
                | "xsv_create_v2"
                | "xsv_adopt_client_v2"
                | "xsv_dispatch"
                | "xsv_next_event_v2"
                | "xsv_poll_fd"
                | "xsv_stop"
                | "xsv_destroy"
                | HOST_INPUT_SYMBOL
                | HOST_KEYMAP_SYMBOL
                | BUFFER_DONE_SYMBOL
                | "xsv_adopt_application_ref_v2"
                | "xsv_client_ref_state_v2"
                | "xsv_next_event_origin_v2"
        ) || symbol == "xsv_create"
    }
}

impl InstanceFactory for LinkedLibrary {
    fn create_v2(&self, requested_profiles: u32) -> Option<u32> {
        let with_xi2 = requested_profiles & (REQUIRED_PROFILE_MASK | PROFILE_XI2_MODERN);
        if let Some(instance) = create_raw(with_xi2) {
            destroy_raw(instance);
            return Some(with_xi2);
        }
        let fallback = requested_profiles & REQUIRED_PROFILE_MASK;
        if fallback != with_xi2 {
            if let Some(instance) = create_raw(fallback) {
                destroy_raw(instance);
                return Some(fallback);
            }
        }
        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum XserverError {
    #[error("libxserver ABI v2 is unavailable")]
    AbiUnavailable,
    #[error("libxserver refused the requested profiles")]
    ProfilesUnavailable,
    #[error("libxserver instance creation failed ({0})")]
    CreateFailed(u32),
    #[error("libxserver client adoption failed ({0})")]
    AdoptFailed(u32),
    #[error("libxserver dispatch failed ({0})")]
    DispatchFailed(u32),
    #[error("libxserver event dequeue failed ({0})")]
    EventFailed(u32),
    #[error("libxserver lease return failed ({0})")]
    LeaseFailed(u32),
    #[error("libxserver instance was used off its owner thread")]
    WrongThread,
    #[error("libxserver host input failed ({0})")]
    HostInputFailed(u32),
}

/// Opaque connection reference issued by `xsv_adopt_application_ref_v2` for
/// one real X11 application connection of the current instance generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct X11ClientRef {
    pub instance_generation: u64,
    pub connection_ref: u64,
}

/// Liveness of an issued connection reference. Only `Live` (Setup completed
/// on a current-generation connection) may prove a window fact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum X11ClientRefState {
    Live,
    SetupPending,
    Stale,
    Invalid,
}

/// Connection attribution libxserver captured when an event was determined.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct X11EventOrigin {
    pub window_generation: u64,
    pub window_owner_ref: u64,
    pub request_client_ref: u64,
}

/// Owned payload of one drained v2 event. Frame pixels are digested before
/// the next ABI call invalidates the borrowed snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum X11OriginPayload {
    SurfaceUpsert {
        xid: u32,
        window_generation: u64,
        width: u32,
        height: u32,
    },
    SurfaceHide {
        xid: u32,
        window_generation: u64,
    },
    SurfaceDestroy {
        xid: u32,
        window_generation: u64,
    },
    Frame {
        surface: u64,
        window_generation: u64,
        xid: u32,
        frame_sequence: u64,
        width: u32,
        height: u32,
        stride_bytes: u32,
        content_digest: Option<u64>,
    },
    Buffer {
        surface: u64,
        window_generation: u64,
        xid: u32,
        frame_sequence: u64,
        width: u32,
        height: u32,
        stride_bytes: u32,
        fourcc: u32,
        content_digest: Option<u64>,
    },
    Other {
        tag: u32,
    },
}

/// One drained v2 event together with its origin record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct X11OriginEvent {
    pub instance_generation: u64,
    pub tag: u32,
    pub origin: X11EventOrigin,
    pub payload: X11OriginPayload,
    pub lease_token: Option<u64>,
}

/// One real ABI v2 `libxserver` instance owned by the host process.
pub struct XserverInstance {
    raw: *mut xserver::XsvInstance,
    profiles: u32,
    owner: std::thread::ThreadId,
}

impl fmt::Debug for XserverInstance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XserverInstance")
            .field("profiles", &self.profiles)
            .finish_non_exhaustive()
    }
}

impl XserverInstance {
    /// Create the real in-process instance and return the capabilities proven
    /// by that creation. XI2 is attempted first and falls back to the X07 core
    /// mask when the library refuses bit 6.
    pub fn create(
        width: u32,
        height: u32,
        cookie: &[u8],
    ) -> Result<(Self, LibraryCapabilities), XserverError> {
        let capabilities = probe_library(
            &LinkedLibrary,
            &LinkedLibrary,
            REQUIRED_PROFILE_MASK | PROFILE_XI2_MODERN,
        );
        if capabilities.abi_major != 2 {
            return Err(XserverError::AbiUnavailable);
        }
        if capabilities.supported_profiles & REQUIRED_PROFILE_MASK != REQUIRED_PROFILE_MASK {
            return Err(XserverError::ProfilesUnavailable);
        }
        let raw = create_raw_with_size(width, height, cookie, capabilities.supported_profiles)
            .ok_or(XserverError::CreateFailed(0))?;
        Ok((
            XserverInstance {
                raw,
                profiles: capabilities.supported_profiles,
                owner: std::thread::current().id(),
            },
            capabilities,
        ))
    }

    pub fn profiles(&self) -> u32 {
        self.profiles
    }

    pub fn poll_fd(&self) -> RawFd {
        xserver::xsv_poll_fd(self.raw)
    }

    pub fn adopt_client(&mut self, fd: RawFd) -> Result<(), XserverError> {
        self.check_owner()?;
        let status = xserver::xsv_adopt_client_v2(self.raw, fd, 1);
        if status == 0 {
            Ok(())
        } else {
            Err(XserverError::AdoptFailed(status))
        }
    }

    /// Adopt one connected application stream and issue its connection
    /// reference. On failure the descriptor is left for the caller to close.
    pub fn adopt_application_ref(&mut self, fd: RawFd) -> Result<X11ClientRef, XserverError> {
        self.check_owner()?;
        let mut reference = xserver::XsvClientRefV2 {
            size: std::mem::size_of::<xserver::XsvClientRefV2>() as u32,
            abi_version: 2,
            instance_generation: 0,
            connection_ref: 0,
        };
        let status = xserver::xsv_adopt_application_ref_v2(self.raw, fd, &mut reference);
        if status == V2_OK {
            Ok(X11ClientRef {
                instance_generation: reference.instance_generation,
                connection_ref: reference.connection_ref,
            })
        } else {
            Err(XserverError::AdoptFailed(status))
        }
    }

    /// Report whether an issued connection reference is still a live,
    /// current-generation connection that completed Setup.
    pub fn client_ref_state(
        &mut self,
        reference: X11ClientRef,
    ) -> Result<X11ClientRefState, XserverError> {
        self.check_owner()?;
        let raw = xserver::XsvClientRefV2 {
            size: std::mem::size_of::<xserver::XsvClientRefV2>() as u32,
            abi_version: 2,
            instance_generation: reference.instance_generation,
            connection_ref: reference.connection_ref,
        };
        let status = xserver::xsv_client_ref_state_v2(self.raw, &raw);
        Ok(match status {
            V2_OK => X11ClientRefState::Live,
            V2_AGAIN => X11ClientRefState::SetupPending,
            V2_STALE => X11ClientRefState::Stale,
            _ => X11ClientRefState::Invalid,
        })
    }

    /// Dequeue one v2 event with its origin attribution. Returns `None` when
    /// the committed queue is empty (`XSV_V2_AGAIN`). Any borrowed frame
    /// pixels are digested into the owned event before the next ABI call.
    pub fn next_origin_event(&mut self) -> Result<Option<X11OriginEvent>, XserverError> {
        self.check_owner()?;
        let mut event: xserver::XsvEventV2 = unsafe { std::mem::zeroed() };
        event.header.size = std::mem::size_of::<xserver::XsvEventV2>() as u32;
        event.header.abi_version = 2;
        let mut origin: xserver::XsvEventOriginV2 = unsafe { std::mem::zeroed() };
        origin.size = std::mem::size_of::<xserver::XsvEventOriginV2>() as u32;
        origin.abi_version = 2;
        let status = xserver::xsv_next_event_origin_v2(self.raw, &mut event, &mut origin);
        match status {
            V2_OK => {
                let drained = decode_origin_event(&event, &origin);
                close_event_fds(&event);
                Ok(Some(drained))
            }
            V2_AGAIN => Ok(None),
            other => Err(XserverError::EventFailed(other)),
        }
    }

    /// Return one delivered `FRAME`/`BUFFER` lease. A software `FRAME` holds
    /// no device work and requires `-1`.
    pub fn settle_lease(&mut self, token: u64, presented: bool) -> Result<(), XserverError> {
        self.check_owner()?;
        let outcome = if presented {
            BUFFER_PRESENTED
        } else {
            BUFFER_DROPPED
        };
        let status = xserver::xsv_buffer_done_v2(self.raw, token, outcome, -1);
        if status == V2_OK || status == V2_STALE {
            Ok(())
        } else {
            Err(XserverError::LeaseFailed(status))
        }
    }

    pub fn dispatch(&mut self, budget: u32) -> Result<(), XserverError> {
        self.check_owner()?;
        let status = xserver::xsv_dispatch(self.raw, budget);
        if status == 0 || status == 1 {
            Ok(())
        } else {
            Err(XserverError::DispatchFailed(status))
        }
    }

    /// Activate the X11 seat so the real core focus protocol can be used.
    pub fn activate_seat(&mut self) -> Result<(), XserverError> {
        self.check_owner()?;
        #[repr(C)]
        struct RawInput {
            size: u32,
            abi_version: u32,
            kind: u32,
            flags: u32,
            x: i32,
            y: i32,
            keycode: u32,
            button: u32,
            time: u64,
        }
        let input = RawInput {
            size: std::mem::size_of::<RawInput>() as u32,
            abi_version: 1,
            kind: 6,
            flags: 0,
            x: 0,
            y: 0,
            keycode: 0,
            button: 0,
            time: 0,
        };
        let status = xserver::xsv_inject_input(
            self.raw,
            (&input as *const RawInput).cast::<xserver::XsvInput>(),
        );
        if status == 0 {
            Ok(())
        } else {
            Err(XserverError::HostInputFailed(status))
        }
    }

    fn check_owner(&self) -> Result<(), XserverError> {
        if self.owner == std::thread::current().id() {
            Ok(())
        } else {
            Err(XserverError::WrongThread)
        }
    }
}

impl Drop for XserverInstance {
    fn drop(&mut self) {
        if self.owner != std::thread::current().id() || self.raw.is_null() {
            return;
        }
        let _ = xserver::xsv_stop(self.raw);
        let _ = xserver::xsv_destroy(self.raw);
    }
}

fn close_event_fds(event: &xserver::XsvEventV2) {
    let count = (event.header.fd_count as usize).min(event.header.fds.len());
    for fd in event.header.fds.iter().take(count) {
        let fd = *fd;
        if fd >= 0 {
            drop(unsafe { OwnedFd::from_raw_fd(fd) });
        }
    }
}

fn decode_origin_event(
    event: &xserver::XsvEventV2,
    origin: &xserver::XsvEventOriginV2,
) -> X11OriginEvent {
    let header = &event.header;
    let origin = X11EventOrigin {
        window_generation: origin.window_generation,
        window_owner_ref: origin.window_owner_ref,
        request_client_ref: origin.request_client_ref,
    };
    let (payload, lease_token) = match header.tag {
        EVENT_TAG_SURFACE_UPSERT => {
            let upsert = unsafe { event.payload.surface_upsert };
            (
                X11OriginPayload::SurfaceUpsert {
                    xid: upsert.xid,
                    window_generation: upsert.window_generation,
                    width: upsert.width,
                    height: upsert.height,
                },
                None,
            )
        }
        EVENT_TAG_SURFACE_HIDE => (
            X11OriginPayload::SurfaceHide {
                xid: header.xid,
                window_generation: header.object_generation,
            },
            None,
        ),
        EVENT_TAG_SURFACE_DESTROY => (
            X11OriginPayload::SurfaceDestroy {
                xid: header.xid,
                window_generation: header.object_generation,
            },
            None,
        ),
        EVENT_TAG_FRAME => {
            let frame = unsafe { event.payload.frame };
            let stride = frame.stride_bytes;
            let expected = u64::from(stride) * u64::from(frame.height);
            let content_digest = (frame.format == FRAME_FORMAT_BGRX8888
                && frame.width > 0
                && frame.height > 0
                && stride >= frame.width.saturating_mul(4)
                && frame.byte_len == expected
                && !frame.pixels.is_null())
            .then(|| {
                let slice =
                    unsafe { std::slice::from_raw_parts(frame.pixels, frame.byte_len as usize) };
                pixel_bytes_digest(slice)
            })
            .flatten();
            (
                X11OriginPayload::Frame {
                    surface: header.object_id,
                    window_generation: header.object_generation,
                    xid: header.xid,
                    frame_sequence: header.frame_sequence,
                    width: frame.width,
                    height: frame.height,
                    stride_bytes: stride,
                    content_digest,
                },
                Some(frame.token),
            )
        }
        EVENT_TAG_BUFFER => {
            let buffer = unsafe { event.payload.buffer };
            let stride = buffer.stride_bytes[0];
            let plane_fd_index = buffer.plane_fd_index[0] as usize;
            let fd_count = (header.fd_count as usize).min(header.fds.len());
            let content_digest = (matches!(buffer.fourcc, FOURCC_XR24 | FOURCC_AR24)
                && buffer.width > 0
                && buffer.height > 0
                && buffer.plane_count >= 1
                && plane_fd_index < fd_count
                && stride >= buffer.width.saturating_mul(4))
            .then(|| {
                let fd = header.fds[plane_fd_index];
                if fd < 0 {
                    return None;
                }
                let borrowed = unsafe { BorrowedFd::borrow_raw(fd) };
                let len = u64::from(stride) * u64::from(buffer.height);
                pixel_content_digest(borrowed, u64::from(buffer.offset_bytes[0]), len)
            })
            .flatten();
            (
                X11OriginPayload::Buffer {
                    surface: header.object_id,
                    window_generation: header.object_generation,
                    xid: header.xid,
                    frame_sequence: header.frame_sequence,
                    width: buffer.width,
                    height: buffer.height,
                    stride_bytes: stride,
                    fourcc: buffer.fourcc,
                    content_digest,
                },
                Some(buffer.token),
            )
        }
        tag => (X11OriginPayload::Other { tag }, None),
    };
    X11OriginEvent {
        instance_generation: header.instance_generation,
        tag: header.tag,
        origin,
        payload,
        lease_token,
    }
}

fn create_raw(profiles: u32) -> Option<*mut xserver::XsvInstance> {
    create_raw_with_size(1024, 768, &[0x5a; 32], profiles)
}

fn create_raw_with_size(
    width: u32,
    height: u32,
    cookie: &[u8],
    profiles: u32,
) -> Option<*mut xserver::XsvInstance> {
    if cookie.is_empty() || width == 0 || height == 0 {
        return None;
    }
    let cookie_pointer = cookie.as_ptr();
    let config = xserver::XsvCreateConfigV2 {
        size: std::mem::size_of::<xserver::XsvCreateConfigV2>() as u32,
        abi_version: 2,
        flags: 0,
        root_width: width,
        root_height: height,
        root_width_mm: 0,
        root_height_mm: 0,
        max_clients: 64,
        max_windows: 4096,
        max_pixmaps: 4096,
        max_bytes: 64 * 1024 * 1024,
        max_pending_events: 4096,
        max_fds: 256,
        max_xwm_resources: 4096,
        max_request_units: 0,
        max_output_bytes: 0,
        max_queued_input: 0,
        cookie_len: cookie.len() as u32,
        format_count: 0,
        reserved: 0,
        enabled_profiles: u64::from(profiles),
        max_buffer_bytes: 64 * 1024 * 1024,
        cookie: cookie_pointer,
        formats: std::ptr::null(),
        xresource_name_len: 0,
        xresource_name: std::ptr::null(),
    };
    let mut out = std::ptr::null_mut();
    let status = xserver::xsv_create_v2(&config, &mut out);
    (status == 0 && !out.is_null()).then_some(out)
}

fn destroy_raw(instance: *mut xserver::XsvInstance) {
    if instance.is_null() {
        return;
    }
    let _ = xserver::xsv_stop(instance);
    let _ = xserver::xsv_destroy(instance);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bridge::{
        BridgeAnnouncement, BridgePrerequisites, BridgeSettings, BridgeState, X07,
    };

    struct FixedSymbols(Vec<&'static str>);

    impl SymbolTable for FixedSymbols {
        fn resolve(&self, symbol: &str) -> bool {
            self.0.contains(&symbol)
        }
    }

    struct FixedFactory(Option<u32>);

    impl InstanceFactory for FixedFactory {
        fn create_v2(&self, _requested_profiles: u32) -> Option<u32> {
            self.0
        }
    }

    const COMPLETE: [&str; 9] = [
        "xsv_abi_version_v2",
        "xsv_create_v2",
        "xsv_adopt_client_v2",
        "xsv_dispatch",
        "xsv_next_event_v2",
        "xsv_poll_fd",
        "xsv_stop",
        "xsv_destroy",
        HOST_INPUT_SYMBOL,
    ];

    #[test]
    fn complete_v2_library_reports_created_profiles() {
        let symbols = FixedSymbols(COMPLETE.to_vec());
        let factory = FixedFactory(Some(REQUIRED_PROFILE_MASK));
        let capabilities = probe_library(&symbols, &factory, REQUIRED_PROFILE_MASK);
        assert_eq!(capabilities.abi_major, 2);
        assert!(capabilities.submit_host_input_v2);
        assert!(!capabilities.set_host_keymap_v2);
        assert_eq!(capabilities.supported_profiles, REQUIRED_PROFILE_MASK);
        let status = X07 {
            settings: BridgeSettings { enabled: true },
            capabilities,
            prerequisites: BridgePrerequisites::all_current(),
            announcement: BridgeAnnouncement::default(),
        }
        .evaluate();
        assert_eq!(status.state, BridgeState::Unavailable);
        assert_eq!(status.reason.as_deref(), Some("unsupported"));
    }

    #[test]
    fn missing_host_input_symbol_is_unsupported() {
        let mut symbols = COMPLETE.to_vec();
        symbols.retain(|symbol| *symbol != HOST_INPUT_SYMBOL);
        symbols.push(HOST_KEYMAP_SYMBOL);
        let capabilities = probe_library(
            &FixedSymbols(symbols),
            &FixedFactory(Some(REQUIRED_PROFILE_MASK | PROFILE_XI2_MODERN)),
            REQUIRED_PROFILE_MASK | PROFILE_XI2_MODERN,
        );
        let status = X07 {
            settings: BridgeSettings { enabled: true },
            capabilities,
            prerequisites: BridgePrerequisites::all_current(),
            announcement: BridgeAnnouncement::default(),
        }
        .evaluate();
        assert_eq!(status.state, BridgeState::Unavailable);
        assert_eq!(status.reason.as_deref(), Some("unsupported"));
        assert!(!status.announces_xi2_modern);
    }

    #[test]
    fn created_profile_mask_controls_xi2_announcement() {
        let symbols = FixedSymbols(
            COMPLETE
                .iter()
                .copied()
                .chain(std::iter::once(HOST_KEYMAP_SYMBOL))
                .collect(),
        );
        let without_xi2 = probe_library(
            &symbols,
            &FixedFactory(Some(REQUIRED_PROFILE_MASK)),
            REQUIRED_PROFILE_MASK | PROFILE_XI2_MODERN,
        );
        let status = X07 {
            settings: BridgeSettings { enabled: true },
            capabilities: without_xi2,
            prerequisites: BridgePrerequisites::all_current(),
            announcement: BridgeAnnouncement::proven(),
        }
        .evaluate();
        assert_eq!(status.state, BridgeState::Ready);
        assert!(!status.announces_xi2_modern);

        let with_xi2 = probe_library(
            &symbols,
            &FixedFactory(Some(REQUIRED_PROFILE_MASK | PROFILE_XI2_MODERN)),
            REQUIRED_PROFILE_MASK | PROFILE_XI2_MODERN,
        );
        let status = X07 {
            settings: BridgeSettings { enabled: true },
            capabilities: with_xi2,
            prerequisites: BridgePrerequisites::all_current(),
            announcement: BridgeAnnouncement::proven(),
        }
        .evaluate();
        assert!(status.announces_x07);
        assert!(status.announces_xi2_modern);
    }

    #[test]
    fn failed_creation_never_reports_requested_profiles() {
        let capabilities = probe_library(
            &FixedSymbols(COMPLETE.to_vec()),
            &FixedFactory(None),
            REQUIRED_PROFILE_MASK,
        );
        assert_eq!(capabilities.abi_major, 2);
        assert_eq!(capabilities.supported_profiles, 0);
    }

    #[test]
    fn v1_only_library_does_not_become_managed_ready() {
        let capabilities = probe_library(
            &FixedSymbols(vec!["xsv_create"]),
            &FixedFactory(Some(REQUIRED_PROFILE_MASK)),
            REQUIRED_PROFILE_MASK,
        );
        assert_eq!(capabilities.abi_major, 1);
        assert_eq!(capabilities.supported_profiles, 0);
        assert!(!capabilities.submit_host_input_v2);
    }

    #[test]
    fn origin_attribution_requires_all_three_entries_and_lease_return() {
        let complete: Vec<&'static str> = COMPLETE
            .iter()
            .copied()
            .chain(std::iter::once(HOST_KEYMAP_SYMBOL))
            .chain(ORIGIN_V2_SYMBOLS)
            .chain(std::iter::once(BUFFER_DONE_SYMBOL))
            .collect();
        let capabilities = probe_library(
            &FixedSymbols(complete.clone()),
            &FixedFactory(Some(REQUIRED_PROFILE_MASK)),
            REQUIRED_PROFILE_MASK,
        );
        assert!(capabilities.origin_attribution_v2);

        for missing in ORIGIN_V2_SYMBOLS
            .iter()
            .copied()
            .chain(std::iter::once(BUFFER_DONE_SYMBOL))
        {
            let symbols: Vec<&'static str> = complete
                .iter()
                .copied()
                .filter(|symbol| *symbol != missing)
                .collect();
            let capabilities = probe_library(
                &FixedSymbols(symbols),
                &FixedFactory(Some(REQUIRED_PROFILE_MASK)),
                REQUIRED_PROFILE_MASK,
            );
            assert_eq!(capabilities.abi_major, 2);
            assert!(
                !capabilities.origin_attribution_v2,
                "{missing} was not required"
            );
        }
    }

    #[test]
    fn linked_instance_creates_with_real_profiles() {
        let (instance, capabilities) =
            XserverInstance::create(320, 240, &[7; 32]).expect("real instance");
        assert_eq!(capabilities.abi_major, 2);
        assert_ne!(capabilities.supported_profiles & REQUIRED_PROFILE_MASK, 0);
        assert_ne!(instance.profiles() & REQUIRED_PROFILE_MASK, 0);
    }
}
