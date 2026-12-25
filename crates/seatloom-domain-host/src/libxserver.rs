//! Capability probe and real in-process `libxserver` instance.
//!
//! The host process creates one ABI major 2 instance in the same process and
//! adopts connected X11 clients into it. Capability facts come from that
//! creation result: the requested profile mask is never copied back into the
//! reported capability unless the instance was actually created with it.
//! `xi2_modern` is ABI v2 profile bit 6 and is announced only when that bit was
//! created and the contemporary host input/keymap symbols resolve.

use std::fmt;
use std::os::unix::io::RawFd;

use thiserror::Error;

use crate::bridge::{LibraryCapabilities, PROFILE_XI2_MODERN, REQUIRED_PROFILE_MASK};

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
    #[error("libxserver instance was used off its owner thread")]
    WrongThread,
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

    pub fn dispatch(&mut self, budget: u32) -> Result<(), XserverError> {
        self.check_owner()?;
        let status = xserver::xsv_dispatch(self.raw, budget);
        if status == 0 || status == 1 {
            Ok(())
        } else {
            Err(XserverError::DispatchFailed(status))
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
    fn linked_instance_creates_with_real_profiles() {
        let (instance, capabilities) =
            XserverInstance::create(320, 240, &[7; 32]).expect("real instance");
        assert_eq!(capabilities.abi_major, 2);
        assert_ne!(capabilities.supported_profiles & REQUIRED_PROFILE_MASK, 0);
        assert_ne!(instance.profiles() & REQUIRED_PROFILE_MASK, 0);
    }
}
