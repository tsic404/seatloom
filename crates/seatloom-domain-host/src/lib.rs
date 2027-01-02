//! Seatloom managed-domain host boundary.
//!
//! This crate owns the contract state that must stay on the system side of a
//! managed login:
//!
//! - one current host generation per live domain, supervised by `seatloomd`
//!   (`host`);
//! - per-login Wayland and X11 endpoint publication, including the X07 bridge
//!   admission state (`endpoint`, `bridge`);
//! - protected endpoint queries and launch registration/read-back
//!   (`launch`, `service`).
//! - restricted render capability projection, frame sync/reclaim and effect
//!   catalog, package, policy and receipt state for managed hosts
//!   (`render_projection`, `effect_*`).
//!
//! The host process itself terminates Wayland and embeds `libxserver`; this
//! crate records what the system has proven about that process rather than
//! trusting what a client reports.

pub mod bridge;
pub mod domain;
pub mod effect_catalog;
pub mod effect_package;
pub mod effect_policy;
pub mod effect_registry;
pub mod endpoint;
pub mod generation;
pub mod geometry;
pub mod host;
pub mod host_runtime;
pub mod launch;
pub mod libxserver;
pub mod render_projection;
pub mod runtime;
pub mod service;
pub mod strict_json;
pub mod wire;
pub mod x11_origin;

mod effect_fixtures;

pub use bridge::{
    BridgeAnnouncement, BridgeEffect, BridgeError, BridgeInstance, BridgePrerequisites,
    BridgeSettings, BridgeState, BridgeStatus, GrantPermissions, HostBridge, LibraryCapabilities,
    PermissionDecision, SelectionKind, TargetSink, TransferId, PROFILE_CORE_MODERN,
    PROFILE_PRESENT_SOFTWARE, PROFILE_XI2_MODERN, REQUIRED_PROFILE_MASK, X07,
    X07_REQUIRED_PROFILE_MASK,
};
pub use endpoint::{Endpoint, EndpointError, EndpointSet, EndpointState, Protocol, PublicEndpoint};
pub use generation::{EndpointRef, HostGeneration, LaunchId, LaunchSlot};
pub use geometry::{logical_size, Point, Rect, Region, Size, Transform};
pub use host::{
    restricted_xauthority_path, HostBinding, HostError, HostLoss, HostRecord, HostReservation,
    HostScope, HostStart, HostSupervisor, ProcessIdentity, ProcessProofSource, RendererLoss,
    MAX_HOST_CREATIONS_PER_LOGIN,
};
pub use host_runtime::{
    CapabilitySnapshot, CatalogEntryView, FrameStatusQuery, HostRenderError, HostWindowStateReport,
    PackageEnableValidation, PackageView, SettingsRequest, SettingsResponse, WindowView,
};
pub use launch::{
    layout_generation_from_token, layout_generation_token, AuthorityView, ConfirmedLaunchAccess,
    ControlChannel, ControlPeer, EndpointView, HostAppAccess, HostEndpointAccess, HostWindowFact,
    InputGateEvidence, LaunchError, LaunchPhase, LaunchRequest, LaunchView, PreparedLaunch,
    PresentationCommit, Publisher, SessionBinding, SessionRole, SupervisedProcess,
    SupervisorBinding, SystemPresentationReceipt,
};
pub use libxserver::{
    probe_library, InstanceFactory, LinkedLibrary, SymbolTable, XserverError, XserverInstance,
    ABI_V2_SYMBOLS, HOST_INPUT_SYMBOL, HOST_KEYMAP_SYMBOL,
};
pub use runtime::DomainHostRuntime;
pub use service::{
    DomainHostService, EndpointReport, HostClock, LaunchQuery, ManualHostClock, ProcessProbe,
    StaticProcessProbe, SupervisedLaunchTarget, SystemHostClock,
};
pub use wire::{
    encode_xauthority_entry, match_confirmed_launch, parse_display_number, peer_process,
    prepare_restricted_xauthority, probe_wayland_listener, read_x11_query_extension_reply,
    read_x11_setup_reply, read_xauthority_cookie, x11_query_extension_request, x11_setup_request,
    x11_socket_path, WaylandEndpoint, WaylandWindowObservation, WaylandWindowRemoval,
    X11SetupReply, XAUTH_COOKIE_NAME,
};
pub use x11_origin::{
    OriginError, X11OriginAttributor, X11OriginBackend, X11WindowObservation, X11WindowRemoval,
};
