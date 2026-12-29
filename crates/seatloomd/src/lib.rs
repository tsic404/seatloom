//! Seatloom system compositor daemon.
//!
//! The daemon runs the control-plane engine behind two local endpoints: a
//! `SOCK_SEQPACKET` producer endpoint carrying the record protocol, and a
//! protected `SOCK_STREAM` control endpoint used by the login authority and
//! the service manager to grant logins, issue one-time credentials and revoke
//! domains.

pub mod account_authority;
pub mod account_history;
pub mod account_store;
pub mod anchor;
pub mod anchor_start;
pub mod authority;
pub mod cleanup;
pub mod composition;
pub mod config_records;
pub mod control;
pub mod deployment;
pub mod display_manager;
pub mod domain;
pub mod domain_supervision;
pub mod effect;
pub mod frame_scheduling;
pub mod gpu_workers;
pub mod install_config;
pub mod logind;
pub mod managed;
pub mod managed_session;
pub mod multi_seat;
pub mod package;
pub mod proc;
pub mod render_plane;
pub mod render_workers;
pub mod rescue;
pub mod revocation;
pub mod server;
pub mod starter;
pub mod support_info;
pub mod vt;

pub use composition::{apply_composition_mode, DEFAULT_COMPOSITION_MODE};
pub use control::{ControlRequest, ControlResponse};
pub use server::{
    apply_input_startup, input_startup_for_devices, input_startup_policy, pump_input, start,
    start_with_backend, start_with_backend_mode, DaemonConfig, DaemonHandle, DeviceInputSink,
    InputStartup,
};
