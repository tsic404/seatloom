//! Seatloom system compositor daemon.
//!
//! The daemon runs the control-plane engine behind two local endpoints: a
//! `SOCK_SEQPACKET` producer endpoint carrying the record protocol, and a
//! protected `SOCK_STREAM` control endpoint used by the login authority and
//! the service manager to grant logins, issue one-time credentials and revoke
//! domains.

pub mod control;
pub mod display_manager;
pub mod effect;
pub mod multi_seat;
pub mod package;
pub mod proc;
pub mod server;
pub mod starter;
pub mod support_info;
pub mod vt;

pub use control::{ControlRequest, ControlResponse};
pub use server::{
    apply_input_startup, input_startup_for_devices, input_startup_policy, pump_input, start,
    start_with_backend, start_with_backend_mode, start_with_vt_proof, DaemonConfig, DaemonHandle,
    DeviceInputSink, InputStartup,
};
