//! Seatloom narrow login authority proxy.
//!
//! The crate owns the frozen version 1 delegation wire protocol between the
//! daemon (`M-5`), the single machine-wide `seatloom-logind` service and the
//! daemon's trusted start entry, together with the kernel and system-manager
//! peer proofs both receivers check before accepting a record. The proxy only
//! forwards one unexpired binding request; challenge secrets and PAM handles
//! never cross its wire format.

pub mod client;
pub mod diagnostics;
pub mod listener;
pub mod proxy;
pub mod systemd;
pub mod trust;
pub mod wire;

pub use diagnostics::{DiagnosticRecord, Diagnostics};
pub use wire::{monotonic_now_ns, DelegateDecision, DelegateError, RequestFields, WireError};
