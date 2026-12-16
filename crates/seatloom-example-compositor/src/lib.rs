//! Reference client compositor built on the Seatloom compositor SDK.
//!
//! The example demonstrates the announced producer surface end to end:
//! connect, enumerate authorized outputs, snapshot each output's capabilities,
//! import a full-frame Buffer, submit it, consume the settlement events in
//! order, retire the Buffer and disconnect or reconnect. Tiers that are still
//! candidates or have no evidence are refused with a stable reason instead of
//! being advertised; see [`capability`] and [`evidence`].

pub mod capability;
pub mod evidence;
pub mod session;
pub mod settlement;

pub use capability::{Admission, Announced, Refresh, Refusal, Tier};
pub use evidence::{BackendLabel, PresentationEvidence};
pub use session::{
    CompositorSession, ImportedFrame, OutputSnapshot, SessionError, StoragePattern, TierAttempt,
};
pub use settlement::{RequestKind, RequestSettlement, SettlementError, SettlementLedger, Terminal};
