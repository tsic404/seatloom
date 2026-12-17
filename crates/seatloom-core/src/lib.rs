//! Seatloom control plane and producer protocol state.

pub mod backend;
pub mod capability;
pub mod credential;
pub mod diagnostic;
pub mod dl;
pub mod drm;
pub mod engine;
pub mod input;
pub mod input_device;
pub mod ledger;
pub mod lifecycle;
pub mod measure;
pub mod model;
pub mod presentation;
pub mod render;
pub mod session;
pub mod support;
pub mod system;
pub mod trusted_ui;
pub mod write_gate;

pub use backend::{
    BackendDecision, BackendError, BackendFrame, EvidenceBackend, FlipCompletion, FlipEvidence,
    HeadlessBackend, PlaneState, PlaneType, PresentationBackend, ProbedPaths, QueuedBackend,
    RejectingBackend, ScanoutStopEvidence, TrustedLayerDescriptor, VblankStamp,
};
pub use capability::{Evidence, GateDecision, SpecStatus, Tier, TierSpec};
pub use credential::{CredentialClaims, CredentialError, CredentialSigner};
pub use diagnostic::{
    DiagnosticTrace, EvidenceKind, TraceError, TraceEvent, TraceName, TraceResult, TraceStage,
    EVENT_SCHEMA_VERSION,
};
pub use drm::{DrmKmsBackend, DrmKmsDevice, FramebufferId, KmsOps, KmsOutput, PlaneRequest};
pub use engine::{DeviceInputDelivery, Engine, HandleOutcome, Inbound};
pub use input::{
    DropReason, InputEvent, InputKind, InputPayload, InputRouter, InputTrust, RouteDecision,
    RouteTarget, TouchPhase,
};
pub use input_device::{
    pointer_absolute_event, pointer_relative_event, touch_event, DeviceEvent, InputSource,
    LibInputSource,
};
pub use ledger::{
    ConsumerKind, DiscardOutcome, FlipOutcome, FrameLedger, FrameMeta, HardwareFlipEvidence,
    LedgerError, ReaderEvidence, ReaderTicket, ReuseOutcome, SettleOutcome, TicketLedger,
    TicketStatus,
};
pub use lifecycle::{
    AuthorityRecoveryProof, DeviceResumeProof, FirstFrameProof, LifecycleReason, LifecycleStep,
    ResumeTarget, RetireTarget, SeatLifecycle, SeatState, TransitionProof,
};
pub use measure::{
    frames_from_events, report_from_frames, report_from_trace, EvidenceState, FrameMeasure,
    LatencyStats, MeasurementReport,
};
pub use model::*;
pub use presentation::{
    select_path, FlowError, FrameCandidate, OutputCapabilities, OutputFormats, PresentationFlow,
    PresentationPath, PresentationState, SelectionFailure,
};
pub use session::{SeatDevice, SeatDeviceOpener, SeatSession, SessionEvent, SessionRequest};
pub use support::{
    SupportOutput, SupportReport, SupportSeat, SupportTier, TierDecision, SUPPORT_SCHEMA_VERSION,
};
pub use system::{OutputHandle, RouteFacts, SystemSeat};
pub use trusted_ui::{
    TrustedLayer, TrustedLayerKind, TrustedLayerSpec, TrustedRequirement, TrustedUiError,
    TrustedUiState,
};
pub use write_gate::{QuarantineReason, WriteGate, WriteGateError};
