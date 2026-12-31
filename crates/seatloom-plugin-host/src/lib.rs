//! Candidate session extension host boundary for Seatloom.
//!
//! This crate implements the minimal session extension host described by the
//! candidate tiered validation direction (ADR-013 B). It is not the current
//! producer protocol, not a release commitment and not a public capability
//! announcement. A compositor may deploy the host inside its own graphical
//! session or ignore it; base producer access neither requires the host nor
//! authorizes extensions.
//!
//! The host owns per-instance call boundaries, quotas and lifecycle. It never
//! owns the window tree, pixels, input hit testing or any system capability:
//! the session compositor keeps Window/Surface ownership, domain capability
//! facts, visibility and the right to narrow projections and refuse plans.
//! System devices, trusted UI, authentication conclusions and cross-Domain
//! isolation stay with `seatloomd` and the trusted login authority.
//!
//! Represented operations follow the semantic session table: negotiation,
//! binding and permits, session view publication, entry invocation with plan
//! validation, and revocation with reconnect. Fields are semantic; no wire
//! format, transport or process layout is fixed here.

pub mod author;
pub mod capability;
pub mod host;
pub mod identity;
pub mod lifecycle;
pub mod limits;
pub mod manifest;
pub mod permit;
pub mod plan;
pub mod ticket;
pub mod view;

pub use capability::{
    negotiate, CapabilityOffer, Negotiation, NegotiationOffer, NegotiationRejection,
    NegotiationResult, OfferError, Version, VersionSet,
};
pub use host::{
    ActivateOutcome, ActivateReceipt, ActivateRejection, BindReceipt, BindRejection,
    EnableAuthorization, EnableReceipt, EnableRejection, EnableRequest, HostProfile,
    InstallOutcome, InstallReceipt, InstallRejection, NegotiationError, NegotiationOutcome,
    OverrunOutcome, PauseReceipt, PauseRejection, PublishedView, ReadTicketRequest,
    ReconnectReceipt, ReconnectRejection, ResumeReceipt, ResumeRejection, Revocation,
    RevocationCause, RevocationOutcome, RevocationScope, SafeModeReport, SessionHost,
    UnloadReceipt, UnloadRejection, UpdateFailure, VersionSwitchError, VersionSwitchOutcome,
    VersionUpdate, ViewRejection,
};
pub use identity::{
    ActionId, CapabilityGeneration, CapabilityId, ClockId, ConfigGeneration, ConfigRevision,
    ConnectionGeneration, EntryId, IdentifierError, InstanceGeneration, InstanceReference,
    MonotonicTick, NodeName, ObjectGeneration, ObjectReference, OutputViewReference, PackageId,
    ParamName, Purpose, ReadTicketId, RequestId, RequestRevision, SessionGeneration,
    SessionReference, SnapshotRevision, TargetGeneration, TargetReference,
};
pub use lifecycle::{
    InstanceLifecycle, InstanceState, LifecycleError, PauseReason, ResumeCheck, Transition,
};
pub use manifest::{
    CostDeclaration, EntryCategory, EntrySpec, Fallback, GraphDeclaration, GraphError,
    GraphNodeDeclaration, ManifestError, PackageManifest, PackageSignature, PackageVersion,
    ParamKind, ParamSchema, ParamSchemaError, ParamSpec, ViewField,
};
pub use permit::{Binding, CapabilityProjection, SessionTargetDirectory, TargetAvailability};
pub use plan::{
    AppliedPlan, ApplyOutcome, ApplyRejection, BorderSpec, Deadline, DecorationPlan,
    DispatchedCall, EffectPlan, ExtensionFailure, ExtensionPlan, ExtensionReply, GesturePlan,
    Invocation, InvocationOutcome, Keyframe, LayoutPlan, NotDispatchedReason, ParamMap, ParamValue,
    PlanBudget, PlanCandidate, PlanNode, PolicyDecision, PolicyPlan, ReplyBody, ReplyOutcome,
    ReplyRejection, ResourceLimit,
};
pub use ticket::{PixelRejection, ReadTicket, ReadTicketOutcome, SamplingRange, SettledRead};
pub use view::{
    ExtensionObject, ExtensionView, LogicalRect, ObjectCategory, SessionSnapshot, SurfaceReference,
    ViewError, ViewObject,
};
