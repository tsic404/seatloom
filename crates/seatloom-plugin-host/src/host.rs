//! Session host state for extension instances inside one compositor session.
//!
//! The host checks per-instance call boundaries, quotas and lifecycle. It
//! never owns the window tree, input hits, visibility, pixels or any system
//! capability: Window/Surface facts, capability projections and plan
//! application stay with the session compositor, and system devices, trusted
//! UI and authentication conclusions never pass through here.

use std::collections::{BTreeMap, BTreeSet};

use crate::capability::{
    ids, negotiate as negotiate_offers, Negotiation, NegotiationOffer, NegotiationRejection,
    NegotiationResult, OfferError, Version,
};
use crate::identity::{
    CapabilityGeneration, CapabilityId, ClockId, ConfigGeneration, ConfigRevision,
    ConnectionGeneration, EntryId, InstanceGeneration, InstanceReference, MonotonicTick,
    ObjectGeneration, ObjectReference, PackageId, Purpose, ReadTicketId, RequestId,
    RequestRevision, SessionGeneration, SessionReference, SnapshotRevision, TargetGeneration,
    TargetReference,
};
use crate::lifecycle::{
    InstanceLifecycle, InstanceState, LifecycleError, PauseReason, ResumeCheck,
};
use crate::limits::HostLimits;
use crate::manifest::{
    EntryCategory, EntrySpec, GraphError, ManifestError, PackageManifest, PackageVersion,
};
use crate::permit::{Binding, SessionTargetDirectory, TargetAvailability};
use crate::plan::{
    validate_plan, AppliedPlan, ApplyOutcome, ApplyRejection, DispatchedCall, ExtensionPlan,
    ExtensionReply, Invocation, InvocationOutcome, NotDispatchedReason, PlanBudget, PlanCandidate,
    PlanError, PolicyDecision, ReplyBody, ReplyOutcome, ReplyRejection,
};
use crate::ticket::{PixelRejection, ReadTicket, ReadTicketOutcome, SamplingRange, SettledRead};
use crate::view::{ExtensionView, SessionSnapshot, ViewError};

/// Host-side offer and shared clock reported during negotiation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostProfile {
    pub clock: ClockId,
    pub offer: NegotiationOffer,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InstallRejection {
    #[error("manifest is invalid: {0}")]
    Manifest(#[from] ManifestError),
    #[error("host already holds the limit of {limit} instances")]
    TooManyInstances { limit: usize },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallReceipt {
    pub instance: InstanceReference,
    pub package_id: PackageId,
    pub version: PackageVersion,
    pub state: InstanceState,
    pub signature_recorded: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallOutcome {
    /// Validation passed; the instance exists and stays disabled by default.
    Disabled(InstallReceipt),
    /// Validation failed; no instance was created.
    Rejected(InstallRejection),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnableAuthorization {
    Granted,
    Denied,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnableRequest {
    pub instance: InstanceReference,
    pub authorization: EnableAuthorization,
    pub instance_generation: InstanceGeneration,
    pub config_generation: ConfigGeneration,
    pub config_revision: ConfigRevision,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnableReceipt {
    pub instance: InstanceReference,
    pub instance_generation: InstanceGeneration,
    pub config_generation: ConfigGeneration,
    pub config_revision: ConfigRevision,
    pub state: InstanceState,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EnableRejection {
    #[error("unknown instance {0:?}")]
    UnknownInstance(InstanceReference),
    #[error("enable authorization was denied")]
    AuthorizationDenied,
    #[error("lifecycle: {0}")]
    Lifecycle(#[from] LifecycleError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivateReceipt {
    pub instance: InstanceReference,
    pub instance_generation: InstanceGeneration,
    pub config_generation: ConfigGeneration,
    pub config_revision: ConfigRevision,
    pub state: InstanceState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActivateOutcome {
    Active(ActivateReceipt),
    StartFailed {
        instance: InstanceReference,
        state: InstanceState,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ActivateRejection {
    #[error("unknown instance {0:?}")]
    UnknownInstance(InstanceReference),
    #[error("lifecycle: {0}")]
    Lifecycle(#[from] LifecycleError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NegotiationOutcome {
    Enabled {
        session: SessionReference,
        session_generation: SessionGeneration,
        version: Version,
        capabilities: Vec<CapabilityId>,
    },
    Disabled {
        session: SessionReference,
        session_generation: SessionGeneration,
        reason: NegotiationRejection,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NegotiationError {
    #[error("unknown instance {0:?}")]
    UnknownInstance(InstanceReference),
    #[error("negotiation offer is invalid: {0}")]
    Offer(#[from] OfferError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindReceipt {
    pub instance: InstanceReference,
    pub instance_generation: InstanceGeneration,
    pub target: TargetReference,
    pub target_generation: TargetGeneration,
    pub capability_generation: CapabilityGeneration,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BindRejection {
    #[error("unknown instance {0:?}")]
    UnknownInstance(InstanceReference),
    #[error("instance is not active")]
    InstanceNotActive,
    #[error("negotiation is not enabled")]
    NegotiationDisabled,
    #[error("instance generation does not match")]
    GenerationMismatch,
    #[error("binding projection does not match the instance")]
    ProjectionMismatch,
    #[error("binding entry is not declared by the package")]
    UnknownEntry,
    #[error("target is unavailable")]
    TargetUnavailable,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PublishedView {
    pub instance: InstanceReference,
    pub snapshot_revision: SnapshotRevision,
    pub view: ExtensionView,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ViewRejection {
    #[error("unknown instance {0:?}")]
    UnknownInstance(InstanceReference),
    #[error("instance is not active")]
    InstanceNotActive,
    #[error("instance has no active binding")]
    NotBound,
    #[error("snapshot revision must be newer than the published view")]
    StaleSnapshot,
    #[error("session view is invalid: {0}")]
    View(#[from] ViewError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationCause {
    Lock,
    Deactivated,
    Disconnected,
    ObjectRetired,
    CapabilityWithdrawn,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RevocationScope {
    Session,
    Instance(InstanceReference),
    Object(ObjectReference),
    Capability {
        instance: InstanceReference,
        entry: EntryId,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Revocation {
    pub cause: RevocationCause,
    pub scope: RevocationScope,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationOutcome {
    pub cause: RevocationCause,
    pub scope: RevocationScope,
    pub voided_requests: Vec<RequestId>,
    pub disabled_instances: Vec<InstanceReference>,
    pub retained_tickets: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReconnectRejection {
    #[error("reconnect requires a fresh connection generation")]
    ConnectionNotFresh,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconnectReceipt {
    pub session: SessionReference,
    pub session_generation: SessionGeneration,
    pub connection: ConnectionGeneration,
    pub disabled_instances: Vec<InstanceReference>,
    pub voided_requests: Vec<RequestId>,
    pub retained_tickets: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UpdateFailure {
    #[error("new manifest is invalid: {0}")]
    InvalidManifest(#[from] ManifestError),
    #[error("new instance was not prevalidated for migration")]
    NotPrevalidated,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionUpdate {
    pub manifest: PackageManifest,
    pub config_generation: ConfigGeneration,
    pub config_revision: ConfigRevision,
    pub prevalidated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VersionSwitchOutcome {
    Switched(ActivateReceipt),
    OldVersionKept {
        instance: InstanceReference,
        package_version: PackageVersion,
        reason: UpdateFailure,
    },
    FallbackBase {
        instance: InstanceReference,
        reason: UpdateFailure,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VersionSwitchError {
    #[error("unknown instance {0:?}")]
    UnknownInstance(InstanceReference),
    #[error("lifecycle: {0}")]
    Lifecycle(#[from] LifecycleError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PauseReceipt {
    pub instance: InstanceReference,
    pub reason: PauseReason,
    pub state: InstanceState,
    pub voided_requests: Vec<RequestId>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PauseRejection {
    #[error("unknown instance {0:?}")]
    UnknownInstance(InstanceReference),
    #[error("lifecycle: {0}")]
    Lifecycle(#[from] LifecycleError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResumeReceipt {
    pub instance: InstanceReference,
    pub state: InstanceState,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ResumeRejection {
    #[error("unknown instance {0:?}")]
    UnknownInstance(InstanceReference),
    #[error("current permit and budget were not rechecked")]
    NotCurrent,
    #[error("lifecycle: {0}")]
    Lifecycle(#[from] LifecycleError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OverrunOutcome {
    Paused {
        instance: InstanceReference,
        state: InstanceState,
    },
    Disabled {
        instance: InstanceReference,
        state: InstanceState,
        effects_sealed: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafeModeReport {
    pub disabled_instances: Vec<InstanceReference>,
    pub voided_requests: Vec<RequestId>,
    pub retained_tickets: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnloadReceipt {
    pub instance: InstanceReference,
    pub state: InstanceState,
    pub remaining_instances: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UnloadRejection {
    #[error("unknown instance {0:?}")]
    UnknownInstance(InstanceReference),
    #[error("lifecycle: {0}")]
    Lifecycle(#[from] LifecycleError),
}

#[derive(Debug, Clone, PartialEq)]
pub struct ReadTicketRequest {
    pub instance: InstanceReference,
    pub instance_generation: InstanceGeneration,
    pub object: ObjectReference,
    pub object_generation: ObjectGeneration,
    pub purpose: Purpose,
    pub sampling: SamplingRange,
}

struct HeldTicket {
    ticket: ReadTicket,
    settled: bool,
}

struct InstanceRecord {
    manifest: PackageManifest,
    lifecycle: InstanceLifecycle,
    instance_generation: Option<InstanceGeneration>,
    config_generation: Option<ConfigGeneration>,
    config_revision: Option<ConfigRevision>,
    negotiation: Option<Negotiation>,
    binding: Option<Binding>,
    view: Option<ExtensionView>,
    pending: BTreeMap<RequestId, DispatchedCall>,
    completed: BTreeMap<RequestId, DispatchedCall>,
    voided: BTreeSet<RequestId>,
    last_dispatched: BTreeMap<(EntryId, ObjectReference), (ConfigRevision, RequestRevision)>,
    last_applied: BTreeMap<(EntryId, ObjectReference), (ConfigRevision, RequestRevision)>,
}

impl InstanceRecord {
    fn activation_receipt(&self, instance: InstanceReference) -> ActivateReceipt {
        ActivateReceipt {
            instance,
            instance_generation: self
                .instance_generation
                .expect("an active instance carries a generation"),
            config_generation: self
                .config_generation
                .expect("an active instance carries a config generation"),
            config_revision: self
                .config_revision
                .expect("an active instance carries a config revision"),
            state: self.lifecycle.state(),
        }
    }
}

/// One compositor session's view of the extension host.
pub struct SessionHost {
    limits: HostLimits,
    profile: HostProfile,
    session: SessionReference,
    session_generation: SessionGeneration,
    connection: ConnectionGeneration,
    directory: SessionTargetDirectory,
    instances: BTreeMap<InstanceReference, InstanceRecord>,
    next_instance: u64,
    revoked_capability_generations: BTreeSet<CapabilityGeneration>,
    retired_objects: BTreeSet<ObjectReference>,
    tickets: BTreeMap<ReadTicketId, HeldTicket>,
    next_ticket: u64,
}

impl SessionHost {
    pub fn new(
        limits: HostLimits,
        profile: HostProfile,
        session: SessionReference,
        session_generation: SessionGeneration,
        connection: ConnectionGeneration,
    ) -> Self {
        Self {
            limits,
            profile,
            session,
            session_generation,
            connection,
            directory: SessionTargetDirectory::new(session, session_generation),
            instances: BTreeMap::new(),
            next_instance: 1,
            revoked_capability_generations: BTreeSet::new(),
            retired_objects: BTreeSet::new(),
            tickets: BTreeMap::new(),
            next_ticket: 1,
        }
    }

    pub fn limits(&self) -> &HostLimits {
        &self.limits
    }

    pub fn session(&self) -> SessionReference {
        self.session
    }

    pub fn session_generation(&self) -> SessionGeneration {
        self.session_generation
    }

    pub fn connection(&self) -> ConnectionGeneration {
        self.connection
    }

    pub fn instance_count(&self) -> usize {
        self.instances.len()
    }

    pub fn instance_state(&self, instance: InstanceReference) -> Option<InstanceState> {
        self.instances
            .get(&instance)
            .map(|record| record.lifecycle.state())
    }

    pub fn instance_manifest(&self, instance: InstanceReference) -> Option<&PackageManifest> {
        self.instances.get(&instance).map(|record| &record.manifest)
    }

    pub fn active_view(&self, instance: InstanceReference) -> Option<&ExtensionView> {
        self.instances
            .get(&instance)
            .and_then(|record| record.view.as_ref())
    }

    /// Compositor fact: a target is available in the current session.
    pub fn register_target(&mut self, target: TargetReference, generation: TargetGeneration) {
        self.directory.register(target, generation);
    }

    /// Compositor fact: a target left the current session.
    pub fn revoke_target(&mut self, target: TargetReference) {
        self.directory.revoke(target);
    }

    /// Register a package. Registration validates declarations and never
    /// activates anything: valid packages stay disabled, invalid ones are not
    /// instantiated, and a recorded signature is not a permit.
    pub fn install(&mut self, manifest: PackageManifest) -> InstallOutcome {
        if let Err(error) = manifest.validate(&self.limits) {
            let mut staged = InstanceLifecycle::staged();
            let _ = staged.validate(false);
            return InstallOutcome::Rejected(InstallRejection::Manifest(error));
        }
        if self.instances.len() >= self.limits.max_instances {
            return InstallOutcome::Rejected(InstallRejection::TooManyInstances {
                limit: self.limits.max_instances,
            });
        }
        let Some(reference) = InstanceReference::from_raw(self.next_instance) else {
            unreachable!("instance references start at one")
        };
        self.next_instance += 1;
        let mut lifecycle = InstanceLifecycle::staged();
        lifecycle
            .validate(true)
            .expect("a staged instance accepts validation");
        let receipt = InstallReceipt {
            instance: reference,
            package_id: manifest.package_id.clone(),
            version: manifest.version,
            state: lifecycle.state(),
            signature_recorded: manifest.signature.is_some(),
        };
        self.instances.insert(
            reference,
            InstanceRecord {
                manifest,
                lifecycle,
                instance_generation: None,
                config_generation: None,
                config_revision: None,
                negotiation: None,
                binding: None,
                view: None,
                pending: BTreeMap::new(),
                completed: BTreeMap::new(),
                voided: BTreeSet::new(),
                last_dispatched: BTreeMap::new(),
                last_applied: BTreeMap::new(),
            },
        );
        InstallOutcome::Disabled(receipt)
    }

    /// Explicit enable request. Without authorization the instance stays
    /// disabled; with authorization it moves to loading.
    pub fn enable(&mut self, request: EnableRequest) -> Result<EnableReceipt, EnableRejection> {
        let record = self
            .instances
            .get_mut(&request.instance)
            .ok_or(EnableRejection::UnknownInstance(request.instance))?;
        if request.authorization != EnableAuthorization::Granted {
            return Err(EnableRejection::AuthorizationDenied);
        }
        record
            .lifecycle
            .request_load(true)
            .map_err(EnableRejection::Lifecycle)?;
        record.instance_generation = Some(request.instance_generation);
        record.config_generation = Some(request.config_generation);
        record.config_revision = Some(request.config_revision);
        record.binding = None;
        record.view = None;
        record.last_dispatched.clear();
        record.last_applied.clear();
        Ok(EnableReceipt {
            instance: request.instance,
            instance_generation: request.instance_generation,
            config_generation: request.config_generation,
            config_revision: request.config_revision,
            state: record.lifecycle.state(),
        })
    }

    /// Finish loading. An instance and its configuration become active only
    /// when the instance is ready and negotiation enabled extension access.
    pub fn activate(
        &mut self,
        instance: InstanceReference,
        ready: bool,
    ) -> Result<ActivateOutcome, ActivateRejection> {
        let record = self
            .instances
            .get_mut(&instance)
            .ok_or(ActivateRejection::UnknownInstance(instance))?;
        match record.lifecycle.state() {
            InstanceState::Loading => {}
            InstanceState::Disabled => {
                return Ok(ActivateOutcome::StartFailed {
                    instance,
                    state: InstanceState::Disabled,
                })
            }
            InstanceState::Active => {
                return Ok(ActivateOutcome::Active(record.activation_receipt(instance)))
            }
            other => {
                return Err(ActivateRejection::Lifecycle(LifecycleError {
                    state: other,
                    action: "finish load",
                }))
            }
        }
        let negotiated = record
            .negotiation
            .as_ref()
            .is_some_and(Negotiation::enabled);
        let step = record
            .lifecycle
            .finish_load(ready && negotiated)
            .map_err(ActivateRejection::Lifecycle)?;
        if step.state == InstanceState::Active {
            Ok(ActivateOutcome::Active(record.activation_receipt(instance)))
        } else {
            Ok(ActivateOutcome::StartFailed {
                instance,
                state: step.state,
            })
        }
    }

    /// Negotiate the highest common version and capability intersection. A
    /// disabled negotiation seals any running effects, opens no view and
    /// leaves base behavior in place.
    pub fn negotiate(
        &mut self,
        instance: InstanceReference,
        compositor: &NegotiationOffer,
    ) -> Result<NegotiationOutcome, NegotiationError> {
        if !self.instances.contains_key(&instance) {
            return Err(NegotiationError::UnknownInstance(instance));
        }
        let negotiation = negotiate_offers(
            &self.profile.offer,
            compositor,
            self.session,
            self.session_generation,
            &self.limits,
        )?;
        let record = self
            .instances
            .get_mut(&instance)
            .expect("instance existence was checked");
        let outcome = match &negotiation.result {
            NegotiationResult::Enabled {
                version,
                capabilities,
            } => NegotiationOutcome::Enabled {
                session: self.session,
                session_generation: self.session_generation,
                version: *version,
                capabilities: capabilities.clone(),
            },
            NegotiationResult::Disabled { reason } => {
                let sealed = seal_instance(record);
                if record.lifecycle.state() == InstanceState::Loading {
                    let _ = record.lifecycle.finish_load(false);
                }
                let _ = sealed;
                NegotiationOutcome::Disabled {
                    session: self.session,
                    session_generation: self.session_generation,
                    reason: reason.clone(),
                }
            }
        };
        record.negotiation = Some(negotiation);
        Ok(outcome)
    }

    /// Bind a compositor-supplied target and capability projection. Missing,
    /// revoked and out-of-domain targets are all rejected the same way.
    pub fn bind(
        &mut self,
        instance: InstanceReference,
        binding: Binding,
    ) -> Result<BindReceipt, BindRejection> {
        let record = self
            .instances
            .get_mut(&instance)
            .ok_or(BindRejection::UnknownInstance(instance))?;
        if record.lifecycle.state() != InstanceState::Active {
            return Err(BindRejection::InstanceNotActive);
        }
        if !record
            .negotiation
            .as_ref()
            .is_some_and(Negotiation::enabled)
        {
            return Err(BindRejection::NegotiationDisabled);
        }
        if record.instance_generation != Some(binding.instance_generation) {
            return Err(BindRejection::GenerationMismatch);
        }
        if binding.instance != instance
            || binding.projection.instance != instance
            || binding.projection.instance_generation != binding.instance_generation
        {
            return Err(BindRejection::ProjectionMismatch);
        }
        if record.manifest.entry(&binding.projection.entry).is_none() {
            return Err(BindRejection::UnknownEntry);
        }
        if self
            .directory
            .resolve(binding.target, binding.target_generation)
            != (TargetAvailability::Available {
                generation: binding.target_generation,
            })
        {
            return Err(BindRejection::TargetUnavailable);
        }
        let receipt = BindReceipt {
            instance,
            instance_generation: binding.instance_generation,
            target: binding.target,
            target_generation: binding.target_generation,
            capability_generation: binding.projection.capability_generation,
        };
        record.view = None;
        record.binding = Some(binding);
        Ok(receipt)
    }

    /// Publish a compositor snapshot as the extension's projected view. Only
    /// allowed objects and granted fields cross the boundary.
    pub fn publish_view(
        &mut self,
        instance: InstanceReference,
        snapshot: SessionSnapshot,
    ) -> Result<PublishedView, ViewRejection> {
        let record = self
            .instances
            .get_mut(&instance)
            .ok_or(ViewRejection::UnknownInstance(instance))?;
        if record.lifecycle.state() != InstanceState::Active {
            return Err(ViewRejection::InstanceNotActive);
        }
        let projection = record
            .binding
            .as_ref()
            .ok_or(ViewRejection::NotBound)?
            .projection
            .clone();
        if let Some(current) = &record.view {
            if snapshot.revision <= current.snapshot_revision {
                return Err(ViewRejection::StaleSnapshot);
            }
        }
        let view = snapshot.project(&projection, &self.limits)?;
        let revision = view.snapshot_revision;
        record.view = Some(view.clone());
        Ok(PublishedView {
            instance,
            snapshot_revision: revision,
            view,
        })
    }

    /// Hand one entry call to the instance. Every gate is checked against the
    /// current snapshot, generation, grant, deadline and queue before the call
    /// leaves the host.
    pub fn dispatch(&mut self, now: MonotonicTick, invocation: Invocation) -> InvocationOutcome {
        let Some(record) = self.instances.get_mut(&invocation.instance) else {
            return InvocationOutcome::NotDispatched(NotDispatchedReason::UnknownInstance);
        };
        if record.lifecycle.state() != InstanceState::Active {
            return InvocationOutcome::NotDispatched(NotDispatchedReason::InstanceNotActive);
        }
        let Some(negotiation) = record.negotiation.as_ref() else {
            return InvocationOutcome::NotDispatched(NotDispatchedReason::NegotiationDisabled);
        };
        if !negotiation.enabled() {
            return InvocationOutcome::NotDispatched(NotDispatchedReason::NegotiationDisabled);
        }
        if record.instance_generation != Some(invocation.instance_generation) {
            return InvocationOutcome::NotDispatched(NotDispatchedReason::GenerationMismatch);
        }
        if invocation.session != self.session
            || invocation.session_generation != self.session_generation
        {
            return InvocationOutcome::NotDispatched(NotDispatchedReason::GenerationMismatch);
        }
        if invocation.deadline.clock != self.profile.clock {
            return InvocationOutcome::NotDispatched(NotDispatchedReason::ClockMismatch);
        }
        if invocation.deadline.is_expired(now) {
            return InvocationOutcome::NotDispatched(NotDispatchedReason::DeadlineExpired);
        }
        let Some(binding) = record.binding.as_ref() else {
            return InvocationOutcome::NotDispatched(NotDispatchedReason::NotBound);
        };
        if self
            .directory
            .resolve(binding.target, binding.target_generation)
            != (TargetAvailability::Available {
                generation: binding.target_generation,
            })
        {
            return InvocationOutcome::NotDispatched(NotDispatchedReason::TargetUnavailable);
        }
        if record.config_generation != Some(invocation.config_generation) {
            return InvocationOutcome::NotDispatched(NotDispatchedReason::GenerationMismatch);
        }
        if record.config_revision != Some(invocation.config_revision) {
            return InvocationOutcome::NotDispatched(NotDispatchedReason::StaleRevision);
        }
        let Some(entry) = record.manifest.entry(&invocation.entry) else {
            return InvocationOutcome::NotDispatched(NotDispatchedReason::UnknownEntry);
        };
        let projection = &binding.projection;
        if projection.entry != invocation.entry {
            return InvocationOutcome::NotDispatched(NotDispatchedReason::EntryNotGranted);
        }
        if invocation.capability.as_str() != entry.category.capability_id()
            || !entry_capability_granted(entry, negotiation, &invocation.capability)
        {
            return InvocationOutcome::NotDispatched(NotDispatchedReason::CapabilityNotGranted);
        }
        if projection.capability_generation != invocation.capability_generation {
            return InvocationOutcome::NotDispatched(NotDispatchedReason::GenerationMismatch);
        }
        if self
            .revoked_capability_generations
            .contains(&invocation.capability_generation)
        {
            return InvocationOutcome::NotDispatched(NotDispatchedReason::CapabilityNotGranted);
        }
        if projection.expires_at.raw() <= now.raw() {
            return InvocationOutcome::NotDispatched(NotDispatchedReason::CapabilityExpired);
        }
        if self.retired_objects.contains(&invocation.object) {
            return InvocationOutcome::NotDispatched(NotDispatchedReason::ObjectRetired);
        }
        let Some(view) = record.view.as_ref() else {
            return InvocationOutcome::NotDispatched(NotDispatchedReason::ObjectNotInSnapshot);
        };
        if view.snapshot_revision != invocation.snapshot_revision {
            return InvocationOutcome::NotDispatched(NotDispatchedReason::SnapshotMismatch);
        }
        let Some(object) = view.object(invocation.object) else {
            return InvocationOutcome::NotDispatched(NotDispatchedReason::ObjectNotInSnapshot);
        };
        if object.generation != invocation.object_generation {
            return InvocationOutcome::NotDispatched(NotDispatchedReason::GenerationMismatch);
        }
        if let Some(missing) = object.missing_fields(&entry.required_fields) {
            return InvocationOutcome::NotDispatched(NotDispatchedReason::MissingRequiredField(
                missing,
            ));
        }
        if record.pending.contains_key(&invocation.correlation)
            || record.completed.contains_key(&invocation.correlation)
            || record.voided.contains(&invocation.correlation)
        {
            return InvocationOutcome::NotDispatched(NotDispatchedReason::DuplicateRequest);
        }
        let key = (invocation.entry.clone(), invocation.object);
        let revision = (invocation.config_revision, invocation.request_revision);
        if record
            .last_dispatched
            .get(&key)
            .is_some_and(|last| revision <= *last)
        {
            return InvocationOutcome::NotDispatched(NotDispatchedReason::StaleRevision);
        }
        if record.pending.len() >= self.limits.max_queue_depth {
            return InvocationOutcome::NotDispatched(NotDispatchedReason::QueueFull);
        }
        if entry.cost.max_nodes > invocation.limit.max_nodes
            || entry.cost.max_params > invocation.limit.max_params
            || entry.cost.max_graph_depth > invocation.limit.max_graph_depth
            || entry.cost.max_memory_bytes > invocation.limit.max_memory_bytes
        {
            return InvocationOutcome::NotDispatched(NotDispatchedReason::LimitExceeded);
        }
        record.last_dispatched.insert(key, revision);
        let call = DispatchedCall {
            invocation,
            dispatched_at: now,
        };
        record
            .pending
            .insert(call.invocation.correlation, call.clone());
        InvocationOutcome::Dispatched(Box::new(call))
    }

    /// Validate an asynchronous extension reply against capability, shape and
    /// budget. A candidate is not an applied plan.
    pub fn receive_reply(&mut self, now: MonotonicTick, reply: ExtensionReply) -> ReplyOutcome {
        let mut located: Option<(InstanceReference, ReplySlot)> = None;
        for (reference, record) in &self.instances {
            if record.pending.contains_key(&reply.correlation) {
                located = Some((*reference, ReplySlot::Pending));
                break;
            }
            if record.completed.contains_key(&reply.correlation) {
                located = Some((*reference, ReplySlot::Replied));
                break;
            }
            if record.voided.contains(&reply.correlation) {
                located = Some((*reference, ReplySlot::Voided));
                break;
            }
        }
        let Some((instance, slot)) = located else {
            return ReplyOutcome::Rejected(ReplyRejection::UnknownRequest);
        };
        if reply.instance != instance {
            return ReplyOutcome::Rejected(ReplyRejection::WrongInstance);
        }
        match slot {
            ReplySlot::Replied => return ReplyOutcome::Rejected(ReplyRejection::DuplicateReply),
            ReplySlot::Voided => return ReplyOutcome::Rejected(ReplyRejection::Voided),
            ReplySlot::Pending => {}
        }
        let limits = self.limits;
        let clock = self.profile.clock.clone();
        let session = self.session;
        let session_generation = self.session_generation;
        let record = self
            .instances
            .get_mut(&instance)
            .expect("located instance exists");
        let Some(call) = record.pending.get(&reply.correlation).cloned() else {
            return ReplyOutcome::Rejected(ReplyRejection::UnknownRequest);
        };
        let invocation = &call.invocation;
        if reply.instance_generation != invocation.instance_generation {
            return ReplyOutcome::Rejected(ReplyRejection::WrongGeneration);
        }
        if reply.request_revision != invocation.request_revision {
            return ReplyOutcome::Rejected(ReplyRejection::RevisionMismatch);
        }
        if record.lifecycle.state() != InstanceState::Active {
            return ReplyOutcome::Rejected(ReplyRejection::InstanceNotActive);
        }
        if invocation.session != session || invocation.session_generation != session_generation {
            return ReplyOutcome::Rejected(ReplyRejection::WrongGeneration);
        }
        if invocation.deadline.clock != clock {
            return ReplyOutcome::Rejected(ReplyRejection::ClockMismatch);
        }
        if invocation.deadline.is_expired(now) {
            return ReplyOutcome::Rejected(ReplyRejection::DeadlineExpired);
        }
        record.pending.remove(&reply.correlation);
        record.completed.insert(reply.correlation, call.clone());
        let Some(negotiation) = record.negotiation.as_ref() else {
            return ReplyOutcome::Rejected(ReplyRejection::CapabilityNotGranted);
        };
        if !negotiation.enabled() {
            return ReplyOutcome::Rejected(ReplyRejection::CapabilityNotGranted);
        }
        let Some(binding) = record.binding.as_ref() else {
            return ReplyOutcome::Rejected(ReplyRejection::EntryNotGranted);
        };
        let Some(entry) = record.manifest.entry(&invocation.entry) else {
            return ReplyOutcome::Rejected(ReplyRejection::EntryNotGranted);
        };
        if binding.projection.entry != invocation.entry {
            return ReplyOutcome::Rejected(ReplyRejection::EntryNotGranted);
        }
        if invocation.capability.as_str() != entry.category.capability_id()
            || !entry_capability_granted(entry, negotiation, &invocation.capability)
        {
            return ReplyOutcome::Rejected(ReplyRejection::CapabilityNotGranted);
        }
        if binding.projection.capability_generation != invocation.capability_generation {
            return ReplyOutcome::Rejected(ReplyRejection::CapabilityExpired);
        }
        if self
            .revoked_capability_generations
            .contains(&invocation.capability_generation)
        {
            return ReplyOutcome::Rejected(ReplyRejection::CapabilityNotGranted);
        }
        if binding.projection.expires_at.raw() <= now.raw() {
            return ReplyOutcome::Rejected(ReplyRejection::CapabilityExpired);
        }
        match reply.body {
            ReplyBody::Failure(failure) => ReplyOutcome::Failure(failure),
            ReplyBody::Plan(plan) => {
                let expected = entry.category;
                let found = plan.category();
                if expected != found {
                    return ReplyOutcome::Rejected(ReplyRejection::ShapeMismatch {
                        expected,
                        found,
                    });
                }
                let budget = PlanBudget::for_call(entry, &invocation.limit, &limits);
                if let Err(error) = validate_plan(&plan, entry, &budget) {
                    return ReplyOutcome::Rejected(classify_plan_error(error));
                }
                ReplyOutcome::Candidate(PlanCandidate {
                    correlation: reply.correlation,
                    request_revision: invocation.request_revision,
                    config_revision: invocation.config_revision,
                    instance,
                    instance_generation: invocation.instance_generation,
                    entry: invocation.entry.clone(),
                    object: invocation.object,
                    object_generation: invocation.object_generation,
                    snapshot_revision: invocation.snapshot_revision,
                    capability_generation: invocation.capability_generation,
                    plan,
                })
            }
        }
    }

    /// Re-verify a validated candidate against the current session and apply
    /// it. Stale snapshot bindings, revoked grants, expired deadlines, out of
    /// range values and older or duplicate results never execute.
    pub fn apply(&mut self, now: MonotonicTick, candidate: PlanCandidate) -> ApplyOutcome {
        let kind = candidate.plan.category();
        let mut located: Option<(InstanceReference, bool)> = None;
        for (reference, record) in &self.instances {
            if record.voided.contains(&candidate.correlation) {
                located = Some((*reference, true));
                break;
            }
            if record.completed.contains_key(&candidate.correlation) {
                located = Some((*reference, false));
                break;
            }
        }
        let Some((instance, voided)) = located else {
            return classify(kind, ApplyRejection::UnknownRequest);
        };
        if voided {
            return classify(kind, ApplyRejection::Voided);
        }
        let Some(record) = self.instances.get_mut(&instance) else {
            return classify(kind, ApplyRejection::UnknownRequest);
        };
        let Some(call) = record.completed.get(&candidate.correlation).cloned() else {
            return classify(kind, ApplyRejection::UnknownRequest);
        };
        let invocation = call.invocation;
        if candidate.instance != instance
            || candidate.entry != invocation.entry
            || candidate.object != invocation.object
            || candidate.request_revision != invocation.request_revision
            || candidate.snapshot_revision != invocation.snapshot_revision
        {
            return classify(kind, ApplyRejection::InvalidPlan);
        }
        if candidate.instance_generation != invocation.instance_generation
            || candidate.object_generation != invocation.object_generation
            || candidate.capability_generation != invocation.capability_generation
        {
            return classify(kind, ApplyRejection::GenerationMismatch);
        }
        if candidate.config_revision != invocation.config_revision {
            return classify(kind, ApplyRejection::ConfigRevisionMismatch);
        }
        if record.lifecycle.state() != InstanceState::Active {
            return classify(kind, ApplyRejection::InstanceNotActive);
        }
        if record.instance_generation != Some(invocation.instance_generation) {
            return classify(kind, ApplyRejection::GenerationMismatch);
        }
        let Some(binding) = record.binding.as_ref() else {
            return classify(kind, ApplyRejection::NotBound);
        };
        if self
            .directory
            .resolve(binding.target, binding.target_generation)
            != (TargetAvailability::Available {
                generation: binding.target_generation,
            })
        {
            return classify(kind, ApplyRejection::TargetUnavailable);
        }
        let projection = &binding.projection;
        if projection.entry != invocation.entry {
            return classify(kind, ApplyRejection::CapabilityNotGranted);
        }
        if projection.capability_generation != invocation.capability_generation {
            return classify(kind, ApplyRejection::CapabilityGenerationMismatch);
        }
        if self
            .revoked_capability_generations
            .contains(&invocation.capability_generation)
        {
            return classify(kind, ApplyRejection::CapabilityNotGranted);
        }
        if projection.expires_at.raw() <= now.raw() {
            return classify(kind, ApplyRejection::CapabilityExpired);
        }
        if invocation.deadline.clock != self.profile.clock {
            return classify(kind, ApplyRejection::ClockMismatch);
        }
        if invocation.deadline.is_expired(now) {
            return classify(kind, ApplyRejection::DeadlineExpired);
        }
        if self.retired_objects.contains(&invocation.object) {
            return classify(kind, ApplyRejection::ObjectRetired);
        }
        let Some(view) = record.view.as_ref() else {
            return classify(kind, ApplyRejection::SnapshotStale);
        };
        if view.snapshot_revision != invocation.snapshot_revision {
            return classify(kind, ApplyRejection::SnapshotStale);
        }
        let Some(object) = view.object(invocation.object) else {
            return classify(kind, ApplyRejection::ObjectGone);
        };
        if object.generation != invocation.object_generation {
            return classify(kind, ApplyRejection::ObjectGenerationChanged);
        }
        let Some(entry) = record.manifest.entry(&invocation.entry) else {
            return classify(kind, ApplyRejection::InvalidPlan);
        };
        let Some(negotiation) = record.negotiation.as_ref() else {
            return classify(kind, ApplyRejection::CapabilityNotGranted);
        };
        if !negotiation.enabled()
            || invocation.capability.as_str() != entry.category.capability_id()
            || !entry_capability_granted(entry, negotiation, &invocation.capability)
        {
            return classify(kind, ApplyRejection::CapabilityNotGranted);
        }
        let budget = PlanBudget::for_call(entry, &invocation.limit, &self.limits);
        if validate_plan(&candidate.plan, entry, &budget).is_err() {
            return classify(kind, ApplyRejection::InvalidPlan);
        }
        if let ExtensionPlan::Policy(policy) = &candidate.plan {
            if policy.decision == PolicyDecision::Deny {
                return ApplyOutcome::Denied(ApplyRejection::PolicyDenied);
            }
        }
        if let ExtensionPlan::Gesture(gesture) = &candidate.plan {
            if !projection.allows_action(&gesture.intent) {
                return ApplyOutcome::Denied(ApplyRejection::ActionNotAllowed);
            }
        }
        let key = (invocation.entry.clone(), invocation.object);
        let revision = (invocation.config_revision, invocation.request_revision);
        if let Some(last) = record.last_applied.get(&key) {
            if revision == *last {
                return classify(kind, ApplyRejection::DuplicateResult);
            }
            if revision < *last {
                return classify(kind, ApplyRejection::StaleRevision);
            }
        }
        record.last_applied.insert(key, revision);
        ApplyOutcome::Applied(AppliedPlan {
            correlation: candidate.correlation,
            request_revision: invocation.request_revision,
            config_revision: invocation.config_revision,
            entry: invocation.entry,
            object: invocation.object,
            object_generation: invocation.object_generation,
            snapshot_revision: invocation.snapshot_revision,
            plan: candidate.plan,
        })
    }

    pub fn pause(
        &mut self,
        instance: InstanceReference,
        reason: PauseReason,
    ) -> Result<PauseReceipt, PauseRejection> {
        let record = self
            .instances
            .get_mut(&instance)
            .ok_or(PauseRejection::UnknownInstance(instance))?;
        record
            .lifecycle
            .pause(reason)
            .map_err(PauseRejection::Lifecycle)?;
        let mut voided = Vec::new();
        for (id, _) in std::mem::take(&mut record.pending) {
            record.voided.insert(id);
            voided.push(id);
        }
        Ok(PauseReceipt {
            instance,
            reason,
            state: record.lifecycle.state(),
            voided_requests: voided,
        })
    }

    pub fn resume(
        &mut self,
        instance: InstanceReference,
        check: ResumeCheck,
    ) -> Result<ResumeReceipt, ResumeRejection> {
        let record = self
            .instances
            .get_mut(&instance)
            .ok_or(ResumeRejection::UnknownInstance(instance))?;
        if record.lifecycle.state() != InstanceState::Paused {
            return Err(ResumeRejection::Lifecycle(LifecycleError {
                state: record.lifecycle.state(),
                action: "resume",
            }));
        }
        if !check.complete() {
            return Err(ResumeRejection::NotCurrent);
        }
        record
            .lifecycle
            .resume(check)
            .map_err(ResumeRejection::Lifecycle)?;
        Ok(ResumeReceipt {
            instance,
            state: record.lifecycle.state(),
        })
    }

    /// First overrun pauses the instance; a continuing overrun disables it,
    /// sealing effects before resources are released.
    pub fn report_overrun(
        &mut self,
        instance: InstanceReference,
    ) -> Result<OverrunOutcome, PauseRejection> {
        let record = self
            .instances
            .get_mut(&instance)
            .ok_or(PauseRejection::UnknownInstance(instance))?;
        match record.lifecycle.state() {
            InstanceState::Active => {
                record
                    .lifecycle
                    .pause(PauseReason::ContinuousOverrun)
                    .map_err(PauseRejection::Lifecycle)?;
                for (id, _) in std::mem::take(&mut record.pending) {
                    record.voided.insert(id);
                }
                Ok(OverrunOutcome::Paused {
                    instance,
                    state: record.lifecycle.state(),
                })
            }
            InstanceState::Paused => {
                let _ = seal_instance(record);
                Ok(OverrunOutcome::Disabled {
                    instance,
                    state: record.lifecycle.state(),
                    effects_sealed: record.lifecycle.effects_sealed(),
                })
            }
            other => Err(PauseRejection::Lifecycle(LifecycleError {
                state: other,
                action: "report overrun",
            })),
        }
    }

    /// Safe mode disables every running instance after sealing its effects.
    /// Instances that are already disabled keep their state.
    pub fn enter_safe_mode(&mut self) -> SafeModeReport {
        let mut disabled_instances = Vec::new();
        let mut voided_requests = Vec::new();
        for (reference, record) in self.instances.iter_mut() {
            let (voided, sealed) = seal_instance(record);
            voided_requests.extend(voided);
            if sealed {
                disabled_instances.push(*reference);
            }
        }
        let retained_tickets = self
            .tickets
            .values()
            .filter(|held| !held.settled && !self.retired_objects.contains(&held.ticket.object))
            .count();
        SafeModeReport {
            disabled_instances,
            voided_requests,
            retained_tickets,
        }
    }

    /// Prevalidate a package update. Success switches the active version;
    /// failure keeps the still-permitted old version, otherwise the instance
    /// falls back to base behavior.
    pub fn update_package(
        &mut self,
        now: MonotonicTick,
        instance: InstanceReference,
        update: VersionUpdate,
    ) -> Result<VersionSwitchOutcome, VersionSwitchError> {
        let record = self
            .instances
            .get_mut(&instance)
            .ok_or(VersionSwitchError::UnknownInstance(instance))?;
        let failure = match update.manifest.validate(&self.limits) {
            Ok(()) => {
                if update.prevalidated {
                    None
                } else {
                    Some(UpdateFailure::NotPrevalidated)
                }
            }
            Err(error) => Some(UpdateFailure::InvalidManifest(error)),
        };
        record
            .lifecycle
            .switch_version(failure.is_none())
            .map_err(VersionSwitchError::Lifecycle)?;
        if let Some(reason) = failure {
            let old_permitted = record.binding.as_ref().is_some_and(|binding| {
                !self
                    .revoked_capability_generations
                    .contains(&binding.projection.capability_generation)
                    && binding.projection.expires_at.raw() > now.raw()
            });
            if old_permitted {
                return Ok(VersionSwitchOutcome::OldVersionKept {
                    instance,
                    package_version: record.manifest.version,
                    reason,
                });
            }
            let _ = seal_instance(record);
            return Ok(VersionSwitchOutcome::FallbackBase { instance, reason });
        }
        let package_version = update.manifest.version;
        record.manifest = update.manifest;
        record.config_generation = Some(update.config_generation);
        record.config_revision = Some(update.config_revision);
        if let Some(binding) = record.binding.as_mut() {
            binding.package_version = package_version;
            binding.config_revision = update.config_revision;
        }
        Ok(VersionSwitchOutcome::Switched(
            record.activation_receipt(instance),
        ))
    }

    /// Revoke a generation. Queued and late plans are voided, new calls are
    /// sealed, and already-held read tickets can still settle only under their
    /// original grant.
    pub fn revoke(&mut self, revocation: Revocation) -> RevocationOutcome {
        let cause = revocation.cause;
        let scope = revocation.scope;
        let mut voided_requests = Vec::new();
        let mut disabled_instances = Vec::new();
        let retained_tickets = match &scope {
            RevocationScope::Session => {
                for (reference, record) in self.instances.iter_mut() {
                    let (voided, sealed) = seal_instance(record);
                    voided_requests.extend(voided);
                    if sealed {
                        disabled_instances.push(*reference);
                    }
                }
                self.directory = SessionTargetDirectory::new(self.session, self.session_generation);
                self.tickets
                    .values()
                    .filter(|held| {
                        !held.settled && !self.retired_objects.contains(&held.ticket.object)
                    })
                    .count()
            }
            RevocationScope::Instance(instance) => {
                if let Some(record) = self.instances.get_mut(instance) {
                    let (voided, sealed) = seal_instance(record);
                    voided_requests.extend(voided);
                    if sealed {
                        disabled_instances.push(*instance);
                    }
                }
                self.tickets
                    .values()
                    .filter(|held| {
                        !held.settled
                            && held.ticket.instance == *instance
                            && !self.retired_objects.contains(&held.ticket.object)
                    })
                    .count()
            }
            RevocationScope::Object(object) => {
                self.retired_objects.insert(*object);
                for record in self.instances.values_mut() {
                    void_object_calls(record, *object, &mut voided_requests);
                }
                0
            }
            RevocationScope::Capability { instance, entry } => {
                let mut generations = BTreeSet::new();
                if let Some(record) = self.instances.get_mut(instance) {
                    if let Some(binding) = &record.binding {
                        if binding.projection.entry == *entry {
                            generations.insert(binding.projection.capability_generation);
                        }
                    }
                    for call in record.pending.values().chain(record.completed.values()) {
                        if call.invocation.entry == *entry {
                            generations.insert(call.invocation.capability_generation);
                        }
                    }
                    let (voided, sealed) = seal_instance(record);
                    voided_requests.extend(voided);
                    if sealed {
                        disabled_instances.push(*instance);
                    }
                }
                for generation in generations {
                    self.revoked_capability_generations.insert(generation);
                }
                self.tickets
                    .values()
                    .filter(|held| {
                        !held.settled
                            && held.ticket.instance == *instance
                            && !self.retired_objects.contains(&held.ticket.object)
                    })
                    .count()
            }
        };
        RevocationOutcome {
            cause,
            scope,
            voided_requests,
            disabled_instances,
            retained_tickets,
        }
    }

    /// A rebuilt connection needs fresh negotiation, binding and view facts.
    /// Old connection bindings, queued calls, cached results and tickets are
    /// not reusable.
    pub fn reconnect(
        &mut self,
        session: SessionReference,
        session_generation: SessionGeneration,
        connection: ConnectionGeneration,
    ) -> Result<ReconnectReceipt, ReconnectRejection> {
        if connection.raw() <= self.connection.raw() {
            return Err(ReconnectRejection::ConnectionNotFresh);
        }
        let mut disabled_instances = Vec::new();
        let mut voided_requests = Vec::new();
        for (reference, record) in self.instances.iter_mut() {
            let (voided, sealed) = seal_instance(record);
            voided_requests.extend(voided);
            if sealed {
                disabled_instances.push(*reference);
            }
        }
        self.connection = connection;
        self.session = session;
        self.session_generation = session_generation;
        self.directory = SessionTargetDirectory::new(session, session_generation);
        let retained_tickets = self
            .tickets
            .values()
            .filter(|held| !held.settled && !self.retired_objects.contains(&held.ticket.object))
            .count();
        Ok(ReconnectReceipt {
            session,
            session_generation,
            connection,
            disabled_instances,
            voided_requests,
            retained_tickets,
        })
    }

    /// Unload a disabled instance after cleaning its state. Other instances
    /// stay untouched.
    pub fn unload(
        &mut self,
        instance: InstanceReference,
    ) -> Result<UnloadReceipt, UnloadRejection> {
        let record = self
            .instances
            .get_mut(&instance)
            .ok_or(UnloadRejection::UnknownInstance(instance))?;
        record
            .lifecycle
            .unload()
            .map_err(UnloadRejection::Lifecycle)?;
        self.tickets
            .retain(|_, held| held.ticket.instance != instance);
        self.instances.remove(&instance);
        Ok(UnloadReceipt {
            instance,
            state: InstanceState::Unloaded,
            remaining_instances: self.instances.len(),
        })
    }

    /// Grant a single-use pixel read ticket. This optional path needs a
    /// separate negotiation, an authorized purpose, a sampling range inside
    /// the object rectangle and a bounded expiry.
    pub fn grant_read(
        &mut self,
        now: MonotonicTick,
        request: ReadTicketRequest,
    ) -> Result<ReadTicket, PixelRejection> {
        let Some(record) = self.instances.get(&request.instance) else {
            return Err(PixelRejection::UnknownInstance);
        };
        if record.lifecycle.state() != InstanceState::Active {
            return Err(PixelRejection::InstanceNotActive);
        }
        if record.instance_generation != Some(request.instance_generation) {
            return Err(PixelRejection::WrongGeneration);
        }
        let pixel_read = CapabilityId::new(ids::PIXEL_READ).expect("static capability id");
        let negotiated = record
            .negotiation
            .as_ref()
            .is_some_and(|negotiation| negotiation.enabled() && negotiation.allows(&pixel_read));
        if !negotiated {
            return Err(PixelRejection::NotNegotiated);
        }
        let Some(binding) = record.binding.as_ref() else {
            return Err(PixelRejection::NotBound);
        };
        let projection = &binding.projection;
        if projection.purpose != request.purpose {
            return Err(PixelRejection::PurposeNotAuthorized);
        }
        if self
            .revoked_capability_generations
            .contains(&projection.capability_generation)
        {
            return Err(PixelRejection::Expired);
        }
        if projection.expires_at.raw() <= now.raw() {
            return Err(PixelRejection::Expired);
        }
        if self.retired_objects.contains(&request.object) {
            return Err(PixelRejection::ObjectNotAvailable);
        }
        let Some(view) = record.view.as_ref() else {
            return Err(PixelRejection::ObjectNotAvailable);
        };
        let Some(object) = view.object(request.object) else {
            return Err(PixelRejection::ObjectNotAvailable);
        };
        if object.generation != request.object_generation {
            return Err(PixelRejection::ObjectNotAvailable);
        }
        let Some(rect) = object.visible_rect else {
            return Err(PixelRejection::ObjectNotAvailable);
        };
        if !request.sampling.contained_by(rect) {
            return Err(PixelRejection::SamplingOutOfRange);
        }
        let Some(id) = ReadTicketId::from_raw(self.next_ticket) else {
            unreachable!("ticket ids start at one")
        };
        self.next_ticket += 1;
        let ticket = ReadTicket {
            id,
            instance: request.instance,
            instance_generation: request.instance_generation,
            object: request.object,
            object_generation: request.object_generation,
            purpose: request.purpose,
            capability_generation: projection.capability_generation,
            sampling: request.sampling,
            granted_at: now,
            expires_at: projection.expires_at,
        };
        self.tickets.insert(
            id,
            HeldTicket {
                ticket: ticket.clone(),
                settled: false,
            },
        );
        Ok(ticket)
    }

    /// Settle a held ticket exactly once under its original grant. Revocation
    /// does not turn a held ticket into a new read.
    pub fn settle_ticket(
        &mut self,
        now: MonotonicTick,
        ticket_id: ReadTicketId,
    ) -> ReadTicketOutcome {
        let Some(held) = self.tickets.get(&ticket_id) else {
            return ReadTicketOutcome::Rejected(PixelRejection::UnknownTicket);
        };
        if held.settled {
            return ReadTicketOutcome::Rejected(PixelRejection::AlreadySettled);
        }
        let expired = held.ticket.expires_at.raw() <= now.raw();
        let retired = self.retired_objects.contains(&held.ticket.object);
        let missing_instance = !self.instances.contains_key(&held.ticket.instance);
        let ticket = held.ticket.clone();
        if expired {
            return ReadTicketOutcome::Rejected(PixelRejection::Expired);
        }
        if retired {
            return ReadTicketOutcome::Rejected(PixelRejection::ObjectRetired);
        }
        if missing_instance {
            return ReadTicketOutcome::Rejected(PixelRejection::UnknownInstance);
        }
        if let Some(held) = self.tickets.get_mut(&ticket_id) {
            held.settled = true;
        }
        ReadTicketOutcome::Settled(SettledRead {
            ticket: ticket_id,
            object: ticket.object,
            object_generation: ticket.object_generation,
            purpose: ticket.purpose,
            sampling: ticket.sampling,
            settled_at: now,
        })
    }
}

enum ReplySlot {
    Pending,
    Replied,
    Voided,
}

fn entry_capability_granted(
    entry: &EntrySpec,
    negotiation: &Negotiation,
    capability: &CapabilityId,
) -> bool {
    entry.capabilities.contains(capability)
        && entry
            .capabilities
            .required()
            .iter()
            .all(|required| negotiation.allows(required))
        && negotiation.allows(capability)
}

fn seal_instance(record: &mut InstanceRecord) -> (Vec<RequestId>, bool) {
    let mut voided = Vec::new();
    for (id, _) in std::mem::take(&mut record.pending) {
        record.voided.insert(id);
        voided.push(id);
    }
    for (id, _) in std::mem::take(&mut record.completed) {
        record.voided.insert(id);
    }
    let sealed = if matches!(
        record.lifecycle.state(),
        InstanceState::Active | InstanceState::Paused
    ) {
        let _ = record.lifecycle.seal_and_disable();
        true
    } else {
        false
    };
    record.negotiation = None;
    record.binding = None;
    record.view = None;
    (voided, sealed)
}

fn void_object_calls(
    record: &mut InstanceRecord,
    object: ObjectReference,
    voided: &mut Vec<RequestId>,
) {
    let pending = std::mem::take(&mut record.pending);
    for (id, call) in pending {
        if call.invocation.object == object {
            record.voided.insert(id);
            voided.push(id);
        } else {
            record.pending.insert(id, call);
        }
    }
    let completed = std::mem::take(&mut record.completed);
    for (id, call) in completed {
        if call.invocation.object == object {
            record.voided.insert(id);
        } else {
            record.completed.insert(id, call);
        }
    }
}

fn classify_plan_error(error: PlanError) -> ReplyRejection {
    match error {
        PlanError::TooManyNodes { .. } => ReplyRejection::BudgetExceeded(String::from("nodes")),
        PlanError::TooManyParams { .. } => ReplyRejection::BudgetExceeded(String::from("params")),
        PlanError::Graph(GraphError::TooManyNodes { .. }) => {
            ReplyRejection::BudgetExceeded(String::from("nodes"))
        }
        PlanError::Graph(GraphError::DepthExceeded { .. }) => {
            ReplyRejection::BudgetExceeded(String::from("graph_depth"))
        }
        _ => ReplyRejection::InvalidPlan,
    }
}

fn classify(kind: EntryCategory, rejection: ApplyRejection) -> ApplyOutcome {
    match rejection {
        ApplyRejection::SnapshotStale
        | ApplyRejection::StaleRevision
        | ApplyRejection::DuplicateResult
        | ApplyRejection::ObjectRetired
        | ApplyRejection::ObjectGenerationChanged
        | ApplyRejection::ObjectGone
        | ApplyRejection::InvalidPlan
        | ApplyRejection::UnknownRequest
        | ApplyRejection::Voided => ApplyOutcome::Discarded(rejection),
        ApplyRejection::PolicyDenied | ApplyRejection::ActionNotAllowed => {
            ApplyOutcome::Denied(rejection)
        }
        other => match kind {
            EntryCategory::Policy | EntryCategory::Gesture => ApplyOutcome::Denied(other),
            EntryCategory::Decoration
            | EntryCategory::Layout
            | EntryCategory::Animation
            | EntryCategory::Effect => ApplyOutcome::FallbackBase(other),
        },
    }
}
