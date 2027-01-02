//! Host-side render capability projection, queue and recovery rules (C-R10-B).
//!
//! The host never derives a capability from a backend name, device name, UID
//! or client handle: every decision is made from verified projection items
//! bound to the current login, domain, host generation and output layout. The
//! system control plane remains the authority for physical display and KMS,
//! so a domain completion here can never turn into a presentation claim.

use std::collections::{BTreeMap, BTreeSet};

use crate::effect_package::NodeKind;
use crate::generation::HostGeneration;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BackendFamily {
    Vulkan,
    OpenGl,
    OpenGlEs,
    CpuSoftware,
}

impl BackendFamily {
    pub fn as_str(&self) -> &'static str {
        match self {
            BackendFamily::Vulkan => "vulkan",
            BackendFamily::OpenGl => "gl",
            BackendFamily::OpenGlEs => "gles",
            BackendFamily::CpuSoftware => "cpu",
        }
    }

    /// C-94 auto-selection order: hardware APIs first, CPU software only
    /// after every hardware tier is unqualified.
    pub fn auto_order() -> [BackendFamily; 4] {
        [
            BackendFamily::Vulkan,
            BackendFamily::OpenGl,
            BackendFamily::OpenGlEs,
            BackendFamily::CpuSoftware,
        ]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapabilityState {
    Verified,
    Unknown,
    Unsupported,
}

impl CapabilityState {
    pub fn is_verified(&self) -> bool {
        matches!(self, CapabilityState::Verified)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CapabilityValue<T> {
    Verified(T),
    Unknown,
    Unsupported,
}

impl<T> CapabilityValue<T> {
    pub fn state(&self) -> CapabilityState {
        match self {
            CapabilityValue::Verified(_) => CapabilityState::Verified,
            CapabilityValue::Unknown => CapabilityState::Unknown,
            CapabilityValue::Unsupported => CapabilityState::Unsupported,
        }
    }

    pub fn verified(&self) -> Option<&T> {
        match self {
            CapabilityValue::Verified(value) => Some(value),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FormatSupport {
    pub format: String,
    pub modifier: String,
    pub import: CapabilityState,
    pub export: CapabilityState,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncSupport {
    pub acquire: String,
    pub release: String,
    pub state: CapabilityState,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CandidateCapabilities {
    pub queue: CapabilityState,
    pub output_reachable: CapabilityState,
    pub formats: Vec<FormatSupport>,
    pub sync: Vec<SyncSupport>,
    pub color: CapabilityState,
    pub alpha: CapabilityState,
    pub max_texture_size: CapabilityValue<(u32, u32)>,
    pub max_inflight: CapabilityValue<u32>,
    pub time_budget_ns: CapabilityValue<u64>,
    pub storage_budget_bytes: CapabilityValue<u64>,
    pub execution_budget: CapabilityValue<u64>,
    pub effect_nodes: BTreeSet<NodeKind>,
}

impl CandidateCapabilities {
    /// A fully verified baseline used by tests and projections that need a
    /// qualified candidate. Callers remove one item to model damage.
    pub fn fully_verified() -> Self {
        Self {
            queue: CapabilityState::Verified,
            output_reachable: CapabilityState::Verified,
            formats: vec![FormatSupport {
                format: "rgba8".to_string(),
                modifier: "linear".to_string(),
                import: CapabilityState::Verified,
                export: CapabilityState::Verified,
            }],
            sync: vec![SyncSupport {
                acquire: "explicit".to_string(),
                release: "explicit".to_string(),
                state: CapabilityState::Verified,
            }],
            color: CapabilityState::Verified,
            alpha: CapabilityState::Verified,
            max_texture_size: CapabilityValue::Verified((8192, 8192)),
            max_inflight: CapabilityValue::Verified(2),
            time_budget_ns: CapabilityValue::Verified(8_000_000),
            storage_budget_bytes: CapabilityValue::Verified(64 * 1024 * 1024),
            execution_budget: CapabilityValue::Verified(1_000_000),
            effect_nodes: [
                NodeKind::BackdropBlur,
                NodeKind::Shadow,
                NodeKind::RoundClip,
                NodeKind::FocusOutline,
            ]
            .into_iter()
            .collect(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeFailure {
    pub stage: String,
    pub reason: String,
}

/// System-internal candidate record. Driver name, device identity, worker
/// generation and domain bindings never reach the host projection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SystemCandidate {
    pub capability_id: u64,
    pub api: BackendFamily,
    pub reachable: bool,
    pub capabilities: CandidateCapabilities,
    pub failure: Option<ProbeFailure>,
    pub driver_version: String,
    pub device_id: String,
    pub device_name: String,
    pub worker_generation: u64,
    pub domain_bindings: BTreeSet<u64>,
    pub probe_stage: Option<String>,
}

impl SystemCandidate {
    pub fn new(capability_id: u64, api: BackendFamily) -> Self {
        Self {
            capability_id,
            api,
            reachable: true,
            capabilities: CandidateCapabilities::fully_verified(),
            failure: None,
            driver_version: "driver-1.0".to_string(),
            device_id: "gpu-0001".to_string(),
            device_name: "Synthetic Render Device".to_string(),
            worker_generation: 7,
            domain_bindings: BTreeSet::from([1]),
            probe_stage: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SystemSnapshot {
    pub schema_version: u32,
    pub capability_generation: u64,
    pub capability_revision: u64,
    pub topology_generation: u64,
    pub candidates: Vec<SystemCandidate>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectionBindings {
    pub login_instance: u64,
    pub login_generation: u32,
    pub domain: u64,
    pub host_generation: HostGeneration,
    pub output_layout_generation: u64,
    pub authorization_generation: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectedCandidate {
    pub capability_id: u64,
    pub capability_generation: u64,
    pub api: BackendFamily,
    pub reachable: bool,
    pub capabilities: CandidateCapabilities,
    pub failure: Option<ProbeFailure>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutputTargetProjection {
    pub output_id: u64,
    pub output_generation: u64,
    pub visible_size: (u32, u32),
    pub candidates: Vec<ProjectedCandidate>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapabilityProjection {
    pub schema_version: u32,
    pub capability_generation: u64,
    pub capability_revision: u64,
    pub bindings: ProjectionBindings,
    pub targets: Vec<OutputTargetProjection>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProjectionError {
    UnsupportedSchema,
    BindingMismatch(&'static str),
    StaleGeneration,
    RevisionReused,
    DuplicateCapability(u64),
    OutputGenerationRegression(u64),
    UnknownDomain,
}

/// Project the system snapshot for one domain/output. Only stable capability
/// IDs, the negotiated API family and verified attributes are copied; every
/// system-private field is dropped by construction.
pub fn project_for_domain(
    snapshot: &SystemSnapshot,
    bindings: &ProjectionBindings,
    output_id: u64,
    output_generation: u64,
    visible_size: (u32, u32),
) -> CapabilityProjection {
    let candidates = snapshot
        .candidates
        .iter()
        .filter(|candidate| candidate.domain_bindings.contains(&bindings.domain))
        .map(|candidate| ProjectedCandidate {
            capability_id: candidate.capability_id,
            capability_generation: snapshot.capability_generation,
            api: candidate.api,
            reachable: candidate.reachable,
            capabilities: candidate.capabilities.clone(),
            failure: candidate.failure.clone(),
        })
        .collect();
    CapabilityProjection {
        schema_version: snapshot.schema_version,
        capability_generation: snapshot.capability_generation,
        capability_revision: snapshot.capability_revision,
        bindings: bindings.clone(),
        targets: vec![OutputTargetProjection {
            output_id,
            output_generation,
            visible_size,
            candidates,
        }],
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrameRequirement {
    pub width: u32,
    pub height: u32,
    pub format: String,
    pub modifier: String,
    pub acquire: String,
    pub release: String,
    pub need_export: bool,
    pub max_inflight: u32,
    pub time_ns: u64,
    pub storage_bytes: u64,
    pub execution_units: u64,
    pub effect_nodes: BTreeSet<NodeKind>,
}

impl FrameRequirement {
    pub fn for_size(width: u32, height: u32) -> Self {
        Self {
            width,
            height,
            format: "rgba8".to_string(),
            modifier: "linear".to_string(),
            acquire: "explicit".to_string(),
            release: "explicit".to_string(),
            need_export: true,
            max_inflight: 1,
            time_ns: 1_000_000,
            storage_bytes: 16 * 1024 * 1024,
            execution_units: 100_000,
            effect_nodes: BTreeSet::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum MissingItem {
    BackendUnavailable,
    ReachabilityNotAuthorized,
    Queue,
    OutputReachability,
    FormatImport(String, String),
    FormatExport(String, String),
    Sync(String, String),
    Color,
    Alpha,
    MaxTextureSize,
    MaxInflight,
    TimeBudget,
    StorageBudget,
    ExecutionBudget,
    EffectNode(NodeKind),
    ProbeFailed(String),
}

pub fn qualify(
    candidate: &ProjectedCandidate,
    requirement: &FrameRequirement,
) -> Result<(), Vec<MissingItem>> {
    let mut missing = Vec::new();
    if !candidate.reachable {
        missing.push(MissingItem::ReachabilityNotAuthorized);
    }
    let caps = &candidate.capabilities;
    if !caps.queue.is_verified() {
        missing.push(MissingItem::Queue);
    }
    if !caps.output_reachable.is_verified() {
        missing.push(MissingItem::OutputReachability);
    }
    let format_ok = caps.formats.iter().any(|support| {
        support.format == requirement.format
            && support.modifier == requirement.modifier
            && support.import.is_verified()
            && (!requirement.need_export || support.export.is_verified())
    });
    if !format_ok {
        missing.push(MissingItem::FormatImport(
            requirement.format.clone(),
            requirement.modifier.clone(),
        ));
        if requirement.need_export {
            missing.push(MissingItem::FormatExport(
                requirement.format.clone(),
                requirement.modifier.clone(),
            ));
        }
    }
    let sync_ok = caps.sync.iter().any(|support| {
        support.acquire == requirement.acquire
            && support.release == requirement.release
            && support.state.is_verified()
    });
    if !sync_ok {
        missing.push(MissingItem::Sync(
            requirement.acquire.clone(),
            requirement.release.clone(),
        ));
    }
    if !caps.color.is_verified() {
        missing.push(MissingItem::Color);
    }
    if !caps.alpha.is_verified() {
        missing.push(MissingItem::Alpha);
    }
    match caps.max_texture_size.verified() {
        Some((max_width, max_height))
            if *max_width >= requirement.width && *max_height >= requirement.height => {}
        _ => missing.push(MissingItem::MaxTextureSize),
    }
    match caps.max_inflight.verified() {
        Some(limit) if *limit >= requirement.max_inflight => {}
        _ => missing.push(MissingItem::MaxInflight),
    }
    match caps.time_budget_ns.verified() {
        Some(limit) if *limit >= requirement.time_ns => {}
        _ => missing.push(MissingItem::TimeBudget),
    }
    match caps.storage_budget_bytes.verified() {
        Some(limit) if *limit >= requirement.storage_bytes => {}
        _ => missing.push(MissingItem::StorageBudget),
    }
    match caps.execution_budget.verified() {
        Some(limit) if *limit >= requirement.execution_units => {}
        _ => missing.push(MissingItem::ExecutionBudget),
    }
    for node in &requirement.effect_nodes {
        if !caps.effect_nodes.contains(node) {
            missing.push(MissingItem::EffectNode(*node));
        }
    }
    if let Some(failure) = &candidate.failure {
        missing.push(MissingItem::ProbeFailed(failure.stage.clone()));
    }
    if missing.is_empty() {
        Ok(())
    } else {
        Err(missing)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BackendSelectionMode {
    Auto,
    Explicit(BackendFamily),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SelectionOutcome {
    Selected {
        capability_id: u64,
        capability_generation: u64,
        api: BackendFamily,
    },
    Disabled {
        api: Option<BackendFamily>,
        missing: Vec<MissingItem>,
    },
}

impl SelectionOutcome {
    pub fn selected(&self) -> Option<(u64, u64, BackendFamily)> {
        match self {
            SelectionOutcome::Selected {
                capability_id,
                capability_generation,
                api,
            } => Some((*capability_id, *capability_generation, *api)),
            SelectionOutcome::Disabled { .. } => None,
        }
    }
}

pub fn select_backend(
    projection: &CapabilityProjection,
    target: &OutputTargetProjection,
    mode: BackendSelectionMode,
    requirement: &FrameRequirement,
) -> SelectionOutcome {
    let choose = |api: BackendFamily| -> Option<SelectionOutcome> {
        let mut candidates: Vec<&ProjectedCandidate> = target
            .candidates
            .iter()
            .filter(|candidate| candidate.api == api)
            .collect();
        // Enumeration order and device names must not affect the choice: the
        // stable capability ID is the only tie-break.
        candidates.sort_by_key(|candidate| candidate.capability_id);
        for candidate in candidates {
            if qualify(candidate, requirement).is_ok() {
                return Some(SelectionOutcome::Selected {
                    capability_id: candidate.capability_id,
                    capability_generation: projection.capability_generation,
                    api,
                });
            }
        }
        None
    };

    match mode {
        BackendSelectionMode::Auto => {
            for api in BackendFamily::auto_order() {
                if let Some(outcome) = choose(api) {
                    return outcome;
                }
            }
            SelectionOutcome::Disabled {
                api: None,
                missing: vec![MissingItem::BackendUnavailable],
            }
        }
        BackendSelectionMode::Explicit(requested) => {
            let has_api = target
                .candidates
                .iter()
                .any(|candidate| candidate.api == requested);
            if !has_api {
                return SelectionOutcome::Disabled {
                    api: Some(requested),
                    missing: vec![MissingItem::BackendUnavailable],
                };
            }
            if let Some(outcome) = choose(requested) {
                return outcome;
            }
            let missing = target
                .candidates
                .iter()
                .filter(|candidate| candidate.api == requested)
                .flat_map(|candidate| qualify(candidate, requirement).err().unwrap_or_default())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            SelectionOutcome::Disabled {
                api: Some(requested),
                missing,
            }
        }
    }
}

/// Verifies that a projection belongs to the current login, domain, host and
/// output layout and that generations/revisions never go backwards.
#[derive(Clone, Debug, Default)]
pub struct ProjectionVerifier {
    last_revision: Option<u64>,
    last_generation: Option<u64>,
    last_layout_generation: Option<u64>,
    output_generations: BTreeMap<u64, u64>,
}

impl ProjectionVerifier {
    pub fn verify(
        &mut self,
        projection: &CapabilityProjection,
        current: &ProjectionBindings,
    ) -> Result<(), ProjectionError> {
        if projection.schema_version != 1 {
            return Err(ProjectionError::UnsupportedSchema);
        }
        if projection.bindings.login_instance != current.login_instance {
            return Err(ProjectionError::BindingMismatch("login_instance"));
        }
        if projection.bindings.login_generation != current.login_generation {
            return Err(ProjectionError::BindingMismatch("login_generation"));
        }
        if projection.bindings.domain != current.domain {
            return Err(ProjectionError::BindingMismatch("domain"));
        }
        if projection.bindings.host_generation != current.host_generation {
            return Err(ProjectionError::BindingMismatch("host_generation"));
        }
        if projection.bindings.output_layout_generation != current.output_layout_generation {
            return Err(ProjectionError::BindingMismatch("output_layout_generation"));
        }
        if projection.bindings.authorization_generation != current.authorization_generation {
            return Err(ProjectionError::BindingMismatch("authorization_generation"));
        }
        if let Some(last) = self.last_revision {
            if projection.capability_revision <= last {
                return Err(ProjectionError::RevisionReused);
            }
        }
        if let Some(last) = self.last_generation {
            if projection.capability_generation < last {
                return Err(ProjectionError::StaleGeneration);
            }
        }
        let mut seen = BTreeSet::new();
        for target in &projection.targets {
            if let Some(last) = self.output_generations.get(&target.output_id) {
                if target.output_generation < *last {
                    return Err(ProjectionError::OutputGenerationRegression(
                        target.output_id,
                    ));
                }
            }
            for candidate in &target.candidates {
                if !seen.insert(candidate.capability_id) {
                    return Err(ProjectionError::DuplicateCapability(
                        candidate.capability_id,
                    ));
                }
            }
        }
        self.last_revision = Some(projection.capability_revision);
        self.last_generation = Some(projection.capability_generation);
        self.last_layout_generation = Some(projection.bindings.output_layout_generation);
        for target in &projection.targets {
            self.output_generations
                .insert(target.output_id, target.output_generation);
        }
        Ok(())
    }

    pub fn invalidate_generation(&mut self, generation: u64) {
        self.last_generation = Some(generation);
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlaneDescriptor {
    pub fd_generation: u64,
    pub offset: u32,
    pub stride: u32,
    pub size: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AcquireSync {
    Explicit { fence_generation: u64 },
    ImplicitUnverified,
    Missing,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrameDescriptor {
    pub frame_id: u64,
    pub source_id: u64,
    pub output_id: u64,
    pub output_generation: u64,
    pub capability_id: u64,
    pub capability_generation: u64,
    pub width: u32,
    pub height: u32,
    pub format: String,
    pub modifier: String,
    pub planes: Vec<PlaneDescriptor>,
    pub acquire: AcquireSync,
    pub sync_verified: bool,
    pub damage: Option<(u32, u32, u32, u32)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DescriptorError {
    WrongOutputGeneration,
    WrongCapability,
    WrongFdGeneration,
    BadGeometry,
    BadStride,
    UnsupportedFormat,
    MissingAcquire,
    UnverifiedImplicitSync,
    MissingPlane,
    SizeOutOfBudget,
}

pub fn validate_frame_descriptor(
    descriptor: &FrameDescriptor,
    target: &OutputTargetProjection,
    selected: &SelectionOutcome,
    expected_fd_generation: u64,
) -> Result<(), DescriptorError> {
    if descriptor.output_id != target.output_id
        || descriptor.output_generation != target.output_generation
    {
        return Err(DescriptorError::WrongOutputGeneration);
    }
    let Some((capability_id, capability_generation, _api)) = selected.selected() else {
        return Err(DescriptorError::WrongCapability);
    };
    if descriptor.capability_id != capability_id
        || descriptor.capability_generation != capability_generation
    {
        return Err(DescriptorError::WrongCapability);
    }
    let candidate = target
        .candidates
        .iter()
        .find(|candidate| candidate.capability_id == capability_id)
        .ok_or(DescriptorError::WrongCapability)?;
    if descriptor.width == 0
        || descriptor.height == 0
        || descriptor.width > target.visible_size.0
        || descriptor.height > target.visible_size.1
    {
        return Err(DescriptorError::BadGeometry);
    }
    let format_ok = candidate.capabilities.formats.iter().any(|support| {
        support.format == descriptor.format
            && support.modifier == descriptor.modifier
            && support.import.is_verified()
    });
    if !format_ok {
        return Err(DescriptorError::UnsupportedFormat);
    }
    let Some(plane) = descriptor.planes.first() else {
        return Err(DescriptorError::MissingPlane);
    };
    if descriptor.planes.len() != 1 {
        return Err(DescriptorError::MissingPlane);
    }
    let min_stride = descriptor
        .width
        .checked_mul(4)
        .ok_or(DescriptorError::BadStride)?;
    if plane.stride < min_stride {
        return Err(DescriptorError::BadStride);
    }
    let required = u64::from(plane.stride)
        .checked_mul(u64::from(descriptor.height))
        .and_then(|len| len.checked_add(u64::from(plane.offset)))
        .ok_or(DescriptorError::BadStride)?;
    if required > plane.size {
        return Err(DescriptorError::BadStride);
    }
    if plane.fd_generation != expected_fd_generation {
        return Err(DescriptorError::WrongFdGeneration);
    }
    match &descriptor.acquire {
        AcquireSync::Explicit { .. } if descriptor.sync_verified => {}
        AcquireSync::Explicit { .. } => return Err(DescriptorError::UnverifiedImplicitSync),
        AcquireSync::ImplicitUnverified => return Err(DescriptorError::UnverifiedImplicitSync),
        AcquireSync::Missing => return Err(DescriptorError::MissingAcquire),
    }
    if let Some(limit) = candidate.capabilities.storage_budget_bytes.verified() {
        if plane.size > *limit {
            return Err(DescriptorError::SizeOutOfBudget);
        }
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SubmitOutcome {
    Started { frame_id: u64 },
    Queued { frame_id: u64 },
    ReplacedPending { frame_id: u64, returned_source: u64 },
    Backpressure { frame_id: u64 },
    Rejected(QueueError),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QueueError {
    Sealed,
    OutputGenerationMismatch,
    CapabilityGenerationMismatch,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueueBarrier {
    Revoke,
    Release,
}

/// Per-output frame queue: one executing frame and at most one latest pending
/// frame. A third frame may only replace the pending frame; revocation and
/// release barriers are never displaced by ordinary frames.
#[derive(Clone, Debug)]
pub struct OutputFrameQueue {
    executing: Option<FrameDescriptor>,
    pending: Option<FrameDescriptor>,
    sealed: bool,
    barriers: Vec<QueueBarrier>,
    replace_pending_enabled: bool,
    replacements: u64,
}

impl OutputFrameQueue {
    pub fn new(replace_pending_enabled: bool) -> Self {
        Self {
            executing: None,
            pending: None,
            sealed: false,
            barriers: Vec::new(),
            replace_pending_enabled,
            replacements: 0,
        }
    }

    pub fn submit(&mut self, frame: FrameDescriptor) -> SubmitOutcome {
        if self.sealed {
            return SubmitOutcome::Rejected(QueueError::Sealed);
        }
        let frame_id = frame.frame_id;
        if self.executing.is_none() {
            self.executing = Some(frame);
            return SubmitOutcome::Started { frame_id };
        }
        if self.pending.is_none() {
            self.pending = Some(frame);
            return SubmitOutcome::Queued { frame_id };
        }
        if self.replace_pending_enabled {
            let old = self.pending.replace(frame).expect("pending frame exists");
            self.replacements += 1;
            return SubmitOutcome::ReplacedPending {
                frame_id,
                returned_source: old.source_id,
            };
        }
        SubmitOutcome::Backpressure { frame_id }
    }

    pub fn complete_executing(&mut self) -> Option<FrameDescriptor> {
        let completed = self.executing.take();
        self.executing = self.pending.take();
        completed
    }

    pub fn revoke(&mut self) -> Option<u64> {
        self.sealed = true;
        self.barriers.push(QueueBarrier::Revoke);
        self.pending.take().map(|frame| frame.source_id)
    }

    pub fn release_barrier(&mut self) {
        self.barriers.push(QueueBarrier::Release);
    }

    pub fn is_sealed(&self) -> bool {
        !self.barriers.is_empty() || self.sealed
    }

    pub fn barriers(&self) -> &[QueueBarrier] {
        &self.barriers
    }

    pub fn replacements(&self) -> u64 {
        self.replacements
    }

    pub fn executing(&self) -> Option<&FrameDescriptor> {
        self.executing.as_ref()
    }

    pub fn pending(&self) -> Option<&FrameDescriptor> {
        self.pending.as_ref()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReaderKind {
    Gpu,
    Cpu,
    Copy,
    Delivery,
    System,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TicketOutcome {
    Complete,
    Failed,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TicketState {
    Open,
    Settled(TicketOutcome),
    Quarantined,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReadError {
    NotAcquired,
    Sealed,
    NoTicket,
    TicketSettled,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrameReadLedger {
    frame_id: u64,
    capability_generation: u64,
    tickets: BTreeMap<ReaderKind, TicketState>,
    source_reads: u64,
    acquire_signaled: bool,
    sealed: bool,
}

impl FrameReadLedger {
    pub fn new(frame_id: u64, capability_generation: u64) -> Self {
        Self {
            frame_id,
            capability_generation,
            tickets: BTreeMap::new(),
            source_reads: 0,
            acquire_signaled: false,
            sealed: false,
        }
    }

    pub fn open_ticket(&mut self, reader: ReaderKind) {
        self.tickets.entry(reader).or_insert(TicketState::Open);
    }

    pub fn signal_acquire(&mut self) {
        self.acquire_signaled = true;
    }

    pub fn seal(&mut self) {
        self.sealed = true;
    }

    pub fn read_source(&mut self, reader: ReaderKind) -> Result<(), ReadError> {
        if self.sealed {
            return Err(ReadError::Sealed);
        }
        if !self.acquire_signaled {
            return Err(ReadError::NotAcquired);
        }
        match self.tickets.get(&reader) {
            Some(TicketState::Open) => {
                self.source_reads += 1;
                Ok(())
            }
            Some(TicketState::Settled(_)) | Some(TicketState::Quarantined) => {
                Err(ReadError::TicketSettled)
            }
            None => Err(ReadError::NoTicket),
        }
    }

    pub fn settle(&mut self, reader: ReaderKind, outcome: TicketOutcome) {
        let state = match outcome {
            TicketOutcome::Unknown => TicketState::Quarantined,
            other => TicketState::Settled(other),
        };
        if let Some(slot) = self.tickets.get_mut(&reader) {
            if matches!(slot, TicketState::Open) {
                *slot = state;
            }
        }
    }

    /// Device loss keeps unsettled tickets in the old generation and
    /// quarantines anything whose completion cannot be proven.
    pub fn quarantine_unsettled(&mut self) -> usize {
        self.sealed = true;
        let mut quarantined = 0;
        for state in self.tickets.values_mut() {
            if matches!(state, TicketState::Open) {
                *state = TicketState::Quarantined;
                quarantined += 1;
            }
        }
        quarantined
    }

    pub fn is_sealed(&self) -> bool {
        self.sealed
    }

    pub fn source_reads(&self) -> u64 {
        self.source_reads
    }

    pub fn frame_id(&self) -> u64 {
        self.frame_id
    }

    pub fn capability_generation(&self) -> u64 {
        self.capability_generation
    }

    pub fn ticket(&self, reader: ReaderKind) -> Option<TicketState> {
        self.tickets.get(&reader).copied()
    }

    /// The buffer is reusable only after every reader ticket settled cleanly;
    /// an unknown or quarantined result keeps it isolated.
    pub fn buffer_reusable(&self) -> bool {
        !self.tickets.is_empty()
            && self
                .tickets
                .values()
                .all(|state| matches!(state, TicketState::Settled(TicketOutcome::Complete)))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LossStage {
    Probe,
    Import,
    Render,
    Wait,
    Submit,
}

impl LossStage {
    pub fn as_str(&self) -> &'static str {
        match self {
            LossStage::Probe => "probe",
            LossStage::Import => "import",
            LossStage::Render => "render",
            LossStage::Wait => "wait",
            LossStage::Submit => "submit",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceLoss {
    pub capability_id: u64,
    pub capability_generation: u64,
    pub stage: LossStage,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InstanceState {
    Active {
        capability_generation: u64,
    },
    Lost {
        capability_generation: u64,
        stage: LossStage,
    },
    Recovering {
        previous_generation: u64,
    },
    Unavailable {
        stage: LossStage,
        missing: Vec<MissingItem>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecoveryError {
    NoActiveInstance,
    StaleLoss,
    ProjectionNotReplayed,
    GenerationNotAdvanced,
    ExplicitApiSwitched(BackendFamily, BackendFamily),
    NotRecovering,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecoveryOutcome {
    Active {
        capability_generation: u64,
    },
    Unavailable {
        stage: LossStage,
        missing: Vec<MissingItem>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LateCompletion {
    Current,
    SettledOldAccountOnly,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceController {
    capability_id: u64,
    state: InstanceState,
    projection_replayed: bool,
}

impl DeviceController {
    pub fn new(capability_id: u64, capability_generation: u64) -> Self {
        Self {
            capability_id,
            state: InstanceState::Active {
                capability_generation,
            },
            projection_replayed: false,
        }
    }

    pub fn state(&self) -> &InstanceState {
        &self.state
    }

    pub fn report_loss(&mut self, loss: &DeviceLoss) -> Result<(), RecoveryError> {
        match &self.state {
            InstanceState::Active {
                capability_generation,
            } if loss.capability_id == self.capability_id
                && loss.capability_generation == *capability_generation =>
            {
                self.state = InstanceState::Lost {
                    capability_generation: *capability_generation,
                    stage: loss.stage,
                };
                self.projection_replayed = false;
                Ok(())
            }
            InstanceState::Active { .. } => Err(RecoveryError::StaleLoss),
            _ => Err(RecoveryError::NoActiveInstance),
        }
    }

    pub fn begin_recovery(&mut self) -> Result<(), RecoveryError> {
        match self.state {
            InstanceState::Lost {
                capability_generation,
                ..
            } => {
                self.state = InstanceState::Recovering {
                    previous_generation: capability_generation,
                };
                self.projection_replayed = false;
                Ok(())
            }
            _ => Err(RecoveryError::NotRecovering),
        }
    }

    /// The host replays its current full projection before any new-generation
    /// frame may submit.
    pub fn replay_projection(&mut self) {
        if matches!(self.state, InstanceState::Recovering { .. }) {
            self.projection_replayed = true;
        }
    }

    pub fn complete_recovery(
        &mut self,
        mode: &BackendSelectionMode,
        outcome: &SelectionOutcome,
        new_generation: u64,
        stage: LossStage,
    ) -> Result<RecoveryOutcome, RecoveryError> {
        let InstanceState::Recovering {
            previous_generation,
        } = self.state
        else {
            return Err(RecoveryError::NotRecovering);
        };
        if !self.projection_replayed {
            return Err(RecoveryError::ProjectionNotReplayed);
        }
        match outcome {
            SelectionOutcome::Selected { api, .. } => {
                if new_generation <= previous_generation {
                    return Err(RecoveryError::GenerationNotAdvanced);
                }
                if let BackendSelectionMode::Explicit(requested) = mode {
                    if api != requested {
                        return Err(RecoveryError::ExplicitApiSwitched(*requested, *api));
                    }
                }
                self.state = InstanceState::Active {
                    capability_generation: new_generation,
                };
                self.projection_replayed = false;
                Ok(RecoveryOutcome::Active {
                    capability_generation: new_generation,
                })
            }
            SelectionOutcome::Disabled { missing, .. } => {
                self.state = InstanceState::Unavailable {
                    stage,
                    missing: missing.clone(),
                };
                Ok(RecoveryOutcome::Unavailable {
                    stage,
                    missing: missing.clone(),
                })
            }
        }
    }

    pub fn late_completion(&self, capability_generation: u64) -> LateCompletion {
        match &self.state {
            InstanceState::Active {
                capability_generation: active,
            } if *active == capability_generation => LateCompletion::Current,
            _ => LateCompletion::SettledOldAccountOnly,
        }
    }

    pub fn accepts_frame(&self, capability_generation: u64) -> bool {
        matches!(
            &self.state,
            InstanceState::Active {
                capability_generation: active
            } if *active == capability_generation
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SystemPresentationReceipt {
    pub frame_id: u64,
    pub task_id: u64,
    pub capability_generation: u64,
    pub kms_accepted: bool,
    pub presented: bool,
    pub buffer_reusable: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrameStatusReport {
    pub frame_id: u64,
    pub domain_complete: bool,
    pub kms_accepted: bool,
    pub presented: bool,
    pub buffer_reusable: bool,
}

/// A domain-side completion never becomes a KMS, presentation or buffer-reuse
/// claim. Only a matching system receipt can set those fields.
pub fn report_frame_status(
    frame_id: u64,
    capability_generation: u64,
    domain_complete: bool,
    receipt: Option<&SystemPresentationReceipt>,
) -> FrameStatusReport {
    let matching = receipt.filter(|receipt| {
        receipt.frame_id == frame_id && receipt.capability_generation == capability_generation
    });
    FrameStatusReport {
        frame_id,
        domain_complete,
        kms_accepted: matching.is_some_and(|receipt| receipt.kms_accepted),
        presented: matching.is_some_and(|receipt| receipt.presented),
        buffer_reusable: matching.is_some_and(|receipt| receipt.buffer_reusable),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bindings() -> ProjectionBindings {
        ProjectionBindings {
            login_instance: 11,
            login_generation: 3,
            domain: 1,
            host_generation: HostGeneration::random(),
            output_layout_generation: 4,
            authorization_generation: 2,
        }
    }

    fn snapshot(candidates: Vec<SystemCandidate>) -> SystemSnapshot {
        SystemSnapshot {
            schema_version: 1,
            capability_generation: 5,
            capability_revision: 9,
            topology_generation: 2,
            candidates,
        }
    }

    fn project(snapshot: &SystemSnapshot, bindings: &ProjectionBindings) -> CapabilityProjection {
        project_for_domain(snapshot, bindings, 100, 7, (1920, 1080))
    }

    fn select(
        projection: &CapabilityProjection,
        mode: BackendSelectionMode,
        requirement: &FrameRequirement,
    ) -> SelectionOutcome {
        select_backend(projection, &projection.targets[0], mode, requirement)
    }

    fn four_candidates() -> Vec<SystemCandidate> {
        vec![
            SystemCandidate::new(4, BackendFamily::CpuSoftware),
            SystemCandidate::new(2, BackendFamily::OpenGl),
            SystemCandidate::new(1, BackendFamily::Vulkan),
            SystemCandidate::new(3, BackendFamily::OpenGlEs),
        ]
    }

    #[test]
    fn auto_selection_follows_fixed_api_order_and_ignores_enumeration() {
        let bindings = bindings();
        let requirement = FrameRequirement::for_size(800, 600);
        let projection = project(&snapshot(four_candidates()), &bindings);
        assert_eq!(
            select(&projection, BackendSelectionMode::Auto, &requirement).selected(),
            Some((1, 5, BackendFamily::Vulkan))
        );

        let mut no_vulkan = four_candidates();
        no_vulkan[2].capabilities.queue = CapabilityState::Unsupported;
        let projection = project(&snapshot(no_vulkan), &bindings);
        assert_eq!(
            select(&projection, BackendSelectionMode::Auto, &requirement).selected(),
            Some((2, 5, BackendFamily::OpenGl))
        );

        let mut no_gl = four_candidates();
        no_gl[1].capabilities.formats[0].import = CapabilityState::Unknown;
        no_gl[2].capabilities.queue = CapabilityState::Unsupported;
        let projection = project(&snapshot(no_gl), &bindings);
        assert_eq!(
            select(&projection, BackendSelectionMode::Auto, &requirement).selected(),
            Some((3, 5, BackendFamily::OpenGlEs))
        );

        let mut cpu_only = four_candidates();
        cpu_only[1].capabilities.queue = CapabilityState::Unsupported;
        cpu_only[2].capabilities.queue = CapabilityState::Unsupported;
        cpu_only[3].capabilities.queue = CapabilityState::Unsupported;
        let projection = project(&snapshot(cpu_only.clone()), &bindings);
        assert_eq!(
            select(&projection, BackendSelectionMode::Auto, &requirement).selected(),
            Some((4, 5, BackendFamily::CpuSoftware))
        );

        cpu_only[0].capabilities.queue = CapabilityState::Unsupported;
        let projection = project(&snapshot(cpu_only), &bindings);
        assert!(matches!(
            select(&projection, BackendSelectionMode::Auto, &requirement),
            SelectionOutcome::Disabled { api: None, .. }
        ));
    }

    #[test]
    fn explicit_selection_never_switches_api_and_reports_missing_item() {
        let bindings = bindings();
        let requirement = FrameRequirement::for_size(800, 600);
        let mut candidates = four_candidates();
        candidates[2].capabilities.queue = CapabilityState::Unsupported;
        let projection = project(&snapshot(candidates), &bindings);
        let outcome = select(
            &projection,
            BackendSelectionMode::Explicit(BackendFamily::Vulkan),
            &requirement,
        );
        match outcome {
            SelectionOutcome::Disabled { api, missing } => {
                assert_eq!(api, Some(BackendFamily::Vulkan));
                assert!(missing.contains(&MissingItem::Queue));
            }
            other => panic!("explicit damaged tier must be disabled, got {other:?}"),
        }
    }

    #[test]
    fn candidate_that_needs_widening_is_skipped_automatically_and_refused_explicitly() {
        let bindings = bindings();
        let requirement = FrameRequirement::for_size(800, 600);
        let mut candidates = four_candidates();
        candidates[2].reachable = false;
        let projection = project(&snapshot(candidates), &bindings);
        assert_eq!(
            select(&projection, BackendSelectionMode::Auto, &requirement).selected(),
            Some((2, 5, BackendFamily::OpenGl))
        );
        let explicit = select(
            &projection,
            BackendSelectionMode::Explicit(BackendFamily::Vulkan),
            &requirement,
        );
        assert!(matches!(
            explicit,
            SelectionOutcome::Disabled { missing, .. }
                if missing.contains(&MissingItem::ReachabilityNotAuthorized)
        ));
    }

    #[test]
    fn unknown_capability_is_never_treated_as_zero_or_borrowed_from_another_api() {
        let bindings = bindings();
        let requirement = FrameRequirement::for_size(800, 600);
        let mut candidates = four_candidates();
        candidates[2].capabilities.max_texture_size = CapabilityValue::Unknown;
        let projection = project(&snapshot(candidates), &bindings);
        assert_eq!(
            select(&projection, BackendSelectionMode::Auto, &requirement).selected(),
            Some((2, 5, BackendFamily::OpenGl))
        );
    }

    #[test]
    fn projection_verification_binds_login_domain_host_and_layout() {
        let bindings = bindings();
        let projection = project(&snapshot(four_candidates()), &bindings);
        let mut verifier = ProjectionVerifier::default();
        verifier.verify(&projection, &bindings).unwrap();

        let mut other = bindings.clone();
        other.domain = 2;
        assert_eq!(
            verifier.verify(&projection, &other),
            Err(ProjectionError::BindingMismatch("domain"))
        );

        let mut reused = projection.clone();
        reused.capability_revision = 9;
        assert_eq!(
            verifier.verify(&reused, &bindings),
            Err(ProjectionError::RevisionReused)
        );

        let mut next = projection.clone();
        next.capability_revision = 10;
        next.capability_generation = 6;
        verifier.verify(&next, &bindings).unwrap();
    }

    fn frame(frame_id: u64, source_id: u64, generation: u64) -> FrameDescriptor {
        FrameDescriptor {
            frame_id,
            source_id,
            output_id: 100,
            output_generation: 7,
            capability_id: 1,
            capability_generation: generation,
            width: 800,
            height: 600,
            format: "rgba8".to_string(),
            modifier: "linear".to_string(),
            planes: vec![PlaneDescriptor {
                fd_generation: 4,
                offset: 0,
                stride: 3200,
                size: 3200 * 600,
            }],
            acquire: AcquireSync::Explicit {
                fence_generation: 1,
            },
            sync_verified: true,
            damage: Some((0, 0, 10, 10)),
        }
    }

    #[test]
    fn descriptor_validation_rejects_bad_fields_before_any_read() {
        let bindings = bindings();
        let projection = project(&snapshot(four_candidates()), &bindings);
        let target = &projection.targets[0];
        let selected = select(
            &projection,
            BackendSelectionMode::Auto,
            &FrameRequirement::for_size(800, 600),
        );
        validate_frame_descriptor(&frame(1, 10, 5), target, &selected, 4).unwrap();

        let mut bad_fd = frame(1, 10, 5);
        bad_fd.planes[0].fd_generation = 3;
        assert_eq!(
            validate_frame_descriptor(&bad_fd, target, &selected, 4),
            Err(DescriptorError::WrongFdGeneration)
        );

        let mut bad_stride = frame(1, 10, 5);
        bad_stride.planes[0].stride = 100;
        assert_eq!(
            validate_frame_descriptor(&bad_stride, target, &selected, 4),
            Err(DescriptorError::BadStride)
        );

        let mut implicit = frame(1, 10, 5);
        implicit.acquire = AcquireSync::ImplicitUnverified;
        assert_eq!(
            validate_frame_descriptor(&implicit, target, &selected, 4),
            Err(DescriptorError::UnverifiedImplicitSync)
        );

        let mut old = frame(1, 10, 5);
        old.capability_generation = 4;
        assert_eq!(
            validate_frame_descriptor(&old, target, &selected, 4),
            Err(DescriptorError::WrongCapability)
        );
    }

    #[test]
    fn acquire_gate_blocks_source_reads_until_signaled() {
        let mut ledger = FrameReadLedger::new(1, 5);
        ledger.open_ticket(ReaderKind::Gpu);
        ledger.open_ticket(ReaderKind::Delivery);
        assert_eq!(
            ledger.read_source(ReaderKind::Gpu),
            Err(ReadError::NotAcquired)
        );
        assert_eq!(ledger.source_reads(), 0);
        ledger.signal_acquire();
        ledger.read_source(ReaderKind::Gpu).unwrap();
        assert_eq!(ledger.source_reads(), 1);
        ledger.settle(ReaderKind::Gpu, TicketOutcome::Complete);
        assert!(!ledger.buffer_reusable());
        ledger.settle(ReaderKind::Delivery, TicketOutcome::Complete);
        assert!(ledger.buffer_reusable());
    }

    #[test]
    fn unknown_ticket_result_keeps_buffer_unreusable() {
        let mut ledger = FrameReadLedger::new(1, 5);
        ledger.open_ticket(ReaderKind::Copy);
        ledger.open_ticket(ReaderKind::System);
        ledger.settle(ReaderKind::Copy, TicketOutcome::Unknown);
        ledger.settle(ReaderKind::System, TicketOutcome::Complete);
        assert!(!ledger.buffer_reusable());
        assert_eq!(
            ledger.ticket(ReaderKind::Copy),
            Some(TicketState::Quarantined)
        );
    }

    #[test]
    fn queue_holds_one_executing_and_one_pending_and_returns_replaced_source() {
        let mut queue = OutputFrameQueue::new(true);
        assert_eq!(
            queue.submit(frame(1, 10, 5)),
            SubmitOutcome::Started { frame_id: 1 }
        );
        assert_eq!(
            queue.submit(frame(2, 11, 5)),
            SubmitOutcome::Queued { frame_id: 2 }
        );
        assert_eq!(
            queue.submit(frame(3, 12, 5)),
            SubmitOutcome::ReplacedPending {
                frame_id: 3,
                returned_source: 11
            }
        );
        assert_eq!(queue.executing().unwrap().frame_id, 1);
        assert_eq!(queue.pending().unwrap().frame_id, 3);
        let completed = queue.complete_executing().unwrap();
        assert_eq!(completed.frame_id, 1);
        assert_eq!(queue.executing().unwrap().frame_id, 3);
    }

    #[test]
    fn queue_without_replacement_applies_backpressure_and_revocation_seals() {
        let mut queue = OutputFrameQueue::new(false);
        queue.submit(frame(1, 10, 5));
        queue.submit(frame(2, 11, 5));
        assert_eq!(
            queue.submit(frame(3, 12, 5)),
            SubmitOutcome::Backpressure { frame_id: 3 }
        );
        assert_eq!(queue.revoke(), Some(11));
        assert!(queue.is_sealed());
        assert_eq!(
            queue.submit(frame(4, 13, 5)),
            SubmitOutcome::Rejected(QueueError::Sealed)
        );
        assert_eq!(queue.barriers(), &[QueueBarrier::Revoke]);
    }

    #[test]
    fn slow_fence_on_one_output_does_not_block_another_queue() {
        let mut slow = OutputFrameQueue::new(true);
        let mut independent = OutputFrameQueue::new(true);
        slow.submit(frame(1, 10, 5));
        slow.submit(frame(2, 11, 5));
        assert_eq!(
            independent.submit(frame(20, 30, 5)),
            SubmitOutcome::Started { frame_id: 20 }
        );
        assert!(independent.complete_executing().is_some());
        assert_eq!(slow.executing().unwrap().frame_id, 1);
    }

    #[test]
    fn device_loss_quarantines_unproven_tickets_and_late_completion_stays_old() {
        let mut ledger = FrameReadLedger::new(1, 5);
        ledger.open_ticket(ReaderKind::Gpu);
        ledger.open_ticket(ReaderKind::Copy);
        ledger.settle(ReaderKind::Copy, TicketOutcome::Complete);
        assert_eq!(ledger.quarantine_unsettled(), 1);
        assert!(!ledger.buffer_reusable());

        let mut controller = DeviceController::new(1, 5);
        controller
            .report_loss(&DeviceLoss {
                capability_id: 1,
                capability_generation: 5,
                stage: LossStage::Render,
            })
            .unwrap();
        assert_eq!(
            controller.late_completion(5),
            LateCompletion::SettledOldAccountOnly
        );
        controller.begin_recovery().unwrap();
        let bindings = bindings();
        let mut candidates = four_candidates();
        candidates[2].capabilities.queue = CapabilityState::Unsupported;
        let snapshot = SystemSnapshot {
            capability_generation: 6,
            capability_revision: 10,
            ..snapshot(candidates)
        };
        let projection = project(&snapshot, &bindings);
        let requirement = FrameRequirement::for_size(800, 600);
        let outcome = select(&projection, BackendSelectionMode::Auto, &requirement);
        assert_eq!(
            controller.complete_recovery(
                &BackendSelectionMode::Auto,
                &outcome,
                6,
                LossStage::Render
            ),
            Err(RecoveryError::ProjectionNotReplayed)
        );
        controller.replay_projection();
        assert_eq!(
            controller.complete_recovery(
                &BackendSelectionMode::Auto,
                &outcome,
                6,
                LossStage::Render
            ),
            Ok(RecoveryOutcome::Active {
                capability_generation: 6
            })
        );
        assert_eq!(
            controller.late_completion(5),
            LateCompletion::SettledOldAccountOnly
        );
        assert!(controller.accepts_frame(6));
        assert!(!controller.accepts_frame(5));
    }

    #[test]
    fn explicit_recovery_never_switches_api_and_reports_unavailable() {
        let mut controller = DeviceController::new(1, 5);
        controller
            .report_loss(&DeviceLoss {
                capability_id: 1,
                capability_generation: 5,
                stage: LossStage::Submit,
            })
            .unwrap();
        controller.begin_recovery().unwrap();
        controller.replay_projection();
        let disabled = SelectionOutcome::Disabled {
            api: Some(BackendFamily::Vulkan),
            missing: vec![MissingItem::Queue],
        };
        assert_eq!(
            controller.complete_recovery(
                &BackendSelectionMode::Explicit(BackendFamily::Vulkan),
                &disabled,
                6,
                LossStage::Submit
            ),
            Ok(RecoveryOutcome::Unavailable {
                stage: LossStage::Submit,
                missing: vec![MissingItem::Queue]
            })
        );
        assert!(matches!(
            controller.state(),
            InstanceState::Unavailable { .. }
        ));
    }

    #[test]
    fn domain_completion_never_claims_system_presentation() {
        let report = report_frame_status(1, 5, true, None);
        assert!(report.domain_complete);
        assert!(!report.kms_accepted);
        assert!(!report.presented);
        assert!(!report.buffer_reusable);

        let stale = SystemPresentationReceipt {
            frame_id: 1,
            task_id: 3,
            capability_generation: 4,
            kms_accepted: true,
            presented: true,
            buffer_reusable: true,
        };
        let report = report_frame_status(1, 5, true, Some(&stale));
        assert!(!report.kms_accepted);
        assert!(!report.presented);
        assert!(!report.buffer_reusable);

        let matching = SystemPresentationReceipt {
            frame_id: 1,
            task_id: 3,
            capability_generation: 5,
            kms_accepted: true,
            presented: true,
            buffer_reusable: false,
        };
        let report = report_frame_status(1, 5, true, Some(&matching));
        assert!(report.kms_accepted);
        assert!(report.presented);
        assert!(!report.buffer_reusable);
    }
}
