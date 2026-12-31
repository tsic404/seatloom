//! Wire DTOs for the domain-host render, effect and Settings boundary.
//!
//! The host crate keeps its render and effect state free of serialization so
//! the control-plane wire shape stays a system-side decision instead of a host
//! ABI. Every request converts through a fallible boundary: malformed hex,
//! versions or digests are rejected as `invalid` instead of being guessed.

use std::collections::{BTreeMap, BTreeSet};

use seatloom_domain_host::effect_catalog::{EffectReason, EffectState, WindowState};
use seatloom_domain_host::effect_package::{NodeKind, PackageDigest, PackageVersion, ParamValue};
use seatloom_domain_host::effect_policy::{
    ExplainSnapshot, ExplainedDisabled, ExplainedItem, ExplainedSource, PreferenceEntry,
    WindowKind, WindowPin,
};
use seatloom_domain_host::effect_registry::{PackageIdentity, PackageState, ValidationReceipt};
use seatloom_domain_host::host_runtime::{
    CatalogEntryView, SettingsRequest, SettingsResponse, WindowView,
};
use seatloom_domain_host::render_projection::{
    AcquireSync, BackendFamily, BackendSelectionMode, CandidateCapabilities, CapabilityState,
    CapabilityValue, DeviceLoss, FormatSupport, FrameDescriptor, InstanceState, LossStage,
    MissingItem, PlaneDescriptor, ProbeFailure, QueueError, SelectionOutcome, SubmitOutcome,
    SyncSupport, SystemCandidate, SystemSnapshot,
};
use seatloom_domain_host::{
    CapabilitySnapshot, HostGeneration, HostRenderError, HostWindowStateReport, LaunchId,
};
use serde::{Deserialize, Serialize};

pub type WireResult<T> = Result<T, &'static str>;

fn invalid(message: &'static str) -> &'static str {
    message
}

pub fn encode_hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut text, "{byte:02x}");
    }
    text
}

pub fn decode_hex(text: &str) -> WireResult<Vec<u8>> {
    let bytes = text.as_bytes();
    if bytes.len() % 2 != 0 {
        return Err(invalid("invalid hex payload"));
    }
    let nibble = |byte: u8| -> WireResult<u8> {
        match byte {
            b'0'..=b'9' => Ok(byte - b'0'),
            b'a'..=b'f' => Ok(byte - b'a' + 10),
            _ => Err(invalid("invalid hex payload")),
        }
    };
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        out.push((nibble(pair[0])? << 4) | nibble(pair[1])?);
    }
    Ok(out)
}

fn parse_version(text: &str) -> WireResult<PackageVersion> {
    PackageVersion::parse(text).ok_or(invalid("invalid package version"))
}

fn parse_digest(text: &str) -> WireResult<PackageDigest> {
    PackageDigest::from_hex(text).ok_or(invalid("invalid package digest"))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum BackendFamilyWire {
    #[serde(rename = "vulkan")]
    Vulkan,
    #[serde(rename = "gl")]
    OpenGl,
    #[serde(rename = "gles")]
    OpenGlEs,
    #[serde(rename = "cpu")]
    CpuSoftware,
}

impl BackendFamilyWire {
    pub fn into_host(self) -> BackendFamily {
        match self {
            BackendFamilyWire::Vulkan => BackendFamily::Vulkan,
            BackendFamilyWire::OpenGl => BackendFamily::OpenGl,
            BackendFamilyWire::OpenGlEs => BackendFamily::OpenGlEs,
            BackendFamilyWire::CpuSoftware => BackendFamily::CpuSoftware,
        }
    }

    pub fn from_host(api: BackendFamily) -> Self {
        match api {
            BackendFamily::Vulkan => BackendFamilyWire::Vulkan,
            BackendFamily::OpenGl => BackendFamilyWire::OpenGl,
            BackendFamily::OpenGlEs => BackendFamilyWire::OpenGlEs,
            BackendFamily::CpuSoftware => BackendFamilyWire::CpuSoftware,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum NodeKindWire {
    #[serde(rename = "backdrop-blur")]
    BackdropBlur,
    #[serde(rename = "shadow")]
    Shadow,
    #[serde(rename = "round-clip")]
    RoundClip,
    #[serde(rename = "focus-outline")]
    FocusOutline,
}

impl NodeKindWire {
    pub fn into_host(self) -> NodeKind {
        match self {
            NodeKindWire::BackdropBlur => NodeKind::BackdropBlur,
            NodeKindWire::Shadow => NodeKind::Shadow,
            NodeKindWire::RoundClip => NodeKind::RoundClip,
            NodeKindWire::FocusOutline => NodeKind::FocusOutline,
        }
    }

    pub fn from_host(node: NodeKind) -> Self {
        match node {
            NodeKind::BackdropBlur => NodeKindWire::BackdropBlur,
            NodeKind::Shadow => NodeKindWire::Shadow,
            NodeKind::RoundClip => NodeKindWire::RoundClip,
            NodeKind::FocusOutline => NodeKindWire::FocusOutline,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityStateWire {
    Verified,
    Unknown,
    Unsupported,
}

impl From<CapabilityState> for CapabilityStateWire {
    fn from(state: CapabilityState) -> Self {
        match state {
            CapabilityState::Verified => CapabilityStateWire::Verified,
            CapabilityState::Unknown => CapabilityStateWire::Unknown,
            CapabilityState::Unsupported => CapabilityStateWire::Unsupported,
        }
    }
}

impl CapabilityStateWire {
    pub fn into_host(self) -> CapabilityState {
        match self {
            CapabilityStateWire::Verified => CapabilityState::Verified,
            CapabilityStateWire::Unknown => CapabilityState::Unknown,
            CapabilityStateWire::Unsupported => CapabilityState::Unsupported,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum CapabilityValueWire<T> {
    Verified { value: T },
    Unknown,
    Unsupported,
}

impl<T> CapabilityValueWire<T> {
    pub fn into_host(self) -> CapabilityValue<T> {
        match self {
            CapabilityValueWire::Verified { value } => CapabilityValue::Verified(value),
            CapabilityValueWire::Unknown => CapabilityValue::Unknown,
            CapabilityValueWire::Unsupported => CapabilityValue::Unsupported,
        }
    }
}

impl<T> From<CapabilityValue<T>> for CapabilityValueWire<T> {
    fn from(value: CapabilityValue<T>) -> Self {
        match value {
            CapabilityValue::Verified(value) => CapabilityValueWire::Verified { value },
            CapabilityValue::Unknown => CapabilityValueWire::Unknown,
            CapabilityValue::Unsupported => CapabilityValueWire::Unsupported,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormatSupportWire {
    pub format: String,
    pub modifier: String,
    pub import: CapabilityStateWire,
    pub export: CapabilityStateWire,
}

impl FormatSupportWire {
    pub fn into_host(self) -> FormatSupport {
        FormatSupport {
            format: self.format,
            modifier: self.modifier,
            import: self.import.into_host(),
            export: self.export.into_host(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncSupportWire {
    pub acquire: String,
    pub release: String,
    pub state: CapabilityStateWire,
}

impl SyncSupportWire {
    pub fn into_host(self) -> SyncSupport {
        SyncSupport {
            acquire: self.acquire,
            release: self.release,
            state: self.state.into_host(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidateCapabilitiesWire {
    pub queue: CapabilityStateWire,
    pub output_reachable: CapabilityStateWire,
    pub formats: Vec<FormatSupportWire>,
    pub sync: Vec<SyncSupportWire>,
    pub color: CapabilityStateWire,
    pub alpha: CapabilityStateWire,
    pub max_texture_size: CapabilityValueWire<[u32; 2]>,
    pub max_inflight: CapabilityValueWire<u32>,
    pub time_budget_ns: CapabilityValueWire<u64>,
    pub storage_budget_bytes: CapabilityValueWire<u64>,
    pub execution_budget: CapabilityValueWire<u64>,
    pub effect_nodes: BTreeSet<NodeKindWire>,
}

impl CandidateCapabilitiesWire {
    pub fn into_host(self) -> CandidateCapabilities {
        let max_texture_size = match self.max_texture_size.into_host() {
            CapabilityValue::Verified([width, height]) => {
                CapabilityValue::Verified((width, height))
            }
            CapabilityValue::Unknown => CapabilityValue::Unknown,
            CapabilityValue::Unsupported => CapabilityValue::Unsupported,
        };
        CandidateCapabilities {
            queue: self.queue.into_host(),
            output_reachable: self.output_reachable.into_host(),
            formats: self
                .formats
                .into_iter()
                .map(FormatSupportWire::into_host)
                .collect(),
            sync: self
                .sync
                .into_iter()
                .map(SyncSupportWire::into_host)
                .collect(),
            color: self.color.into_host(),
            alpha: self.alpha.into_host(),
            max_texture_size,
            max_inflight: self.max_inflight.into_host(),
            time_budget_ns: self.time_budget_ns.into_host(),
            storage_budget_bytes: self.storage_budget_bytes.into_host(),
            execution_budget: self.execution_budget.into_host(),
            effect_nodes: self
                .effect_nodes
                .into_iter()
                .map(NodeKindWire::into_host)
                .collect(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeFailureWire {
    pub stage: String,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemCandidateWire {
    pub capability_id: u64,
    pub api: BackendFamilyWire,
    pub reachable: bool,
    pub capabilities: CandidateCapabilitiesWire,
    pub failure: Option<ProbeFailureWire>,
    pub driver_version: String,
    pub device_id: String,
    pub device_name: String,
    pub worker_generation: u64,
    pub domain_bindings: BTreeSet<u64>,
    pub probe_stage: Option<String>,
}

impl SystemCandidateWire {
    pub fn into_host(self) -> SystemCandidate {
        SystemCandidate {
            capability_id: self.capability_id,
            api: self.api.into_host(),
            reachable: self.reachable,
            capabilities: self.capabilities.into_host(),
            failure: self.failure.map(|failure| ProbeFailure {
                stage: failure.stage,
                reason: failure.reason,
            }),
            driver_version: self.driver_version,
            device_id: self.device_id,
            device_name: self.device_name,
            worker_generation: self.worker_generation,
            domain_bindings: self.domain_bindings,
            probe_stage: self.probe_stage,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemSnapshotWire {
    pub schema_version: u32,
    pub capability_generation: u64,
    pub capability_revision: u64,
    pub topology_generation: u64,
    pub candidates: Vec<SystemCandidateWire>,
}

impl SystemSnapshotWire {
    pub fn into_host(self) -> SystemSnapshot {
        SystemSnapshot {
            schema_version: self.schema_version,
            capability_generation: self.capability_generation,
            capability_revision: self.capability_revision,
            topology_generation: self.topology_generation,
            candidates: self
                .candidates
                .into_iter()
                .map(SystemCandidateWire::into_host)
                .collect(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VisibleSizeWire {
    pub width: u32,
    pub height: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum BackendSelectionModeWire {
    Auto,
    Explicit { api: BackendFamilyWire },
}

impl BackendSelectionModeWire {
    pub fn into_host(self) -> BackendSelectionMode {
        match self {
            BackendSelectionModeWire::Auto => BackendSelectionMode::Auto,
            BackendSelectionModeWire::Explicit { api } => {
                BackendSelectionMode::Explicit(api.into_host())
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilitySnapshotWire {
    pub snapshot: SystemSnapshotWire,
    pub mode: BackendSelectionModeWire,
    pub output_id: u64,
    pub output_generation: u64,
    pub layout_generation: u64,
    pub visible_size: VisibleSizeWire,
}

impl CapabilitySnapshotWire {
    pub fn into_host(self) -> CapabilitySnapshot {
        CapabilitySnapshot {
            snapshot: self.snapshot.into_host(),
            mode: self.mode.into_host(),
            output_id: self.output_id,
            output_generation: self.output_generation,
            layout_generation: self.layout_generation,
            visible_size: (self.visible_size.width, self.visible_size.height),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MissingItemWire {
    BackendUnavailable,
    ReachabilityNotAuthorized,
    Queue,
    OutputReachability,
    FormatImport { format: String, modifier: String },
    FormatExport { format: String, modifier: String },
    Sync { acquire: String, release: String },
    Color,
    Alpha,
    MaxTextureSize,
    MaxInflight,
    TimeBudget,
    StorageBudget,
    ExecutionBudget,
    EffectNode { node: NodeKindWire },
    ProbeFailed { stage: String },
}

impl From<MissingItem> for MissingItemWire {
    fn from(item: MissingItem) -> Self {
        match item {
            MissingItem::BackendUnavailable => MissingItemWire::BackendUnavailable,
            MissingItem::ReachabilityNotAuthorized => MissingItemWire::ReachabilityNotAuthorized,
            MissingItem::Queue => MissingItemWire::Queue,
            MissingItem::OutputReachability => MissingItemWire::OutputReachability,
            MissingItem::FormatImport(format, modifier) => {
                MissingItemWire::FormatImport { format, modifier }
            }
            MissingItem::FormatExport(format, modifier) => {
                MissingItemWire::FormatExport { format, modifier }
            }
            MissingItem::Sync(acquire, release) => MissingItemWire::Sync { acquire, release },
            MissingItem::Color => MissingItemWire::Color,
            MissingItem::Alpha => MissingItemWire::Alpha,
            MissingItem::MaxTextureSize => MissingItemWire::MaxTextureSize,
            MissingItem::MaxInflight => MissingItemWire::MaxInflight,
            MissingItem::TimeBudget => MissingItemWire::TimeBudget,
            MissingItem::StorageBudget => MissingItemWire::StorageBudget,
            MissingItem::ExecutionBudget => MissingItemWire::ExecutionBudget,
            MissingItem::EffectNode(node) => MissingItemWire::EffectNode {
                node: NodeKindWire::from_host(node),
            },
            MissingItem::ProbeFailed(stage) => MissingItemWire::ProbeFailed { stage },
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SelectionOutcomeWire {
    Selected {
        capability_id: u64,
        capability_generation: u64,
        api: BackendFamilyWire,
    },
    Disabled {
        api: Option<BackendFamilyWire>,
        missing: Vec<MissingItemWire>,
    },
}

impl From<SelectionOutcome> for SelectionOutcomeWire {
    fn from(outcome: SelectionOutcome) -> Self {
        match outcome {
            SelectionOutcome::Selected {
                capability_id,
                capability_generation,
                api,
            } => SelectionOutcomeWire::Selected {
                capability_id,
                capability_generation,
                api: BackendFamilyWire::from_host(api),
            },
            SelectionOutcome::Disabled { api, missing } => SelectionOutcomeWire::Disabled {
                api: api.map(BackendFamilyWire::from_host),
                missing: missing.into_iter().map(MissingItemWire::from).collect(),
            },
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlaneDescriptorWire {
    pub fd_generation: u64,
    pub offset: u32,
    pub stride: u32,
    pub size: u64,
}

impl PlaneDescriptorWire {
    pub fn into_host(self) -> PlaneDescriptor {
        PlaneDescriptor {
            fd_generation: self.fd_generation,
            offset: self.offset,
            stride: self.stride,
            size: self.size,
        }
    }

    pub fn from_host(plane: PlaneDescriptor) -> Self {
        PlaneDescriptorWire {
            fd_generation: plane.fd_generation,
            offset: plane.offset,
            stride: plane.stride,
            size: plane.size,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AcquireSyncWire {
    Explicit { fence_generation: u64 },
    ImplicitUnverified,
    Missing,
}

impl AcquireSyncWire {
    pub fn into_host(self) -> AcquireSync {
        match self {
            AcquireSyncWire::Explicit { fence_generation } => {
                AcquireSync::Explicit { fence_generation }
            }
            AcquireSyncWire::ImplicitUnverified => AcquireSync::ImplicitUnverified,
            AcquireSyncWire::Missing => AcquireSync::Missing,
        }
    }

    pub fn from_host(sync: AcquireSync) -> Self {
        match sync {
            AcquireSync::Explicit { fence_generation } => {
                AcquireSyncWire::Explicit { fence_generation }
            }
            AcquireSync::ImplicitUnverified => AcquireSyncWire::ImplicitUnverified,
            AcquireSync::Missing => AcquireSyncWire::Missing,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrameDescriptorWire {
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
    pub planes: Vec<PlaneDescriptorWire>,
    pub acquire: AcquireSyncWire,
    pub sync_verified: bool,
    pub damage: Option<[u32; 4]>,
}

impl FrameDescriptorWire {
    pub fn into_host(self) -> FrameDescriptor {
        FrameDescriptor {
            frame_id: self.frame_id,
            source_id: self.source_id,
            output_id: self.output_id,
            output_generation: self.output_generation,
            capability_id: self.capability_id,
            capability_generation: self.capability_generation,
            width: self.width,
            height: self.height,
            format: self.format,
            modifier: self.modifier,
            planes: self
                .planes
                .into_iter()
                .map(PlaneDescriptorWire::into_host)
                .collect(),
            acquire: self.acquire.into_host(),
            sync_verified: self.sync_verified,
            damage: self.damage.map(|[x, y, w, h]| (x, y, w, h)),
        }
    }

    pub fn from_host(frame: FrameDescriptor) -> Self {
        FrameDescriptorWire {
            frame_id: frame.frame_id,
            source_id: frame.source_id,
            output_id: frame.output_id,
            output_generation: frame.output_generation,
            capability_id: frame.capability_id,
            capability_generation: frame.capability_generation,
            width: frame.width,
            height: frame.height,
            format: frame.format,
            modifier: frame.modifier,
            planes: frame
                .planes
                .into_iter()
                .map(PlaneDescriptorWire::from_host)
                .collect(),
            acquire: AcquireSyncWire::from_host(frame.acquire),
            sync_verified: frame.sync_verified,
            damage: frame.damage.map(|(x, y, w, h)| [x, y, w, h]),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum QueueErrorWire {
    Sealed,
    OutputGenerationMismatch,
    CapabilityGenerationMismatch,
}

impl From<QueueError> for QueueErrorWire {
    fn from(error: QueueError) -> Self {
        match error {
            QueueError::Sealed => QueueErrorWire::Sealed,
            QueueError::OutputGenerationMismatch => QueueErrorWire::OutputGenerationMismatch,
            QueueError::CapabilityGenerationMismatch => {
                QueueErrorWire::CapabilityGenerationMismatch
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SubmitOutcomeWire {
    Started { frame_id: u64 },
    Queued { frame_id: u64 },
    ReplacedPending { frame_id: u64, returned_source: u64 },
    Backpressure { frame_id: u64 },
    Rejected { error: QueueErrorWire },
}

impl From<SubmitOutcome> for SubmitOutcomeWire {
    fn from(outcome: SubmitOutcome) -> Self {
        match outcome {
            SubmitOutcome::Started { frame_id } => SubmitOutcomeWire::Started { frame_id },
            SubmitOutcome::Queued { frame_id } => SubmitOutcomeWire::Queued { frame_id },
            SubmitOutcome::ReplacedPending {
                frame_id,
                returned_source,
            } => SubmitOutcomeWire::ReplacedPending {
                frame_id,
                returned_source,
            },
            SubmitOutcome::Backpressure { frame_id } => {
                SubmitOutcomeWire::Backpressure { frame_id }
            }
            SubmitOutcome::Rejected(error) => SubmitOutcomeWire::Rejected {
                error: QueueErrorWire::from(error),
            },
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LossStageWire {
    #[serde(rename = "probe")]
    Probe,
    #[serde(rename = "import")]
    Import,
    #[serde(rename = "render")]
    Render,
    #[serde(rename = "wait")]
    Wait,
    #[serde(rename = "submit")]
    Submit,
}

impl LossStageWire {
    pub fn into_host(self) -> LossStage {
        match self {
            LossStageWire::Probe => LossStage::Probe,
            LossStageWire::Import => LossStage::Import,
            LossStageWire::Render => LossStage::Render,
            LossStageWire::Wait => LossStage::Wait,
            LossStageWire::Submit => LossStage::Submit,
        }
    }

    pub fn from_host(stage: LossStage) -> Self {
        match stage {
            LossStage::Probe => LossStageWire::Probe,
            LossStage::Import => LossStageWire::Import,
            LossStage::Render => LossStageWire::Render,
            LossStage::Wait => LossStageWire::Wait,
            LossStage::Submit => LossStageWire::Submit,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceLossWire {
    pub capability_id: u64,
    pub capability_generation: u64,
    pub stage: LossStageWire,
}

impl DeviceLossWire {
    pub fn into_host(self) -> DeviceLoss {
        DeviceLoss {
            capability_id: self.capability_id,
            capability_generation: self.capability_generation,
            stage: self.stage.into_host(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum InstanceStateWire {
    Active {
        capability_generation: u64,
    },
    Lost {
        capability_generation: u64,
        stage: LossStageWire,
    },
    Recovering {
        previous_generation: u64,
    },
    Unavailable {
        stage: LossStageWire,
        missing: Vec<MissingItemWire>,
    },
}

impl From<InstanceState> for InstanceStateWire {
    fn from(state: InstanceState) -> Self {
        match state {
            InstanceState::Active {
                capability_generation,
            } => InstanceStateWire::Active {
                capability_generation,
            },
            InstanceState::Lost {
                capability_generation,
                stage,
            } => InstanceStateWire::Lost {
                capability_generation,
                stage: LossStageWire::from_host(stage),
            },
            InstanceState::Recovering {
                previous_generation,
            } => InstanceStateWire::Recovering {
                previous_generation,
            },
            InstanceState::Unavailable { stage, missing } => InstanceStateWire::Unavailable {
                stage: LossStageWire::from_host(stage),
                missing: missing.into_iter().map(MissingItemWire::from).collect(),
            },
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowStateWire {
    pub maximized: bool,
    pub tiled: bool,
    pub fullscreen: bool,
    pub focused: bool,
}

impl WindowStateWire {
    pub fn into_host(self) -> WindowState {
        WindowState {
            maximized: self.maximized,
            tiled: self.tiled,
            fullscreen: self.fullscreen,
            focused: self.focused,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostWindowStateReportWire {
    pub domain: u64,
    pub host_generation: HostGeneration,
    pub launch_id: LaunchId,
    pub window: u64,
    pub view: u64,
    pub state: WindowStateWire,
}

impl HostWindowStateReportWire {
    pub fn into_host(self) -> HostWindowStateReport {
        HostWindowStateReport {
            domain: self.domain,
            host_generation: self.host_generation,
            launch_id: self.launch_id,
            window: self.window,
            view: self.view,
            state: self.state.into_host(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowPinWire {
    pub id: String,
    pub generation: String,
}

impl WindowPinWire {
    pub fn into_host(self) -> WindowPin {
        WindowPin {
            id: self.id,
            generation: self.generation,
        }
    }

    pub fn from_host(pin: WindowPin) -> Self {
        WindowPinWire {
            id: pin.id,
            generation: pin.generation,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum WindowKindWire {
    #[serde(rename = "normal")]
    Normal,
    #[serde(rename = "dialog")]
    Dialog,
}

impl WindowKindWire {
    pub fn from_host(kind: WindowKind) -> Self {
        match kind {
            WindowKind::Normal => WindowKindWire::Normal,
            WindowKind::Dialog => WindowKindWire::Dialog,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ParamValueWire {
    Number { value: f64 },
    Bool { value: bool },
    Rgba { value: [f64; 4] },
}

impl ParamValueWire {
    pub fn into_host(self) -> ParamValue {
        match self {
            ParamValueWire::Number { value } => ParamValue::Number(value),
            ParamValueWire::Bool { value } => ParamValue::Bool(value),
            ParamValueWire::Rgba { value } => ParamValue::Rgba(value),
        }
    }

    pub fn from_host(value: ParamValue) -> Self {
        match value {
            ParamValue::Number(value) => ParamValueWire::Number { value },
            ParamValue::Bool(value) => ParamValueWire::Bool { value },
            ParamValue::Rgba(value) => ParamValueWire::Rgba { value },
        }
    }
}

fn params_to_wire(params: &BTreeMap<String, ParamValue>) -> BTreeMap<String, ParamValueWire> {
    params
        .iter()
        .map(|(key, value)| (key.clone(), ParamValueWire::from_host(value.clone())))
        .collect()
}

fn params_from_wire(params: BTreeMap<String, ParamValueWire>) -> BTreeMap<String, ParamValue> {
    params
        .into_iter()
        .map(|(key, value)| (key, value.into_host()))
        .collect()
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PreferenceEntryWire {
    pub effect_id: String,
    pub version: String,
    #[serde(default)]
    pub params: BTreeMap<String, ParamValueWire>,
}

impl PreferenceEntryWire {
    pub fn into_host(self) -> WireResult<PreferenceEntry> {
        Ok(PreferenceEntry {
            effect_id: self.effect_id,
            version: parse_version(&self.version)?,
            params: params_from_wire(self.params),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageEnableValidationWire {
    pub token: u64,
    pub raw: String,
}

impl PackageEnableValidationWire {
    pub fn into_host(self) -> WireResult<seatloom_domain_host::PackageEnableValidation> {
        Ok(seatloom_domain_host::PackageEnableValidation {
            token: self.token,
            raw: decode_hex(&self.raw)?.into_boxed_slice(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackendResultWire {
    pub api: BackendFamilyWire,
    pub available: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SettingsRequestWire {
    GetLocalPublisher,
    ListCatalog,
    ListWindows,
    ValidatePackage {
        raw: String,
        backend_results: Vec<BackendResultWire>,
    },
    RegisterPackage {
        token: u64,
        raw: String,
    },
    ListPackages,
    SetPackageEnabled {
        effect_id: String,
        version: String,
        digest: String,
        enabled: bool,
        #[serde(default)]
        validation: Option<PackageEnableValidationWire>,
    },
    WithdrawPackage {
        effect_id: String,
        version: String,
        digest: String,
    },
    ReloadPolicy {
        bytes: String,
        expected_revision: u64,
    },
    RollbackPolicy {
        expected_revision: u64,
    },
    SetPreferences {
        window: WindowPinWire,
        preferences: Vec<PreferenceEntryWire>,
    },
    ExplainWindow {
        window: WindowPinWire,
    },
}

impl SettingsRequestWire {
    pub fn into_host(self) -> WireResult<SettingsRequest> {
        Ok(match self {
            SettingsRequestWire::GetLocalPublisher => SettingsRequest::GetLocalPublisher,
            SettingsRequestWire::ListCatalog => SettingsRequest::ListCatalog,
            SettingsRequestWire::ListWindows => SettingsRequest::ListWindows,
            SettingsRequestWire::ValidatePackage {
                raw,
                backend_results,
            } => SettingsRequest::ValidatePackage {
                raw: decode_hex(&raw)?.into_boxed_slice(),
                backend_results: backend_results
                    .into_iter()
                    .map(|result| (result.api.into_host(), result.available))
                    .collect(),
            },
            SettingsRequestWire::RegisterPackage { token, raw } => {
                SettingsRequest::RegisterPackage {
                    token,
                    raw: decode_hex(&raw)?.into_boxed_slice(),
                }
            }
            SettingsRequestWire::ListPackages => SettingsRequest::ListPackages,
            SettingsRequestWire::SetPackageEnabled {
                effect_id,
                version,
                digest,
                enabled,
                validation,
            } => SettingsRequest::SetPackageEnabled {
                effect_id,
                version: parse_version(&version)?,
                digest: parse_digest(&digest)?,
                enabled,
                validation: validation
                    .map(PackageEnableValidationWire::into_host)
                    .transpose()?,
            },
            SettingsRequestWire::WithdrawPackage {
                effect_id,
                version,
                digest,
            } => SettingsRequest::WithdrawPackage {
                effect_id,
                version: parse_version(&version)?,
                digest: parse_digest(&digest)?,
            },
            SettingsRequestWire::ReloadPolicy {
                bytes,
                expected_revision,
            } => SettingsRequest::ReloadPolicy {
                bytes: decode_hex(&bytes)?,
                expected_revision,
            },
            SettingsRequestWire::RollbackPolicy { expected_revision } => {
                SettingsRequest::RollbackPolicy { expected_revision }
            }
            SettingsRequestWire::SetPreferences {
                window,
                preferences,
            } => SettingsRequest::SetPreferences {
                window: window.into_host(),
                preferences: preferences
                    .into_iter()
                    .map(PreferenceEntryWire::into_host)
                    .collect::<WireResult<Vec<_>>>()?,
            },
            SettingsRequestWire::ExplainWindow { window } => SettingsRequest::ExplainWindow {
                window: window.into_host(),
            },
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PackageStateWire {
    #[serde(rename = "validation")]
    Validation,
    #[serde(rename = "registered")]
    Registered,
    #[serde(rename = "disabled")]
    Disabled,
    #[serde(rename = "withdrawn")]
    Withdrawn,
    #[serde(rename = "quarantined")]
    Quarantined,
}

impl From<PackageState> for PackageStateWire {
    fn from(state: PackageState) -> Self {
        match state {
            PackageState::Validation => PackageStateWire::Validation,
            PackageState::Registered => PackageStateWire::Registered,
            PackageState::Disabled => PackageStateWire::Disabled,
            PackageState::Withdrawn => PackageStateWire::Withdrawn,
            PackageState::Quarantined => PackageStateWire::Quarantined,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum EffectStateWire {
    #[serde(rename = "pending")]
    Pending,
    #[serde(rename = "applied")]
    Applied,
    #[serde(rename = "degraded")]
    Degraded,
    #[serde(rename = "rejected")]
    Rejected,
}

impl From<EffectState> for EffectStateWire {
    fn from(state: EffectState) -> Self {
        match state {
            EffectState::Pending => EffectStateWire::Pending,
            EffectState::Applied => EffectStateWire::Applied,
            EffectState::Degraded => EffectStateWire::Degraded,
            EffectState::Rejected => EffectStateWire::Rejected,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum EffectReasonWire {
    #[serde(rename = "missing_capability")]
    MissingCapability,
    #[serde(rename = "compile_failed")]
    CompileFailed,
    #[serde(rename = "budget_exceeded")]
    BudgetExceeded,
    #[serde(rename = "timeout")]
    Timeout,
    #[serde(rename = "execution_failed")]
    ExecutionFailed,
    #[serde(rename = "input_denied")]
    InputDenied,
    #[serde(rename = "device_lost")]
    DeviceLost,
    #[serde(rename = "window_state")]
    WindowState,
    #[serde(rename = "unfocused")]
    Unfocused,
    #[serde(rename = "policy_override")]
    PolicyOverride,
    #[serde(rename = "incompatible_version")]
    IncompatibleVersion,
    #[serde(rename = "withdrawn")]
    Withdrawn,
    #[serde(rename = "recovery_unproven")]
    RecoveryUnproven,
    #[serde(rename = "invalid_argument")]
    InvalidArgument,
}

impl From<EffectReason> for EffectReasonWire {
    fn from(reason: EffectReason) -> Self {
        match reason {
            EffectReason::MissingCapability => EffectReasonWire::MissingCapability,
            EffectReason::CompileFailed => EffectReasonWire::CompileFailed,
            EffectReason::BudgetExceeded => EffectReasonWire::BudgetExceeded,
            EffectReason::Timeout => EffectReasonWire::Timeout,
            EffectReason::ExecutionFailed => EffectReasonWire::ExecutionFailed,
            EffectReason::InputDenied => EffectReasonWire::InputDenied,
            EffectReason::DeviceLost => EffectReasonWire::DeviceLost,
            EffectReason::WindowState => EffectReasonWire::WindowState,
            EffectReason::Unfocused => EffectReasonWire::Unfocused,
            EffectReason::PolicyOverride => EffectReasonWire::PolicyOverride,
            EffectReason::IncompatibleVersion => EffectReasonWire::IncompatibleVersion,
            EffectReason::Withdrawn => EffectReasonWire::Withdrawn,
            EffectReason::RecoveryUnproven => EffectReasonWire::RecoveryUnproven,
            EffectReason::InvalidParameter => EffectReasonWire::InvalidArgument,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExplainedSourceWire {
    #[serde(rename = "policy_override")]
    PolicyOverride,
    #[serde(rename = "preference")]
    Preference,
}

impl From<ExplainedSource> for ExplainedSourceWire {
    fn from(source: ExplainedSource) -> Self {
        match source {
            ExplainedSource::PolicyOverride => ExplainedSourceWire::PolicyOverride,
            ExplainedSource::Preference => ExplainedSourceWire::Preference,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogEntryViewWire {
    pub id: String,
    pub version: String,
    pub builtin: bool,
}

impl From<CatalogEntryView> for CatalogEntryViewWire {
    fn from(entry: CatalogEntryView) -> Self {
        CatalogEntryViewWire {
            id: entry.id,
            version: entry.version.to_string(),
            builtin: entry.builtin,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowViewWire {
    pub pin: WindowPinWire,
    pub window_generation: u64,
    pub app: String,
    pub kind: Option<WindowKindWire>,
    pub visible: bool,
    pub authorized: bool,
}

impl From<WindowView> for WindowViewWire {
    fn from(view: WindowView) -> Self {
        WindowViewWire {
            pin: WindowPinWire::from_host(view.pin),
            window_generation: view.window_generation,
            app: view.app,
            kind: view.kind.map(WindowKindWire::from_host),
            visible: view.visible,
            authorized: view.authorized,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageViewWire {
    pub id: String,
    pub version: String,
    pub digest: String,
    pub publisher: String,
    pub state: PackageStateWire,
    pub available_backends: Vec<BackendFamilyWire>,
}

impl From<seatloom_domain_host::PackageView> for PackageViewWire {
    fn from(view: seatloom_domain_host::PackageView) -> Self {
        PackageViewWire {
            id: view.id,
            version: view.version.to_string(),
            digest: view.digest.to_hex(),
            publisher: view.publisher,
            state: PackageStateWire::from(view.state),
            available_backends: view
                .available_backends
                .into_iter()
                .map(BackendFamilyWire::from_host)
                .collect(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageIdentityWire {
    pub id: String,
    pub version: String,
    pub digest: String,
}

impl From<PackageIdentity> for PackageIdentityWire {
    fn from(identity: PackageIdentity) -> Self {
        PackageIdentityWire {
            id: identity.id,
            version: identity.version.to_string(),
            digest: identity.digest.to_hex(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationReceiptWire {
    pub token: u64,
    pub identity: PackageIdentityWire,
    pub publisher: String,
    pub available_backends: Vec<BackendFamilyWire>,
    pub issued_at: u64,
    pub consumed: bool,
}

impl From<ValidationReceipt> for ValidationReceiptWire {
    fn from(receipt: ValidationReceipt) -> Self {
        ValidationReceiptWire {
            token: receipt.token,
            identity: PackageIdentityWire::from(receipt.identity),
            publisher: receipt.publisher,
            available_backends: receipt
                .available_backends
                .into_iter()
                .map(BackendFamilyWire::from_host)
                .collect(),
            issued_at: receipt.issued_at,
            consumed: receipt.consumed,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ExplainedItemWire {
    pub effect_id: String,
    pub request_version: Option<String>,
    pub request_params: BTreeMap<String, ParamValueWire>,
    pub resolved_params: Option<BTreeMap<String, ParamValueWire>>,
    pub winner_rule: Option<String>,
    pub overridden_rules: Vec<String>,
    pub source: ExplainedSourceWire,
    pub policy_override: bool,
    pub backend: Option<BackendFamilyWire>,
    pub tier: Option<u8>,
    pub state: EffectStateWire,
    pub actual: Option<BTreeMap<String, ParamValueWire>>,
    pub off: bool,
    pub reason: Option<EffectReasonWire>,
    pub frame_id: Option<u64>,
}

impl From<ExplainedItem> for ExplainedItemWire {
    fn from(item: ExplainedItem) -> Self {
        ExplainedItemWire {
            effect_id: item.effect_id,
            request_version: item.request_version.map(|version| version.to_string()),
            request_params: params_to_wire(&item.request_params),
            resolved_params: item.resolved_params.as_ref().map(params_to_wire),
            winner_rule: item.winner_rule,
            overridden_rules: item.overridden_rules,
            source: ExplainedSourceWire::from(item.source),
            policy_override: item.policy_override,
            backend: item.backend.map(BackendFamilyWire::from_host),
            tier: item.tier,
            state: EffectStateWire::from(item.state),
            actual: item.actual.as_ref().map(params_to_wire),
            off: item.off,
            reason: item.reason.map(EffectReasonWire::from),
            frame_id: item.frame_id,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExplainedDisabledWire {
    pub effect_id: String,
    pub version: String,
    pub rule: String,
    pub priority: i32,
    pub overridden_rules: Vec<String>,
}

impl From<ExplainedDisabled> for ExplainedDisabledWire {
    fn from(disabled: ExplainedDisabled) -> Self {
        ExplainedDisabledWire {
            effect_id: disabled.effect_id,
            version: disabled.version.to_string(),
            rule: disabled.rule,
            priority: disabled.priority,
            overridden_rules: disabled.overridden_rules,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ExplainSnapshotWire {
    pub policy_revision: u64,
    pub catalog_revision: u64,
    pub capability_generation: u64,
    pub host_generation: HostGeneration,
    pub window_generation: u64,
    pub matched_rules: Vec<String>,
    pub items: Vec<ExplainedItemWire>,
    pub disabled: Vec<ExplainedDisabledWire>,
}

impl From<ExplainSnapshot> for ExplainSnapshotWire {
    fn from(snapshot: ExplainSnapshot) -> Self {
        ExplainSnapshotWire {
            policy_revision: snapshot.policy_revision,
            catalog_revision: snapshot.catalog_revision,
            capability_generation: snapshot.capability_generation,
            host_generation: snapshot.host_generation,
            window_generation: snapshot.window_generation,
            matched_rules: snapshot.matched_rules,
            items: snapshot
                .items
                .into_iter()
                .map(ExplainedItemWire::from)
                .collect(),
            disabled: snapshot
                .disabled
                .into_iter()
                .map(ExplainedDisabledWire::from)
                .collect(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SettingsResponseWire {
    LocalPublisher {
        publisher: String,
        login_instance: u64,
        login_generation: u32,
        domain: u64,
        host_generation: HostGeneration,
    },
    Catalog {
        entries: Vec<CatalogEntryViewWire>,
    },
    Windows {
        windows: Vec<WindowViewWire>,
    },
    PackageValidated {
        receipt: ValidationReceiptWire,
    },
    Package {
        package: PackageViewWire,
    },
    Packages {
        packages: Vec<PackageViewWire>,
    },
    PolicyReloaded {
        revision: u64,
    },
    PolicyRolledBack {
        revision: u64,
    },
    PreferencesSet {
        window: WindowPinWire,
    },
    Explain {
        snapshot: ExplainSnapshotWire,
    },
}

impl From<SettingsResponse> for SettingsResponseWire {
    fn from(response: SettingsResponse) -> Self {
        match response {
            SettingsResponse::LocalPublisher {
                publisher,
                login_instance,
                login_generation,
                domain,
                host_generation,
            } => SettingsResponseWire::LocalPublisher {
                publisher,
                login_instance,
                login_generation,
                domain,
                host_generation,
            },
            SettingsResponse::Catalog(entries) => SettingsResponseWire::Catalog {
                entries: entries
                    .into_iter()
                    .map(CatalogEntryViewWire::from)
                    .collect(),
            },
            SettingsResponse::Windows(windows) => SettingsResponseWire::Windows {
                windows: windows.into_iter().map(WindowViewWire::from).collect(),
            },
            SettingsResponse::PackageValidated(receipt) => SettingsResponseWire::PackageValidated {
                receipt: ValidationReceiptWire::from(receipt),
            },
            SettingsResponse::Package(package) => SettingsResponseWire::Package {
                package: PackageViewWire::from(package),
            },
            SettingsResponse::Packages(packages) => SettingsResponseWire::Packages {
                packages: packages.into_iter().map(PackageViewWire::from).collect(),
            },
            SettingsResponse::PolicyReloaded { revision } => {
                SettingsResponseWire::PolicyReloaded { revision }
            }
            SettingsResponse::PolicyRolledBack { revision } => {
                SettingsResponseWire::PolicyRolledBack { revision }
            }
            SettingsResponse::PreferencesSet { window } => SettingsResponseWire::PreferencesSet {
                window: WindowPinWire::from_host(window),
            },
            SettingsResponse::Explain(snapshot) => SettingsResponseWire::Explain {
                snapshot: ExplainSnapshotWire::from(snapshot),
            },
        }
    }
}

/// Map a host render/effect/Settings error to the existing control-plane
/// error vocabulary so callers see the same codes as every domain operation.
pub fn host_render_error_code(error: &HostRenderError) -> &'static str {
    match error {
        HostRenderError::Launch(error) => error.code(),
        HostRenderError::Projection(_) => "projection",
        HostRenderError::Descriptor(_) => "descriptor",
        HostRenderError::Queue(_) => "queue",
        HostRenderError::Recovery(_) => "recovery",
        HostRenderError::Policy(_) => "policy",
        HostRenderError::Registry(_) => "registry",
        HostRenderError::Catalog(_) => "catalog",
        HostRenderError::Read(_) => "read",
        HostRenderError::InvalidArgument(_) => "invalid",
        HostRenderError::DeviceNotActive => "device_not_active",
        HostRenderError::NotAuthorized => "unauthorized",
        HostRenderError::NotAvailable => "not_available",
    }
}

pub fn host_render_error(error: HostRenderError) -> crate::control::ControlResponse {
    crate::control::ControlResponse::Err {
        error: host_render_error_code(&error).to_string(),
    }
}
