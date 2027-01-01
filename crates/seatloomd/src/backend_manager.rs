//! M-13 render backend manager: per-item capability snapshots, lifecycle
//! state machine, area-aware selection and six-stage frame accounting
//! (C-92-C-99, AC-211-AC-218).
//!
//! Under ADR-026 the managed tier executes backend contexts inside the
//! per-GPU ordinary Worker; `seatloomd` owns probe orchestration, snapshot
//! publication, selection, generation binding and diagnostics. This module is
//! that control-plane model and never opens a device node by itself.

use std::collections::{BTreeMap, BTreeSet};

use seatloom_protocol::worker::{
    validate_probe_items, GenerationBinding, ProbeItemRecord, ProbeItemsReport, ProbeTarget,
    PROBE_DIRECTION_IMPORT, PROBE_PLANE_FULL_COMPOSITION,
};
use serde::{Deserialize, Serialize};

use crate::gpu_workers::{
    ApiPreference, DomainId, GpuId, OutputId, RenderApi, SeatId, TargetRequirement,
};

pub const SNAPSHOT_SCHEMA_VERSION: u32 = 1;
pub const AUTO_API_ORDER: [RenderApi; 3] = [RenderApi::Vulkan, RenderApi::Gl, RenderApi::Gles];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityState {
    Verified,
    Unknown,
    Unsupported,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackendRole {
    RenderCapable,
    NoOutputRenderCapable,
    DisplayOnly,
    Software,
}

impl BackendRole {
    fn can_render(self) -> bool {
        matches!(
            self,
            BackendRole::RenderCapable | BackendRole::NoOutputRenderCapable
        )
    }
}

/// Narrower modes a degraded backend may still offer, as explicitly listed by
/// render-backends.md; missing sync or an unproven trusted overlay is never a
/// degraded tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubTier {
    VerifiedCopy,
    StaticTrustedBackdrop,
    NoTransitions,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackendState {
    Unprobed,
    Probing,
    Ready,
    Degraded,
    Disabled,
    Lost,
    Recovering,
    Quarantined,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeFailure {
    pub stage: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormatReport {
    pub fourcc: u32,
    pub modifier: u64,
    pub import: CapabilityState,
    pub export: CapabilityState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncReport {
    pub acquire: Option<String>,
    pub release: Option<String>,
    pub sync_types: Vec<u16>,
    pub state: CapabilityState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlaneReport {
    pub output: OutputId,
    pub primary: CapabilityState,
    pub overlay: CapabilityState,
}

/// One API's probe submission for one GPU; only `seatloomd` publishes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendReport {
    pub api: RenderApi,
    pub api_version: Option<String>,
    pub driver_version: Option<String>,
    pub probe_state: CapabilityState,
    pub failure: Option<ProbeFailure>,
    pub formats: Vec<FormatReport>,
    pub sync: Option<SyncReport>,
    pub max_width: u32,
    pub max_height: u32,
    pub size_state: CapabilityState,
    pub color_conversion: CapabilityState,
    pub effects: Vec<String>,
    pub outputs: Vec<OutputId>,
    pub planes: Vec<PlaneReport>,
    /// Raw per-item probe records exactly as the Worker submitted them.
    pub probe_items: Vec<ProbeItemRecord>,
    /// Control-plane validation of the raw items for this API.
    pub probe_coverage: Option<ProbeItemsReport>,
}

impl BackendReport {
    fn probe_schedulable(&self) -> bool {
        self.probe_coverage
            .as_ref()
            .is_some_and(|coverage| coverage.schedulable)
    }

    fn is_full_tier(&self) -> bool {
        let sync_ok = self.sync.as_ref().is_some_and(|sync| {
            sync.state == CapabilityState::Verified
                && sync.acquire.is_some()
                && sync.release.is_some()
                && !sync.sync_types.is_empty()
        });
        let format_ok = self.formats.iter().any(|format| {
            format.import == CapabilityState::Verified && format.export == CapabilityState::Verified
        });
        // ADR-026 managed snapshot fields: probe state, formats, sync, sizes
        // and failure decide the render tier. Output reachability, plane
        // constraints and color conversion stay explicit snapshot entries and
        // are required separately at selection.
        self.probe_state == CapabilityState::Verified
            && self.failure.is_none()
            && self.probe_schedulable()
            && sync_ok
            && format_ok
            && self.size_state == CapabilityState::Verified
            && self.max_width > 0
            && self.max_height > 0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceProbeReport {
    pub backends: Vec<BackendReport>,
    pub subtiers: Vec<SubTier>,
    pub resource_budget: ResourceBudget,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ResourceBudget {
    pub shared_bytes: Option<u64>,
    pub per_domain_bytes: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackendSnapshot {
    pub api: RenderApi,
    pub api_version: Option<String>,
    pub driver_version: Option<String>,
    pub probe_state: CapabilityState,
    pub probe_schedulable: bool,
    pub failure_stage: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormatSnapshot {
    pub api: RenderApi,
    pub fourcc: u32,
    pub modifier: u64,
    pub import: CapabilityState,
    pub export: CapabilityState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncSnapshot {
    pub api: RenderApi,
    pub acquire: Option<String>,
    pub release: Option<String>,
    pub sync_types: Vec<u16>,
    pub state: CapabilityState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SizeSnapshot {
    pub api: RenderApi,
    pub max_width: u32,
    pub max_height: u32,
    pub state: CapabilityState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectSnapshot {
    pub api: RenderApi,
    pub effect: String,
    pub state: CapabilityState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputSnapshot {
    pub api: RenderApi,
    pub output: OutputId,
    pub reachable: CapabilityState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlaneSnapshot {
    pub api: RenderApi,
    pub output: OutputId,
    pub primary: CapabilityState,
    pub overlay: CapabilityState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColorSnapshot {
    pub api: RenderApi,
    pub state: CapabilityState,
}

/// Versioned per-GPU capability snapshot (C-93). Sensitive fields stay in this
/// restricted structure and never reach a Domain producer projection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilitySnapshot {
    pub schema_version: u32,
    pub capability_revision: u64,
    pub gpu_id: String,
    pub authority_generation: u64,
    pub gpu_generation: u64,
    pub topology_generation: u64,
    pub worker_generation: u64,
    pub api_instance_generation: u64,
    pub role: BackendRole,
    pub backends: Vec<BackendSnapshot>,
    pub formats: Vec<FormatSnapshot>,
    pub syncs: Vec<SyncSnapshot>,
    pub sizes: Vec<SizeSnapshot>,
    pub effects: Vec<EffectSnapshot>,
    pub outputs: Vec<OutputSnapshot>,
    pub planes: Vec<PlaneSnapshot>,
    pub color: Vec<ColorSnapshot>,
    pub probe_items: Vec<ProbeItemRecord>,
    pub resource_budget: ResourceBudget,
    pub failure: Option<ProbeFailure>,
}

impl CapabilitySnapshot {
    pub fn backend(&self, api: RenderApi) -> Option<&BackendSnapshot> {
        self.backends.iter().find(|backend| backend.api == api)
    }

    pub fn format_state(&self, api: RenderApi, fourcc: u32, modifier: u64) -> CapabilityState {
        let exact = self.formats.iter().find(|format| {
            format.api == api && format.fourcc == fourcc && format.modifier == modifier
        });
        if let Some(format) = exact {
            if format.import == CapabilityState::Verified
                && format.export == CapabilityState::Verified
            {
                return CapabilityState::Verified;
            }
            if format.import == CapabilityState::Unknown
                || format.export == CapabilityState::Unknown
            {
                return CapabilityState::Unknown;
            }
            return CapabilityState::Unsupported;
        }
        // A capability is never inferred from a neighbouring API, device or
        // format combo: only an exact verified combination counts.
        CapabilityState::Unknown
    }

    pub fn sync_state(&self, api: RenderApi, sync_type: u16) -> CapabilityState {
        let Some(sync) = self.syncs.iter().find(|sync| sync.api == api) else {
            return CapabilityState::Unknown;
        };
        if sync.state != CapabilityState::Verified {
            return sync.state;
        }
        if sync.acquire.is_none() || sync.release.is_none() {
            return CapabilityState::Unknown;
        }
        if sync.sync_types.contains(&sync_type) {
            CapabilityState::Verified
        } else {
            CapabilityState::Unsupported
        }
    }

    pub fn size_state(&self, api: RenderApi, width: u32, height: u32) -> CapabilityState {
        let Some(size) = self.sizes.iter().find(|size| size.api == api) else {
            return CapabilityState::Unknown;
        };
        if size.state != CapabilityState::Verified {
            return size.state;
        }
        if width <= size.max_width && height <= size.max_height && width > 0 && height > 0 {
            CapabilityState::Verified
        } else {
            CapabilityState::Unsupported
        }
    }

    pub fn effect_state(&self, api: RenderApi, effect: &str) -> CapabilityState {
        self.effects
            .iter()
            .find(|known| known.api == api && known.effect == effect)
            .map_or(CapabilityState::Unknown, |known| known.state)
    }

    pub fn output_state(&self, api: RenderApi, output: OutputId) -> CapabilityState {
        self.outputs
            .iter()
            .find(|known| known.api == api && known.output == output)
            .map_or(CapabilityState::Unknown, |known| known.reachable)
    }

    pub fn plane_primary_state(&self, api: RenderApi, output: OutputId) -> CapabilityState {
        self.planes
            .iter()
            .find(|known| known.api == api && known.output == output)
            .map_or(CapabilityState::Unknown, |known| known.primary)
    }

    pub fn color_state(&self, api: RenderApi) -> CapabilityState {
        self.color
            .iter()
            .find(|known| known.api == api)
            .map_or(CapabilityState::Unknown, |known| known.state)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateTransition {
    pub from: BackendState,
    pub to: BackendState,
    pub instance_generation: u64,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendEntry {
    pub gpu: GpuId,
    pub opaque_id: String,
    pub role: BackendRole,
    pub state: BackendState,
    pub instance_generation: u64,
    pub authority_generation: u64,
    pub gpu_generation: u64,
    pub topology_generation: u64,
    pub worker_generation: u64,
    pub api_instance_generation: u64,
    pub snapshot: Option<CapabilitySnapshot>,
    pub subtiers: Vec<SubTier>,
    pub failure_stage: Option<String>,
    pub history: Vec<StateTransition>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackendGeneration {
    pub authority_generation: u64,
    pub gpu_generation: u64,
    pub topology_generation: u64,
    pub worker_generation: u64,
    pub instance_generation: u64,
    pub api_instance_generation: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirectScanoutConditions {
    pub single_fullscreen_domain: bool,
    pub no_system_ui_overlay: bool,
    pub no_transition: bool,
    pub buffer_expressible_on_primary: bool,
    pub commit_passed: bool,
}

impl DirectScanoutConditions {
    pub fn all_satisfied(self) -> bool {
        self.single_fullscreen_domain
            && self.no_system_ui_overlay
            && self.no_transition
            && self.buffer_expressible_on_primary
            && self.commit_passed
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectionRequest {
    pub seat: SeatId,
    pub domain: DomainId,
    pub output: OutputId,
    pub requirement: TargetRequirement,
    pub preference: ApiPreference,
    pub narrow_tier: Option<SubTier>,
    pub direct_scanout: DirectScanoutConditions,
    pub output_full_composition: bool,
    /// Domain binding filter: only GPUs the Domain is bound to may be selected.
    pub allowed_gpus: Option<Vec<GpuId>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidateRejection {
    pub gpu: GpuId,
    pub api: Option<RenderApi>,
    pub state: CapabilityState,
    pub stage: &'static str,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SelectedBackend {
    DirectScanout,
    Hardware {
        gpu: GpuId,
        api: RenderApi,
        instance_generation: u64,
        state: BackendState,
        degraded_tier: Option<SubTier>,
    },
    Software {
        api: RenderApi,
        worker_generation: u64,
    },
    Unavailable {
        failure_stage: Option<&'static str>,
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendSelection {
    pub chosen: SelectedBackend,
    pub rejections: Vec<CandidateRejection>,
    pub direct_scanout_preferred: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProducerCapability {
    pub id: String,
    pub generation: u64,
}

/// Producer-safe projection (C-93 / C-R10-B): only stable capability IDs and
/// the current capability revision, never GPU/device IDs, API or driver
/// names, internal probe states or failure reasons.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProducerProjection {
    pub capability_revision: u64,
    pub capabilities: Vec<ProducerCapability>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendDiagnostic {
    pub seat: SeatId,
    pub output: OutputId,
    pub state: BackendState,
    pub instance_generation: u64,
    pub chosen_backend: Option<RenderApi>,
    pub capability_gap: Option<String>,
    pub failure_stage: Option<String>,
    pub fallback_path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManagerError {
    UnknownGpu,
    AlreadyRegistered,
    IllegalTransition {
        from: BackendState,
        to: BackendState,
    },
    QuarantineRetryNotAuthorized,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PerfRecord {
    pub total_ns: u64,
    pub samples: u64,
}

impl PerfRecord {
    pub fn average_ns(&self) -> Option<u64> {
        (self.samples > 0).then(|| self.total_ns / self.samples)
    }
}

pub struct BackendManager {
    entries: BTreeMap<GpuId, BackendEntry>,
    capability_revision: u64,
    next_instance_generation: u64,
    next_api_instance_generation: u64,
    perf: BTreeMap<(SeatId, OutputId, GpuId, RenderApi), PerfRecord>,
    quarantined_outputs: BTreeSet<OutputId>,
    output_diagnostics: BTreeMap<(SeatId, OutputId), BackendDiagnostic>,
    frames: BTreeMap<u64, FrameAccounting>,
    buffers: BTreeMap<u64, BufferAccounting>,
    readers: BTreeMap<u64, ReaderTicket>,
    output_submit_seq: BTreeMap<OutputId, u64>,
    next_frame_ticket: u64,
    next_reader_ticket: u64,
}

impl Default for BackendManager {
    fn default() -> Self {
        Self::new()
    }
}

impl BackendManager {
    pub fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            capability_revision: 1,
            next_instance_generation: 1,
            next_api_instance_generation: 1,
            perf: BTreeMap::new(),
            quarantined_outputs: BTreeSet::new(),
            output_diagnostics: BTreeMap::new(),
            frames: BTreeMap::new(),
            buffers: BTreeMap::new(),
            readers: BTreeMap::new(),
            output_submit_seq: BTreeMap::new(),
            next_frame_ticket: 1,
            next_reader_ticket: 1,
        }
    }

    pub fn capability_revision(&self) -> u64 {
        self.capability_revision
    }

    pub fn entry(&self, gpu: GpuId) -> Option<&BackendEntry> {
        self.entries.get(&gpu)
    }

    pub fn binding(&self, gpu: GpuId) -> Option<GenerationBinding> {
        let entry = self.entries.get(&gpu)?;
        Some(GenerationBinding {
            authority_generation: entry.authority_generation,
            gpu_generation: entry.gpu_generation,
            topology_generation: entry.topology_generation,
            worker_generation: entry.worker_generation,
            api_instance_generation: entry.api_instance_generation,
        })
    }

    pub fn snapshot(&self, gpu: GpuId) -> Option<&CapabilitySnapshot> {
        self.entries.get(&gpu)?.snapshot.as_ref()
    }

    pub fn entries(&self) -> impl Iterator<Item = &BackendEntry> {
        self.entries.values()
    }

    pub fn state(&self, gpu: GpuId) -> Option<BackendState> {
        self.entries.get(&gpu).map(|entry| entry.state)
    }

    pub fn register_device(
        &mut self,
        gpu: GpuId,
        opaque_id: impl Into<String>,
        role: BackendRole,
    ) -> Result<(), ManagerError> {
        if self.entries.contains_key(&gpu) {
            return Err(ManagerError::AlreadyRegistered);
        }
        self.entries.insert(
            gpu,
            BackendEntry {
                gpu,
                opaque_id: opaque_id.into(),
                role,
                state: BackendState::Unprobed,
                instance_generation: 0,
                authority_generation: 0,
                gpu_generation: 0,
                topology_generation: 0,
                worker_generation: 0,
                api_instance_generation: 0,
                snapshot: None,
                subtiers: Vec::new(),
                failure_stage: None,
                history: Vec::new(),
            },
        );
        Ok(())
    }

    fn transition(
        &mut self,
        gpu: GpuId,
        to: BackendState,
        reason: impl Into<String>,
    ) -> Result<BackendState, ManagerError> {
        let entry = self.entries.get_mut(&gpu).ok_or(ManagerError::UnknownGpu)?;
        let legal = matches!(
            (entry.state, to),
            (BackendState::Unprobed, BackendState::Probing)
                | (BackendState::Probing, BackendState::Ready)
                | (BackendState::Probing, BackendState::Degraded)
                | (BackendState::Probing, BackendState::Disabled)
                | (BackendState::Disabled, BackendState::Probing)
                | (BackendState::Ready, BackendState::Lost)
                | (BackendState::Degraded, BackendState::Lost)
                | (BackendState::Ready, BackendState::Disabled)
                | (BackendState::Degraded, BackendState::Disabled)
                | (BackendState::Lost, BackendState::Recovering)
                | (BackendState::Recovering, BackendState::Ready)
                | (BackendState::Recovering, BackendState::Degraded)
                | (BackendState::Recovering, BackendState::Disabled)
                | (BackendState::Recovering, BackendState::Quarantined)
                | (BackendState::Quarantined, BackendState::Recovering)
        );
        if !legal {
            return Err(ManagerError::IllegalTransition {
                from: entry.state,
                to,
            });
        }
        let from = entry.state;
        entry.state = to;
        entry.history.push(StateTransition {
            from,
            to,
            instance_generation: entry.instance_generation,
            reason: reason.into(),
        });
        Ok(to)
    }

    pub fn begin_probe(
        &mut self,
        gpu: GpuId,
        gpu_generation: u64,
        topology_generation: u64,
        worker_generation: u64,
        authorized_retry: bool,
    ) -> Result<BackendState, ManagerError> {
        let state = self
            .entries
            .get(&gpu)
            .ok_or(ManagerError::UnknownGpu)?
            .state;
        if state == BackendState::Quarantined && !authorized_retry {
            return Err(ManagerError::QuarantineRetryNotAuthorized);
        }
        let next = match state {
            BackendState::Unprobed | BackendState::Disabled => BackendState::Probing,
            BackendState::Lost | BackendState::Quarantined => BackendState::Recovering,
            _ => {
                return Err(ManagerError::IllegalTransition {
                    from: state,
                    to: BackendState::Probing,
                })
            }
        };
        let api_instance_generation = self.next_api_instance_generation;
        self.next_api_instance_generation = self.next_api_instance_generation.saturating_add(1);
        let entry = self.entries.get_mut(&gpu).ok_or(ManagerError::UnknownGpu)?;
        entry.gpu_generation = gpu_generation;
        entry.topology_generation = topology_generation;
        entry.worker_generation = worker_generation;
        // Every Worker or API instance rebuild gets a fresh monotonic
        // generation; objects and tickets from the previous one never cross.
        entry.api_instance_generation = api_instance_generation;
        entry.snapshot = None;
        entry.subtiers = Vec::new();
        entry.failure_stage = None;
        self.capability_revision = self.capability_revision.saturating_add(1);
        self.transition(gpu, next, "probe started")
    }

    /// Record the authority generation the Worker binding is sealed under.
    pub fn set_authority_generation(&mut self, gpu: GpuId, authority_generation: u64) {
        if let Some(entry) = self.entries.get_mut(&gpu) {
            entry.authority_generation = authority_generation;
        }
    }

    pub fn finish_probe(
        &mut self,
        gpu: GpuId,
        report: DeviceProbeReport,
    ) -> Result<BackendState, ManagerError> {
        let state = self
            .entries
            .get(&gpu)
            .ok_or(ManagerError::UnknownGpu)?
            .state;
        if !matches!(state, BackendState::Probing | BackendState::Recovering) {
            return Err(ManagerError::IllegalTransition {
                from: state,
                to: BackendState::Ready,
            });
        }
        let full = report.backends.iter().any(BackendReport::is_full_tier);
        let failure_stage = report.backends.iter().find_map(|backend| {
            backend
                .failure
                .as_ref()
                .map(|failure| failure.stage.clone())
        });
        let next = if full {
            BackendState::Ready
        } else if !report.subtiers.is_empty() {
            BackendState::Degraded
        } else {
            BackendState::Disabled
        };
        let new_instance = if matches!(next, BackendState::Ready | BackendState::Degraded) {
            let generation = self.next_instance_generation;
            self.next_instance_generation += 1;
            generation
        } else {
            0
        };
        let revision = self.capability_revision.saturating_add(1);
        let entry = self.entries.get(&gpu).ok_or(ManagerError::UnknownGpu)?;
        let snapshot = build_snapshot(entry, revision, &report);
        let entry = self.entries.get_mut(&gpu).ok_or(ManagerError::UnknownGpu)?;
        entry.snapshot = Some(snapshot);
        entry.subtiers = report.subtiers;
        entry.failure_stage = failure_stage;
        if matches!(next, BackendState::Ready | BackendState::Degraded) {
            entry.instance_generation = new_instance;
        }
        self.capability_revision = revision;
        self.transition(gpu, next, "probe completed")
    }

    pub fn mark_probe_failed(
        &mut self,
        gpu: GpuId,
        stage: impl Into<String>,
        reason: impl Into<String>,
    ) -> Result<BackendState, ManagerError> {
        let stage = stage.into();
        let entry = self.entries.get_mut(&gpu).ok_or(ManagerError::UnknownGpu)?;
        entry.failure_stage = Some(stage.clone());
        entry.snapshot = None;
        entry.history.push(StateTransition {
            from: entry.state,
            to: BackendState::Disabled,
            instance_generation: entry.instance_generation,
            reason: format!("{stage}: {}", reason.into()),
        });
        entry.state = BackendState::Disabled;
        self.capability_revision = self.capability_revision.saturating_add(1);
        Ok(BackendState::Disabled)
    }

    pub fn probe_timed_out(&mut self, gpu: GpuId) -> Result<BackendState, ManagerError> {
        self.mark_probe_failed(gpu, "timeout", "probe deadline exceeded")
    }

    pub fn mark_lost(
        &mut self,
        gpu: GpuId,
        reason: impl Into<String>,
    ) -> Result<BackendState, ManagerError> {
        let result = self.transition(gpu, BackendState::Lost, reason);
        if result.is_ok() {
            self.capability_revision = self.capability_revision.saturating_add(1);
        }
        result
    }

    pub fn mark_disabled(
        &mut self,
        gpu: GpuId,
        reason: impl Into<String>,
    ) -> Result<BackendState, ManagerError> {
        let result = self.transition(gpu, BackendState::Disabled, reason);
        if result.is_ok() {
            self.capability_revision = self.capability_revision.saturating_add(1);
        }
        result
    }

    pub fn mark_quarantined(
        &mut self,
        gpu: GpuId,
        reason: impl Into<String>,
    ) -> Result<BackendState, ManagerError> {
        let result = self.transition(gpu, BackendState::Quarantined, reason);
        if result.is_ok() {
            self.capability_revision = self.capability_revision.saturating_add(1);
        }
        result
    }

    pub fn record_perf(
        &mut self,
        seat: SeatId,
        output: OutputId,
        gpu: GpuId,
        api: RenderApi,
        duration_ns: u64,
    ) {
        let record = self
            .perf
            .entry((seat, output, gpu, api))
            .or_insert(PerfRecord {
                total_ns: 0,
                samples: 0,
            });
        record.total_ns = record.total_ns.saturating_add(duration_ns);
        record.samples += 1;
    }

    pub fn perf_estimate(
        &self,
        seat: SeatId,
        output: OutputId,
        gpu: GpuId,
        api: RenderApi,
    ) -> Option<u64> {
        self.perf
            .get(&(seat, output, gpu, api))
            .and_then(PerfRecord::average_ns)
    }

    pub fn quarantine_output(&mut self, output: OutputId, reason: impl Into<String>) {
        self.quarantined_outputs.insert(output);
        let reason = reason.into();
        for frame in self.frames.values_mut() {
            if frame.output == output && !frame.released {
                frame.quarantined = true;
                frame
                    .quarantine_reason
                    .get_or_insert_with(|| reason.clone());
            }
        }
    }

    pub fn reprobe_output(
        &mut self,
        output: OutputId,
        authorized: bool,
    ) -> Result<(), ManagerError> {
        let _ = authorized;
        self.quarantined_outputs.remove(&output);
        Ok(())
    }

    pub fn output_quarantined(&self, output: OutputId) -> bool {
        self.quarantined_outputs.contains(&output)
    }

    /// Withdraw a published output capability when M-4 evidence for that
    /// output generation changes or disappears. Other outputs and formats stay
    /// published; only the affected combination closes until re-proved.
    pub fn withdraw_output(&mut self, output: OutputId, reason: impl Into<String>) {
        let _ = reason.into();
        for entry in self.entries.values_mut() {
            if let Some(snapshot) = entry.snapshot.as_mut() {
                snapshot.outputs.retain(|known| known.output != output);
                snapshot.planes.retain(|known| known.output != output);
            }
        }
    }

    pub fn output_diagnostic(&self, seat: SeatId, output: OutputId) -> Option<&BackendDiagnostic> {
        self.output_diagnostics.get(&(seat, output))
    }

    pub fn producer_projection(&self) -> ProducerProjection {
        let mut capabilities = BTreeSet::new();
        for entry in self.entries.values() {
            let Some(snapshot) = &entry.snapshot else {
                continue;
            };
            if !matches!(entry.state, BackendState::Ready | BackendState::Degraded) {
                continue;
            }
            for format in &snapshot.formats {
                if format.import == CapabilityState::Verified {
                    capabilities.insert(format!(
                        "format:{:08x}:{:x}:import",
                        format.fourcc, format.modifier
                    ));
                }
                if format.export == CapabilityState::Verified {
                    capabilities.insert(format!(
                        "format:{:08x}:{:x}:export",
                        format.fourcc, format.modifier
                    ));
                }
            }
            for sync in &snapshot.syncs {
                if sync.state == CapabilityState::Verified {
                    for sync_type in &sync.sync_types {
                        capabilities.insert(format!("sync:{sync_type}"));
                    }
                }
            }
            for size in &snapshot.sizes {
                if size.state == CapabilityState::Verified {
                    capabilities.insert(format!("size:{}x{}", size.max_width, size.max_height));
                }
            }
            for effect in &snapshot.effects {
                if effect.state == CapabilityState::Verified {
                    capabilities.insert(format!("effect:{}", effect.effect));
                }
            }
        }
        ProducerProjection {
            capability_revision: self.capability_revision,
            capabilities: capabilities
                .into_iter()
                .map(|id| ProducerCapability {
                    id,
                    generation: self.capability_revision,
                })
                .collect(),
        }
    }
}

fn build_snapshot(
    entry: &BackendEntry,
    revision: u64,
    report: &DeviceProbeReport,
) -> CapabilitySnapshot {
    let mut backends = Vec::new();
    let mut formats = Vec::new();
    let mut syncs = Vec::new();
    let mut sizes = Vec::new();
    let mut effects = Vec::new();
    let mut outputs = Vec::new();
    let mut planes = Vec::new();
    let mut color = Vec::new();
    let mut probe_items = Vec::new();
    let mut failure = None;
    for backend in &report.backends {
        backends.push(BackendSnapshot {
            api: backend.api,
            api_version: backend.api_version.clone(),
            driver_version: backend.driver_version.clone(),
            probe_state: backend.probe_state,
            probe_schedulable: backend.probe_schedulable(),
            failure_stage: backend.failure.as_ref().map(|item| item.stage.clone()),
        });
        probe_items.extend(backend.probe_items.iter().cloned());
        if failure.is_none() {
            failure = backend.failure.clone();
        }
        for format in &backend.formats {
            formats.push(FormatSnapshot {
                api: backend.api,
                fourcc: format.fourcc,
                modifier: format.modifier,
                import: format.import,
                export: format.export,
            });
        }
        if let Some(sync) = &backend.sync {
            syncs.push(SyncSnapshot {
                api: backend.api,
                acquire: sync.acquire.clone(),
                release: sync.release.clone(),
                sync_types: sync.sync_types.clone(),
                state: sync.state,
            });
        }
        sizes.push(SizeSnapshot {
            api: backend.api,
            max_width: backend.max_width,
            max_height: backend.max_height,
            state: backend.size_state,
        });
        for effect in &backend.effects {
            effects.push(EffectSnapshot {
                api: backend.api,
                effect: effect.clone(),
                state: CapabilityState::Verified,
            });
        }
        for output in &backend.outputs {
            outputs.push(OutputSnapshot {
                api: backend.api,
                output: *output,
                reachable: CapabilityState::Verified,
            });
        }
        for plane in &backend.planes {
            planes.push(PlaneSnapshot {
                api: backend.api,
                output: plane.output,
                primary: plane.primary,
                overlay: plane.overlay,
            });
        }
        color.push(ColorSnapshot {
            api: backend.api,
            state: backend.color_conversion,
        });
    }
    CapabilitySnapshot {
        schema_version: SNAPSHOT_SCHEMA_VERSION,
        capability_revision: revision,
        gpu_id: entry.opaque_id.clone(),
        authority_generation: entry.authority_generation,
        gpu_generation: entry.gpu_generation,
        topology_generation: entry.topology_generation,
        worker_generation: entry.worker_generation,
        api_instance_generation: entry.api_instance_generation,
        role: entry.role,
        backends,
        formats,
        syncs,
        sizes,
        effects,
        outputs,
        planes,
        color,
        probe_items,
        resource_budget: report.resource_budget,
        failure,
    }
}

fn qualify_api(
    entry: &BackendEntry,
    snapshot: &CapabilitySnapshot,
    requirement: &TargetRequirement,
    api: RenderApi,
    narrow_tier: Option<SubTier>,
    output: OutputId,
) -> Result<(), (CapabilityState, &'static str, String)> {
    if api == RenderApi::Software {
        if entry.role != BackendRole::Software {
            return Err((
                CapabilityState::Unsupported,
                "probe",
                "software api requires a software worker".to_string(),
            ));
        }
    } else if !entry.role.can_render() {
        return Err((
            CapabilityState::Unsupported,
            "role",
            "device cannot render ordinary output".to_string(),
        ));
    }
    let Some(backend) = snapshot.backend(api) else {
        return Err((
            CapabilityState::Unknown,
            "probe",
            "backend not probed".to_string(),
        ));
    };
    if backend.probe_state != CapabilityState::Verified {
        return Err((
            backend.probe_state,
            "probe",
            format!("backend probe is {:?}", backend.probe_state),
        ));
    }
    if !backend.probe_schedulable {
        return Err((
            CapabilityState::Unknown,
            "probe",
            "worker probe items are not schedulable".to_string(),
        ));
    }
    let output_state = snapshot.output_state(api, output);
    if output_state != CapabilityState::Verified {
        return Err((
            output_state,
            "output",
            "output is not verified reachable".to_string(),
        ));
    }
    let sync_state = snapshot.sync_state(api, requirement.sync_type);
    if sync_state != CapabilityState::Verified {
        return Err((
            sync_state,
            "sync",
            "required sync mode is not verified".to_string(),
        ));
    }
    let format_state =
        snapshot.format_state(api, requirement.format.fourcc, requirement.format.modifier);
    if format_state != CapabilityState::Verified {
        return Err((
            format_state,
            "format",
            "required format/modifier is not verified".to_string(),
        ));
    }
    let size_state = snapshot.size_state(api, requirement.width, requirement.height);
    if size_state != CapabilityState::Verified {
        return Err((
            size_state,
            "size",
            "required frame size is not verified".to_string(),
        ));
    }
    if let Some(effect) = &requirement.effect {
        let effect_state = snapshot.effect_state(api, effect);
        if effect_state != CapabilityState::Verified {
            return Err((
                effect_state,
                "effect",
                "required effect is not verified".to_string(),
            ));
        }
    }
    let color_state = snapshot.color_state(api);
    if color_state != CapabilityState::Verified {
        return Err((
            color_state,
            "color",
            "color conversion is not verified".to_string(),
        ));
    }
    // Selection uses the same validated per-item snapshot as publication and
    // ticket issuance: the concrete format, sync, output and plane constraint
    // must all be covered by records for this exact combination.
    let binding = GenerationBinding {
        authority_generation: entry.authority_generation,
        gpu_generation: entry.gpu_generation,
        topology_generation: entry.topology_generation,
        worker_generation: entry.worker_generation,
        api_instance_generation: entry.api_instance_generation,
    };
    let target = ProbeTarget {
        fourcc: Some(requirement.format.fourcc),
        modifier: Some(requirement.format.modifier),
        direction: Some(PROBE_DIRECTION_IMPORT.to_string()),
        sync_type: Some(requirement.sync_type),
        output: Some(output),
        plane_constraint: Some(PROBE_PLANE_FULL_COMPOSITION.to_string()),
    };
    // Only the required format key belongs to this target's key set; the
    // advertised formats were already validated as a whole at publication.
    let formats: Vec<(u32, u64)> = vec![(requirement.format.fourcc, requirement.format.modifier)];
    let coverage = validate_probe_items(
        api.label(),
        &binding,
        &formats,
        &target,
        &snapshot.probe_items,
    );
    if !coverage.schedulable {
        return Err((
            CapabilityState::Unknown,
            "probe",
            format!(
                "required probe combination is not schedulable ({})",
                target.label()
            ),
        ));
    }
    match entry.state {
        BackendState::Ready => Ok(()),
        BackendState::Degraded => match narrow_tier {
            Some(tier) if entry.subtiers.contains(&tier) => Ok(()),
            _ => Err((
                CapabilityState::Unsupported,
                "tier",
                "only an explicitly listed narrower sub-tier is verified".to_string(),
            )),
        },
        _ => Err((
            CapabilityState::Unknown,
            "state",
            format!("backend is {:?}", entry.state),
        )),
    }
}

impl BackendManager {
    pub fn select_backend(&mut self, request: SelectionRequest) -> BackendSelection {
        let explicit = match request.preference {
            ApiPreference::Auto => None,
            ApiPreference::Explicit(api) => Some(api),
        };
        let mut rejections = Vec::new();
        if self.output_quarantined(request.output) {
            let selection = BackendSelection {
                chosen: SelectedBackend::Unavailable {
                    failure_stage: Some("output"),
                    reason: "output is quarantined".to_string(),
                },
                rejections,
                direct_scanout_preferred: false,
            };
            self.record_selection(&request, &selection);
            return selection;
        }
        if explicit.is_none() && request.direct_scanout.all_satisfied() {
            let selection = BackendSelection {
                chosen: SelectedBackend::DirectScanout,
                rejections,
                direct_scanout_preferred: true,
            };
            self.record_selection(&request, &selection);
            return selection;
        }
        let api_order: Vec<RenderApi> = match explicit {
            Some(api) => vec![api],
            None => AUTO_API_ORDER.to_vec(),
        };
        let mut fallback_software = false;
        for api in api_order {
            if api == RenderApi::Software && !request.output_full_composition {
                rejections.push(CandidateRejection {
                    gpu: 0,
                    api: Some(api),
                    state: CapabilityState::Unsupported,
                    stage: "output",
                    reason: "software worker output path is not verified for output".to_string(),
                });
                continue;
            }
            let mut qualified: Vec<(u64, GpuId, u64, BackendState)> = Vec::new();
            for entry in self.entries.values() {
                let is_software = entry.role == BackendRole::Software;
                if !is_software
                    && request
                        .allowed_gpus
                        .as_ref()
                        .is_some_and(|allowed| !allowed.contains(&entry.gpu))
                {
                    continue;
                }
                if (api == RenderApi::Software) != is_software {
                    continue;
                }
                if !is_software && !entry.role.can_render() {
                    continue;
                }
                let Some(snapshot) = &entry.snapshot else {
                    rejections.push(CandidateRejection {
                        gpu: entry.gpu,
                        api: Some(api),
                        state: CapabilityState::Unknown,
                        stage: "probe",
                        reason: "no published capability snapshot".to_string(),
                    });
                    continue;
                };
                if !matches!(entry.state, BackendState::Ready | BackendState::Degraded) {
                    continue;
                }
                match qualify_api(
                    entry,
                    snapshot,
                    &request.requirement,
                    api,
                    request.narrow_tier,
                    request.output,
                ) {
                    Ok(()) => {
                        let estimate = self
                            .perf_estimate(request.seat, request.output, entry.gpu, api)
                            .unwrap_or(u64::MAX);
                        qualified.push((
                            estimate,
                            entry.gpu,
                            entry.instance_generation,
                            entry.state,
                        ));
                    }
                    Err((state, stage, reason)) => rejections.push(CandidateRejection {
                        gpu: entry.gpu,
                        api: Some(api),
                        state,
                        stage,
                        reason,
                    }),
                }
            }
            if !qualified.is_empty() {
                // Performance estimates only break ties between equally
                // qualified candidates of the same API for this seat/output;
                // they are never used as capability evidence.
                qualified.sort_by_key(|(estimate, gpu, _, _)| (*estimate, *gpu));
                let (_, gpu, instance_generation, state) = qualified[0];
                let degraded_tier = (state == BackendState::Degraded)
                    .then_some(request.narrow_tier)
                    .flatten();
                let chosen = if api == RenderApi::Software {
                    SelectedBackend::Software {
                        api,
                        worker_generation: self
                            .entries
                            .get(&gpu)
                            .map_or(0, |entry| entry.worker_generation),
                    }
                } else {
                    SelectedBackend::Hardware {
                        gpu,
                        api,
                        instance_generation,
                        state,
                        degraded_tier,
                    }
                };
                let selection = BackendSelection {
                    chosen,
                    rejections,
                    direct_scanout_preferred: false,
                };
                self.record_selection(&request, &selection);
                return selection;
            }
            if explicit.is_none() && api != RenderApi::Software {
                fallback_software = true;
            }
        }
        if explicit.is_none() && request.output_full_composition {
            for entry in self
                .entries
                .values()
                .filter(|entry| entry.role == BackendRole::Software)
            {
                let Some(snapshot) = &entry.snapshot else {
                    continue;
                };
                if !matches!(entry.state, BackendState::Ready | BackendState::Degraded) {
                    continue;
                }
                match qualify_api(
                    entry,
                    snapshot,
                    &request.requirement,
                    RenderApi::Software,
                    request.narrow_tier,
                    request.output,
                ) {
                    Ok(()) => {
                        let selection = BackendSelection {
                            chosen: SelectedBackend::Software {
                                api: RenderApi::Software,
                                worker_generation: entry.worker_generation,
                            },
                            rejections,
                            direct_scanout_preferred: false,
                        };
                        self.record_selection(&request, &selection);
                        return selection;
                    }
                    Err((state, stage, reason)) => rejections.push(CandidateRejection {
                        gpu: entry.gpu,
                        api: Some(RenderApi::Software),
                        state,
                        stage,
                        reason,
                    }),
                }
            }
        }
        if explicit.is_none() && !request.output_full_composition {
            rejections.push(CandidateRejection {
                gpu: 0,
                api: Some(RenderApi::Software),
                state: CapabilityState::Unsupported,
                stage: "output",
                reason: "software worker output path is not verified for output".to_string(),
            });
        }
        let failure_stage = rejections.first().map(|rejection| rejection.stage);
        let reason = rejections
            .first()
            .map(|rejection| rejection.reason.clone())
            .unwrap_or_else(|| "no qualified backend candidate".to_string());
        let selection = BackendSelection {
            chosen: SelectedBackend::Unavailable {
                failure_stage,
                reason,
            },
            rejections,
            direct_scanout_preferred: false,
        };
        let _ = fallback_software;
        self.record_selection(&request, &selection);
        selection
    }

    fn record_selection(&mut self, request: &SelectionRequest, selection: &BackendSelection) {
        let (state, instance_generation, gpu, chosen_backend, failure_stage) =
            match &selection.chosen {
                SelectedBackend::DirectScanout => (BackendState::Ready, 0, None, None, None),
                SelectedBackend::Hardware {
                    gpu,
                    api,
                    instance_generation,
                    state,
                    ..
                } => (*state, *instance_generation, Some(*gpu), Some(*api), None),
                SelectedBackend::Software { api, .. } => {
                    (BackendState::Ready, 0, Some(0), Some(*api), None)
                }
                SelectedBackend::Unavailable {
                    failure_stage,
                    reason,
                } => {
                    let diagnostic = BackendDiagnostic {
                        seat: request.seat,
                        output: request.output,
                        state: BackendState::Disabled,
                        instance_generation: 0,
                        chosen_backend: None,
                        capability_gap: Some(reason.clone()),
                        failure_stage: failure_stage.map(str::to_string),
                        fallback_path: None,
                    };
                    self.output_diagnostics
                        .insert((request.seat, request.output), diagnostic);
                    return;
                }
            };
        let capability_gap = selection
            .rejections
            .first()
            .map(|rejection| format!("{}: {}", rejection.stage, rejection.reason));
        let fallback_path = selection
            .rejections
            .iter()
            .any(|rejection| rejection.api == Some(RenderApi::Software))
            .then(|| "software".to_string());
        let _ = gpu;
        self.output_diagnostics.insert(
            (request.seat, request.output),
            BackendDiagnostic {
                seat: request.seat,
                output: request.output,
                state,
                instance_generation,
                chosen_backend,
                capability_gap,
                failure_stage,
                fallback_path,
            },
        );
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FrameStage {
    Snapshot,
    Import,
    Plan,
    Compose,
    Submit,
    PresentRelease,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StageOutcome {
    Passed,
    Bypassed,
    Dropped,
    Rejected,
    VerifiedCopy,
    Quarantined,
    Unknown,
    Cancelled,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StageRecord {
    pub stage: FrameStage,
    pub outcome: StageOutcome,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanPath {
    DirectScanout,
    PlaneOverlay,
    FullComposition,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SubmitOutcome {
    Committed,
    FailedBeforeCommit,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameError {
    UnknownFrame,
    SnapshotMismatch,
    UnauthorizedProducer,
    OutputUnavailable,
    OutOfOrder {
        stage: FrameStage,
        previous: Option<FrameStage>,
    },
    GenerationStale,
    Quarantined,
    Cancelled,
    ImportRejected(String),
    PlanRejected(String),
    ComposeFailed(String),
    SubmitRejected(String),
    PresentMismatch(String),
    UnknownReader,
    BufferBusy,
    UnauthorizedReader,
    InvalidReader,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameRequest {
    pub frame_id: u64,
    pub seat: SeatId,
    pub domain: DomainId,
    pub output: OutputId,
    pub content_revision: u64,
    pub layout_generation: u64,
    pub auth_generation: u64,
    pub output_generation: u64,
    pub capability_revision: u64,
    pub generator: BackendGeneration,
    pub gpu: GpuId,
    pub api: RenderApi,
    pub producer_authorized: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportPlane {
    pub fd_valid: bool,
    pub offset: u32,
    pub stride: u32,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportSync {
    pub frame_id: u64,
    pub content_revision: u64,
    pub device_generation: u64,
    pub valid: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportRequest {
    pub descriptor_width: u32,
    pub descriptor_height: u32,
    pub fourcc: u32,
    pub modifier: u64,
    pub sync_type: u16,
    pub planes: Vec<ImportPlane>,
    pub color_description: Option<String>,
    pub content_revision: u64,
    pub auth_generation: u64,
    pub device_generation: u64,
    pub acquire_sync: Option<ImportSync>,
    pub source_gpu: Option<GpuId>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImportOutcome {
    Accepted,
    VerifiedCopy { reason: String },
    Quarantined { reason: String },
    Rejected { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanRequest {
    pub path: PlanPath,
    pub regions_complete: bool,
    pub layer_order_verified: bool,
    pub trusted_layer_included: bool,
    pub trusted_overlay_proven: bool,
    pub cross_domain_sources: Vec<DomainId>,
    pub sync_verified: bool,
    pub plane_compatible: bool,
    pub transitions: bool,
    pub color_transform: bool,
    pub direct_scanout: DirectScanoutConditions,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComposeRequest {
    pub generator: BackendGeneration,
    pub ok: bool,
    pub trusted_safety_overlay_proven: bool,
    pub budget_exceeded: bool,
    pub worker_has_kms_write: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubmitRequest {
    pub output: OutputId,
    pub output_generation: u64,
    pub generator: BackendGeneration,
    pub plane_set_matches: bool,
    pub plane_sequence: u64,
    pub kms: KmsSubmit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KmsSubmit {
    Committed { output_sequence: u64 },
    FailedBeforeCommit,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresentEvidence {
    pub frame_id: u64,
    pub output: OutputId,
    pub output_generation: u64,
    pub submit_seq: u64,
    pub generator: BackendGeneration,
    pub physical_effect: bool,
    pub gpu_done: bool,
    pub copy_done: bool,
    pub scanout_done: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PresentOutcome {
    Presented {
        settled_readers: Vec<u64>,
        buffer_reusable: bool,
    },
    StaleGeneration,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReaderKind {
    Source,
    WorkerGpu,
    Copy,
    OutputScanout(OutputId),
    AuthorizedReader,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReaderTicket {
    pub id: u64,
    pub frame: u64,
    pub buffer: u64,
    pub kind: ReaderKind,
    pub domain: DomainId,
    pub generator: BackendGeneration,
    pub settled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReaderCompletion {
    pub generator: BackendGeneration,
    pub kind_ok: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReaderSettlement {
    Settled,
    Unknown,
    RefusedStaleGeneration,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameAccounting {
    pub ticket: u64,
    pub frame_id: u64,
    pub seat: SeatId,
    pub domain: DomainId,
    pub output: OutputId,
    pub content_revision: u64,
    pub layout_generation: u64,
    pub auth_generation: u64,
    pub output_generation: u64,
    pub generator: BackendGeneration,
    pub gpu: GpuId,
    pub api: RenderApi,
    pub path: Option<PlanPath>,
    pub stages: Vec<StageRecord>,
    pub readers: Vec<u64>,
    pub buffer: Option<u64>,
    pub submit_seq: Option<u64>,
    pub submit_outcome: Option<SubmitOutcome>,
    pub import_copy: bool,
    pub presented: bool,
    pub quarantined: bool,
    pub quarantine_reason: Option<String>,
    pub cancelled: bool,
    pub released: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct BufferAccounting {
    owner_frame: u64,
    generator: BackendGeneration,
    readers: Vec<u64>,
    released: bool,
}

impl BackendManager {
    fn generation_current(&self, frame: &FrameAccounting) -> bool {
        self.entries.get(&frame.gpu).is_some_and(|entry| {
            matches!(entry.state, BackendState::Ready | BackendState::Degraded)
                && entry.instance_generation == frame.generator.instance_generation
                && entry.authority_generation == frame.generator.authority_generation
                && entry.gpu_generation == frame.generator.gpu_generation
                && entry.topology_generation == frame.generator.topology_generation
                && entry.worker_generation == frame.generator.worker_generation
                && entry.api_instance_generation == frame.generator.api_instance_generation
        })
    }

    pub fn frame(&self, ticket: u64) -> Option<&FrameAccounting> {
        self.frames.get(&ticket)
    }

    pub fn reader(&self, reader: u64) -> Option<&ReaderTicket> {
        self.readers.get(&reader)
    }

    fn push_stage(
        &mut self,
        ticket: u64,
        stage: FrameStage,
        outcome: StageOutcome,
        detail: impl Into<String>,
    ) {
        if let Some(frame) = self.frames.get_mut(&ticket) {
            frame.stages.push(StageRecord {
                stage,
                outcome,
                detail: detail.into(),
            });
        }
    }

    pub fn begin_frame(&mut self, request: FrameRequest) -> Result<u64, FrameError> {
        let Some(entry) = self.entries.get(&request.gpu) else {
            return Err(FrameError::SnapshotMismatch);
        };
        let Some(snapshot) = &entry.snapshot else {
            return Err(FrameError::SnapshotMismatch);
        };
        let state_ok = matches!(entry.state, BackendState::Ready | BackendState::Degraded);
        let generation_ok = entry.instance_generation == request.generator.instance_generation
            && entry.authority_generation == request.generator.authority_generation
            && entry.gpu_generation == request.generator.gpu_generation
            && entry.topology_generation == request.generator.topology_generation
            && entry.worker_generation == request.generator.worker_generation
            && entry.api_instance_generation == request.generator.api_instance_generation;
        let revision_ok = request.capability_revision == snapshot.capability_revision
            && request.capability_revision == self.capability_revision;
        let backend_ok = snapshot
            .backend(request.api)
            .is_some_and(|backend| backend.probe_state == CapabilityState::Verified);
        if !state_ok || !generation_ok || !revision_ok || !backend_ok {
            return Err(FrameError::SnapshotMismatch);
        }
        if !request.producer_authorized {
            return Err(FrameError::UnauthorizedProducer);
        }
        if self.output_quarantined(request.output)
            || snapshot.output_state(request.api, request.output) != CapabilityState::Verified
        {
            return Err(FrameError::OutputUnavailable);
        }
        let ticket = self.next_frame_ticket;
        self.next_frame_ticket += 1;
        let mut frame = FrameAccounting {
            ticket,
            frame_id: request.frame_id,
            seat: request.seat,
            domain: request.domain,
            output: request.output,
            content_revision: request.content_revision,
            layout_generation: request.layout_generation,
            auth_generation: request.auth_generation,
            output_generation: request.output_generation,
            generator: request.generator,
            gpu: request.gpu,
            api: request.api,
            path: None,
            stages: Vec::new(),
            readers: Vec::new(),
            buffer: None,
            submit_seq: None,
            submit_outcome: None,
            import_copy: false,
            presented: false,
            quarantined: false,
            quarantine_reason: None,
            cancelled: false,
            released: false,
        };
        frame.stages.push(StageRecord {
            stage: FrameStage::Snapshot,
            outcome: StageOutcome::Passed,
            detail: "snapshot, authorization and output topology locked".to_string(),
        });
        self.frames.insert(ticket, frame);
        Ok(ticket)
    }

    pub fn import_frame(
        &mut self,
        ticket: u64,
        request: &ImportRequest,
    ) -> Result<ImportOutcome, FrameError> {
        let frame = self.frames.get(&ticket).ok_or(FrameError::UnknownFrame)?;
        let previous = frame.stages.last().map(|record| record.stage);
        if previous != Some(FrameStage::Snapshot) {
            return Err(FrameError::OutOfOrder {
                stage: FrameStage::Import,
                previous,
            });
        }
        if frame.quarantined {
            return Err(FrameError::Quarantined);
        }
        if frame.cancelled {
            return Err(FrameError::Cancelled);
        }
        let frame_id = frame.frame_id;
        let content_revision = frame.content_revision;
        let auth_generation = frame.auth_generation;
        let generator = frame.generator;
        let gpu = frame.gpu;
        let api = frame.api;
        let output = frame.output;
        if request.content_revision != content_revision {
            return Ok(self.quarantine_import(ticket, "content revision mismatch"));
        }
        if request.auth_generation != auth_generation {
            return Ok(self.quarantine_import(ticket, "authorization generation mismatch"));
        }
        if request.device_generation != generator.gpu_generation {
            return Ok(self.quarantine_import(ticket, "device generation mismatch"));
        }
        let Some(sync) = &request.acquire_sync else {
            return Ok(self.quarantine_import(ticket, "acquire sync missing"));
        };
        if !sync.valid
            || sync.frame_id != frame_id
            || sync.content_revision != content_revision
            || sync.device_generation != generator.gpu_generation
        {
            return Ok(self.quarantine_import(ticket, "acquire sync does not match this frame"));
        }
        if request.planes.is_empty() || request.planes.len() > 4 {
            return Ok(self.reject_import(ticket, "plane count is outside the validated range"));
        }
        for plane in &request.planes {
            if !plane.fd_valid {
                return Ok(self.reject_import(ticket, "plane fd is invalid"));
            }
            let min_stride = u64::from(request.descriptor_width) * 4;
            if u64::from(plane.stride) < min_stride {
                return Ok(self.reject_import(ticket, "plane stride is smaller than the row size"));
            }
            let end = u64::from(plane.offset).saturating_add(
                u64::from(plane.stride).saturating_mul(u64::from(request.descriptor_height)),
            );
            if plane.size < end {
                return Ok(
                    self.reject_import(ticket, "plane size does not cover stride and height")
                );
            }
        }
        let Some(snapshot) = self
            .entries
            .get(&gpu)
            .and_then(|entry| entry.snapshot.clone())
        else {
            return Err(FrameError::SnapshotMismatch);
        };
        let subtiers = self
            .entries
            .get(&gpu)
            .map(|entry| entry.subtiers.clone())
            .unwrap_or_default();
        let copy_verified = subtiers.contains(&SubTier::VerifiedCopy);
        let mut copy_reason: Option<String> = request
            .source_gpu
            .filter(|source| *source != gpu)
            .map(|_| "cross-GPU import requires a verified copy path".to_string());
        let mut unknown_reason: Option<String> = None;
        let format_state = snapshot.format_state(api, request.fourcc, request.modifier);
        match format_state {
            CapabilityState::Verified => {}
            CapabilityState::Unknown => {
                unknown_reason
                    .get_or_insert_with(|| "format/modifier capability is unknown".to_string());
            }
            CapabilityState::Unsupported => {
                copy_reason.get_or_insert_with(|| {
                    "format/modifier is unsupported for direct import".to_string()
                });
            }
        }
        match snapshot.sync_state(api, request.sync_type) {
            CapabilityState::Verified => {}
            CapabilityState::Unknown => {
                unknown_reason.get_or_insert_with(|| "sync capability is unknown".to_string());
            }
            CapabilityState::Unsupported => {
                copy_reason.get_or_insert_with(|| {
                    "sync mode is unsupported for direct import".to_string()
                });
            }
        }
        match snapshot.size_state(api, request.descriptor_width, request.descriptor_height) {
            CapabilityState::Verified => {}
            CapabilityState::Unknown => {
                unknown_reason
                    .get_or_insert_with(|| "frame size capability is unknown".to_string());
            }
            CapabilityState::Unsupported => {
                copy_reason.get_or_insert_with(|| {
                    "frame size is unsupported for direct import".to_string()
                });
            }
        }
        match snapshot.color_state(api) {
            CapabilityState::Verified => {}
            CapabilityState::Unknown => {
                unknown_reason
                    .get_or_insert_with(|| "color conversion capability is unknown".to_string());
            }
            CapabilityState::Unsupported => {
                copy_reason.get_or_insert_with(|| {
                    "color conversion is unsupported for direct import".to_string()
                });
            }
        }
        if request
            .color_description
            .as_deref()
            .map(str::is_empty)
            .unwrap_or(true)
        {
            unknown_reason.get_or_insert_with(|| "color description is missing".to_string());
        }
        if let Some(reason) = unknown_reason {
            return Ok(self.quarantine_import(ticket, &reason));
        }
        if let Some(reason) = copy_reason {
            if copy_verified {
                if let Some(frame) = self.frames.get_mut(&ticket) {
                    frame.import_copy = true;
                }
                self.push_stage(
                    ticket,
                    FrameStage::Import,
                    StageOutcome::VerifiedCopy,
                    reason.clone(),
                );
                return Ok(ImportOutcome::VerifiedCopy { reason });
            }
            return Ok(self.reject_import(ticket, "no verified copy path is available"));
        }
        let _ = output;
        self.push_stage(
            ticket,
            FrameStage::Import,
            StageOutcome::Passed,
            "DMA-BUF planes, format, sync, color and device generation verified",
        );
        Ok(ImportOutcome::Accepted)
    }

    fn quarantine_import(&mut self, ticket: u64, reason: &str) -> ImportOutcome {
        if let Some(frame) = self.frames.get_mut(&ticket) {
            frame.quarantined = true;
            frame.quarantine_reason = Some(reason.to_string());
        }
        self.push_stage(
            ticket,
            FrameStage::Import,
            StageOutcome::Quarantined,
            reason,
        );
        ImportOutcome::Quarantined {
            reason: reason.to_string(),
        }
    }

    fn reject_import(&mut self, ticket: u64, reason: &str) -> ImportOutcome {
        if let Some(frame) = self.frames.get_mut(&ticket) {
            frame.cancelled = true;
        }
        self.push_stage(ticket, FrameStage::Import, StageOutcome::Rejected, reason);
        ImportOutcome::Rejected {
            reason: reason.to_string(),
        }
    }

    pub fn plan_frame(
        &mut self,
        ticket: u64,
        request: &PlanRequest,
    ) -> Result<PlanPath, FrameError> {
        let frame = self.frames.get(&ticket).ok_or(FrameError::UnknownFrame)?;
        let previous = frame.stages.last().map(|record| record.stage);
        let previous_outcome = frame.stages.last().map(|record| record.outcome);
        if previous != Some(FrameStage::Import)
            || !matches!(
                previous_outcome,
                Some(StageOutcome::Passed | StageOutcome::VerifiedCopy)
            )
        {
            return Err(FrameError::OutOfOrder {
                stage: FrameStage::Plan,
                previous,
            });
        }
        if frame.quarantined {
            return Err(FrameError::Quarantined);
        }
        if frame.cancelled {
            return Err(FrameError::Cancelled);
        }
        let import_copy = frame.import_copy;
        let reject = |manager: &mut Self, reason: &str| {
            if let Some(frame) = manager.frames.get_mut(&ticket) {
                frame.cancelled = true;
            }
            manager.push_stage(ticket, FrameStage::Plan, StageOutcome::Rejected, reason);
            Err(FrameError::PlanRejected(reason.to_string()))
        };
        if !request.cross_domain_sources.is_empty() && !import_copy {
            return reject(
                self,
                "plan samples another Domain without a verified copy path",
            );
        }
        if !request.regions_complete || !request.layer_order_verified {
            return reject(
                self,
                "output plan does not cover all regions and layer order",
            );
        }
        match request.path {
            PlanPath::DirectScanout => {
                if !request.trusted_layer_included {
                    return reject(self, "direct scanout cannot omit the trusted layer");
                }
                if !request.direct_scanout.all_satisfied()
                    || request.transitions
                    || request.color_transform
                    || !request.plane_compatible
                {
                    return reject(self, "direct scanout does not satisfy all C-96 conditions");
                }
            }
            PlanPath::PlaneOverlay => {
                if !request.plane_compatible
                    || !request.trusted_overlay_proven
                    || !request.sync_verified
                {
                    return reject(self, "plane overlay requires proven plane compatibility, trusted overlay and sync");
                }
            }
            PlanPath::FullComposition => {
                if !request.trusted_layer_included {
                    return reject(self, "full composition must include the trusted layer");
                }
                if !request.sync_verified {
                    return reject(self, "full composition sync is not verified");
                }
            }
        }
        if let Some(frame) = self.frames.get_mut(&ticket) {
            frame.path = Some(request.path);
        }
        self.push_stage(
            ticket,
            FrameStage::Plan,
            StageOutcome::Passed,
            "output plan verified",
        );
        if request.path != PlanPath::FullComposition {
            self.push_stage(
                ticket,
                FrameStage::Compose,
                StageOutcome::Bypassed,
                "path does not require renderer composition",
            );
        }
        Ok(request.path)
    }

    pub fn compose_frame(
        &mut self,
        ticket: u64,
        request: &ComposeRequest,
    ) -> Result<(), FrameError> {
        let frame = self.frames.get(&ticket).ok_or(FrameError::UnknownFrame)?;
        let previous = frame.stages.last().map(|record| record.stage);
        let path = frame.path;
        if previous != Some(FrameStage::Plan) || path != Some(PlanPath::FullComposition) {
            return Err(FrameError::OutOfOrder {
                stage: FrameStage::Compose,
                previous,
            });
        }
        if frame.quarantined {
            return Err(FrameError::Quarantined);
        }
        if frame.cancelled {
            return Err(FrameError::Cancelled);
        }
        let fail = |manager: &mut Self, outcome: StageOutcome, reason: &str| {
            if let Some(frame) = manager.frames.get_mut(&ticket) {
                frame.cancelled = true;
            }
            manager.push_stage(ticket, FrameStage::Compose, outcome, reason);
            Err(FrameError::ComposeFailed(reason.to_string()))
        };
        if request.generator != frame.generator || !self.generation_current(frame) {
            return fail(
                self,
                StageOutcome::Rejected,
                "compose uses a stale generation",
            );
        }
        if request.worker_has_kms_write {
            return fail(
                self,
                StageOutcome::Rejected,
                "Worker must not hold KMS write authority",
            );
        }
        if request.budget_exceeded {
            return fail(
                self,
                StageOutcome::Failed,
                "backend resource budget exceeded",
            );
        }
        if !request.ok {
            return fail(self, StageOutcome::Failed, "backend compose failed");
        }
        if !request.trusted_safety_overlay_proven {
            return fail(
                self,
                StageOutcome::Failed,
                "trusted safety layer overlay is not proven",
            );
        }
        self.push_stage(
            ticket,
            FrameStage::Compose,
            StageOutcome::Passed,
            "full output frame composed",
        );
        Ok(())
    }

    pub fn register_buffer(
        &mut self,
        ticket: u64,
        buffer_id: u64,
        content_revision: u64,
    ) -> Result<(), FrameError> {
        let frame = self.frames.get(&ticket).ok_or(FrameError::UnknownFrame)?;
        let previous = frame.stages.last().map(|record| record.stage);
        let outcome = frame.stages.last().map(|record| record.outcome);
        if previous != Some(FrameStage::Import)
            || !matches!(
                outcome,
                Some(StageOutcome::Passed | StageOutcome::VerifiedCopy)
            )
        {
            return Err(FrameError::OutOfOrder {
                stage: FrameStage::Import,
                previous,
            });
        }
        if content_revision != frame.content_revision {
            return Err(FrameError::ImportRejected(
                "buffer content revision mismatch".to_string(),
            ));
        }
        if self.buffers.contains_key(&buffer_id) && !self.buffer_reusable(buffer_id) {
            return Err(FrameError::BufferBusy);
        }
        let generator = frame.generator;
        self.buffers.insert(
            buffer_id,
            BufferAccounting {
                owner_frame: ticket,
                generator,
                readers: Vec::new(),
                released: false,
            },
        );
        if let Some(frame) = self.frames.get_mut(&ticket) {
            frame.buffer = Some(buffer_id);
        }
        Ok(())
    }

    pub fn issue_reader(
        &mut self,
        ticket: u64,
        kind: ReaderKind,
        authorized: bool,
    ) -> Result<u64, FrameError> {
        if !authorized {
            return Err(FrameError::UnauthorizedReader);
        }
        let frame = self.frames.get(&ticket).ok_or(FrameError::UnknownFrame)?;
        if frame.quarantined {
            return Err(FrameError::Quarantined);
        }
        if !self.generation_current(frame) {
            return Err(FrameError::GenerationStale);
        }
        let Some(buffer) = frame.buffer else {
            return Err(FrameError::InvalidReader);
        };
        if let ReaderKind::OutputScanout(output) = &kind {
            if *output != frame.output {
                return Err(FrameError::InvalidReader);
            }
        }
        let reader_id = self.next_reader_ticket;
        self.next_reader_ticket += 1;
        let ticket_record = ReaderTicket {
            id: reader_id,
            frame: ticket,
            buffer,
            kind,
            domain: frame.domain,
            generator: frame.generator,
            settled: false,
        };
        self.readers.insert(reader_id, ticket_record);
        if let Some(buffer) = self.buffers.get_mut(&buffer) {
            buffer.readers.push(reader_id);
        }
        if let Some(frame) = self.frames.get_mut(&ticket) {
            frame.readers.push(reader_id);
        }
        Ok(reader_id)
    }

    pub fn settle_reader(
        &mut self,
        reader_id: u64,
        evidence: &ReaderCompletion,
    ) -> ReaderSettlement {
        let Some(reader) = self.readers.get(&reader_id).cloned() else {
            return ReaderSettlement::Unknown;
        };
        if reader.generator != evidence.generator {
            return ReaderSettlement::RefusedStaleGeneration;
        }
        if !evidence.kind_ok || reader.settled {
            return if reader.settled {
                ReaderSettlement::Settled
            } else {
                ReaderSettlement::Unknown
            };
        }
        if let Some(reader) = self.readers.get_mut(&reader_id) {
            reader.settled = true;
        }
        ReaderSettlement::Settled
    }

    pub fn buffer_reusable(&self, buffer_id: u64) -> bool {
        let Some(buffer) = self.buffers.get(&buffer_id) else {
            return false;
        };
        !buffer.released
            && buffer.readers.iter().all(|reader| {
                self.readers
                    .get(reader)
                    .is_some_and(|ticket| ticket.settled)
            })
    }

    pub fn submit_frame(
        &mut self,
        ticket: u64,
        request: &SubmitRequest,
    ) -> Result<SubmitOutcome, FrameError> {
        let frame = self.frames.get(&ticket).ok_or(FrameError::UnknownFrame)?;
        let previous = frame.stages.last().map(|record| record.stage);
        let outcome = frame.stages.last().map(|record| record.outcome);
        if previous != Some(FrameStage::Compose)
            || !matches!(outcome, Some(StageOutcome::Passed | StageOutcome::Bypassed))
        {
            return Err(FrameError::OutOfOrder {
                stage: FrameStage::Submit,
                previous,
            });
        }
        if frame.quarantined {
            return Err(FrameError::Quarantined);
        }
        if frame.cancelled {
            return Err(FrameError::Cancelled);
        }
        if request.output != frame.output
            || request.output_generation != frame.output_generation
            || request.generator != frame.generator
            || !self.generation_current(frame)
        {
            self.push_stage(
                ticket,
                FrameStage::Submit,
                StageOutcome::Rejected,
                "submit references a stale output, device or instance generation",
            );
            return Err(FrameError::SubmitRejected(
                "stale output/device/instance generation".to_string(),
            ));
        }
        if !request.plane_set_matches {
            self.push_stage(
                ticket,
                FrameStage::Submit,
                StageOutcome::Rejected,
                "submit plane set does not match the planned output",
            );
            return Err(FrameError::SubmitRejected(
                "plane set does not match the planned output".to_string(),
            ));
        }
        let _ = request.plane_sequence;
        if self.output_quarantined(frame.output) {
            return Err(FrameError::Quarantined);
        }
        match request.kms {
            KmsSubmit::Committed { output_sequence } => {
                let last = self
                    .output_submit_seq
                    .get(&frame.output)
                    .copied()
                    .unwrap_or(0);
                if output_sequence <= last {
                    self.push_stage(
                        ticket,
                        FrameStage::Submit,
                        StageOutcome::Rejected,
                        "output sequence is not monotonic",
                    );
                    return Err(FrameError::SubmitRejected(
                        "output sequence is not monotonic".to_string(),
                    ));
                }
                self.output_submit_seq.insert(frame.output, output_sequence);
                if let Some(frame) = self.frames.get_mut(&ticket) {
                    frame.submit_seq = Some(output_sequence);
                    frame.submit_outcome = Some(SubmitOutcome::Committed);
                }
                self.push_stage(
                    ticket,
                    FrameStage::Submit,
                    StageOutcome::Passed,
                    "KMS atomic commit accepted; API completion is not presentation",
                );
                Ok(SubmitOutcome::Committed)
            }
            KmsSubmit::FailedBeforeCommit => {
                if let Some(frame) = self.frames.get_mut(&ticket) {
                    frame.submit_outcome = Some(SubmitOutcome::FailedBeforeCommit);
                    frame.cancelled = true;
                }
                self.push_stage(
                    ticket,
                    FrameStage::Submit,
                    StageOutcome::Rejected,
                    "commit failed before the atomic point",
                );
                Ok(SubmitOutcome::FailedBeforeCommit)
            }
            KmsSubmit::Unknown => {
                let output = frame.output;
                if let Some(frame) = self.frames.get_mut(&ticket) {
                    frame.submit_outcome = Some(SubmitOutcome::Unknown);
                    frame.quarantined = true;
                    frame.quarantine_reason = Some("unknown KMS commit result".to_string());
                }
                self.quarantined_outputs.insert(output);
                self.push_stage(
                    ticket,
                    FrameStage::Submit,
                    StageOutcome::Unknown,
                    "unknown commit result: reconcile and keep old read tickets",
                );
                Ok(SubmitOutcome::Unknown)
            }
        }
    }

    pub fn present_frame(
        &mut self,
        ticket: u64,
        evidence: &PresentEvidence,
    ) -> Result<PresentOutcome, FrameError> {
        let frame = self.frames.get(&ticket).ok_or(FrameError::UnknownFrame)?;
        let previous = frame.stages.last().map(|record| record.stage);
        let outcome = frame.stages.last().map(|record| record.outcome);
        if previous != Some(FrameStage::Submit) || outcome != Some(StageOutcome::Passed) {
            return Err(FrameError::OutOfOrder {
                stage: FrameStage::PresentRelease,
                previous,
            });
        }
        if frame.quarantined {
            self.push_stage(
                ticket,
                FrameStage::PresentRelease,
                StageOutcome::Unknown,
                "present evidence cannot release a quarantined frame",
            );
            return Ok(PresentOutcome::Unknown);
        }
        if evidence.generator != frame.generator {
            return Ok(PresentOutcome::StaleGeneration);
        }
        if evidence.frame_id != frame.frame_id
            || evidence.output != frame.output
            || evidence.output_generation != frame.output_generation
            || Some(evidence.submit_seq) != frame.submit_seq
        {
            return Err(FrameError::PresentMismatch(
                "evidence does not match this output, frame and submit sequence".to_string(),
            ));
        }
        if !evidence.physical_effect {
            return Err(FrameError::PresentMismatch(
                "present requires matching flip/vblank physical evidence".to_string(),
            ));
        }
        let reader_ids = frame.readers.clone();
        let frame_output = frame.output;
        let mut settled_readers = Vec::new();
        for reader_id in &reader_ids {
            let Some(reader) = self.readers.get(reader_id).cloned() else {
                continue;
            };
            if reader.settled {
                continue;
            }
            let kind_done = match &reader.kind {
                ReaderKind::WorkerGpu | ReaderKind::Source => evidence.gpu_done,
                ReaderKind::Copy => evidence.copy_done,
                ReaderKind::OutputScanout(output) => {
                    evidence.scanout_done && *output == frame_output
                }
                ReaderKind::AuthorizedReader => false,
            };
            if kind_done {
                self.settle_reader(
                    *reader_id,
                    &ReaderCompletion {
                        generator: reader.generator,
                        kind_ok: true,
                    },
                );
                settled_readers.push(*reader_id);
            }
        }
        if let Some(frame) = self.frames.get_mut(&ticket) {
            frame.presented = true;
        }
        self.push_stage(
            ticket,
            FrameStage::PresentRelease,
            StageOutcome::Passed,
            "matching physical present evidence; readers settled separately",
        );
        let buffer_reusable = self
            .frames
            .get(&ticket)
            .and_then(|frame| frame.buffer)
            .is_none_or(|buffer| self.buffer_reusable(buffer));
        if buffer_reusable {
            if let Some(buffer) = self
                .frames
                .get(&ticket)
                .and_then(|frame| frame.buffer)
                .and_then(|buffer| self.buffers.get_mut(&buffer))
            {
                buffer.released = true;
            }
            if let Some(frame) = self.frames.get_mut(&ticket) {
                frame.released = true;
            }
        }
        Ok(PresentOutcome::Presented {
            settled_readers,
            buffer_reusable,
        })
    }

    pub fn report_unknown_present(&mut self, ticket: u64) -> Result<(), FrameError> {
        let frame = self.frames.get(&ticket).ok_or(FrameError::UnknownFrame)?;
        if frame.presented {
            return Ok(());
        }
        let output = frame.output;
        if let Some(frame) = self.frames.get_mut(&ticket) {
            frame.quarantined = true;
            frame.quarantine_reason = Some("unknown present result".to_string());
        }
        self.quarantined_outputs.insert(output);
        self.push_stage(
            ticket,
            FrameStage::PresentRelease,
            StageOutcome::Unknown,
            "unknown present result: freeze and quarantine without fake success",
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gpu_workers::{FormatSupport, TargetRequirement};

    const FOURCC: u32 = 0x3432_5258;
    const MODIFIER: u64 = 0;

    fn full_report(api: RenderApi, output: OutputId) -> BackendReport {
        BackendReport {
            api,
            api_version: Some(match api {
                RenderApi::Vulkan => "1.3".to_string(),
                RenderApi::Gl => "3.3".to_string(),
                RenderApi::Gles => "3.0".to_string(),
                RenderApi::Software => "cpu".to_string(),
            }),
            driver_version: Some("opaque-driver-42".to_string()),
            probe_state: CapabilityState::Verified,
            failure: None,
            formats: vec![FormatReport {
                fourcc: FOURCC,
                modifier: MODIFIER,
                import: CapabilityState::Verified,
                export: CapabilityState::Verified,
            }],
            sync: Some(SyncReport {
                acquire: Some("sync_file".to_string()),
                release: Some("sync_file".to_string()),
                sync_types: vec![1],
                state: CapabilityState::Verified,
            }),
            max_width: 4096,
            max_height: 4096,
            size_state: CapabilityState::Verified,
            color_conversion: CapabilityState::Verified,
            effects: vec!["blur".to_string()],
            outputs: vec![output],
            planes: vec![PlaneReport {
                output,
                primary: CapabilityState::Verified,
                overlay: CapabilityState::Verified,
            }],
            probe_items: Vec::new(),
            probe_coverage: Some(ProbeItemsReport {
                api: api.label().to_string(),
                accepted: Vec::new(),
                excluded: Vec::new(),
                missing_keys: Vec::new(),
                unknown_keys: Vec::new(),
                unsupported_keys: Vec::new(),
                conflicting_keys: Vec::new(),
                schedulable: true,
            }),
        }
    }

    fn probe_report(api: RenderApi, output: OutputId) -> DeviceProbeReport {
        DeviceProbeReport {
            backends: vec![full_report(api, output)],
            subtiers: Vec::new(),
            resource_budget: ResourceBudget::default(),
        }
    }

    fn fixture_probe_items(
        api: RenderApi,
        binding: GenerationBinding,
        outputs: &[OutputId],
    ) -> Vec<ProbeItemRecord> {
        fixture_probe_items_for(api, binding, outputs, FOURCC)
    }

    fn fixture_probe_items_for(
        api: RenderApi,
        binding: GenerationBinding,
        outputs: &[OutputId],
        fourcc: u32,
    ) -> Vec<ProbeItemRecord> {
        use seatloom_protocol::worker::{
            format_probe_key, ProbeCombination, ProbeItemResult, ProbeTarget,
        };
        let mut items = Vec::new();
        for output in outputs {
            let target = ProbeTarget {
                fourcc: Some(fourcc),
                modifier: Some(MODIFIER),
                direction: Some(PROBE_DIRECTION_IMPORT.to_string()),
                sync_type: Some(1),
                output: Some(*output),
                plane_constraint: Some(PROBE_PLANE_FULL_COMPOSITION.to_string()),
            };
            let combination = ProbeCombination {
                api: api.label().to_string(),
                gpu_generation: binding.gpu_generation,
                api_instance_generation: binding.api_instance_generation,
                fourcc: target.fourcc,
                modifier: target.modifier,
                direction: target.direction.clone(),
                sync_type: target.sync_type,
                output: target.output,
                plane_constraint: target.plane_constraint.clone(),
            };
            for key in seatloom_protocol::worker::REQUIRED_PROBE_KEYS {
                items.push(ProbeItemRecord {
                    key: key.to_string(),
                    api: api.label().to_string(),
                    api_version: None,
                    driver_version: None,
                    combination: combination.clone(),
                    result: ProbeItemResult::Verified,
                    failure_stage: None,
                    reason_key: None,
                    observed: Some("fixture".to_string()),
                    evidence_source: if key == "output_reachability" {
                        seatloom_protocol::worker::M4_OUTPUT_EVIDENCE_SOURCE.to_string()
                    } else {
                        "worker_probe".to_string()
                    },
                });
            }
            items.push(ProbeItemRecord {
                key: format_probe_key(fourcc, MODIFIER),
                api: api.label().to_string(),
                api_version: None,
                driver_version: None,
                combination,
                result: ProbeItemResult::Verified,
                failure_stage: None,
                reason_key: None,
                observed: Some("fixture".to_string()),
                evidence_source: "worker_probe".to_string(),
            });
        }
        items
    }

    trait FinishProbeExt {
        fn finish_probe_test(
            &mut self,
            gpu: GpuId,
            report: DeviceProbeReport,
        ) -> Result<BackendState, ManagerError>;
    }

    impl FinishProbeExt for BackendManager {
        fn finish_probe_test(
            &mut self,
            gpu: GpuId,
            mut report: DeviceProbeReport,
        ) -> Result<BackendState, ManagerError> {
            if let Some(binding) = self.binding(gpu) {
                for backend in &mut report.backends {
                    if backend.probe_items.is_empty() {
                        backend.probe_items =
                            fixture_probe_items(backend.api, binding, &backend.outputs);
                    } else {
                        for item in &mut backend.probe_items {
                            item.combination.gpu_generation = binding.gpu_generation;
                            item.combination.api_instance_generation =
                                binding.api_instance_generation;
                        }
                    }
                }
            }
            self.finish_probe(gpu, report)
        }
    }

    fn ready_gpu(manager: &mut BackendManager, gpu: GpuId, api: RenderApi, output: OutputId) {
        manager
            .register_device(gpu, format!("gpu:{gpu:04x}"), BackendRole::RenderCapable)
            .expect("register");
        manager
            .begin_probe(gpu, 1, 1, 1, false)
            .expect("begin probe");
        let state = manager
            .finish_probe_test(gpu, probe_report(api, output))
            .expect("finish probe");
        assert_eq!(state, BackendState::Ready);
    }

    fn ready_software(manager: &mut BackendManager, output: OutputId) {
        manager
            .register_device(0, "software-worker", BackendRole::Software)
            .expect("register software");
        manager.begin_probe(0, 0, 1, 1, false).expect("begin probe");
        let state = manager
            .finish_probe_test(0, probe_report(RenderApi::Software, output))
            .expect("finish probe");
        assert_eq!(state, BackendState::Ready);
    }

    fn requirement() -> TargetRequirement {
        TargetRequirement {
            target: "ordinary".to_string(),
            format: FormatSupport {
                fourcc: FOURCC,
                modifier: MODIFIER,
            },
            sync_type: 1,
            width: 320,
            height: 240,
            effect: None,
        }
    }

    fn selection_request(seat: SeatId, output: OutputId) -> SelectionRequest {
        SelectionRequest {
            seat,
            domain: 7,
            output,
            requirement: requirement(),
            preference: ApiPreference::Auto,
            narrow_tier: None,
            direct_scanout: DirectScanoutConditions {
                single_fullscreen_domain: false,
                no_system_ui_overlay: false,
                no_transition: false,
                buffer_expressible_on_primary: false,
                commit_passed: false,
            },
            output_full_composition: false,
            allowed_gpus: None,
        }
    }

    fn frame_request(
        manager: &BackendManager,
        gpu: GpuId,
        api: RenderApi,
        output: OutputId,
    ) -> FrameRequest {
        let entry = manager.entry(gpu).expect("entry");
        FrameRequest {
            frame_id: 10,
            seat: 1,
            domain: 7,
            output,
            content_revision: 3,
            layout_generation: 1,
            auth_generation: 2,
            output_generation: 4,
            capability_revision: manager.capability_revision(),
            generator: BackendGeneration {
                authority_generation: entry.authority_generation,
                gpu_generation: entry.gpu_generation,
                topology_generation: entry.topology_generation,
                worker_generation: entry.worker_generation,
                instance_generation: entry.instance_generation,
                api_instance_generation: entry.api_instance_generation,
            },
            gpu,
            api,
            producer_authorized: true,
        }
    }

    fn import_request() -> ImportRequest {
        ImportRequest {
            descriptor_width: 320,
            descriptor_height: 240,
            fourcc: FOURCC,
            modifier: MODIFIER,
            sync_type: 1,
            planes: vec![ImportPlane {
                fd_valid: true,
                offset: 0,
                stride: 1280,
                size: 1280 * 240,
            }],
            color_description: Some("srgb".to_string()),
            content_revision: 3,
            auth_generation: 2,
            device_generation: 1,
            acquire_sync: Some(ImportSync {
                frame_id: 10,
                content_revision: 3,
                device_generation: 1,
                valid: true,
            }),
            source_gpu: None,
        }
    }

    #[test]
    fn failed_probe_combination_does_not_qualify_while_neighbor_format_stays_selectable() {
        const NEIGHBOR: u32 = 0x3432_5241;
        let mut manager = BackendManager::new();
        manager
            .register_device(1, "gpu:0001", BackendRole::RenderCapable)
            .unwrap();
        manager.begin_probe(1, 1, 1, 1, false).unwrap();
        let binding = manager.binding(1).expect("binding");
        let mut report = probe_report(RenderApi::Vulkan, 2);
        report.backends[0].formats.push(FormatReport {
            fourcc: NEIGHBOR,
            modifier: MODIFIER,
            import: CapabilityState::Verified,
            export: CapabilityState::Verified,
        });
        let mut items = fixture_probe_items_for(RenderApi::Vulkan, binding, &[2], FOURCC);
        let mut neighbor = fixture_probe_items_for(RenderApi::Vulkan, binding, &[2], NEIGHBOR);
        for item in &mut neighbor {
            if item.key == "native_fence_sync_file" {
                item.result = seatloom_protocol::worker::ProbeItemResult::Unknown;
                item.reason_key = Some("fence_not_measured".to_string());
                item.observed = None;
            }
        }
        items.extend(neighbor);
        report.backends[0].probe_items = items;
        assert_eq!(
            manager.finish_probe_test(1, report).unwrap(),
            BackendState::Ready
        );
        let selected = manager.select_backend(selection_request(1, 2));
        assert!(
            matches!(
                selected.chosen,
                SelectedBackend::Hardware {
                    api: RenderApi::Vulkan,
                    ..
                }
            ),
            "passing format must stay selectable: {:?}",
            selected.chosen
        );
        let mut failed = selection_request(1, 2);
        failed.requirement.format.fourcc = NEIGHBOR;
        let rejected = manager.select_backend(failed);
        assert!(
            matches!(rejected.chosen, SelectedBackend::Unavailable { .. }),
            "failed combination must not be selected: {:?}",
            rejected.chosen
        );
        assert!(rejected
            .rejections
            .iter()
            .any(|item| item.reason.contains("open combination")
                || item.reason.contains("not schedulable")
                || item.reason.contains("probe combination")));
    }

    #[test]
    fn lifecycle_follows_state_machine_and_binds_new_instance_generation() {
        let mut manager = BackendManager::new();
        ready_gpu(&mut manager, 1, RenderApi::Vulkan, 2);
        let first = manager.entry(1).expect("entry").instance_generation;
        assert_eq!(manager.state(1), Some(BackendState::Ready));
        assert_eq!(
            manager.mark_lost(1, "device reset").unwrap(),
            BackendState::Lost
        );
        assert_eq!(
            manager.begin_probe(1, 2, 1, 2, false).unwrap(),
            BackendState::Recovering
        );
        assert_eq!(
            manager
                .finish_probe_test(1, probe_report(RenderApi::Vulkan, 2))
                .unwrap(),
            BackendState::Ready
        );
        let second = manager.entry(1).expect("entry").instance_generation;
        assert!(second > first);
        assert_eq!(
            manager.mark_disabled(1, "admin off").unwrap(),
            BackendState::Disabled
        );
        assert_eq!(
            manager.begin_probe(1, 2, 1, 3, false).unwrap(),
            BackendState::Probing
        );
        assert!(manager.mark_lost(1, "not ready").is_err());
    }

    #[test]
    fn degraded_requires_an_explicit_subtier_never_missing_sync() {
        let mut manager = BackendManager::new();
        manager
            .register_device(1, "gpu:0001", BackendRole::RenderCapable)
            .unwrap();
        manager.begin_probe(1, 1, 1, 1, false).unwrap();
        let mut broken = probe_report(RenderApi::Gl, 2);
        broken.backends[0].sync.as_mut().unwrap().state = CapabilityState::Unknown;
        assert_eq!(
            manager.finish_probe_test(1, broken).unwrap(),
            BackendState::Disabled
        );
        assert_eq!(
            manager.begin_probe(1, 1, 1, 2, false).unwrap(),
            BackendState::Probing
        );
        let mut degraded = probe_report(RenderApi::Gl, 2);
        degraded.backends[0].probe_state = CapabilityState::Unknown;
        degraded.subtiers = vec![SubTier::VerifiedCopy];
        assert_eq!(
            manager.finish_probe_test(1, degraded).unwrap(),
            BackendState::Degraded
        );
        let request = selection_request(1, 2);
        assert!(matches!(
            manager.select_backend(request).chosen,
            SelectedBackend::Unavailable { .. }
        ));
        let mut narrow = selection_request(1, 2);
        narrow.narrow_tier = Some(SubTier::VerifiedCopy);
        assert!(matches!(
            manager.select_backend(narrow).chosen,
            SelectedBackend::Unavailable { .. }
        ));
    }

    #[test]
    fn snapshot_items_keep_unknown_separate_and_producer_projection_hides_internal_state() {
        let mut manager = BackendManager::new();
        manager
            .register_device(1, "gpu:deadbeef", BackendRole::RenderCapable)
            .unwrap();
        manager.begin_probe(1, 1, 1, 1, false).unwrap();
        let mut report = probe_report(RenderApi::Vulkan, 2);
        report.backends[0].formats[0].export = CapabilityState::Unknown;
        report.backends[0].failure = Some(ProbeFailure {
            stage: "format-export".to_string(),
            reason: "driver path /dev/dri/renderD128 failed".to_string(),
        });
        assert_eq!(
            manager.finish_probe_test(1, report).unwrap(),
            BackendState::Disabled
        );
        let snapshot = manager
            .entry(1)
            .unwrap()
            .snapshot
            .as_ref()
            .expect("snapshot");
        assert_eq!(
            snapshot.format_state(RenderApi::Vulkan, FOURCC, MODIFIER),
            CapabilityState::Unknown
        );
        assert_eq!(
            snapshot.format_state(RenderApi::Vulkan, FOURCC + 1, MODIFIER),
            CapabilityState::Unknown
        );
        assert_eq!(snapshot.backend(RenderApi::Gles), None);
        let projection = serde_json::to_string(&manager.producer_projection()).unwrap();
        assert!(!projection.contains("deadbeef"));
        assert!(!projection.contains("vulkan"));
        assert!(!projection.contains("opaque-driver"));
        assert!(!projection.contains("/dev/"));
        assert!(!projection.contains("format-export"));
        let restricted = serde_json::to_string(snapshot).unwrap();
        assert!(restricted.contains("deadbeef"));
        assert!(restricted.contains("/dev/dri/renderD128"));
        assert!(restricted.contains("opaque-driver-42"));
    }

    #[test]
    fn selection_orders_apis_by_priority_not_device_enumeration() {
        let mut manager = BackendManager::new();
        ready_gpu(&mut manager, 9, RenderApi::Gl, 2);
        ready_gpu(&mut manager, 3, RenderApi::Vulkan, 2);
        let selection = manager.select_backend(selection_request(1, 2));
        match selection.chosen {
            SelectedBackend::Hardware { gpu, api, .. } => {
                assert_eq!((gpu, api), (3, RenderApi::Vulkan));
            }
            other => panic!("unexpected selection: {other:?}"),
        }
        let mut explicit = selection_request(1, 2);
        explicit.preference = ApiPreference::Explicit(RenderApi::Gl);
        match manager.select_backend(explicit).chosen {
            SelectedBackend::Hardware { gpu, api, .. } => {
                assert_eq!((gpu, api), (9, RenderApi::Gl));
            }
            other => panic!("unexpected explicit selection: {other:?}"),
        }
    }

    #[test]
    fn explicit_backend_without_sync_closes_tier_without_silent_switch() {
        let mut manager = BackendManager::new();
        manager
            .register_device(4, "gpu:0004", BackendRole::RenderCapable)
            .unwrap();
        manager.begin_probe(4, 1, 1, 1, false).unwrap();
        let mut broken = probe_report(RenderApi::Vulkan, 2);
        broken.backends[0].sync.as_mut().unwrap().state = CapabilityState::Unknown;
        assert_eq!(
            manager.finish_probe_test(4, broken).unwrap(),
            BackendState::Disabled
        );
        ready_gpu(&mut manager, 5, RenderApi::Gl, 2);
        let mut explicit = selection_request(1, 2);
        explicit.preference = ApiPreference::Explicit(RenderApi::Vulkan);
        let selection = manager.select_backend(explicit);
        match selection.chosen {
            SelectedBackend::Unavailable {
                failure_stage,
                reason,
            } => {
                assert_eq!(failure_stage, Some("probe"));
                assert!(reason.contains("probe"));
            }
            other => panic!("explicit selection must not switch api: {other:?}"),
        }
        let diagnostic = manager.output_diagnostic(1, 2).expect("diagnostic");
        assert_eq!(diagnostic.chosen_backend, None);
        assert!(diagnostic.capability_gap.is_some());
    }

    #[test]
    fn higher_priority_api_missing_capability_falls_through_to_next_qualified_api() {
        let mut manager = BackendManager::new();
        manager
            .register_device(1, "gpu:0001", BackendRole::RenderCapable)
            .unwrap();
        manager.begin_probe(1, 1, 1, 1, false).unwrap();
        let mut report = probe_report(RenderApi::Vulkan, 2);
        report.backends[0].formats[0].modifier = 7;
        assert_eq!(
            manager.finish_probe_test(1, report).unwrap(),
            BackendState::Ready
        );
        ready_gpu(&mut manager, 2, RenderApi::Gl, 2);
        let selection = manager.select_backend(selection_request(1, 2));
        match selection.chosen {
            SelectedBackend::Hardware { gpu, api, .. } => {
                assert_eq!((gpu, api), (2, RenderApi::Gl))
            }
            other => panic!("unexpected selection: {other:?}"),
        }
        assert!(selection
            .rejections
            .iter()
            .any(|item| item.stage == "format"));
    }

    #[test]
    fn direct_scanout_is_preferred_only_when_all_c96_conditions_hold() {
        let mut manager = BackendManager::new();
        ready_gpu(&mut manager, 1, RenderApi::Vulkan, 2);
        let mut request = selection_request(1, 2);
        request.direct_scanout = DirectScanoutConditions {
            single_fullscreen_domain: true,
            no_system_ui_overlay: true,
            no_transition: true,
            buffer_expressible_on_primary: true,
            commit_passed: true,
        };
        let selection = manager.select_backend(request.clone());
        assert!(matches!(selection.chosen, SelectedBackend::DirectScanout));
        assert!(selection.direct_scanout_preferred);
        request.direct_scanout.no_system_ui_overlay = false;
        let selection = manager.select_backend(request);
        assert!(matches!(selection.chosen, SelectedBackend::Hardware { .. }));
    }

    #[test]
    fn software_is_only_a_fallback_without_qualified_hardware() {
        let mut manager = BackendManager::new();
        ready_software(&mut manager, 2);
        let mut request = selection_request(1, 2);
        request.output_full_composition = true;
        assert!(matches!(
            manager.select_backend(request.clone()).chosen,
            SelectedBackend::Software { .. }
        ));
        ready_gpu(&mut manager, 1, RenderApi::Gl, 2);
        assert!(matches!(
            manager.select_backend(request.clone()).chosen,
            SelectedBackend::Hardware { gpu: 1, .. }
        ));
        let mut explicit = request;
        explicit.preference = ApiPreference::Explicit(RenderApi::Software);
        assert!(matches!(
            manager.select_backend(explicit).chosen,
            SelectedBackend::Software { .. }
        ));
    }

    #[test]
    fn output_qualification_is_per_target_and_never_machine_average() {
        let mut manager = BackendManager::new();
        ready_gpu(&mut manager, 1, RenderApi::Vulkan, 2);
        manager
            .register_device(0, "software-worker", BackendRole::Software)
            .unwrap();
        manager.begin_probe(0, 0, 1, 1, false).unwrap();
        let mut software = probe_report(RenderApi::Software, 2);
        software.backends[0].outputs.push(5);
        software.backends[0].planes.push(PlaneReport {
            output: 5,
            primary: CapabilityState::Verified,
            overlay: CapabilityState::Verified,
        });
        assert_eq!(
            manager.finish_probe_test(0, software).unwrap(),
            BackendState::Ready
        );
        let mut request = selection_request(1, 2);
        request.output = 5;
        request.output_full_composition = true;
        // gpu 1 verified output 2 only; a healthy GPU for another output does
        // not make output 5 hardware-qualified, so software fallback applies.
        assert!(matches!(
            manager.select_backend(request.clone()).chosen,
            SelectedBackend::Software { .. }
        ));
        request.output = 2;
        assert!(matches!(
            manager.select_backend(request).chosen,
            SelectedBackend::Hardware { gpu: 1, .. }
        ));
    }

    #[test]
    fn perf_estimate_tie_breaks_only_among_equally_qualified_same_api_per_seat_output() {
        let mut manager = BackendManager::new();
        ready_gpu(&mut manager, 1, RenderApi::Vulkan, 2);
        ready_gpu(&mut manager, 2, RenderApi::Vulkan, 2);
        manager.record_perf(1, 2, 1, RenderApi::Vulkan, 5_000);
        manager.record_perf(1, 2, 2, RenderApi::Vulkan, 1_000);
        manager.record_perf(2, 2, 1, RenderApi::Vulkan, 1_000);
        manager.record_perf(2, 2, 2, RenderApi::Vulkan, 5_000);
        match manager.select_backend(selection_request(1, 2)).chosen {
            SelectedBackend::Hardware { gpu, .. } => assert_eq!(gpu, 2),
            other => panic!("unexpected: {other:?}"),
        }
        match manager.select_backend(selection_request(2, 2)).chosen {
            SelectedBackend::Hardware { gpu, .. } => assert_eq!(gpu, 1),
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn domain_binding_filter_excludes_unbound_gpus_before_api_priority() {
        let mut manager = BackendManager::new();
        ready_gpu(&mut manager, 1, RenderApi::Gles, 2);
        ready_gpu(&mut manager, 2, RenderApi::Vulkan, 2);
        let unfiltered = manager.select_backend(selection_request(1, 2));
        assert!(matches!(
            unfiltered.chosen,
            SelectedBackend::Hardware { gpu: 2, .. }
        ));
        let mut bound = selection_request(1, 2);
        bound.allowed_gpus = Some(vec![1]);
        match manager.select_backend(bound).chosen {
            SelectedBackend::Hardware { gpu, .. } => assert_eq!(gpu, 1),
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn diagnostic_is_scoped_per_seat_and_output() {
        let mut manager = BackendManager::new();
        ready_gpu(&mut manager, 1, RenderApi::Vulkan, 2);
        manager.select_backend(selection_request(1, 2));
        let mut failed = selection_request(2, 2);
        failed.preference = ApiPreference::Explicit(RenderApi::Gles);
        manager.select_backend(failed);
        let first = manager.output_diagnostic(1, 2).unwrap();
        let second = manager.output_diagnostic(2, 2).unwrap();
        assert_eq!(first.chosen_backend, Some(RenderApi::Vulkan));
        assert_eq!(second.chosen_backend, None);
        assert_eq!(second.failure_stage.as_deref(), Some("probe"));
    }

    #[test]
    fn frame_stages_enforce_order_snapshot_generation_and_producer_authorization() {
        let mut manager = BackendManager::new();
        ready_gpu(&mut manager, 1, RenderApi::Vulkan, 2);
        let request = frame_request(&manager, 1, RenderApi::Vulkan, 2);
        let mut unauthorized = request.clone();
        unauthorized.producer_authorized = false;
        assert!(matches!(
            manager.begin_frame(unauthorized),
            Err(FrameError::UnauthorizedProducer)
        ));
        let mut stale = request.clone();
        stale.capability_revision = stale.capability_revision.saturating_sub(1);
        assert!(matches!(
            manager.begin_frame(stale),
            Err(FrameError::SnapshotMismatch)
        ));
        let ticket = manager.begin_frame(request).expect("frame");
        assert!(matches!(
            manager.submit_frame(
                ticket,
                &SubmitRequest {
                    output: 2,
                    output_generation: 4,
                    generator: manager.frame(ticket).unwrap().generator,
                    plane_set_matches: true,
                    plane_sequence: 1,
                    kms: KmsSubmit::Committed { output_sequence: 1 },
                }
            ),
            Err(FrameError::OutOfOrder { .. })
        ));
        let outcome = manager.import_frame(ticket, &import_request()).unwrap();
        assert_eq!(outcome, ImportOutcome::Accepted);
        let stages: Vec<FrameStage> = manager
            .frame(ticket)
            .unwrap()
            .stages
            .iter()
            .map(|s| s.stage)
            .collect();
        assert_eq!(stages, vec![FrameStage::Snapshot, FrameStage::Import]);
    }

    #[test]
    fn import_validation_quarantines_unknowns_and_never_samples_missing_sync() {
        let mut manager = BackendManager::new();
        ready_gpu(&mut manager, 1, RenderApi::Vulkan, 2);
        let ticket = manager
            .begin_frame(frame_request(&manager, 1, RenderApi::Vulkan, 2))
            .unwrap();
        let mut missing_sync = import_request();
        missing_sync.acquire_sync = None;
        let outcome = manager.import_frame(ticket, &missing_sync).unwrap();
        assert!(matches!(outcome, ImportOutcome::Quarantined { .. }));
        assert!(manager.frame(ticket).unwrap().quarantined);
        assert!(matches!(
            manager.register_buffer(ticket, 50, 3),
            Err(FrameError::OutOfOrder { .. })
        ));
        let second = manager
            .begin_frame(frame_request(&manager, 1, RenderApi::Vulkan, 2))
            .unwrap();
        let mut bad_stride = import_request();
        bad_stride.planes[0].stride = 100;
        let outcome = manager.import_frame(second, &bad_stride).unwrap();
        assert!(matches!(outcome, ImportOutcome::Rejected { .. }));
        assert!(manager.frame(second).unwrap().cancelled);
    }

    #[test]
    fn unknown_import_capability_quarantines_and_cross_gpu_requires_verified_copy() {
        let mut manager = BackendManager::new();
        manager
            .register_device(1, "gpu:0001", BackendRole::RenderCapable)
            .unwrap();
        manager.begin_probe(1, 1, 1, 1, false).unwrap();
        let mut degraded = probe_report(RenderApi::Gl, 2);
        degraded.backends[0].probe_state = CapabilityState::Unknown;
        degraded.backends[0].size_state = CapabilityState::Unknown;
        degraded.subtiers = vec![SubTier::VerifiedCopy];
        assert_eq!(
            manager.finish_probe_test(1, degraded).unwrap(),
            BackendState::Degraded
        );
        let mut request = frame_request(&manager, 1, RenderApi::Gl, 2);
        request.capability_revision = manager.capability_revision();
        // Degraded probe state keeps the backend out of frame admission even with a subtier.
        assert!(matches!(
            manager.begin_frame(request),
            Err(FrameError::SnapshotMismatch)
        ));
        let mut manager = BackendManager::new();
        ready_gpu(&mut manager, 1, RenderApi::Vulkan, 2);
        let ticket = manager
            .begin_frame(frame_request(&manager, 1, RenderApi::Vulkan, 2))
            .unwrap();
        let mut cross = import_request();
        cross.source_gpu = Some(99);
        let outcome = manager.import_frame(ticket, &cross).unwrap();
        assert!(matches!(outcome, ImportOutcome::Rejected { .. }));
    }

    #[test]
    fn plan_rejects_direct_scanout_without_c96_and_never_omits_trusted_layer() {
        let mut manager = BackendManager::new();
        ready_gpu(&mut manager, 1, RenderApi::Vulkan, 2);
        let ticket = manager
            .begin_frame(frame_request(&manager, 1, RenderApi::Vulkan, 2))
            .unwrap();
        manager.import_frame(ticket, &import_request()).unwrap();
        manager.register_buffer(ticket, 77, 3).unwrap();
        let mut plan = PlanRequest {
            path: PlanPath::DirectScanout,
            regions_complete: true,
            layer_order_verified: true,
            trusted_layer_included: true,
            trusted_overlay_proven: false,
            cross_domain_sources: Vec::new(),
            sync_verified: true,
            plane_compatible: true,
            transitions: false,
            color_transform: false,
            direct_scanout: DirectScanoutConditions {
                single_fullscreen_domain: true,
                no_system_ui_overlay: true,
                no_transition: true,
                buffer_expressible_on_primary: true,
                commit_passed: true,
            },
        };
        assert_eq!(
            manager.plan_frame(ticket, &plan).unwrap(),
            PlanPath::DirectScanout
        );
        let second = manager
            .begin_frame(frame_request(&manager, 1, RenderApi::Vulkan, 2))
            .unwrap();
        manager.import_frame(second, &import_request()).unwrap();
        plan.trusted_layer_included = false;
        assert!(matches!(
            manager.plan_frame(second, &plan),
            Err(FrameError::PlanRejected(_))
        ));
        let third = manager
            .begin_frame(frame_request(&manager, 1, RenderApi::Vulkan, 2))
            .unwrap();
        manager.import_frame(third, &import_request()).unwrap();
        plan.trusted_layer_included = true;
        plan.direct_scanout.no_system_ui_overlay = false;
        assert!(matches!(
            manager.plan_frame(third, &plan),
            Err(FrameError::PlanRejected(_))
        ));
    }

    #[test]
    fn compose_requires_current_generation_and_proven_trusted_overlay() {
        let mut manager = BackendManager::new();
        ready_gpu(&mut manager, 1, RenderApi::Vulkan, 2);
        let ticket = manager
            .begin_frame(frame_request(&manager, 1, RenderApi::Vulkan, 2))
            .unwrap();
        manager.import_frame(ticket, &import_request()).unwrap();
        let plan = PlanRequest {
            path: PlanPath::FullComposition,
            regions_complete: true,
            layer_order_verified: true,
            trusted_layer_included: true,
            trusted_overlay_proven: true,
            cross_domain_sources: Vec::new(),
            sync_verified: true,
            plane_compatible: true,
            transitions: false,
            color_transform: false,
            direct_scanout: DirectScanoutConditions {
                single_fullscreen_domain: false,
                no_system_ui_overlay: false,
                no_transition: false,
                buffer_expressible_on_primary: false,
                commit_passed: false,
            },
        };
        manager.plan_frame(ticket, &plan).unwrap();
        let generator = manager.frame(ticket).unwrap().generator;
        let mut compose = ComposeRequest {
            generator,
            ok: true,
            trusted_safety_overlay_proven: true,
            budget_exceeded: false,
            worker_has_kms_write: false,
        };
        compose.worker_has_kms_write = true;
        assert!(matches!(
            manager.compose_frame(ticket, &compose),
            Err(FrameError::ComposeFailed(_))
        ));
        let second = manager
            .begin_frame(frame_request(&manager, 1, RenderApi::Vulkan, 2))
            .unwrap();
        manager.import_frame(second, &import_request()).unwrap();
        manager.plan_frame(second, &plan).unwrap();
        let generator = manager.frame(second).unwrap().generator;
        let compose = ComposeRequest {
            generator,
            ok: true,
            trusted_safety_overlay_proven: false,
            budget_exceeded: false,
            worker_has_kms_write: false,
        };
        assert!(matches!(
            manager.compose_frame(second, &compose),
            Err(FrameError::ComposeFailed(_))
        ));
    }

    #[test]
    fn present_requires_matching_evidence_and_settles_readers_separately() {
        let mut manager = BackendManager::new();
        ready_gpu(&mut manager, 1, RenderApi::Vulkan, 2);
        let ticket = manager
            .begin_frame(frame_request(&manager, 1, RenderApi::Vulkan, 2))
            .unwrap();
        manager.import_frame(ticket, &import_request()).unwrap();
        manager.register_buffer(ticket, 20, 3).unwrap();
        let gpu_reader = manager
            .issue_reader(ticket, ReaderKind::WorkerGpu, true)
            .unwrap();
        let copy_reader = manager
            .issue_reader(ticket, ReaderKind::Copy, true)
            .unwrap();
        let scanout_reader = manager
            .issue_reader(ticket, ReaderKind::OutputScanout(2), true)
            .unwrap();
        assert!(matches!(
            manager.issue_reader(ticket, ReaderKind::Copy, false),
            Err(FrameError::UnauthorizedReader)
        ));
        let plan = PlanRequest {
            path: PlanPath::FullComposition,
            regions_complete: true,
            layer_order_verified: true,
            trusted_layer_included: true,
            trusted_overlay_proven: true,
            cross_domain_sources: Vec::new(),
            sync_verified: true,
            plane_compatible: true,
            transitions: false,
            color_transform: false,
            direct_scanout: DirectScanoutConditions {
                single_fullscreen_domain: false,
                no_system_ui_overlay: false,
                no_transition: false,
                buffer_expressible_on_primary: false,
                commit_passed: false,
            },
        };
        manager.plan_frame(ticket, &plan).unwrap();
        let generator = manager.frame(ticket).unwrap().generator;
        manager
            .compose_frame(
                ticket,
                &ComposeRequest {
                    generator,
                    ok: true,
                    trusted_safety_overlay_proven: true,
                    budget_exceeded: false,
                    worker_has_kms_write: false,
                },
            )
            .unwrap();
        let submit = SubmitRequest {
            output: 2,
            output_generation: 4,
            generator,
            plane_set_matches: true,
            plane_sequence: 1,
            kms: KmsSubmit::Committed {
                output_sequence: 11,
            },
        };
        assert_eq!(
            manager.submit_frame(ticket, &submit).unwrap(),
            SubmitOutcome::Committed
        );
        let evidence = PresentEvidence {
            frame_id: 10,
            output: 2,
            output_generation: 4,
            submit_seq: 11,
            generator,
            physical_effect: true,
            gpu_done: true,
            copy_done: false,
            scanout_done: true,
        };
        match manager.present_frame(ticket, &evidence).unwrap() {
            PresentOutcome::Presented {
                settled_readers,
                buffer_reusable,
            } => {
                assert!(settled_readers.contains(&gpu_reader));
                assert!(settled_readers.contains(&scanout_reader));
                assert!(!settled_readers.contains(&copy_reader));
                assert!(!buffer_reusable);
            }
            other => panic!("unexpected present outcome: {other:?}"),
        }
        assert!(manager.frame(ticket).unwrap().presented);
        assert!(manager.reader(gpu_reader).unwrap().settled);
        assert!(!manager.reader(copy_reader).unwrap().settled);
        let not_effect = PresentEvidence {
            physical_effect: false,
            ..evidence
        };
        // A frame cannot be presented without physical evidence; the copy
        // reader also stays open until its own evidence arrives.
        assert!(matches!(
            manager.present_frame(ticket, &not_effect),
            Err(FrameError::OutOfOrder { .. })
        ));
        let settled = manager.settle_reader(
            copy_reader,
            &ReaderCompletion {
                generator,
                kind_ok: true,
            },
        );
        assert_eq!(settled, ReaderSettlement::Settled);
        assert!(manager.buffer_reusable(20));
    }

    #[test]
    fn unknown_commit_quarantines_output_and_keeps_old_tickets() {
        let mut manager = BackendManager::new();
        ready_gpu(&mut manager, 1, RenderApi::Vulkan, 2);
        let ticket = manager
            .begin_frame(frame_request(&manager, 1, RenderApi::Vulkan, 2))
            .unwrap();
        manager.import_frame(ticket, &import_request()).unwrap();
        manager.register_buffer(ticket, 30, 3).unwrap();
        let generator = manager.frame(ticket).unwrap().generator;
        manager
            .plan_frame(
                ticket,
                &PlanRequest {
                    path: PlanPath::DirectScanout,
                    regions_complete: true,
                    layer_order_verified: true,
                    trusted_layer_included: true,
                    trusted_overlay_proven: false,
                    cross_domain_sources: Vec::new(),
                    sync_verified: true,
                    plane_compatible: true,
                    transitions: false,
                    color_transform: false,
                    direct_scanout: DirectScanoutConditions {
                        single_fullscreen_domain: true,
                        no_system_ui_overlay: true,
                        no_transition: true,
                        buffer_expressible_on_primary: true,
                        commit_passed: true,
                    },
                },
            )
            .unwrap();
        let reader = manager
            .issue_reader(ticket, ReaderKind::OutputScanout(2), true)
            .unwrap();
        let outcome = manager
            .submit_frame(
                ticket,
                &SubmitRequest {
                    output: 2,
                    output_generation: 4,
                    generator,
                    plane_set_matches: true,
                    plane_sequence: 1,
                    kms: KmsSubmit::Unknown,
                },
            )
            .unwrap();
        assert_eq!(outcome, SubmitOutcome::Unknown);
        assert!(manager.output_quarantined(2));
        assert!(manager.frame(ticket).unwrap().quarantined);
        assert!(!manager.reader(reader).unwrap().settled);
        assert!(!manager.buffer_reusable(30));
        let mut retry = frame_request(&manager, 1, RenderApi::Vulkan, 2);
        retry.capability_revision = manager.capability_revision();
        assert!(matches!(
            manager.begin_frame(retry),
            Err(FrameError::OutputUnavailable)
        ));
    }

    #[test]
    fn late_completion_from_old_generation_only_settles_the_old_ticket() {
        let mut manager = BackendManager::new();
        ready_gpu(&mut manager, 1, RenderApi::Vulkan, 2);
        let old = manager
            .begin_frame(frame_request(&manager, 1, RenderApi::Vulkan, 2))
            .unwrap();
        manager.import_frame(old, &import_request()).unwrap();
        manager.register_buffer(old, 40, 3).unwrap();
        let old_reader = manager
            .issue_reader(old, ReaderKind::WorkerGpu, true)
            .unwrap();
        let old_generator = manager.frame(old).unwrap().generator;
        manager.mark_lost(1, "device reset").unwrap();
        manager.begin_probe(1, 2, 2, 2, false).unwrap();
        assert_eq!(
            manager
                .finish_probe_test(1, probe_report(RenderApi::Vulkan, 2))
                .unwrap(),
            BackendState::Ready
        );
        let new = manager
            .begin_frame(frame_request(&manager, 1, RenderApi::Vulkan, 2))
            .unwrap();
        let new_generator = manager.frame(new).unwrap().generator;
        assert_ne!(old_generator, new_generator);
        assert!(matches!(
            manager.settle_reader(
                old_reader,
                &ReaderCompletion {
                    generator: old_generator,
                    kind_ok: true,
                }
            ),
            ReaderSettlement::Settled
        ));
        assert!(!manager.frame(new).unwrap().presented);
        assert!(matches!(
            manager.present_frame(
                new,
                &PresentEvidence {
                    frame_id: 10,
                    output: 2,
                    output_generation: 4,
                    submit_seq: 1,
                    generator: old_generator,
                    physical_effect: true,
                    gpu_done: true,
                    copy_done: true,
                    scanout_done: true,
                }
            ),
            Err(FrameError::OutOfOrder { .. })
        ));
        assert!(!manager.frame(new).unwrap().quarantined);
    }

    #[test]
    fn quarantine_output_recovers_only_after_authorized_retry_and_new_generation() {
        let mut manager = BackendManager::new();
        manager
            .register_device(1, "gpu:0001", BackendRole::RenderCapable)
            .unwrap();
        manager.begin_probe(1, 1, 1, 1, false).unwrap();
        manager.mark_quarantined(1, "unknown output result").ok();
        // Recovering->Quarantined is the legal edge; force the transition
        // through a probe cycle to reach it.
        let mut manager = BackendManager::new();
        manager
            .register_device(1, "gpu:0001", BackendRole::RenderCapable)
            .unwrap();
        manager.begin_probe(1, 1, 1, 1, false).unwrap();
        let mut fail = probe_report(RenderApi::Vulkan, 2);
        fail.backends[0].probe_state = CapabilityState::Unsupported;
        assert_eq!(
            manager.finish_probe_test(1, fail).unwrap(),
            BackendState::Disabled
        );
        assert_eq!(
            manager.begin_probe(1, 1, 1, 2, false).unwrap(),
            BackendState::Probing
        );
        let mut report = probe_report(RenderApi::Vulkan, 2);
        report.backends[0].probe_state = CapabilityState::Unknown;
        report.subtiers = vec![SubTier::StaticTrustedBackdrop];
        assert_eq!(
            manager.finish_probe_test(1, report).unwrap(),
            BackendState::Degraded
        );
        assert!(manager.mark_lost(1, "lost").is_ok());
        assert_eq!(
            manager.begin_probe(1, 2, 1, 3, false).unwrap(),
            BackendState::Recovering
        );
        assert_eq!(
            manager.mark_quarantined(1, "no safe output").unwrap(),
            BackendState::Quarantined
        );
        assert!(matches!(
            manager.begin_probe(1, 2, 1, 4, false),
            Err(ManagerError::QuarantineRetryNotAuthorized)
        ));
        assert_eq!(
            manager.begin_probe(1, 2, 1, 4, true).unwrap(),
            BackendState::Recovering
        );
        let output = manager.finish_probe_test(1, probe_report(RenderApi::Vulkan, 2));
        assert!(output.is_ok());
    }
}
